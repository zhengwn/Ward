import path from 'node:path';
import { WardError } from '../../core/errors.js';
import type { JsonObject, ToolContext, ToolOutput } from '../../core/types.js';
import { evaluateRules } from '../../rules/engine.js';
import { readIntegerArg, readRulesSelectionArg } from '../shared/args.js';
import {
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  DEFAULT_MAX_TOTAL_BYTES,
  defaultTextLikeFile,
  walkLimitations,
  walkTextFiles,
} from '../shared/directory.js';
import type { DirectoryWalkResult } from '../shared/directory.js';
import { redactSecretsInJsonValue, redactSecretsInText } from '../shared/secrets.js';
import { boundSnippetsInJsonValue, boundText } from '../shared/text.js';
import { AsarFormatError, readAsarEntry, readAsarHeader } from './asar.js';
import type { AsarHeader } from './asar.js';
import { analyzeSources } from './detectors.js';
import type { ScannedSource } from './detectors.js';

/** Default cap on ASAR entries examined in one run. */
export const DEFAULT_MAX_ASAR_ENTRIES = 2000;
/** Default cap on the size of a single ASAR entry read. */
export const DEFAULT_MAX_ASAR_ENTRY_BYTES = 2_097_152;
/** Actionable hint shared by ASAR validation/parse errors. */
export const ASAR_INVALID_HINT =
  'Pass a valid Electron ASAR archive or use --kind electron-app for unpacked sources.';

const TOOL_NAME = 'electron_audit';
const BINARY_SNIFF_BYTES = 8192;

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isBinaryBuffer(buffer: Buffer): boolean {
  return buffer.subarray(0, BINARY_SNIFF_BYTES).includes(0);
}

function hasNodeModulesSegment(entryPath: string): boolean {
  return entryPath.split('/').includes('node_modules');
}

export async function executeElectronAudit(context: ToolContext): Promise<ToolOutput> {
  const args = context.args;
  const rulesSelection = readRulesSelectionArg(args);
  const maxFiles = readIntegerArg(args, 'maxFiles', DEFAULT_MAX_FILES);
  const maxFileSizeBytes = readIntegerArg(args, 'maxFileSizeBytes', DEFAULT_MAX_FILE_SIZE_BYTES);
  const maxTotalBytes = readIntegerArg(args, 'maxTotalBytes', DEFAULT_MAX_TOTAL_BYTES);
  const maxAsarEntries = readIntegerArg(args, 'maxAsarEntries', DEFAULT_MAX_ASAR_ENTRIES);
  const maxAsarEntryBytes = readIntegerArg(args, 'maxAsarEntryBytes', DEFAULT_MAX_ASAR_ENTRY_BYTES);
  const targetKind = context.target.kind;
  const runLimitations: string[] = [];
  let sources: ScannedSource[] = [];
  let filesScanned: number;
  let filesSkipped: number;
  let bytesRead: number;
  let truncated: boolean;
  let asarEntriesScanned: number | null = null;
  let asarEntriesSkipped: number | null = null;

  if (targetKind === 'electron-app') {
    let walk: DirectoryWalkResult;
    try {
      walk = await walkTextFiles(context.target.path, {
        maxFiles,
        maxFileSizeBytes,
        maxTotalBytes,
      });
    } catch (error) {
      throw new WardError({
        code: 'TOOL_EXECUTION_FAILED',
        message: redactSecretsInText(
          'Failed to scan Electron app directory "' +
            context.target.path +
            '": ' +
            errorMessage(error),
          { extendedAssignments: true },
        ),
        hint: 'Check that the target is a readable directory and pass it with --kind electron-app.',
        details: redactSecretsInJsonValue(
          { path: context.target.path },
          { extendedAssignments: true },
        ),
        cause: error,
      });
    }
    for (const line of walkLimitations(walk)) runLimitations.push(line);
    filesScanned = walk.filesScanned;
    filesSkipped = walk.filesSkipped;
    bytesRead = walk.bytesRead;
    truncated = walk.truncated;
    sources = walk.files.map((file) => ({
      label: file.relativePath,
      entryPath: file.relativePath,
      content: file.content,
    }));
  } else if (targetKind === 'asar-archive') {
    const archivePath = context.target.path;
    const archiveName = path.basename(archivePath);
    const safeArchiveName = redactSecretsInText(archiveName, { extendedAssignments: true });
    let header: AsarHeader;
    try {
      header = await readAsarHeader(archivePath);
    } catch (error) {
      if (error instanceof AsarFormatError) {
        throw new WardError({
          code: 'TOOL_EXECUTION_FAILED',
          message: redactSecretsInText(
            'Failed to parse ASAR archive "' + safeArchiveName + '": ' + error.message,
            { extendedAssignments: true },
          ),
          hint: ASAR_INVALID_HINT,
          details: { archive: safeArchiveName, reason: error.reason },
          cause: error,
        });
      }
      throw new WardError({
        code: 'TOOL_EXECUTION_FAILED',
        message: redactSecretsInText(
          'Failed to read ASAR archive "' + safeArchiveName + '": ' + errorMessage(error),
          { extendedAssignments: true },
        ),
        hint: 'Check that the archive exists and is readable; pass --kind asar-archive for an Electron ASAR archive.',
        details: { archive: safeArchiveName },
        cause: error,
      });
    }
    let scanned = 0;
    let skipped = 0;
    let bytes = 0;
    let asarTruncated = false;
    let nodeModulesSkipped = 0;
    let linksSkipped = 0;
    let nonTextSkipped = 0;
    let binarySkipped = 0;
    let oversizeSkipped = 0;
    let outOfBoundsSkipped = 0;
    let unpackedSkipped = 0;
    let remainingAfterCap = 0;
    let remainingAfterMaxFiles = 0;
    let remainingAfterMaxTotalBytes = 0;
    let examined = 0;
    for (let index = 0; index < header.entries.length; index += 1) {
      if (examined >= maxAsarEntries) {
        remainingAfterCap = header.entries.length - index;
        skipped += remainingAfterCap;
        asarTruncated = true;
        break;
      }
      if (scanned >= maxFiles) {
        remainingAfterMaxFiles = header.entries.length - index;
        skipped += remainingAfterMaxFiles;
        asarTruncated = true;
        break;
      }
      const entry = header.entries[index];
      if (entry === undefined) continue;
      examined += 1;
      if (entry.type === 'link') {
        skipped += 1;
        linksSkipped += 1;
        continue;
      }
      if (hasNodeModulesSegment(entry.path)) {
        skipped += 1;
        nodeModulesSkipped += 1;
        continue;
      }
      if (entry.unpacked) {
        skipped += 1;
        unpackedSkipped += 1;
        continue;
      }
      if (!defaultTextLikeFile(entry.path)) {
        skipped += 1;
        nonTextSkipped += 1;
        continue;
      }
      if (entry.size > maxAsarEntryBytes) {
        skipped += 1;
        oversizeSkipped += 1;
        asarTruncated = true;
        continue;
      }
      if (bytes + entry.size > maxTotalBytes) {
        remainingAfterMaxTotalBytes = header.entries.length - index;
        skipped += remainingAfterMaxTotalBytes;
        asarTruncated = true;
        break;
      }
      let buffer: Buffer;
      try {
        buffer = await readAsarEntry(archivePath, header, entry, maxAsarEntryBytes);
      } catch (error) {
        if (error instanceof AsarFormatError) {
          skipped += 1;
          if (error.reason === 'entry-too-large') oversizeSkipped += 1;
          else outOfBoundsSkipped += 1;
          asarTruncated = true;
          continue;
        }
        const safeEntryPath = redactSecretsInText(boundText(entry.path, 120), {
          extendedAssignments: true,
        });
        throw new WardError({
          code: 'TOOL_EXECUTION_FAILED',
          message: redactSecretsInText(
            'Failed to read ASAR entry "' +
              safeEntryPath +
              '" from "' +
              safeArchiveName +
              '": ' +
              errorMessage(error),
            { extendedAssignments: true },
          ),
          hint: 'Check that the archive is readable and not truncated; pass --kind asar-archive for an Electron ASAR archive.',
          details: { archive: safeArchiveName, entry: safeEntryPath },
          cause: error,
        });
      }
      if (isBinaryBuffer(buffer)) {
        skipped += 1;
        binarySkipped += 1;
        continue;
      }
      scanned += 1;
      bytes += buffer.length;
      sources.push({
        label: archiveName + ':' + entry.path,
        entryPath: entry.path,
        content: buffer.toString('utf8'),
      });
    }
    if (nodeModulesSkipped > 0) {
      runLimitations.push(
        'Skipped ' +
          String(nodeModulesSkipped) +
          ' ASAR entry(ies) under node_modules; node_modules directories inside the archive are not descended into.',
      );
    }
    if (linksSkipped > 0) {
      runLimitations.push(
        'Skipped ' +
          String(linksSkipped) +
          ' ASAR link entry(ies); symbolic links are not followed.',
      );
    }
    if (unpackedSkipped > 0) {
      runLimitations.push(
        'Skipped ' +
          String(unpackedSkipped) +
          ' unpacked ASAR entry(ies); app.asar.unpacked content is outside the archive and is not scanned.',
      );
    }
    if (nonTextSkipped > 0) {
      runLimitations.push(
        'Skipped ' +
          String(nonTextSkipped) +
          ' ASAR entry(ies) excluded by the text-like file allowlist.',
      );
    }
    if (binarySkipped > 0) {
      runLimitations.push(
        'Skipped ' +
          String(binarySkipped) +
          ' binary ASAR entry(ies) (NUL byte in the first ' +
          String(BINARY_SNIFF_BYTES) +
          ' bytes).',
      );
    }
    if (oversizeSkipped > 0) {
      runLimitations.push(
        'Skipped ' +
          String(oversizeSkipped) +
          ' ASAR entry(ies) larger than maxAsarEntryBytes=' +
          String(maxAsarEntryBytes) +
          '; over-size entries are not partially read.',
      );
    }
    if (outOfBoundsSkipped > 0) {
      runLimitations.push(
        'Skipped ' +
          String(outOfBoundsSkipped) +
          ' ASAR entry(ies) whose data range is outside the archive bounds or could not be read completely.',
      );
    }
    if (remainingAfterCap > 0) {
      runLimitations.push(
        'Stopped scanning ASAR entries after maxAsarEntries=' +
          String(maxAsarEntries) +
          ' examined entry(ies); ' +
          String(remainingAfterCap) +
          ' remaining entry(ies) were not scanned.',
      );
    }
    if (remainingAfterMaxFiles > 0) {
      runLimitations.push(
        'Stopped scanning ASAR entries after maxFiles=' +
          String(maxFiles) +
          ' scanned entry(ies) limit; ' +
          String(remainingAfterMaxFiles) +
          ' remaining entry(ies) were not scanned.',
      );
    }
    if (remainingAfterMaxTotalBytes > 0) {
      runLimitations.push(
        'Stopped scanning ASAR entries after ' +
          String(bytes) +
          ' byte(s) (maxTotalBytes=' +
          String(maxTotalBytes) +
          ' limit); ' +
          String(remainingAfterMaxTotalBytes) +
          ' remaining entry(ies) were not scanned.',
      );
    }
    asarEntriesScanned = scanned;
    asarEntriesSkipped = skipped;
    filesScanned = scanned;
    filesSkipped = skipped;
    bytesRead = bytes;
    truncated = asarTruncated;
  } else {
    throw new WardError({
      code: 'TARGET_UNSUPPORTED',
      message: 'Unsupported electron target kind "' + targetKind + '"',
      hint: 'Use --kind electron-app for an unpacked Electron app directory or --kind asar-archive for an ASAR archive file.',
      details: { kind: targetKind },
    });
  }

  const analysis = analyzeSources(sources);
  if (analysis.truncated) truncated = true;
  for (const line of analysis.limitations) runLimitations.push(line);
  if (analysis.packageParseError !== null) {
    runLimitations.push(
      'package.json could not be parsed as a JSON object: ' + analysis.packageParseError,
    );
  }
  const engine = evaluateRules({
    toolName: TOOL_NAME,
    facts: analysis.facts,
    observations: analysis.observations,
    timestamp: context.timestamp,
    selection: rulesSelection,
  });
  const findings = [...analysis.observations, ...engine.conclusions];
  const counts = analysis.counts;
  const data: JsonObject = {
    targetKind,
    filesScanned,
    filesSkipped,
    bytesRead,
    truncated,
    asarEntriesScanned,
    asarEntriesSkipped,
    observations: {
      webPreferences: counts.webPreferences,
      csp: counts.csp,
      contextBridge: counts.contextBridge,
      navigation: counts.navigation,
      openExternal: counts.openExternal,
      certValidation: counts.certValidation,
      autoUpdate: counts.autoUpdate,
      secrets: counts.secrets,
    },
    rulePacks: engine.rulePacks.map((pack) => ({ id: pack.id, version: pack.version })),
    rulesEvaluated: engine.rulesEvaluated,
    rulesMatched: engine.rulesMatched,
  };
  const asarSummary =
    targetKind === 'asar-archive'
      ? String(asarEntriesScanned ?? 0) +
        ' ASAR entry(ies) scanned and ' +
        String(asarEntriesSkipped ?? 0) +
        ' skipped; '
      : '';
  const summary =
    'Electron audit (' +
    targetKind +
    ') finished: ' +
    asarSummary +
    String(filesScanned) +
    ' file(s) scanned, ' +
    String(filesSkipped) +
    ' skipped, ' +
    String(bytesRead) +
    ' byte(s) read, truncated=' +
    String(truncated) +
    '; observations: webPreferences ' +
    String(counts.webPreferences) +
    ', csp ' +
    String(counts.csp) +
    ', contextBridge ' +
    String(counts.contextBridge) +
    ', navigation ' +
    String(counts.navigation) +
    ', openExternal ' +
    String(counts.openExternal) +
    ', certValidation ' +
    String(counts.certValidation) +
    ', autoUpdate ' +
    String(counts.autoUpdate) +
    ', secrets ' +
    String(counts.secrets) +
    '; ' +
    String(analysis.observations.length) +
    ' observation(s) and ' +
    String(engine.conclusions.length) +
    ' conclusion(s).';
  return boundSnippetsInJsonValue(
    redactSecretsInJsonValue(
      { findings, limitations: runLimitations, summary, data },
      {
        extendedAssignments: true,
        preserveKeys: ['id', 'observationId', 'references'],
      },
    ),
    200,
  );
}
