import { constants as fsConstants, promises as fs } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { WardError } from '../../core/errors.js';
import type {
  Evidence,
  FindingDraft,
  JsonObject,
  TargetAdapter,
  TargetInput,
  TargetValidation,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
} from '../../core/types.js';
import { redactSecretsInText } from '../shared/secrets.js';
import { executeSecretScan, secretScanTool } from './secret-scan.js';

const ADAPTER_ID = 'generic-strings';
const TOOL_NAME = 'generic_strings_extract';
const SECRET_SCAN_TOOL_NAME = 'generic_secret_scan';
const TARGET_KIND = 'generic-file';
const CHUNK_SIZE = 64 * 1024;
const TITLE_VALUE_LIMIT = 60;
const SNIPPET_LIMIT = 200;
const DEFAULT_MIN_LENGTH = 4;
const DEFAULT_OFFSET = 0;
const DEFAULT_MAX_RESULTS = 500;

type Encoding = 'ascii' | 'utf16le';

const extractTool: ToolDescriptor = {
  name: TOOL_NAME,
  description:
    'Extract printable ASCII runs (0x20-0x7E) or UTF-16LE ASCII runs (printable char followed by 0x00) from any regular file with byte-offset evidence. Use it to triage unknown files and locate embedded flags, URLs, file paths, error messages, format markers or credential-like strings. Each matching string becomes one observation finding.',
  returns:
    'findings[].data = { value: string, offset: number (absolute byte offset), length: number (run length in bytes), encoding: "ascii" | "utf16le" }; findings[].evidence[0] = { kind: "string", source, offset, length, snippet (first 200 chars), note }. output.data = { scannedBytes (bytes scanned inside the requested range offset..offset+limit, NOT an absolute file position), returned, truncated, encoding, minLength }; output.summary = count of returned strings. When output.data.truncated is true, the truncation limitation reports the absolute byte offset after which more matches may exist: continue with offset = that absolute byte offset + 1, or narrow with pattern/maxResults.',
  readOnly: true,
  limitations: [
    'Reads raw bytes only; strings produced by compression, encryption or custom encodings are not decoded.',
    'Only ASCII printable runs (0x20-0x7E) and UTF-16LE ASCII runs are recognized; UTF-8 multibyte text and other encodings are not decoded into Unicode.',
    'No semantic, cross-reference or disassembly analysis is performed; findings are raw string matches only.',
  ],
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      minLength: {
        type: 'integer',
        minimum: 1,
        maximum: 4096,
        default: 4,
        description: 'Minimum run length in characters (bytes for ascii, code units for utf16le).',
      },
      encoding: {
        type: 'string',
        enum: ['ascii', 'utf16le'],
        default: 'ascii',
        description: 'Byte encoding scanned for printable runs.',
      },
      offset: {
        type: 'integer',
        minimum: 0,
        default: 0,
        description: 'Start byte offset in the file.',
      },
      limit: {
        type: 'integer',
        minimum: 1,
        maximum: 67108864,
        description:
          'Maximum number of bytes to scan starting at offset; omit to scan to the end of the file.',
      },
      maxResults: {
        type: 'integer',
        minimum: 1,
        maximum: 10000,
        default: 500,
        description: 'Maximum number of matching strings to return.',
      },
      pattern: {
        type: 'string',
        description:
          'Optional JavaScript regular expression (no flags); only matching strings are returned.',
      },
    },
  },
};

interface ScanMatch {
  value: string;
  /** Absolute byte offset of the run start in the file. */
  offset: number;
  /** Run length in bytes (ascii run bytes, UTF-16LE 2 * code units). */
  length: number;
}

interface ScanOutcome {
  matches: ScanMatch[];
  scannedBytes: number;
  truncated: boolean;
}

function readIntegerArg(args: JsonObject, key: string, fallback: number): number {
  const value = args[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function truncateText(value: string, maxLength: number): string {
  return value.length > maxLength ? `${value.slice(0, maxLength)}...` : value;
}

/**
 * Scan [rangeStart, rangeEnd) for maximal runs of printable ASCII bytes
 * (0x20-0x7E). Run state is carried across chunk reads, so runs are never
 * split at chunk boundaries.
 */
async function scanAscii(
  handle: FileHandle,
  rangeStart: number,
  rangeEnd: number,
  minLength: number,
  pattern: RegExp | undefined,
  maxResults: number,
): Promise<ScanOutcome> {
  const matches: ScanMatch[] = [];
  const totalBytes = rangeEnd - rangeStart;
  let scannedBytes = 0;
  let position = rangeStart;
  let stopped = false;
  let runStart = -1;
  let runLength = 0;
  let runPieces: string[] = [];
  const buffer = Buffer.allocUnsafe(CHUNK_SIZE);

  const flushRun = (): boolean => {
    if (runStart < 0) return false;
    const value = runPieces.join('');
    const match: ScanMatch = { value, offset: runStart, length: runLength };
    runStart = -1;
    runLength = 0;
    runPieces = [];
    if (match.length >= minLength && (pattern === undefined || pattern.test(value))) {
      matches.push(match);
      if (matches.length >= maxResults) return true;
    }
    return false;
  };

  while (position < rangeEnd && !stopped) {
    const toRead = Math.min(CHUNK_SIZE, rangeEnd - position);
    const { bytesRead } = await handle.read(buffer, 0, toRead, position);
    if (bytesRead <= 0) break;
    let i = 0;
    while (i < bytesRead) {
      const byte = buffer[i] ?? 0;
      if (byte >= 0x20 && byte <= 0x7e) {
        if (runStart < 0) {
          runStart = position + i;
          runLength = 0;
          runPieces = [];
        }
        let j = i + 1;
        while (j < bytesRead) {
          const next = buffer[j] ?? 0;
          if (next < 0x20 || next > 0x7e) break;
          j++;
        }
        runPieces.push(buffer.toString('latin1', i, j));
        runLength += j - i;
        i = j;
      } else {
        if (runStart >= 0 && flushRun()) {
          scannedBytes = position - rangeStart + i;
          stopped = true;
          break;
        }
        i++;
      }
    }
    if (stopped) break;
    // A short read is not EOF: keep reading until bytesRead <= 0 or the
    // range end is reached, so truncated reads (FUSE/NFS) never cut a scan short.
    position += bytesRead;
  }

  if (!stopped) {
    if (runStart >= 0) flushRun();
    scannedBytes = Math.max(0, position - rangeStart);
  }

  return { matches, scannedBytes, truncated: stopped && scannedBytes < totalBytes };
}

/**
 * Scan [rangeStart, rangeEnd) for UTF-16LE ASCII runs: consecutive 2-byte
 * code units (aligned to file-absolute even offsets) where byte0 is 0x20-0x7E
 * and byte1 is 0x00. Lengths are counted in code units.
 */
async function scanUtf16le(
  handle: FileHandle,
  rangeStart: number,
  rangeEnd: number,
  minLength: number,
  pattern: RegExp | undefined,
  maxResults: number,
): Promise<ScanOutcome> {
  const matches: ScanMatch[] = [];
  const totalBytes = rangeEnd - rangeStart;
  const pairedBytes = totalBytes - (totalBytes % 2);
  const scanEnd = rangeStart + pairedBytes;
  let scannedBytes = 0;
  let position = rangeStart;
  let stopped = false;
  let runStart = -1;
  let runUnits = 0;
  let runPieces: string[] = [];
  // One extra byte lets an unpaired trailing byte from an odd-sized read be
  // carried into the next read so pairs stay aligned to file-absolute offsets.
  const buffer = Buffer.allocUnsafe(CHUNK_SIZE + 1);
  let pendingByte: number | null = null;

  const flushRun = (): boolean => {
    if (runStart < 0) return false;
    const value = runPieces.join('');
    const units = runUnits;
    const match: ScanMatch = { value, offset: runStart, length: units * 2 };
    runStart = -1;
    runUnits = 0;
    runPieces = [];
    if (units >= minLength && (pattern === undefined || pattern.test(value))) {
      matches.push(match);
      if (matches.length >= maxResults) return true;
    }
    return false;
  };

  while (position < scanEnd && !stopped) {
    const toRead = Math.min(CHUNK_SIZE, scanEnd - position);
    const readResult: { bytesRead: number } = await handle.read(
      buffer,
      pendingByte === null ? 0 : 1,
      toRead,
      position,
    );
    const bytesRead = readResult.bytesRead;
    if (bytesRead <= 0) break;
    let start = 0;
    if (pendingByte !== null) {
      buffer[0] = pendingByte;
      pendingByte = null;
      start = 1;
    }
    const total = start + bytesRead;
    const chunkStart = position - start;
    let i = 0;
    while (i + 1 < total) {
      const byte0 = buffer[i] ?? 0;
      const byte1 = buffer[i + 1] ?? 0;
      if (byte0 >= 0x20 && byte0 <= 0x7e && byte1 === 0x00) {
        if (runStart < 0) {
          runStart = chunkStart + i;
          runUnits = 0;
          runPieces = [];
        }
        let j = i + 2;
        while (j + 1 < total) {
          const next0 = buffer[j] ?? 0;
          const next1 = buffer[j + 1] ?? 0;
          if (!(next0 >= 0x20 && next0 <= 0x7e && next1 === 0x00)) break;
          j += 2;
        }
        runPieces.push(buffer.toString('utf16le', i, j));
        runUnits += (j - i) / 2;
        i = j;
      } else {
        if (runStart >= 0 && flushRun()) {
          scannedBytes = chunkStart - rangeStart + i;
          stopped = true;
          break;
        }
        i += 2;
      }
    }
    if (stopped) break;
    if (total % 2 !== 0) pendingByte = buffer[total - 1] ?? 0;
    // A short read is not EOF: keep reading until bytesRead <= 0 or the
    // range end is reached, carrying any unpaired trailing byte.
    position += bytesRead;
  }

  if (!stopped) {
    if (runStart >= 0) flushRun();
    scannedBytes = position >= scanEnd ? totalBytes : Math.max(0, position - rangeStart);
  }

  return { matches, scannedBytes, truncated: stopped && scannedBytes < totalBytes };
}

function buildFinding(match: ScanMatch, encoding: Encoding, targetPath: string): FindingDraft {
  const display = truncateText(match.value, TITLE_VALUE_LIMIT);
  const snippetTruncated = match.value.length > SNIPPET_LIMIT;
  const snippet = snippetTruncated ? `${match.value.slice(0, SNIPPET_LIMIT)}...` : match.value;
  const baseNote = `Printable ${encoding} string at byte offset 0x${match.offset.toString(16)} (length ${match.length} bytes).`;
  const note = snippetTruncated
    ? `${baseNote} Snippet truncated to ${SNIPPET_LIMIT} characters.`
    : baseNote;
  const evidence: Evidence = {
    kind: 'string',
    source: targetPath,
    offset: match.offset,
    length: match.length,
    snippet,
    note,
  };
  return {
    kind: 'string.match',
    title: `String "${display}" at offset 0x${match.offset.toString(16)}`,
    data: { value: match.value, offset: match.offset, length: match.length, encoding },
    evidence: [evidence],
  };
}

async function executeExtract(context: ToolContext): Promise<ToolOutput> {
  const args = context.args;
  const minLength = readIntegerArg(args, 'minLength', DEFAULT_MIN_LENGTH);
  const offset = readIntegerArg(args, 'offset', DEFAULT_OFFSET);
  const maxResults = readIntegerArg(args, 'maxResults', DEFAULT_MAX_RESULTS);
  const encodingArg = args['encoding'];
  const encoding: Encoding = encodingArg === 'utf16le' ? 'utf16le' : 'ascii';
  const limitArg = args['limit'];
  const limit = typeof limitArg === 'number' && Number.isFinite(limitArg) ? limitArg : undefined;

  let pattern: RegExp | undefined;
  const patternArg = args['pattern'];
  if (patternArg !== undefined) {
    if (typeof patternArg !== 'string') {
      throw new WardError({
        code: 'INVALID_ARGUMENT',
        message: `Invalid "pattern" argument: expected a string`,
        hint: 'Provide a valid JavaScript regular expression, e.g. "flag\\{[^}]+\\}".',
        details: { pattern: String(patternArg) },
      });
    }
    try {
      pattern = new RegExp(patternArg);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new WardError({
        code: 'INVALID_ARGUMENT',
        message: `Invalid "pattern" argument: ${reason}`,
        hint: 'Provide a valid JavaScript regular expression, e.g. "flag\\{[^}]+\\}".',
        details: { pattern: patternArg },
      });
    }
  }

  if (encoding === 'utf16le' && offset % 2 !== 0) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: '"offset" must be even when encoding is "utf16le"',
      hint: 'Use an even byte offset such as 0, 2 or 4 when encoding is "utf16le".',
      details: { offset },
    });
  }

  let handle: FileHandle;
  try {
    handle = await fs.open(context.target.path, 'r');
  } catch (error) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Target "${context.target.path}" could not be opened for reading`,
      hint: 'Check the file permissions and try again.',
      details: { path: context.target.path },
      cause: error,
    });
  }

  let outcome: ScanOutcome;
  let rangeStart: number;
  try {
    const stats = await handle.stat();
    const fileSize = stats.size;
    rangeStart = Math.min(offset, fileSize);
    const rangeEnd = limit !== undefined ? Math.min(fileSize, rangeStart + limit) : fileSize;
    outcome =
      encoding === 'utf16le'
        ? await scanUtf16le(handle, rangeStart, rangeEnd, minLength, pattern, maxResults)
        : await scanAscii(handle, rangeStart, rangeEnd, minLength, pattern, maxResults);
  } finally {
    await handle.close();
  }

  const findings = outcome.matches.map((match) =>
    buildFinding(match, encoding, context.target.path),
  );
  const returned = findings.length;
  const baseSummary = `${returned} string(s) extracted from ${outcome.scannedBytes} scanned byte(s) (encoding: ${encoding}).`;
  const summary = outcome.truncated ? `${baseSummary} Output truncated.` : baseSummary;
  const outputLimitations: string[] = [];
  if (outcome.truncated) {
    // scannedBytes is relative to the requested range; report an absolute file offset.
    const lastScannedByte = rangeStart + Math.max(0, outcome.scannedBytes - 1);
    outputLimitations.push(
      `Output truncated at maxResults=${maxResults}; additional matching strings may exist after byte offset 0x${lastScannedByte.toString(16)}.`,
    );
  }
  const data: JsonObject = {
    scannedBytes: outcome.scannedBytes,
    returned,
    truncated: outcome.truncated,
    encoding,
    minLength,
  };
  const output: ToolOutput = { findings, summary, data };
  if (outputLimitations.length > 0) output.limitations = outputLimitations;
  return output;
}

export const genericStringsAdapter: TargetAdapter = {
  id: ADAPTER_ID,
  supportsFileRanges: true,
  name: 'Generic Strings',
  description:
    'Extracts printable strings and scans for masked secrets from any regular file by scanning raw bytes, attaching byte-offset evidence to every match.',
  targetKinds: [
    {
      id: TARGET_KIND,
      label: 'Generic file',
      description: 'Any regular file scanned as a raw byte stream for printable strings.',
    },
  ],
  externalTools: [],
  tools: [extractTool, secretScanTool],
  detect: () => 0.1,
  async validateTarget(input: TargetInput): Promise<TargetValidation> {
    try {
      await fs.access(input.path, fsConstants.R_OK);
      return { ok: true };
    } catch {
      const rawLabel = redactSecretsInText(input.raw, { extendedAssignments: true });
      const pathLabel = redactSecretsInText(input.path, { extendedAssignments: true });
      return {
        ok: false,
        error: new WardError({
          code: 'TARGET_REJECTED',
          message: `Target "${rawLabel}" is not readable`,
          hint: 'Check the file permissions and try again.',
          details: { path: pathLabel },
        }),
      };
    }
  },
  async execute(tool: string, context: ToolContext): Promise<ToolOutput> {
    if (tool === TOOL_NAME) return executeExtract(context);
    if (tool === SECRET_SCAN_TOOL_NAME) return executeSecretScan(context);
    throw new WardError({
      code: 'TOOL_NOT_FOUND',
      message: `Adapter "${ADAPTER_ID}" does not provide tool "${tool}"`,
      hint: `Available tools for this adapter: ${SECRET_SCAN_TOOL_NAME}, ${TOOL_NAME}.`,
      details: { tool, adapter: ADAPTER_ID },
    });
  },
};
