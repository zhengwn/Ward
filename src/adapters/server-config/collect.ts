import type { Evidence, FindingDraft, JsonObject } from '../../core/types.js';
import type { FactKind } from '../../rules/facts.js';
import type { RuleFact } from '../../rules/types.js';
import { redactSecretsInJsonValue, redactSecretsInText } from '../shared/secrets.js';
import { boundSnippetsInJsonValue } from '../shared/text.js';
import {
  classifyServerConfigFormat,
  makeLocationEvidence,
  redactAndBoundText,
  redactLabel,
  redactSnippetLine,
} from './common.js';
import { analyzeFile as analyzeCompose, format as composeFormat } from './compose.js';
import { analyzeFile as analyzeDockerfile, format as dockerfileFormat } from './dockerfile.js';
import { analyzeFile as analyzeKubernetes, format as kubernetesFormat } from './kubernetes.js';
import { analyzeFile as analyzeNginx, format as nginxFormat } from './nginx.js';
import { analyzeFile as analyzeSshd, format as sshdFormat } from './sshd.js';
import { analyzeFile as analyzeSystemd, format as systemdFormat } from './systemd.js';
import { analyzeFile as analyzeTls, format as tlsFormat } from './tls.js';
import { SERVER_CONFIG_FORMATS } from './types.js';
import type {
  CollectServerConfigInput,
  CollectServerConfigResult,
  ServerConfigAnalyzerMap,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigFormat,
} from './types.js';

export type {
  CollectServerConfigFile,
  CollectServerConfigInput,
  CollectServerConfigResult,
} from './types.js';

/** Maximum observation findings emitted per server-config tool run. */
export const MAX_SERVER_CONFIG_OBSERVATIONS = 2000;

/** Default analyzers, one per format module. */
export const SERVER_CONFIG_ANALYZERS: ServerConfigAnalyzerMap = {
  nginx: { format: nginxFormat, analyzeFile: analyzeNginx },
  sshd: { format: sshdFormat, analyzeFile: analyzeSshd },
  systemd: { format: systemdFormat, analyzeFile: analyzeSystemd },
  dockerfile: { format: dockerfileFormat, analyzeFile: analyzeDockerfile },
  compose: { format: composeFormat, analyzeFile: analyzeCompose },
  kubernetes: { format: kubernetesFormat, analyzeFile: analyzeKubernetes },
  tls: { format: tlsFormat, analyzeFile: analyzeTls },
};

function emptyFormatRecord(): Record<ServerConfigFormat, number> {
  const record = {} as Record<ServerConfigFormat, number>;
  for (const format of SERVER_CONFIG_FORMATS) record[format] = 0;
  return record;
}

function isRecordObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function positiveInteger(value: number, fallback = 1): number {
  if (!Number.isFinite(value)) return fallback;
  const truncated = Math.trunc(value);
  return truncated >= 1 ? truncated : fallback;
}

function sanitizeFindingData(rawData: JsonObject, relativePath: string): JsonObject {
  const source: JsonObject = isRecordObject(rawData) ? rawData : {};
  const sanitized = boundSnippetsInJsonValue(redactSecretsInJsonValue(source), 200);
  if (typeof sanitized['file'] === 'string') {
    const redacted = redactLabel(sanitized['file']);
    sanitized['file'] =
      redacted.length > 0
        ? redacted
        : redactLabel(relativePath).length > 0
          ? redactLabel(relativePath)
          : 'configuration';
  }
  return sanitized;
}

function sanitizeEvidenceEntry(entry: Evidence, relativePath: string): Evidence {
  const copy: Evidence = { ...entry };
  const rawSource =
    typeof copy.source === 'string' && copy.source.length > 0 ? copy.source : relativePath;
  const source = redactLabel(rawSource);
  copy.source = source.length > 0 ? source : 'configuration';
  if (copy.snippet !== undefined) {
    if (typeof copy.snippet === 'string' && copy.snippet.length > 0) {
      copy.snippet = redactSnippetLine(copy.snippet, 200);
    } else {
      delete copy.snippet;
    }
  }
  if (copy.note !== undefined) {
    if (typeof copy.note === 'string' && copy.note.length > 0) {
      copy.note = redactAndBoundText(copy.note, 200);
    } else {
      delete copy.note;
    }
  }
  if (copy.extra !== undefined) {
    copy.extra = boundSnippetsInJsonValue(redactSecretsInJsonValue(copy.extra), 200) as JsonObject;
  }
  if (copy.location !== undefined) {
    copy.location = {
      line: positiveInteger(copy.location.line),
      column: positiveInteger(copy.location.column),
    };
  }
  return copy;
}

function sanitizeStringList(
  values: readonly string[] | undefined,
  maxLength: number,
): string[] | undefined {
  if (!Array.isArray(values)) return undefined;
  const result: string[] = [];
  for (const value of values) {
    if (typeof value !== 'string') continue;
    const trimmed = value.trim();
    if (trimmed.length === 0) continue;
    const sanitized = redactAndBoundText(trimmed, maxLength);
    if (sanitized.length > 0) result.push(sanitized);
  }
  return result.length > 0 ? result : undefined;
}

interface SanitizedFinding {
  factKind: FactKind;
  title: string;
  summary?: string;
  data: JsonObject;
  evidence: Evidence[];
  tags?: string[];
  limitations?: string[];
}

function sanitizeFinding(
  finding: ServerConfigFinding,
  factKind: FactKind,
  relativePath: string,
  content: string,
): SanitizedFinding {
  const rawTitle = typeof finding.title === 'string' ? finding.title.trim() : '';
  const title =
    rawTitle.length > 0 ? redactAndBoundText(rawTitle, 200) : 'Server-config observation';
  const rawSummary = typeof finding.summary === 'string' ? finding.summary.trim() : '';
  const summary = rawSummary.length > 0 ? redactAndBoundText(rawSummary, 300) : undefined;
  const data = sanitizeFindingData(finding.data, relativePath);
  const rawEvidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  let evidence = rawEvidence.map((entry) => sanitizeEvidenceEntry(entry, relativePath));
  if (evidence.length === 0) {
    evidence = [makeLocationEvidence(relativePath, content, 0, 'Server-config finding')];
  }
  evidence = boundSnippetsInJsonValue(evidence, 200);
  const tags = sanitizeStringList(finding.tags, 200);
  const limitations = sanitizeStringList(finding.limitations, 200);
  return { factKind, title, summary, data, evidence, tags, limitations };
}

function dedupeStrings(values: readonly string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    if (seen.has(value)) continue;
    seen.add(value);
    result.push(value);
  }
  return result;
}

/**
 * Collect server-config observations and typed facts from candidate files.
 * Deterministic and synchronous: files are processed in the given order;
 * observation ids are `<toolName>:obs:<format>-<n>` with a 1-based counter
 * per format. Unsupported files are skipped and counted; analyzer throws
 * become parseErrors plus a limitation; a global observation cap (default
 * 2000) marks the run truncated and adds one limitation.
 */
export function collectServerConfig(input: CollectServerConfigInput): CollectServerConfigResult {
  const analyzers = input.analyzers ?? SERVER_CONFIG_ANALYZERS;
  const toolName = input.toolName ?? 'server_config_audit';
  const requestedMax =
    typeof input.maxObservations === 'number' && Number.isFinite(input.maxObservations)
      ? input.maxObservations
      : MAX_SERVER_CONFIG_OBSERVATIONS;
  const maxObservations = Math.max(0, Math.trunc(requestedMax));
  const extraSkipped =
    typeof input.extraSkipped === 'number' && Number.isFinite(input.extraSkipped)
      ? Math.max(0, Math.trunc(input.extraSkipped))
      : 0;

  const observations: FindingDraft[] = [];
  const facts: RuleFact[] = [];
  const counts = emptyFormatRecord();
  const filesByFormat = emptyFormatRecord();
  const moduleLimitations: string[] = [];
  const candidatePaths = new Set(input.files.map((file) => file.relativePath));
  let filesScanned = 0;
  let bytesRead = 0;
  let parseErrors = 0;
  let unsupported = 0;
  let capHit = false;
  let analysisTruncated = false;
  let composeBaseDuplicate = false;

  for (const file of input.files) {
    const format = classifyServerConfigFormat(file.relativePath, file.content);
    if (format === null) {
      unsupported += 1;
      continue;
    }
    filesScanned += 1;
    filesByFormat[format] += 1;
    const sizeBytes =
      typeof file.sizeBytes === 'number' && Number.isFinite(file.sizeBytes)
        ? Math.max(0, file.sizeBytes)
        : Buffer.byteLength(file.content, 'utf8');
    bytesRead += sizeBytes;

    const analyzer = analyzers[format];
    let analysis: ServerConfigFileAnalysis;
    try {
      const analysisInput =
        input.referenceLoader === undefined
          ? { relativePath: file.relativePath, content: file.content, now: input.now }
          : {
              relativePath: file.relativePath,
              content: file.content,
              now: input.now,
              referenceLoader: input.referenceLoader,
            };
      analysis = analyzer.analyzeFile(analysisInput);
    } catch (error) {
      parseErrors += 1;
      const message = error instanceof Error ? error.message : String(error);
      const safeMessage = redactAndBoundText(message.replace(/\s+/g, ' ').trim(), 200);
      moduleLimitations.push(
        'Failed to analyze ' + redactLabel(file.relativePath) + ': ' + safeMessage,
      );
      continue;
    }
    if (analysis === null || typeof analysis !== 'object') {
      parseErrors += 1;
      moduleLimitations.push(
        'Failed to analyze ' +
          redactLabel(file.relativePath) +
          ': analyzer returned no analysis result.',
      );
      continue;
    }
    if (typeof analysis.parseErrors === 'number' && Number.isFinite(analysis.parseErrors)) {
      parseErrors += Math.max(0, Math.trunc(analysis.parseErrors));
    }
    if (Array.isArray(analysis.limitations)) {
      for (const limitation of analysis.limitations) {
        if (typeof limitation !== 'string') continue;
        if (limitation.trim().length === 0) continue;
        moduleLimitations.push(redactSecretsInText(limitation));
      }
    }
    if (analysis.truncated === true) analysisTruncated = true;

    const fallbackFactKind = ('server-config.' + format) as FactKind;
    const findings = Array.isArray(analysis.findings) ? analysis.findings : [];
    for (const finding of findings) {
      if (finding === null || typeof finding !== 'object') continue;
      if (observations.length >= maxObservations) {
        capHit = true;
        continue;
      }
      const factKind =
        typeof finding.factKind === 'string' && finding.factKind.length > 0
          ? finding.factKind
          : fallbackFactKind;
      if (format === 'compose') {
        // Findings inherited through a cross-file `extends` point data.file at
        // the base file. When that base file is also a candidate in the same
        // directory scan it is audited on its own, so the same base line is
        // reported twice under different services/finding ids.
        const rawReferenced = isRecordObject(finding.data) ? finding.data['file'] : undefined;
        if (
          typeof rawReferenced === 'string' &&
          rawReferenced !== file.relativePath &&
          candidatePaths.has(rawReferenced)
        ) {
          composeBaseDuplicate = true;
        }
      }
      const sanitized = sanitizeFinding(finding, factKind, file.relativePath, file.content);
      const nextIndex = counts[format] + 1;
      counts[format] = nextIndex;
      const observationId = toolName + ':obs:' + format + '-' + String(nextIndex);
      const draft: FindingDraft = {
        id: observationId,
        findingType: 'observation',
        kind: sanitized.factKind,
        title: sanitized.title,
        data: sanitized.data,
        evidence: sanitized.evidence,
      };
      if (sanitized.summary !== undefined) draft.summary = sanitized.summary;
      if (sanitized.tags !== undefined) draft.tags = sanitized.tags;
      if (sanitized.limitations !== undefined) draft.limitations = sanitized.limitations;
      observations.push(draft);
      facts.push({ kind: sanitized.factKind, observationId, data: sanitized.data });
    }
  }

  const limitations: string[] = [];
  for (const limitation of input.walkerLimitations ?? []) {
    if (typeof limitation !== 'string') continue;
    if (limitation.trim().length === 0) continue;
    if (unsupported > 0 && limitation.includes('(maxFiles limit)')) {
      // The walker's maxFiles cap counts candidate files it read before
      // classification; spell out recognized vs unrecognized so the message
      // agrees with data.filesScanned when unrecognized candidates were read.
      limitations.push(
        'Stopped scanning after ' +
          String(input.files.length) +
          ' candidate file(s) (maxFiles limit); ' +
          String(filesScanned) +
          ' recognized and analyzed, ' +
          String(unsupported) +
          ' unrecognized; remaining files were not scanned.',
      );
      continue;
    }
    limitations.push(redactSecretsInText(limitation));
  }
  for (const limitation of moduleLimitations) limitations.push(limitation);
  if (composeBaseDuplicate) {
    limitations.push(
      'Compose extends findings may be duplicated in directory targets: the referenced base Compose file is also audited as a standalone file, so inherited findings can appear once for the base service and again for each extending service (different finding ids/services); deduplicate by evidence source and line when counting.',
    );
  }
  if (unsupported > 0) {
    limitations.push(
      'Skipped ' +
        String(unsupported) +
        ' file(s) not recognized as a supported server-config format.',
    );
  }
  let truncated = input.baseTruncated === true || analysisTruncated;
  if (capHit) {
    truncated = true;
    limitations.push(
      'Observation limit (' +
        String(maxObservations) +
        ') reached; remaining findings were not recorded.',
    );
  }

  return {
    observations,
    facts,
    counts,
    filesByFormat,
    filesScanned,
    filesSkipped: extraSkipped + unsupported,
    bytesRead,
    parseErrors,
    limitations: dedupeStrings(limitations),
    truncated,
  };
}
