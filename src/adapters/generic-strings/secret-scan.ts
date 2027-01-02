import { promises as fs } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { WardError } from '../../core/errors.js';
import type {
  Evidence,
  FindingDraft,
  JsonObject,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
} from '../../core/types.js';
import { evaluateRules } from '../../rules/engine.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type { RuleFact } from '../../rules/types.js';
import { readIntegerArg, readRulesSelectionArg } from '../shared/args.js';
import { redactSecretsInText, scanSecretsInText, type SecretMatch } from '../shared/secrets.js';
import { boundSnippetsInJsonValue, boundText } from '../shared/text.js';

const SECRET_SCAN_CHUNK_SIZE = 64 * 1024;
// Overlap of one full chunk gives each scan window two chunks (<= 128 KiB):
// any secret that starts in one chunk and completes in the next is seen whole,
// while memory stays bounded by the window size.
const SECRET_SCAN_OVERLAP_BYTES = 64 * 1024;
// Non-final windows only commit matches that end at least this many bytes
// before the window edge, so snippets and pattern lookarounds never see a
// value cut by the window boundary.
const SECRET_SCAN_SNIPPET_MARGIN = 512;
// Every window reads a little before its logical start so patterns with
// left-boundary lookbehind (`\b`, `(?<!...)`) see the same preceding byte as a
// full-file scan; matches starting before windowStart remain ignored.
const SECRET_SCAN_LEFT_CONTEXT_BYTES = 512;
// Continuation scans (offset after a maxBytes/limit cut) inspect up to one
// lookbehind window before offset so secrets crossing the previous cut are
// still found; matches ending at or before offset are suppressed so earlier
// matches are never repeated.
const SECRET_SCAN_CONTINUATION_LOOKBEHIND_BYTES = 64 * 1024;
// The final window of a range reads up to this many bytes past rangeEnd so
// canonical match spans that are complete at the cut (ending exactly at
// rangeEnd) are distinguished from matches that continue past the cut
// (unclosed assignments/PEM bodies or tokens extended by later bytes), which
// are deferred to the continuation scan.
const SECRET_SCAN_LOOKAHEAD_BYTES = 64 * 1024;
const BINARY_SNIFF_BYTES = 8192;
const SNIPPET_LIMIT = 200;
const TITLE_LIMIT = 200;
const SUMMARY_LIMIT = 300;
const MAX_SECRET_RESULTS = 1000;
const DEFAULT_MAX_RESULTS = 1000;
const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;
const MAX_RANGE_BYTES = 64 * 1024 * 1024;
const DEFAULT_MIN_LENGTH = 4;
const DEFAULT_OFFSET = 0;

export const secretScanTool: ToolDescriptor = {
  name: 'generic_secret_scan',
  description:
    'Scan any regular local file (text, JSON/YAML/INI/config, scripts, logs, binary printable strings or dumps) for credential-like secrets with masked, offset-and-line evidence, then append optional rule-backed conclusions from the generic-secrets rule pack. Use it for authorized local secret checks when you need classified patterns (private keys, cloud keys, tokens, generic secret assignments) without dumping raw values; use generic_strings_extract for raw printable strings and generic-string extraction. Read-only, local and offline; every match is an unverified observation backed by a redacted snippet, conclusions cite those observations, and raw secret values are never emitted. Rule selection follows the shared rules convention: omit or "default" runs the built-in rule packs (only generic-secrets matches generic.secret facts), "none" returns observations only, and a pack id/rule id/array selects specific rules.',
  returns:
    'findings[] are observation findings with kind "secret.match" (ids generic_secret_scan:<n>, 1-based) followed by optional rule-backed conclusion findings (ids generic_secret_scan:rule:<rule-id>[:<n>], findingType "conclusion", carrying rule { id, pack: "generic-secrets", version: "1.0.0" }, cwe, severity, confidence, remediation, verification, references to the observation id and copied masked evidence; conclusion data mirrors the masked observation data, omitting optional line/column/keyName when absent). Observations: data = { patternId, category, label, keyName? (generic assignments), maskedValue, offset (absolute byte offset), length (byte length), line/column (1-based, text files only), binary }; evidence[0] is kind "location" for text (source, offset, length, location { line, column }, masked bounded snippet <= 200 chars, note, extra { patternId, category, keyName? }) or kind "string" for binary/raw matches (source, offset, length, printable bounded snippet <= 200 chars, note, extra). output.data = { scannedBytes (bytes scanned inside the requested range), returned (masked observation matches), truncated, offset, maxResults, maxBytes, minLength, binary, rulePacks [{ id, version }], rulesEvaluated, rulesMatched }; output.summary = count of masked matches and conclusions. Rule conclusions are static heuristic claims: private-key/cloud-key/token rules map categories, generic-assignment skips short values masked as <redacted>, and all findings remain unverified. When output.data.truncated is true, run limitations explain whether maxBytes/limit range capping, maxResults capping or adjacent unterminated PEM header merging truncated the output and report the single effective continuation offset (when maxResults and a range cap both trigger, only the capped lastEmittedEnd offset is emitted and the range limitation carries no conflicting Use offset); a continuation scan looks back up to 64 KiB before offset so a secret crossing the previous cut is found once with its true absolute offset and full length, while complete matches ending at the cut are reported in the first scan and matches ending at or before offset are not repeated.',
  readOnly: true,
  limitations: [
    'Local read-only offline scan only: reads bytes from the target file, never connects to hosts, never writes files, never executes commands or target content and never modifies the target.',
    'Secret detection is deterministic static pattern matching only (shared curated patterns plus extended sensitive-key assignments with unquoted or quoted keys, including JSON "api_token": "..." and "password": "..." forms, API_TOKEN=..., aws_secret_key: ... and --password=...): brief or lowercase quoted literals under sensitive keys are detected while long benign identifier-like or same-key values (for example authentication or document.cookie words under a sensitive key) are skipped by the shared noise filter; matches are not validated or used, false positives and false negatives are possible, and findings remain unverified observations.',
    'Rule-backed conclusions are pure static rule-pack claims derived from masked observation facts (generic-secrets pack version 1.0.0): they are heuristic, never validate or use a secret, are unverified, and are controlled by the rules argument (omit/"default" runs all built-in packs, "none" returns observations only).',
    'Scans raw bytes decoded as latin1 (byte offset equals character offset); UTF-16LE/UTF-32, compressed, encrypted or custom-encoded content is not decoded, so only ASCII/UTF-8 byte sequences in plain files or printable binary runs are detected.',
    'Files are scanned in bounded 64 KiB chunks with 64 KiB overlap (a <= 128 KiB window, plus 512 bytes of left context per window) and continuation scans look back up to 64 KiB before offset; a single match or PEM block longer than the scan/lookbehind window may be missed or only partially matched, and output is marked truncated when adjacent unterminated PEM headers are merged.',
    'Truncated range scans (maxBytes/limit before EOF) read up to 64 KiB of lookahead past the cut: complete matches ending at the cut are reported normally, while matches that continue past the cut (unclosed assignments/PEM bodies or tokens extended by later bytes) are deferred to the continuation scan, which looks back up to 64 KiB before offset and reports the complete match once with its full span without repeating matches ending at or before offset; matches entirely before offset are not emitted. When maxResults is also reached, only one continuation offset is emitted and it is the maxResults offset (lastEmittedEnd) because unreturned matches remain inside the scanned range; the range limitation does not emit a conflicting offset. Continuation offsets always advance (to rangeEnd for range-only cuts or lastEmittedEnd for maxResults cuts), so repeated continuation calls make progress.',
    'Findings are capped at maxResults (default and maximum 1000); scanned bytes are capped by maxBytes (default 16777216, maximum 67108864) and optional offset/limit; capped or truncated output sets data.truncated true and adds a run limitation.',
    'All output is masked and bounded: raw secret values never appear in findings, evidence, data, limitations or errors; values of length >= 10 show first 4 characters + … (U+2026) + last 2 characters, values below 10 characters become <redacted>, private-key blocks collapse to the BEGIN header + <redacted>, and snippets (including quoted JSON keys and adjacent/brief/lowercase assignments, except placeholders/env references) are masked and passed through redactSecretsInText()/redactSecretsInJsonValue()/boundSnippetsInJsonValue() and bounded to <= 200 characters.',
  ],
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      offset: {
        type: 'integer',
        minimum: 0,
        default: DEFAULT_OFFSET,
        description:
          'Start byte offset in the file. Complete matches ending at the previous cut were already reported; continuation scans look back up to 64 KiB before offset so incomplete secrets crossing the boundary are found once with full length, and do not repeat matches ending at or before offset. When maxResults and a range cap both trigger, use the single capped continuation offset reported by limitations (not the range end).',
      },
      limit: {
        type: 'integer',
        minimum: 1,
        maximum: MAX_RANGE_BYTES,
        description:
          'Maximum number of bytes to scan starting at offset; omit to scan to the end of the file or maxBytes, whichever comes first.',
      },
      maxBytes: {
        type: 'integer',
        minimum: 1,
        maximum: MAX_RANGE_BYTES,
        default: DEFAULT_MAX_BYTES,
        description:
          'Maximum number of bytes read/scanned in this run from offset; scanning stops at the cap and reports truncated with a continuation offset.',
      },
      maxResults: {
        type: 'integer',
        minimum: 1,
        maximum: MAX_SECRET_RESULTS,
        default: DEFAULT_MAX_RESULTS,
        description: 'Maximum number of masked secret matches to return (hard cap 1000 per run).',
      },
      minLength: {
        type: 'integer',
        minimum: 1,
        maximum: 4096,
        default: DEFAULT_MIN_LENGTH,
        description:
          'Minimum matched span length in bytes/characters to report (default 4, matching generic_strings_extract).',
      },
      rules: {
        description:
          'Rule selection: omit or "default" runs all 5 built-in rule packs (124 rules; only generic-secrets matches generic.secret facts from this scan, so other packs evaluate with no matches); "none" returns observations only (rulesEvaluated=0, rulePacks=[]); a pack id (e.g. "generic-secrets"), a rule id (e.g. "generic-secrets.private-key"), or an array of pack/rule ids selects specific rules. Unknown ids fail with INVALID_ARGUMENT and list available ids in details.availablePacks/details.availableRules.',
        oneOf: [
          { type: 'string', minLength: 1 },
          {
            type: 'array',
            minItems: 1,
            maxItems: 50,
            items: { type: 'string', minLength: 1 },
          },
        ],
      },
    },
  },
};

type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

interface SecretScanArguments {
  offset: number;
  limit: number | undefined;
  maxBytes: number;
  maxResults: number;
  minLength: number;
}

function readSecretScanArguments(args: JsonObject): SecretScanArguments {
  const offset = readIntegerArg(args, 'offset', DEFAULT_OFFSET);
  const maxBytes = readIntegerArg(args, 'maxBytes', DEFAULT_MAX_BYTES);
  const maxResults = readIntegerArg(args, 'maxResults', DEFAULT_MAX_RESULTS);
  const minLength = readIntegerArg(args, 'minLength', DEFAULT_MIN_LENGTH);
  const limitArg = args['limit'];
  const limit = typeof limitArg === 'number' && Number.isInteger(limitArg) ? limitArg : undefined;
  if (offset < 0) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Invalid "offset" argument: expected a non-negative integer',
      hint: 'Use an integer byte offset >= 0.',
      details: { field: 'offset' },
    });
  }
  if (limit !== undefined && limit < 1) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Invalid "limit" argument: expected a positive integer',
      hint: 'Omit limit or pass an integer >= 1.',
      details: { field: 'limit' },
    });
  }
  if (maxBytes < 1) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Invalid "maxBytes" argument: expected a positive integer',
      hint: 'Pass an integer between 1 and 67108864.',
      details: { field: 'maxBytes' },
    });
  }
  if (maxResults < 1 || maxResults > MAX_SECRET_RESULTS) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: `Invalid "maxResults" argument: expected an integer between 1 and ${MAX_SECRET_RESULTS}`,
      hint: `Pass maxResults between 1 and ${MAX_SECRET_RESULTS} (secret findings are capped at ${MAX_SECRET_RESULTS} per run).`,
      details: { field: 'maxResults' },
    });
  }
  if (minLength < 1) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Invalid "minLength" argument: expected a positive integer',
      hint: 'Pass an integer >= 1.',
      details: { field: 'minLength' },
    });
  }
  return { offset, limit, maxBytes, maxResults, minLength };
}

function redactedPathLabel(rawPath: string): string {
  return redactSecretsInText(rawPath, { extendedAssignments: true });
}

function fileReadError(context: ToolContext, error: unknown, action: string): WardError {
  if (error instanceof WardError) return error;
  const label = redactedPathLabel(context.target.path);
  return new WardError({
    code: 'TARGET_REJECTED',
    message: `Target "${label}" could not be ${action} for secret scanning`,
    hint: 'Check the file permissions and try again.',
    details: { path: label },
    cause: error,
  });
}

async function readRange(handle: FileHandle, start: number, end: number): Promise<Buffer> {
  const length = Math.max(0, end - start);
  if (length === 0) return Buffer.alloc(0);
  const buffer = Buffer.allocUnsafe(length);
  let filled = 0;
  while (filled < length) {
    const { bytesRead } = await handle.read(buffer, filled, length - filled, start + filled);
    if (bytesRead <= 0) break;
    filled += bytesRead;
  }
  return buffer.subarray(0, filled);
}

async function detectBinary(handle: FileHandle, fileSize: number): Promise<boolean> {
  const sniffLength = Math.min(fileSize, BINARY_SNIFF_BYTES);
  if (sniffLength <= 0) return false;
  const sample = await readRange(handle, 0, sniffLength);
  return sample.includes(0);
}

interface LineColumnPosition {
  line: number;
  column: number;
}

/**
 * Streaming 1-based line/column tracker for a text file. Offsets arrive in
 * ascending order, so bytes are consumed once in bounded chunks and never
 * retained as a whole-file copy. Columns count bytes (latin1 characters).
 */
function createLineTracker(
  handle: FileHandle,
  fileSize: number,
): { positionAt: (targetOffset: number) => Promise<LineColumnPosition> } {
  let cursor = 0;
  let line = 1;
  let column = 1;
  let cacheStart = -1;
  let cache: Buffer = Buffer.alloc(0);

  const positionAt = async (targetOffset: number): Promise<LineColumnPosition> => {
    const target = Math.min(Math.max(0, targetOffset), fileSize);
    while (cursor < target) {
      const cacheEnd = cacheStart + cache.length;
      if (cacheStart === -1 || cursor < cacheStart || cursor >= cacheEnd) {
        cacheStart = cursor;
        const toRead = Math.min(SECRET_SCAN_CHUNK_SIZE, fileSize - cacheStart);
        cache = await readRange(handle, cacheStart, cacheStart + toRead);
        if (cache.length === 0) break;
      }
      const index = cursor - cacheStart;
      const available = cache.length - index;
      const step = Math.min(target - cursor, available);
      for (let i = 0; i < step; i += 1) {
        const byte = cache[index + i] ?? 0;
        if (byte === 10) {
          line += 1;
          column = 1;
        } else {
          column += 1;
        }
      }
      cursor += step;
    }
    return { line, column };
  };

  return { positionAt };
}

function sanitizeSnippetText(value: string): string {
  let output = '';
  for (const char of value) {
    const code = char.charCodeAt(0);
    const isControl =
      code <= 0x08 ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      code === 0x7f;
    output += isControl ? '.' : char;
  }
  return output;
}

function buildTextSnippet(windowText: string, offsetInWindow: number): string {
  let lineStart = Math.max(0, Math.min(offsetInWindow, windowText.length));
  while (lineStart > 0 && windowText.charCodeAt(lineStart - 1) !== 10) lineStart -= 1;
  let lineEnd = Math.max(0, Math.min(offsetInWindow, windowText.length));
  while (lineEnd < windowText.length && windowText.charCodeAt(lineEnd) !== 10) lineEnd += 1;
  const rawLine = windowText.slice(lineStart, lineEnd).replace(/\r$/, '').trim();
  const redacted = sanitizeSnippetText(redactSecretsInText(rawLine, { extendedAssignments: true }));
  if (redacted.length <= SNIPPET_LIMIT) return redacted;
  const relative = Math.max(0, Math.min(offsetInWindow - lineStart, redacted.length));
  const windowSize = SNIPPET_LIMIT - 6;
  const start = Math.max(
    0,
    Math.min(relative - Math.floor(windowSize / 2), redacted.length - windowSize),
  );
  const piece = redacted.slice(start, start + windowSize);
  return `${start > 0 ? '...' : ''}${piece}${start + windowSize < redacted.length ? '...' : ''}`;
}

function buildBinarySnippet(
  windowText: string,
  offsetInWindow: number,
  matchLength: number,
): string {
  const context = 90;
  const start = Math.max(0, offsetInWindow - context);
  const end = Math.min(windowText.length, offsetInWindow + matchLength + context);
  const rawPiece = windowText.slice(start, end).replace(/[^\u0020-\u007e\r\n]/g, '.');
  const redacted = sanitizeSnippetText(redactSecretsInText(rawPiece, { extendedAssignments: true }))
    .replace(/\s+/g, ' ')
    .trim();
  const prefix = start > 0 ? '...' : '';
  const suffix = end < windowText.length ? '...' : '';
  return boundText(prefix + redacted + suffix, SNIPPET_LIMIT);
}

interface SecretCandidate {
  patternId: string;
  category: string;
  label: string;
  keyName?: string;
  maskedValue: string;
  offset: number;
  length: number;
  snippet: string;
}

function compareCandidates(a: SecretCandidate, b: SecretCandidate): number {
  if (a.offset !== b.offset) return a.offset - b.offset;
  if (a.length !== b.length) return a.length - b.length;
  return a.patternId < b.patternId ? -1 : a.patternId > b.patternId ? 1 : 0;
}

function toCandidate(
  match: SecretMatch,
  absoluteOffset: number,
  windowText: string,
  windowStart: number,
  binary: boolean,
): SecretCandidate {
  const offsetInWindow = absoluteOffset - windowStart;
  const snippet = binary
    ? buildBinarySnippet(windowText, offsetInWindow, match.length)
    : buildTextSnippet(windowText, offsetInWindow);
  return {
    patternId: match.patternId,
    category: match.category,
    label: match.label,
    ...(match.keyName !== undefined ? { keyName: match.keyName } : {}),
    maskedValue: match.maskedValue,
    offset: absoluteOffset,
    length: match.length,
    snippet,
  };
}

function buildFinding(
  candidate: SecretCandidate,
  sourceLabel: string,
  binary: boolean,
  position: LineColumnPosition | null,
): FindingDraft {
  const offsetHex = candidate.offset.toString(16);
  const extra: JsonObject = {
    patternId: candidate.patternId,
    category: candidate.category,
  };
  if (candidate.keyName !== undefined) extra['keyName'] = candidate.keyName;
  if (binary) extra['binary'] = true;

  let evidence: Evidence;
  if (position !== null) {
    evidence = {
      kind: 'location',
      source: sourceLabel,
      offset: candidate.offset,
      length: candidate.length,
      location: { line: position.line, column: position.column },
      snippet: candidate.snippet,
      note: boundText(
        `${candidate.label} matched by static secret detector at byte offset 0x${offsetHex} (length ${candidate.length} bytes); the value is masked and was not validated.`,
        SNIPPET_LIMIT,
      ),
      extra,
    };
  } else {
    evidence = {
      kind: 'string',
      source: sourceLabel,
      offset: candidate.offset,
      length: candidate.length,
      snippet: candidate.snippet,
      note: boundText(
        `${candidate.label} matched in raw/binary bytes at byte offset 0x${offsetHex} (length ${candidate.length} bytes); the value is masked and was not validated.`,
        SNIPPET_LIMIT,
      ),
      extra,
    };
  }

  const data: JsonObject = {
    patternId: candidate.patternId,
    category: candidate.category,
    label: candidate.label,
    maskedValue: candidate.maskedValue,
    offset: candidate.offset,
    length: candidate.length,
    binary,
  };
  if (candidate.keyName !== undefined) data['keyName'] = candidate.keyName;
  if (position !== null) {
    data['line'] = position.line;
    data['column'] = position.column;
  }

  const locationText =
    position !== null
      ? `line ${position.line}, column ${position.column}`
      : `byte offset 0x${offsetHex}`;
  return {
    findingType: 'observation',
    kind: 'secret.match',
    title: boundText(`${candidate.label} detected at ${locationText}`, TITLE_LIMIT),
    summary: boundText(
      `Static pattern "${candidate.patternId}" matched a masked value (${candidate.maskedValue}) at byte offset 0x${offsetHex}; the secret was not validated or used.`,
      SUMMARY_LIMIT,
    ),
    data,
    evidence: [evidence],
    tags: ['secret', candidate.category, candidate.patternId],
    verification: {
      status: 'unverified',
      method: 'Static pattern match on raw file bytes; the value was not validated or used.',
    },
  };
}

/**
 * Recursively redact secrets in the scan output while preserving structural
 * identifiers (`id` and `references`): the tool name contains the word
 * "secret", so the extended assignment redactor would otherwise mistake
 * `generic_secret_scan:<n>` ids for `key:value` assignments and mask them.
 */
function sanitizeSecretScanValue(value: JsonValue): JsonValue {
  if (typeof value === 'string') {
    return redactSecretsInText(value, { extendedAssignments: true });
  }
  if (Array.isArray(value)) return value.map((entry) => sanitizeSecretScanValue(entry));
  if (typeof value === 'object' && value !== null) {
    const result: Record<string, JsonValue> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (key === 'id' || key === 'references') {
        result[key] = entry;
      } else {
        result[key] = sanitizeSecretScanValue(entry);
      }
    }
    return result;
  }
  return value;
}

function isInvalidLimitArgument(limit: number | undefined): boolean {
  return limit !== undefined && limit > MAX_RANGE_BYTES;
}

export async function executeSecretScan(context: ToolContext): Promise<ToolOutput> {
  const args = readSecretScanArguments(context.args);
  const selection = readRulesSelectionArg(context.args);
  const { offset, maxBytes, maxResults, minLength } = args;
  if (isInvalidLimitArgument(args.limit)) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: `Invalid "limit" argument: expected an integer between 1 and ${MAX_RANGE_BYTES}`,
      hint: `Pass limit between 1 and ${MAX_RANGE_BYTES}, or omit it.`,
      details: { field: 'limit' },
    });
  }
  const limit = args.limit;

  let handle: FileHandle;
  try {
    handle = await fs.open(context.target.path, 'r');
  } catch (error) {
    throw fileReadError(context, error, 'opened for reading');
  }

  try {
    let fileSize: number;
    try {
      const stats = await handle.stat();
      fileSize = stats.size;
    } catch (error) {
      throw fileReadError(context, error, 'inspected');
    }

    const rangeStart = Math.min(offset, fileSize);
    const maxBytesEnd = Math.min(fileSize, rangeStart + maxBytes);
    const limitEnd = limit !== undefined ? Math.min(fileSize, rangeStart + limit) : fileSize;
    const rangeEnd = Math.min(maxBytesEnd, limitEnd);
    const rangeLength = Math.max(0, rangeEnd - rangeStart);
    const cappedByRange = rangeEnd < fileSize;
    const scanStart = Math.max(0, rangeStart - SECRET_SCAN_CONTINUATION_LOOKBEHIND_BYTES);

    let binary: boolean;
    try {
      binary = await detectBinary(handle, fileSize);
    } catch (error) {
      throw fileReadError(context, error, 'read');
    }
    const lineTracker = binary ? null : createLineTracker(handle, fileSize);

    const pending = new Map<string, SecretCandidate>();
    const emitted: SecretCandidate[] = [];
    const seen = new Set<string>();
    const outputLimitations: string[] = [];
    let mergedPrivateKeyHeaders = false;
    let capped = false;
    let lastEmittedEnd = rangeStart;
    let scannedEnd = rangeStart;

    const flush = (cutoff: number, includeAll: boolean): boolean => {
      const batch = [...pending.values()]
        .filter((candidate) => includeAll || candidate.offset < cutoff)
        .sort(compareCandidates);
      if (batch.length === 0) return false;
      for (const candidate of batch) {
        pending.delete(`${candidate.patternId}:${String(candidate.offset)}`);
      }
      const remaining = maxResults - emitted.length;
      if (batch.length > remaining) {
        const selected = batch.slice(0, Math.max(0, remaining));
        for (const candidate of selected) {
          emitted.push(candidate);
          lastEmittedEnd = candidate.offset + candidate.length;
        }
        capped = true;
        return true;
      }
      for (const candidate of batch) {
        emitted.push(candidate);
        lastEmittedEnd = candidate.offset + candidate.length;
      }
      return false;
    };

    if (rangeLength > 0) {
      for (
        let chunkStart = scanStart;
        chunkStart < rangeEnd;
        chunkStart += SECRET_SCAN_CHUNK_SIZE
      ) {
        const chunkEnd = Math.min(rangeEnd, chunkStart + SECRET_SCAN_CHUNK_SIZE);
        const isFinal = chunkEnd >= rangeEnd;
        const windowStart = Math.max(scanStart, chunkStart - SECRET_SCAN_OVERLAP_BYTES);
        const contextStart = Math.max(0, windowStart - SECRET_SCAN_LEFT_CONTEXT_BYTES);
        // Final windows read bounded lookahead past rangeEnd to determine
        // whether a match ending at the cut is complete or continues beyond it.
        const readEnd = isFinal
          ? Math.min(fileSize, rangeEnd + SECRET_SCAN_LOOKAHEAD_BYTES)
          : chunkEnd;
        let windowText: string;
        try {
          windowText = (await readRange(handle, contextStart, readEnd)).toString('latin1');
        } catch (error) {
          throw fileReadError(context, error, 'read');
        }
        const actualWindowEnd = contextStart + windowText.length;
        const scan = scanSecretsInText(windowText, { extendedAssignments: true });
        if (scan.mergedPrivateKeyHeaders > 0) mergedPrivateKeyHeaders = true;

        for (const match of scan.matches) {
          if (match.length < minLength) continue;
          const absoluteOffset = contextStart + match.offset;
          const absoluteEnd = absoluteOffset + match.length;
          // Ignore matches starting in the left-context guard (they were
          // handled by an earlier window or belong before the scan range).
          if (absoluteOffset < windowStart) continue;
          if (absoluteOffset < scanStart || absoluteEnd > actualWindowEnd) continue;
          // Continuation lookbehind may find secrets that start before the
          // requested offset; only emit matches overlapping the requested
          // range (ending after offset) so earlier matches are not repeated.
          if (absoluteEnd <= rangeStart) continue;
          // Canonical spans observed with lookahead: a match whose end is at
          // or before rangeEnd is complete and belongs to this scan; a match
          // continuing past rangeEnd is incomplete for this cut and is
          // deferred to the continuation scan (which looks back up to 64 KiB
          // and reports the full span once).
          if (isFinal && absoluteEnd > rangeEnd) continue;
          if (!isFinal && absoluteEnd > actualWindowEnd - SECRET_SCAN_SNIPPET_MARGIN) continue;
          const key = `${match.patternId}:${String(absoluteOffset)}`;
          if (seen.has(key) || pending.has(key)) continue;
          seen.add(key);
          pending.set(key, toCandidate(match, absoluteOffset, windowText, contextStart, binary));
        }

        scannedEnd = Math.max(scannedEnd, Math.min(chunkEnd, rangeEnd));
        const cutoff = isFinal
          ? Number.POSITIVE_INFINITY
          : Math.max(scanStart, chunkEnd - SECRET_SCAN_OVERLAP_BYTES);
        const hitCap = flush(cutoff, isFinal);
        if (hitCap) break;
        if (isFinal) break;
      }
    }
    if (!capped) flush(Number.POSITIVE_INFINITY, true);

    const truncatedByRange = cappedByRange;
    const truncated = truncatedByRange || capped || mergedPrivateKeyHeaders;
    if (truncatedByRange) {
      const lastByte = rangeEnd > rangeStart ? rangeEnd - 1 : rangeStart;
      const continuationNote = `Complete matches ending at the cut are reported here; matches continuing past the cut are deferred to a continuation scan. Continuation scans look back up to ${SECRET_SCAN_CONTINUATION_LOOKBEHIND_BYTES} bytes before offset so crossing secrets are found once with their full span without repeating matches ending at or before offset.`;
      const rangeMessage =
        limit !== undefined && limitEnd <= maxBytesEnd
          ? `Scan stopped at limit=${limit} byte(s) from offset ${offset} (absolute byte offset 0x${lastByte.toString(16)}); remaining file bytes were not scanned.`
          : `Scan reached maxBytes=${maxBytes} at absolute byte offset 0x${lastByte.toString(16)}; remaining file bytes were not scanned.`;
      if (capped) {
        // Both caps fired: the maxResults continuation offset (lastEmittedEnd)
        // takes precedence because matches already scanned inside this range
        // were not returned yet; do not emit a second conflicting Use offset.
        outputLimitations.push(
          `${rangeMessage} The range was also truncated before EOF, but maxResults was reached first; follow only the maxResults continuation offset below (do not jump directly to the range end) so matches already scanned in this range are not skipped.`,
        );
      } else if (limit !== undefined && limitEnd <= maxBytesEnd) {
        outputLimitations.push(
          `${rangeMessage} Use offset=${rangeEnd} to continue or omit limit. ${continuationNote}`,
        );
      } else {
        outputLimitations.push(
          `${rangeMessage} Use offset=${rangeEnd} with a higher maxBytes to continue. ${continuationNote}`,
        );
      }
    }
    if (capped) {
      const lastScannedByte = lastEmittedEnd > 0 ? lastEmittedEnd - 1 : 0;
      const rangeSuffix = truncatedByRange
        ? ' The range cap remains in effect on subsequent scans.'
        : '';
      outputLimitations.push(
        `Secret findings were capped at maxResults=${maxResults}; additional secret matches may exist after byte offset 0x${lastScannedByte.toString(16)}. Use offset=${lastEmittedEnd} to continue (matches ending at or before offset are not repeated).${rangeSuffix}`,
      );
    }
    if (mergedPrivateKeyHeaders) {
      outputLimitations.push(
        'Adjacent unterminated private-key headers were merged into a single finding during secret scanning; repeated unclosed PEM headers are reported once and output is marked truncated.',
      );
    }

    const sourceLabel = redactedPathLabel(context.target.path);
    const observations: FindingDraft[] = [];
    const facts: RuleFact[] = [];
    for (let index = 0; index < emitted.length; index += 1) {
      const candidate = emitted[index]!;
      let position: LineColumnPosition | null = null;
      if (lineTracker !== null) {
        try {
          position = await lineTracker.positionAt(candidate.offset);
        } catch (error) {
          throw fileReadError(context, error, 'read');
        }
      }
      const observationId = `generic_secret_scan:${String(index + 1)}`;
      const observation = buildFinding(candidate, sourceLabel, binary, position);
      observation.id = observationId;
      observations.push(observation);
      facts.push({
        kind: FACT_KINDS.GENERIC_SECRET,
        observationId,
        data: observation.data as JsonObject,
      });
    }

    const engine = evaluateRules({
      toolName: 'generic_secret_scan',
      facts,
      observations,
      timestamp: context.timestamp,
      selection,
    });
    const findings = [...observations, ...engine.conclusions];
    const rulePacks = engine.rulePacks.map((pack) => ({ id: pack.id, version: pack.version }));
    const scannedBytes = Math.max(0, scannedEnd - rangeStart);
    const baseSummary = `${observations.length} masked secret match(es) found in ${scannedBytes} scanned byte(s)${binary ? ' (binary/raw bytes)' : ''}; ${engine.conclusions.length} conclusion(s).`;
    const summary = truncated ? `${baseSummary} Output truncated.` : baseSummary;
    const data: JsonObject = {
      scannedBytes,
      returned: observations.length,
      truncated,
      offset: rangeStart,
      maxResults,
      maxBytes,
      minLength,
      binary,
      rulePacks,
      rulesEvaluated: engine.rulesEvaluated,
      rulesMatched: engine.rulesMatched,
    };
    const output: ToolOutput = { findings, summary, data };
    if (outputLimitations.length > 0) output.limitations = outputLimitations;
    const sanitized = boundSnippetsInJsonValue(
      sanitizeSecretScanValue(output as unknown as JsonValue),
      SNIPPET_LIMIT,
    ) as unknown as ToolOutput;
    return sanitized;
  } finally {
    await handle.close();
  }
}
