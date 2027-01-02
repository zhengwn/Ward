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
import { findSecretsInText, maskSecret, redactSecretsInText } from '../shared/secrets.js';
import { boundSnippetsInJsonValue, boundText } from '../shared/text.js';
import { executeSecretScan, secretScanTool } from './secret-scan.js';

const ADAPTER_ID = 'generic-strings';
const TOOL_NAME = 'generic_strings_extract';
const SECRET_SCAN_TOOL_NAME = 'generic_secret_scan';
const TARGET_KIND = 'generic-file';
const CHUNK_SIZE = 64 * 1024;
const PEM_LOOKBACK_BYTES = 64 * 1024;
const PEM_MARKER_LOOKAHEAD_CHARS = 256;
const TITLE_VALUE_LIMIT = 60;
const SNIPPET_LIMIT = 200;
const DEFAULT_MIN_LENGTH = 4;
const DEFAULT_OFFSET = 0;
const DEFAULT_MAX_RESULTS = 500;

type Encoding = 'ascii' | 'utf16le';

const extractTool: ToolDescriptor = {
  name: TOOL_NAME,
  description:
    'Extract printable ASCII runs (0x20-0x7E) or UTF-16LE ASCII runs (printable char followed by 0x00) from any regular file with byte-offset evidence. Use it to triage unknown files and locate embedded flags, URLs, file paths, error messages, format markers or credential-like strings. Each matching string becomes one observation finding; extracted strings are secret-aware masked before output so raw secrets never appear in results. For classified secret scanning with masked offset/line evidence use generic_secret_scan.',
  returns:
    'findings[].data = { value: string (secret-aware masked; matched secrets are replaced with the shared mask forms such as first 4 characters + … + last 2 characters or <redacted>), offset: number (absolute byte offset), length: number (raw run length in bytes, unchanged by masking), encoding: "ascii" | "utf16le", redacted?: true (present when the string was masked), secretPatternIds?: string[] (distinct shared pattern ids that matched, bounded; empty when only URL credentials or redaction-only benign sensitive-key assignments were masked) }; findings[].evidence[0] = { kind: "string", source (secret-redacted label), offset, length, snippet (secret-aware masked, bounded to <= 200 chars), note }. output.data = { scannedBytes (bytes scanned inside the requested range offset..offset+limit, NOT an absolute file position), returned, truncated, encoding, minLength }; output.summary = count of returned strings. Strings with no secret or sensitive-key match under the redaction policy are returned unchanged. There is no argument or environment switch to return raw secrets: offset and length still locate the original bytes for independent inspection. When output.data.truncated is true, the truncation limitation reports the absolute byte offset after which more matches may exist: continue with offset = that absolute byte offset + 1, or narrow with pattern/maxResults.',
  readOnly: true,
  limitations: [
    'Reads raw bytes only; strings produced by compression, encryption or custom encodings are not decoded.',
    'Only ASCII printable runs (0x20-0x7E) and UTF-16LE ASCII runs are recognized; UTF-8 multibyte text and other encodings are not decoded into Unicode.',
    'No semantic, cross-reference or disassembly analysis is performed; findings are raw string matches only.',
    'Extracted strings are secret-aware masked before output with the shared detectors and redactors (curated secret patterns, sensitive-key assignments including extendedAssignments, URL userinfo/query credentials and private-key blocks), plus an adapter-local supplementary pass for escaped-quote/escaped-key and nested JSON assignment forms and unterminated escaped values: raw secret values never appear in findings, evidence, titles, snippets or errors, and no CLI/MCP argument or environment variable returns raw secrets. Redaction is conservative (matching shared redaction mode): every non-placeholder value under a sensitive key is masked, including benign long identifier-like/same-key literals that detection-level noise filtering skips for generic_secret_scan, so data.redacted is true for masked strings with data.secretPatternIds listing the distinct matched shared pattern ids (bounded; empty when only URL credentials or redaction-only benign assignments were masked); offset and length still refer to the original raw bytes. Masked values collapse to first 4 characters + … (U+2026) + last 2 characters (length >= 10) or <redacted>, private-key blocks to their BEGIN header + <redacted>, snippets are masked then bounded to <= 200 characters, and source/title/error labels are redacted. Private-key body/END lines are masked while a BEGIN header is within the scanned range or a bounded 64 KiB lookback before a positive offset (including UTF-16LE); a BEGIN header farther than the lookback, secrets split across non-printable separators, or secrets hidden in non-ASCII encodings are not detected, and detection is deterministic static pattern matching with possible false positives/negatives (no secret is ever validated or used).',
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
  /**
   * True when the run starts inside a private-key block whose BEGIN header was
   * seen in an earlier run; such runs (base64 body / END lines) are masked whole.
   */
  privateKeyBlock: boolean;
}

interface ScanOutcome {
  matches: ScanMatch[];
  scannedBytes: number;
  truncated: boolean;
}

interface PrivateKeyState {
  inside: boolean;
}

const PRIVATE_KEY_MARKER_REGEX =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

/**
 * Advance the cross-run private-key block state over a printable run. Runs are
 * separated by non-printable bytes (newlines), so a PEM block in a file is split
 * into separate header/body/END runs; tracking the markers keeps body and END
 * runs masked (as <redacted>) until the matching END header is seen.
 */
function advancePrivateKeyState(value: string, state: PrivateKeyState): void {
  const regex = new RegExp(PRIVATE_KEY_MARKER_REGEX.source, 'g');
  let found: RegExpExecArray | null;
  while ((found = regex.exec(value)) !== null) {
    state.inside = found[0].startsWith('-----BEGIN ');
  }
}

interface RedactedString {
  value: string;
  redacted: boolean;
  patternIds: string[];
}

interface ParsedAssignmentValue {
  valueStart: number;
  valueEnd: number;
  rawValue: string;
  quoteOpen: string;
  quoteClose: string;
  kind: 'quoted' | 'escaped' | 'unquoted';
}

interface LocalMaskSpan {
  start: number;
  end: number;
  replacement: string;
  /** True when the span must be hidden from the shared redactor before it runs (escaped quotes). */
  escaped: boolean;
}

// Keys may be bare, normally quoted, or quoted behind any number of
// backslashes (single/double/triple JSON-in-string escaping). The opening and
// closing quote must carry the same backslash run (backreference).
const LOCAL_ASSIGNMENT_KEY_REGEX =
  /(?<![A-Za-z0-9_.\\])(?:(\\*)"([A-Za-z_][A-Za-z0-9_.-]*)\1"|(\\*)'([A-Za-z_][A-Za-z0-9_.-]*)\3'|([A-Za-z_][A-Za-z0-9_.-]*))([ \t]*[:=][ \t]*)/g;
const UNQUOTED_VALUE_STOP = /[\s"'`,;&|<>]/;

function isUnquotedValueChar(char: string): boolean {
  return char.length > 0 && !UNQUOTED_VALUE_STOP.test(char);
}

function countPrecedingBackslashes(raw: string, index: number, lowerBound: number): number {
  let count = 0;
  let back = index - 1;
  while (back >= lowerBound && raw.charAt(back) === '\\') {
    count += 1;
    back -= 1;
  }
  return count;
}

/**
 * Parse an assignment value starting at `start`. Quoted values may be wrapped
 * behind N backslashes (any escaping layer); the closing delimiter is a quote
 * preceded by exactly the same N backslashes, so quotes embedded inside the
 * value (escaped with more backslashes) never terminate it early.
 */
function parseAssignmentValue(raw: string, start: number): ParsedAssignmentValue | null {
  if (start >= raw.length) return null;
  let backslashes = 0;
  while (start + backslashes < raw.length && raw.charAt(start + backslashes) === '\\') {
    backslashes += 1;
  }
  const quoteIndex = start + backslashes;
  const quoteChar = raw.charAt(quoteIndex);
  if (quoteChar === '"' || quoteChar === "'" || quoteChar === '`') {
    const opener = raw.slice(start, quoteIndex + 1);
    const searchFrom = quoteIndex + 1;
    let close = -1;
    let index = searchFrom;
    while (index < raw.length) {
      if (raw.charAt(index) === quoteChar) {
        const preceding = countPrecedingBackslashes(raw, index, searchFrom);
        if (preceding === backslashes) {
          close = index;
          break;
        }
      }
      index += 1;
    }
    if (close < 0) {
      if (backslashes === 0) return null;
      // Unterminated escaped-quote value (e.g. `password = \"secret` or a
      // multi-backslash equivalent): mask the rest so the raw value cannot leak.
      return {
        kind: 'escaped',
        valueStart: start,
        valueEnd: raw.length,
        rawValue: raw.slice(searchFrom),
        quoteOpen: opener,
        quoteClose: '',
      };
    }
    const closingStart = close - backslashes;
    const quoteClose = raw.slice(closingStart, close + 1);
    return {
      kind: backslashes === 0 ? 'quoted' : 'escaped',
      valueStart: start,
      valueEnd: close + 1,
      rawValue: raw.slice(searchFrom, closingStart),
      quoteOpen: opener,
      quoteClose,
    };
  }
  let end = start;
  while (end < raw.length && isUnquotedValueChar(raw.charAt(end))) end += 1;
  if (end === start) return null;
  return {
    kind: 'unquoted',
    valueStart: start,
    valueEnd: end,
    rawValue: raw.slice(start, end),
    quoteOpen: '',
    quoteClose: '',
  };
}

/**
 * Test whether a key is sensitive using the shared extended-assignment
 * classifier (a sensitive key masks the probe value, a benign key leaves it).
 */
function isSensitiveAssignmentKey(key: string, cache: Map<string, boolean>): boolean {
  const cached = cache.get(key);
  if (cached !== undefined) return cached;
  const probe = `${key} = "x"`;
  const sensitive = redactSecretsInText(probe, { extendedAssignments: true }) !== probe;
  cache.set(key, sensitive);
  return sensitive;
}

/**
 * Supplementary masking pass for assignment forms the shared single-pass
 * extended-assignment regex skips or mangles:
 * - values encoded with escaped quotes inside JSON-in-text (e.g. `\"secret\"`)
 *   are masked while keeping the escaped-quote form;
 * - sensitive assignments nested inside a non-sensitive unquoted/quoted value
 *   (e.g. `Environment=API_TOKEN=...` or `data: "API_TOKEN=..."`) are masked.
 * Standard top-level assignments stay with the shared redactor so URL query
 * handling and other shared semantics are unchanged.
 */
function collectLocalMaskSpans(raw: string, keyCache: Map<string, boolean>): LocalMaskSpan[] {
  const spans: LocalMaskSpan[] = [];
  let maxNonSensitiveValueEnd = -1;
  let maxSpanEnd = -1;
  const keyRegex = new RegExp(LOCAL_ASSIGNMENT_KEY_REGEX.source, 'g');
  let found: RegExpExecArray | null;
  while ((found = keyRegex.exec(raw)) !== null) {
    const keyQuotedBackslashes = found[1] ?? found[3];
    const key = found[2] ?? found[4] ?? found[5];
    if (key === undefined) continue;
    const candidateStart = found.index;
    const valueStart = found.index + found[0].length;
    const parsed = parseAssignmentValue(raw, valueStart);
    if (parsed === null) continue;
    // Regex matches advance left-to-right, so every previously added range
    // starts at or before this candidate; the max end is enough to know nesting.
    const nested = candidateStart < maxNonSensitiveValueEnd;
    if (!isSensitiveAssignmentKey(key, keyCache)) {
      if (parsed.valueEnd > maxNonSensitiveValueEnd) {
        maxNonSensitiveValueEnd = parsed.valueEnd;
      }
      continue;
    }
    // Spans are appended in start order and kept disjoint; O(1) overlap check.
    if (candidateStart < maxSpanEnd) continue;
    const escapedKey = keyQuotedBackslashes !== undefined && keyQuotedBackslashes.length > 0;
    if (parsed.kind === 'escaped' || escapedKey) {
      // Normalize the assignment probe so the shared redactor evaluates the
      // actual key/value (escaped-key/value forms are not parsed by its regex).
      const normalizedProbe = `${key} = ${JSON.stringify(parsed.rawValue)}`;
      const maskable =
        redactSecretsInText(normalizedProbe, { extendedAssignments: true }) !== normalizedProbe;
      const replacement = maskable
        ? `${raw.slice(candidateStart, parsed.valueStart)}${parsed.quoteOpen}${maskSecret(parsed.rawValue)}${parsed.quoteClose}`
        : raw.slice(candidateStart, parsed.valueEnd);
      spans.push({
        start: candidateStart,
        end: parsed.valueEnd,
        replacement,
        escaped: true,
      });
      if (parsed.valueEnd > maxSpanEnd) maxSpanEnd = parsed.valueEnd;
      continue;
    }
    if (!nested) continue;
    const previousChar = candidateStart > 0 ? raw.charAt(candidateStart - 1) : '';
    // URL query credentials are handled by redactUrlCredentials() in the shared redactor.
    if (previousChar === '?' || previousChar === '&') continue;
    const exactAssignment = raw.slice(candidateStart, parsed.valueEnd);
    const maskable =
      redactSecretsInText(exactAssignment, { extendedAssignments: true }) !== exactAssignment;
    if (!maskable) continue;
    const replacement =
      parsed.kind === 'unquoted'
        ? maskSecret(parsed.rawValue)
        : `${parsed.quoteOpen}${maskSecret(parsed.rawValue)}${parsed.quoteClose}`;
    spans.push({
      start: parsed.valueStart,
      end: parsed.valueEnd,
      replacement,
      escaped: false,
    });
    if (parsed.valueEnd > maxSpanEnd) maxSpanEnd = parsed.valueEnd;
  }
  return spans;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Secret-aware mask one extracted string. Detection/masking reuses the shared
 * curated detectors and extended sensitive-key/URL redactors, with a bounded
 * supplementary pass for escaped-quote and nested assignment forms. Non-secret
 * strings are returned byte-for-byte unchanged.
 */
function maskExtractedString(raw: string, privateKeyBlock: boolean): RedactedString {
  if (privateKeyBlock) {
    return { value: '<redacted>', redacted: true, patternIds: ['private-key'] };
  }
  const spans =
    raw.includes(':') || raw.includes('=')
      ? collectLocalMaskSpans(raw, new Map<string, boolean>())
      : [];
  let searchText = raw;
  const restorations: string[] = [];
  let restorationPrefix = '<ward-redacted-span-';
  let prefixSalt = 0;
  while (raw.includes(restorationPrefix)) {
    prefixSalt += 1;
    restorationPrefix = `<ward-redacted-${String(prefixSalt)}-span-`;
  }
  let localChanged = false;
  if (spans.length > 0) {
    let built = '';
    let cursor = 0;
    for (const span of spans) {
      built += raw.slice(cursor, span.start);
      if (span.replacement !== raw.slice(span.start, span.end)) localChanged = true;
      if (span.escaped) {
        restorations.push(span.replacement);
        built += `${restorationPrefix}${String(restorations.length - 1)}>`;
      } else {
        built += span.replacement;
      }
      cursor = span.end;
    }
    built += raw.slice(cursor);
    searchText = built;
  }
  let value = redactSecretsInText(searchText, { extendedAssignments: true });
  if (restorations.length > 0) {
    const tokenPattern = new RegExp(`${escapeRegExp(restorationPrefix)}(\\d+)>`, 'g');
    value = value.replace(tokenPattern, (match, index: string) => {
      const replacement = restorations[Number(index)];
      return replacement ?? match;
    });
  }
  if (value === raw) return { value: raw, redacted: false, patternIds: [] };
  const patternIds: string[] = [];
  for (const match of findSecretsInText(raw, { extendedAssignments: true })) {
    if (!patternIds.includes(match.patternId)) patternIds.push(match.patternId);
  }
  if (localChanged && !patternIds.includes('generic-assignment')) {
    patternIds.push('generic-assignment');
  }
  return { value, redacted: true, patternIds };
}

/**
 * Recursively re-mask every string in the extract output as defense in depth;
 * idempotent for already masked values and safe for escaped-quote forms.
 */
function sanitizeExtractValue<T>(value: T): T {
  if (typeof value === 'string') return maskExtractedString(value, false).value as T;
  if (Array.isArray(value)) {
    return value.map((entry) => sanitizeExtractValue(entry)) as T;
  }
  if (typeof value === 'object' && value !== null) {
    const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      result[key] = sanitizeExtractValue(entry);
    }
    return result as T;
  }
  return value;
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

/**
 * Determine whether a positive-offset scan starts inside a private-key block
 * by reading a bounded prefix before rangeStart. The lookback also reads a
 * small lookahead so a marker straddling rangeStart is attributed before the
 * main scan (whose first run would otherwise miss the complete header).
 */
async function computeInitialPrivateKeyState(
  handle: FileHandle,
  fileSize: number,
  rangeStart: number,
  encoding: Encoding,
  state: PrivateKeyState,
): Promise<void> {
  if (rangeStart <= 0) return;
  let lookbackStart = Math.max(0, rangeStart - PEM_LOOKBACK_BYTES);
  if (encoding === 'utf16le' && lookbackStart % 2 !== 0) lookbackStart -= 1;
  const lookaheadBytes =
    encoding === 'utf16le' ? PEM_MARKER_LOOKAHEAD_CHARS * 2 : PEM_MARKER_LOOKAHEAD_CHARS;
  const readEnd = Math.min(fileSize, rangeStart + lookaheadBytes);
  const buffer = await readRange(handle, lookbackStart, readEnd);
  const text = encoding === 'utf16le' ? buffer.toString('utf16le') : buffer.toString('latin1');
  const prefixChars =
    encoding === 'utf16le'
      ? Math.floor((rangeStart - lookbackStart) / 2)
      : rangeStart - lookbackStart;
  const regex = new RegExp(PRIVATE_KEY_MARKER_REGEX.source, 'g');
  let found: RegExpExecArray | null;
  while ((found = regex.exec(text)) !== null) {
    if (found.index >= prefixChars) break;
    state.inside = found[0].startsWith('-----BEGIN ');
  }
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
  privateKeyState: PrivateKeyState,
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
    const privateKeyBlock = privateKeyState.inside;
    advancePrivateKeyState(value, privateKeyState);
    const match: ScanMatch = { value, offset: runStart, length: runLength, privateKeyBlock };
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
  privateKeyState: PrivateKeyState,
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
    const privateKeyBlock = privateKeyState.inside;
    advancePrivateKeyState(value, privateKeyState);
    const match: ScanMatch = { value, offset: runStart, length: units * 2, privateKeyBlock };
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

function buildFinding(match: ScanMatch, encoding: Encoding, sourceLabel: string): FindingDraft {
  const masked = maskExtractedString(match.value, match.privateKeyBlock);
  const display = truncateText(masked.value, TITLE_VALUE_LIMIT);
  const boundedSnippet = boundText(masked.value, SNIPPET_LIMIT);
  const snippetTruncated = boundedSnippet !== masked.value;
  const baseNote = `Printable ${encoding} string at byte offset 0x${match.offset.toString(16)} (length ${match.length} bytes).`;
  const note = snippetTruncated
    ? `${baseNote} Snippet truncated to ${SNIPPET_LIMIT} characters.`
    : baseNote;
  const evidence: Evidence = {
    kind: 'string',
    source: sourceLabel,
    offset: match.offset,
    length: match.length,
    snippet: boundedSnippet,
    note,
  };
  const data: JsonObject = {
    value: masked.value,
    offset: match.offset,
    length: match.length,
    encoding,
  };
  if (masked.redacted) {
    data['redacted'] = true;
    data['secretPatternIds'] = masked.patternIds;
  }
  return {
    kind: 'string.match',
    title: `String "${display}" at offset 0x${match.offset.toString(16)}`,
    data,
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

  const sourceLabel = redactSecretsInText(context.target.path, { extendedAssignments: true });

  let handle: FileHandle;
  try {
    handle = await fs.open(context.target.path, 'r');
  } catch (error) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Target "${sourceLabel}" could not be opened for reading`,
      hint: 'Check the file permissions and try again.',
      details: { path: sourceLabel },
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
    const privateKeyState: PrivateKeyState = { inside: false };
    await computeInitialPrivateKeyState(handle, fileSize, rangeStart, encoding, privateKeyState);
    outcome =
      encoding === 'utf16le'
        ? await scanUtf16le(
            handle,
            rangeStart,
            rangeEnd,
            minLength,
            pattern,
            maxResults,
            privateKeyState,
          )
        : await scanAscii(
            handle,
            rangeStart,
            rangeEnd,
            minLength,
            pattern,
            maxResults,
            privateKeyState,
          );
  } finally {
    await handle.close();
  }

  const findings = outcome.matches.map((match) => buildFinding(match, encoding, sourceLabel));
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
  // Defense in depth: recursively re-mask every string field and bound
  // snippets after maskExtractedString() so no raw secret can slip through.
  return boundSnippetsInJsonValue(sanitizeExtractValue(output), SNIPPET_LIMIT);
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
