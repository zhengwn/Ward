import type { SecretCategory, SecretPatternId } from '../../rules/facts.js';

/**
 * Curated, deterministic secret detector patterns. Patterns are scanned in
 * array order; when two patterns overlap, the earlier (higher-priority) one
 * wins. Detectors only match text; they never validate or use a secret and
 * never make network requests.
 */
export interface SecretPattern {
  id: SecretPatternId;
  label: string;
  category: SecretCategory;
  regex: RegExp;
  /** Capture group of the raw secret value; 0 means the whole match. */
  valueGroup?: number;
  /** Capture group of the key name (generic-assignment only). */
  keyNameGroup?: number;
}

const PRIVATE_KEY_REGEX = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
const PRIVATE_KEY_END_REGEX = /-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const GENERIC_ASSIGNMENT_KEYS =
  'api_key|apiKey|api_secret|apiSecret|api-secret|secret_key|secretKey|secret|access_token|accessToken|auth_token|authToken|refresh_token|refreshToken|id_token|idToken|bearer_token|bearerToken|token|jwt|auth|credential|credentials|password|passwd|client_secret|clientSecret|private_key|privateKey|access_key|accessKey';

const GENERIC_ASSIGNMENT_REGEX = new RegExp(
  '\\b(' +
    GENERIC_ASSIGNMENT_KEYS +
    ')\\b["\']?\\s*[:=]\\s*[\'"\x60]((?:(?!\\$\\{)[^\'"\x60\\\\\\r\\n]|\\\\.){12,})[\'"\x60]',
  'g',
);

/**
 * Quoted literal values stored in browser storage under a sensitive key name:
 * localStorage.setItem("token", "..."), localStorage.token = "...",
 * sessionStorage["authToken"] = "..." and prefixed forms such as
 * window.localStorage / globalThis.sessionStorage. The stored literal is
 * masked while the call/assignment shape and key name are preserved. Any
 * literal length (including short values) is masked.
 */
interface StorageAssignmentPattern {
  regex: RegExp;
  keyGroup: number;
  valueGroup: number;
}

const STORAGE_ASSIGNMENT_PATTERNS: readonly StorageAssignmentPattern[] = [
  {
    regex:
      /\b(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*(['"`])([^'"`\r\n]+)\1\s*,\s*(['"`])((?:(?!\$\{)[^'"`\\\r\n]|\\.)*)\3/g,
    keyGroup: 2,
    valueGroup: 4,
  },
  {
    regex:
      /\b(?:localStorage|sessionStorage)\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*(['"`])((?:(?!\$\{)[^'"`\\\r\n]|\\.)*)\2/g,
    keyGroup: 1,
    valueGroup: 3,
  },
  {
    regex:
      /\b(?:localStorage|sessionStorage)\s*\[\s*(['"`])([^'"`\r\n]+)\1\s*\]\s*=\s*(['"`])((?:(?!\$\{)[^'"`\\\r\n]|\\.)*)\3/g,
    keyGroup: 2,
    valueGroup: 4,
  },
];

const STORAGE_KEY_REGEX = /(token|jwt|auth|credential|api[-_]?key|secret|password)/i;
const MASKED_VALUE_PATTERN = /^[\s\S]{4}\u2026[\s\S]{2}$/;

export const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    id: 'private-key',
    label: 'Private key block',
    category: 'private-key',
    regex: PRIVATE_KEY_REGEX,
    valueGroup: 0,
  },
  {
    id: 'aws-access-key',
    label: 'AWS access key id',
    category: 'cloud-key',
    regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
    valueGroup: 0,
  },
  {
    id: 'google-api-key',
    label: 'Google API key',
    category: 'cloud-key',
    regex: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
    valueGroup: 0,
  },
  {
    id: 'stripe-live-key',
    label: 'Stripe live secret key',
    category: 'cloud-key',
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9_]{10,}/g,
    valueGroup: 0,
  },
  {
    id: 'github-token',
    label: 'GitHub token',
    category: 'token',
    regex: /\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}/g,
    valueGroup: 0,
  },
  {
    id: 'slack-token',
    label: 'Slack token',
    category: 'token',
    regex: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
    valueGroup: 0,
  },
  {
    id: 'jwt',
    label: 'JSON Web Token (JWT)',
    category: 'token',
    regex: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?![A-Za-z0-9_-])/g,
    valueGroup: 0,
  },
  {
    id: 'generic-assignment',
    label: 'Generic secret assignment',
    category: 'generic',
    regex: GENERIC_ASSIGNMENT_REGEX,
    keyNameGroup: 1,
    valueGroup: 2,
  },
];

export interface SecretMatch {
  patternId: SecretPatternId;
  category: SecretCategory;
  label: string;
  /** Character offset of the matched span in the scanned text (JS string index). */
  offset: number;
  /** Character length of the matched span. */
  length: number;
  /** Masked secret value; never the raw secret. */
  maskedValue: string;
  /** Key name for generic-assignment matches. */
  keyName?: string;
}

const PLACEHOLDER_FRAGMENTS: readonly string[] = [
  'changeme',
  'placeholder',
  'example',
  'redacted',
  'undefined',
  'null',
  'process.env',
  'xxx',
  '****',
  'your_',
  'your-',
];

const ANGLE_PLACEHOLDER = /^<[^<>]*>$/;
const PLAIN_LOWERCASE_WORD = /^[a-z]+$/;
const DOTTED_IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$/;
const LOWERCASE_HYPHENATED_WORD = /^[a-z]+(?:-[a-z]+)+$/;

function isPlaceholderValue(value: string): boolean {
  const lower = value.toLowerCase();
  if (PLACEHOLDER_FRAGMENTS.some((fragment) => lower.includes(fragment))) return true;
  return ANGLE_PLACEHOLDER.test(lower.trim());
}

/**
 * Plain lowercase words and identifier-like dotted values (for example
 * "authentication" or "document.cookie") are benign values that generic key
 * names such as auth/token commonly hold; treat them as non-secrets unless
 * they carry digits, mixed case or symbol content.
 */
function isBenignIdentifierLikeValue(value: string): boolean {
  const trimmed = value.trim();
  return (
    PLAIN_LOWERCASE_WORD.test(trimmed) ||
    DOTTED_IDENTIFIER.test(trimmed) ||
    LOWERCASE_HYPHENATED_WORD.test(trimmed)
  );
}

function isAlreadyMaskedValue(value: string): boolean {
  return MASKED_VALUE_PATTERN.test(value);
}

/**
 * Mask a raw secret value for output. Raw values are never returned: values
 * of length >= 10 render as first 4 characters + '…' (U+2026) + last 2
 * characters; shorter or blank values render as '<redacted>'.
 */
export function maskSecret(value: string): string {
  if (value.trim().length === 0) return '<redacted>';
  if (value.length >= 10) return `${value.slice(0, 4)}\u2026${value.slice(-2)}`;
  return '<redacted>';
}

interface InternalSpan {
  start: number;
  end: number;
  replacement: string;
  patternIndex: number;
  match: SecretMatch;
}

function ensureFlags(flags: string, required: readonly string[]): string {
  const set = new Set(flags.split(''));
  for (const flag of required) set.add(flag);
  return [...set].join('');
}

function isBase64OrNewline(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 43 ||
    code === 47 ||
    code === 61 ||
    code === 10 ||
    code === 13
  );
}

/** Insert a span into a start-sorted, disjoint span list; reject overlaps. */
function insertIfNoOverlap(spans: InternalSpan[], span: InternalSpan): boolean {
  let low = 0;
  let high = spans.length;
  while (low < high) {
    const mid = (low + high) >>> 1;
    const existing = spans[mid];
    if (existing !== undefined && existing.start < span.start) low = mid + 1;
    else high = mid;
  }
  const previous = low > 0 ? spans[low - 1] : undefined;
  if (previous !== undefined && previous.end > span.start) return false;
  const next = low < spans.length ? spans[low] : undefined;
  if (next !== undefined && next.start < span.end) return false;
  if (low === spans.length) spans.push(span);
  else spans.splice(low, 0, span);
  return true;
}

interface PrivateKeyScan {
  spans: InternalSpan[];
  mergedHeaders: number;
}

/**
 * Scan private-key blocks manually instead of with a bounded regex so very
 * long or unterminated PEM bodies are scrubbed completely without ReDoS or
 * truncation leftovers. The scan is a linear single pass: END markers are
 * indexed once and adjacent unterminated BEGIN headers (separated only by
 * whitespace) are merged into one span so pathological repeated headers stay
 * linear in time and output size. The span runs from the BEGIN header through
 * the END header when present, otherwise through the following base64/newline
 * body.
 */
function collectPrivateKeySpans(text: string, patternIndex: number): PrivateKeyScan {
  const spans: InternalSpan[] = [];
  let mergedHeaders = 0;
  const headerRegex = new RegExp(PRIVATE_KEY_REGEX.source, PRIVATE_KEY_REGEX.flags);
  const endRegex = new RegExp(PRIVATE_KEY_END_REGEX.source, PRIVATE_KEY_END_REGEX.flags);
  const endMatches: Array<{ start: number; end: number }> = [];
  let endFound: RegExpExecArray | null;
  while ((endFound = endRegex.exec(text)) !== null) {
    endMatches.push({ start: endFound.index, end: endFound.index + endFound[0].length });
  }
  let endPointer = 0;
  let lastSpan: InternalSpan | null = null;
  let lastSpanClosed = false;
  let lastHeaderEnd = 0;
  let headerMatch: RegExpExecArray | null;
  while ((headerMatch = headerRegex.exec(text)) !== null) {
    const start = headerMatch.index;
    const header = headerMatch[0];
    const headerEnd = start + header.length;
    while (endPointer < endMatches.length) {
      const candidate = endMatches[endPointer];
      if (candidate === undefined || candidate.start >= headerEnd) break;
      endPointer += 1;
    }
    const nextEnd = endMatches[endPointer];
    let end: number;
    let closed = false;
    if (nextEnd !== undefined) {
      end = nextEnd.end;
      closed = true;
    } else if (text.startsWith(' <redacted>', headerEnd)) {
      // Already-masked marker: consume the placeholder so redaction is idempotent.
      end = headerEnd + ' <redacted>'.length;
      closed = true;
    } else {
      let index = headerEnd;
      while (index < text.length && isBase64OrNewline(text.charCodeAt(index))) index += 1;
      end = index;
    }
    if (
      !closed &&
      lastSpan !== null &&
      !lastSpanClosed &&
      start >= lastHeaderEnd &&
      text.slice(lastHeaderEnd, start).trim().length === 0
    ) {
      if (end > lastSpan.end) {
        lastSpan.end = end;
        lastSpan.match.length = end - lastSpan.start;
      }
      lastHeaderEnd = headerEnd;
      mergedHeaders += 1;
      if (end > headerRegex.lastIndex) headerRegex.lastIndex = end;
      continue;
    }
    const maskedValue = `${header} <redacted>`;
    const span: InternalSpan = {
      start,
      end,
      replacement: maskedValue,
      patternIndex,
      match: {
        patternId: 'private-key',
        category: 'private-key',
        label: 'Private key block',
        offset: start,
        length: end - start,
        maskedValue,
      },
    };
    spans.push(span);
    lastSpan = span;
    lastSpanClosed = closed;
    lastHeaderEnd = headerEnd;
    if (end > headerRegex.lastIndex) headerRegex.lastIndex = end;
  }
  return { spans, mergedHeaders };
}

const EXTENDED_SENSITIVE_SEGMENTS: ReadonlySet<string> = new Set([
  'password',
  'passwd',
  'pwd',
  'secret',
  'token',
  'credential',
  'credentials',
  'apikey',
  'auth',
  'authorization',
  'jwt',
  'bearer',
  'cookie',
  'signature',
  'sig',
  'session',
  'sessionid',
  'dsn',
]);

const EXTENDED_SENSITIVE_PAIRS: ReadonlySet<string> = new Set([
  'api_key',
  'api_secret',
  'access_key',
  'secret_key',
  'private_key',
  'client_secret',
  'session_id',
  'database_url',
  'connection_string',
  'signing_key',
  'aws_key',
  'aws_secret_key',
]);

const EXTENDED_ENV_REFERENCE_REGEX =
  /\$\{[^}]*\}|\$\([^)]*\)|(?:^|[^A-Za-z0-9_$])\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]*\}\}/;
const EXTENDED_NUMERIC_VALUE_REGEX = /^\d+(?:\.\d+)?$/;
const EXTENDED_BOOLEAN_VALUE_REGEX = /^(?:true|false|none|null|undefined)$/i;

// Extended sensitive-key assignment detector used only when a caller opts in
// (generic_secret_scan, frontend and electron). It recognizes quoted AND
// unquoted assignments for normalized sensitive key names (e.g. API_TOKEN=...,
// "aws_secret_key": ...) that the default curated patterns intentionally leave
// alone. Detection skips benign identifier-like values (and values that simply
// repeat the key name) when they are long enough to be maskable/elevated, while
// short values remain masked observations only; redaction masks every
// non-placeholder assignment value.
const EXTENDED_ASSIGNMENT_REGEX =
  /(?<![A-Za-z0-9_.])(?:"([A-Za-z_][A-Za-z0-9_.-]*)"|'([A-Za-z_][A-Za-z0-9_.-]*)'|([A-Za-z_][A-Za-z0-9_.-]*))([ \t]*[:=][ \t]*)(?:"((?:(?!\$\{)[^"\\\r\n]|\\.)*)"|'((?:(?!\$\{)[^'\\\r\n]|\\.)*)'|`((?:(?!\$\{)[^`\\\r\n]|\\.)*)`|([^\s"'`,;&|<>]+))/g;

function isExtendedSensitiveKey(key: string): boolean {
  const normalized = key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase();
  const segments = normalized.split(/[^a-z0-9]+/).filter((segment) => segment.length > 0);
  if (segments.some((segment) => EXTENDED_SENSITIVE_SEGMENTS.has(segment))) return true;
  for (let index = 0; index + 1 < segments.length; index += 1) {
    const pair = `${segments[index] ?? ''}_${segments[index + 1] ?? ''}`;
    if (EXTENDED_SENSITIVE_PAIRS.has(pair)) return true;
  }
  return false;
}

/**
 * Common configuration/auth/session vocabulary that frequently appears as a
 * literal value under a sensitive-looking key (for example a mode, scheme or
 * enum). Extended assignment detection skips long bare words from this list
 * so values such as auth: "authentication" or authType: "password" do not
 * produce noisy medium conclusions, while arbitrary lowercase secrets
 * (for example `abcdefghijkl`) remain detected.
 */
const BENIGN_EXTENDED_SEMANTIC_VALUES: ReadonlySet<string> = new Set([
  'admin',
  'anonymous',
  'auth',
  'authentication',
  'authorization',
  'basic',
  'bearer',
  'cookie',
  'credential',
  'credentials',
  'decrypt',
  'default',
  'development',
  'digest',
  'disabled',
  'ecdsa',
  'enabled',
  'encrypt',
  'encryption',
  'external',
  'false',
  'guest',
  'hash',
  'hmac',
  'internal',
  'jwt',
  'local',
  'localhost',
  'md5',
  'none',
  'oauth',
  'oauth2',
  'off',
  'on',
  'optional',
  'passwd',
  'password',
  'private',
  'production',
  'public',
  'readonly',
  'readwrite',
  'required',
  'root',
  'rsa',
  'secret',
  'service',
  'session',
  'sha1',
  'sha256',
  'sha512',
  'signature',
  'signing',
  'staging',
  'system',
  'test',
  'testing',
  'token',
  'true',
  'user',
  'yes',
]);

function normalizeAssignmentComparison(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '');
}

function isBenignExtendedAssignmentValue(value: string, keyName: string): boolean {
  if (normalizeAssignmentComparison(value) === normalizeAssignmentComparison(keyName)) return true;
  if (DOTTED_IDENTIFIER.test(value)) return true;
  if (LOWERCASE_HYPHENATED_WORD.test(value)) return true;
  if (PLAIN_LOWERCASE_WORD.test(value)) return BENIGN_EXTENDED_SEMANTIC_VALUES.has(value);
  return false;
}

function isExtendedAssignmentValue(
  rawValue: string,
  keyName: string,
  redactMode: boolean,
  valueQuoted: boolean,
): boolean {
  const value = rawValue.trim();
  if (value.length === 0) return false;
  if (isPlaceholderValue(value) || isAlreadyMaskedValue(value)) return false;
  if (EXTENDED_ENV_REFERENCE_REGEX.test(value)) return false;
  if (redactMode) return true;
  // Values long enough to be maskable/elevated that are benign identifier-like
  // forms (for example auth: "authentication", password: "password") or repeat
  // the key name are skipped like the curated generic-assignment filter.
  // Shorter values stay masked observations (<redacted>) and never produce
  // conclusions because the rule suppresses them.
  if (value.length >= 10 && isBenignExtendedAssignmentValue(value, keyName)) return false;
  // Quoted JSON/YAML/INI literals under a sensitive key are reported even
  // when short or lowercase (e.g. "password": "short"); unquoted values still
  // skip numeric/boolean/expression shapes to avoid config/code noise.
  if (!valueQuoted) {
    if (EXTENDED_NUMERIC_VALUE_REGEX.test(value)) return false;
    if (EXTENDED_BOOLEAN_VALUE_REGEX.test(value)) return false;
    // Function calls/expressions in source/config code are not literal secrets.
    if (/[()[\]{}]/.test(value)) return false;
  }
  return true;
}

function collectExtendedAssignmentSpans(
  text: string,
  accepted: InternalSpan[],
  redactMode: boolean,
): void {
  const patternIndex = SECRET_PATTERNS.length + 1;
  const regex = new RegExp(
    EXTENDED_ASSIGNMENT_REGEX.source,
    ensureFlags(EXTENDED_ASSIGNMENT_REGEX.flags, ['g', 'd']),
  );
  let found: RegExpExecArray | null;
  while ((found = regex.exec(text)) !== null) {
    const matchedText = found[0];
    if (matchedText.length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    let keyName: string | undefined;
    for (const keyGroup of [1, 2, 3]) {
      if (found[keyGroup] !== undefined) {
        keyName = found[keyGroup];
        break;
      }
    }
    if (keyName === undefined || !isExtendedSensitiveKey(keyName)) continue;
    let valueGroup = 0;
    for (const candidateGroup of [5, 6, 7, 8]) {
      if (found[candidateGroup] !== undefined) {
        valueGroup = candidateGroup;
        break;
      }
    }
    if (valueGroup === 0) continue;
    const rawValue = found[valueGroup];
    if (rawValue === undefined) continue;
    if (!isExtendedAssignmentValue(rawValue, keyName, redactMode, valueGroup !== 8)) continue;
    const valueRange = found.indices?.[valueGroup];
    if (valueRange === undefined) continue;
    const start = found.index;
    const end = start + matchedText.length;
    const maskedValue = maskSecret(rawValue);
    const replacement =
      text.slice(start, valueRange[0]) + maskedValue + text.slice(valueRange[1], end);
    insertIfNoOverlap(accepted, {
      start,
      end,
      replacement,
      patternIndex,
      match: {
        patternId: 'generic-assignment',
        category: 'generic',
        label: 'Generic secret assignment',
        offset: start,
        length: end - start,
        maskedValue,
        keyName,
      },
    });
  }
}

function collectStorageSpans(text: string, accepted: InternalSpan[]): void {
  const patternIndex = SECRET_PATTERNS.length;
  for (const pattern of STORAGE_ASSIGNMENT_PATTERNS) {
    const regex = new RegExp(pattern.regex.source, ensureFlags(pattern.regex.flags, ['g', 'd']));
    let found: RegExpExecArray | null;
    while ((found = regex.exec(text)) !== null) {
      const matchedText = found[0];
      if (matchedText.length === 0) {
        regex.lastIndex += 1;
        continue;
      }
      const keyName = found[pattern.keyGroup];
      const rawValue = found[pattern.valueGroup];
      if (keyName === undefined || rawValue === undefined) continue;
      if (!STORAGE_KEY_REGEX.test(keyName)) continue;
      if (rawValue.trim().length === 0) continue;
      if (isPlaceholderValue(rawValue) || isAlreadyMaskedValue(rawValue)) continue;
      const valueRange = found.indices?.[pattern.valueGroup];
      if (valueRange === undefined) continue;
      const start = found.index;
      const end = start + matchedText.length;
      const maskedValue = maskSecret(rawValue);
      const replacement =
        text.slice(start, valueRange[0]) + maskedValue + text.slice(valueRange[1], end);
      insertIfNoOverlap(accepted, {
        start,
        end,
        replacement,
        patternIndex,
        match: {
          patternId: 'generic-assignment',
          category: 'generic',
          label: 'Generic secret assignment',
          offset: start,
          length: end - start,
          maskedValue,
          keyName,
        },
      });
    }
  }
}

interface SecretSpanCollection {
  spans: InternalSpan[];
  mergedPrivateKeyHeaders: number;
}

function collectSecretSpans(
  text: string,
  extendedAssignments = false,
  redactSensitiveAssignments = false,
): SecretSpanCollection {
  if (text.length === 0) return { spans: [], mergedPrivateKeyHeaders: 0 };
  const accepted: InternalSpan[] = [];
  let mergedPrivateKeyHeaders = 0;
  for (let patternIndex = 0; patternIndex < SECRET_PATTERNS.length; patternIndex += 1) {
    const pattern = SECRET_PATTERNS[patternIndex];
    if (pattern === undefined) continue;
    if (pattern.id === 'private-key') {
      const privateKeys = collectPrivateKeySpans(text, patternIndex);
      mergedPrivateKeyHeaders += privateKeys.mergedHeaders;
      for (const span of privateKeys.spans) insertIfNoOverlap(accepted, span);
      continue;
    }
    const regex = new RegExp(pattern.regex.source, ensureFlags(pattern.regex.flags, ['g', 'd']));
    let found: RegExpExecArray | null;
    while ((found = regex.exec(text)) !== null) {
      const matchedText = found[0];
      if (matchedText.length === 0) {
        regex.lastIndex += 1;
        continue;
      }
      const start = found.index;
      const end = start + matchedText.length;
      if (pattern.id === 'generic-assignment') {
        const keyName = found[pattern.keyNameGroup ?? 1];
        const rawValue = found[pattern.valueGroup ?? 2];
        if (keyName === undefined || rawValue === undefined) continue;
        if (rawValue.length < 12) continue;
        if (isPlaceholderValue(rawValue) || isBenignIdentifierLikeValue(rawValue)) continue;
        const valueRange = found.indices?.[pattern.valueGroup ?? 2];
        if (valueRange === undefined) continue;
        const maskedValue = maskSecret(rawValue);
        const replacement =
          text.slice(start, valueRange[0]) + maskedValue + text.slice(valueRange[1], end);
        insertIfNoOverlap(accepted, {
          start,
          end,
          replacement,
          patternIndex,
          match: {
            patternId: pattern.id,
            category: pattern.category,
            label: pattern.label,
            offset: start,
            length: end - start,
            maskedValue,
            keyName,
          },
        });
        continue;
      }
      const maskedValue = maskSecret(matchedText);
      insertIfNoOverlap(accepted, {
        start,
        end,
        replacement: maskedValue,
        patternIndex,
        match: {
          patternId: pattern.id,
          category: pattern.category,
          label: pattern.label,
          offset: start,
          length: end - start,
          maskedValue,
        },
      });
    }
  }
  collectStorageSpans(text, accepted);
  if (extendedAssignments) {
    collectExtendedAssignmentSpans(text, accepted, redactSensitiveAssignments);
  }
  return { spans: accepted, mergedPrivateKeyHeaders };
}

/** Options for scanSecretsInText(). */
export interface SecretScanOptions {
  /** Maximum number of matches returned (Infinity/omitted returns every match). */
  maxMatches?: number;
  /**
   * Also detect quoted/unquoted assignments for normalized sensitive key
   * names (e.g. API_TOKEN=..., aws_secret_key: ...) beyond the curated
   * generic-assignment key list. Default false: existing callers keep their
   * exact behavior.
   */
  extendedAssignments?: boolean;
}

/** Options for redaction helpers. */
export interface SecretRedactionOptions {
  /**
   * Also mask extended sensitive-key assignments (unquoted or quoted keys,
   * including JSON `"api_token": "..."` / `"password": "short"` forms).
   * Redaction masks every non-placeholder value (short/lowercase/numeric),
   * so snippets/labels/errors cannot leak adjacent `DB_PASSWORD=...`-style
   * assignments. Placeholders, env references and already-masked values are
   * preserved. Default false.
   */
  extendedAssignments?: boolean;
  /**
   * Object property names whose values are preserved verbatim during JSON
   * redaction (for example structural finding `id`/`references` fields whose
   * `tool:obs:secret-1` shape would otherwise look like a sensitive
   * assignment). Default none.
   */
  preserveKeys?: readonly string[];
}

/** Structured secret scan output including truncation signals. */
export interface SecretScanResult {
  matches: SecretMatch[];
  /** True when matches were capped or adjacent unterminated PEM headers were merged. */
  truncated: boolean;
  /** True when matches were capped at maxMatches. */
  capped: boolean;
  /** Number of adjacent unterminated private-key headers merged into one match. */
  mergedPrivateKeyHeaders: number;
  /** Total number of matches found before applying maxMatches. */
  totalMatches: number;
}

/**
 * Scan text for secrets and return masked matches plus truncation metadata.
 * Linear single-pass span collection: overlapping matches are deduplicated by
 * pattern priority (SECRET_PATTERNS order), adjacent unterminated PEM headers
 * are merged, and maxMatches bounds the returned matches.
 */
export function scanSecretsInText(text: string, options: SecretScanOptions = {}): SecretScanResult {
  const collection = collectSecretSpans(text, options.extendedAssignments === true, false);
  const maxMatches = options.maxMatches ?? Number.POSITIVE_INFINITY;
  const capped = collection.spans.length > maxMatches;
  const selected = capped ? collection.spans.slice(0, Math.max(0, maxMatches)) : collection.spans;
  return {
    matches: selected.map((span) => span.match),
    truncated: capped || collection.mergedPrivateKeyHeaders > 0,
    capped,
    mergedPrivateKeyHeaders: collection.mergedPrivateKeyHeaders,
    totalMatches: collection.spans.length,
  };
}

/**
 * Find all secret spans in text. Overlapping matches are deduplicated by
 * pattern priority (SECRET_PATTERNS order); results are sorted by offset and
 * never contain raw secret values.
 */
export function findSecretsInText(text: string, options: SecretScanOptions = {}): SecretMatch[] {
  return scanSecretsInText(text, options).matches;
}

const URL_CANDIDATE_REGEX = /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s"'`<>)\]}]+/g;
const QUERY_PAIR_REGEX = /([?&])([^=&#\s"'`<>]+)=([^&#\s"'`<>]*)/g;

const SENSITIVE_QUERY_PARAM_PARTS: ReadonlySet<string> = new Set([
  'token',
  'jwt',
  'auth',
  'authorization',
  'oauth',
  'secret',
  'secrets',
  'password',
  'passwd',
  'pwd',
  'credential',
  'credentials',
  'signature',
  'sig',
  'key',
  'apikey',
  'accesskey',
  'secretkey',
  'privatekey',
  'session',
  'sessionid',
  'cookie',
  'bearer',
]);

function isSensitiveQueryParamName(rawName: string): boolean {
  let decoded = rawName;
  try {
    decoded = decodeURIComponent(rawName);
  } catch {
    // Keep the raw name when percent-decoding fails.
  }
  const normalized = decoded.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  const parts = normalized.split(/[^a-z0-9]+/).filter((part) => part.length > 0);
  return parts.some((part) => SENSITIVE_QUERY_PARAM_PARTS.has(part));
}

/** Remove any userinfo (user:pass@) from the authority of a URL-like token. */
function stripUrlUserinfo(candidate: string): string {
  const schemeEnd = candidate.indexOf('://');
  if (schemeEnd === -1) return candidate;
  const authorityStart = schemeEnd + 3;
  let authorityEnd = candidate.length;
  for (let index = authorityStart; index < candidate.length; index += 1) {
    const char = candidate[index];
    if (char === '/' || char === '?' || char === '#') {
      authorityEnd = index;
      break;
    }
  }
  const authority = candidate.slice(authorityStart, authorityEnd);
  const at = authority.lastIndexOf('@');
  if (at === -1) return candidate;
  const host = authority.slice(at + 1);
  return candidate.slice(0, authorityStart) + host + candidate.slice(authorityEnd);
}

/**
 * Redact credentials carried in URLs inside arbitrary text: userinfo is
 * stripped from every URL-like token (including unparseable ones) and values
 * of sensitive query parameters (token, access_token, api_key, key, secret,
 * auth, password, signature, credential, ... case-insensitive) are replaced
 * with '<redacted>'. Works on multiple URLs, relative query strings and never
 * throws on malformed URLs.
 */
export function redactUrlCredentials(text: string): string {
  if (text.length === 0) return text;
  const withoutUserinfo = text.includes('://')
    ? text.replace(URL_CANDIDATE_REGEX, (candidate) => stripUrlUserinfo(candidate))
    : text;
  if (!withoutUserinfo.includes('=')) return withoutUserinfo;
  let output = '';
  let cursor = 0;
  const regex = new RegExp(QUERY_PAIR_REGEX.source, QUERY_PAIR_REGEX.flags);
  let found: RegExpExecArray | null;
  while ((found = regex.exec(withoutUserinfo)) !== null) {
    const name = found[2] ?? '';
    const value = found[3] ?? '';
    if (value.length === 0 || value === '<redacted>') continue;
    if (!isSensitiveQueryParamName(name)) continue;
    const valueStart = found.index + found[0].length - value.length;
    output += withoutUserinfo.slice(cursor, valueStart) + '<redacted>';
    cursor = valueStart + value.length;
  }
  if (cursor === 0) return withoutUserinfo;
  return output + withoutUserinfo.slice(cursor);
}

/**
 * Replace every detected secret span with its masked value. Generic
 * assignments keep their key name and quoting; token patterns are replaced
 * whole; private-key blocks (header through END line, or the base64 body when
 * unterminated) collapse to a masked header marker; URL userinfo and sensitive
 * query-parameter values are redacted. Output never contains raw secret text
 * for any pattern.
 */
export function redactSecretsInText(text: string, options: SecretRedactionOptions = {}): string {
  const extended = options.extendedAssignments === true;
  const { spans } = collectSecretSpans(text, extended, extended);
  let output = '';
  if (spans.length > 0) {
    let cursor = 0;
    for (const span of spans) {
      output += text.slice(cursor, span.start) + span.replacement;
      cursor = span.end;
    }
    output += text.slice(cursor);
  } else {
    output = text;
  }
  return redactUrlCredentials(output);
}

/**
 * Recursively redact every string value in a JSON-like value (finding data,
 * evidence, titles, notes, snippets, limitations, summary, run data) using
 * redactSecretsInText(). Object keys are preserved unchanged.
 */
export function redactSecretsInJsonValue<T>(value: T, options: SecretRedactionOptions = {}): T {
  if (typeof value === 'string') return redactSecretsInText(value, options) as T;
  if (Array.isArray(value)) {
    return value.map((entry) => redactSecretsInJsonValue(entry, options)) as T;
  }
  if (typeof value === 'object' && value !== null) {
    const preserve = options.preserveKeys === undefined ? null : new Set(options.preserveKeys);
    const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      result[key] =
        preserve !== null && preserve.has(key) ? entry : redactSecretsInJsonValue(entry, options);
    }
    return result as T;
  }
  return value;
}
