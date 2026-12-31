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
 * Literal values stored in browser storage under a sensitive key name, e.g.
 * localStorage.setItem("token", "..."). The value is masked while the call
 * shape and key name are preserved.
 */
const STORAGE_ASSIGNMENT_REGEX =
  /\b(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*(['"`])([^'"`\r\n]+)\1\s*,\s*(['"`])((?:(?!\$\{)[^'"`\\\r\n]|\\.){12,})\3/g;
const STORAGE_KEY_REGEX = /(token|jwt|auth|credential|api[-_]?key|secret|password)/i;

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

function isPlaceholderValue(value: string): boolean {
  const lower = value.toLowerCase();
  if (PLACEHOLDER_FRAGMENTS.some((fragment) => lower.includes(fragment))) return true;
  return ANGLE_PLACEHOLDER.test(lower.trim());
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

/**
 * Scan private-key blocks manually instead of with a bounded regex so very
 * long or unterminated PEM bodies are scrubbed completely without ReDoS or
 * truncation leftovers. The span runs from the BEGIN header through the END
 * header when present, otherwise through the following base64/newline body.
 */
function collectPrivateKeySpans(text: string, patternIndex: number): InternalSpan[] {
  const spans: InternalSpan[] = [];
  const headerRegex = new RegExp(PRIVATE_KEY_REGEX.source, PRIVATE_KEY_REGEX.flags);
  const endRegex = new RegExp(PRIVATE_KEY_END_REGEX.source, PRIVATE_KEY_END_REGEX.flags);
  let headerMatch: RegExpExecArray | null;
  while ((headerMatch = headerRegex.exec(text)) !== null) {
    const start = headerMatch.index;
    const header = headerMatch[0];
    const headerEnd = start + header.length;
    let end: number;
    endRegex.lastIndex = headerEnd;
    const endMatch = endRegex.exec(text);
    if (endMatch !== null) {
      end = endMatch.index + endMatch[0].length;
    } else if (text.startsWith(' <redacted>', headerEnd)) {
      // Already-masked marker: consume the placeholder so redaction is idempotent.
      end = headerEnd + ' <redacted>'.length;
    } else {
      let index = headerEnd;
      while (index < text.length && isBase64OrNewline(text.charCodeAt(index))) index += 1;
      end = index;
    }
    const maskedValue = `${header} <redacted>`;
    spans.push({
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
    });
    if (end > headerRegex.lastIndex) headerRegex.lastIndex = end;
  }
  return spans;
}

function collectStorageSpans(text: string, accepted: InternalSpan[]): InternalSpan[] {
  const spans: InternalSpan[] = [];
  const patternIndex = SECRET_PATTERNS.length;
  const regex = new RegExp(
    STORAGE_ASSIGNMENT_REGEX.source,
    ensureFlags(STORAGE_ASSIGNMENT_REGEX.flags, ['g', 'd']),
  );
  let found: RegExpExecArray | null;
  while ((found = regex.exec(text)) !== null) {
    const matchedText = found[0];
    if (matchedText.length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    const start = found.index;
    const end = start + matchedText.length;
    if (accepted.some((span) => start < span.end && span.start < end)) continue;
    const keyName = found[2];
    const rawValue = found[4];
    if (keyName === undefined || rawValue === undefined) continue;
    if (!STORAGE_KEY_REGEX.test(keyName)) continue;
    if (rawValue.length < 12 || isPlaceholderValue(rawValue)) continue;
    const valueRange = found.indices?.[4];
    if (valueRange === undefined) continue;
    const maskedValue = maskSecret(rawValue);
    const replacement =
      text.slice(start, valueRange[0]) + maskedValue + text.slice(valueRange[1], end);
    spans.push({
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
  return spans;
}

function collectSecretSpans(text: string): InternalSpan[] {
  if (text.length === 0) return [];
  const accepted: InternalSpan[] = [];
  for (let patternIndex = 0; patternIndex < SECRET_PATTERNS.length; patternIndex += 1) {
    const pattern = SECRET_PATTERNS[patternIndex];
    if (pattern === undefined) continue;
    if (pattern.id === 'private-key') {
      for (const span of collectPrivateKeySpans(text, patternIndex)) {
        if (accepted.some((existing) => span.start < existing.end && existing.start < span.end)) {
          continue;
        }
        accepted.push(span);
      }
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
      if (accepted.some((span) => start < span.end && span.start < end)) continue;
      if (pattern.id === 'generic-assignment') {
        const keyName = found[pattern.keyNameGroup ?? 1];
        const rawValue = found[pattern.valueGroup ?? 2];
        if (keyName === undefined || rawValue === undefined) continue;
        if (rawValue.length < 12 || isPlaceholderValue(rawValue)) continue;
        const valueRange = found.indices?.[pattern.valueGroup ?? 2];
        if (valueRange === undefined) continue;
        const maskedValue = maskSecret(rawValue);
        const replacement =
          text.slice(start, valueRange[0]) + maskedValue + text.slice(valueRange[1], end);
        accepted.push({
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
      accepted.push({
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
  for (const span of collectStorageSpans(text, accepted)) accepted.push(span);
  accepted.sort((a, b) => a.start - b.start || a.patternIndex - b.patternIndex || b.end - a.end);
  return accepted;
}

/**
 * Find all secret spans in text. Overlapping matches are deduplicated by
 * pattern priority (SECRET_PATTERNS order); results are sorted by offset and
 * never contain raw secret values.
 */
export function findSecretsInText(text: string): SecretMatch[] {
  return collectSecretSpans(text).map((span) => span.match);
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
export function redactSecretsInText(text: string): string {
  const spans = collectSecretSpans(text);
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
export function redactSecretsInJsonValue<T>(value: T): T {
  if (typeof value === 'string') return redactSecretsInText(value) as T;
  if (Array.isArray(value)) {
    return value.map((entry) => redactSecretsInJsonValue(entry)) as T;
  }
  if (typeof value === 'object' && value !== null) {
    const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      result[key] = redactSecretsInJsonValue(entry);
    }
    return result as T;
  }
  return value;
}
