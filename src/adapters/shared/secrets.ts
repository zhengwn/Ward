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

const PRIVATE_KEY_REGEX =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]{0,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----|[A-Za-z0-9+/=\r\n]{0,8192})/g;

const GENERIC_ASSIGNMENT_REGEX =
  /\b(api_key|apiKey|api_secret|apiSecret|api-secret|secret_key|secretKey|secret|access_token|accessToken|auth_token|authToken|password|passwd|client_secret|clientSecret|private_key|privateKey)\b["']?\s*[:=]\s*['"`]((?:(?!\$\{)[^'"`\\\r\n]|\\.){12,})['"`]/g;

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

function collectSecretSpans(text: string): InternalSpan[] {
  if (text.length === 0) return [];
  const accepted: InternalSpan[] = [];
  for (let patternIndex = 0; patternIndex < SECRET_PATTERNS.length; patternIndex += 1) {
    const pattern = SECRET_PATTERNS[patternIndex];
    if (pattern === undefined) continue;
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
      if (pattern.id === 'private-key') {
        const header =
          matchedText.match(/^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/)?.[0] ??
          '-----BEGIN PRIVATE KEY-----';
        const maskedValue = `${header} <redacted>`;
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

/**
 * Replace every detected secret span with its masked value. Generic
 * assignments keep their key name and quoting; token patterns are replaced
 * whole; private-key blocks (header through END line, or the base64 body when
 * unterminated) collapse to a masked header marker. Output never contains the
 * raw secret substring for any pattern.
 */
export function redactSecretsInText(text: string): string {
  const spans = collectSecretSpans(text);
  if (spans.length === 0) return text;
  let output = '';
  let cursor = 0;
  for (const span of spans) {
    output += text.slice(cursor, span.start) + span.replacement;
    cursor = span.end;
  }
  return output + text.slice(cursor);
}
