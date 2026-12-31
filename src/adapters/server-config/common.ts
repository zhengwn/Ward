import path from 'node:path';
import { parseAllDocuments } from 'yaml';
import type { Evidence } from '../../core/types.js';
import { findSecretsInText, maskSecret, redactSecretsInText } from '../shared/secrets.js';
import { boundText, lineColumnAt, lineTextAt } from '../shared/text.js';
import type { ServerConfigFormat } from './types.js';

/**
 * Shared pure helpers for the server-config adapter. No I/O and no clock:
 * classification, redaction/bounding, location evidence construction and
 * plaintext-secret heuristics only.
 */

const TLS_EXTENSIONS: ReadonlySet<string> = new Set([
  '.pem',
  '.crt',
  '.cer',
  '.key',
  '.pub',
  '.cert',
]);

const SYSTEMD_EXTENSIONS: ReadonlySet<string> = new Set([
  '.service',
  '.socket',
  '.timer',
  '.mount',
  '.path',
  '.target',
  '.slice',
  '.scope',
]);

const SERVER_CONFIG_EXTENSIONS: ReadonlySet<string> = new Set([
  '.conf',
  '.cfg',
  '.cnf',
  '.ini',
  '.service',
  '.socket',
  '.timer',
  '.mount',
  '.path',
  '.target',
  '.slice',
  '.scope',
  '.yaml',
  '.yml',
  '.json',
  '.pem',
  '.crt',
  '.cer',
  '.key',
  '.pub',
  '.cert',
]);

const NGINX_PATH_SEGMENTS: ReadonlySet<string> = new Set([
  'nginx',
  'conf.d',
  'sites-enabled',
  'sites-available',
]);

const COMPOSE_NAME_REGEX = /^(?:docker-)?compose(?:[.-].*)?\.ya?ml$/;
const COMPOSE_CANDIDATE_NAME_REGEX = /^(?:docker-)?compose.*\.ya?ml$/;
const KUBERNETES_NAME_REGEX = /^(?:k8s|kube|kubernetes)(?:[.-].*)?\.ya?ml$/;
const KUBERNETES_JSON_NAME_REGEX = /^(?:k8s|kube|kubernetes)(?:[.-].*)?\.json$/;
const NGINX_NAME_REGEX = /^nginx.*\.conf$/;
const SSHD_CONTENT_REGEX =
  /^[ \t]*(?:PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|KexAlgorithms|MaxAuthTries|X11Forwarding)\b/im;
const NGINX_SERVER_REGEX = /server\s*\{/i;
const NGINX_DIRECTIVE_REGEX =
  /^[ \t]*(?:http|events|upstream|server_name|proxy_pass|ssl_protocols|listen)\b/im;
const SYSTEMD_SECTION_REGEX = /^[ \t]*\[(?:Unit|Service)\][ \t]*$/m;
const PEM_MARKER_REGEX = /-----BEGIN (?:CERTIFICATE|[A-Z0-9 ]*PRIVATE KEY|PUBLIC KEY)-----/;

interface ParsedRelativePath {
  baseName: string;
  lowerBaseName: string;
  extension: string;
  directorySegments: string[];
}

function parseRelativePath(relativePath: string): ParsedRelativePath {
  const normalized = relativePath.replace(/\\/g, '/');
  const segments = normalized.split('/').filter((segment) => segment.length > 0);
  const baseName = segments[segments.length - 1] ?? '';
  const lowerBaseName = baseName.toLowerCase();
  return {
    baseName,
    lowerBaseName,
    extension: path.posix.extname(lowerBaseName),
    directorySegments: segments
      .slice(0, Math.max(0, segments.length - 1))
      .map((segment) => segment.toLowerCase()),
  };
}

function isSshdName(parsed: ParsedRelativePath): boolean {
  const lower = parsed.lowerBaseName;
  if (lower === 'sshd_config' || lower.startsWith('sshd_config.')) return true;
  if (lower.endsWith('.sshd_config')) return true;
  return parsed.directorySegments.includes('sshd_config.d');
}

function isNginxName(parsed: ParsedRelativePath): boolean {
  const lower = parsed.lowerBaseName;
  if (lower === 'nginx.conf' || NGINX_NAME_REGEX.test(lower)) return true;
  if (parsed.extension !== '.conf') return false;
  return parsed.directorySegments.some((segment) => NGINX_PATH_SEGMENTS.has(segment));
}

function isDockerfileName(parsed: ParsedRelativePath): boolean {
  const lower = parsed.lowerBaseName;
  if (lower === 'dockerfile' || lower.startsWith('dockerfile.')) return true;
  return lower.endsWith('.dockerfile');
}

function isYamlExtension(extension: string): boolean {
  return extension === '.yaml' || extension === '.yml';
}

function isComposeName(lowerBaseName: string): boolean {
  return COMPOSE_NAME_REGEX.test(lowerBaseName);
}

function isKubernetesName(lowerBaseName: string): boolean {
  return KUBERNETES_NAME_REGEX.test(lowerBaseName);
}

function isKubernetesJsonName(lowerBaseName: string): boolean {
  return KUBERNETES_JSON_NAME_REGEX.test(lowerBaseName);
}

/**
 * True when a directory-walk relative path is a server-config candidate.
 * Extensions are matched case-insensitively (forward or backslash paths are
 * both handled) and well-known config basenames are accepted even without a
 * listed extension.
 */
export function isServerConfigCandidate(relativePath: string): boolean {
  const parsed = parseRelativePath(relativePath);
  if (parsed.baseName.length === 0) return false;
  if (SERVER_CONFIG_EXTENSIONS.has(parsed.extension)) return true;
  const lower = parsed.lowerBaseName;
  if (
    lower === 'sshd_config' ||
    lower.startsWith('sshd_config.') ||
    lower.endsWith('.sshd_config')
  ) {
    return true;
  }
  if (lower === 'nginx.conf' || NGINX_NAME_REGEX.test(lower)) return true;
  if (lower === 'dockerfile' || lower.startsWith('dockerfile.') || lower.endsWith('.dockerfile')) {
    return true;
  }
  if (COMPOSE_CANDIDATE_NAME_REGEX.test(lower) || isKubernetesName(lower)) return true;
  return false;
}

function isRecordObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

interface YamlScan {
  hasErrors: boolean;
  docs: unknown[];
}

/**
 * Parse every YAML document with the safe default schema. Errors (including
 * alias-expansion limit errors thrown by toJS) are collected instead of
 * throwing so classification stays total and deterministic.
 */
function scanYamlDocuments(content: string): YamlScan {
  try {
    const documents = parseAllDocuments(content, { prettyErrors: false, logLevel: 'silent' });
    const docs: unknown[] = [];
    let hasErrors = false;
    for (const document of documents) {
      if (document.errors.length > 0) hasErrors = true;
      try {
        const js: unknown = document.toJS();
        docs.push(js);
      } catch {
        hasErrors = true;
      }
    }
    return { hasErrors, docs };
  } catch {
    return { hasErrors: true, docs: [] };
  }
}

function hasKubernetesDocument(docs: unknown[]): boolean {
  return docs.some((doc) => {
    if (!isRecordObject(doc)) return false;
    const apiVersion = doc['apiVersion'];
    const kind = doc['kind'];
    return (
      typeof apiVersion === 'string' &&
      apiVersion.trim().length > 0 &&
      typeof kind === 'string' &&
      kind.trim().length > 0
    );
  });
}

function hasComposeServices(docs: unknown[]): boolean {
  return docs.some((doc) => {
    if (!isRecordObject(doc)) return false;
    return isRecordObject(doc['services']);
  });
}

function classifyJsonContent(lowerBaseName: string, content: string): ServerConfigFormat | null {
  const withoutBom = content.startsWith('\uFEFF') ? content.slice(1) : content;
  let parsed: unknown;
  try {
    parsed = JSON.parse(withoutBom);
  } catch {
    return isKubernetesJsonName(lowerBaseName) ? 'kubernetes' : null;
  }
  if (!isRecordObject(parsed)) return null;
  const apiVersion = parsed['apiVersion'];
  const kind = parsed['kind'];
  if (
    typeof apiVersion === 'string' &&
    apiVersion.trim().length > 0 &&
    typeof kind === 'string' &&
    kind.trim().length > 0
  ) {
    return 'kubernetes';
  }
  return null;
}

function classifyYamlContent(lowerBaseName: string, content: string): ServerConfigFormat | null {
  const composeName = isComposeName(lowerBaseName);
  const kubernetesName = isKubernetesName(lowerBaseName);
  const scan = scanYamlDocuments(content);
  if (!scan.hasErrors) {
    if (hasKubernetesDocument(scan.docs)) return 'kubernetes';
    if (hasComposeServices(scan.docs)) return 'compose';
  }
  if (composeName) return 'compose';
  if (kubernetesName) return 'kubernetes';
  return null;
}

function hasDockerfileContent(content: string): boolean {
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
    return /^FROM[ \t]+/i.test(trimmed);
  }
  return false;
}

/**
 * Deterministic format classification (priority order; documented in the
 * evidence contract §15):
 *   1. tls by extension (.pem/.crt/.cer/.key/.pub/.cert), regardless of content;
 *   2. sshd by basename (sshd_config, sshd_config.*, *.sshd_config) or path
 *      under sshd_config.d/;
 *   3. nginx by basename (nginx.conf, nginx*.conf) or path segment
 *      nginx/conf.d/sites-enabled/sites-available with .conf;
 *   4. systemd by extension (.service/.socket/.timer/.mount/.path/.target/
 *      .slice/.scope);
 *   5. dockerfile by basename (Dockerfile, Dockerfile.*, *.Dockerfile);
 *   6. YAML/JSON filename/content classification: compose filename
 *      (docker-compose*.yml/.yaml, compose*.yml/.yaml), Kubernetes YAML
 *      filename (k8s*.yaml/.yml, kube*.yaml/.yml, kubernetes*.yaml/.yml),
 *      Kubernetes JSON filename (k8s*.json, kube*.json, kubernetes*.json), or
 *      content with string apiVersion+kind (kubernetes, including strict JSON
 *      manifests in .json files) / top-level services mapping (compose);
 *      malformed YAML keeps a filename classification and is otherwise
 *      unsupported; non-k8s JSON/YAML and malformed JSON without a Kubernetes
 *      JSON filename are unsupported;
 *   7. content heuristics: sshd directives, .conf nginx server/directives,
 *      [Unit]/[Service] sections, first non-comment Dockerfile instruction
 *      FROM, then a PEM block marker (TLS fallback).
 * Never throws; returns null when no format matches.
 */
export function classifyServerConfigFormat(
  relativePath: string,
  content: string,
): ServerConfigFormat | null {
  const parsed = parseRelativePath(relativePath);
  const lower = parsed.lowerBaseName;
  const extension = parsed.extension;

  // 1. TLS by extension.
  if (TLS_EXTENSIONS.has(extension)) return 'tls';
  // 2. sshd by filename/path.
  if (isSshdName(parsed)) return 'sshd';
  // 3. nginx by filename/path.
  if (isNginxName(parsed)) return 'nginx';
  // 4. systemd by extension.
  if (SYSTEMD_EXTENSIONS.has(extension)) return 'systemd';
  // 5. Dockerfile by filename.
  if (isDockerfileName(parsed)) return 'dockerfile';

  // 6. YAML/JSON candidates (compose / kubernetes).
  if (extension === '.json') {
    return classifyJsonContent(lower, content);
  }
  if (isYamlExtension(extension) || isComposeName(lower) || isKubernetesName(lower)) {
    const yamlFormat = classifyYamlContent(lower, content);
    if (yamlFormat !== null) return yamlFormat;
    if (isYamlExtension(extension)) return null;
  }

  // 7. Content heuristics.
  if (SSHD_CONTENT_REGEX.test(content)) return 'sshd';
  if (
    extension === '.conf' &&
    (NGINX_SERVER_REGEX.test(content) || NGINX_DIRECTIVE_REGEX.test(content))
  ) {
    return 'nginx';
  }
  if (SYSTEMD_SECTION_REGEX.test(content)) return 'systemd';
  if (hasDockerfileContent(content)) return 'dockerfile';
  if (PEM_MARKER_REGEX.test(content)) return 'tls';
  return null;
}

/** Redact secret-like content from a path/file/entry label. */
export function redactLabel(value: string): string {
  return redactSecretsInText(value);
}

/** Trim, secret-redact and bound a single-line snippet to maxLength characters. */
export function redactSnippetLine(line: string, maxLength = 200): string {
  return boundText(redactSecretsInText(line.trim()), maxLength);
}

/** Secret-redact and bound a non-line value/note to maxLength characters. */
export function redactAndBoundText(text: string, maxLength = 200): string {
  return boundText(redactSecretsInText(text), maxLength);
}

/** Alias of redactAndBoundText() for note text. */
export function noteText(text: string, maxLength = 200): string {
  return redactAndBoundText(text, maxLength);
}

function normalizePositiveInteger(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  const truncated = Math.trunc(value);
  return truncated >= 1 ? truncated : 1;
}

export interface LocationEvidenceOptions {
  /** Override snippet (for example a TLS PEM header line); redacted and bounded. */
  snippet?: string;
}

/**
 * Build a 1-based location evidence entry for a character index or explicit
 * line/column. The line snippet is trimmed, secret-redacted and bounded to
 * <= 200 characters; note is redacted and bounded to <= 200 characters.
 */
export function makeLocationEvidence(
  relativePath: string,
  content: string,
  indexOrPosition: number | { line: number; column?: number },
  note: string,
  options: LocationEvidenceOptions = {},
): Evidence {
  let line: number;
  let column: number;
  if (typeof indexOrPosition === 'number') {
    const position = lineColumnAt(content, indexOrPosition);
    line = position.line;
    column = position.column;
  } else {
    line = normalizePositiveInteger(indexOrPosition.line, 1);
    column = normalizePositiveInteger(indexOrPosition.column ?? 1, 1);
  }
  const lineText = lineTextAt(content, line);
  const snippet =
    options.snippet !== undefined
      ? redactSnippetLine(options.snippet, 200)
      : redactSnippetLine(lineText, 200);
  const label = redactLabel(relativePath);
  return {
    kind: 'location',
    source: label.length > 0 ? label : 'configuration',
    location: { line, column },
    snippet,
    note: redactAndBoundText(note, 200),
  };
}

function normalizeKeyName(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

const SENSITIVE_KEY_PATTERN =
  /(?:password|passwd|pwd|secret|token|credential|apikey|api_key|accesskey|access_key|privatekey|private_key|databaseurl|database_url|connectionstring|connection_string|jwt|dsn|(?:^|_)auth(?:orization)?(?:_|$))/;

/**
 * True when a key name looks like it carries a credential. Keys are
 * normalized (camelCase split, lowercased, punctuation collapsed to "_") and
 * matched against password/passwd/pwd/secret/token/api key/apikey/access
 * key/private key/credential/auth/authorization/jwt/client secret/database
 * url/connection string/dsn forms; "author"-style words do not match.
 */
export function isSensitiveKey(key: string): boolean {
  const normalized = normalizeKeyName(key);
  if (normalized.length === 0) return false;
  return SENSITIVE_KEY_PATTERN.test(normalized);
}

function stripSurroundingQuotes(value: string): string {
  if (value.length >= 2) {
    const first = value[0];
    const last = value[value.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return value.slice(1, -1);
    }
  }
  return value;
}

const TEMPLATE_REFERENCE_REGEX = /\$\{[^}]*\}/;
const KUBERNETES_ENV_REFERENCE_REGEX = /\$\([^)]*\)/;
const SHELL_ENV_REFERENCE_REGEX = /(?:^|[^A-Za-z0-9_$])\$[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_])/;
const PERCENT_ENV_REFERENCE_REGEX = /(?:^|[^A-Za-z0-9_])%[A-Za-z_][A-Za-z0-9_]*%(?![A-Za-z0-9_])/;
const PLACEHOLDER_VALUE_REGEX =
  /(?:^|[\s._\-:/])(?:changeme|change[-_]?me|example|placeholder|redacted|undefined|null|none|xxx|todo|replace[-_]?me)(?:$|[\s._\-:/])/;
const PLACEHOLDER_ANGLE_REGEX = /^<[^<>]*>$/;
const PLACEHOLDER_STARS_REGEX = /^\*+$/;

function isEnvReference(value: string): boolean {
  return (
    TEMPLATE_REFERENCE_REGEX.test(value) ||
    KUBERNETES_ENV_REFERENCE_REGEX.test(value) ||
    SHELL_ENV_REFERENCE_REGEX.test(value) ||
    PERCENT_ENV_REFERENCE_REGEX.test(value)
  );
}

/**
 * True for empty values, template/env references (${...}, $(...), $VAR,
 * %VAR%), angle-bracket/stars placeholders and placeholder-shaped values
 * (changeme, change-me, your_/your- prefixes, example, placeholder,
 * redacted, undefined, null, none, xxx, todo, replace-me as a whole or
 * separator-delimited token). Strings that merely contain one of those words
 * without a token boundary (for example "xyzEXAMPLESecret") are not treated
 * as placeholders.
 */
export function isPlaceholderValue(value: string): boolean {
  const trimmed = stripSurroundingQuotes(value.trim()).trim();
  if (trimmed.length === 0) return true;
  if (PLACEHOLDER_ANGLE_REGEX.test(trimmed)) return true;
  if (PLACEHOLDER_STARS_REGEX.test(trimmed)) return true;
  if (isEnvReference(trimmed)) return true;
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('your_') || lower.startsWith('your-')) return true;
  return PLACEHOLDER_VALUE_REGEX.test(lower);
}

/** Result of a plaintext-secret heuristic match (never contains raw values). */
export interface PlaintextSecretMatch {
  /** Sensitive key name or curated pattern id; null when unknown. */
  keyName: string | null;
  /** maskSecret output (or the curated detector's masked value). */
  maskedValue: string;
}

// A key-like token followed by an assignment operator or whitespace. The
// lookbehind keeps the match at token boundaries; values are parsed
// separately so a non-sensitive key never consumes a nested sensitive one.
const ASSIGNMENT_KEY_REGEX =
  /(?<![A-Za-z0-9_.-])(?:--)?([A-Za-z_][A-Za-z0-9_.-]*)(?:[ \t]*[:=][ \t]*|[ \t]+)/g;

function findLineEnd(text: string, start: number): number {
  for (let index = start; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 10 || code === 13) return index;
  }
  return text.length;
}

/**
 * Context in which an assignment value is read. Shell punctuation trimming is
 * deliberately context-specific so it never corrupts values in other formats
 * or directives:
 * - `shell`: unquoted shell assignments in systemd `ExecStart*` directives and
 *   Dockerfile `RUN`/`CMD`/`ENTRYPOINT` instructions where trailing `;`, `&`,
 *   `|` and `,` can be command syntax (`KEY=value; cmd`, `KEY=value && cmd`,
 *   `KEY=value|cmd`).
 * - `environment`: systemd `Environment=` assignments, where `;`, `&` and `|`
 *   can trail a value but a comma `,` may separate entries or belong to the
 *   value and is never trimmed.
 * - `none` (default): every other format/directive keeps literal trailing
 *   punctuation.
 */
export type PlaintextSecretContext = 'none' | 'shell' | 'environment';

/** Options for findPlaintextSecretInText(). */
export interface PlaintextSecretOptions {
  /** Assignment parsing context; defaults to `none` (no punctuation trimming). */
  context?: PlaintextSecretContext;
}

// Shell command separators/terminators that can trail an unquoted assignment
// value (`KEY=value; cmd`, `KEY=value && cmd`, `KEY=value|cmd`) in shell
// command contexts. They are syntax, not part of the secret, so they must not
// leak into maskedValue. Closing braces/parens are deliberately not trimmed so
// env references such as `${DB_PASSWORD}` and `$(cmd)` keep their placeholder
// detection.
const SHELL_TRAILING_PUNCTUATION_REGEX = /[;,&|]+$/;
// systemd `Environment=` values can contain commas (and comma-separated
// entries), so only the shell terminators are trimmed there; commas stay.
const ENVIRONMENT_TRAILING_PUNCTUATION_REGEX = /[;&|]+$/;

function trimTrailingPunctuation(value: string, context: PlaintextSecretContext): string {
  switch (context) {
    case 'shell':
      return value.replace(SHELL_TRAILING_PUNCTUATION_REGEX, '');
    case 'environment':
      return value.replace(ENVIRONMENT_TRAILING_PUNCTUATION_REGEX, '');
    case 'none':
      return value;
  }
}

function readAssignmentValue(
  text: string,
  start: number,
  context: PlaintextSecretContext,
): string | null {
  if (start >= text.length) return null;
  const first = text[start];
  if (first === '"' || first === "'") {
    const end = findLineEnd(text, start);
    let close = -1;
    for (let index = start + 1; index < end; index += 1) {
      if (text[index] === first) {
        close = index;
        break;
      }
    }
    if (close === -1) return null;
    return text.slice(start + 1, close);
  }
  let end = start;
  while (end < text.length) {
    const ch = text[end];
    if (
      ch === undefined ||
      ch === ' ' ||
      ch === '\t' ||
      ch === '\r' ||
      ch === '\n' ||
      ch === '"' ||
      ch === "'"
    ) {
      break;
    }
    end += 1;
  }
  if (end === start) return null;
  return trimTrailingPunctuation(text.slice(start, end), context);
}

interface SecretCandidate {
  index: number;
  order: number;
  keyName: string | null;
  maskedValue: string;
}

/**
 * Detect a plaintext secret in directive/command text. Two deterministic
 * sources are combined: (a) sensitive-key assignment forms ("--password=x",
 * "password: y", "API_KEY=z") whose value is not a placeholder/env reference,
 * and (b) curated secret patterns via shared findSecretsInText(). The
 * candidate with the smallest character index wins (assignments win ties).
 * Only masked values are returned; raw values are never exposed.
 */
export function findPlaintextSecretInText(
  text: string,
  options: PlaintextSecretOptions = {},
): PlaintextSecretMatch | null {
  if (text.length === 0) return null;
  const context = options.context ?? 'none';
  const bestHolder: { value: SecretCandidate | null } = { value: null };
  const consider = (candidate: SecretCandidate): void => {
    const current = bestHolder.value;
    if (
      current === null ||
      candidate.index < current.index ||
      (candidate.index === current.index && candidate.order < current.order)
    ) {
      bestHolder.value = candidate;
    }
  };

  const keyRegex = new RegExp(ASSIGNMENT_KEY_REGEX.source, ASSIGNMENT_KEY_REGEX.flags);
  let found: RegExpExecArray | null;
  while ((found = keyRegex.exec(text)) !== null) {
    const matched = found[0];
    if (matched.length === 0) {
      keyRegex.lastIndex += 1;
      continue;
    }
    const key = found[1] ?? '';
    if (!isSensitiveKey(key)) continue;
    const rawValue = readAssignmentValue(text, keyRegex.lastIndex, context);
    if (rawValue === null) continue;
    const trimmedValue = stripSurroundingQuotes(rawValue.trim()).trim();
    if (trimmedValue.length === 0) continue;
    if (isPlaceholderValue(trimmedValue)) continue;
    const keyOffset = found.index + matched.indexOf(key);
    consider({
      index: keyOffset,
      order: 0,
      keyName: key.replace(/^--/, ''),
      maskedValue: maskSecret(rawValue),
    });
  }

  for (const match of findSecretsInText(text)) {
    consider({
      index: match.offset,
      order: 1,
      keyName: match.keyName ?? match.patternId,
      maskedValue: match.maskedValue,
    });
  }

  const best = bestHolder.value;
  return best === null ? null : { keyName: best.keyName, maskedValue: best.maskedValue };
}

/** Deterministic string comparator (locale-independent). */
export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
