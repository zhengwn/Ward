import type { Evidence, FindingDraft, JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type {
  ElectronAutoUpdateFactData,
  ElectronCertValidationFactData,
  ElectronContextBridgeFactData,
  ElectronNavigationFactData,
  ElectronOpenExternalFactData,
  ElectronSecretFactData,
  ElectronWebPreferencesFactData,
  HtmlCspMetaFactData,
} from '../../rules/facts.js';
import type { RuleFact } from '../../rules/types.js';
import {
  redactSecretsInJsonValue,
  redactSecretsInText,
  scanSecretsInText,
} from '../shared/secrets.js';
import { lineColumnAt, boundText } from '../shared/text.js';

/** One scanned text source: a relative path (electron-app) or an ASAR entry. */
export interface ScannedSource {
  /** Evidence/fact file label: relative path or "<archive basename>:<entry path>". */
  label: string;
  /** Path inside the target used for extension checks: relative path or entry path. */
  entryPath: string;
  content: string;
}

/** Observation counts per electron category (output.data.observations shape). */
export interface ElectronObservationCounts {
  webPreferences: number;
  csp: number;
  contextBridge: number;
  navigation: number;
  openExternal: number;
  certValidation: number;
  autoUpdate: number;
  secrets: number;
}

/** Result of running all static electron detectors over scanned sources. */
export interface ElectronAnalysis {
  observations: FindingDraft[];
  facts: RuleFact[];
  counts: ElectronObservationCounts;
  packageParseError: string | null;
  /** True when secret findings were capped or adjacent PEM headers were merged. */
  truncated: boolean;
  /** Secret-scan run limitations (cap reached / merged PEM headers). */
  limitations: string[];
}

/** Maximum secret observation findings emitted per electron_audit run. */
export const MAX_ELECTRON_SECRET_FINDINGS = 1000;

interface Bucket {
  observations: FindingDraft[];
  facts: RuleFact[];
}

function createBucket(): Bucket {
  return { observations: [], facts: [] };
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function uniqueSorted(values: string[]): string[] {
  return [...new Set(values)].sort(compareStrings);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toJsonObject(payload: object): JsonObject {
  return payload as unknown as JsonObject;
}

function record(
  bucket: Bucket,
  id: string,
  kind: string,
  title: string,
  data: JsonObject,
  evidence: Evidence[],
  factKind?: string,
): void {
  const observation: FindingDraft = {
    id,
    findingType: 'observation',
    kind,
    title,
    data,
    evidence,
  };
  bucket.observations.push(observation);
  if (factKind !== undefined) {
    bucket.facts.push({ kind: factKind, observationId: id, data });
  }
}

/** Bounded (<=200) secret-redacted single-line snippet around a character index. */
function lineSnippet(content: string, index: number, maxLength = 200): string {
  const clamped = Math.max(0, Math.min(index, content.length));
  let start = clamped;
  while (start > 0 && content.charCodeAt(start - 1) !== 10) start -= 1;
  let end = clamped;
  while (end < content.length && content.charCodeAt(end) !== 10) end += 1;
  const rawLine = content.slice(start, end).replace(/\r$/, '').trim();
  return boundText(redactSecretsInText(rawLine, { extendedAssignments: true }), maxLength);
}

interface LocatedEvidence {
  line: number;
  column: number;
  evidence: Evidence;
}

function locationEvidence(
  source: ScannedSource,
  index: number,
  note: string,
  snippetOverride?: string,
): LocatedEvidence {
  const { line, column } = lineColumnAt(source.content, index);
  const snippet = snippetOverride ?? lineSnippet(source.content, index);
  return {
    line,
    column,
    evidence: {
      kind: 'location',
      source: source.label,
      location: { line, column },
      snippet,
      note,
    },
  };
}

function extensionOf(entryPath: string): string {
  const base = entryPath.slice(entryPath.lastIndexOf('/') + 1);
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return '';
  return base.slice(dot).toLowerCase();
}

function firstNonWhitespaceIndex(content: string): number {
  for (let i = 0; i < content.length; i += 1) {
    const code = content.charCodeAt(i);
    if (code !== 32 && code !== 9 && code !== 10 && code !== 13 && code !== 12 && code !== 11) {
      return i;
    }
  }
  return 0;
}

// ---------------------------------------------------------------------------
// webPreferences
// ---------------------------------------------------------------------------

type WebPreferenceOptionKey =
  | 'nodeIntegration'
  | 'contextIsolation'
  | 'sandbox'
  | 'webSecurity'
  | 'allowRunningInsecureContent'
  | 'enableRemoteModule';

const WEB_PREFERENCES_REGEX = /webPreferences\s*:\s*\{([^{}]*)\}/g;
const WEB_PREFERENCE_OPTION_REGEX =
  /\b(nodeIntegration|contextIsolation|sandbox|webSecurity|allowRunningInsecureContent|enableRemoteModule)\s*:\s*(true|false)\b/g;
const PRELOAD_REGEX = /\bpreload\s*:\s*(["'\x60])([^"'\x60\r\n]+)\1/;

function collectWebPreferences(sources: ScannedSource[], bucket: Bucket): number {
  let count = 0;
  for (const source of sources) {
    const blockRegex = new RegExp(WEB_PREFERENCES_REGEX.source, WEB_PREFERENCES_REGEX.flags);
    let match: RegExpExecArray | null;
    while ((match = blockRegex.exec(source.content)) !== null) {
      const body = match[1] ?? '';
      const found = new Map<WebPreferenceOptionKey, boolean>();
      const optionRegex = new RegExp(
        WEB_PREFERENCE_OPTION_REGEX.source,
        WEB_PREFERENCE_OPTION_REGEX.flags,
      );
      let optionMatch: RegExpExecArray | null;
      while ((optionMatch = optionRegex.exec(body)) !== null) {
        const key = optionMatch[1] as WebPreferenceOptionKey;
        const value = optionMatch[2] === 'true';
        if (!found.has(key)) found.set(key, value);
      }
      const preloadMatch = PRELOAD_REGEX.exec(body);
      const preload =
        preloadMatch === null
          ? null
          : boundText(
              redactSecretsInText(preloadMatch[2] ?? '', { extendedAssignments: true }),
              256,
            );
      count += 1;
      const id = 'electron_audit:obs:web-preferences-' + String(count);
      const located = locationEvidence(
        source,
        match.index,
        'webPreferences object parsed from a single-level static regex; absent options stay null and Electron defaults are not evaluated.',
      );
      const payload = {
        file: source.label,
        line: located.line,
        column: located.column,
        nodeIntegration: found.get('nodeIntegration') ?? null,
        contextIsolation: found.get('contextIsolation') ?? null,
        sandbox: found.get('sandbox') ?? null,
        webSecurity: found.get('webSecurity') ?? null,
        allowRunningInsecureContent: found.get('allowRunningInsecureContent') ?? null,
        enableRemoteModule: found.get('enableRemoteModule') ?? null,
        preload,
      } satisfies ElectronWebPreferencesFactData;
      record(
        bucket,
        id,
        FACT_KINDS.ELECTRON_WEB_PREFERENCES,
        'webPreferences block in ' + source.label + ':' + String(located.line),
        toJsonObject(payload),
        [located.evidence],
        FACT_KINDS.ELECTRON_WEB_PREFERENCES,
      );
    }
  }
  return count;
}

// ---------------------------------------------------------------------------
// CSP meta tags
// ---------------------------------------------------------------------------

function isHtmlLikeSource(source: ScannedSource): boolean {
  const ext = extensionOf(source.entryPath);
  if (ext === '.html' || ext === '.htm') return true;
  if (ext === '.jsx' || ext === '.tsx') return /<meta\b|<html\b|<head\b/i.test(source.content);
  return false;
}

function parseTagAttributes(tagText: string): Map<string, string> {
  const attributes = new Map<string, string>();
  const attrRegex = /([A-Za-z_:][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let match: RegExpExecArray | null;
  while ((match = attrRegex.exec(tagText)) !== null) {
    const name = (match[1] ?? '').toLowerCase();
    const value = match[2] ?? match[3] ?? match[4] ?? '';
    if (!attributes.has(name)) attributes.set(name, value);
  }
  return attributes;
}

interface CspMetaTag {
  index: number;
  text: string;
  attributes: Map<string, string>;
}

function findCspMeta(content: string): CspMetaTag | null {
  const tagRegex = /<meta\b[^>]*>/gi;
  let match: RegExpExecArray | null;
  while ((match = tagRegex.exec(content)) !== null) {
    const tagText = match[0];
    const attributes = parseTagAttributes(tagText);
    let httpEquiv: string | undefined;
    for (const [key, value] of attributes) {
      if (key === 'http-equiv' || key === 'httpequiv') {
        httpEquiv = value;
        break;
      }
    }
    if (httpEquiv === undefined || httpEquiv.trim().toLowerCase() !== 'content-security-policy') {
      continue;
    }
    return { index: match.index, text: tagText, attributes };
  }
  return null;
}

function cspHasWildcard(content: string): boolean {
  for (const directive of content.split(';')) {
    for (const token of directive.trim().split(/\s+/)) {
      if (token === '*') return true;
    }
  }
  return false;
}

function collectCsp(sources: ScannedSource[], bucket: Bucket): number {
  let count = 0;
  for (const source of sources) {
    if (!isHtmlLikeSource(source)) continue;
    const csp = findCspMeta(source.content);
    count += 1;
    const id = 'electron_audit:obs:csp-' + String(count);
    if (csp === null) {
      const located = locationEvidence(
        source,
        firstNonWhitespaceIndex(source.content),
        'No <meta http-equiv="Content-Security-Policy"> tag was found in this HTML document.',
      );
      const payload = {
        file: source.label,
        line: located.line,
        column: located.column,
        hasMetaCsp: false,
        content: null,
        hasUnsafeInline: false,
        hasWildcard: false,
      } satisfies HtmlCspMetaFactData;
      record(
        bucket,
        id,
        FACT_KINDS.ELECTRON_HTML_CSP,
        'Missing Content-Security-Policy meta tag in ' + source.label,
        toJsonObject(payload),
        [located.evidence],
        FACT_KINDS.ELECTRON_HTML_CSP,
      );
      continue;
    }
    const rawContent = csp.attributes.get('content') ?? null;
    const boundedContent =
      rawContent === null
        ? null
        : boundText(redactSecretsInText(rawContent, { extendedAssignments: true }), 512);
    const hasUnsafeInline = rawContent !== null && /\bunsafe-inline\b/i.test(rawContent);
    const hasWildcard = rawContent !== null && cspHasWildcard(rawContent);
    const snippet = boundText(
      redactSecretsInText(csp.text.replace(/\s+/g, ' ').trim(), { extendedAssignments: true }),
      200,
    );
    const located = locationEvidence(
      source,
      csp.index,
      'Content-Security-Policy meta tag found; content is bounded to 512 characters and checked for unsafe-inline and a bare * source expression.',
      snippet,
    );
    const payload = {
      file: source.label,
      line: located.line,
      column: located.column,
      hasMetaCsp: true,
      content: boundedContent,
      hasUnsafeInline,
      hasWildcard,
    } satisfies HtmlCspMetaFactData;
    record(
      bucket,
      id,
      FACT_KINDS.ELECTRON_HTML_CSP,
      'Content-Security-Policy meta tag in ' + source.label + ':' + String(located.line),
      toJsonObject(payload),
      [located.evidence],
      FACT_KINDS.ELECTRON_HTML_CSP,
    );
  }
  return count;
}

// ---------------------------------------------------------------------------
// contextBridge
// ---------------------------------------------------------------------------

const CONTEXT_BRIDGE_REGEX =
  /contextBridge\s*\.\s*exposeInMainWorld\s*\(\s*(["'\x60])([^"'\x60\r\n]+)\1\s*,\s*/g;
const GENERIC_PASSTHROUGH_PRIMARY = /ipcRenderer\s*\.\s*(?:send|invoke)\s*\(\s*channel\b/;
const GENERIC_PASSTHROUGH_SECONDARY = /\b(?:send|invoke)\s*:\s*\([^)]*channel\b/;
const DANGEROUS_MODULE_IDENTIFIERS = ['shell', 'fs', 'child_process', 'require', 'exec'] as const;

function extractBoundedCall(content: string, openParenIndex: number, maxLength: number): string {
  if (openParenIndex < 0 || openParenIndex >= content.length) return '';
  let depth = 0;
  let quote: string | null = null;
  let end = Math.min(content.length, openParenIndex + 1 + maxLength);
  for (let i = openParenIndex; i < content.length && i - openParenIndex <= maxLength; i += 1) {
    const ch = content.charAt(i);
    if (quote !== null) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === String.fromCharCode(96)) {
      quote = ch;
      continue;
    }
    if (ch === '(') {
      depth += 1;
      continue;
    }
    if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        end = i;
        break;
      }
    }
  }
  const sliceEnd = Math.min(end, openParenIndex + 1 + maxLength);
  return content.slice(openParenIndex + 1, sliceEnd);
}

function isQuoteChar(ch: string): boolean {
  return ch === '"' || ch === "'" || ch === String.fromCharCode(96);
}

function secondArgumentText(callText: string): string {
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < callText.length; i += 1) {
    const ch = callText.charAt(i);
    if (quote !== null) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (isQuoteChar(ch)) {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth += 1;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      if (depth > 0) depth -= 1;
      continue;
    }
    if (ch === ',' && depth === 0) return callText.slice(i + 1).trim();
  }
  return callText.trim();
}

function exposesIpcRendererDirectly(secondArgument: string): boolean {
  const trimmed = secondArgument.trim();
  if (/^ipcRenderer\s*[,)]*$/.test(trimmed)) return true;
  if (/\bipcRenderer\s*:/.test(trimmed)) return true;
  if (/(?:^|[{,]\s*)ipcRenderer\s*(?=[,}])/.test(trimmed)) return true;
  if (/:\s*ipcRenderer\s*(?=[,}])/.test(trimmed)) return true;
  return false;
}

function collectContextBridge(sources: ScannedSource[], bucket: Bucket): number {
  let count = 0;
  for (const source of sources) {
    const bridgeRegex = new RegExp(CONTEXT_BRIDGE_REGEX.source, CONTEXT_BRIDGE_REGEX.flags);
    let match: RegExpExecArray | null;
    while ((match = bridgeRegex.exec(source.content)) !== null) {
      const apiName = boundText(
        redactSecretsInText(match[2] ?? '', { extendedAssignments: true }),
        120,
      );
      const openParen = source.content.indexOf('(', match.index);
      const callText = extractBoundedCall(source.content, openParen, 600);
      const secondArgument = secondArgumentText(callText);
      const exposesIpcRenderer = exposesIpcRendererDirectly(secondArgument);
      const genericIpcPassthrough =
        GENERIC_PASSTHROUGH_PRIMARY.test(callText) || GENERIC_PASSTHROUGH_SECONDARY.test(callText);
      const dangerousModules = DANGEROUS_MODULE_IDENTIFIERS.filter((identifier) =>
        new RegExp('\\b' + identifier + '\\b').test(secondArgument),
      )
        .slice()
        .sort(compareStrings);
      count += 1;
      const id = 'electron_audit:obs:context-bridge-' + String(count);
      const located = locationEvidence(
        source,
        match.index,
        'contextBridge.exposeInMainWorld("' +
          apiName +
          '", ...) analyzed with bounded static heuristics over at most 600 characters of call text (direct ipcRenderer exposure, arbitrary channel passthrough, dangerous module identifiers).',
      );
      const payload = {
        file: source.label,
        line: located.line,
        column: located.column,
        apiName,
        exposesIpcRenderer,
        genericIpcPassthrough,
        dangerousModules,
      } satisfies ElectronContextBridgeFactData;
      record(
        bucket,
        id,
        FACT_KINDS.ELECTRON_CONTEXT_BRIDGE,
        'contextBridge.exposeInMainWorld("' +
          apiName +
          '") in ' +
          source.label +
          ':' +
          String(located.line),
        toJsonObject(payload),
        [located.evidence],
        FACT_KINDS.ELECTRON_CONTEXT_BRIDGE,
      );
    }
  }
  return count;
}

// ---------------------------------------------------------------------------
// shell.openExternal
// ---------------------------------------------------------------------------

const OPEN_EXTERNAL_REGEX = /shell\s*\.\s*openExternal\s*\(/g;

function extractFirstArgument(content: string, openParenIndex: number, maxScan = 1000): string {
  if (openParenIndex < 0 || openParenIndex >= content.length) return '';
  let depth = 0;
  let quote: string | null = null;
  const start = openParenIndex + 1;
  const limit = Math.min(content.length, start + maxScan);
  for (let i = start; i < limit; i += 1) {
    const ch = content.charAt(i);
    if (quote !== null) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (isQuoteChar(ch)) {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth += 1;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) return content.slice(start, i);
      depth -= 1;
      continue;
    }
    if (ch === ',' && depth === 0) return content.slice(start, i);
  }
  return content.slice(start, limit);
}

function literalStringValue(argument: string): string | null {
  if (argument.length < 2) return null;
  const quote = argument.charAt(0);
  if (!isQuoteChar(quote)) return null;
  if (argument.charAt(argument.length - 1) !== quote) return null;
  const inner = argument.slice(1, -1);
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner.charAt(i);
    if (ch === '\\') {
      i += 1;
      continue;
    }
    if (ch === quote) return null;
    if (quote === String.fromCharCode(96) && ch === '$' && inner.charAt(i + 1) === '{') {
      return null;
    }
  }
  return inner;
}

function urlSchemeOf(value: string): 'http' | 'https' | 'file' | 'other' | null {
  const match = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(value.trim());
  if (match === null) return null;
  const scheme = (match[1] ?? '').toLowerCase();
  if (scheme === 'http') return 'http';
  if (scheme === 'https') return 'https';
  if (scheme === 'file') return 'file';
  return 'other';
}

function collectOpenExternal(sources: ScannedSource[], bucket: Bucket): number {
  let count = 0;
  for (const source of sources) {
    const externalRegex = new RegExp(OPEN_EXTERNAL_REGEX.source, OPEN_EXTERNAL_REGEX.flags);
    let match: RegExpExecArray | null;
    while ((match = externalRegex.exec(source.content)) !== null) {
      const openParen = match.index + match[0].lastIndexOf('(');
      const rawArgument = extractFirstArgument(source.content, openParen).trim();
      const literalValue = literalStringValue(rawArgument);
      const isLiteral = literalValue !== null;
      const literalUrlScheme = literalValue === null ? null : urlSchemeOf(literalValue);
      const argument = boundText(
        redactSecretsInText(rawArgument, { extendedAssignments: true }),
        200,
      );
      count += 1;
      const id = 'electron_audit:obs:open-external-' + String(count);
      const located = locationEvidence(
        source,
        match.index,
        isLiteral
          ? 'shell.openExternal call: first argument is a string literal (scheme ' +
              (literalUrlScheme ?? 'none') +
              ').'
          : 'shell.openExternal call: first argument is dynamic (not a plain string literal).',
      );
      const payload = {
        file: source.label,
        line: located.line,
        column: located.column,
        argument,
        isLiteral,
        literalUrlScheme,
      } satisfies ElectronOpenExternalFactData;
      record(
        bucket,
        id,
        FACT_KINDS.ELECTRON_OPEN_EXTERNAL,
        'shell.openExternal(' +
          (isLiteral ? 'string literal' : 'dynamic argument') +
          ') in ' +
          source.label +
          ':' +
          String(located.line),
        toJsonObject(payload),
        [located.evidence],
        FACT_KINDS.ELECTRON_OPEN_EXTERNAL,
      );
    }
  }
  return count;
}

// ---------------------------------------------------------------------------
// certificate validation indicators
// ---------------------------------------------------------------------------

interface CertOccurrence {
  index: number;
  indicator: ElectronCertValidationFactData['indicator'];
  note: string;
}

function collectCertValidation(sources: ScannedSource[], bucket: Bucket): number {
  let count = 0;
  for (const source of sources) {
    const occurrences: CertOccurrence[] = [];
    const certificateErrorRegex = /\.on\s*\(\s*["'\x60]certificate-error["'\x60]/g;
    let match: RegExpExecArray | null;
    while ((match = certificateErrorRegex.exec(source.content)) !== null) {
      const windowText = source.content.slice(match.index, match.index + 500);
      if (/callback\s*\(\s*true\s*\)/.test(windowText)) {
        occurrences.push({
          index: match.index,
          indicator: 'certificate-error-allow',
          note: "A 'certificate-error' handler appears to call callback(true) within 500 characters, allowing untrusted certificates (heuristic).",
        });
      }
    }
    const verifyProcRegex = /\bsetCertificateVerifyProc\s*\(/g;
    while ((match = verifyProcRegex.exec(source.content)) !== null) {
      const windowText = source.content.slice(match.index, match.index + 500);
      if (/callback\s*\(\s*0\s*\)|=>\s*0(?![0-9.])|\breturn\s+0(?![0-9.])/.test(windowText)) {
        occurrences.push({
          index: match.index,
          indicator: 'set-certificate-verify-proc-zero',
          note: 'setCertificateVerifyProc appears to accept/return 0 (success) within 500 characters, bypassing certificate verification errors (heuristic).',
        });
      }
    }
    const rejectUnauthorizedRegex = /(?:\b|["'])rejectUnauthorized(?:["'])?\s*:\s*false\b/g;
    while ((match = rejectUnauthorizedRegex.exec(source.content)) !== null) {
      occurrences.push({
        index: match.index,
        indicator: 'reject-unauthorized-false',
        note: 'Literal rejectUnauthorized: false disables TLS certificate validation for this request or agent (static pattern match).',
      });
    }
    occurrences.sort((a, b) => a.index - b.index);
    for (const occurrence of occurrences) {
      count += 1;
      const id = 'electron_audit:obs:cert-validation-' + String(count);
      const located = locationEvidence(source, occurrence.index, occurrence.note);
      const payload = {
        file: source.label,
        line: located.line,
        column: located.column,
        indicator: occurrence.indicator,
      } satisfies ElectronCertValidationFactData;
      record(
        bucket,
        id,
        FACT_KINDS.ELECTRON_CERT_VALIDATION,
        'Certificate validation bypass indicator (' +
          occurrence.indicator +
          ') in ' +
          source.label +
          ':' +
          String(located.line),
        toJsonObject(payload),
        [located.evidence],
        FACT_KINDS.ELECTRON_CERT_VALIDATION,
      );
    }
  }
  return count;
}

// ---------------------------------------------------------------------------
// navigation posture (app-level)
// ---------------------------------------------------------------------------

const NAVIGATION_SOURCE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.tsx',
  '.html',
  '.htm',
]);

function collectNavigation(sources: ScannedSource[], bucket: Bucket): number {
  const navigationSources = sources.filter((source) =>
    NAVIGATION_SOURCE_EXTENSIONS.has(extensionOf(source.entryPath)),
  );
  const mainFiles = uniqueSorted(
    navigationSources
      .filter((source) => /\bBrowserWindow\b/.test(source.content))
      .map((source) => source.label),
  );
  if (mainFiles.length === 0) return 0;
  const hasWillNavigate = navigationSources.some((source) =>
    /\.(?:on|once)\s*\(\s*["'\x60]will-navigate["'\x60]/.test(source.content),
  );
  const hasWindowOpenHandler = navigationSources.some((source) =>
    /setWindowOpenHandler\s*\(/.test(source.content),
  );
  const hasPermissionRequestHandler = navigationSources.some((source) =>
    /setPermissionRequestHandler\s*\(/.test(source.content),
  );
  const loadsHttpUrl = navigationSources.some((source) =>
    /loadURL\s*\(\s*["'\x60]http:\/\//i.test(source.content),
  );
  const evidence: Evidence[] = mainFiles.map((label) => ({
    kind: 'file',
    source: label,
    note: 'References BrowserWindow; scanned for navigation and permission handlers.',
  }));
  const payload = {
    mainFiles,
    hasWillNavigate,
    hasWindowOpenHandler,
    hasPermissionRequestHandler,
    loadsHttpUrl,
  } satisfies ElectronNavigationFactData;
  record(
    bucket,
    'electron_audit:obs:navigation-1',
    FACT_KINDS.ELECTRON_NAVIGATION,
    'BrowserWindow navigation posture across ' + String(mainFiles.length) + ' main-process file(s)',
    toJsonObject(payload),
    evidence,
    FACT_KINDS.ELECTRON_NAVIGATION,
  );
  return 1;
}

// ---------------------------------------------------------------------------
// auto-update (app-level)
// ---------------------------------------------------------------------------

const FEED_URL_PATTERNS: readonly RegExp[] = [
  /setFeedURL\s*\([^)]{0,300}?["'\x60]((?:https?):\/\/[^"'\x60\s]+)["'\x60]/i,
  /\bfeedUrl\s*[:=]\s*["'\x60]((?:https?):\/\/[^"'\x60\s]+)["'\x60]/i,
  /\burl\s*:\s*["'\x60]((?:https?):\/\/[^"'\x60\s]+)["'\x60]/i,
];

function firstFeedUrlCandidate(content: string): string | null {
  let best: { index: number; url: string } | null = null;
  for (const pattern of FEED_URL_PATTERNS) {
    const regex = new RegExp(pattern.source, pattern.flags);
    const match = regex.exec(content);
    if (match === null || match[1] === undefined) continue;
    if (best === null || match.index < best.index) {
      best = { index: match.index, url: match[1] };
    }
  }
  return best === null ? null : best.url;
}

function collectAutoUpdate(sources: ScannedSource[], bucket: Bucket): number {
  const updaterFiles = uniqueSorted(
    sources
      .filter((source) => /\bautoUpdater\b|electron-updater/.test(source.content))
      .map((source) => source.label),
  );
  if (updaterFiles.length === 0) return 0;
  let feedUrl: string | null = null;
  let feedScheme: 'http' | 'https' | null = null;
  for (const source of sources) {
    const candidate = firstFeedUrlCandidate(source.content);
    if (candidate === null) continue;
    feedUrl = boundText(redactSecretsInText(candidate, { extendedAssignments: true }), 256);
    const lower = candidate.toLowerCase();
    feedScheme = lower.startsWith('https://')
      ? 'https'
      : lower.startsWith('http://')
        ? 'http'
        : null;
    break;
  }
  let allowDowngrade: boolean | null = null;
  const downgradeRegex = /\ballowDowngrade\s*[:=]\s*(true|false)\b/;
  for (const source of sources) {
    const match = downgradeRegex.exec(source.content);
    if (match !== null) {
      allowDowngrade = match[1] === 'true';
      break;
    }
  }
  const hasSignatureVerification = sources.some((source) =>
    /\b(?:verifyUpdateCodeSignature|verifyUpdateSignature|verifySignature)\b/.test(source.content),
  );
  const evidence: Evidence[] = updaterFiles.map((label) => ({
    kind: 'file',
    source: label,
    note: 'References auto-update (autoUpdater / electron-updater); scanned for feed URL, allowDowngrade and signature-verification settings.',
  }));
  const payload = {
    files: updaterFiles,
    feedUrl,
    feedScheme,
    allowDowngrade,
    hasSignatureVerification,
  } satisfies ElectronAutoUpdateFactData;
  record(
    bucket,
    'electron_audit:obs:auto-update-1',
    FACT_KINDS.ELECTRON_AUTO_UPDATE,
    'Auto-updater configuration across ' + String(updaterFiles.length) + ' file(s)',
    toJsonObject(payload),
    evidence,
    FACT_KINDS.ELECTRON_AUTO_UPDATE,
  );
  return 1;
}

// ---------------------------------------------------------------------------
// embedded secrets (masked only)
// ---------------------------------------------------------------------------

interface SecretCollectionResult {
  count: number;
  truncated: boolean;
  limitations: string[];
}

function collectSecrets(sources: ScannedSource[], bucket: Bucket): SecretCollectionResult {
  let count = 0;
  let mergedPrivateKeyHeaders = 0;
  let truncated = false;
  let capReported = false;
  const limitations: string[] = [];
  const noteCap = (): void => {
    truncated = true;
    if (capReported) return;
    capReported = true;
    limitations.push(
      'Secret findings are capped at ' +
        String(MAX_ELECTRON_SECRET_FINDINGS) +
        ' per run; remaining secret matches were not emitted (output is marked truncated).',
    );
  };
  for (const source of sources) {
    const remaining = MAX_ELECTRON_SECRET_FINDINGS - count;
    if (remaining <= 0) {
      noteCap();
      continue;
    }
    const scan = scanSecretsInText(source.content, {
      maxMatches: remaining,
      extendedAssignments: true,
    });
    if (scan.mergedPrivateKeyHeaders > 0) {
      mergedPrivateKeyHeaders += scan.mergedPrivateKeyHeaders;
      truncated = true;
    }
    if (scan.capped) noteCap();
    for (const match of scan.matches) {
      count += 1;
      const id = 'electron_audit:obs:secret-' + String(count);
      const { line, column } = lineColumnAt(source.content, match.offset);
      const snippet = lineSnippet(source.content, match.offset);
      const evidence: Evidence = {
        kind: 'location',
        source: source.label,
        location: { line, column },
        snippet,
        note:
          'Secret pattern "' +
          match.label +
          '" matched' +
          (match.keyName !== undefined ? ' for key "' + match.keyName + '"' : '') +
          '; value masked as "' +
          match.maskedValue +
          '".',
      };
      const payload = {
        patternId: match.patternId,
        category: match.category,
        label: match.label,
        file: source.label,
        line,
        column,
        maskedValue: match.maskedValue,
        ...(match.keyName !== undefined ? { keyName: match.keyName } : {}),
      } satisfies ElectronSecretFactData;
      record(
        bucket,
        id,
        FACT_KINDS.ELECTRON_SECRET,
        'Embedded secret (' + match.label + ') in ' + source.label + ':' + String(line),
        toJsonObject(payload),
        [evidence],
        FACT_KINDS.ELECTRON_SECRET,
      );
    }
  }
  if (mergedPrivateKeyHeaders > 0) {
    limitations.push(
      'Merged ' +
        String(mergedPrivateKeyHeaders) +
        ' adjacent unterminated private-key header(s) into a single finding during secret scanning; repeated unclosed PEM headers are reported once and output is marked truncated.',
    );
  }
  return { count, truncated, limitations };
}

// ---------------------------------------------------------------------------
// optional package.json observation
// ---------------------------------------------------------------------------

interface PackageObservationResult {
  observation: FindingDraft | null;
  parseError: string | null;
}

function readRedactedString(
  recordObject: Record<string, unknown>,
  key: string,
  maxLength: number,
): string | null {
  const value = recordObject[key];
  return typeof value === 'string'
    ? boundText(redactSecretsInText(value, { extendedAssignments: true }), maxLength)
    : null;
}

function dependencySpecifier(recordObject: Record<string, unknown>, name: string): string | null {
  for (const scope of [
    'dependencies',
    'devDependencies',
    'peerDependencies',
    'optionalDependencies',
  ]) {
    const deps = recordObject[scope];
    if (!isPlainObject(deps)) continue;
    const value = deps[name];
    if (typeof value === 'string') {
      return boundText(redactSecretsInText(value, { extendedAssignments: true }), 120);
    }
  }
  return null;
}

function collectPackageObservation(sources: ScannedSource[]): PackageObservationResult {
  const source = sources.find((candidate) => candidate.entryPath === 'package.json');
  if (source === undefined) return { observation: null, parseError: null };
  const snippet = boundText(
    redactSecretsInText(source.content, { extendedAssignments: true }),
    200,
  );
  let parseError: string | null = null;
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(source.content);
  } catch (error) {
    parseError = boundText(
      redactSecretsInText(errorMessage(error), { extendedAssignments: true }),
      200,
    );
  }
  if (parseError === null && !isPlainObject(parsed)) {
    parsed = null;
    parseError = 'package.json root is not a JSON object';
  }
  const recordObject = isPlainObject(parsed) ? parsed : {};
  const valid = parseError === null;
  const data: JsonObject = {
    file: source.label,
    valid,
    parseError,
    name: readRedactedString(recordObject, 'name', 120),
    version: readRedactedString(recordObject, 'version', 120),
    main: readRedactedString(recordObject, 'main', 200),
    electron: dependencySpecifier(recordObject, 'electron'),
    electronUpdater: dependencySpecifier(recordObject, 'electron-updater'),
  };
  const evidence: Evidence = {
    kind: 'json',
    source: source.label,
    location: { line: 1, column: 1 },
    snippet,
    note: valid
      ? 'package.json metadata (name, version, main and electron/electron-updater dependency specifiers); context only, not evaluated by rules.'
      : 'package.json could not be parsed as a JSON object; the bounded redacted excerpt is shown for reference.',
  };
  const observation: FindingDraft = {
    id: 'electron_audit:obs:package',
    findingType: 'observation',
    kind: 'electron.package',
    title: 'package.json metadata in ' + source.label,
    data,
    evidence: [evidence],
  };
  return { observation, parseError };
}

/**
 * Run every electron detector over scanned sources (already sorted and
 * bounded by the caller) and return observation drafts, rule facts and
 * per-category counts. Pure and deterministic: no I/O, no clock, no network.
 */
export function analyzeSources(sources: ScannedSource[]): ElectronAnalysis {
  const webPreferencesBucket = createBucket();
  const cspBucket = createBucket();
  const contextBridgeBucket = createBucket();
  const navigationBucket = createBucket();
  const openExternalBucket = createBucket();
  const certBucket = createBucket();
  const autoUpdateBucket = createBucket();
  const secretBucket = createBucket();

  const counts: ElectronObservationCounts = {
    webPreferences: collectWebPreferences(sources, webPreferencesBucket),
    csp: collectCsp(sources, cspBucket),
    contextBridge: collectContextBridge(sources, contextBridgeBucket),
    navigation: collectNavigation(sources, navigationBucket),
    openExternal: collectOpenExternal(sources, openExternalBucket),
    certValidation: collectCertValidation(sources, certBucket),
    autoUpdate: collectAutoUpdate(sources, autoUpdateBucket),
    secrets: 0,
  };
  const secretCollection = collectSecrets(sources, secretBucket);
  counts.secrets = secretCollection.count;
  const packaged = collectPackageObservation(sources);

  const observations: FindingDraft[] = [
    ...webPreferencesBucket.observations,
    ...cspBucket.observations,
    ...contextBridgeBucket.observations,
    ...navigationBucket.observations,
    ...openExternalBucket.observations,
    ...certBucket.observations,
    ...autoUpdateBucket.observations,
    ...secretBucket.observations,
  ];
  if (packaged.observation !== null) observations.push(packaged.observation);
  const facts: RuleFact[] = [
    ...webPreferencesBucket.facts,
    ...cspBucket.facts,
    ...contextBridgeBucket.facts,
    ...navigationBucket.facts,
    ...openExternalBucket.facts,
    ...certBucket.facts,
    ...autoUpdateBucket.facts,
    ...secretBucket.facts,
  ];
  return redactSecretsInJsonValue(
    {
      observations,
      facts,
      counts,
      packageParseError: packaged.parseError,
      truncated: secretCollection.truncated,
      limitations: secretCollection.limitations,
    },
    {
      extendedAssignments: true,
      preserveKeys: ['id', 'observationId', 'references'],
    },
  );
}
