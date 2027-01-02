import path from 'node:path';
import { redactSecretsInText } from '../shared/secrets.js';
import { boundText } from '../shared/text.js';
import { sanitizeErrorText } from './snippet.js';

export interface SourceMappingDirective {
  /** Raw mapping URL as written after sourceMappingURL= (unbounded; caller bounds). */
  url: string;
  /** Character offset of the comment marker ("//" or "/*"). */
  offset: number;
}

export interface SourceMapContentEntry {
  /** sources[i] label, or "sources[i]" when sources[i] is missing/non-string. */
  sourceLabel: string;
  content: string;
}

export interface SourceMapParseResult {
  ok: boolean;
  /** Bounded, secret-redacted parse/schema error (<= 200 chars) or null. */
  error: string | null;
  /** Number of entries in map.sources (0 when absent). */
  sourcesCount: number;
  /** True when at least one non-empty string exists in sourcesContent. */
  hasSourcesContent: boolean;
  /** Non-empty sourcesContent entries paired with their source labels. */
  contents: SourceMapContentEntry[];
}

const DIRECTIVE_REGEX =
  /(?:\/\/[#@]\s*sourceMappingURL=([^\s'"]+)|\/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*\/)/g;

const MAX_MAPPING_URL_LENGTH = 256;

/** Find line-comment and block-comment sourceMappingURL directives. */
export function findSourceMappingDirectives(content: string): SourceMappingDirective[] {
  const directives: SourceMappingDirective[] = [];
  const regex = new RegExp(DIRECTIVE_REGEX.source, DIRECTIVE_REGEX.flags);
  let found: RegExpExecArray | null;
  while ((found = regex.exec(content)) !== null) {
    if (found[0].length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    const rawUrl = (found[1] ?? found[2] ?? '').trim();
    if (rawUrl.length === 0) continue;
    directives.push({ url: rawUrl, offset: found.index });
  }
  return directives;
}

function failedParse(error: string): SourceMapParseResult {
  return {
    ok: false,
    error: sanitizeErrorText(error) || 'invalid source map',
    sourcesCount: 0,
    hasSourcesContent: false,
    contents: [],
  };
}

/**
 * Bounded JSON parse of a .map file. Invalid JSON, non-object top level or
 * non-array sources/sourcesContent produce a bounded secret-redacted error and
 * never throw. sourcesContent string entries are paired with sources[i].
 */
export function parseSourceMap(content: string): SourceMapParseResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (error) {
    const raw = error instanceof Error ? error.message : String(error);
    return failedParse(raw);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return failedParse('Source map JSON is not an object');
  }
  const record = parsed as Record<string, unknown>;
  const sourcesRaw = record['sources'];
  const contentsRaw = record['sourcesContent'];
  if (sourcesRaw !== undefined && !Array.isArray(sourcesRaw)) {
    return failedParse('Source map "sources" is not an array');
  }
  if (contentsRaw !== undefined && !Array.isArray(contentsRaw)) {
    return failedParse('Source map "sourcesContent" is not an array');
  }
  const sourcesArray: unknown[] = Array.isArray(sourcesRaw) ? sourcesRaw : [];
  const contentsArray: unknown[] = Array.isArray(contentsRaw) ? contentsRaw : [];
  const contents: SourceMapContentEntry[] = [];
  let hasSourcesContent = false;
  for (let index = 0; index < contentsArray.length; index += 1) {
    const entry = contentsArray[index];
    if (typeof entry !== 'string' || entry.length === 0) continue;
    hasSourcesContent = true;
    const sourceEntry = sourcesArray[index];
    const sourceLabel =
      typeof sourceEntry === 'string' && sourceEntry.length > 0 ? sourceEntry : `sources[${index}]`;
    contents.push({ sourceLabel, content: entry });
  }
  return {
    ok: true,
    error: null,
    sourcesCount: sourcesArray.length,
    hasSourcesContent,
    contents,
  };
}

/**
 * Resolve a sourceMappingURL value to a relative path inside the target tree.
 * Returns null for absolute URLs, scheme URLs (http:, https:, data:, file:),
 * protocol-relative URLs, empty values and paths escaping the target root.
 */
export function resolveSourceMapPath(fileRelativePath: string, mappingUrl: string): string | null {
  const raw = mappingUrl.trim();
  if (raw.length === 0) return null;
  if (raw.startsWith('//')) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) return null;
  const withoutQuery = raw.split(/[?#]/, 1)[0] ?? '';
  const clean = withoutQuery.replace(/\\/g, '/');
  if (clean.length === 0) return null;
  const baseDir = path.posix.dirname(fileRelativePath);
  const joined = baseDir === '.' ? clean : `${baseDir}/${clean}`;
  const normalized = path.posix.normalize(joined);
  if (
    normalized.length === 0 ||
    normalized === '.' ||
    normalized === '..' ||
    normalized.startsWith('../') ||
    normalized.startsWith('/')
  ) {
    return null;
  }
  return normalized;
}

/** Bound (<= 256) and secret-redact a mapping URL for output. */
export function boundMappingUrl(mappingUrl: string): string {
  return boundText(
    redactSecretsInText(mappingUrl.trim(), { extendedAssignments: true }),
    MAX_MAPPING_URL_LENGTH,
  );
}
