import { compareStrings } from './util.js';
import { sanitizeErrorText } from './snippet.js';

export type DependencyScope =
  'dependencies' | 'devDependencies' | 'peerDependencies' | 'optionalDependencies';

/** Dependency scopes in a fixed deterministic order. */
export const DEPENDENCY_SCOPES: readonly DependencyScope[] = [
  'dependencies',
  'devDependencies',
  'peerDependencies',
  'optionalDependencies',
];

export interface PackageDependencyEntry {
  name: string;
  versionRange: string;
  scope: DependencyScope;
  /** Character offset of the dependency key in the package.json content. */
  offset: number;
}

export type PackageJsonParseResult =
  { ok: true; entries: PackageDependencyEntry[] } | { ok: false; error: string };

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Find the closing brace matching an already-opened object block, skipping strings. */
function findBlockEnd(content: string, start: number): number {
  let depth = 1;
  let inString = false;
  let escaped = false;
  for (let i = start; i < content.length; i += 1) {
    const char = content[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (char === '"') {
        inString = false;
      }
      continue;
    }
    if (char === '"') {
      inString = true;
    } else if (char === '{') {
      depth += 1;
    } else if (char === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return content.length;
}

/** Best-effort offset of the dependency key declaration inside its scope block. */
function locateDependencyOffset(content: string, scope: DependencyScope, name: string): number {
  const scopeRegex = new RegExp(`"${scope}"\\s*:\\s*\\{`);
  const scopeMatch = scopeRegex.exec(content);
  if (scopeMatch === null) return 0;
  const blockStart = scopeMatch.index + scopeMatch[0].length;
  const blockEnd = findBlockEnd(content, blockStart);
  const within = content.slice(blockStart, blockEnd);
  const nameRegex = new RegExp(`"${escapeRegExp(name)}"\\s*:`);
  const nameMatch = nameRegex.exec(within);
  return nameMatch !== null ? blockStart + nameMatch.index : scopeMatch.index;
}

/**
 * Parse package.json content for declared dependencies. Invalid JSON or a
 * non-object top level returns { ok: false, error } (bounded, secret-redacted);
 * dependency entries are returned sorted by scope order then name.
 */
export function parsePackageJson(content: string): PackageJsonParseResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (error) {
    const raw = error instanceof Error ? error.message : String(error);
    return { ok: false, error: sanitizeErrorText(raw) || 'invalid JSON' };
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return { ok: false, error: 'package.json is not a JSON object' };
  }
  const root = parsed as Record<string, unknown>;
  const entries: PackageDependencyEntry[] = [];
  for (const scope of DEPENDENCY_SCOPES) {
    const value = root[scope];
    if (typeof value !== 'object' || value === null || Array.isArray(value)) continue;
    const record = value as Record<string, unknown>;
    const names = Object.keys(record).sort(compareStrings);
    for (const name of names) {
      const range = record[name];
      if (typeof range !== 'string') continue;
      entries.push({
        name,
        versionRange: range,
        scope,
        offset: locateDependencyOffset(content, scope, name),
      });
    }
  }
  return { ok: true, entries };
}
