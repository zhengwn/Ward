/** Debug configuration indicator kinds emitted as frontend.debug-config facts. */
export type DebugIndicator =
  'node-env-development' | 'debug-true' | 'dev-flag-true' | 'mode-development';

export interface DebugIndicatorMatch {
  indicator: DebugIndicator;
  /** Character offset in the scanned text (JS string index). */
  offset: number;
}

export interface EnvKeySummary {
  /** Sorted unique key names only; NEVER values; capped at 50. */
  keyNames: string[];
  /** Total number of assignment entries found (may exceed keyNames.length). */
  keyCount: number;
}

const DEBUG_PATTERNS: ReadonlyArray<{ indicator: DebugIndicator; regex: RegExp }> = [
  {
    indicator: 'node-env-development',
    regex:
      /\bNODE_ENV['"]?\s*(?:===|==|=|:)\s*['"`]?development['"`]?|['"`]development['"`]\s*(?:===|==)\s*(?:process\.env\.)?NODE_ENV\b/g,
  },
  {
    indicator: 'debug-true',
    regex: /\bdebug['"]?\s*[:=]\s*true\b/gi,
  },
  {
    indicator: 'dev-flag-true',
    regex:
      /\b(?:__DEV__|devMode|dev_mode|developmentMode|development_mode|isDev|is_dev|isDevelopment|is_development|dev)['"]?\s*[:=]\s*true\b/gi,
  },
  {
    indicator: 'mode-development',
    regex: /\bmode['"]?\s*[:=]\s*['"`]development['"`]/gi,
  },
];

const DEBUG_INDICATOR_ORDER: readonly DebugIndicator[] = DEBUG_PATTERNS.map(
  (pattern) => pattern.indicator,
);

/**
 * Detect debug configuration indicators in arbitrary text. Each curated regex
 * is scanned in a fixed order and matches are returned sorted by offset (then
 * indicator order) for deterministic numbering.
 */
export function detectDebugIndicators(content: string): DebugIndicatorMatch[] {
  const matches: Array<{ order: number; indicator: DebugIndicator; offset: number }> = [];
  for (let order = 0; order < DEBUG_PATTERNS.length; order += 1) {
    const pattern = DEBUG_PATTERNS[order];
    if (pattern === undefined) continue;
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    let found: RegExpExecArray | null;
    while ((found = regex.exec(content)) !== null) {
      if (found[0].length === 0) {
        regex.lastIndex += 1;
        continue;
      }
      matches.push({ order, indicator: pattern.indicator, offset: found.index });
    }
  }
  matches.sort((a, b) => a.offset - b.offset || a.order - b.order);
  return matches.map(({ indicator, offset }) => ({ indicator, offset }));
}

const ENV_TEMPLATE_NAMES = new Set(['.env.example', '.env.sample', '.env.template', '.env.dist']);

const MAX_ENV_KEY_NAMES = 50;
const ENV_ASSIGNMENT_REGEX = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/;

/**
 * True for committed env files to inspect: basename ".env" or ".env.<suffix>",
 * excluding the template names .env.example, .env.sample, .env.template and
 * .env.dist (case-insensitive basename match).
 */
export function isEnvFileName(relativePath: string): boolean {
  const segments = relativePath.split(/[\\/]/);
  const baseName = (segments[segments.length - 1] ?? '').toLowerCase();
  if (baseName === '.env') return true;
  if (!baseName.startsWith('.env.')) return false;
  return !ENV_TEMPLATE_NAMES.has(baseName);
}

/**
 * Extract env assignment key names only (never values). keyNames are sorted
 * unique and capped at 50; keyCount is the total number of assignment lines.
 */
export function parseEnvKeys(content: string): EnvKeySummary {
  const unique = new Set<string>();
  let keyCount = 0;
  for (const rawLine of content.split('\n')) {
    const line = rawLine.replace(/\r$/, '');
    const match = ENV_ASSIGNMENT_REGEX.exec(line);
    const key = match?.[1];
    if (key === undefined) continue;
    keyCount += 1;
    unique.add(key);
  }
  const keyNames = Array.from(unique).sort().slice(0, MAX_ENV_KEY_NAMES);
  return { keyNames, keyCount };
}

export { DEBUG_INDICATOR_ORDER };
