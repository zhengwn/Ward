import { WardError } from '../../core/errors.js';
import type { JsonObject } from '../../core/types.js';

export const PROBE_ORIGIN = 'https://ward-probe.invalid';

export const LEGACY_PROBE_CAVEAT =
  'Legacy protocol probes (TLSv1, TLSv1.1) depend on the local Node.js/OpenSSL policy; a failed probe does not prove the server rejected the protocol.';

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/** Bound text to at most maxLength characters, appending an ellipsis when cut. */
export function boundText(value: string, maxLength: number): string {
  if (value.length <= maxLength) return value;
  if (maxLength <= 3) return value.slice(0, Math.max(0, maxLength));
  return value.slice(0, maxLength - 3) + '...';
}

export function normalizeWhitespace(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

/** True when a URL carries embedded userinfo (username or password). */
export function hasUrlCredentials(url: URL): boolean {
  return url.username.length > 0 || url.password.length > 0;
}

function stripUserinfoFromText(value: string): string {
  return value.replace(/(\/\/)[^/?#@\s]*@/g, '$1').replace(/\b[^\s/:@]+:[^\s/@]+@/g, '');
}

/**
 * Render a URL (or URL-like string) for output with embedded userinfo removed.
 * Scheme, host, port, path and query are preserved; unparseable strings fall
 * back to text redaction so raw credentials never reach results or limitations.
 */
export function sanitizeUrlForOutput(value: string | URL): string {
  const text = typeof value === 'string' ? value : value.toString();
  let parsed: URL;
  try {
    parsed = value instanceof URL ? new URL(value.toString()) : new URL(value);
  } catch {
    return stripUserinfoFromText(text);
  }
  if (hasUrlCredentials(parsed)) {
    parsed.username = '';
    parsed.password = '';
  }
  return parsed.toString();
}

/**
 * Sanitize a raw Location header for output. Relative locations without
 * userinfo are preserved as-is; credential-bearing locations are resolved and
 * rendered with userinfo removed.
 */
export function sanitizeLocationForOutput(location: string, base: URL): string {
  let resolved: URL;
  try {
    resolved = new URL(location, base);
  } catch {
    return stripUserinfoFromText(location);
  }
  if (!hasUrlCredentials(resolved)) return location;
  resolved.username = '';
  resolved.password = '';
  return resolved.toString();
}

/**
 * Sequential rate limiter enforcing a minimum spacing between request start
 * times. The first acquire() returns immediately.
 */
export class RateLimiter {
  private readonly minIntervalMs: number;
  private lastStart: number | null = null;

  constructor(requestsPerSecond: number) {
    this.minIntervalMs = 1000 / requestsPerSecond;
  }

  async acquire(): Promise<void> {
    if (this.lastStart !== null) {
      let remaining = this.minIntervalMs - (performance.now() - this.lastStart);
      while (remaining > 0) {
        await sleep(Math.max(1, Math.ceil(remaining)));
        remaining = this.minIntervalMs - (performance.now() - this.lastStart);
      }
    }
    this.lastStart = performance.now();
  }
}

export function readScopeArg(args: JsonObject): string[] {
  const value = args['scope'];
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    !value.every((entry): entry is string => typeof entry === 'string' && entry.trim().length > 0)
  ) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Tool argument "scope" must be a non-empty array of hostnames',
      hint: 'Pass scope as a JSON array of authorized hostnames, e.g. ["example.com"] or ["*.example.com"].',
      details: { field: 'scope' },
    });
  }
  return value;
}

export function readRulesSelectionArg(args: JsonObject): string | string[] | undefined {
  const value = args['rules'];
  if (value === undefined) return undefined;
  if (typeof value === 'string') return value;
  if (Array.isArray(value) && value.every((entry): entry is string => typeof entry === 'string')) {
    return value;
  }
  throw new WardError({
    code: 'INVALID_ARGUMENT',
    message: 'Tool argument "rules" must be a string or an array of strings',
    hint: 'Omit rules or pass "default", "none", a rule pack id, a rule id, or an array of pack/rule ids.',
    details: { field: 'rules' },
  });
}

export function readIntegerArg(args: JsonObject, key: string, fallback: number): number {
  const value = args[key];
  return typeof value === 'number' && Number.isInteger(value) ? value : fallback;
}

export function readNumberArg(args: JsonObject, key: string, fallback: number): number {
  const value = args[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

/**
 * Parse and validate an HTTP(S) URL locator. Rejects malformed URLs,
 * non-http(s) schemes and URLs carrying embedded credentials.
 */
export function parseHttpTargetUrl(value: string, targetRaw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch (error) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Invalid website URL "${value}": ${errorMessage(error)}`,
      hint: 'Pass a valid http:// or https:// URL with a hostname, for example https://example.com/.',
      details: { target: targetRaw },
      cause: error,
    });
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Unsupported URL scheme "${parsed.protocol}" in "${value}"`,
      hint: 'Use an http:// or https:// URL; website URL targets do not use other schemes or local file paths.',
      details: { target: targetRaw },
    });
  }
  if (parsed.hostname.length === 0) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Website URL "${value}" does not contain a hostname`,
      hint: 'Pass an http:// or https:// URL with a hostname, for example https://example.com/.',
      details: { target: targetRaw },
    });
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Website URL "${value}" must not include a username or password`,
      hint: 'Remove embedded credentials from the URL; Ward never sends credentials or Authorization headers.',
      details: { target: targetRaw },
    });
  }
  return parsed;
}
