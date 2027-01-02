import { request as httpRequest } from 'node:http';
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { WardError } from '../../core/errors.js';
import type {
  Evidence,
  FindingDraft,
  JsonObject,
  ToolContext,
  ToolOutput,
} from '../../core/types.js';
import { WARD_VERSION } from '../../core/version.js';
import { evaluateRules } from '../../rules/engine.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type {
  HttpBlockedDowngrade,
  HttpCookieFactData,
  HttpProbeFactData,
  HttpProbeIndicators,
  HttpResponseFactData,
} from '../../rules/facts.js';
import type { RuleFact } from '../../rules/types.js';
import { readIntegerArg, readRulesSelectionArg } from '../shared/args.js';
import { redactSecretsInText } from '../shared/secrets.js';
import {
  PROBE_ORIGIN,
  RateLimiter,
  boundText,
  errorMessage,
  hasUrlCredentials,
  normalizeWhitespace,
  parseHttpTargetUrl,
  readNumberArg,
  readScopeArg,
  sanitizeLocationForOutput,
  sanitizeUrlForOutput,
} from './common.js';
import { assertHostInScope, hostInScope } from './scope.js';

const MAX_BODY_BYTES = 16384;
const MAX_REDIRECTS = 5;
const MAX_HEADER_VALUE_LENGTH = 512;
const MAX_SNIPPET_LENGTH = 1024;
const MAX_BODY_EXCERPT_LENGTH = 200;
const MAX_COOKIE_NAME_LENGTH = 256;
const MAX_COOKIE_DOMAIN_LENGTH = 253;
const MAX_COOKIE_PATH_LENGTH = 200;
const ROOT_OBSERVATION_ID = 'website_audit:obs:http-root';

const PROBE_PATHS = [
  '/.git/HEAD',
  '/.env',
  '/backup.zip',
  '/server-status',
  '/robots.txt',
] as const;

const SELECTED_HEADER_NAMES = [
  'strict-transport-security',
  'content-security-policy',
  'content-security-policy-report-only',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'access-control-allow-origin',
  'access-control-allow-credentials',
  'server',
  'x-powered-by',
  'content-type',
] as const;

const BASE_HEADERS: Record<string, string> = {
  'User-Agent': `Ward/${WARD_VERSION}`,
  Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
  Connection: 'close',
};

const ROOT_HEADERS: Record<string, string> = {
  ...BASE_HEADERS,
  Origin: PROBE_ORIGIN,
};

export interface ProbeOriginResolution {
  /** Base origin used for the fixed exposure probes. */
  origin: string;
  /** True when the final URL origin was used; false when falling back to the original origin. */
  usedFinalOrigin: boolean;
}

/**
 * Choose the base origin for the fixed exposure probes. After in-scope root
 * redirects, probes target the final http(s) URL origin when its host is still
 * in scope; otherwise the original target origin is retained.
 */
export function resolveProbeOrigin(
  finalUrl: URL,
  originalOrigin: string,
  scope: readonly string[],
): ProbeOriginResolution {
  if (
    (finalUrl.protocol === 'http:' || finalUrl.protocol === 'https:') &&
    hostInScope(finalUrl.hostname, scope)
  ) {
    return { origin: finalUrl.origin, usedFinalOrigin: true };
  }
  return { origin: originalOrigin, usedFinalOrigin: false };
}

interface RawHttpResponse {
  status: number;
  headers: IncomingHttpHeaders;
  body: Buffer;
  bodyTruncated: boolean;
}

function isTlsVerificationError(cause: unknown): boolean {
  const code = (cause as NodeJS.ErrnoException | undefined)?.code;
  if (typeof code === 'string' && /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS/i.test(code)) {
    return true;
  }
  return /certificate|self[- ]signed|altnames?|unable to verify/i.test(errorMessage(cause));
}

function requestFailure(url: URL, timeoutMs: number, cause: unknown, timedOut: boolean): WardError {
  const urlText = sanitizeUrlForOutput(url);
  const causeText = errorMessage(cause);
  if (timedOut) {
    return new WardError({
      code: 'TOOL_EXECUTION_FAILED',
      message: `Request to "${urlText}" timed out after ${timeoutMs} ms`,
      hint: `The request timed out (timeoutMs=${timeoutMs}). Increase timeoutMs or check that the host is reachable, then retry.`,
      details: { url: urlText, cause: causeText },
      cause,
    });
  }
  const hint =
    url.protocol === 'https:' && isTlsVerificationError(cause)
      ? `TLS certificate verification failed for "${urlText}". Run website_tls_audit on the same host to inspect the certificate without trusting it, or fix the server certificate chain.`
      : `Check that the host is reachable, the URL is correct and the server speaks HTTP(S). Use website_tls_audit to inspect TLS certificate or handshake problems.`;
  return new WardError({
    code: 'TOOL_EXECUTION_FAILED',
    message: `Request to "${urlText}" failed: ${causeText}`,
    hint,
    details: { url: urlText, cause: causeText },
    cause,
  });
}

/** Send a single GET request, bounded to MAX_BODY_BYTES, without following redirects. */
async function sendGet(
  url: URL,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<RawHttpResponse> {
  // Defense in depth: Node's http.request(URL) turns userinfo into an
  // Authorization: Basic header, so refuse credential-bearing URLs outright.
  if (hasUrlCredentials(url)) {
    const safeUrl = sanitizeUrlForOutput(url);
    throw new WardError({
      code: 'TOOL_EXECUTION_FAILED',
      message: `Refusing to send an HTTP request to "${safeUrl}": embedded credentials are never sent`,
      hint: 'Remove the username/password from the URL. Ward never sends credentials or Authorization headers.',
      details: { url: safeUrl, reason: 'embedded-credentials' },
    });
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    let requestRef: ClientRequest | undefined;
    let responseRef: IncomingMessage | undefined;

    const succeed = (value: RawHttpResponse): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };

    const fail = (cause: unknown, timedOut: boolean): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        responseRef?.destroy();
      } catch {
        // Ignore cleanup failures.
      }
      try {
        requestRef?.destroy();
      } catch {
        // Ignore cleanup failures.
      }
      reject(requestFailure(url, timeoutMs, cause, timedOut));
    };

    const timer = setTimeout(() => {
      fail(new Error(`request timed out after ${timeoutMs} ms`), true);
    }, timeoutMs);

    const onResponse = (res: IncomingMessage): void => {
      if (settled) {
        res.destroy();
        return;
      }
      responseRef = res;
      const status = res.statusCode;
      if (status === undefined || status === 0) {
        fail(new Error('response did not include an HTTP status code'), false);
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      let truncated = false;
      let finished = false;

      const contentLengthRaw = res.headers['content-length'];
      const contentLengthText = Array.isArray(contentLengthRaw)
        ? contentLengthRaw[0]
        : contentLengthRaw;
      const declaredLength =
        contentLengthText !== undefined ? Number(contentLengthText) : Number.NaN;

      const finish = (): void => {
        if (finished) return;
        finished = true;
        res.removeListener('data', onData);
        res.removeListener('end', onEnd);
        res.removeListener('error', onResponseError);
        res.removeListener('aborted', onAborted);
        const body = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks);
        succeed({ status, headers: res.headers, body, bodyTruncated: truncated });
      };

      const onData = (chunk: Buffer | string): void => {
        if (finished) return;
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const remaining = MAX_BODY_BYTES - total;
        if (remaining <= 0) {
          truncated = true;
          finish();
          res.destroy();
          return;
        }
        if (buffer.length > remaining) {
          chunks.push(buffer.subarray(0, remaining));
          total += remaining;
          truncated = true;
          finish();
          res.destroy();
          return;
        }
        chunks.push(buffer);
        total += buffer.length;
      };

      const onEnd = (): void => {
        if (finished) return;
        if (
          Number.isFinite(declaredLength) &&
          declaredLength > MAX_BODY_BYTES &&
          total >= MAX_BODY_BYTES
        ) {
          truncated = true;
        }
        finish();
      };

      const onResponseError = (error: Error): void => {
        if (finished) return;
        fail(error, false);
      };

      const onAborted = (): void => {
        if (finished) return;
        fail(new Error('response ended prematurely (connection aborted)'), false);
      };

      res.on('data', onData);
      res.on('end', onEnd);
      res.on('error', onResponseError);
      res.on('aborted', onAborted);
    };

    try {
      const options = {
        method: 'GET',
        headers,
        agent: false,
        ...(url.protocol === 'https:' ? { rejectUnauthorized: true } : {}),
      };
      requestRef =
        url.protocol === 'https:'
          ? httpsRequest(url, options, onResponse)
          : httpRequest(url, options, onResponse);
    } catch (error) {
      fail(error, false);
      return;
    }
    requestRef.on('error', (error) => {
      fail(error, false);
    });
    requestRef.end();
  });
}

function rawHeaderValue(headers: IncomingHttpHeaders, name: string): string | null {
  const raw = headers[name.toLowerCase()];
  if (raw === undefined) return null;
  const joined = Array.isArray(raw) ? raw.join(', ') : raw;
  return joined.trim();
}

function headerValue(headers: IncomingHttpHeaders, name: string): string | null {
  const raw = rawHeaderValue(headers, name);
  if (raw === null) return null;
  return boundText(raw, MAX_HEADER_VALUE_LENGTH);
}

function sortedHeaderNames(headers: IncomingHttpHeaders): string[] {
  const names = new Set<string>();
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    names.add(key.toLowerCase());
  }
  return Array.from(names).sort();
}

function getSetCookieHeaders(headers: IncomingHttpHeaders): string[] {
  const raw = headers['set-cookie'];
  if (raw === undefined) return [];
  return Array.isArray(raw) ? raw : [raw];
}

interface ParsedSetCookie {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'strict' | 'lax' | 'none' | null;
  domain: string | null;
  path: string | null;
  expires: string | null;
  maxAge: number | null;
}

function normalizeCookieDomain(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase().replace(/^\./, '');
  if (trimmed.length === 0) return null;
  const redacted = redactSecretsInText(trimmed, { extendedAssignments: true });
  const bounded = boundText(redacted, MAX_COOKIE_DOMAIN_LENGTH);
  return bounded.length > 0 ? bounded : null;
}

function normalizeCookiePath(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  const redacted = redactSecretsInText(trimmed, { extendedAssignments: true });
  const bounded = boundText(redacted, MAX_COOKIE_PATH_LENGTH);
  return bounded.length > 0 ? bounded : null;
}

function parseCookieExpires(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  const parsed = Date.parse(trimmed);
  if (!Number.isFinite(parsed)) return null;
  const date = new Date(parsed);
  return Number.isFinite(date.getTime()) ? date.toISOString() : null;
}

function parseCookieMaxAge(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) ? value : null;
}

function parseSetCookieHeader(raw: string): ParsedSetCookie | null {
  const parts = raw.split(';');
  const first = parts[0] ?? '';
  const firstEq = first.indexOf('=');
  const rawName = (firstEq >= 0 ? first.slice(0, firstEq) : first).trim();
  if (rawName.length === 0) return null;
  const name = boundText(rawName, MAX_COOKIE_NAME_LENGTH);
  let secure = false;
  let httpOnly = false;
  let sameSite: 'strict' | 'lax' | 'none' | null = null;
  let domain: string | null = null;
  let path: string | null = null;
  let expires: string | null = null;
  let maxAge: number | null = null;
  for (let i = 1; i < parts.length; i += 1) {
    const attribute = (parts[i] ?? '').trim();
    if (attribute.length === 0) continue;
    const lower = attribute.toLowerCase();
    if (lower === 'secure') {
      secure = true;
      continue;
    }
    if (lower === 'httponly') {
      httpOnly = true;
      continue;
    }
    const eqIndex = attribute.indexOf('=');
    if (eqIndex < 0) continue;
    const attributeName = attribute.slice(0, eqIndex).trim().toLowerCase();
    const attributeValue = attribute.slice(eqIndex + 1);
    if (attributeName === 'samesite') {
      const value = attributeValue.trim().toLowerCase();
      if (value === 'strict' || value === 'lax' || value === 'none') {
        sameSite = value;
      } else {
        sameSite = null;
      }
    } else if (attributeName === 'domain') {
      domain = normalizeCookieDomain(attributeValue);
    } else if (attributeName === 'path') {
      path = normalizeCookiePath(attributeValue);
    } else if (attributeName === 'expires') {
      expires = parseCookieExpires(attributeValue);
    } else if (attributeName === 'max-age') {
      maxAge = parseCookieMaxAge(attributeValue);
    }
  }
  return { name, secure, httpOnly, sameSite, domain, path, expires, maxAge };
}

function formatSameSite(value: 'strict' | 'lax' | 'none'): string {
  if (value === 'strict') return 'Strict';
  if (value === 'lax') return 'Lax';
  return 'None';
}

function rootSnippet(
  status: number,
  headers: Record<string, string | null>,
  directoryListing: boolean,
  bodyText: string,
): string {
  const lines = [`HTTP/1.1 ${status}`];
  for (const name of SELECTED_HEADER_NAMES) {
    const value = headers[name];
    if (value !== null && value !== undefined) lines.push(`${name}: ${value}`);
  }
  const headerText = lines.join('\n');
  if (!directoryListing) {
    return boundText(headerText, MAX_SNIPPET_LENGTH);
  }
  const excerpt = normalizeWhitespace(bodyText).slice(0, MAX_BODY_EXCERPT_LENGTH);
  const suffix = `\nbody: ${excerpt}`;
  const headerBudget = Math.max(0, MAX_SNIPPET_LENGTH - suffix.length);
  const headerPart = boundText(headerText, headerBudget);
  const combined = headerPart + suffix;
  return combined.length > MAX_SNIPPET_LENGTH ? combined.slice(0, MAX_SNIPPET_LENGTH) : combined;
}

export async function executeWebsiteAudit(context: ToolContext): Promise<ToolOutput> {
  const args = context.args;
  const scope = readScopeArg(args);
  const rulesSelection = readRulesSelectionArg(args);
  const timeoutMs = readIntegerArg(args, 'timeoutMs', 10000);
  const rateLimitPerSecond = readNumberArg(args, 'rateLimitPerSecond', 2);
  const maxRequests = readIntegerArg(args, 'maxRequests', 100);

  const targetUrlText = context.target.path;
  const parsedTarget = parseHttpTargetUrl(targetUrlText, targetUrlText);
  assertHostInScope(parsedTarget.hostname, scope);

  const limiter = new RateLimiter(rateLimitPerSecond);
  let requestsMade = 0;
  const sendCounted = async (
    url: URL,
    headers: Record<string, string>,
  ): Promise<RawHttpResponse> => {
    await limiter.acquire();
    requestsMade += 1;
    return sendGet(url, headers, timeoutMs);
  };

  const runLimitations: string[] = [];
  let truncated = false;
  let currentUrl = parsedTarget;
  let response = await sendCounted(currentUrl, ROOT_HEADERS);
  const redirectChain: Array<{ url: string; status: number; location: string | null }> = [];
  let blockedDowngrade: HttpBlockedDowngrade | null = null;
  let redirectsFollowed = 0;

  while (response.status >= 300 && response.status <= 399) {
    const location = rawHeaderValue(response.headers, 'location');
    if (location === null) break;
    const safeCurrentUrl = sanitizeUrlForOutput(currentUrl);

    let nextUrl: URL;
    try {
      nextUrl = new URL(location, currentUrl);
    } catch {
      const safeLocation = boundText(sanitizeUrlForOutput(location), 200);
      runLimitations.push(
        `Blocked redirect from "${safeCurrentUrl}": Location header "${safeLocation}" is not a valid URL; redirect was not followed.`,
      );
      truncated = true;
      break;
    }
    const safeNextUrl = sanitizeUrlForOutput(nextUrl);

    if (hasUrlCredentials(nextUrl)) {
      runLimitations.push(
        `Blocked redirect from "${safeCurrentUrl}" to "${safeNextUrl}": the Location URL contains embedded credentials (userinfo); credentials are never sent and the redirect was not followed.`,
      );
      truncated = true;
      break;
    }

    if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
      runLimitations.push(
        `Blocked redirect from "${safeCurrentUrl}" to "${safeNextUrl}": scheme "${nextUrl.protocol}" is not http(s); redirect was not followed.`,
      );
      truncated = true;
      break;
    }

    if (currentUrl.protocol === 'https:' && nextUrl.protocol === 'http:') {
      blockedDowngrade = {
        url: safeCurrentUrl,
        status: response.status,
        location: boundText(
          sanitizeLocationForOutput(location, currentUrl),
          MAX_HEADER_VALUE_LENGTH,
        ),
        targetUrl: safeNextUrl,
      };
      runLimitations.push(
        `Blocked redirect from "${safeCurrentUrl}" to "${safeNextUrl}": HTTPS-to-HTTP redirect downgrade is not followed and no plaintext request was sent.`,
      );
      truncated = true;
      break;
    }

    if (!hostInScope(nextUrl.hostname, scope)) {
      runLimitations.push(
        `Blocked redirect to "${safeNextUrl}": host "${nextUrl.hostname}" is outside the declared scope; redirect was not followed.`,
      );
      truncated = true;
      break;
    }

    if (redirectsFollowed >= MAX_REDIRECTS) {
      runLimitations.push(
        `Blocked redirect to "${safeNextUrl}": maximum of ${MAX_REDIRECTS} redirect hops exceeded; redirect was not followed.`,
      );
      truncated = true;
      break;
    }

    if (requestsMade >= maxRequests) {
      runLimitations.push(
        `Request cap (maxRequests=${maxRequests}) reached; redirect to "${safeNextUrl}" was not followed.`,
      );
      truncated = true;
      break;
    }

    redirectChain.push({
      url: safeCurrentUrl,
      status: response.status,
      location: boundText(sanitizeLocationForOutput(location, currentUrl), MAX_HEADER_VALUE_LENGTH),
    });
    redirectsFollowed += 1;
    currentUrl = nextUrl;
    response = await sendCounted(currentUrl, BASE_HEADERS);
  }

  const finalUrl = sanitizeUrlForOutput(currentUrl);
  const finalHeaders = response.headers;
  const headerNames = sortedHeaderNames(finalHeaders);
  const headers: Record<string, string | null> = {};
  for (const name of SELECTED_HEADER_NAMES) {
    headers[name] = headerValue(finalHeaders, name);
  }

  const allowOrigin = headers['access-control-allow-origin'] ?? null;
  const allowCredentials =
    (headers['access-control-allow-credentials'] ?? '').trim().toLowerCase() === 'true';
  const cors = {
    allowOrigin,
    allowCredentials,
    probeOrigin: PROBE_ORIGIN,
    reflected: allowOrigin !== null && allowOrigin === PROBE_ORIGIN,
  };

  const bodyText = response.body.toString('utf8');
  const directoryListing = /Index of \//i.test(bodyText);
  const isHttps = finalUrl.startsWith('https:');

  const rootData = {
    url: targetUrlText,
    finalUrl,
    method: 'GET',
    status: response.status,
    isHttps,
    headerNames,
    headers,
    cors,
    redirectChain,
    blockedDowngrade,
    directoryListing,
    bodyBytesRead: response.body.length,
    bodyTruncated: response.bodyTruncated,
  } satisfies HttpResponseFactData;

  const snippet = rootSnippet(response.status, headers, directoryListing, bodyText);
  const rootEvidence: Evidence = {
    kind: 'http',
    source: finalUrl,
    snippet,
    note: `Root GET response headers for "${finalUrl}"; selected header values are bounded and Set-Cookie values are never included.${
      redirectChain.length > 0 ? ` Followed ${redirectChain.length} in-scope redirect(s).` : ''
    }${
      blockedDowngrade !== null
        ? ` Blocked HTTPS-to-HTTP redirect downgrade to "${blockedDowngrade.targetUrl}"; the plaintext URL was not requested.`
        : ''
    }`,
    extra: {
      method: 'GET',
      status: response.status,
      finalUrl,
      redirectChain: redirectChain.map((hop) => ({
        url: hop.url,
        status: hop.status,
        location: hop.location,
      })),
      blockedDowngrade,
      cors: {
        allowOrigin: cors.allowOrigin,
        allowCredentials: cors.allowCredentials,
        probeOrigin: cors.probeOrigin,
        reflected: cors.reflected,
      },
    },
  };
  const rootObservation: FindingDraft = {
    id: ROOT_OBSERVATION_ID,
    findingType: 'observation',
    kind: 'http.response',
    title: `HTTP ${response.status} response from ${finalUrl}`,
    data: rootData,
    evidence: [rootEvidence],
  };

  if (response.bodyTruncated) {
    runLimitations.push(
      `Response body from "${finalUrl}" exceeded the ${MAX_BODY_BYTES}-byte capture limit; only the first ${MAX_BODY_BYTES} bytes were inspected.`,
    );
  }

  const observationDrafts: FindingDraft[] = [rootObservation];
  const facts: RuleFact[] = [
    { kind: FACT_KINDS.HTTP_RESPONSE, observationId: ROOT_OBSERVATION_ID, data: rootData },
  ];

  let cookieIndex = 0;
  for (const rawCookie of getSetCookieHeaders(finalHeaders)) {
    const parsedCookie = parseSetCookieHeader(rawCookie);
    if (parsedCookie === null) continue;
    cookieIndex += 1;
    const observationId = `website_audit:obs:cookie-${cookieIndex}`;
    const cookieData = {
      url: finalUrl,
      name: parsedCookie.name,
      secure: parsedCookie.secure,
      httpOnly: parsedCookie.httpOnly,
      sameSite: parsedCookie.sameSite,
      domain: parsedCookie.domain,
      path: parsedCookie.path,
      expires: parsedCookie.expires,
      maxAge: parsedCookie.maxAge,
    } satisfies HttpCookieFactData;
    const snippetParts = [`${parsedCookie.name}=<redacted>`];
    if (parsedCookie.secure) snippetParts.push('Secure');
    if (parsedCookie.httpOnly) snippetParts.push('HttpOnly');
    if (parsedCookie.sameSite !== null) {
      snippetParts.push(`SameSite=${formatSameSite(parsedCookie.sameSite)}`);
    }
    if (parsedCookie.domain !== null) snippetParts.push(`Domain=${parsedCookie.domain}`);
    if (parsedCookie.path !== null) snippetParts.push(`Path=${parsedCookie.path}`);
    if (parsedCookie.expires !== null) snippetParts.push(`Expires=${parsedCookie.expires}`);
    if (parsedCookie.maxAge !== null) snippetParts.push(`Max-Age=${parsedCookie.maxAge}`);
    const cookieObservation: FindingDraft = {
      id: observationId,
      findingType: 'observation',
      kind: 'http.cookie',
      title: `Cookie "${parsedCookie.name}" attributes observed`,
      data: cookieData,
      evidence: [
        {
          kind: 'http',
          source: finalUrl,
          snippet: boundText(`set-cookie: ${snippetParts.join('; ')}`, MAX_HEADER_VALUE_LENGTH),
          note: `Set-Cookie attributes for cookie "${parsedCookie.name}"; the cookie value is redacted and never recorded.`,
          extra: {
            url: finalUrl,
            cookie: {
              name: parsedCookie.name,
              secure: parsedCookie.secure,
              httpOnly: parsedCookie.httpOnly,
              sameSite: parsedCookie.sameSite,
              domain: parsedCookie.domain,
              path: parsedCookie.path,
              expires: parsedCookie.expires,
              maxAge: parsedCookie.maxAge,
            },
          },
        },
      ],
    };
    observationDrafts.push(cookieObservation);
    facts.push({ kind: FACT_KINDS.HTTP_COOKIE, observationId, data: cookieData });
  }

  const probeOriginResolution = resolveProbeOrigin(currentUrl, parsedTarget.origin, scope);
  const probeOrigin = probeOriginResolution.origin;
  if (!probeOriginResolution.usedFinalOrigin) {
    runLimitations.push(
      `Final URL "${finalUrl}" cannot be used as the exposure-probe base origin; probes use the original target origin "${probeOrigin}".`,
    );
  }
  let probesAttempted = 0;
  let probesSkipped = 0;
  for (let index = 0; index < PROBE_PATHS.length; index += 1) {
    const probePath = PROBE_PATHS[index]!;
    if (requestsMade >= maxRequests) {
      const remaining = PROBE_PATHS.length - index;
      probesSkipped += remaining;
      runLimitations.push(
        `Request cap (maxRequests=${maxRequests}) reached; remaining exposure probes were skipped.`,
      );
      truncated = true;
      break;
    }

    const probeUrl = new URL(probePath, probeOrigin);
    const probeUrlText = probeUrl.toString();
    const probeResponse = await sendCounted(probeUrl, BASE_HEADERS);
    probesAttempted += 1;
    const probeContentType = headerValue(probeResponse.headers, 'content-type');
    const probeBodyText = probeResponse.body.toString('utf8');
    const probeBodyBytes = probeResponse.body;
    const contentTypeLower = (probeContentType ?? '').toLowerCase();
    const statusOk = probeResponse.status === 200;
    const zipMagic =
      probeBodyBytes.length >= 4 &&
      probeBodyBytes[0] === 0x50 &&
      probeBodyBytes[1] === 0x4b &&
      probeBodyBytes[2] === 0x03 &&
      probeBodyBytes[3] === 0x04;
    const indicators = {
      gitHead: statusOk && /^(ref:\s+refs\/|[0-9a-f]{40}\s*$)/m.test(probeBodyText),
      envFile:
        statusOk &&
        !contentTypeLower.includes('html') &&
        /^[A-Za-z_][A-Za-z0-9_]*=/m.test(probeBodyText),
      backupFile:
        statusOk &&
        (zipMagic ||
          (/zip|octet-stream/i.test(contentTypeLower) &&
            !/html/i.test(contentTypeLower) &&
            probeBodyBytes.length > 0)),
      serverStatus: statusOk && /Apache Server Status|Server Status for/i.test(probeBodyText),
    } satisfies HttpProbeIndicators;

    const matchedIndicators: string[] = [];
    if (indicators.gitHead) matchedIndicators.push('gitHead');
    if (indicators.envFile) matchedIndicators.push('envFile');
    if (indicators.backupFile) matchedIndicators.push('backupFile');
    if (indicators.serverStatus) matchedIndicators.push('serverStatus');
    const indicatorNote = matchedIndicators
      .map((name) => `body matched ${name} indicator pattern; body content not recorded.`)
      .join(' ');

    const observationId = `website_audit:obs:probe-${index + 1}`;
    const probeData = {
      url: probeUrlText,
      path: probePath,
      status: probeResponse.status,
      contentType: probeContentType,
      indicators,
    } satisfies HttpProbeFactData;
    const probeObservation: FindingDraft = {
      id: observationId,
      findingType: 'observation',
      kind: 'http.probe',
      title: `Probe ${probePath} returned ${probeResponse.status}`,
      data: probeData,
      evidence: [
        {
          kind: 'http',
          source: probeUrlText,
          snippet: `HTTP ${probeResponse.status}\ncontent-type: ${probeContentType ?? '(none)'}`,
          note: `GET probe response for "${probePath}"; response body content is not recorded.${
            indicatorNote.length > 0 ? ` ${indicatorNote}` : ''
          }`,
          extra: {
            path: probePath,
            status: probeResponse.status,
            contentType: probeContentType,
            indicators: {
              gitHead: indicators.gitHead,
              envFile: indicators.envFile,
              backupFile: indicators.backupFile,
              serverStatus: indicators.serverStatus,
            },
          },
        },
      ],
    };
    observationDrafts.push(probeObservation);
    facts.push({ kind: FACT_KINDS.HTTP_PROBE, observationId, data: probeData });
  }

  const engine = evaluateRules({
    toolName: 'website_audit',
    facts,
    observations: observationDrafts,
    timestamp: context.timestamp,
    selection: rulesSelection,
  });

  const findings = [...observationDrafts, ...engine.conclusions];
  const summary = `GET ${targetUrlText} finished with HTTP ${response.status} at ${finalUrl}; ${cookieIndex} cookie observation(s); exposure probes attempted ${probesAttempted} of ${PROBE_PATHS.length} (${probesSkipped} skipped); ${observationDrafts.length} observation(s) and ${engine.conclusions.length} conclusion(s).`;
  const data: JsonObject = {
    requestedUrl: targetUrlText,
    finalUrl,
    method: 'GET',
    requestsMade,
    maxRequests,
    rateLimitPerSecond,
    timeoutMs,
    scope,
    probesPlanned: PROBE_PATHS.length,
    probesAttempted,
    probesSkipped,
    truncated,
    rulePacks: engine.rulePacks.map((pack) => ({ id: pack.id, version: pack.version })),
    rulesEvaluated: engine.rulesEvaluated,
    rulesMatched: engine.rulesMatched,
  };

  return {
    findings,
    limitations: runLimitations,
    summary,
    data,
  };
}
