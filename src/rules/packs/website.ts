import type { JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../facts.js';
import type {
  HttpCookieFactData,
  HttpProbeFactData,
  HttpResponseFactData,
  TlsCertificateFactData,
  TlsHandshakeFactData,
  TlsProtocolProbeFactData,
} from '../facts.js';
import type { RulePack } from '../types.js';

/**
 * Runtime shape guards for fact payloads. Rules are pure and must return null
 * instead of throwing when a fact payload is missing optional fields.
 */

type FieldBag<T> = Partial<Record<keyof T, unknown>>;

function fieldBag<T>(data: JsonObject): FieldBag<T> {
  return data as unknown as FieldBag<T>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function booleanOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

function parseTime(value: string | null): number | null {
  if (value === null || value.trim() === '') return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

interface BlockedDowngradeView {
  url: string | null;
  status: number | null;
  location: string | null;
  targetUrl: string | null;
}

interface HttpResponseView {
  url: string | null;
  finalUrl: string | null;
  isHttps: boolean;
  headerNames: string[];
  headers: Record<string, string | null>;
  cors: {
    allowOrigin: string | null;
    allowCredentials: boolean;
    probeOrigin: string | null;
    reflected: boolean;
  };
  redirectChainLength: number;
  blockedDowngrade: BlockedDowngradeView | null;
  directoryListing: boolean;
}

function parseBlockedDowngrade(value: unknown): BlockedDowngradeView | null {
  if (!isRecord(value)) return null;
  return {
    url: stringOrNull(value['url']),
    status: numberOrNull(value['status']),
    location: stringOrNull(value['location']),
    targetUrl: stringOrNull(value['targetUrl']),
  };
}

function parseHttpResponse(fact: { data: JsonObject }): HttpResponseView {
  const raw = fieldBag<HttpResponseFactData>(fact.data);
  const headerRecord = asRecord(raw['headers']);
  const headers: Record<string, string | null> = {};
  for (const [name, value] of Object.entries(headerRecord)) {
    headers[name.toLowerCase()] = stringOrNull(value);
  }
  const cors = asRecord(raw['cors']);
  return {
    url: stringOrNull(raw['url']),
    finalUrl: stringOrNull(raw['finalUrl']),
    isHttps: raw['isHttps'] === true,
    headerNames: stringArray(raw['headerNames']).map((name) => name.toLowerCase()),
    headers,
    cors: {
      allowOrigin: stringOrNull(cors['allowOrigin']),
      allowCredentials: cors['allowCredentials'] === true,
      probeOrigin: stringOrNull(cors['probeOrigin']),
      reflected: cors['reflected'] === true,
    },
    redirectChainLength: Array.isArray(raw['redirectChain']) ? raw['redirectChain'].length : 0,
    blockedDowngrade: parseBlockedDowngrade(raw['blockedDowngrade']),
    directoryListing: raw['directoryListing'] === true,
  };
}

interface CookieView {
  url: string | null;
  name: string | null;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  domain: string | null;
  path: string | null;
}

function parseCookie(fact: { data: JsonObject }): CookieView {
  const raw = fieldBag<HttpCookieFactData>(fact.data);
  return {
    url: stringOrNull(raw['url']),
    name: stringOrNull(raw['name']),
    secure: raw['secure'] === true,
    httpOnly: raw['httpOnly'] === true,
    sameSite: stringOrNull(raw['sameSite']),
    domain: nonEmptyOrNull(stringOrNull(raw['domain'])),
    path: nonEmptyOrNull(stringOrNull(raw['path'])),
  };
}

interface ProbeView {
  url: string | null;
  path: string | null;
  status: number | null;
  contentType: string | null;
  indicators: {
    gitHead: boolean;
    envFile: boolean;
    backupFile: boolean;
    serverStatus: boolean;
  };
}

function parseProbe(fact: { data: JsonObject }): ProbeView {
  const raw = fieldBag<HttpProbeFactData>(fact.data);
  const indicators = asRecord(raw['indicators']);
  return {
    url: stringOrNull(raw['url']),
    path: stringOrNull(raw['path']),
    status: numberOrNull(raw['status']),
    contentType: stringOrNull(raw['contentType']),
    indicators: {
      gitHead: indicators['gitHead'] === true,
      envFile: indicators['envFile'] === true,
      backupFile: indicators['backupFile'] === true,
      serverStatus: indicators['serverStatus'] === true,
    },
  };
}

interface CertificateView {
  subject: string | null;
  issuer: string | null;
  san: string[];
  validFrom: string | null;
  validTo: string | null;
  fingerprintSha256: string | null;
  signatureAlgorithm: string | null;
  publicKeyType: string | null;
  publicKeyBits: number | null;
  namedCurve: string | null;
  selfSigned: boolean | null;
  chainLength: number | null;
}

interface TlsHandshakeView {
  host: string | null;
  port: number | null;
  protocol: string | null;
  cipher: string | null;
  authorized: boolean | null;
  authorizationError: string | null;
  hostnameValid: boolean | null;
  hostnameError: string | null;
  certificate: CertificateView | null;
}

function parseCertificate(value: unknown): CertificateView | null {
  if (!isRecord(value)) return null;
  const raw = fieldBag<TlsCertificateFactData>(value as unknown as JsonObject);
  return {
    subject: stringOrNull(raw['subject']),
    issuer: stringOrNull(raw['issuer']),
    san: stringArray(raw['san']),
    validFrom: stringOrNull(raw['validFrom']),
    validTo: stringOrNull(raw['validTo']),
    fingerprintSha256: stringOrNull(raw['fingerprintSha256']),
    signatureAlgorithm: stringOrNull(raw['signatureAlgorithm']),
    publicKeyType: stringOrNull(raw['publicKeyType']),
    publicKeyBits: numberOrNull(raw['publicKeyBits']),
    namedCurve: stringOrNull(raw['namedCurve']),
    selfSigned: booleanOrNull(raw['selfSigned']),
    chainLength: numberOrNull(raw['chainLength']),
  };
}

function parseTlsHandshake(fact: { data: JsonObject }): TlsHandshakeView {
  const raw = fieldBag<TlsHandshakeFactData>(fact.data);
  return {
    host: stringOrNull(raw['host']),
    port: numberOrNull(raw['port']),
    protocol: stringOrNull(raw['protocol']),
    cipher: stringOrNull(raw['cipher']),
    authorized: booleanOrNull(raw['authorized']),
    authorizationError: stringOrNull(raw['authorizationError']),
    hostnameValid: booleanOrNull(raw['hostnameValid']),
    hostnameError: stringOrNull(raw['hostnameError']),
    certificate: parseCertificate(raw['certificate']),
  };
}

interface ProtocolProbeView {
  host: string | null;
  port: number | null;
  protocol: string | null;
  supported: boolean;
  error: string | null;
}

function parseProtocolProbe(fact: { data: JsonObject }): ProtocolProbeView {
  const raw = fieldBag<TlsProtocolProbeFactData>(fact.data);
  return {
    host: stringOrNull(raw['host']),
    port: numberOrNull(raw['port']),
    protocol: stringOrNull(raw['protocol']),
    supported: raw['supported'] === true,
    error: stringOrNull(raw['error']),
  };
}

const WEAK_CIPHER_PATTERN = /(RC4|3DES|DES|NULL|EXPORT|MD5)/i;
const LEGACY_PROTOCOLS: readonly string[] = ['TLSv1', 'TLSv1.1', 'SSLv3', 'SSLv2'];

function isNonEmpty(value: string | null): value is string {
  return value !== null && value.trim() !== '';
}

function nonEmptyOrNull(value: string | null): string | null {
  return isNonEmpty(value) ? value : null;
}

/**
 * True when the response is HTML-like: Content-Type is missing/empty or its
 * media type is text/html or application/xhtml+xml. Non-HTML responses (JSON,
 * images, plain text, etc.) skip browser-HTML header expectations.
 */
function isHtmlLikeResponse(data: HttpResponseView): boolean {
  const contentType = data.headers['content-type'] ?? null;
  if (contentType === null || contentType.trim() === '') return true;
  const mediaType = contentType.split(';', 1)[0]!.trim().toLowerCase();
  return mediaType === 'text/html' || mediaType === 'application/xhtml+xml';
}

/** Minimum recommended HSTS max-age: 180 days in seconds. */
const HSTS_MIN_MAX_AGE = 15552000;
/** Certificate expiry warning window: 30 days in milliseconds. */
const CERTIFICATE_EXPIRY_WARNING_MS = 30 * 24 * 60 * 60 * 1000;
const WEAK_SIGNATURE_ALGORITHM_HINTS: readonly string[] = ['md5', 'sha1'];
const REFERRER_POLICY_WEAK_VALUES: readonly string[] = ['unsafe-url', 'no-referrer-when-downgrade'];

type CspDirectiveMap = Map<string, string[]>;

/**
 * Parse a Content-Security-Policy header into a directive map (directive name
 * lowercased, source tokens lowercased). Duplicate directives keep the first
 * occurrence (browsers ignore later duplicates). Malformed or empty input
 * yields an empty map.
 */
function parseCspDirectives(value: string | null): CspDirectiveMap {
  const directives: CspDirectiveMap = new Map();
  if (value === null) return directives;
  for (const rawDirective of value.split(';')) {
    const trimmed = rawDirective.trim();
    if (trimmed.length === 0) continue;
    const tokens = trimmed.split(/\s+/);
    const name = (tokens[0] ?? '').toLowerCase();
    if (name.length === 0 || directives.has(name)) continue;
    directives.set(
      name,
      tokens.slice(1).map((token) => token.toLowerCase()),
    );
  }
  return directives;
}

function directiveTokens(directives: CspDirectiveMap, name: string): string[] | null {
  return directives.get(name) ?? null;
}

interface HstsValue {
  maxAge: number | null;
  includeSubDomains: boolean;
}

/** Parse Strict-Transport-Security directives; returns null for an empty value. */
function parseHsts(value: string | null): HstsValue | null {
  if (value === null || value.trim() === '') return null;
  let maxAge: number | null = null;
  let includeSubDomains = false;
  for (const rawDirective of value.split(';')) {
    const directive = rawDirective.trim();
    if (directive.length === 0) continue;
    const eq = directive.indexOf('=');
    const name = (eq >= 0 ? directive.slice(0, eq) : directive).trim().toLowerCase();
    if (name === 'includesubdomains') {
      includeSubDomains = true;
      continue;
    }
    if (name === 'max-age' && eq >= 0) {
      const rawValue = directive.slice(eq + 1).trim();
      if (/^\d+$/.test(rawValue)) {
        const parsed = Number(rawValue);
        if (Number.isSafeInteger(parsed)) maxAge = parsed;
      }
    }
  }
  return { maxAge, includeSubDomains };
}

function isWeakSignatureAlgorithm(value: string | null): boolean {
  if (value === null) return false;
  const lower = value.toLowerCase();
  return WEAK_SIGNATURE_ALGORITHM_HINTS.some((hint) => lower.includes(hint));
}

function isWeakPublicKey(publicKeyType: string | null, publicKeyBits: number | null): boolean {
  if (publicKeyType === null || publicKeyBits === null) return false;
  const type = publicKeyType.toLowerCase();
  if (type === 'rsa' || type === 'rsa-pss') return publicKeyBits < 2048;
  if (type === 'ec') return publicKeyBits < 256;
  return false;
}

/** Deterministic website security baseline rule pack. */
export const websiteRulePack: RulePack = {
  id: 'website',
  version: '1.1.0',
  title: 'Website security baseline',
  description:
    'Deterministic baseline rules for HTTP response headers, cookie attributes, CORS policy, transport redirects, exposure indicators and the TLS certificate, protocol and cipher configuration.',
  rules: [
    {
      id: 'web.headers.missing-hsts',
      title: 'Strict-Transport-Security header is missing',
      description:
        'HTTPS responses should send Strict-Transport-Security so browsers enforce HTTPS for the host and its subdomains.',
      kind: 'web.header.missing',
      severity: 'medium',
      cwe: ['CWE-319'],
      tags: ['web', 'headers', 'tls'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!data.isHttps || data.headerNames.includes('strict-transport-security')) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'strict-transport-security',
          },
        };
      },
      remediation: {
        summary:
          'Send Strict-Transport-Security on every HTTPS response so browsers refuse to connect over plain HTTP.',
        steps: [
          'Add the response header Strict-Transport-Security: max-age=31536000; includeSubDomains after confirming every subdomain serves HTTPS.',
          'Only add the preload directive when the whole domain and its subdomains are committed to HTTPS and ready for the HSTS preload list.',
          'Emit the header on all HTTPS responses, including redirects and error responses, and keep plain HTTP serving only a redirect to HTTPS.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
          'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html',
          'https://www.rfc-editor.org/rfc/rfc6797',
          'https://cwe.mitre.org/data/definitions/319.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the response header names of the fetched HTTPS response for Strict-Transport-Security.',
      },
      limitations: [
        'Checked only on the fetched HTTPS response; other routes, subdomains or headers added or stripped by an intermediate CDN/proxy are not observed.',
        'A missing header is a configuration observation, not evidence that HTTPS itself is unavailable or that a downgrade attack is feasible.',
      ],
    },
    {
      id: 'web.headers.hsts-weak',
      title: 'Strict-Transport-Security header is weak',
      description:
        'Strict-Transport-Security should use a max-age of at least 180 days (15552000 seconds), must not be disabled with max-age=0, and should include includeSubDomains.',
      kind: 'web.header.weak',
      severity: 'medium',
      cwe: ['CWE-319'],
      tags: ['web', 'headers', 'tls', 'hsts'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!data.isHttps) return null;
        const raw = nonEmptyOrNull(data.headers['strict-transport-security'] ?? null);
        if (raw === null) return null;
        const parsed = parseHsts(raw);
        if (parsed === null) return null;
        const issues: string[] = [];
        if (parsed.maxAge === null) {
          issues.push('max-age-missing');
        } else if (parsed.maxAge === 0) {
          issues.push('max-age-zero');
        } else if (parsed.maxAge < HSTS_MIN_MAX_AGE) {
          issues.push('max-age-too-short');
        }
        if (!parsed.includeSubDomains) issues.push('include-subdomains-missing');
        if (issues.length === 0) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'strict-transport-security',
            maxAge: parsed.maxAge,
            includeSubDomains: parsed.includeSubDomains,
            issues,
          },
        };
      },
      remediation: {
        summary:
          'Use a strong HSTS policy: max-age=31536000; includeSubDomains once every subdomain serves HTTPS, and never max-age=0.',
        steps: [
          'Set Strict-Transport-Security: max-age=31536000; includeSubDomains (at least max-age=15552000; includeSubDomains) after confirming every subdomain supports HTTPS.',
          'Remove max-age=0 or short max-age values that leave browsers able to fall back to plain HTTP.',
          'Only add preload after the domain meets the HSTS preload requirements.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
          'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html',
          'https://www.rfc-editor.org/rfc/rfc6797',
          'https://cwe.mitre.org/data/definitions/319.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the Strict-Transport-Security header of the fetched HTTPS response for max-age and includeSubDomains.',
      },
      limitations: [
        'Weakness thresholds are fixed in this rule: max-age < 15552000 seconds (180 days, below the common one-year baseline), max-age=0, missing/invalid max-age, or missing includeSubDomains.',
        'Checked only on the fetched HTTPS response; CDN or reverse-proxy header rewrites, host-specific policies and browser HSTS state are not observed.',
        'A subdomain that does not support HTTPS may make includeSubDomains unsafe to enable; verify subdomains before remediation.',
      ],
    },
    {
      id: 'web.headers.missing-csp',
      title: 'Content-Security-Policy header is missing',
      description:
        'HTML responses should send a Content-Security-Policy to restrict which scripts, styles and other resources the browser may load.',
      kind: 'web.header.missing',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['web', 'headers', 'csp'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        if (data.headerNames.includes('content-security-policy')) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'content-security-policy',
          },
        };
      },
      remediation: {
        summary: 'Define a restrictive Content-Security-Policy and send it on every HTML response.',
        steps: [
          "Add a Content-Security-Policy header starting from default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' and tighten directives to the resources the site actually needs.",
          'Avoid unsafe-inline and unsafe-eval; use per-response nonces or hashes for inline scripts and styles.',
          'Roll the policy out in Content-Security-Policy-Report-Only first, review the reports, then enforce it.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the response header names of the fetched response for Content-Security-Policy.',
      },
      limitations: [
        'Checked only on the fetched response; a CSP delivered via a <meta> tag or applied only on some routes is not observed.',
        'Evaluated only for HTML-like responses (Content-Type missing or text/html, application/xhtml+xml); non-HTML responses are skipped.',
        'Absence of the header is a configuration observation; it does not prove that cross-site scripting is exploitable on the site.',
        'A CDN or reverse proxy may add or remove the header before it reaches the client.',
      ],
    },
    {
      id: 'web.headers.csp-unsafe-sources',
      title: 'Content-Security-Policy allows wildcard or insecure script sources',
      description:
        'Content-Security-Policy source lists for scripts/defaults should not use the wildcard * or insecure schemes (http:, data:) that weaken script injection protections.',
      kind: 'web.header.weak',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['web', 'headers', 'csp'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        const csp = nonEmptyOrNull(data.headers['content-security-policy'] ?? null);
        if (csp === null) return null;
        const directives = parseCspDirectives(csp);
        if (directives.size === 0) return null;
        const issues: string[] = [];
        const wildcardDirectives = ['default-src', 'script-src', 'script-src-elem', 'object-src'];
        const scriptSchemeDirectives = ['default-src', 'script-src', 'script-src-elem'];
        for (const name of wildcardDirectives) {
          const tokens = directiveTokens(directives, name);
          if (tokens === null) continue;
          for (const token of tokens) {
            if (token === '*') issues.push(`${name}:*`);
          }
        }
        for (const name of scriptSchemeDirectives) {
          const tokens = directiveTokens(directives, name);
          if (tokens === null) continue;
          for (const token of tokens) {
            if (token === 'http:' || token === 'data:') issues.push(`${name}:${token}`);
          }
        }
        if (issues.length === 0) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'content-security-policy',
            issues: Array.from(new Set(issues)),
          },
        };
      },
      remediation: {
        summary:
          'Replace wildcard and scheme-only CSP sources in script/default directives with explicit trusted origins.',
        steps: [
          'Remove the bare * source from default-src/script-src/script-src-elem/object-src and list the exact origins the site loads from.',
          "Remove http: and data: from script/default sources; serve scripts over HTTPS only and prefer 'self' with nonces or hashes.",
          "Restrict object-src to 'none' and review every source-list directive before enforcing the policy.",
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the Content-Security-Policy header into directives and checked script/default/object source lists for * and http:/data: sources.',
      },
      limitations: [
        'Checked only on the fetched response; directives inherited, assembled or rewritten by a CDN/edge worker or delivered via a <meta> tag are not observed.',
        'The rule reports wildcard/scheme sources in script/default/object directives only; it does not perform full CSP semantics evaluation or prove exploitability.',
        'A wildcard may be intentional on non-sensitive routes; verify the policy against the actual resource inventory before remediation.',
      ],
    },
    {
      id: 'web.headers.csp-missing-baseline',
      title: 'Content-Security-Policy is missing baseline directives',
      description:
        'A Content-Security-Policy should define the baseline directives default-src, object-src, base-uri and frame-ancestors to limit script, plugin, base-URL and framing abuse.',
      kind: 'web.header.weak',
      severity: 'low',
      cwe: ['CWE-693'],
      tags: ['web', 'headers', 'csp'],
      confidence: 0.8,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const csp = nonEmptyOrNull(data.headers['content-security-policy'] ?? null);
        if (csp === null) return null;
        const directives = parseCspDirectives(csp);
        if (directives.size === 0) return null;
        const baseline = ['default-src', 'object-src', 'base-uri', 'frame-ancestors'];
        const missing = baseline.filter((name) => !directives.has(name));
        if (missing.length === 0) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'content-security-policy',
            missing,
          },
        };
      },
      remediation: {
        summary:
          'Add the CSP baseline directives default-src, object-src, base-uri and frame-ancestors.',
        steps: [
          "Start from default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' and tighten each directive to the site's actual needs.",
          'Test the policy in Content-Security-Policy-Report-Only before enforcing it on all HTML responses.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the Content-Security-Policy header into directives and checked for default-src, object-src, base-uri and frame-ancestors.',
      },
      limitations: [
        'Checked only on the fetched HTML-like response; older payloads that omit the Content-Type header are treated as HTML-like.',
        'This is a baseline completeness check; a missing directive may be inherited differently by browser versions or covered by another policy header.',
        'A CDN or reverse proxy may add or remove the header before it reaches the client.',
      ],
    },
    {
      id: 'web.headers.csp-report-only',
      title: 'Content-Security-Policy-Report-Only header is present (not enforcing)',
      description:
        'Content-Security-Policy-Report-Only reports violations but does not enforce the policy; without an enforcing Content-Security-Policy it does not block script injection.',
      kind: 'web.header.weak',
      severity: 'low',
      cwe: ['CWE-693'],
      tags: ['web', 'headers', 'csp'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const reportOnly = nonEmptyOrNull(
          data.headers['content-security-policy-report-only'] ?? null,
        );
        if (reportOnly === null) return null;
        const enforcing = nonEmptyOrNull(data.headers['content-security-policy'] ?? null);
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'content-security-policy-report-only',
            reportOnlyPresent: true,
            enforcingCspPresent: enforcing !== null,
          },
        };
      },
      remediation: {
        summary:
          'Move the Content-Security-Policy from report-only to an enforcing Content-Security-Policy header after reviewing reports.',
        steps: [
          'Review the report-only violation reports for the routes that matter, fix legitimate violations, then send the same policy as Content-Security-Policy.',
          'Keep Content-Security-Policy-Report-Only only as an additional monitoring channel alongside an enforcing policy.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy-Report-Only',
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the Content-Security-Policy-Report-Only and Content-Security-Policy response headers of the fetched response.',
      },
      limitations: [
        'Checked only on the fetched HTML-like response; other routes may enforce CSP or add it via a <meta> tag.',
        'Report-only mode is a normal rollout or monitoring stage; data.enforcingCspPresent records whether an enforcing Content-Security-Policy header was also observed, so absence of enforcement is not assumed when it is true.',
        'A CDN or reverse proxy may add or remove either header before it reaches the client.',
      ],
    },
    {
      id: 'web.headers.missing-nosniff',
      title: 'X-Content-Type-Options header is missing or not set to nosniff',
      description:
        'HTML responses should send X-Content-Type-Options: nosniff so browsers do not MIME-sniff content away from the declared Content-Type.',
      kind: 'web.header.missing',
      severity: 'low',
      cwe: ['CWE-693'],
      tags: ['web', 'headers', 'mime'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const value = data.headers['x-content-type-options'] ?? null;
        if (value !== null && value.trim().toLowerCase() === 'nosniff') return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'x-content-type-options',
            value,
          },
        };
      },
      remediation: {
        summary:
          'Send X-Content-Type-Options: nosniff so browsers do not MIME-sniff responses away from the declared Content-Type.',
        steps: [
          'Add the response header X-Content-Type-Options: nosniff to all responses (nginx: add_header X-Content-Type-Options nosniff always;).',
          'Ensure static assets are served with accurate Content-Type headers so nosniff does not block legitimate resources.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options',
          'https://owasp.org/www-project-secure-headers/',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the X-Content-Type-Options response header of the fetched response for the value nosniff.',
      },
      limitations: [
        'Checked only on the fetched response; the header may be added or removed by a CDN or reverse proxy.',
        'Evaluated only for HTML-like responses (Content-Type missing or text/html, application/xhtml+xml); non-HTML responses are skipped.',
        'Missing nosniff does not prove that a MIME confusion attack is possible on this site.',
      ],
    },
    {
      id: 'web.headers.missing-frame-protection',
      title: 'Frame embedding protection is missing',
      description:
        'HTML responses should restrict framing with Content-Security-Policy frame-ancestors and/or a valid X-Frame-Options value (DENY or SAMEORIGIN) to prevent clickjacking.',
      kind: 'web.header.missing',
      severity: 'medium',
      cwe: ['CWE-1021'],
      tags: ['web', 'headers', 'clickjacking'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const rawXFrameOptions = nonEmptyOrNull(data.headers['x-frame-options'] ?? null);
        const xFrameOptions =
          rawXFrameOptions !== null &&
          ['deny', 'sameorigin'].includes(rawXFrameOptions.trim().toLowerCase())
            ? rawXFrameOptions
            : null;
        const csp = nonEmptyOrNull(data.headers['content-security-policy'] ?? null);
        const hasFrameAncestors = csp !== null && parseCspDirectives(csp).has('frame-ancestors');
        if (xFrameOptions !== null || hasFrameAncestors) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            xFrameOptions,
            cspFrameAncestors: false,
          },
        };
      },
      remediation: {
        summary:
          'Protect the page from being framed by sending Content-Security-Policy frame-ancestors and/or X-Frame-Options.',
        steps: [
          "Add frame-ancestors 'none' (or 'self') to the Content-Security-Policy header; frame-ancestors is the modern control and cannot be set in a <meta> CSP.",
          'If legacy browsers must be covered, also send X-Frame-Options: DENY (or SAMEORIGIN when same-origin framing is required).',
          'Apply the same policy to error pages and authenticated views.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options',
          'https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/1021.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the X-Frame-Options and Content-Security-Policy response headers of the fetched response.',
      },
      limitations: [
        'Checked only on the fetched response; framing protections may differ on other routes or be added by a CDN/proxy.',
        'Evaluated only for HTML-like responses (Content-Type missing or text/html, application/xhtml+xml); non-HTML responses are skipped.',
        'X-Frame-Options is accepted only as DENY or SAMEORIGIN (case-insensitive); other values (e.g. ALLOWALL) and a frame-ancestors lookalike outside a real CSP directive are treated as missing protection.',
        'The rule flags clickjacking protection as absent; it does not test whether a clickjacking attack is actually exploitable against a specific flow.',
      ],
    },
    {
      id: 'web.headers.missing-referrer-policy',
      title: 'Referrer-Policy header is missing or empty',
      description:
        'HTML responses should send Referrer-Policy to limit how much URL information is leaked to other origins.',
      kind: 'web.header.missing',
      severity: 'low',
      cwe: ['CWE-200'],
      tags: ['web', 'headers', 'privacy'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const value = nonEmptyOrNull(data.headers['referrer-policy'] ?? null);
        if (value !== null) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'referrer-policy',
          },
        };
      },
      remediation: {
        summary:
          'Send Referrer-Policy to limit how much URL information is leaked to other origins.',
        steps: [
          'Add the response header Referrer-Policy: strict-origin-when-cross-origin (or Referrer-Policy: no-referrer for stricter privacy).',
          'Apply the header to all responses, including those that redirect off-site.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy',
          'https://owasp.org/www-project-secure-headers/',
          'https://cwe.mitre.org/data/definitions/200.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Inspected the Referrer-Policy response header of the fetched response.',
      },
      limitations: [
        'Checked only on the fetched response; other routes and resources may set a different policy or supply one via <meta name="referrer">.',
        'Evaluated only for HTML-like responses (Content-Type missing or text/html, application/xhtml+xml); non-HTML responses are skipped.',
        'Browsers have different default referrer policies, so the effective risk depends on the client.',
      ],
    },
    {
      id: 'web.headers.referrer-policy-weak',
      title: 'Referrer-Policy uses a weak value',
      description:
        'Referrer-Policy should not use unsafe-url or no-referrer-when-downgrade, which leak full URLs or referrers to other origins and on downgrades.',
      kind: 'web.header.weak',
      severity: 'low',
      cwe: ['CWE-200'],
      tags: ['web', 'headers', 'privacy'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const raw = nonEmptyOrNull(data.headers['referrer-policy'] ?? null);
        if (raw === null) return null;
        const tokens = raw
          .split(',')
          .map((token) => token.trim().toLowerCase())
          .filter((token) => token.length > 0);
        const effective = tokens[tokens.length - 1] ?? null;
        if (effective === null || !REFERRER_POLICY_WEAK_VALUES.includes(effective)) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'referrer-policy',
            value: effective,
          },
        };
      },
      remediation: {
        summary:
          'Use a privacy-preserving Referrer-Policy such as strict-origin-when-cross-origin or no-referrer.',
        steps: [
          'Replace Referrer-Policy: unsafe-url / no-referrer-when-downgrade with strict-origin-when-cross-origin (or no-referrer for stricter privacy).',
          'Apply the header to all responses, including those that redirect off-site.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy',
          'https://owasp.org/www-project-secure-headers/',
          'https://cwe.mitre.org/data/definitions/200.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the effective (last comma-separated) Referrer-Policy value of the fetched response.',
      },
      limitations: [
        'Checked only on the fetched HTML-like response; other routes and resources may set a different policy or supply one via <meta name="referrer">.',
        'Only the two explicitly weak values unsafe-url and no-referrer-when-downgrade are reported; browser-specific fallback behavior for multi-value headers is approximated by the last token.',
        'A CDN or reverse proxy may add or remove the header before it reaches the client.',
      ],
    },
    {
      id: 'web.headers.missing-permissions-policy',
      title: 'Permissions-Policy header is missing',
      description:
        'HTML responses may send Permissions-Policy to restrict browser features (camera, microphone, geolocation, etc.) for the page and embedded content.',
      kind: 'web.header.missing',
      severity: 'low',
      cwe: ['CWE-693'],
      tags: ['web', 'headers', 'permissions'],
      confidence: 0.5,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const value = nonEmptyOrNull(data.headers['permissions-policy'] ?? null);
        if (value !== null) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'permissions-policy',
          },
        };
      },
      remediation: {
        summary:
          'Consider sending a Permissions-Policy that disables browser features the site does not use.',
        steps: [
          'Add Permissions-Policy with restrictive allowlists for features you do not use, for example geolocation=(), camera=(), microphone=().',
          'Review embedded iframes and third-party scripts before enabling features for specific origins.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy',
          'https://owasp.org/www-project-secure-headers/',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Inspected the Permissions-Policy response header of the fetched response.',
      },
      limitations: [
        'Low-confidence advisory check: a missing Permissions-Policy is not a vulnerability by itself and browsers default to policy-dependent behavior for many features.',
        'Checked only on the fetched HTML-like response; CDN/proxy header rewrites and iframe allow attributes are not observed.',
      ],
    },
    {
      id: 'web.headers.permissions-policy-wildcard',
      title: 'Permissions-Policy allows features for any origin',
      description:
        'Permissions-Policy allowlists should not use the wildcard * for sensitive browser features.',
      kind: 'web.header.weak',
      severity: 'low',
      cwe: ['CWE-693'],
      tags: ['web', 'headers', 'permissions'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        const raw = nonEmptyOrNull(data.headers['permissions-policy'] ?? null);
        if (raw === null) return null;
        const features: string[] = [];
        for (const item of raw.split(',')) {
          const trimmed = item.trim();
          if (trimmed.length === 0) continue;
          const eq = trimmed.indexOf('=');
          if (eq < 0) continue;
          const name = trimmed.slice(0, eq).trim().toLowerCase();
          const allowlist = trimmed.slice(eq + 1).trim();
          if (name.length === 0) continue;
          if (/(^|[^a-z0-9-])\*(?=$|[^a-z0-9-])/.test(allowlist)) features.push(name);
        }
        if (features.length === 0) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'permissions-policy',
            features: Array.from(new Set(features)),
          },
        };
      },
      remediation: {
        summary:
          'Replace wildcard Permissions-Policy allowlists with explicit trusted origins or an empty allowlist ().',
        steps: [
          'Change feature=* entries to feature=() when no origin needs the feature, or list the exact origins in parentheses.',
          'Review which features embedded iframes actually require before enabling them.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy',
          'https://owasp.org/www-project-secure-headers/',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the Permissions-Policy response header and checked feature allowlists for the * wildcard.',
      },
      limitations: [
        'Checked only on the fetched response; browser support and default behavior for individual features vary.',
        'Some features may legitimately use * for public content; confirm the site intent before remediation.',
      ],
    },
    {
      id: 'web.headers.cross-origin-policy-weak',
      title: 'Cross-Origin isolation header is set to a permissive value',
      description:
        'Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy and Cross-Origin-Resource-Policy should not be explicitly set to permissive values (unsafe-none or cross-origin) when isolation is intended.',
      kind: 'web.header.weak',
      severity: 'low',
      cwe: ['CWE-346'],
      tags: ['web', 'headers', 'cross-origin'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const coop = nonEmptyOrNull(data.headers['cross-origin-opener-policy'] ?? null);
        const coep = nonEmptyOrNull(data.headers['cross-origin-embedder-policy'] ?? null);
        const corp = nonEmptyOrNull(data.headers['cross-origin-resource-policy'] ?? null);
        const issues: string[] = [];
        if (coop !== null && coop.trim().toLowerCase() === 'unsafe-none') {
          issues.push('cross-origin-opener-policy:unsafe-none');
        }
        if (coep !== null && coep.trim().toLowerCase() === 'unsafe-none') {
          issues.push('cross-origin-embedder-policy:unsafe-none');
        }
        if (corp !== null && corp.trim().toLowerCase() === 'cross-origin') {
          issues.push('cross-origin-resource-policy:cross-origin');
        }
        if (issues.length === 0) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            issues,
          },
        };
      },
      remediation: {
        summary:
          'Review explicit permissive cross-origin isolation values and tighten them when the page does not need to share cross-origin opener/embedder/resource access.',
        steps: [
          'Set Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Embedder-Policy: require-corp when cross-origin isolation is desired.',
          'Use Cross-Origin-Resource-Policy: same-origin or same-site unless a resource is intentionally public cross-origin.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy',
          'https://cwe.mitre.org/data/definitions/346.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the COOP/COEP/CORP response headers of the fetched response for explicit permissive values.',
      },
      limitations: [
        'Advisory low-severity check: ordinary sites are not required to configure COOP/COEP/CORP, so missing headers are not reported.',
        'CORP: cross-origin is often intentional for public CDN resources; confirm the resource audience before remediation.',
        'Checked only on the fetched HTML-like response; other routes and CDN header rewrites are not observed.',
      ],
    },
    {
      id: 'web.headers.csp-unsafe-directives',
      title: 'Content-Security-Policy allows unsafe-inline or unsafe-eval',
      description:
        "Content-Security-Policy should not rely on 'unsafe-inline' or 'unsafe-eval', which weaken script injection protections.",
      kind: 'web.header.weak',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['web', 'headers', 'csp'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        const csp = nonEmptyOrNull(data.headers['content-security-policy'] ?? null);
        if (csp === null) return null;
        const parsed = parseCspDirectives(csp);
        const found = new Set<string>();
        for (const tokens of parsed.values()) {
          for (const token of tokens) {
            const normalized = token.replace(/^'+|'+$/g, '');
            if (normalized === 'unsafe-inline') found.add('unsafe-inline');
            if (normalized === 'unsafe-eval') found.add('unsafe-eval');
          }
        }
        const directives: string[] = [];
        if (found.has('unsafe-inline')) directives.push('unsafe-inline');
        if (found.has('unsafe-eval')) directives.push('unsafe-eval');
        if (directives.length === 0) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'content-security-policy',
            directives,
          },
        };
      },
      remediation: {
        summary:
          "Remove 'unsafe-inline' and 'unsafe-eval' from the Content-Security-Policy and use nonces or hashes instead.",
        steps: [
          "Replace 'unsafe-inline' in script-src/style-src with per-response nonces ('nonce-...') or hashes ('sha256-...').",
          "Remove 'unsafe-eval' and refactor code that relies on eval(), new Function() or string-based timers.",
          "Consider 'strict-dynamic' with nonces for script loading and verify the policy in report-only mode before enforcing it.",
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the Content-Security-Policy response header for unsafe-inline or unsafe-eval directives.',
      },
      limitations: [
        'Checked only on the fetched response; the policy may vary per route or be assembled by a CDN/edge worker.',
        'The rule reports weak directives; it does not confirm that the policy renders a cross-site scripting attack exploitable.',
      ],
    },
    {
      id: 'web.headers.version-disclosure',
      title: 'Server response headers disclose software details',
      description:
        'Server and X-Powered-By response headers disclose server software, framework or version details useful for reconnaissance.',
      kind: 'web.info-disclosure',
      severity: 'low',
      cwe: ['CWE-200'],
      tags: ['web', 'headers', 'disclosure'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        const server = nonEmptyOrNull(data.headers['server'] ?? null);
        const xPoweredBy = nonEmptyOrNull(data.headers['x-powered-by'] ?? null);
        if (server === null && xPoweredBy === null) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            server,
            xPoweredBy,
          },
        };
      },
      remediation: {
        summary:
          'Reduce or remove Server and X-Powered-By headers that disclose server software and versions.',
        steps: [
          'In nginx set server_tokens off; in Apache set ServerTokens Prod and ServerSignature Off.',
          "Remove the X-Powered-By header (PHP: expose_php = Off; Express: app.disable('x-powered-by')).",
          'Keep version details in internal inventory and monitoring rather than public response headers.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Server',
          'https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens',
          'https://httpd.apache.org/docs/2.4/mod/core.html#servertokens',
          'https://cwe.mitre.org/data/definitions/200.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the Server and X-Powered-By response headers of the fetched response for disclosed values.',
      },
      limitations: [
        'Checked only on the fetched response; headers may be rewritten or added by a reverse proxy or CDN.',
        'Version disclosure is reconnaissance information; the rule does not determine whether the disclosed version is vulnerable.',
      ],
    },
    {
      id: 'web.cors.wildcard-origin',
      title: 'CORS policy allows any origin',
      description:
        'Access-Control-Allow-Origin: * lets any website read the response in the user browser context when credentials are not required.',
      kind: 'web.cors.misconfig',
      severity: 'medium',
      cwe: ['CWE-942'],
      tags: ['web', 'cors'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (data.cors.allowOrigin !== '*') return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'access-control-allow-origin',
            allowOrigin: data.cors.allowOrigin,
            probeOrigin: data.cors.probeOrigin,
          },
        };
      },
      remediation: {
        summary:
          'Replace Access-Control-Allow-Origin: * with an explicit allow-list of trusted origins.',
        steps: [
          'Return Access-Control-Allow-Origin only for origins on an explicit server-side allow-list; never echo an arbitrary Origin header.',
          'Keep the wildcard only for unauthenticated, non-sensitive resources that are safe for any site to read.',
          'Do not combine a wildcard with Access-Control-Allow-Credentials: true; browsers reject the combination but misconfigurations are often copied.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin',
          'https://cwe.mitre.org/data/definitions/942.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the Access-Control-Allow-Origin response header of the fetched response.',
      },
      limitations: [
        'Checked only on the fetched response to the requested URL; API routes may use different CORS policies.',
        'A wildcard on public, unauthenticated content may be intentional; the rule reports the configuration, not exploitability.',
      ],
    },
    {
      id: 'web.cors.allow-origin-null',
      title: 'CORS policy allows the null origin',
      description:
        'Access-Control-Allow-Origin: null can be matched by sandboxed iframes or local files and allows untrusted contexts to read responses.',
      kind: 'web.cors.misconfig',
      severity: 'medium',
      cwe: ['CWE-942'],
      tags: ['web', 'cors'],
      confidence: 0.8,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        const allowOrigin =
          data.cors.allowOrigin ?? data.headers['access-control-allow-origin'] ?? null;
        if (allowOrigin === null || allowOrigin.trim().toLowerCase() !== 'null') return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'access-control-allow-origin',
            allowOrigin: 'null',
            probeOrigin: data.cors.probeOrigin,
          },
        };
      },
      remediation: {
        summary:
          'Replace Access-Control-Allow-Origin: null with an explicit allow-list of trusted HTTPS origins.',
        steps: [
          'Never echo or hard-code the null origin; validate the request Origin against a fixed server-side allow-list.',
          'If sandboxed or file-based clients need access, route them through a trusted origin or a server-side proxy instead.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS',
          'https://cwe.mitre.org/data/definitions/942.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the Access-Control-Allow-Origin response header of the fetched response for the null origin.',
      },
      limitations: [
        'Checked only on the fetched response to the requested URL; other API routes and preflight responses may use different CORS policies.',
        'The rule reports the observed header value; actual exploitability depends on what data the endpoint exposes.',
      ],
    },
    {
      id: 'web.cors.wildcard-with-credentials',
      title: 'CORS policy combines wildcard origin with credentials',
      description:
        'Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true is an invalid and commonly copied CORS misconfiguration.',
      kind: 'web.cors.misconfig',
      severity: 'medium',
      cwe: ['CWE-942'],
      tags: ['web', 'cors'],
      confidence: 0.6,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        const allowOrigin =
          data.cors.allowOrigin ?? data.headers['access-control-allow-origin'] ?? null;
        const allowCredentials =
          data.cors.allowCredentials ||
          (data.headers['access-control-allow-credentials'] ?? '').trim().toLowerCase() === 'true';
        if (allowOrigin !== '*' || !allowCredentials) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'access-control-allow-origin',
            allowOrigin: '*',
            allowCredentials: true,
          },
        };
      },
      remediation: {
        summary:
          'Do not send Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.',
        steps: [
          'Remove Access-Control-Allow-Credentials: true from wildcard CORS responses, or replace * with an explicit allow-list of trusted origins.',
          'Return Access-Control-Allow-Origin only for origins that need credentialed cross-origin access and add Vary: Origin.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Credentials',
          'https://cwe.mitre.org/data/definitions/942.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the Access-Control-Allow-Origin and Access-Control-Allow-Credentials response headers of the fetched response.',
      },
      limitations: [
        'Browsers reject the wildcard plus credentials combination for credentialed requests, so impact is lower than reflected-origin-with-credentials (confidence is deliberately reduced).',
        'Checked only on the fetched response; other routes, preflight responses or proxies may alter the headers.',
      ],
    },
    {
      id: 'web.cors.reflected-origin-with-credentials',
      title: 'CORS policy reflects arbitrary origins with credentials',
      description:
        'Reflecting the request Origin in Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true lets arbitrary sites make credentialed cross-origin requests.',
      kind: 'web.cors.misconfig',
      severity: 'high',
      cwe: ['CWE-942', 'CWE-346'],
      tags: ['web', 'cors'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!(data.cors.reflected && data.cors.allowCredentials)) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            header: 'access-control-allow-origin',
            allowOrigin: data.cors.allowOrigin,
            probeOrigin: data.cors.probeOrigin,
            allowCredentials: true,
          },
        };
      },
      remediation: {
        summary:
          'Stop reflecting arbitrary Origin headers in CORS responses, especially with Access-Control-Allow-Credentials: true.',
        steps: [
          'Validate the request Origin against a fixed allow-list and return Access-Control-Allow-Origin only for matching origins.',
          'Never echo the Origin header back together with Access-Control-Allow-Credentials: true for untrusted origins.',
          'Add Vary: Origin when responses depend on the Origin header and avoid caching credentialed responses across origins.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Credentials',
          'https://cwe.mitre.org/data/definitions/942.html',
          'https://cwe.mitre.org/data/definitions/346.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Sent a benign probe Origin header and compared Access-Control-Allow-Origin with the probe value and the credentials header.',
      },
      limitations: [
        'Checked with one benign probe Origin on the fetched URL only; other probe values, routes or preflight responses are not inspected.',
        'The rule does not attempt to read authenticated data cross-origin; it reports the observed header combination.',
      ],
    },
    {
      id: 'web.transport.https-redirect-missing',
      title: 'HTTP response is not redirected to HTTPS',
      description:
        'Plain HTTP requests should redirect to HTTPS instead of serving content over an unencrypted connection.',
      kind: 'web.transport',
      severity: 'medium',
      cwe: ['CWE-319'],
      tags: ['web', 'transport', 'tls'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (data.isHttps) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            isHttps: false,
            redirectChainLength: data.redirectChainLength,
          },
        };
      },
      remediation: {
        summary:
          'Redirect all plain HTTP requests to HTTPS with a permanent redirect and enable HSTS after verification.',
        steps: [
          'Configure the HTTP listener to return 301 or 308 to the https:// equivalent of the requested URL.',
          'Do not serve content or APIs over plain HTTP; keep only the redirect.',
          'After HTTPS works on every host, send Strict-Transport-Security: max-age=31536000; includeSubDomains.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/319.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Compared the requested URL with the final URL after following in-scope redirects and checked the final scheme.',
      },
      limitations: [
        'Checked on the fetched URL only; HTTP-to-HTTPS redirects may be configured differently for other hosts or paths.',
        'The observation ends at the final in-scope URL; redirects handled by a CDN or browser-only mechanisms are not observed.',
      ],
    },
    {
      id: 'web.transport.https-downgrade',
      title: 'HTTPS response redirects to plain HTTP',
      description:
        'The HTTPS response returned a redirect to a plain-HTTP URL. The redirect was blocked and not followed, but it indicates a transport downgrade path.',
      kind: 'web.transport',
      severity: 'high',
      cwe: ['CWE-319'],
      tags: ['web', 'transport', 'tls'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        const downgrade = data.blockedDowngrade;
        if (downgrade === null) return null;
        if (downgrade.targetUrl === null || downgrade.targetUrl.trim() === '') return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            blockedDowngrade: {
              url: downgrade.url,
              status: downgrade.status,
              location: downgrade.location,
              targetUrl: downgrade.targetUrl,
            },
          },
        };
      },
      remediation: {
        summary:
          'Remove HTTPS-to-HTTP redirects and redirect plain HTTP requests to HTTPS instead.',
        steps: [
          'Change the server, load balancer and application redirect target from http:// to https:// for the same host.',
          'Keep the plain-HTTP listener serving only a 301/308 redirect to HTTPS and enable HSTS on HTTPS responses.',
          'Audit links, canonical URLs and application redirect logic for hard-coded http:// targets.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections',
          'https://cwe.mitre.org/data/definitions/319.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the root response blockedDowngrade record produced when an HTTPS-to-HTTP redirect was blocked before sending any plaintext request.',
      },
      limitations: [
        'The downgrade target was blocked and never requested; the finding relies on the Location header observed on the HTTPS response.',
        'Checked on the fetched URL only; other routes, hosts or CDN-level redirects may differ.',
        'The blocked redirect is recorded in root data and run limitations with data.truncated: true; no follow-up request is made.',
      ],
    },
    {
      id: 'web.exposure.directory-listing',
      title: 'Directory listing appears to be exposed',
      description:
        'The fetched response body looks like a web server directory listing, exposing files that are not meant to be browsed.',
      kind: 'web.exposure.directory-listing',
      severity: 'medium',
      cwe: ['CWE-548'],
      tags: ['web', 'exposure'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!data.directoryListing) return null;
        return {
          data: {
            url: data.url,
            finalUrl: data.finalUrl,
            directoryListing: true,
          },
        };
      },
      remediation: {
        summary: 'Disable directory listing so directory paths do not expose file inventories.',
        steps: [
          'In nginx set autoindex off; in Apache remove Indexes from the Options directive (Options -Indexes).',
          'Disable public directory browsing on CDN/object storage buckets and require index documents.',
        ],
        links: [
          'https://httpd.apache.org/docs/2.4/mod/core.html#options',
          'https://nginx.org/en/docs/http/ngx_http_autoindex_module.html',
          'https://cwe.mitre.org/data/definitions/548.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the fetched root response body for directory listing markers such as "Index of /".',
      },
      limitations: [
        'Checked only the fetched root response body; subdirectories and other listing pages are not enumerated.',
        'Detection relies on common listing markers and may miss customized directory index pages.',
      ],
    },
    {
      id: 'web.cookie.missing-secure',
      title: 'Cookie is set without the Secure attribute',
      description:
        'Cookies should carry the Secure attribute so browsers only send them over HTTPS.',
      kind: 'web.cookie.attribute',
      severity: 'medium',
      cwe: ['CWE-614'],
      tags: ['web', 'cookies'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_COOKIE,
      evaluate(fact) {
        const data = parseCookie(fact);
        if (data.secure) return null;
        return {
          data: {
            url: data.url,
            name: data.name,
            attribute: 'Secure',
          },
        };
      },
      remediation: {
        summary: 'Add the Secure attribute so the cookie is only sent over HTTPS.',
        steps: [
          'Append ; Secure to the Set-Cookie header for this cookie on HTTPS responses.',
          'Serve the whole site over HTTPS so the cookie is never sent in clear text.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
          'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/614.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Inspected the Set-Cookie attributes of the cookie in the fetched HTTP response.',
      },
      limitations: [
        'Checked only on cookies set by the fetched response; cookies set by other routes, APIs or subdomains are not observed.',
        'Cookie values are not retained; the rule evaluates attribute presence only.',
      ],
    },
    {
      id: 'web.cookie.missing-httponly',
      title: 'Cookie is set without the HttpOnly attribute',
      description:
        'Cookies that do not need to be read by JavaScript should carry HttpOnly to reduce theft via cross-site scripting.',
      kind: 'web.cookie.attribute',
      severity: 'medium',
      cwe: ['CWE-1004'],
      tags: ['web', 'cookies'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_COOKIE,
      evaluate(fact) {
        const data = parseCookie(fact);
        if (data.httpOnly) return null;
        return {
          data: {
            url: data.url,
            name: data.name,
            attribute: 'HttpOnly',
          },
        };
      },
      remediation: {
        summary: 'Add the HttpOnly attribute so client-side scripts cannot read the cookie.',
        steps: [
          'Append ; HttpOnly to the Set-Cookie header for this cookie when it does not need to be read by JavaScript.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
          'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/1004.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Inspected the Set-Cookie attributes of the cookie in the fetched HTTP response.',
      },
      limitations: [
        'Checked only on cookies set by the fetched response; other routes and subdomains may set different attributes.',
        'Session cookies designed for JavaScript clients may legitimately omit HttpOnly; the rule reports the attribute state only.',
      ],
    },
    {
      id: 'web.cookie.samesite-missing',
      title: 'Cookie is set without a valid SameSite attribute',
      description:
        'Cookies should declare a valid SameSite value (Lax or Strict, or None with Secure) to limit cross-site cookie sending and CSRF exposure; a missing or unrecognized SameSite value is reported.',
      kind: 'web.cookie.attribute',
      severity: 'low',
      cwe: ['CWE-1275'],
      tags: ['web', 'cookies'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_COOKIE,
      evaluate(fact) {
        const data = parseCookie(fact);
        if (data.sameSite !== null) return null;
        return {
          data: {
            url: data.url,
            name: data.name,
            attribute: 'SameSite',
            sameSite: null,
          },
        };
      },
      remediation: {
        summary: 'Add a SameSite attribute (Lax or Strict) to limit cross-site cookie sending.',
        steps: [
          'Append ; SameSite=Lax (or ; SameSite=Strict for sensitive cookies) to the Set-Cookie header.',
          'Use SameSite=None; Secure only when the cookie must be sent on cross-site requests.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite',
          'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/1275.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Inspected the SameSite attribute of the cookie in the fetched HTTP response.',
      },
      limitations: [
        'Checked only on cookies set by the fetched response; other routes, APIs or subdomains are not observed.',
        'A missing SameSite attribute and an unrecognized value (e.g. SameSite=Bogus, recorded as sameSite: null) are both reported as an invalid/missing SameSite state.',
        'Some browsers default a missing SameSite to Lax; the rule reports the explicit attribute state, not browser-specific behavior.',
      ],
    },
    {
      id: 'web.cookie.host-prefix-invalid',
      title: 'Cookie with __Host- prefix violates prefix requirements',
      description:
        'The __Host- cookie prefix requires the Secure attribute, Path=/ and no Domain attribute; browsers reject cookies that violate these rules.',
      kind: 'web.cookie.attribute',
      severity: 'medium',
      cwe: ['CWE-614'],
      tags: ['web', 'cookies', 'prefix'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_COOKIE,
      evaluate(fact) {
        const data = parseCookie(fact);
        if (data.name === null || !data.name.startsWith('__Host-')) return null;
        if (data.secure && data.path === '/' && data.domain === null) return null;
        const issues: string[] = [];
        if (!data.secure) issues.push('missing-secure');
        if (data.path !== '/') issues.push('path-not-root');
        if (data.domain !== null) issues.push('domain-present');
        return {
          data: {
            url: data.url,
            name: data.name,
            attribute: 'Prefix',
            prefix: '__Host-',
            secure: data.secure,
            path: data.path,
            domain: data.domain,
            issues,
          },
        };
      },
      remediation: {
        summary: 'Set __Host- cookies with Secure, Path=/ and no Domain attribute.',
        steps: [
          'Append ; Secure and ; Path=/ to the Set-Cookie header for this cookie and remove any Domain attribute.',
          'Serve the site over HTTPS so the cookie is never sent in clear text.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#cookie_prefixes',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
          'https://cwe.mitre.org/data/definitions/614.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the Set-Cookie name, Secure, Path and Domain attributes of the cookie in the fetched HTTP response.',
      },
      limitations: [
        'Checked only on cookies set by the fetched response; cookie values are not retained.',
        'A cookie whose Path or Domain attribute was omitted is treated as violating the __Host- prefix contract (Path=/ and no Domain are both required).',
        'Browsers reject non-conforming __Host- cookies, so the impact depends on the client behavior being tested.',
      ],
    },
    {
      id: 'web.cookie.secure-prefix-invalid',
      title: 'Cookie with __Secure- prefix is not Secure',
      description:
        'The __Secure- cookie prefix requires the Secure attribute; browsers reject a __Secure- cookie without Secure.',
      kind: 'web.cookie.attribute',
      severity: 'medium',
      cwe: ['CWE-614'],
      tags: ['web', 'cookies', 'prefix'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_COOKIE,
      evaluate(fact) {
        const data = parseCookie(fact);
        if (data.name === null || !data.name.startsWith('__Secure-')) return null;
        if (data.secure) return null;
        return {
          data: {
            url: data.url,
            name: data.name,
            attribute: 'Prefix',
            prefix: '__Secure-',
            secure: false,
          },
        };
      },
      remediation: {
        summary: 'Add the Secure attribute to cookies using the __Secure- prefix.',
        steps: [
          'Append ; Secure to the Set-Cookie header for this cookie on HTTPS responses.',
          'Serve the whole site over HTTPS so the cookie is never sent in clear text.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#cookie_prefixes',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
          'https://cwe.mitre.org/data/definitions/614.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the Set-Cookie name and Secure attribute of the cookie in the fetched HTTP response.',
      },
      limitations: [
        'Checked only on cookies set by the fetched response; other routes and subdomains may set different attributes.',
        'This rule overlaps with web.cookie.missing-secure for __Secure- cookies; both conclusions can reference the same cookie observation.',
      ],
    },
    {
      id: 'web.cookie.samesite-none-without-secure',
      title: 'Cookie uses SameSite=None without Secure',
      description:
        'Cookies with SameSite=None must also carry Secure; browsers reject SameSite=None cookies without the Secure attribute.',
      kind: 'web.cookie.attribute',
      severity: 'medium',
      cwe: ['CWE-1275'],
      tags: ['web', 'cookies'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_COOKIE,
      evaluate(fact) {
        const data = parseCookie(fact);
        if (data.secure) return null;
        if ((data.sameSite ?? '').trim().toLowerCase() !== 'none') return null;
        return {
          data: {
            url: data.url,
            name: data.name,
            attribute: 'SameSite',
            sameSite: 'none',
            secure: false,
          },
        };
      },
      remediation: {
        summary: 'Add the Secure attribute when SameSite=None is required.',
        steps: [
          'Append ; Secure to any cookie that sets SameSite=None.',
          'If the cookie does not need cross-site sending, use SameSite=Lax or Strict instead of None.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite',
          'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/1275.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the SameSite and Secure attributes of the cookie in the fetched HTTP response.',
      },
      limitations: [
        'This rule overlaps with web.cookie.missing-secure; it specifically flags the browser requirement that SameSite=None cookies must be Secure.',
        'Checked only on cookies set by the fetched response; server-side session behavior is not observed.',
      ],
    },
    {
      id: 'web.exposure.git-head',
      title: 'Exposed .git metadata detected',
      description:
        'The curated .git probe found repository metadata reachable from the web, which can expose source code and committed secrets.',
      kind: 'web.exposure.sensitive-file',
      severity: 'high',
      cwe: ['CWE-538'],
      tags: ['web', 'exposure', 'git'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_PROBE,
      evaluate(fact) {
        const data = parseProbe(fact);
        if (!data.indicators.gitHead) return null;
        return {
          data: {
            url: data.url,
            path: data.path,
            status: data.status,
            indicator: 'gitHead',
          },
        };
      },
      remediation: {
        summary:
          'Block access to .git metadata, remove it from the deployed web root and rotate any exposed secrets.',
        steps: [
          'Deny dotfiles such as /.git at the web server or CDN (nginx: location ~ /\\.(?!well-known) { deny all; }; Apache: RedirectMatch 404 "/\\.git").',
          'Deploy build artifacts instead of a repository checkout and delete .git from any directory served by the web server.',
          'Rotate credentials, tokens or signing keys that were ever committed to the repository.',
        ],
        links: [
          'https://cwe.mitre.org/data/definitions/538.html',
          'https://cwe.mitre.org/data/definitions/527.html',
          'https://owasp.org/www-project-web-security-testing-guide/',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the HTTP status and response content of the curated /.git/HEAD exposure probe.',
      },
      limitations: [
        'Checked only the curated exposure probe path; it does not clone the repository or enumerate every commit or object.',
        'A positive indicator shows the path is publicly reachable; it does not quantify what source or secrets can be recovered.',
      ],
    },
    {
      id: 'web.exposure.env-file',
      title: 'Exposed .env file detected',
      description:
        'The curated .env probe found an environment configuration file reachable from the web, which may leak credentials and keys.',
      kind: 'web.exposure.sensitive-file',
      severity: 'high',
      cwe: ['CWE-538'],
      tags: ['web', 'exposure', 'env'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_PROBE,
      evaluate(fact) {
        const data = parseProbe(fact);
        if (!data.indicators.envFile) return null;
        return {
          data: {
            url: data.url,
            path: data.path,
            status: data.status,
            indicator: 'envFile',
          },
        };
      },
      remediation: {
        summary:
          'Remove the .env file from the public web root, block dotfile access and rotate any exposed secrets.',
        steps: [
          'Deny dotfiles at the web server or CDN (nginx: location ~ /\\.(?!well-known) { deny all; }; Apache: RedirectMatch 404 "/\\.env").',
          'Keep environment configuration outside the document root and inject it at runtime; remove .env from deployments.',
          'Rotate every credential, API key or token contained in the exposed file.',
        ],
        links: [
          'https://cwe.mitre.org/data/definitions/538.html',
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://owasp.org/www-project-web-security-testing-guide/',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the HTTP status and response content of the curated /.env exposure probe.',
      },
      limitations: [
        'Checked only the curated exposure probe path; other dotfiles and environment variants are not enumerated.',
        'The rule records that the path is reachable; it does not store or validate the contents of the file.',
      ],
    },
    {
      id: 'web.exposure.backup-file',
      title: 'Exposed backup or archive file detected',
      description:
        'The curated backup probe found an archive or backup file reachable from the web, which can leak source code or data.',
      kind: 'web.exposure.sensitive-file',
      severity: 'medium',
      cwe: ['CWE-530'],
      tags: ['web', 'exposure', 'backup'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_PROBE,
      evaluate(fact) {
        const data = parseProbe(fact);
        if (!data.indicators.backupFile) return null;
        return {
          data: {
            url: data.url,
            path: data.path,
            status: data.status,
            indicator: 'backupFile',
          },
        };
      },
      remediation: {
        summary:
          'Remove backup archives from the public web root and deny backup file extensions at the web server.',
        steps: [
          'Delete archives, database dumps and editor backups from every directory served by the web server.',
          'Deny backup extensions at the server or CDN (for example location ~* \\.(bak|old|orig|save|swp|sql|tar|gz|zip)$ { deny all; }).',
          'Store backups outside the document root with access controls.',
        ],
        links: [
          'https://cwe.mitre.org/data/definitions/530.html',
          'https://cwe.mitre.org/data/definitions/538.html',
          'https://owasp.org/www-project-web-security-testing-guide/',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the HTTP status and response content of the curated backup-file exposure probe.',
      },
      limitations: [
        'Checked only the curated backup probe paths; other backup names and locations are not enumerated.',
        'A positive indicator shows that a backup-like path is publicly reachable; the archive contents are not downloaded or analysed.',
      ],
    },
    {
      id: 'web.exposure.server-status',
      title: 'Debug or server status endpoint appears to be exposed',
      description:
        'The curated server-status probe found a status or debug endpoint reachable from the web, which can leak internal request data.',
      kind: 'web.exposure.debug-interface',
      severity: 'medium',
      cwe: ['CWE-489'],
      tags: ['web', 'exposure', 'debug'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.HTTP_PROBE,
      evaluate(fact) {
        const data = parseProbe(fact);
        if (!data.indicators.serverStatus) return null;
        return {
          data: {
            url: data.url,
            path: data.path,
            status: data.status,
            indicator: 'serverStatus',
          },
        };
      },
      remediation: {
        summary:
          'Disable or restrict debug and status endpoints so they are not reachable from the public internet.',
        steps: [
          'Disable the status handler on public listeners or restrict it to trusted admin networks (Apache: Require local / Require ip; nginx: allow/deny on stub_status).',
          'Require authentication and TLS for monitoring endpoints, and expose metrics through a private interface.',
        ],
        links: [
          'https://httpd.apache.org/docs/2.4/mod/mod_status.html',
          'https://nginx.org/en/docs/http/ngx_http_stub_status_module.html',
          'https://cwe.mitre.org/data/definitions/489.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the HTTP status and response content of the curated server-status exposure probe.',
      },
      limitations: [
        'Checked only the curated status endpoint probe path; other debug, metrics or admin paths are not enumerated.',
        'The probe records reachability only and does not attempt to extract internal request data.',
      ],
    },
    {
      id: 'tls.certificate.untrusted',
      title: 'TLS certificate is not trusted',
      description:
        'The certificate chain presented by the server could not be verified by the client trust store.',
      kind: 'tls.certificate',
      severity: 'high',
      cwe: ['CWE-295'],
      tags: ['tls', 'certificate'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact) {
        const data = parseTlsHandshake(fact);
        if (data.authorized !== false) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            authorized: false,
            authorizationError: data.authorizationError,
          },
        };
      },
      remediation: {
        summary:
          'Serve a certificate chain that clients trust, or install the private CA in client trust stores when intentional.',
        steps: [
          "Install a certificate issued by a publicly trusted CA (for example an ACME certificate from Let's Encrypt) and serve the full chain including intermediates.",
          'For internal or test environments with a private CA, add the CA certificate to the client trust store instead of disabling verification.',
          'Keep TLS verification enabled on the server and clients.',
        ],
        links: [
          'https://ssl-config.mozilla.org/',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/295.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Observed the TLS handshake certificate authorization result for the target host and port.',
      },
      limitations: [
        'Reflects the trust store of the machine running Ward; an internal CA trusted by other clients may still be reported as untrusted.',
        'The handshake is a single observation at the result timestamp; chain changes or revocation are not monitored.',
      ],
    },
    {
      id: 'tls.certificate.self-signed',
      title: 'TLS certificate is self-signed',
      description:
        'The leaf certificate has an identical subject and issuer (self-signed). Reported when the chain was not already flagged as untrusted to avoid duplicate conclusions.',
      kind: 'tls.certificate',
      severity: 'medium',
      cwe: ['CWE-295'],
      tags: ['tls', 'certificate'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact) {
        const data = parseTlsHandshake(fact);
        const certificate = data.certificate;
        if (certificate === null || certificate.selfSigned !== true) return null;
        if (data.authorized === false) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            subject: certificate.subject,
            issuer: certificate.issuer,
            selfSigned: true,
            chainLength: certificate.chainLength,
          },
        };
      },
      remediation: {
        summary:
          'Replace the self-signed leaf with a certificate issued by a publicly trusted CA or a managed internal CA.',
        steps: [
          "Install a certificate issued by a publicly trusted CA (for example an ACME certificate from Let's Encrypt) and serve the full chain including intermediates.",
          'For internal environments, issue leaf certificates from an internal CA and distribute the CA certificate to client trust stores instead of using self-signed leaves.',
        ],
        links: [
          'https://www.rfc-editor.org/rfc/rfc5280',
          'https://ssl-config.mozilla.org/',
          'https://cwe.mitre.org/data/definitions/295.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Compared the leaf certificate subject and issuer DNs and checked the handshake authorization state.',
      },
      limitations: [
        'Self-signed certificates are a common cause of untrusted-chain failures; when authorized === false this rule stays silent because tls.certificate.untrusted already reports the handshake failure (deduplication).',
        'Subject equals issuer is the self-signed heuristic; a certificate with a different subject/issuer that is still self-issued is not detected.',
        'A self-signed certificate issued by a CA that clients explicitly trust can be intentional; verify the deployment context before remediation.',
      ],
    },
    {
      id: 'tls.certificate.expired',
      title: 'TLS certificate has expired',
      description:
        'The certificate notAfter timestamp is earlier than the result timestamp, so clients reject the connection.',
      kind: 'tls.certificate',
      severity: 'high',
      cwe: ['CWE-295'],
      tags: ['tls', 'certificate'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact, context) {
        const data = parseTlsHandshake(fact);
        const certificate = data.certificate;
        if (certificate === null) return null;
        const validTo = parseTime(certificate.validTo);
        const now = parseTime(context.timestamp);
        if (validTo === null || now === null || validTo >= now) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            subject: certificate.subject,
            issuer: certificate.issuer,
            validTo: certificate.validTo,
            evaluatedAt: context.timestamp,
          },
        };
      },
      remediation: {
        summary: 'Renew and replace the expired certificate and automate renewal monitoring.',
        steps: [
          'Issue a renewed certificate and deploy it with its full chain before the old one expires.',
          'Automate renewal with ACME (for example certbot) and reload the web server or load balancer after renewal.',
          'Add expiry monitoring and alerting well before the notAfter date.',
        ],
        links: [
          'https://letsencrypt.org/docs/',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/295.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Compared the certificate notAfter timestamp with the result timestamp.',
      },
      limitations: [
        'Based on the certificate validity window reported in one handshake at the result timestamp; renewal may already be in progress.',
        'A clock skew between the Ward host and the server can shift the comparison.',
      ],
    },
    {
      id: 'tls.certificate.expiring-soon',
      title: 'TLS certificate expires soon',
      description:
        'The certificate notAfter timestamp is within 30 days of the result timestamp (and not yet expired), leaving little time for renewal.',
      kind: 'tls.certificate',
      severity: 'medium',
      cwe: ['CWE-295'],
      tags: ['tls', 'certificate'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact, context) {
        const data = parseTlsHandshake(fact);
        const certificate = data.certificate;
        if (certificate === null) return null;
        const validTo = parseTime(certificate.validTo);
        const now = parseTime(context.timestamp);
        if (validTo === null || now === null) return null;
        const remainingMs = validTo - now;
        if (remainingMs <= 0 || remainingMs > CERTIFICATE_EXPIRY_WARNING_MS) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            subject: certificate.subject,
            issuer: certificate.issuer,
            validTo: certificate.validTo,
            evaluatedAt: context.timestamp,
            remainingDays: Math.floor(remainingMs / (24 * 60 * 60 * 1000)),
          },
        };
      },
      remediation: {
        summary: 'Renew and deploy the certificate before the 30-day expiry window closes.',
        steps: [
          'Renew the certificate now and deploy it with its full chain well before notAfter.',
          'Automate renewal with ACME (for example certbot) and reload the web server or load balancer after renewal.',
          'Add expiry monitoring and alerting at 30 and 7 days before notAfter.',
        ],
        links: [
          'https://letsencrypt.org/docs/',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/295.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Compared the certificate notAfter timestamp with the result timestamp (30-day warning window).',
      },
      limitations: [
        'Threshold is fixed at 30 days (30 * 24 * 60 * 60 * 1000 ms) using the injected result timestamp; clock skew between the Ward host and the server can shift the comparison.',
        'Expired certificates are reported by tls.certificate.expired instead; renewal may already be in progress at the observation time.',
        'This is a single handshake at the result timestamp and does not check revocation or automated renewal configuration.',
      ],
    },
    {
      id: 'tls.certificate.not-yet-valid',
      title: 'TLS certificate is not yet valid',
      description:
        'The certificate notBefore timestamp is later than the result timestamp, so clients reject the connection until the validity window starts.',
      kind: 'tls.certificate',
      severity: 'medium',
      cwe: ['CWE-295'],
      tags: ['tls', 'certificate'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact, context) {
        const data = parseTlsHandshake(fact);
        const certificate = data.certificate;
        if (certificate === null) return null;
        const validFrom = parseTime(certificate.validFrom);
        const now = parseTime(context.timestamp);
        if (validFrom === null || now === null || validFrom <= now) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            subject: certificate.subject,
            issuer: certificate.issuer,
            validFrom: certificate.validFrom,
            evaluatedAt: context.timestamp,
          },
        };
      },
      remediation: {
        summary:
          'Check the server system clock and certificate validity window, and deploy the certificate only at or after its notBefore time.',
        steps: [
          'Verify the server clock is synchronized (for example with NTP or chrony) and correct any large skew.',
          'Deploy certificates at or after their notBefore timestamp and issue a new certificate if the validity window is wrong.',
        ],
        links: [
          'https://www.rfc-editor.org/rfc/rfc5280',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/295.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Compared the certificate notBefore timestamp with the result timestamp.',
      },
      limitations: [
        'Based on the certificate validity window reported in one handshake at the result timestamp; clock skew between the Ward host and server can affect the comparison.',
        'The check only reports the notBefore comparison and does not inspect revocation or issuance practices.',
      ],
    },
    {
      id: 'tls.certificate.weak-signature-algorithm',
      title: 'TLS certificate uses a weak signature algorithm',
      description:
        'The certificate signature algorithm is MD5 or SHA-1, which is collision-prone and rejected by modern clients (CWE-327 / CWE-295).',
      kind: 'tls.certificate',
      severity: 'high',
      cwe: ['CWE-327', 'CWE-295'],
      tags: ['tls', 'certificate'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact) {
        const data = parseTlsHandshake(fact);
        const certificate = data.certificate;
        if (certificate === null) return null;
        const algorithm = certificate.signatureAlgorithm;
        if (algorithm === null || !isWeakSignatureAlgorithm(algorithm)) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            subject: certificate.subject,
            issuer: certificate.issuer,
            signatureAlgorithm: algorithm,
          },
        };
      },
      remediation: {
        summary: 'Reissue the certificate with a SHA-256 or stronger signature algorithm.',
        steps: [
          'Request a new certificate from the CA using SHA-256 (for example rsa-sha256 / ecdsa-with-SHA256) and deploy it with the full chain.',
          'Check that intermediate certificates in the served chain also use SHA-256 or stronger signatures.',
        ],
        links: [
          'https://www.rfc-editor.org/rfc/rfc5280',
          'https://ssl-config.mozilla.org/',
          'https://cwe.mitre.org/data/definitions/327.html',
          'https://cwe.mitre.org/data/definitions/295.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the leaf certificate signatureAlgorithm extracted from the peer certificate metadata for MD5 or SHA-1.',
      },
      limitations: [
        'Modern OpenSSL/Node TLS stacks often reject MD5/SHA-1 certificates during the handshake, so the weak algorithm may only be observable from metadata or static certificate analysis; the rule reports the observed metadata only.',
        'Only the leaf certificate signature algorithm is inspected; signatures of intermediate/root certificates are not evaluated.',
        'Checked on one handshake snapshot; a renewed certificate may already be deployed.',
      ],
    },
    {
      id: 'tls.certificate.weak-public-key',
      title: 'TLS certificate uses a weak public key',
      description:
        'The certificate public key is weaker than RSA 2048 bits or EC 256 bits, which is below current minimum strength guidance.',
      kind: 'tls.certificate',
      severity: 'high',
      cwe: ['CWE-326', 'CWE-327'],
      tags: ['tls', 'certificate'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact) {
        const data = parseTlsHandshake(fact);
        const certificate = data.certificate;
        if (certificate === null) return null;
        if (!isWeakPublicKey(certificate.publicKeyType, certificate.publicKeyBits)) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            subject: certificate.subject,
            issuer: certificate.issuer,
            publicKeyType: certificate.publicKeyType,
            publicKeyBits: certificate.publicKeyBits,
            namedCurve: certificate.namedCurve,
          },
        };
      },
      remediation: {
        summary: 'Reissue the certificate with at least an RSA 2048-bit or EC P-256 (256-bit) key.',
        steps: [
          'Generate a new key pair with RSA >= 2048 bits or an EC curve with >= 256 bits (P-256, P-384 or P-521) and reissue the certificate.',
          'Remove legacy RSA 1024 and EC P-192 keys from the server and load balancer configuration.',
        ],
        links: [
          'https://www.rfc-editor.org/rfc/rfc5280',
          'https://ssl-config.mozilla.org/',
          'https://cwe.mitre.org/data/definitions/326.html',
          'https://cwe.mitre.org/data/definitions/327.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the leaf certificate publicKeyType and publicKeyBits metadata against the RSA < 2048 / EC < 256 thresholds.',
      },
      limitations: [
        'Thresholds align with the shared X.509 helper and server-config PEM analyzer: RSA/rsa-pss < 2048 bits or EC < 256 bits; other key types (ed25519/ed448) are not flagged.',
        'Modern OpenSSL/Node builds may reject weak-key certificates during the handshake, so weak keys may only be observable from metadata or static certificate analysis.',
        'Only the leaf public key is inspected; intermediate/root key strength is not evaluated.',
      ],
    },
    {
      id: 'tls.certificate.hostname-mismatch',
      title: 'TLS certificate does not match the hostname',
      description:
        'The certificate subjectAltName does not cover the requested hostname, so clients reject the connection.',
      kind: 'tls.certificate',
      severity: 'high',
      cwe: ['CWE-297'],
      tags: ['tls', 'certificate'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact) {
        const data = parseTlsHandshake(fact);
        if (data.hostnameValid !== false) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            hostnameValid: false,
            hostnameError: data.hostnameError,
            san: data.certificate?.san ?? [],
          },
        };
      },
      remediation: {
        summary:
          'Obtain a certificate whose subjectAltName covers the requested hostname and use canonical hostnames.',
        steps: [
          'Reissue the certificate with a subjectAltName entry for every hostname clients use (for example example.com and www.example.com).',
          'Redirect or canonicalize hostname aliases (for example apex to www) to a name covered by the certificate.',
        ],
        links: [
          'https://www.rfc-editor.org/rfc/rfc5280',
          'https://ssl-config.mozilla.org/',
          'https://cwe.mitre.org/data/definitions/297.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Observed the TLS handshake hostname verification result for the requested host.',
      },
      limitations: [
        'Hostname verification reflects the requested host and the certificate served in one handshake; alternate virtual hosts or SNI values are not tested.',
        'The report is an observation at the result timestamp; a corrected certificate may already be deployed.',
      ],
    },
    {
      id: 'tls.cipher.weak',
      title: 'Weak TLS cipher suite negotiated',
      description:
        'The TLS handshake negotiated a cipher suite based on a weak or broken primitive (RC4, 3DES, DES, NULL, EXPORT or MD5).',
      kind: 'tls.cipher',
      severity: 'high',
      cwe: ['CWE-327'],
      tags: ['tls', 'cipher'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact) {
        const data = parseTlsHandshake(fact);
        const cipher = data.cipher;
        if (cipher === null || !WEAK_CIPHER_PATTERN.test(cipher)) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            protocol: data.protocol,
            cipher,
          },
        };
      },
      remediation: {
        summary:
          'Disable weak cipher suites and prefer AEAD suites (TLS 1.3, or TLS 1.2 with ephemeral key exchange and AEAD).',
        steps: [
          'Remove RC4, 3DES, single-DES, NULL, EXPORT and MD5-based suites from the listener configuration.',
          'Prefer TLS 1.3 cipher suites and TLS 1.2 ECDHE suites with AES-GCM or ChaCha20-Poly1305 (for example ssl_ciphers in nginx or SSLCipherSuite in Apache; generate a baseline with the Mozilla SSL Configuration Generator).',
          'Retest the handshake after the change and keep legacy clients on separate, explicitly scoped endpoints if needed.',
        ],
        links: [
          'https://ssl-config.mozilla.org/',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://www.rfc-editor.org/rfc/rfc8446',
          'https://cwe.mitre.org/data/definitions/327.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Inspected the cipher suite negotiated in the TLS handshake.',
      },
      limitations: [
        'Reports the single cipher suite negotiated by one handshake; other suites the server would accept are not enumerated.',
        'The weak-suite pattern covers common legacy suite names (RC4, 3DES, DES, NULL, EXPORT, MD5) and is not a complete suite policy audit.',
      ],
    },
    {
      id: 'tls.protocol.weak-negotiated',
      title: 'Legacy TLS protocol version negotiated',
      description:
        'The TLS handshake negotiated a deprecated protocol version (TLSv1, TLSv1.1, SSLv3 or SSLv2) instead of TLS 1.2 or newer.',
      kind: 'tls.protocol',
      severity: 'high',
      cwe: ['CWE-327'],
      tags: ['tls', 'protocol'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.TLS_HANDSHAKE,
      evaluate(fact) {
        const data = parseTlsHandshake(fact);
        const protocol = data.protocol;
        if (protocol === null || !LEGACY_PROTOCOLS.includes(protocol)) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            protocol,
          },
        };
      },
      remediation: {
        summary: 'Disable legacy TLS/SSL versions and require TLS 1.2 or newer on the listener.',
        steps: [
          'In nginx set ssl_protocols TLSv1.2 TLSv1.3; in Apache set SSLProtocol -all +TLSv1.2 +TLSv1.3.',
          'Remove SSLv2, SSLv3, TLSv1 and TLSv1.1 from every listener, load balancer and reverse proxy.',
          'Retest the handshake after the change and update legacy clients.',
        ],
        links: [
          'https://ssl-config.mozilla.org/',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://www.rfc-editor.org/rfc/rfc8996',
          'https://cwe.mitre.org/data/definitions/327.html',
        ],
      },
      verification: {
        status: 'verified',
        method: 'Inspected the protocol version negotiated in the TLS handshake.',
      },
      limitations: [
        'Reports the protocol negotiated by one handshake; whether other legacy protocols are also enabled requires separate probes.',
        'The rule matches the literal protocol names TLSv1, TLSv1.1, SSLv3 and SSLv2 and relies on the adapter reporting them in that form.',
      ],
    },
    {
      id: 'tls.protocol.legacy-supported',
      title: 'Legacy TLS protocol version is still accepted',
      description:
        'The server completed a TLS handshake for a deprecated protocol version (TLSv1 or TLSv1.1), so legacy clients can negotiate weak transport.',
      kind: 'tls.protocol',
      severity: 'high',
      cwe: ['CWE-327'],
      tags: ['tls', 'protocol'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.TLS_PROTOCOL_PROBE,
      evaluate(fact) {
        const data = parseProtocolProbe(fact);
        if (!data.supported) return null;
        return {
          data: {
            host: data.host,
            port: data.port,
            protocol: data.protocol,
            supported: true,
          },
        };
      },
      remediation: {
        summary: 'Disable TLS 1.0/1.1 support on the listener and enforce TLS 1.2 or newer.',
        steps: [
          'In nginx set ssl_protocols TLSv1.2 TLSv1.3; in Apache set SSLProtocol -all +TLSv1.2 +TLSv1.3, and apply the same change to load balancers and CDN TLS policies.',
          'Re-run the legacy protocol probe after the change to confirm the handshake is refused.',
        ],
        links: [
          'https://ssl-config.mozilla.org/',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://www.rfc-editor.org/rfc/rfc8996',
          'https://cwe.mitre.org/data/definitions/327.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Attempted a TLS handshake restricted to the legacy protocol against the same host and port.',
      },
      limitations: [
        'The probe covers only the specific legacy protocol reported in the fact; other protocols and TLS termination points must be probed separately.',
        'A supported result reflects the probe policy from the Ward host; intermediary TLS terminators or geo-specific endpoints may differ.',
      ],
    },
  ],
};
