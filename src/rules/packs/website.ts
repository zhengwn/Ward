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
  directoryListing: boolean;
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
    directoryListing: raw['directoryListing'] === true,
  };
}

interface CookieView {
  url: string | null;
  name: string | null;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
}

function parseCookie(fact: { data: JsonObject }): CookieView {
  const raw = fieldBag<HttpCookieFactData>(fact.data);
  return {
    url: stringOrNull(raw['url']),
    name: stringOrNull(raw['name']),
    secure: raw['secure'] === true,
    httpOnly: raw['httpOnly'] === true,
    sameSite: stringOrNull(raw['sameSite']),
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

/** Deterministic website security baseline rule pack. */
export const websiteRulePack: RulePack = {
  id: 'website',
  version: '1.0.0',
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
        'HTML responses should restrict framing with Content-Security-Policy frame-ancestors and/or X-Frame-Options to prevent clickjacking.',
      kind: 'web.header.missing',
      severity: 'medium',
      cwe: ['CWE-1021'],
      tags: ['web', 'headers', 'clickjacking'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.HTTP_RESPONSE,
      evaluate(fact) {
        const data = parseHttpResponse(fact);
        if (!isHtmlLikeResponse(data)) return null;
        const xFrameOptions = nonEmptyOrNull(data.headers['x-frame-options'] ?? null);
        const csp = data.headers['content-security-policy'] ?? null;
        const hasFrameAncestors = csp !== null && /frame-ancestors/i.test(csp);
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
        const csp = data.headers['content-security-policy'] ?? null;
        if (csp === null || csp === '') return null;
        const directives: string[] = [];
        if (/unsafe-inline/i.test(csp)) directives.push('unsafe-inline');
        if (/unsafe-eval/i.test(csp)) directives.push('unsafe-eval');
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
