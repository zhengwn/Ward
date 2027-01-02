import { WardError, isWardError } from '../../core/errors.js';
import type {
  JsonObject,
  TargetAdapter,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
} from '../../core/types.js';
import { LEGACY_PROBE_CAVEAT, parseHttpTargetUrl } from './common.js';
import { executeWebsiteAudit } from './http.js';
import { executeWebsiteTlsAudit } from './tls-audit.js';

export { hostInScope } from './scope.js';

const SCOPE_PATTERN =
  '^(\\*\\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$';

const SCOPE_DESCRIPTION =
  'Authorized host allow-list: exact hostnames or *.example.com subdomain wildcards (no scheme, port, path or whitespace). The target host must be included; requests and redirects to hosts outside this list are never sent. IPv6 literals (e.g. [::1]) are not supported and are rejected.';

const AUDIT_RULES_DESCRIPTION =
  'Rule selection: omit or "default" runs all 5 built-in rule packs (124 rules; only the website pack matches http/tls facts from this tool, so other packs evaluate with no matches); "none" returns observations only; a pack id (e.g. "website"), a rule id (e.g. "web.headers.missing-hsts"), or an array of pack/rule ids selects specific rules. Unknown ids fail with INVALID_ARGUMENT and list available ids in details.availablePacks/details.availableRules.';

const TLS_RULES_DESCRIPTION =
  'Rule selection: omit or "default" runs all 5 built-in rule packs (124 rules; only the website pack matches http/tls facts from this tool, so other packs evaluate with no matches); "none" returns observations only; a website rule pack id (e.g. "website"), a website rule id (e.g. "web.tls.legacy-protocol"), or an array of pack/rule ids selects specific rules. Unknown ids fail with INVALID_ARGUMENT and list available ids in details.availablePacks/details.availableRules.';

function scopeProperty(): JsonObject {
  return {
    type: 'array',
    minItems: 1,
    maxItems: 32,
    items: {
      type: 'string',
      pattern: SCOPE_PATTERN,
    },
    description: SCOPE_DESCRIPTION,
  };
}

function rulesProperty(description: string): JsonObject {
  return {
    description,
    oneOf: [
      { type: 'string', minLength: 1 },
      {
        type: 'array',
        minItems: 1,
        maxItems: 50,
        items: { type: 'string', minLength: 1 },
      },
    ],
  };
}

const websiteAuditLimitations = [
  'Read-only GET baseline only: no exploitation, payload injection, brute force, fuzzing, authentication bypass or authenticated crawling.',
  'Exposure checks use the fixed 5-path curated list (/.git/HEAD, /.env, /backup.zip, /server-status, /robots.txt) only; no wordlists or path discovery are performed.',
  'No CVE or software version matching is performed; raw server/product tokens are recorded only as observations.',
  'Response bodies are captured up to 16 KiB and evidence snippets are bounded; truncated bodies may hide additional content.',
  'Directory-listing responses include up to 200 characters of the normalized body in the root evidence snippet (bounded; exposure-probe bodies such as .env, .git and backup files are never included).',
  'Cookie values and Authorization headers are never recorded or sent; Set-Cookie evidence is redacted to attribute names.',
  'Redirects whose Location URL contains embedded credentials (userinfo) are never followed and are reported with the userinfo removed; all URLs and Location values written to results are sanitized.',
  'HTTPS-to-HTTP redirect downgrades are blocked and never followed (no plaintext request is sent); the blocked downgrade is recorded in the root blockedDowngrade field and run limitations.',
  'Fixed exposure probes use the final URL origin after in-scope redirects when it is http(s) and still in scope; otherwise the original target origin is used and a run limitation is recorded.',
  'Scope entries must be hostnames (exact or *.domain wildcards); IPv6 literals such as [::1] are not supported and are rejected before any request.',
  'Results are a point-in-time snapshot; CDN, WAF, load-balancer or middlebox behavior may differ between requests.',
  'TLS certificate verification stays enabled during website_audit; use website_tls_audit to inspect certificate trust, validity or protocol details.',
  'Rate limiting and the request cap apply (defaults: 2 requests/second, 100 requests); planned redirects or probes may be skipped when the cap is reached.',
];

const websiteTlsAuditLimitations = [
  'Point-in-time TLS snapshot for one host and port; server configuration or certificates may change between runs.',
  'Certificate trust is evaluated for inspection without trusting the chain (rejectUnauthorized is disabled only to read the certificate); no HTTP application data is fetched.',
  LEGACY_PROBE_CAVEAT,
  'No cipher enumeration, brute force or vulnerability exploitation is performed.',
  'A mandatory scope allow-list is required; hosts outside scope are rejected before any socket connection.',
  'Scope entries must be hostnames (exact or *.domain wildcards); IPv6 literals such as [::1] are not supported and are rejected before any connection.',
  'Certificate subject and issuer strings are truncated to 512 characters, each SAN entry to 255 characters and at most 64 SAN entries are retained; truncated values end with "...".',
];

export const websiteAuditTool: ToolDescriptor = {
  name: 'website_audit',
  description:
    'Read-only, scope-enforced HTTP security baseline for an authorized website URL: records the root GET response (selected security headers, CORS probe reflection, in-scope redirect chain, blocked HTTPS-to-HTTP downgrade if any, directory-listing indicator), Set-Cookie attributes (values redacted) and a fixed curated exposure-probe list (based on the final URL origin) as observation findings, then appends optional rule-backed conclusions from the website rule layer. Use it when you are authorized to audit a specific host and want HTTP posture facts; use website_tls_audit for certificate and TLS protocol inspection. Never performs exploitation, brute force, fuzzing or authenticated crawling.',
  returns:
    'findings: website_audit:obs:http-root (kind http.response; data = { url, finalUrl, method, status, isHttps, headerNames, headers (selected lowercase keys or null), cors { allowOrigin, allowCredentials, probeOrigin, reflected }, redirectChain [{ url, status, location }] (all URLs/locations sanitized: embedded userinfo is never recorded; credential-bearing redirects are blocked, not followed), blockedDowngrade ({ url, status, location, targetUrl } | null; HTTPS-to-HTTP downgrade blocked, not followed), directoryListing, bodyBytesRead, bodyTruncated }); website_audit:obs:cookie-<n> (kind http.cookie; data = { url, name, secure, httpOnly, sameSite }); website_audit:obs:probe-<i> for the fixed paths /.git/HEAD, /.env, /backup.zip, /server-status, /robots.txt (kind http.probe; data = { url, path, status, contentType, indicators { gitHead, envFile, backupFile, serverStatus } }; probes use the final URL origin after in-scope redirects when usable, otherwise the original target origin with a limitation); plus rule-backed conclusion findings selected by rules; conclusion data is a compact per-rule projection of the matched fact payload (copied match-relevant fields plus fixed indicators, never secret values or extra unparsed fields; see docs/evidence-contract.md). Root evidence snippet contains status, selected headers and, only when directoryListing is true, up to 200 characters of the normalized root body; other evidence kind is http with bounded snippets and redacted values. output.data = { requestedUrl, finalUrl, method, requestsMade, maxRequests, rateLimitPerSecond, timeoutMs, scope, probesPlanned, probesAttempted, probesSkipped, truncated, rulePacks, rulesEvaluated, rulesMatched }; output.summary = deterministic status, cookie, probe, observation and conclusion counts.',
  readOnly: true,
  limitations: websiteAuditLimitations,
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['scope'],
    properties: {
      scope: scopeProperty(),
      rules: rulesProperty(AUDIT_RULES_DESCRIPTION),
      timeoutMs: {
        type: 'integer',
        minimum: 100,
        maximum: 30000,
        default: 10000,
        description: 'Per-request timeout in milliseconds.',
      },
      rateLimitPerSecond: {
        type: 'number',
        minimum: 1,
        maximum: 10,
        default: 2,
        description: 'Maximum request start rate in requests per second (default 2).',
      },
      maxRequests: {
        type: 'integer',
        minimum: 1,
        maximum: 100,
        default: 100,
        description:
          'Hard cap on total HTTP requests made by this run (root, redirects and exposure probes; default 100).',
      },
    },
  },
};

export const websiteTlsAuditTool: ToolDescriptor = {
  name: 'website_tls_audit',
  description:
    'Read-only, scope-enforced TLS baseline for an authorized https:// website URL: performs one TLS handshake to record the negotiated protocol, cipher and certificate details (subject, issuer, SAN, validity, SHA-256 fingerprint, trust and hostname checks) plus bounded TLSv1 and TLSv1.1 legacy-protocol probes as observation findings, then appends optional rule-backed conclusions from the website rule layer. Use it to assess certificate trust, hostname matching or legacy TLS support; use website_audit for HTTP headers, cookies and exposure checks.',
  returns:
    'findings: website_tls_audit:obs:handshake (kind tls.handshake; data = { host, port, protocol, cipher, authorized, authorizationError, hostnameValid, hostnameError, certificate { subject, issuer, san, validFrom, validTo, fingerprintSha256 } | null } (subject/issuer bounded to 512 characters, each SAN entry to 255 characters and at most 64 SAN entries retained)); website_tls_audit:obs:legacy-tlsv1 and website_tls_audit:obs:legacy-tlsv1_1 (kind tls.protocol-probe; data = { host, port, protocol, supported, error }); plus rule-backed conclusion findings selected by rules; conclusion data is a compact per-rule projection of the matched fact payload (copied match-relevant fields plus fixed indicators, never secret values or extra unparsed fields; see docs/evidence-contract.md). Evidence kind is tls with source "host:port" and bounded summaries. output.data = { host, port, protocol, cipher, authorized, hostnameValid, legacyProbes [{ protocol, supported }], requestsMade, rateLimitPerSecond, timeoutMs, scope, rulePacks, rulesEvaluated, rulesMatched }; output.summary = deterministic protocol, cipher, trust, hostname and finding counts.',
  readOnly: true,
  limitations: websiteTlsAuditLimitations,
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    required: ['scope'],
    properties: {
      scope: scopeProperty(),
      rules: rulesProperty(TLS_RULES_DESCRIPTION),
      timeoutMs: {
        type: 'integer',
        minimum: 100,
        maximum: 30000,
        default: 10000,
        description: 'Connection and TLS handshake timeout in milliseconds.',
      },
      rateLimitPerSecond: {
        type: 'number',
        minimum: 1,
        maximum: 10,
        default: 2,
        description: 'Spacing between TLS connection attempts in attempts per second (default 2).',
      },
    },
  },
};

export const websiteAdapter: TargetAdapter = {
  id: 'website',
  name: 'Website security baseline',
  description:
    'Read-only, scope-enforced HTTP/TLS security baseline for authorized website URLs. Collects HTTP header, cookie, CORS, exposure-probe and TLS handshake/certificate/protocol observations and runs optional website rule-backed conclusions; never performs exploitation.',
  targetKinds: [
    {
      id: 'website',
      label: 'Website (URL)',
      description:
        'Authorized HTTP(S) website URL locator (http:// or https://); URL targets do not use local file paths.',
      source: 'url',
    },
  ],
  externalTools: [],
  tools: [websiteAuditTool, websiteTlsAuditTool],
  detect: ({ raw }) => (/^https?:\/\//i.test(raw.trim()) ? 0.6 : 0),
  validateTarget: (input) => {
    try {
      parseHttpTargetUrl(input.path, input.raw);
      return { ok: true };
    } catch (error) {
      if (isWardError(error)) return { ok: false, error };
      throw error;
    }
  },
  execute: async (tool: string, context: ToolContext): Promise<ToolOutput> => {
    if (tool === 'website_audit') return executeWebsiteAudit(context);
    if (tool === 'website_tls_audit') return executeWebsiteTlsAudit(context);
    throw new WardError({
      code: 'TOOL_NOT_FOUND',
      message: `Unknown website tool "${tool}"`,
      hint: 'Available website tools: website_audit, website_tls_audit.',
      details: { tool, adapter: 'website' },
    });
  },
};
