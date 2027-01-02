import { afterEach, describe, expect, it, vi } from 'vitest';
import { WardError } from '../src/core/errors.js';
import type { FindingDraft, JsonObject, Severity } from '../src/core/types.js';
import {
  FACT_KINDS,
  builtinRulePacks,
  evaluateRules,
  getBuiltinRulePacks,
  type EvaluateRulesOutput,
  type FactKind,
  type HttpCookieFactData,
  type HttpProbeFactData,
  type HttpResponseFactData,
  type Rule,
  type RuleFact,
  type TlsHandshakeFactData,
  type TlsProtocolProbeFactData,
} from '../src/rules/index.js';
import { websiteRulePack } from '../src/rules/packs/website.js';

const FIXED_TIME = '2026-06-15T12:00:00.000Z';
const PROBE_ORIGIN = 'https://ward-probe.example';

const EXPECTED_RULE_IDS = [
  'web.headers.missing-hsts',
  'web.headers.missing-csp',
  'web.headers.missing-nosniff',
  'web.headers.missing-frame-protection',
  'web.headers.missing-referrer-policy',
  'web.headers.csp-unsafe-directives',
  'web.headers.version-disclosure',
  'web.cors.wildcard-origin',
  'web.cors.reflected-origin-with-credentials',
  'web.transport.https-redirect-missing',
  'web.exposure.directory-listing',
  'web.cookie.missing-secure',
  'web.cookie.missing-httponly',
  'web.cookie.samesite-missing',
  'web.exposure.git-head',
  'web.exposure.env-file',
  'web.exposure.backup-file',
  'web.exposure.server-status',
  'tls.certificate.untrusted',
  'tls.certificate.expired',
  'tls.certificate.not-yet-valid',
  'tls.certificate.hostname-mismatch',
  'tls.cipher.weak',
  'tls.protocol.weak-negotiated',
  'tls.protocol.legacy-supported',
];

const VALID_CERTIFICATE: NonNullable<TlsHandshakeFactData['certificate']> = {
  subject: 'CN=example.com',
  issuer: 'CN=Example CA',
  san: ['example.com', 'www.example.com'],
  validFrom: '2026-01-01T00:00:00.000Z',
  validTo: '2027-01-01T00:00:00.000Z',
  fingerprintSha256: 'a'.repeat(64),
};

const NO_PROBE_INDICATORS: HttpProbeFactData['indicators'] = {
  gitHead: false,
  envFile: false,
  backupFile: false,
  serverStatus: false,
};

function hardenedResponse(overrides: Partial<HttpResponseFactData> = {}): HttpResponseFactData {
  return {
    url: 'https://example.com/',
    finalUrl: 'https://example.com/',
    method: 'GET',
    status: 200,
    isHttps: true,
    headerNames: [
      'content-security-policy',
      'content-type',
      'referrer-policy',
      'strict-transport-security',
      'x-content-type-options',
      'x-frame-options',
    ],
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'geolocation=()',
      'access-control-allow-origin': null,
      'access-control-allow-credentials': null,
      server: null,
      'x-powered-by': null,
      'content-type': 'text/html; charset=utf-8',
    },
    cors: {
      allowOrigin: null,
      allowCredentials: false,
      probeOrigin: PROBE_ORIGIN,
      reflected: false,
    },
    redirectChain: [],
    blockedDowngrade: null,
    directoryListing: false,
    bodyBytesRead: 1024,
    bodyTruncated: false,
    ...overrides,
  };
}

function withoutResponseHeader(
  response: HttpResponseFactData,
  header: string,
): HttpResponseFactData {
  return {
    ...response,
    headerNames: response.headerNames.filter((name) => name !== header),
    headers: { ...response.headers, [header]: null },
  };
}

function cookieFact(overrides: Partial<HttpCookieFactData> = {}): HttpCookieFactData {
  return {
    url: 'https://example.com/',
    name: 'session',
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    ...overrides,
  };
}

function probeFact(overrides: Partial<HttpProbeFactData> = {}): HttpProbeFactData {
  return {
    url: 'https://example.com/',
    path: '/',
    status: 200,
    contentType: 'text/html',
    indicators: { ...NO_PROBE_INDICATORS },
    ...overrides,
  };
}

function handshakeFact(overrides: Partial<TlsHandshakeFactData> = {}): TlsHandshakeFactData {
  return {
    host: 'example.com',
    port: 443,
    protocol: 'TLSv1.3',
    cipher: 'TLS_AES_256_GCM_SHA384',
    authorized: true,
    authorizationError: null,
    hostnameValid: true,
    hostnameError: null,
    certificate: { ...VALID_CERTIFICATE },
    ...overrides,
  };
}

function protocolProbeFact(
  overrides: Partial<TlsProtocolProbeFactData> = {},
): TlsProtocolProbeFactData {
  return {
    host: 'example.com',
    port: 443,
    protocol: 'TLSv1',
    supported: false,
    error: 'handshake failed: protocol version not supported',
    ...overrides,
  };
}

function httpObservation(id: string, source: string): FindingDraft {
  return {
    id,
    kind: 'http.response',
    title: 'HTTP response observed',
    data: { status: 200 },
    limitations: ['Test observation limitation.'],
    evidence: [
      {
        kind: 'http',
        source,
        snippet: 'HTTP/1.1 200 OK',
        note: 'Response headers observed by the test fixture.',
        extra: { status: 200 },
      },
    ],
  };
}

function tlsObservation(id: string, source = 'example.com:443'): FindingDraft {
  return {
    id,
    kind: 'tls.handshake',
    title: 'TLS handshake observed',
    data: { protocol: 'TLSv1.3' },
    limitations: ['Test observation limitation.'],
    evidence: [
      {
        kind: 'tls',
        source,
        snippet: 'TLSv1.3, cipher TLS_AES_256_GCM_SHA384',
        note: 'TLS handshake observed by the test fixture.',
        extra: { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384' },
      },
    ],
  };
}

function toJson(value: unknown): JsonObject {
  return JSON.parse(JSON.stringify(value)) as JsonObject;
}

function ruleFact(kind: FactKind, observationId: string, data: unknown): RuleFact {
  return { kind, observationId, data: toJson(data) };
}

function run(
  toolName: string,
  facts: RuleFact[],
  observations: FindingDraft[],
  options: { selection?: string | string[]; timestamp?: string } = {},
): EvaluateRulesOutput {
  const input = {
    toolName,
    facts,
    observations,
    timestamp: options.timestamp ?? FIXED_TIME,
    packs: [websiteRulePack],
    ...(options.selection === undefined ? {} : { selection: options.selection }),
  };
  return evaluateRules(input);
}

type FactPayload =
  | HttpResponseFactData
  | HttpCookieFactData
  | HttpProbeFactData
  | TlsHandshakeFactData
  | TlsProtocolProbeFactData;

interface RuleCase {
  ruleId: string;
  title: string;
  kind: string;
  severity: Severity;
  cwe: string[];
  tags: string[];
  confidence: number;
  appliesTo: FactKind;
  evidenceKind: 'http' | 'tls';
  observationId: string;
  observationSource: string;
  fact: FactPayload;
  expectedData: JsonObject;
}

const RULE_CASES: RuleCase[] = [
  {
    ruleId: 'web.headers.missing-hsts',
    title: 'Strict-Transport-Security header is missing',
    kind: 'web.header.missing',
    severity: 'medium',
    cwe: ['CWE-319'],
    tags: ['web', 'headers', 'tls'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-hsts',
    observationSource: 'https://example.com/',
    fact: withoutResponseHeader(hardenedResponse(), 'strict-transport-security'),
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      header: 'strict-transport-security',
    },
  },
  {
    ruleId: 'web.headers.missing-csp',
    title: 'Content-Security-Policy header is missing',
    kind: 'web.header.missing',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['web', 'headers', 'csp'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-csp',
    observationSource: 'https://example.com/',
    fact: withoutResponseHeader(hardenedResponse(), 'content-security-policy'),
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      header: 'content-security-policy',
    },
  },
  {
    ruleId: 'web.headers.missing-nosniff',
    title: 'X-Content-Type-Options header is missing or not set to nosniff',
    kind: 'web.header.missing',
    severity: 'low',
    cwe: ['CWE-693'],
    tags: ['web', 'headers', 'mime'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-nosniff',
    observationSource: 'https://example.com/',
    fact: withoutResponseHeader(hardenedResponse(), 'x-content-type-options'),
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      header: 'x-content-type-options',
      value: null,
    },
  },
  {
    ruleId: 'web.headers.missing-frame-protection',
    title: 'Frame embedding protection is missing',
    kind: 'web.header.missing',
    severity: 'medium',
    cwe: ['CWE-1021'],
    tags: ['web', 'headers', 'clickjacking'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-frame',
    observationSource: 'https://example.com/',
    fact: {
      ...withoutResponseHeader(hardenedResponse(), 'x-frame-options'),
      headers: {
        ...hardenedResponse().headers,
        'x-frame-options': null,
        'content-security-policy': "default-src 'self'",
      },
    },
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      xFrameOptions: null,
      cspFrameAncestors: false,
    },
  },
  {
    ruleId: 'web.headers.missing-referrer-policy',
    title: 'Referrer-Policy header is missing or empty',
    kind: 'web.header.missing',
    severity: 'low',
    cwe: ['CWE-200'],
    tags: ['web', 'headers', 'privacy'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-referrer',
    observationSource: 'https://example.com/',
    fact: withoutResponseHeader(hardenedResponse(), 'referrer-policy'),
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      header: 'referrer-policy',
    },
  },
  {
    ruleId: 'web.headers.csp-unsafe-directives',
    title: 'Content-Security-Policy allows unsafe-inline or unsafe-eval',
    kind: 'web.header.weak',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['web', 'headers', 'csp'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-csp-unsafe',
    observationSource: 'https://example.com/',
    fact: {
      ...hardenedResponse(),
      headers: {
        ...hardenedResponse().headers,
        'content-security-policy':
          "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
      },
    },
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      header: 'content-security-policy',
      directives: ['unsafe-inline', 'unsafe-eval'],
    },
  },
  {
    ruleId: 'web.headers.version-disclosure',
    title: 'Server response headers disclose software details',
    kind: 'web.info-disclosure',
    severity: 'low',
    cwe: ['CWE-200'],
    tags: ['web', 'headers', 'disclosure'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-version',
    observationSource: 'https://example.com/',
    fact: {
      ...hardenedResponse(),
      headers: {
        ...hardenedResponse().headers,
        server: 'nginx/1.24.0',
        'x-powered-by': 'Express',
      },
    },
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      server: 'nginx/1.24.0',
      xPoweredBy: 'Express',
    },
  },
  {
    ruleId: 'web.cors.wildcard-origin',
    title: 'CORS policy allows any origin',
    kind: 'web.cors.misconfig',
    severity: 'medium',
    cwe: ['CWE-942'],
    tags: ['web', 'cors'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-cors-wildcard',
    observationSource: 'https://example.com/',
    fact: {
      ...hardenedResponse(),
      cors: {
        allowOrigin: '*',
        allowCredentials: false,
        probeOrigin: PROBE_ORIGIN,
        reflected: false,
      },
    },
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      header: 'access-control-allow-origin',
      allowOrigin: '*',
      probeOrigin: PROBE_ORIGIN,
    },
  },
  {
    ruleId: 'web.cors.reflected-origin-with-credentials',
    title: 'CORS policy reflects arbitrary origins with credentials',
    kind: 'web.cors.misconfig',
    severity: 'high',
    cwe: ['CWE-942', 'CWE-346'],
    tags: ['web', 'cors'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-response-cors-reflected',
    observationSource: 'https://example.com/',
    fact: {
      ...hardenedResponse(),
      cors: {
        allowOrigin: PROBE_ORIGIN,
        allowCredentials: true,
        probeOrigin: PROBE_ORIGIN,
        reflected: true,
      },
    },
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      header: 'access-control-allow-origin',
      allowOrigin: PROBE_ORIGIN,
      probeOrigin: PROBE_ORIGIN,
      allowCredentials: true,
    },
  },
  {
    ruleId: 'web.transport.https-redirect-missing',
    title: 'HTTP response is not redirected to HTTPS',
    kind: 'web.transport',
    severity: 'medium',
    cwe: ['CWE-319'],
    tags: ['web', 'transport', 'tls'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-transport',
    observationSource: 'http://example.com/',
    fact: {
      ...hardenedResponse(),
      url: 'http://example.com/',
      finalUrl: 'http://example.com/',
      isHttps: false,
    },
    expectedData: {
      url: 'http://example.com/',
      finalUrl: 'http://example.com/',
      isHttps: false,
      redirectChainLength: 0,
    },
  },
  {
    ruleId: 'web.exposure.directory-listing',
    title: 'Directory listing appears to be exposed',
    kind: 'web.exposure.directory-listing',
    severity: 'medium',
    cwe: ['CWE-548'],
    tags: ['web', 'exposure'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:http-directory-listing',
    observationSource: 'https://example.com/',
    fact: { ...hardenedResponse(), directoryListing: true },
    expectedData: {
      url: 'https://example.com/',
      finalUrl: 'https://example.com/',
      directoryListing: true,
    },
  },
  {
    ruleId: 'web.cookie.missing-secure',
    title: 'Cookie is set without the Secure attribute',
    kind: 'web.cookie.attribute',
    severity: 'medium',
    cwe: ['CWE-614'],
    tags: ['web', 'cookies'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_COOKIE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:cookie-secure',
    observationSource: 'https://example.com/',
    fact: cookieFact({ secure: false }),
    expectedData: { url: 'https://example.com/', name: 'session', attribute: 'Secure' },
  },
  {
    ruleId: 'web.cookie.missing-httponly',
    title: 'Cookie is set without the HttpOnly attribute',
    kind: 'web.cookie.attribute',
    severity: 'medium',
    cwe: ['CWE-1004'],
    tags: ['web', 'cookies'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_COOKIE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:cookie-httponly',
    observationSource: 'https://example.com/',
    fact: cookieFact({ httpOnly: false }),
    expectedData: { url: 'https://example.com/', name: 'session', attribute: 'HttpOnly' },
  },
  {
    ruleId: 'web.cookie.samesite-missing',
    title: 'Cookie is set without a valid SameSite attribute',
    kind: 'web.cookie.attribute',
    severity: 'low',
    cwe: ['CWE-1275'],
    tags: ['web', 'cookies'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.HTTP_COOKIE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:cookie-samesite',
    observationSource: 'https://example.com/',
    fact: cookieFact({ sameSite: null }),
    expectedData: {
      url: 'https://example.com/',
      name: 'session',
      attribute: 'SameSite',
      sameSite: null,
    },
  },
  {
    ruleId: 'web.exposure.git-head',
    title: 'Exposed .git metadata detected',
    kind: 'web.exposure.sensitive-file',
    severity: 'high',
    cwe: ['CWE-538'],
    tags: ['web', 'exposure', 'git'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_PROBE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:probe-git',
    observationSource: 'https://example.com/.git/HEAD',
    fact: probeFact({
      path: '/.git/HEAD',
      indicators: { ...NO_PROBE_INDICATORS, gitHead: true },
    }),
    expectedData: {
      url: 'https://example.com/',
      path: '/.git/HEAD',
      status: 200,
      indicator: 'gitHead',
    },
  },
  {
    ruleId: 'web.exposure.env-file',
    title: 'Exposed .env file detected',
    kind: 'web.exposure.sensitive-file',
    severity: 'high',
    cwe: ['CWE-538'],
    tags: ['web', 'exposure', 'env'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_PROBE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:probe-env',
    observationSource: 'https://example.com/.env',
    fact: probeFact({
      path: '/.env',
      indicators: { ...NO_PROBE_INDICATORS, envFile: true },
    }),
    expectedData: {
      url: 'https://example.com/',
      path: '/.env',
      status: 200,
      indicator: 'envFile',
    },
  },
  {
    ruleId: 'web.exposure.backup-file',
    title: 'Exposed backup or archive file detected',
    kind: 'web.exposure.sensitive-file',
    severity: 'medium',
    cwe: ['CWE-530'],
    tags: ['web', 'exposure', 'backup'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.HTTP_PROBE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:probe-backup',
    observationSource: 'https://example.com/backup.zip',
    fact: probeFact({
      path: '/backup.zip',
      indicators: { ...NO_PROBE_INDICATORS, backupFile: true },
    }),
    expectedData: {
      url: 'https://example.com/',
      path: '/backup.zip',
      status: 200,
      indicator: 'backupFile',
    },
  },
  {
    ruleId: 'web.exposure.server-status',
    title: 'Debug or server status endpoint appears to be exposed',
    kind: 'web.exposure.debug-interface',
    severity: 'medium',
    cwe: ['CWE-489'],
    tags: ['web', 'exposure', 'debug'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.HTTP_PROBE,
    evidenceKind: 'http',
    observationId: 'website_audit:obs:probe-server-status',
    observationSource: 'https://example.com/server-status',
    fact: probeFact({
      path: '/server-status',
      indicators: { ...NO_PROBE_INDICATORS, serverStatus: true },
    }),
    expectedData: {
      url: 'https://example.com/',
      path: '/server-status',
      status: 200,
      indicator: 'serverStatus',
    },
  },
  {
    ruleId: 'tls.certificate.untrusted',
    title: 'TLS certificate is not trusted',
    kind: 'tls.certificate',
    severity: 'high',
    cwe: ['CWE-295'],
    tags: ['tls', 'certificate'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.TLS_HANDSHAKE,
    evidenceKind: 'tls',
    observationId: 'website_tls_audit:obs:tls-untrusted',
    observationSource: 'example.com:443',
    fact: handshakeFact({ authorized: false, authorizationError: 'self signed certificate' }),
    expectedData: {
      host: 'example.com',
      port: 443,
      authorized: false,
      authorizationError: 'self signed certificate',
    },
  },
  {
    ruleId: 'tls.certificate.expired',
    title: 'TLS certificate has expired',
    kind: 'tls.certificate',
    severity: 'high',
    cwe: ['CWE-295'],
    tags: ['tls', 'certificate'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.TLS_HANDSHAKE,
    evidenceKind: 'tls',
    observationId: 'website_tls_audit:obs:tls-expired',
    observationSource: 'example.com:443',
    fact: handshakeFact({
      certificate: {
        ...VALID_CERTIFICATE,
        validFrom: '2025-01-01T00:00:00.000Z',
        validTo: '2026-01-01T00:00:00.000Z',
      },
    }),
    expectedData: {
      host: 'example.com',
      port: 443,
      subject: 'CN=example.com',
      issuer: 'CN=Example CA',
      validTo: '2026-01-01T00:00:00.000Z',
      evaluatedAt: FIXED_TIME,
    },
  },
  {
    ruleId: 'tls.certificate.not-yet-valid',
    title: 'TLS certificate is not yet valid',
    kind: 'tls.certificate',
    severity: 'medium',
    cwe: ['CWE-295'],
    tags: ['tls', 'certificate'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.TLS_HANDSHAKE,
    evidenceKind: 'tls',
    observationId: 'website_tls_audit:obs:tls-not-yet-valid',
    observationSource: 'example.com:443',
    fact: handshakeFact({
      certificate: {
        ...VALID_CERTIFICATE,
        validFrom: '2026-12-01T00:00:00.000Z',
        validTo: '2027-12-01T00:00:00.000Z',
      },
    }),
    expectedData: {
      host: 'example.com',
      port: 443,
      subject: 'CN=example.com',
      issuer: 'CN=Example CA',
      validFrom: '2026-12-01T00:00:00.000Z',
      evaluatedAt: FIXED_TIME,
    },
  },
  {
    ruleId: 'tls.certificate.hostname-mismatch',
    title: 'TLS certificate does not match the hostname',
    kind: 'tls.certificate',
    severity: 'high',
    cwe: ['CWE-297'],
    tags: ['tls', 'certificate'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.TLS_HANDSHAKE,
    evidenceKind: 'tls',
    observationId: 'website_tls_audit:obs:tls-hostname',
    observationSource: 'example.com:443',
    fact: handshakeFact({
      hostnameValid: false,
      hostnameError: 'Hostname/IP does not match certificate altnames',
    }),
    expectedData: {
      host: 'example.com',
      port: 443,
      hostnameValid: false,
      hostnameError: 'Hostname/IP does not match certificate altnames',
      san: ['example.com', 'www.example.com'],
    },
  },
  {
    ruleId: 'tls.cipher.weak',
    title: 'Weak TLS cipher suite negotiated',
    kind: 'tls.cipher',
    severity: 'high',
    cwe: ['CWE-327'],
    tags: ['tls', 'cipher'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.TLS_HANDSHAKE,
    evidenceKind: 'tls',
    observationId: 'website_tls_audit:obs:tls-cipher',
    observationSource: 'example.com:443',
    fact: handshakeFact({ protocol: 'TLSv1.2', cipher: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA' }),
    expectedData: {
      host: 'example.com',
      port: 443,
      protocol: 'TLSv1.2',
      cipher: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
    },
  },
  {
    ruleId: 'tls.protocol.weak-negotiated',
    title: 'Legacy TLS protocol version negotiated',
    kind: 'tls.protocol',
    severity: 'high',
    cwe: ['CWE-327'],
    tags: ['tls', 'protocol'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.TLS_HANDSHAKE,
    evidenceKind: 'tls',
    observationId: 'website_tls_audit:obs:tls-protocol',
    observationSource: 'example.com:443',
    fact: handshakeFact({ protocol: 'TLSv1.1', cipher: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' }),
    expectedData: {
      host: 'example.com',
      port: 443,
      protocol: 'TLSv1.1',
    },
  },
  {
    ruleId: 'tls.protocol.legacy-supported',
    title: 'Legacy TLS protocol version is still accepted',
    kind: 'tls.protocol',
    severity: 'high',
    cwe: ['CWE-327'],
    tags: ['tls', 'protocol'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.TLS_PROTOCOL_PROBE,
    evidenceKind: 'tls',
    observationId: 'website_tls_audit:obs:tls-legacy-probe',
    observationSource: 'example.com:443',
    fact: protocolProbeFact({ protocol: 'TLSv1', supported: true, error: null }),
    expectedData: {
      host: 'example.com',
      port: 443,
      protocol: 'TLSv1',
      supported: true,
    },
  },
];

const HARDENED_FACTS: Record<FactKind, FactPayload> = {
  [FACT_KINDS.HTTP_RESPONSE]: hardenedResponse(),
  [FACT_KINDS.HTTP_COOKIE]: cookieFact(),
  [FACT_KINDS.HTTP_PROBE]: probeFact(),
  [FACT_KINDS.TLS_HANDSHAKE]: handshakeFact(),
  [FACT_KINDS.TLS_PROTOCOL_PROBE]: protocolProbeFact(),
};

function findRule(ruleId: string): Rule {
  const rule = websiteRulePack.rules.find((candidate) => candidate.id === ruleId);
  if (rule === undefined) throw new Error('Missing rule ' + ruleId);
  return rule;
}

function observationFor(testCase: RuleCase): FindingDraft {
  return testCase.evidenceKind === 'tls'
    ? tlsObservation(testCase.observationId, testCase.observationSource)
    : httpObservation(testCase.observationId, testCase.observationSource);
}

function tlsRuleFact(fact: TlsHandshakeFactData, observationId = 'obs:tls'): RuleFact {
  return ruleFact(FACT_KINDS.TLS_HANDSHAKE, observationId, fact);
}

function evaluateTlsHandshake(
  fact: TlsHandshakeFactData,
  timestamp = FIXED_TIME,
): EvaluateRulesOutput {
  const observationId = 'website_tls_audit:obs:tls-handshake';
  return run(
    'website_tls_audit',
    [ruleFact(FACT_KINDS.TLS_HANDSHAKE, observationId, fact)],
    [tlsObservation(observationId)],
    { timestamp },
  );
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '';
}

describe('website rule pack', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  describe('pack metadata and invariants', () => {
    it('declares the pack identity and is registered as a built-in pack', () => {
      expect(websiteRulePack.id).toBe('website');
      expect(websiteRulePack.version).toBe('1.0.0');
      expect(websiteRulePack.title).toBe('Website security baseline');
      expect(websiteRulePack.description.length).toBeGreaterThan(40);
      expect(websiteRulePack.description).toMatch(/HTTP/);
      expect(websiteRulePack.description).toMatch(/TLS/);
      expect(getBuiltinRulePacks()).toBe(builtinRulePacks);
      expect(builtinRulePacks).toContain(websiteRulePack);
    });

    it('declares exactly 25 unique rules in the specified deterministic order', () => {
      const ids = websiteRulePack.rules.map((rule) => rule.id);
      expect(ids).toHaveLength(25);
      expect(new Set(ids).size).toBe(25);
      expect(ids).toEqual([...EXPECTED_RULE_IDS]);
      expect(RULE_CASES.map((testCase) => testCase.ruleId)).toEqual([...EXPECTED_RULE_IDS]);
    });

    it('every rule is a complete, well-formed Rule', () => {
      const factKinds: string[] = Object.values(FACT_KINDS);
      const severities: string[] = ['info', 'low', 'medium', 'high', 'critical'];
      for (const rule of websiteRulePack.rules) {
        expect(rule.id).toMatch(/^[a-z0-9]+(?:-[a-z0-9]+)*(?:.[a-z0-9]+(?:-[a-z0-9]+)*)+$/);
        expect(isNonEmptyString(rule.title)).toBe(true);
        expect(isNonEmptyString(rule.description)).toBe(true);
        expect(isNonEmptyString(rule.kind)).toBe(true);
        expect(severities).toContain(rule.severity);
        expect(Array.isArray(rule.cwe)).toBe(true);
        expect(rule.cwe.length).toBeGreaterThan(0);
        for (const cwe of rule.cwe) {
          expect(cwe).toMatch(/^CWE-[1-9][0-9]*$/);
        }
        expect(new Set(rule.cwe).size).toBe(rule.cwe.length);
        expect(Array.isArray(rule.tags)).toBe(true);
        expect(rule.tags?.length ?? 0).toBeGreaterThan(0);
        for (const tag of rule.tags ?? []) {
          expect(isNonEmptyString(tag)).toBe(true);
        }
        expect(new Set(rule.tags ?? []).size).toBe(rule.tags?.length);
        expect(typeof rule.confidence).toBe('number');
        expect(Number.isFinite(rule.confidence)).toBe(true);
        expect(rule.confidence).toBeGreaterThanOrEqual(0);
        expect(rule.confidence).toBeLessThanOrEqual(1);
        expect(factKinds).toContain(rule.appliesTo);
        expect(typeof rule.evaluate).toBe('function');
        expect(isNonEmptyString(rule.remediation.summary)).toBe(true);
        expect(Array.isArray(rule.remediation.steps)).toBe(true);
        expect(rule.remediation.steps?.length ?? 0).toBeGreaterThan(0);
        for (const step of rule.remediation.steps ?? []) {
          expect(isNonEmptyString(step)).toBe(true);
        }
        expect(Array.isArray(rule.remediation.links)).toBe(true);
        expect(rule.remediation.links?.length ?? 0).toBeGreaterThan(0);
        for (const link of rule.remediation.links ?? []) {
          expect(isNonEmptyString(link)).toBe(true);
          expect(link).toMatch(/^https:\/\//);
          expect(new URL(link).protocol).toBe('https:');
        }
        expect(rule.verification.status).toBe('verified');
        expect(isNonEmptyString(rule.verification.method)).toBe(true);
        expect(Array.isArray(rule.limitations)).toBe(true);
        expect(rule.limitations.length).toBeGreaterThan(0);
        for (const limitation of rule.limitations) {
          expect(isNonEmptyString(limitation)).toBe(true);
        }

        const testCase = RULE_CASES.find((candidate) => candidate.ruleId === rule.id);
        expect(testCase).toBeDefined();
        if (testCase === undefined) continue;
        expect(rule.title).toBe(testCase.title);
        expect(rule.kind).toBe(testCase.kind);
        expect(rule.severity).toBe(testCase.severity);
        expect(rule.cwe).toEqual(testCase.cwe);
        expect(rule.tags).toEqual(testCase.tags);
        expect(rule.confidence).toBe(testCase.confidence);
        expect(rule.appliesTo).toBe(testCase.appliesTo);
      }
    });
  });

  describe('rule evaluation through evaluateRules (built-in pack)', () => {
    for (const testCase of RULE_CASES) {
      it(`${testCase.ruleId}: matching fact produces the expected conclusion`, () => {
        const observation = observationFor(testCase);
        const fact = ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact);
        const output = run('website_audit', [fact], [observation]);

        expect(output.rulesEvaluated).toBe(25);
        expect(output.rulesMatched).toBe(1);
        expect(output.rulePacks).toEqual([{ id: 'website', version: '1.0.0' }]);
        expect(output.conclusions).toHaveLength(1);

        const conclusion = output.conclusions[0]!;
        const rule = findRule(testCase.ruleId);
        expect(conclusion.id).toBe(`website_audit:rule:${testCase.ruleId}`);
        expect(conclusion.findingType).toBe('conclusion');
        expect(conclusion.kind).toBe(testCase.kind);
        expect(conclusion.title).toBe(testCase.title);
        expect(conclusion.summary).toBe(rule.description);
        expect(conclusion.severity).toBe(testCase.severity);
        expect(conclusion.cwe).toEqual(testCase.cwe);
        expect(conclusion.tags).toEqual(testCase.tags);
        expect(conclusion.confidence).toBe(testCase.confidence);
        expect(conclusion.verification).toEqual({
          status: 'verified',
          method: expect.any(String),
        });
        expect(conclusion.remediation).toEqual(rule.remediation);
        expect(conclusion.rule).toEqual({
          id: testCase.ruleId,
          pack: 'website',
          version: '1.0.0',
        });
        expect(conclusion.references).toEqual([testCase.observationId]);
        expect(conclusion.evidence).toEqual(observation.evidence);
        expect(conclusion.evidence).not.toBe(observation.evidence);
        expect(conclusion.evidence[0]!.kind).toBe(testCase.evidenceKind);
        expect(conclusion.limitations.length).toBeGreaterThan(0);
        expect(conclusion.limitations).toEqual(rule.limitations);
        expect(conclusion.data).toEqual(testCase.expectedData);
      });

      it(`${testCase.ruleId}: hardened fact returns no conclusion`, () => {
        const observation = observationFor(testCase);
        const fact = ruleFact(
          testCase.appliesTo,
          testCase.observationId,
          HARDENED_FACTS[testCase.appliesTo],
        );
        const output = run('website_audit', [fact], [observation]);

        expect(output.rulesEvaluated).toBe(25);
        expect(output.rulesMatched).toBe(0);
        expect(output.conclusions).toEqual([]);
      });
    }

    it('evaluates every rule once against a combined fact set in declaration order', () => {
      const facts = RULE_CASES.map((testCase) =>
        ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact),
      );
      const observationById = new Map<string, FindingDraft>();
      for (const testCase of RULE_CASES) {
        observationById.set(testCase.observationId, observationFor(testCase));
      }
      const output = run('website_audit', facts, [...observationById.values()]);

      expect(output.rulesEvaluated).toBe(25);
      expect(output.rulesMatched).toBe(25);
      expect(output.conclusions).toHaveLength(25);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual(
        RULE_CASES.map((testCase) => `website_audit:rule:${testCase.ruleId}`),
      );
      expect(output.conclusions.map((conclusion) => conclusion.references?.[0])).toEqual(
        RULE_CASES.map((testCase) => testCase.observationId),
      );
    });

    it('evaluates HTML-only header rules only for HTML-like responses', () => {
      const headerRules = [
        'web.headers.missing-csp',
        'web.headers.missing-nosniff',
        'web.headers.missing-frame-protection',
        'web.headers.missing-referrer-policy',
      ];
      const observation = httpObservation(
        'website_audit:obs:http-content-type',
        'https://example.com/',
      );
      const responseFor = (contentType: string | null): RuleFact => {
        let response = hardenedResponse();
        for (const header of [
          'content-security-policy',
          'x-content-type-options',
          'x-frame-options',
          'referrer-policy',
        ]) {
          response = withoutResponseHeader(response, header);
        }
        return ruleFact(FACT_KINDS.HTTP_RESPONSE, 'website_audit:obs:http-content-type', {
          ...response,
          headers: { ...response.headers, 'content-type': contentType },
        });
      };

      for (const contentType of ['application/json', 'text/plain; charset=utf-8', 'image/png']) {
        const output = run('website_audit', [responseFor(contentType)], [observation], {
          selection: headerRules,
        });
        expect(output.conclusions).toEqual([]);
      }
      for (const contentType of ['text/html; charset=utf-8', 'application/xhtml+xml', null]) {
        const output = run('website_audit', [responseFor(contentType)], [observation], {
          selection: headerRules,
        });
        expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual(headerRules);
      }
    });

    it('does not throw for empty or null-filled fact payloads', () => {
      for (const rule of websiteRulePack.rules) {
        const emptyFact: RuleFact = { kind: rule.appliesTo, observationId: 'obs:empty', data: {} };
        const nullFact: RuleFact = {
          kind: rule.appliesTo,
          observationId: 'obs:null',
          data: {
            url: null,
            finalUrl: null,
            isHttps: null,
            headerNames: null,
            headers: null,
            cors: null,
            redirectChain: null,
            directoryListing: null,
            name: null,
            secure: null,
            httpOnly: null,
            sameSite: null,
            path: null,
            domain: null,
            expires: null,
            maxAge: null,
            blockedDowngrade: null,
            status: null,
            indicators: null,
            host: null,
            port: null,
            protocol: null,
            cipher: null,
            authorized: null,
            hostnameValid: null,
            certificate: null,
            signatureAlgorithm: null,
            publicKeyType: null,
            publicKeyBits: null,
            namedCurve: null,
            selfSigned: null,
            chainLength: null,
            supported: null,
            validFrom: null,
            validTo: null,
          },
        };
        expect(() => rule.evaluate(emptyFact, { timestamp: FIXED_TIME })).not.toThrow();
        expect(() => rule.evaluate(nullFact, { timestamp: FIXED_TIME })).not.toThrow();
      }
    });
  });

  describe('HTTPS downgrade handling', () => {
    it('does not report https-redirect-missing when an HTTPS-to-HTTP downgrade was blocked', () => {
      const observationId = 'website_audit:obs:http-downgrade';
      const response: HttpResponseFactData = {
        ...hardenedResponse(),
        status: 302,
        headers: { ...hardenedResponse().headers, 'content-type': 'application/json' },
        blockedDowngrade: {
          url: 'https://example.com/',
          status: 302,
          location: 'http://example.com/',
          targetUrl: 'http://example.com/',
        },
      };
      const output = run(
        'website_audit',
        [ruleFact(FACT_KINDS.HTTP_RESPONSE, observationId, response)],
        [httpObservation(observationId, 'https://example.com/')],
        { selection: ['web.transport.https-redirect-missing'] },
      );
      expect(output.conclusions).toEqual([]);
      expect(output.rulesEvaluated).toBe(1);
      expect(output.rulesMatched).toBe(0);
    });
  });

  describe('TLS time, cipher and protocol rules', () => {
    it('flags an expired certificate when validTo is earlier than the result timestamp', () => {
      const output = evaluateTlsHandshake(
        handshakeFact({
          certificate: {
            ...VALID_CERTIFICATE,
            validFrom: '2025-01-01T00:00:00.000Z',
            validTo: '2026-06-15T11:59:59.999Z',
          },
        }),
      );
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'tls.certificate.expired',
      ]);
      const conclusion = output.conclusions[0]!;
      expect(conclusion.id).toBe('website_tls_audit:rule:tls.certificate.expired');
      expect(conclusion.data).toEqual({
        host: 'example.com',
        port: 443,
        subject: 'CN=example.com',
        issuer: 'CN=Example CA',
        validTo: '2026-06-15T11:59:59.999Z',
        evaluatedAt: FIXED_TIME,
      });
    });

    it('flags a not-yet-valid certificate when validFrom is later than the result timestamp', () => {
      const output = evaluateTlsHandshake(
        handshakeFact({
          certificate: {
            ...VALID_CERTIFICATE,
            validFrom: '2026-06-15T12:00:00.001Z',
            validTo: '2027-06-15T12:00:00.000Z',
          },
        }),
      );
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'tls.certificate.not-yet-valid',
      ]);
      const conclusion = output.conclusions[0]!;
      expect(conclusion.id).toBe('website_tls_audit:rule:tls.certificate.not-yet-valid');
      expect(conclusion.data).toEqual({
        host: 'example.com',
        port: 443,
        subject: 'CN=example.com',
        issuer: 'CN=Example CA',
        validFrom: '2026-06-15T12:00:00.001Z',
        evaluatedAt: FIXED_TIME,
      });
    });

    it('does not flag a certificate inside its validity window or at the exact boundaries', () => {
      expect(evaluateTlsHandshake(handshakeFact()).conclusions).toEqual([]);
      expect(
        evaluateTlsHandshake(
          handshakeFact({ certificate: { ...VALID_CERTIFICATE, validTo: FIXED_TIME } }),
        ).conclusions,
      ).toEqual([]);
      expect(
        evaluateTlsHandshake(
          handshakeFact({
            certificate: {
              ...VALID_CERTIFICATE,
              validFrom: FIXED_TIME,
              validTo: '2027-06-15T12:00:00.000Z',
            },
          }),
        ).conclusions,
      ).toEqual([]);
    });

    it('uses context.timestamp so the same certificate changes state over time', () => {
      const certificate = {
        ...VALID_CERTIFICATE,
        validFrom: '2026-06-01T00:00:00.000Z',
        validTo: '2026-07-01T00:00:00.000Z',
      };
      const fact = handshakeFact({ certificate });
      expect(evaluateTlsHandshake(fact, '2026-05-31T23:59:59.000Z').conclusions).toHaveLength(1);
      expect(evaluateTlsHandshake(fact, '2026-05-31T23:59:59.000Z').conclusions[0]?.rule?.id).toBe(
        'tls.certificate.not-yet-valid',
      );
      expect(evaluateTlsHandshake(fact, '2026-06-15T12:00:00.000Z').conclusions).toEqual([]);
      const afterExpiry = evaluateTlsHandshake(fact, '2026-07-01T00:00:00.001Z');
      expect(afterExpiry.conclusions).toHaveLength(1);
      expect(afterExpiry.conclusions[0]?.rule?.id).toBe('tls.certificate.expired');
      expect(afterExpiry.conclusions[0]?.data).toMatchObject({
        evaluatedAt: '2026-07-01T00:00:00.001Z',
      });
    });

    it('does not match time rules when dates are unparseable or missing', () => {
      expect(
        evaluateTlsHandshake(
          handshakeFact({ certificate: { ...VALID_CERTIFICATE, validTo: 'not-a-date' } }),
        ).conclusions,
      ).toEqual([]);
      expect(
        evaluateTlsHandshake(
          handshakeFact({ certificate: { ...VALID_CERTIFICATE, validFrom: 'not-a-date' } }),
        ).conclusions,
      ).toEqual([]);
      expect(evaluateTlsHandshake(handshakeFact(), 'not-a-date').conclusions).toEqual([]);
    });

    it('never matches certificate window rules when certificate is null', () => {
      expect(evaluateTlsHandshake(handshakeFact({ certificate: null })).conclusions).toEqual([]);

      const fact = tlsRuleFact(
        handshakeFact({
          certificate: null,
          authorized: false,
          hostnameValid: false,
          protocol: 'TLSv1',
          cipher: 'TLS_RSA_WITH_RC4_128_SHA',
        }),
        'obs:null-cert',
      );
      for (const ruleId of ['tls.certificate.expired', 'tls.certificate.not-yet-valid']) {
        expect(findRule(ruleId).evaluate(fact, { timestamp: FIXED_TIME })).toBeNull();
      }
      const output = run('website_tls_audit', [fact], [tlsObservation('obs:null-cert')]);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'tls.certificate.untrusted',
        'tls.certificate.hostname-mismatch',
        'tls.cipher.weak',
        'tls.protocol.weak-negotiated',
      ]);
    });

    it('matches weak cipher suites case-insensitively and ignores strong or missing ones', () => {
      const rule = findRule('tls.cipher.weak');
      const weakCiphers = [
        'TLS_RSA_WITH_RC4_128_SHA',
        'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
        'TLS_RSA_WITH_DES_CBC_SHA',
        'TLS_RSA_WITH_NULL_SHA',
        'TLS_RSA_EXPORT_WITH_RC4_40_MD5',
        'TLS_RSA_WITH_MD5',
        'tls_rsa_with_rc4_128_sha',
      ];
      for (const cipher of weakCiphers) {
        const match = rule.evaluate(tlsRuleFact(handshakeFact({ protocol: 'TLSv1.2', cipher })), {
          timestamp: FIXED_TIME,
        });
        expect(match).not.toBeNull();
        expect(match?.data).toEqual({
          host: 'example.com',
          port: 443,
          protocol: 'TLSv1.2',
          cipher,
        });
      }
      const strongCiphers = [
        'TLS_AES_256_GCM_SHA384',
        'TLS_AES_128_GCM_SHA256',
        'TLS_CHACHA20_POLY1305_SHA256',
        'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
        'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
      ];
      for (const cipher of strongCiphers) {
        expect(
          rule.evaluate(tlsRuleFact(handshakeFact({ protocol: 'TLSv1.2', cipher })), {
            timestamp: FIXED_TIME,
          }),
        ).toBeNull();
      }
      expect(
        rule.evaluate(tlsRuleFact(handshakeFact({ cipher: null })), { timestamp: FIXED_TIME }),
      ).toBeNull();
    });

    it('matches only legacy protocol names for the negotiated protocol rule', () => {
      const rule = findRule('tls.protocol.weak-negotiated');
      for (const protocol of ['TLSv1', 'TLSv1.1', 'SSLv3', 'SSLv2']) {
        const match = rule.evaluate(tlsRuleFact(handshakeFact({ protocol })), {
          timestamp: FIXED_TIME,
        });
        expect(match).not.toBeNull();
        expect(match?.data).toEqual({ host: 'example.com', port: 443, protocol });
      }
      for (const protocol of ['TLSv1.2', 'TLSv1.3', 'tlsv1', 'SSLv2ClientHello']) {
        expect(
          rule.evaluate(tlsRuleFact(handshakeFact({ protocol })), { timestamp: FIXED_TIME }),
        ).toBeNull();
      }
      expect(
        rule.evaluate(tlsRuleFact(handshakeFact({ protocol: null })), { timestamp: FIXED_TIME }),
      ).toBeNull();
    });

    it('matches only supported legacy protocol probes for TLSv1 and TLSv1.1', () => {
      const rule = findRule('tls.protocol.legacy-supported');
      for (const protocol of ['TLSv1', 'TLSv1.1'] as const) {
        const supported = rule.evaluate(
          ruleFact(
            FACT_KINDS.TLS_PROTOCOL_PROBE,
            'obs:probe',
            protocolProbeFact({ protocol, supported: true, error: null }),
          ),
          { timestamp: FIXED_TIME },
        );
        expect(supported).not.toBeNull();
        expect(supported?.data).toEqual({
          host: 'example.com',
          port: 443,
          protocol,
          supported: true,
        });
        expect(
          rule.evaluate(
            ruleFact(
              FACT_KINDS.TLS_PROTOCOL_PROBE,
              'obs:probe',
              protocolProbeFact({ protocol, supported: false }),
            ),
            { timestamp: FIXED_TIME },
          ),
        ).toBeNull();
      }
    });
  });

  describe('multiple facts and cookie findings', () => {
    it('numbers repeated cookie matches and keeps per-cookie references and evidence', () => {
      const sessionObservation = httpObservation(
        'website_audit:obs:cookie-session',
        'https://example.com/login',
      );
      const prefsObservation = httpObservation(
        'website_audit:obs:cookie-prefs',
        'https://example.com/login',
      );
      const sessionFact = ruleFact(
        FACT_KINDS.HTTP_COOKIE,
        'website_audit:obs:cookie-session',
        cookieFact({ name: 'session', secure: false, httpOnly: true, sameSite: 'lax' }),
      );
      const prefsFact = ruleFact(
        FACT_KINDS.HTTP_COOKIE,
        'website_audit:obs:cookie-prefs',
        cookieFact({ name: 'prefs', secure: false, httpOnly: true, sameSite: 'lax' }),
      );
      const output = run(
        'website_audit',
        [sessionFact, prefsFact],
        [sessionObservation, prefsObservation],
      );

      expect(output.rulesMatched).toBe(2);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'website_audit:rule:web.cookie.missing-secure',
        'website_audit:rule:web.cookie.missing-secure:2',
      ]);
      const [first, second] = output.conclusions;
      expect(first?.references).toEqual(['website_audit:obs:cookie-session']);
      expect(second?.references).toEqual(['website_audit:obs:cookie-prefs']);
      expect(first?.evidence).toEqual(sessionObservation.evidence);
      expect(second?.evidence).toEqual(prefsObservation.evidence);
      expect(first?.data).toEqual({
        url: 'https://example.com/',
        name: 'session',
        attribute: 'Secure',
      });
      expect(second?.data).toEqual({
        url: 'https://example.com/',
        name: 'prefs',
        attribute: 'Secure',
      });
    });

    it('emits missing attributes for a cookie that lacks Secure, HttpOnly and SameSite', () => {
      const observation = httpObservation(
        'website_audit:obs:cookie-insecure',
        'https://example.com/login',
      );
      const fact = ruleFact(
        FACT_KINDS.HTTP_COOKIE,
        'website_audit:obs:cookie-insecure',
        cookieFact({ name: 'session', secure: false, httpOnly: false, sameSite: null }),
      );
      const output = run('website_audit', [fact], [observation]);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'website_audit:rule:web.cookie.missing-secure',
        'website_audit:rule:web.cookie.missing-httponly',
        'website_audit:rule:web.cookie.samesite-missing',
      ]);
      for (const conclusion of output.conclusions) {
        expect(conclusion.references).toEqual(['website_audit:obs:cookie-insecure']);
      }
    });
  });

  describe('rule-specific conclusion data projection contract', () => {
    const PROJECTION_FIELDS: Record<string, string[]> = {
      'web.headers.missing-hsts': ['url', 'finalUrl', 'header'],
      'web.headers.missing-csp': ['url', 'finalUrl', 'header'],
      'web.headers.missing-nosniff': ['url', 'finalUrl', 'header', 'value'],
      'web.headers.missing-frame-protection': [
        'url',
        'finalUrl',
        'xFrameOptions',
        'cspFrameAncestors',
      ],
      'web.headers.missing-referrer-policy': ['url', 'finalUrl', 'header'],
      'web.headers.csp-unsafe-directives': ['url', 'finalUrl', 'header', 'directives'],
      'web.headers.version-disclosure': ['url', 'finalUrl', 'server', 'xPoweredBy'],
      'web.cors.wildcard-origin': ['url', 'finalUrl', 'header', 'allowOrigin', 'probeOrigin'],
      'web.cors.reflected-origin-with-credentials': [
        'url',
        'finalUrl',
        'header',
        'allowOrigin',
        'probeOrigin',
        'allowCredentials',
      ],
      'web.transport.https-redirect-missing': ['url', 'finalUrl', 'isHttps', 'redirectChainLength'],
      'web.exposure.directory-listing': ['url', 'finalUrl', 'directoryListing'],
      'web.cookie.missing-secure': ['url', 'name', 'attribute'],
      'web.cookie.missing-httponly': ['url', 'name', 'attribute'],
      'web.cookie.samesite-missing': ['url', 'name', 'attribute', 'sameSite'],
      'web.exposure.git-head': ['url', 'path', 'status', 'indicator'],
      'web.exposure.env-file': ['url', 'path', 'status', 'indicator'],
      'web.exposure.backup-file': ['url', 'path', 'status', 'indicator'],
      'web.exposure.server-status': ['url', 'path', 'status', 'indicator'],
      'tls.certificate.untrusted': ['host', 'port', 'authorized', 'authorizationError'],
      'tls.certificate.expired': ['host', 'port', 'subject', 'issuer', 'validTo', 'evaluatedAt'],
      'tls.certificate.not-yet-valid': [
        'host',
        'port',
        'subject',
        'issuer',
        'validFrom',
        'evaluatedAt',
      ],
      'tls.certificate.hostname-mismatch': [
        'host',
        'port',
        'hostnameValid',
        'hostnameError',
        'san',
      ],
      'tls.cipher.weak': ['host', 'port', 'protocol', 'cipher'],
      'tls.protocol.weak-negotiated': ['host', 'port', 'protocol'],
      'tls.protocol.legacy-supported': ['host', 'port', 'protocol', 'supported'],
    };

    it('pins the projection field whitelist for every website rule', () => {
      const actual = Object.fromEntries(
        RULE_CASES.map((testCase) => [testCase.ruleId, Object.keys(testCase.expectedData).sort()]),
      );
      const expected = Object.fromEntries(
        Object.entries(PROJECTION_FIELDS).map(([ruleId, fields]) => [ruleId, [...fields].sort()]),
      );
      expect(actual).toEqual(expected);
      expect(Object.keys(PROJECTION_FIELDS).sort()).toEqual([...EXPECTED_RULE_IDS].sort());
    });
  });

  describe('selection behaviour with the built-in pack', () => {
    const responseObservation = httpObservation(
      'website_audit:obs:http-response',
      'https://example.com/',
    );
    const cookieObservation = httpObservation(
      'website_audit:obs:cookie-session',
      'https://example.com/',
    );
    const hardenedFact = ruleFact(
      FACT_KINDS.HTTP_RESPONSE,
      'website_audit:obs:http-response',
      hardenedResponse(),
    );
    const missingHstsFact = ruleFact(
      FACT_KINDS.HTTP_RESPONSE,
      'website_audit:obs:http-response',
      withoutResponseHeader(hardenedResponse(), 'strict-transport-security'),
    );
    const insecureCookieFact = ruleFact(
      FACT_KINDS.HTTP_COOKIE,
      'website_audit:obs:cookie-session',
      cookieFact({ secure: false }),
    );

    it('default, undefined and "website" selection evaluate all 25 rules', () => {
      const defaultOutput = run('website_audit', [hardenedFact], [responseObservation]);
      expect(defaultOutput.rulesEvaluated).toBe(25);
      expect(defaultOutput.rulesMatched).toBe(0);
      expect(defaultOutput.conclusions).toEqual([]);
      expect(defaultOutput.rulePacks).toEqual([{ id: 'website', version: '1.0.0' }]);
      expect(
        run('website_audit', [hardenedFact], [responseObservation], { selection: 'default' }),
      ).toEqual(defaultOutput);
      expect(
        run('website_audit', [hardenedFact], [responseObservation], { selection: 'website' }),
      ).toEqual(defaultOutput);
    });

    it('selection "none" returns no conclusions, no packs and evaluates no rules', () => {
      const output = run('website_audit', [hardenedFact], [responseObservation], {
        selection: 'none',
      });
      expect(output).toEqual({
        conclusions: [],
        rulePacks: [],
        rulesEvaluated: 0,
        rulesMatched: 0,
      });
    });

    it('a single rule id selects and evaluates only that rule', () => {
      const output = run(
        'website_audit',
        [missingHstsFact, insecureCookieFact],
        [responseObservation, cookieObservation],
        { selection: 'web.headers.missing-hsts' },
      );
      expect(output.rulesEvaluated).toBe(1);
      expect(output.rulesMatched).toBe(1);
      expect(output.rulePacks).toEqual([{ id: 'website', version: '1.0.0' }]);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'website_audit:rule:web.headers.missing-hsts',
      ]);
      expect(output.conclusions[0]?.rule).toEqual({
        id: 'web.headers.missing-hsts',
        pack: 'website',
        version: '1.0.0',
      });
    });

    it('array selection evaluates the chosen rules in declaration order', () => {
      const chosen = run(
        'website_audit',
        [missingHstsFact, insecureCookieFact],
        [responseObservation, cookieObservation],
        { selection: ['web.cookie.missing-secure', 'web.headers.missing-hsts'] },
      );
      expect(chosen.rulesEvaluated).toBe(2);
      expect(chosen.rulesMatched).toBe(2);
      expect(chosen.rulePacks).toEqual([{ id: 'website', version: '1.0.0' }]);
      expect(chosen.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'website_audit:rule:web.headers.missing-hsts',
        'website_audit:rule:web.cookie.missing-secure',
      ]);

      const packAndRule = run(
        'website_audit',
        [missingHstsFact, insecureCookieFact],
        [responseObservation, cookieObservation],
        { selection: ['website', 'web.headers.missing-hsts'] },
      );
      expect(packAndRule.rulesEvaluated).toBe(25);
      expect(packAndRule.rulesMatched).toBe(2);
      expect(packAndRule.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'website_audit:rule:web.headers.missing-hsts',
        'website_audit:rule:web.cookie.missing-secure',
      ]);
    });

    it('uses the website_tls_audit tool name as the conclusion id prefix for TLS facts', () => {
      const handshakeObservation = tlsObservation('website_tls_audit:obs:tls-handshake');
      const untrustedFact = ruleFact(
        FACT_KINDS.TLS_HANDSHAKE,
        'website_tls_audit:obs:tls-handshake',
        handshakeFact({ authorized: false, authorizationError: 'self signed certificate' }),
      );
      const tlsOutput = run('website_tls_audit', [untrustedFact], [handshakeObservation]);
      expect(tlsOutput.rulesEvaluated).toBe(25);
      expect(tlsOutput.rulePacks).toEqual([{ id: 'website', version: '1.0.0' }]);
      expect(tlsOutput.conclusions).toHaveLength(1);
      expect(tlsOutput.conclusions[0]?.id).toBe('website_tls_audit:rule:tls.certificate.untrusted');
      expect(tlsOutput.conclusions[0]?.rule).toEqual({
        id: 'tls.certificate.untrusted',
        pack: 'website',
        version: '1.0.0',
      });
      expect(tlsOutput.conclusions[0]?.references).toEqual(['website_tls_audit:obs:tls-handshake']);
      expect(tlsOutput.conclusions[0]?.evidence[0]?.kind).toBe('tls');

      const probeObservation = tlsObservation('website_tls_audit:obs:tls-legacy-probe');
      const legacyProbeFact = ruleFact(
        FACT_KINDS.TLS_PROTOCOL_PROBE,
        'website_tls_audit:obs:tls-legacy-probe',
        protocolProbeFact({ protocol: 'TLSv1', supported: true, error: null }),
      );
      const probeOutput = run('website_tls_audit', [legacyProbeFact], [probeObservation]);
      expect(probeOutput.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'website_tls_audit:rule:tls.protocol.legacy-supported',
      ]);
      expect(probeOutput.conclusions[0]?.references).toEqual([
        'website_tls_audit:obs:tls-legacy-probe',
      ]);
    });

    it('rejects unknown rule packs and rule ids with INVALID_ARGUMENT', () => {
      const selections: Array<string | string[]> = [
        'web.nope',
        'nope.pack',
        ['website', 'web.nope'],
      ];
      for (const selection of selections) {
        let caught: unknown;
        try {
          run('website_audit', [missingHstsFact], [responseObservation], { selection });
        } catch (error) {
          caught = error;
        }
        expect(caught).toBeInstanceOf(WardError);
        const wardError = caught as WardError;
        const unknown = selection instanceof Array ? 'web.nope' : selection;
        expect(wardError.code).toBe('INVALID_ARGUMENT');
        expect(wardError.message).toBe(`Unknown rule pack or rule "${unknown}"`);
        expect(wardError.hint).toContain('Available rule packs: website (25 rules).');
        expect(wardError.hint).toContain('details.availableRules');
        expect(wardError.hint).not.toContain('web.headers.missing-hsts');
        expect(wardError.details?.['availablePacks']).toEqual(['website']);
        expect(wardError.details?.['availableRules']).toEqual([...EXPECTED_RULE_IDS]);
      }
    });
  });

  describe('purity', () => {
    it('evaluates synchronously and deterministically without network, timers or clock reads', () => {
      const fetchSpy = vi.fn(() => {
        throw new Error('rules must not access the network');
      });
      const timerSpy = vi.fn(() => {
        throw new Error('rules must not schedule timers');
      });
      vi.stubGlobal('fetch', fetchSpy);
      vi.stubGlobal('setTimeout', timerSpy);
      vi.stubGlobal('setInterval', timerSpy);

      const facts = RULE_CASES.map((testCase) =>
        ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact),
      );
      const observationById = new Map<string, FindingDraft>();
      for (const testCase of RULE_CASES) {
        observationById.set(testCase.observationId, observationFor(testCase));
      }
      const observations = [...observationById.values()];
      const before = JSON.stringify({ facts, observations });

      const first = run('website_audit', facts, observations);
      const second = run('website_audit', facts, observations);

      expect(second).toEqual(first);
      expect(first.conclusions).toHaveLength(25);
      expect(JSON.stringify({ facts, observations })).toBe(before);
      expect(fetchSpy).not.toHaveBeenCalled();
      expect(timerSpy).not.toHaveBeenCalled();

      for (const testCase of RULE_CASES) {
        const rule = findRule(testCase.ruleId);
        const result = rule.evaluate(
          ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact),
          { timestamp: FIXED_TIME },
        );
        expect(result).not.toBeNull();
        expect(typeof (result as { then?: unknown } | null)?.then).not.toBe('function');
        expect(
          rule.evaluate(ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact), {
            timestamp: FIXED_TIME,
          }),
        ).toEqual(result);
      }
    });
  });
});
