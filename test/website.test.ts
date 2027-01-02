import type { IncomingMessage, ServerResponse } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { websiteAdapter } from '../src/adapters/website/index.js';
import { resolveProbeOrigin } from '../src/adapters/website/http.js';
import { hostInScope } from '../src/adapters/website/scope.js';
import {
  MAX_DN_LENGTH,
  MAX_SAN_ENTRIES,
  MAX_SAN_ENTRY_LENGTH,
  formatDn,
  parseSubjectAltNames,
} from '../src/adapters/website/tls-audit.js';
import { checkSchemaCompiles } from '../src/core/args.js';
import { listTargets, listTools } from '../src/core/catalog.js';
import { WardError } from '../src/core/errors.js';
import { deserializeResult, serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, ToolRunResult } from '../src/core/types.js';
import { WARD_VERSION } from '../src/core/version.js';
import type {
  HttpCookieFactData,
  HttpProbeFactData,
  HttpResponseFactData,
  TlsHandshakeFactData,
  TlsProtocolProbeFactData,
} from '../src/rules/facts.js';
import { TEST_TLS_CERT_PEM, TEST_TLS_KEY_PEM } from './fixtures/tls.js';
import {
  TEST_TLS_CHAIN_CERT_PEM,
  TEST_TLS_CHAIN_LEAF_KEY_PEM,
  TEST_TLS_EC_CERT_PEM,
  TEST_TLS_EC_KEY_PEM,
} from './fixtures/tls-metadata.js';
import { startHttpFixture, startHttpsFixture } from './website-fixtures.js';
import type { FixtureHandler, FixtureServer, TlsFixtureServer } from './website-fixtures.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const PROBE_ORIGIN = 'https://ward-probe.invalid';
const SECRET_COOKIES = [
  'SUPER_SECRET_COOKIE_VALUE',
  'ANOTHER_SECRET_VALUE',
  'THIRD_SECRET',
  'FOURTH_SECRET',
];
const SECRET_BODIES = [
  'SECRET_GIT_REF',
  'SUPER_SECRET_ENV_VALUE',
  'SECRET_ENV_KEY',
  'DB_PASSWORD',
  'API_KEY',
  'ZIP_SECRET_BYTES',
  'SECRET_STATUS_BODY',
];

const closers: Array<{ close(): Promise<void> }> = [];

afterEach(async () => {
  while (closers.length > 0) {
    const closer = closers.pop();
    if (closer !== undefined) await closer.close();
  }
});

async function httpFixture(handler: FixtureHandler): Promise<FixtureServer> {
  const server = await startHttpFixture(handler);
  closers.push(server);
  return server;
}

async function httpsFixture(
  handler: FixtureHandler,
  credentials: { cert: string; key: string } = { cert: TEST_TLS_CERT_PEM, key: TEST_TLS_KEY_PEM },
): Promise<TlsFixtureServer> {
  const server = await startHttpsFixture(credentials, handler);
  closers.push(server);
  return server;
}

function simpleOkHandler(_req: IncomingMessage, res: ServerResponse): void {
  res.statusCode = 200;
  res.setHeader('Content-Type', 'text/plain');
  res.end('ok');
}

function richHandler(req: IncomingMessage, res: ServerResponse): void {
  const path = req.url ?? '/';
  res.setHeader('X-Custom-Header', 'custom-value');
  if (path === '/') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('Content-Security-Policy', "default-src 'self'");
    res.setHeader('Content-Security-Policy-Report-Only', "default-src 'self'; report-uri /csp");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Access-Control-Allow-Origin', PROBE_ORIGIN);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Server', 'WardFixture/1.0');
    res.setHeader('X-Powered-By', 'FixtureLang');
    res.setHeader('Set-Cookie', [
      'sid=SUPER_SECRET_COOKIE_VALUE; Path=/; Domain=.Example.COM; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Max-Age=3600; Secure; HttpOnly; SameSite=Lax',
      'prefs=ANOTHER_SECRET_VALUE; Path=/app; Domain=.example.com; SameSite=None',
      'plain=THIRD_SECRET; Path=/; Max-Age=-1',
      'odd=FOURTH_SECRET; SameSite=Bogus',
    ]);
    res.end(
      '<html><head><title>Index of /</title></head><body>Index of /  <a href="a">a</a>  </body></html>',
    );
    return;
  }
  if (path === '/wildcard') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.end('<html>wildcard</html>');
    return;
  }
  if (path === '/.git/HEAD') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/plain');
    res.end('ref: refs/heads/SECRET_GIT_REF\n');
    return;
  }
  if (path === '/.env') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/plain');
    res.end('DB_PASSWORD=SUPER_SECRET_ENV_VALUE\nAPI_KEY=SECRET_ENV_KEY\n');
    return;
  }
  if (path === '/backup.zip') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/zip');
    res.end(
      Buffer.concat([
        Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]),
        Buffer.from('ZIP_SECRET_BYTES'),
      ]),
    );
    return;
  }
  if (path === '/server-status') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html');
    res.end('<html><title>Apache Server Status for 127.0.0.1</title>SECRET_STATUS_BODY</html>');
    return;
  }
  if (path === '/robots.txt') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/plain');
    res.end('User-agent: *\nDisallow: /admin\n');
    return;
  }
  res.statusCode = 404;
  res.setHeader('Content-Type', 'text/plain');
  res.end('not found');
}

async function expectWardError(promise: Promise<unknown>): Promise<WardError> {
  let caught: unknown;
  let resolved = false;
  try {
    await promise;
    resolved = true;
  } catch (error) {
    caught = error;
  }
  expect(resolved).toBe(false);
  expect(caught).toBeInstanceOf(WardError);
  return caught as WardError;
}

function runAudit(
  target: string,
  args: JsonObject,
  tool = 'website_audit',
): Promise<ToolRunResult> {
  return runTool({ tool, target, args }, { now: () => FIXED_NOW, version: WARD_VERSION });
}

function findingById(result: ToolRunResult, id: string) {
  const finding = result.findings.find((candidate) => candidate.id === id);
  if (finding === undefined) throw new Error(`Missing finding ${id}`);
  return finding;
}

describe('website_audit HTTP baseline', () => {
  it('collects root response, cookies and curated exposure probes as redacted observations', async () => {
    const server = await httpFixture(richHandler);
    const targetUrl = `${server.origin}/`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      rules: 'none',
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.timestamp).toBe(FIXED_NOW);
    expect(result.meta.tool).toBe('website_audit');
    expect(result.meta.adapter).toBe('website');
    expect(result.meta.target).toEqual({ path: targetUrl, kind: 'website', adapter: 'website' });
    expect('sizeBytes' in result.meta.target).toBe(false);
    expect('sha256' in result.meta.target).toBe(false);
    for (const finding of result.findings) {
      expect(finding.meta.target).toEqual(result.meta.target);
      expect(finding.meta.tool).toBe('website_audit');
      expect(finding.meta.adapter).toBe('website');
      expect(finding.meta.timestamp).toBe(FIXED_NOW);
      expect(finding.findingType).toBe('observation');
    }

    const serialized = serializeResult(result);
    const roundTrip = deserializeResult(serialized);
    expect(roundTrip).toEqual(result);
    expect(serializeResult(roundTrip)).toBe(serialized);
    expect(serialized).not.toContain('"findingType":"conclusion"');

    expect(result.findings.map((finding) => finding.id)).toEqual([
      'website_audit:obs:http-root',
      'website_audit:obs:cookie-1',
      'website_audit:obs:cookie-2',
      'website_audit:obs:cookie-3',
      'website_audit:obs:cookie-4',
      'website_audit:obs:probe-1',
      'website_audit:obs:probe-2',
      'website_audit:obs:probe-3',
      'website_audit:obs:probe-4',
      'website_audit:obs:probe-5',
    ]);

    const root = result.findings[0]!;
    const rootData = root.data as unknown as HttpResponseFactData;
    expect(root.kind).toBe('http.response');
    expect(root.title).toBe(`HTTP 200 response from ${targetUrl}`);
    expect(rootData.url).toBe(targetUrl);
    expect(rootData.finalUrl).toBe(targetUrl);
    expect(rootData.method).toBe('GET');
    expect(rootData.status).toBe(200);
    expect(rootData.isHttps).toBe(false);
    expect(rootData.redirectChain).toEqual([]);
    expect(rootData.directoryListing).toBe(true);
    expect(rootData.bodyTruncated).toBe(false);
    expect(rootData.bodyBytesRead).toBeGreaterThan(0);
    expect(rootData.bodyBytesRead).toBeLessThanOrEqual(16384);
    expect(rootData.headerNames).toEqual([...new Set(rootData.headerNames)].sort());
    expect(rootData.headerNames).toContain('set-cookie');
    expect(rootData.headerNames).toContain('x-custom-header');

    expect(Object.keys(rootData.headers).sort()).toEqual([
      'access-control-allow-credentials',
      'access-control-allow-origin',
      'content-security-policy',
      'content-security-policy-report-only',
      'content-type',
      'cross-origin-embedder-policy',
      'cross-origin-opener-policy',
      'cross-origin-resource-policy',
      'permissions-policy',
      'referrer-policy',
      'server',
      'strict-transport-security',
      'x-content-type-options',
      'x-frame-options',
      'x-powered-by',
    ]);
    expect(rootData.headers['strict-transport-security']).toBe(
      'max-age=31536000; includeSubDomains',
    );
    expect(rootData.headers['content-security-policy']).toBe("default-src 'self'");
    expect(rootData.headers['content-security-policy-report-only']).toBe(
      "default-src 'self'; report-uri /csp",
    );
    expect(rootData.headers['cross-origin-opener-policy']).toBe('same-origin');
    expect(rootData.headers['cross-origin-embedder-policy']).toBe('require-corp');
    expect(rootData.headers['cross-origin-resource-policy']).toBe('same-origin');
    expect(rootData.headers['x-content-type-options']).toBe('nosniff');
    expect(rootData.headers['x-frame-options']).toBe('DENY');
    expect(rootData.headers['referrer-policy']).toBeNull();
    expect(rootData.headers['permissions-policy']).toBeNull();
    expect(rootData.headers['server']).toBe('WardFixture/1.0');
    expect(rootData.headers['x-powered-by']).toBe('FixtureLang');
    expect(rootData.headers['content-type']).toBe('text/html; charset=utf-8');
    expect(rootData.headers['access-control-allow-origin']).toBe(PROBE_ORIGIN);
    expect(rootData.headers['access-control-allow-credentials']).toBe('true');
    expect(rootData.cors).toEqual({
      allowOrigin: PROBE_ORIGIN,
      allowCredentials: true,
      probeOrigin: PROBE_ORIGIN,
      reflected: true,
    });

    const rootEvidence = root.evidence[0]!;
    expect(rootEvidence.kind).toBe('http');
    expect(rootEvidence.source).toBe(targetUrl);
    expect(rootEvidence.snippet).toBeDefined();
    expect(rootEvidence.snippet!.length).toBeLessThanOrEqual(1024);
    expect(rootEvidence.snippet!.startsWith('HTTP/1.1 200')).toBe(true);
    expect(rootEvidence.snippet).toContain('strict-transport-security: max-age=31536000');
    expect(rootEvidence.snippet).toContain('cross-origin-opener-policy: same-origin');
    expect(rootEvidence.snippet).toContain('cross-origin-embedder-policy: require-corp');
    expect(rootEvidence.snippet).toContain('cross-origin-resource-policy: same-origin');
    expect(rootEvidence.snippet).toContain('body:');
    expect(rootEvidence.snippet).toContain('Index of /');
    expect(rootEvidence.snippet).not.toContain('SUPER_SECRET');
    expect(rootEvidence.snippet).not.toMatch(/set-cookie\s*:/i);
    expect(rootEvidence.extra).toEqual({
      method: 'GET',
      status: 200,
      finalUrl: targetUrl,
      redirectChain: [],
      blockedDowngrade: null,
      cors: rootData.cors,
    });

    const cookie1 = findingById(result, 'website_audit:obs:cookie-1');
    const cookie1Data = cookie1.data as unknown as HttpCookieFactData;
    expect(cookie1.kind).toBe('http.cookie');
    expect(cookie1.title).toBe('Cookie "sid" attributes observed');
    expect(cookie1Data).toEqual({
      url: targetUrl,
      name: 'sid',
      secure: true,
      httpOnly: true,
      sameSite: 'lax',
      domain: 'example.com',
      path: '/',
      expires: '2037-10-21T07:28:00.000Z',
      maxAge: 3600,
    });
    expect(cookie1.evidence[0]!.kind).toBe('http');
    expect(cookie1.evidence[0]!.source).toBe(targetUrl);
    expect(cookie1.evidence[0]!.snippet).toBe(
      'set-cookie: sid=<redacted>; Secure; HttpOnly; SameSite=Lax; Domain=example.com; Path=/; Expires=2037-10-21T07:28:00.000Z; Max-Age=3600',
    );
    expect(cookie1.evidence[0]!.extra).toEqual({
      url: targetUrl,
      cookie: {
        name: 'sid',
        secure: true,
        httpOnly: true,
        sameSite: 'lax',
        domain: 'example.com',
        path: '/',
        expires: '2037-10-21T07:28:00.000Z',
        maxAge: 3600,
      },
    });

    const cookie2Data = findingById(result, 'website_audit:obs:cookie-2')
      .data as unknown as HttpCookieFactData;
    expect(cookie2Data).toEqual({
      url: targetUrl,
      name: 'prefs',
      secure: false,
      httpOnly: false,
      sameSite: 'none',
      domain: 'example.com',
      path: '/app',
      expires: null,
      maxAge: null,
    });
    const cookie3Data = findingById(result, 'website_audit:obs:cookie-3')
      .data as unknown as HttpCookieFactData;
    expect(cookie3Data).toEqual({
      url: targetUrl,
      name: 'plain',
      secure: false,
      httpOnly: false,
      sameSite: null,
      domain: null,
      path: '/',
      expires: null,
      maxAge: -1,
    });
    const cookie4 = findingById(result, 'website_audit:obs:cookie-4');
    expect((cookie4.data as unknown as HttpCookieFactData).sameSite).toBeNull();
    expect(cookie4.evidence[0]!.snippet).toBe('set-cookie: odd=<redacted>');

    const expectedProbes: Array<{
      id: string;
      path: string;
      status: number;
      contentType: string;
      indicator: keyof HttpProbeFactData['indicators'] | null;
    }> = [
      {
        id: 'website_audit:obs:probe-1',
        path: '/.git/HEAD',
        status: 200,
        contentType: 'text/plain',
        indicator: 'gitHead',
      },
      {
        id: 'website_audit:obs:probe-2',
        path: '/.env',
        status: 200,
        contentType: 'text/plain',
        indicator: 'envFile',
      },
      {
        id: 'website_audit:obs:probe-3',
        path: '/backup.zip',
        status: 200,
        contentType: 'application/zip',
        indicator: 'backupFile',
      },
      {
        id: 'website_audit:obs:probe-4',
        path: '/server-status',
        status: 200,
        contentType: 'text/html',
        indicator: 'serverStatus',
      },
      {
        id: 'website_audit:obs:probe-5',
        path: '/robots.txt',
        status: 200,
        contentType: 'text/plain',
        indicator: null,
      },
    ];
    for (let index = 0; index < expectedProbes.length; index += 1) {
      const expected = expectedProbes[index]!;
      const finding = findingById(result, expected.id);
      const data = finding.data as unknown as HttpProbeFactData;
      expect(finding.kind).toBe('http.probe');
      expect(finding.title).toBe(`Probe ${expected.path} returned ${expected.status}`);
      expect(data.path).toBe(expected.path);
      expect(data.url).toBe(`${server.origin}${expected.path}`);
      expect(data.status).toBe(expected.status);
      expect(data.contentType).toBe(expected.contentType);
      expect(Object.keys(data.indicators).sort()).toEqual([
        'backupFile',
        'envFile',
        'gitHead',
        'serverStatus',
      ]);
      for (const indicatorName of Object.keys(data.indicators) as Array<
        keyof HttpProbeFactData['indicators']
      >) {
        expect(data.indicators[indicatorName]).toBe(indicatorName === expected.indicator);
      }
      const evidence = finding.evidence[0]!;
      expect(evidence.kind).toBe('http');
      expect(evidence.source).toBe(`${server.origin}${expected.path}`);
      expect(evidence.snippet).toBe(`HTTP 200\ncontent-type: ${expected.contentType}`);
      expect(evidence.note).toBeDefined();
      expect(evidence.note!).toContain('body content is not recorded');
      if (expected.indicator !== null) {
        expect(evidence.note).toContain(
          `body matched ${expected.indicator} indicator pattern; body content not recorded`,
        );
      } else {
        expect(evidence.note).not.toContain('body matched');
      }
      expect(evidence.extra).toEqual({
        path: expected.path,
        status: expected.status,
        contentType: expected.contentType,
        indicators: data.indicators,
      });
    }

    for (const secret of [...SECRET_COOKIES, ...SECRET_BODIES]) {
      expect(serialized).not.toContain(secret);
    }
    expect(serialized).not.toContain('sid=SUPER');

    expect(result.data).toEqual({
      requestedUrl: targetUrl,
      finalUrl: targetUrl,
      method: 'GET',
      requestsMade: 6,
      maxRequests: 100,
      rateLimitPerSecond: 10,
      timeoutMs: 5000,
      scope: ['127.0.0.1'],
      probesPlanned: 5,
      probesAttempted: 5,
      probesSkipped: 0,
      truncated: false,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(result.summary).toContain('HTTP 200');
    expect(result.summary).toContain(targetUrl);
    expect(result.summary).toContain('4 cookie observation(s)');
    expect(result.summary).toContain('exposure probes attempted 5 of 5 (0 skipped)');
    expect(result.summary).toContain('10 observation(s) and 0 conclusion(s)');

    expect(server.requests).toHaveLength(6);
    expect(server.requests.map((request) => request.url)).toEqual([
      '/',
      '/.git/HEAD',
      '/.env',
      '/backup.zip',
      '/server-status',
      '/robots.txt',
    ]);
    for (const request of server.requests) {
      expect(request.method).toBe('GET');
      expect(request.headers['user-agent']).toBe(`Ward/${WARD_VERSION}`);
      expect(request.headers['connection']).toBe('close');
      expect(request.headers['authorization']).toBeUndefined();
      expect(request.headers['cookie']).toBeUndefined();
    }
    expect(server.requests[0]!.headers['origin']).toBe(PROBE_ORIGIN);
    for (const probeRequest of server.requests.slice(1)) {
      expect(probeRequest.headers['origin']).toBeUndefined();
    }
  });

  it('records wildcard CORS without credentials or reflection', async () => {
    const server = await httpFixture(richHandler);
    const targetUrl = `${server.origin}/wildcard`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      rules: 'none',
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const rootData = findingById(result, 'website_audit:obs:http-root')
      .data as unknown as HttpResponseFactData;
    expect(rootData.finalUrl).toBe(targetUrl);
    expect(rootData.cors).toEqual({
      allowOrigin: '*',
      allowCredentials: false,
      probeOrigin: PROBE_ORIGIN,
      reflected: false,
    });
    expect(rootData.headers['access-control-allow-origin']).toBe('*');
    expect(rootData.headers['access-control-allow-credentials']).toBeNull();
    expect(rootData.directoryListing).toBe(false);
  });

  it('parses bounded cookie attribute metadata and ignores invalid Expires and Max-Age values', async () => {
    const longPath = '/' + 'p'.repeat(260);
    const longDomain = `${'d'.repeat(260)}.example.com`;
    const server = await httpFixture((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html');
      res.setHeader('Set-Cookie', [
        `attrs=COOKIE_SECRET_A; Path=${longPath}; Domain=${longDomain}; Expires=not-a-date; Max-Age=999999999999999999999999`,
        'empty=COOKIE_SECRET_B; Path=; Domain=',
        'other=COOKIE_SECRET_C; Expires=Thu, 01 Jan 2032 00:00:00 GMT; Max-Age=0',
      ]);
      res.end('<html>ok</html>');
    });
    const targetUrl = `${server.origin}/`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 1,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    const cookie1 = findingById(result, 'website_audit:obs:cookie-1')
      .data as unknown as HttpCookieFactData;
    expect(cookie1.path).toHaveLength(200);
    expect(cookie1.path!.endsWith('...')).toBe(true);
    expect(cookie1.path!.startsWith('/' + 'p'.repeat(196))).toBe(true);
    expect(cookie1.domain).toHaveLength(253);
    expect(cookie1.domain!.endsWith('...')).toBe(true);
    expect(cookie1.expires).toBeNull();
    expect(cookie1.maxAge).toBeNull();

    const cookie2 = findingById(result, 'website_audit:obs:cookie-2')
      .data as unknown as HttpCookieFactData;
    expect(cookie2.path).toBeNull();
    expect(cookie2.domain).toBeNull();
    expect(cookie2.expires).toBeNull();
    expect(cookie2.maxAge).toBeNull();

    const cookie3 = findingById(result, 'website_audit:obs:cookie-3')
      .data as unknown as HttpCookieFactData;
    expect(cookie3.expires).toBe('2032-01-01T00:00:00.000Z');
    expect(cookie3.maxAge).toBe(0);

    const serialized = serializeResult(result);
    for (const secret of ['COOKIE_SECRET_A', 'COOKIE_SECRET_B', 'COOKIE_SECRET_C']) {
      expect(serialized).not.toContain(secret);
    }
    expect(serialized).not.toContain('not-a-date');
  });

  it('redacts sensitive assignments in cookie Path and Domain metadata', async () => {
    const server = await httpFixture((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html');
      res.setHeader('Set-Cookie', [
        'one=SECRET_COOKIE_A; Path=/token=SuperSecret12345; Domain=api_key=DomainSecret12345',
        'two=SECRET_COOKIE_B; Path=/reset?token=QuerySecret12345',
      ]);
      res.end('<html>ok</html>');
    });
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 1,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    const cookie1 = findingById(result, 'website_audit:obs:cookie-1')
      .data as unknown as HttpCookieFactData;
    expect(cookie1.path).toContain('token=');
    expect(cookie1.path).not.toContain('SuperSecret12345');
    expect(cookie1.domain).toContain('api_key=');
    expect(cookie1.domain).not.toContain('DomainSecret12345');
    const serialized = serializeResult(result);
    for (const secret of [
      'SuperSecret12345',
      'DomainSecret12345',
      'QuerySecret12345',
      'SECRET_COOKIE_A',
      'SECRET_COOKIE_B',
    ]) {
      expect(serialized).not.toContain(secret);
    }
  });

  it('bounds large response bodies to 16 KiB and reports body truncation', async () => {
    const server = await httpFixture((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/plain');
      res.end('A'.repeat(20000));
    });
    const targetUrl = `${server.origin}/`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 1,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const rootData = findingById(result, 'website_audit:obs:http-root')
      .data as unknown as HttpResponseFactData;
    expect(rootData.bodyBytesRead).toBe(16384);
    expect(rootData.bodyTruncated).toBe(true);
    expect(result.findings).toHaveLength(1);
    expect(result.data?.['truncated']).toBe(true);
    expect(result.data?.['probesSkipped']).toBe(5);
    expect(
      result.limitations.some((limitation) => limitation.includes('16384-byte capture limit')),
    ).toBe(true);
  });

  it('includes a bounded body excerpt in the root snippet only for directory listings', async () => {
    const listing = await httpFixture((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html');
      res.end(`Index of / ${'x'.repeat(400)}`);
    });
    const listingResult = await runAudit(`${listing.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 1,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const listingRoot = findingById(listingResult, 'website_audit:obs:http-root');
    const listingData = listingRoot.data as unknown as HttpResponseFactData;
    expect(listingData.directoryListing).toBe(true);
    const listingSnippet = listingRoot.evidence[0]!.snippet!;
    expect(listingSnippet.length).toBeLessThanOrEqual(1024);
    const bodyMarker = '\nbody: ';
    const bodyIndex = listingSnippet.indexOf(bodyMarker);
    expect(bodyIndex).toBeGreaterThanOrEqual(0);
    const bodyExcerpt = listingSnippet.slice(bodyIndex + bodyMarker.length);
    expect(bodyExcerpt.length).toBeLessThanOrEqual(200);
    expect(bodyExcerpt).toBe(`Index of / ${'x'.repeat(189)}`);

    const nonListing = await httpFixture((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html');
      res.end(`plain page without a listing marker ${'y'.repeat(400)}`);
    });
    const nonListingResult = await runAudit(`${nonListing.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 1,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const nonListingRoot = findingById(nonListingResult, 'website_audit:obs:http-root');
    const nonListingData = nonListingRoot.data as unknown as HttpResponseFactData;
    expect(nonListingData.directoryListing).toBe(false);
    expect(nonListingRoot.evidence[0]!.snippet).not.toContain(bodyMarker);
  });

  it('returns INVALID_ARGUMENT for an unknown rule selection', async () => {
    const server = await httpFixture(simpleOkHandler);
    const error = await expectWardError(
      runAudit(`${server.origin}/`, {
        scope: ['127.0.0.1'],
        rules: 'definitely-not-a-rule-or-pack',
        rateLimitPerSecond: 10,
      }),
    );
    expect(error.code).toBe('INVALID_ARGUMENT');
    expect(error.message).toContain('Unknown rule pack or rule');
    expect(error.hint).toBeDefined();
    expect(error.hint!.length).toBeGreaterThan(0);
  });
});

describe('scope enforcement and redirects', () => {
  it('matches exact hosts and wildcard subdomains only', () => {
    expect(hostInScope('www.example.com', ['*.example.com'])).toBe(true);
    expect(hostInScope('a.b.example.com', ['*.example.com'])).toBe(true);
    expect(hostInScope('WWW.Example.COM', ['*.example.COM'])).toBe(true);
    expect(hostInScope('example.com', ['*.example.com'])).toBe(false);
    expect(hostInScope('badexample.com', ['*.example.com'])).toBe(false);
    expect(hostInScope('example.com', ['example.com'])).toBe(true);
    expect(hostInScope('www.example.com', ['example.com'])).toBe(false);
    expect(hostInScope('127.0.0.1', ['127.0.0.1'])).toBe(true);
    expect(hostInScope('127.0.0.1', ['example.com', '*.example.com'])).toBe(false);
  });

  it('rejects an out-of-scope target before sending any request', async () => {
    const server = await httpFixture(simpleOkHandler);
    const error = await expectWardError(
      runAudit(`${server.origin}/`, {
        scope: ['example.com'],
        rules: 'none',
        rateLimitPerSecond: 10,
      }),
    );
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.message).toBe('Target host "127.0.0.1" is outside the declared scope');
    expect(error.hint).toContain('Allowed hosts: example.com');
    expect(error.hint).toContain('authorization allow-list');
    expect(error.details).toEqual({ host: '127.0.0.1', scope: ['example.com'] });
    expect(server.requests).toHaveLength(0);
  });

  it('does not follow a redirect to an out-of-scope host', async () => {
    const second = await httpFixture(simpleOkHandler);
    const first = await httpFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', `http://localhost:${second.port}/secret`);
        res.end();
        return;
      }
      res.statusCode = 404;
      res.setHeader('Content-Type', 'text/plain');
      res.end('not found');
    });
    const targetUrl = `${first.origin}/`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 10,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(second.requests).toHaveLength(0);
    expect(first.requests.some((request) => request.url === '/secret')).toBe(false);
    const rootData = findingById(result, 'website_audit:obs:http-root')
      .data as unknown as HttpResponseFactData;
    expect(rootData.status).toBe(302);
    expect(rootData.finalUrl).toBe(targetUrl);
    expect(rootData.redirectChain).toEqual([]);
    expect(result.data?.['truncated']).toBe(true);
    expect(
      result.limitations.some(
        (limitation) =>
          /blocked redirect/i.test(limitation) &&
          /outside the declared scope/i.test(limitation) &&
          limitation.includes('localhost'),
      ),
    ).toBe(true);
  });

  it('does not follow non-http(s) redirects', async () => {
    const server = await httpFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', 'ftp://127.0.0.1/file');
        res.end();
        return;
      }
      res.statusCode = 404;
      res.end();
    });
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const rootData = findingById(result, 'website_audit:obs:http-root')
      .data as unknown as HttpResponseFactData;
    expect(rootData.status).toBe(302);
    expect(result.data?.['truncated']).toBe(true);
    expect(
      result.limitations.some(
        (limitation) => /blocked redirect/i.test(limitation) && /not http\(s\)/i.test(limitation),
      ),
    ).toBe(true);
  });

  it('blocks an in-scope redirect whose Location carries credentials and redacts the output', async () => {
    const second = await httpFixture(simpleOkHandler);
    const first = await httpFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', `http://alice:secretpass@127.0.0.1:${second.port}/verdict`);
        res.end();
        return;
      }
      res.statusCode = 404;
      res.setHeader('Content-Type', 'text/plain');
      res.end('not found');
    });
    const targetUrl = `${first.origin}/`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 10,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    expect(second.requests).toHaveLength(0);
    expect(second.requests.some((request) => request.headers['authorization'] !== undefined)).toBe(
      false,
    );
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('secretpass');
    expect(serialized).not.toContain('alice');
    const root = findingById(result, 'website_audit:obs:http-root');
    const rootData = root.data as unknown as HttpResponseFactData;
    expect(rootData.status).toBe(302);
    expect(rootData.finalUrl).toBe(targetUrl);
    expect(rootData.redirectChain).toEqual([]);
    expect(root.evidence[0]!.source).toBe(targetUrl);
    expect(result.data?.['truncated']).toBe(true);
    const blocked = result.limitations.find(
      (limitation) => /blocked redirect/i.test(limitation) && /credentials/i.test(limitation),
    );
    expect(blocked).toBeDefined();
    expect(blocked).toContain(`${second.origin}/verdict`);
    expect(blocked).not.toContain('secretpass');
  });

  it('blocks a cross-scope redirect whose Location carries credentials and redacts the output', async () => {
    const second = await httpFixture(simpleOkHandler);
    const first = await httpFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', `http://alice:secretpass@localhost:${second.port}/verdict`);
        res.end();
        return;
      }
      res.statusCode = 404;
      res.setHeader('Content-Type', 'text/plain');
      res.end('not found');
    });
    const result = await runAudit(`${first.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 10,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    expect(second.requests).toHaveLength(0);
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('secretpass');
    expect(serialized).not.toContain('alice');
    expect(result.data?.['truncated']).toBe(true);
    const blocked = result.limitations.find(
      (limitation) => /blocked redirect/i.test(limitation) && /credentials/i.test(limitation),
    );
    expect(blocked).toBeDefined();
    expect(blocked).toContain(`http://localhost:${second.port}/verdict`);
  });

  it('blocks a non-http(s) redirect whose Location carries credentials and redacts the output', async () => {
    const server = await httpFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', 'ftp://ftpuser:ftppass@127.0.0.1/file');
        res.end();
        return;
      }
      res.statusCode = 404;
      res.end();
    });
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 10,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    expect(server.requests[0]!.url).toBe('/');
    expect(server.requests.some((request) => request.url === '/file')).toBe(false);
    for (const request of server.requests) {
      expect(request.headers['authorization']).toBeUndefined();
    }
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('ftpuser');
    expect(serialized).not.toContain('ftppass');
    expect(result.data?.['truncated']).toBe(true);
    const blocked = result.limitations.find(
      (limitation) => /blocked redirect/i.test(limitation) && /credentials/i.test(limitation),
    );
    expect(blocked).toBeDefined();
    expect(blocked).toContain('ftp://127.0.0.1/file');
  });

  it('rejects IPv6 literal targets and scopes fail-closed before any request', async () => {
    const server = await httpFixture(simpleOkHandler);
    const error = await expectWardError(
      runAudit(`http://[::1]:${server.port}/`, {
        scope: ['127.0.0.1'],
        rules: 'none',
        rateLimitPerSecond: 10,
      }),
    );
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.details).toEqual({ host: '[::1]', scope: ['127.0.0.1'] });
    expect(server.requests).toHaveLength(0);

    const scopeError = await expectWardError(
      runAudit(`${server.origin}/`, {
        scope: ['[::1]'],
        rules: 'none',
        rateLimitPerSecond: 10,
      }),
    );
    expect(scopeError.code).toBe('INVALID_ARGUMENT');
    expect(server.requests).toHaveLength(0);
  });

  it('follows in-scope redirects and records the redirect chain', async () => {
    const server = await httpFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', '/final');
        res.end();
        return;
      }
      if (req.url === '/final') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html');
        res.setHeader('X-Frame-Options', 'DENY');
        res.end('<html>final</html>');
        return;
      }
      res.statusCode = 404;
      res.end();
    });
    const targetUrl = `${server.origin}/`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      rules: 'none',
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const finalUrl = `${server.origin}/final`;
    const rootData = findingById(result, 'website_audit:obs:http-root')
      .data as unknown as HttpResponseFactData;
    expect(rootData.status).toBe(200);
    expect(rootData.finalUrl).toBe(finalUrl);
    expect(rootData.redirectChain).toEqual([{ url: targetUrl, status: 302, location: '/final' }]);
    expect(rootData.blockedDowngrade).toBeNull();
    expect(rootData.headers['x-frame-options']).toBe('DENY');
    expect(result.data?.['finalUrl']).toBe(finalUrl);
    expect(result.data?.['requestsMade']).toBe(7);
    expect(result.data?.['truncated']).toBe(false);
    expect(server.requests.slice(0, 2).map((request) => request.url)).toEqual(['/', '/final']);
  });

  it('uses the final redirect origin for exposure probes when the host stays in scope', async () => {
    const landing = await httpFixture(simpleOkHandler);
    const entry = await httpFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', `${landing.origin}/landing`);
        res.end();
        return;
      }
      res.statusCode = 404;
      res.end();
    });
    const targetUrl = `${entry.origin}/`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      rules: 'none',
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const finalUrl = `${landing.origin}/landing`;
    const rootData = findingById(result, 'website_audit:obs:http-root')
      .data as unknown as HttpResponseFactData;
    expect(rootData.finalUrl).toBe(finalUrl);
    expect(rootData.redirectChain).toEqual([
      { url: targetUrl, status: 302, location: `${landing.origin}/landing` },
    ]);
    expect(entry.requests.map((request) => request.url)).toEqual(['/']);
    expect(landing.requests.map((request) => request.url)).toEqual([
      '/landing',
      '/.git/HEAD',
      '/.env',
      '/backup.zip',
      '/server-status',
      '/robots.txt',
    ]);
    for (let index = 0; index < 5; index += 1) {
      const probe = findingById(result, `website_audit:obs:probe-${index + 1}`);
      const probeData = probe.data as unknown as HttpProbeFactData;
      expect(probeData.url.startsWith(`${landing.origin}/`)).toBe(true);
      expect(probe.evidence[0]!.source).toBe(probeData.url);
    }
    expect(result.data?.['requestsMade']).toBe(7);
    expect(result.data?.['probesAttempted']).toBe(5);
  });

  it('resolves probe origins to the final in-scope origin and falls back otherwise', () => {
    expect(
      resolveProbeOrigin(new URL('https://www.example.com:8443/path'), 'http://example.com', [
        '*.example.com',
      ]),
    ).toEqual({ origin: 'https://www.example.com:8443', usedFinalOrigin: true });
    expect(
      resolveProbeOrigin(new URL('http://example.com/'), 'http://example.com', ['example.com']),
    ).toEqual({ origin: 'http://example.com', usedFinalOrigin: true });
    expect(
      resolveProbeOrigin(new URL('http://other.test/'), 'http://example.com', ['example.com']),
    ).toEqual({ origin: 'http://example.com', usedFinalOrigin: false });
    expect(
      resolveProbeOrigin(new URL('ftp://example.com/'), 'http://example.com', ['example.com']),
    ).toEqual({ origin: 'http://example.com', usedFinalOrigin: false });
  });
});

describe('request caps, rate limiting and failures', () => {
  it('stops after maxRequests=1 and skips all probes', async () => {
    const server = await httpFixture(simpleOkHandler);
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 1,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(server.requests).toHaveLength(1);
    expect(result.findings.map((finding) => finding.id)).toEqual(['website_audit:obs:http-root']);
    expect(result.data?.['requestsMade']).toBe(1);
    expect(result.data?.['probesAttempted']).toBe(0);
    expect(result.data?.['probesSkipped']).toBe(5);
    expect(result.data?.['truncated']).toBe(true);
    expect(
      result.limitations.some(
        (limitation) =>
          limitation.includes('Request cap (maxRequests=1)') &&
          limitation.includes('remaining exposure probes were skipped'),
      ),
    ).toBe(true);
  });

  it('runs root plus the first probe only with maxRequests=2', async () => {
    const server = await httpFixture(simpleOkHandler);
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 2,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(server.requests).toHaveLength(2);
    expect(server.requests.map((request) => request.url)).toEqual(['/', '/.git/HEAD']);
    expect(result.findings.map((finding) => finding.id)).toEqual([
      'website_audit:obs:http-root',
      'website_audit:obs:probe-1',
    ]);
    expect(result.data?.['requestsMade']).toBe(2);
    expect(result.data?.['probesAttempted']).toBe(1);
    expect(result.data?.['probesSkipped']).toBe(4);
    expect(result.data?.['truncated']).toBe(true);
    expect(
      result.limitations.some((limitation) => limitation.includes('Request cap (maxRequests=2)')),
    ).toBe(true);
  });

  it('spaces request starts according to rateLimitPerSecond', async () => {
    const server = await httpFixture(simpleOkHandler);
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'none',
      maxRequests: 3,
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(server.requests).toHaveLength(3);
    expect(result.data?.['requestsMade']).toBe(3);
    expect(result.data?.['probesAttempted']).toBe(2);
    expect(result.data?.['probesSkipped']).toBe(3);
    const times = server.requests.map((request) => request.time);
    const firstGap = times[1]! - times[0]!;
    const secondGap = times[2]! - times[1]!;
    expect(firstGap).toBeGreaterThanOrEqual(80);
    expect(secondGap).toBeGreaterThanOrEqual(80);
  });

  it('fails with TOOL_EXECUTION_FAILED and a timeout hint when a request times out', async () => {
    const server = await httpFixture((req, res) => {
      if (req.url === '/slow') {
        res.setHeader('Content-Type', 'text/plain');
        const timer = setTimeout(() => {
          if (!res.writableEnded) res.end('slow');
        }, 400);
        res.on('close', () => clearTimeout(timer));
        return;
      }
      simpleOkHandler(req, res);
    });
    const targetUrl = `${server.origin}/slow`;
    const error = await expectWardError(
      runAudit(targetUrl, {
        scope: ['127.0.0.1'],
        rules: 'none',
        timeoutMs: 100,
        rateLimitPerSecond: 10,
      }),
    );
    expect(error.code).toBe('TOOL_EXECUTION_FAILED');
    expect(error.message).toContain(targetUrl);
    expect(error.message.toLowerCase()).toContain('timed out');
    expect(error.hint).toBeDefined();
    expect(error.hint!.toLowerCase()).toContain('timeout');
    expect(error.hint).toContain('timeoutMs');
    expect(error.details).toEqual({ url: targetUrl, cause: expect.any(String) });
  });

  it('fails with TOOL_EXECUTION_FAILED for a closed local port', async () => {
    const temp = await startHttpFixture(simpleOkHandler);
    const closedPort = temp.port;
    await temp.close();
    const targetUrl = `http://127.0.0.1:${closedPort}/`;
    const error = await expectWardError(
      runAudit(targetUrl, {
        scope: ['127.0.0.1'],
        rules: 'none',
        timeoutMs: 2000,
        rateLimitPerSecond: 10,
      }),
    );
    expect(error.code).toBe('TOOL_EXECUTION_FAILED');
    expect(error.message).toContain(targetUrl);
    expect(error.hint).toBeDefined();
    expect(error.hint!.length).toBeGreaterThan(0);
    expect(error.details).toEqual({ url: targetUrl, cause: expect.any(String) });
    expect(serverWasNeverReachable(error)).toBe(true);
  });

  it('rejects invalid URLs, non-http schemes and credential-bearing URLs', async () => {
    const server = await httpFixture(simpleOkHandler);
    const invalid = await expectWardError(
      runTool(
        {
          tool: 'website_audit',
          target: 'not a url',
          kind: 'website',
          args: { scope: ['example.com'], rules: 'none' },
        },
        { now: () => FIXED_NOW, version: WARD_VERSION },
      ),
    );
    expect(invalid.code).toBe('TARGET_REJECTED');
    expect(invalid.message).toContain('Invalid website URL');
    expect(invalid.details).toEqual({ target: 'not a url' });

    const scheme = await expectWardError(
      runTool(
        {
          tool: 'website_audit',
          target: 'ftp://127.0.0.1/',
          kind: 'website',
          args: { scope: ['127.0.0.1'], rules: 'none' },
        },
        { now: () => FIXED_NOW, version: WARD_VERSION },
      ),
    );
    expect(scheme.code).toBe('TARGET_REJECTED');
    expect(scheme.message).toContain('Unsupported URL scheme');
    expect(scheme.details).toEqual({ target: 'ftp://127.0.0.1/' });

    const credentialsUrl = `http://user:pass@127.0.0.1:${server.port}/`;
    const credentials = await expectWardError(
      runAudit(credentialsUrl, { scope: ['127.0.0.1'], rules: 'none' }),
    );
    expect(credentials.code).toBe('TARGET_REJECTED');
    expect(credentials.message).toContain('username or password');
    expect(credentials.hint).toContain('credentials');
    expect(credentials.details).toEqual({ target: credentialsUrl });
    expect(server.requests).toHaveLength(0);
  });

  it('requires the scope argument', async () => {
    const server = await httpFixture(simpleOkHandler);
    const error = await expectWardError(runAudit(`${server.origin}/`, { rules: 'none' }));
    expect(error.code).toBe('INVALID_ARGUMENT');
    expect(error.hint).toContain('ward tools');
    expect(server.requests).toHaveLength(0);
  });
});

function serverWasNeverReachable(error: WardError): boolean {
  const cause = error.details?.['cause'];
  return typeof cause === 'string' && /ECONNREFUSED|connect/i.test(cause);
}

describe('website_tls_audit TLS baseline', () => {
  it('records handshake, certificate and legacy protocol probes as observations', async () => {
    const server = await httpsFixture(simpleOkHandler);
    const targetUrl = `${server.origin}/`;
    const result = await runAudit(
      targetUrl,
      {
        scope: ['127.0.0.1'],
        rules: 'none',
        timeoutMs: 5000,
        rateLimitPerSecond: 10,
      },
      'website_tls_audit',
    );

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.timestamp).toBe(FIXED_NOW);
    expect(result.meta.tool).toBe('website_tls_audit');
    expect(result.meta.adapter).toBe('website');
    expect(result.meta.target).toEqual({ path: targetUrl, kind: 'website', adapter: 'website' });
    expect('sizeBytes' in result.meta.target).toBe(false);
    expect('sha256' in result.meta.target).toBe(false);
    expect(result.findings).toHaveLength(3);
    expect(result.findings.map((finding) => finding.id)).toEqual([
      'website_tls_audit:obs:handshake',
      'website_tls_audit:obs:legacy-tlsv1',
      'website_tls_audit:obs:legacy-tlsv1_1',
    ]);
    for (const finding of result.findings) {
      expect(finding.findingType).toBe('observation');
      expect(finding.meta.target).toEqual(result.meta.target);
      expect(finding.meta.tool).toBe('website_tls_audit');
      expect(finding.meta.adapter).toBe('website');
      expect(finding.meta.timestamp).toBe(FIXED_NOW);
    }

    const serialized = serializeResult(result);
    expect(serialized).not.toContain('"findingType":"conclusion"');
    const roundTrip = deserializeResult(serialized);
    expect(roundTrip).toEqual(result);
    expect(serializeResult(roundTrip)).toBe(serialized);

    const handshake = result.findings[0]!;
    const handshakeData = handshake.data as unknown as TlsHandshakeFactData;
    const source = `127.0.0.1:${server.port}`;
    expect(handshake.kind).toBe('tls.handshake');
    expect(handshake.title).toBe(
      `TLS handshake with ${source} negotiated ${handshakeData.protocol}`,
    );
    expect(handshakeData.host).toBe('127.0.0.1');
    expect(handshakeData.port).toBe(server.port);
    expect(handshakeData.protocol).toMatch(/^TLSv1\.[23]$/);
    expect(typeof handshakeData.cipher).toBe('string');
    expect(handshakeData.cipher!.length).toBeGreaterThan(0);
    expect(handshakeData.authorized).toBe(false);
    expect(typeof handshakeData.authorizationError).toBe('string');
    expect(handshakeData.authorizationError!.length).toBeGreaterThan(0);
    expect(handshakeData.hostnameValid).toBe(true);
    expect(handshakeData.hostnameError).toBeNull();

    const cert = handshakeData.certificate;
    expect(cert).not.toBeNull();
    expect(cert!.subject).toContain('CN=localhost');
    expect(cert!.issuer).toContain('CN=localhost');
    expect(Array.isArray(cert!.san)).toBe(true);
    expect(cert!.san.length).toBeGreaterThan(0);
    expect(cert!.san.join(', ')).toContain('127.0.0.1');
    expect(cert!.san.join(', ')).toContain('localhost');
    expect(cert!.validFrom).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(cert!.validTo).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(Date.parse(cert!.validFrom)).toBeLessThanOrEqual(Date.parse(FIXED_NOW));
    expect(Date.parse(cert!.validTo)).toBeGreaterThanOrEqual(Date.parse(FIXED_NOW));
    expect(cert!.fingerprintSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(cert!.signatureAlgorithm).toBe('sha256WithRSAEncryption');
    expect(cert!.publicKeyType).toBe('rsa');
    expect(cert!.publicKeyBits).toBe(2048);
    expect(cert!.namedCurve).toBeNull();
    expect(cert!.selfSigned).toBe(true);
    expect(cert!.chainLength).toBe(1);

    const handshakeEvidence = handshake.evidence[0]!;
    expect(handshakeEvidence.kind).toBe('tls');
    expect(handshakeEvidence.source).toBe(source);
    expect(handshakeEvidence.snippet).toBeDefined();
    expect(handshakeEvidence.snippet!.length).toBeLessThanOrEqual(1024);
    expect(handshakeEvidence.snippet).toContain(`TLS ${handshakeData.protocol}`);
    expect(handshakeEvidence.snippet).toContain(`cipher ${handshakeData.cipher}`);
    expect(handshakeEvidence.snippet).toContain('subject=CN=localhost');
    expect(handshakeEvidence.snippet).toContain('authorized=false');
    expect(handshakeEvidence.snippet).toContain('hostnameValid=true');
    expect(handshakeEvidence.extra).toMatchObject({
      protocol: handshakeData.protocol,
      cipher: handshakeData.cipher,
      authorized: false,
      hostnameValid: true,
      hostnameError: null,
      certificate: cert,
    });

    const expectedLegacy = [
      { id: 'website_tls_audit:obs:legacy-tlsv1', protocol: 'TLSv1' },
      { id: 'website_tls_audit:obs:legacy-tlsv1_1', protocol: 'TLSv1.1' },
    ] as const;
    for (const expected of expectedLegacy) {
      const finding = findingById(result, expected.id);
      const data = finding.data as unknown as TlsProtocolProbeFactData;
      expect(finding.kind).toBe('tls.protocol-probe');
      expect(data.host).toBe('127.0.0.1');
      expect(data.port).toBe(server.port);
      expect(data.protocol).toBe(expected.protocol);
      expect(typeof data.supported).toBe('boolean');
      if (data.supported) {
        expect(data.error).toBeNull();
      } else {
        expect(typeof data.error).toBe('string');
        expect(data.error!.length).toBeGreaterThan(0);
      }
      expect(finding.title).toBe(
        `Legacy protocol probe ${expected.protocol} on ${source}: ${
          data.supported ? 'supported' : 'not supported'
        }`,
      );
      const evidence = finding.evidence[0]!;
      expect(evidence.kind).toBe('tls');
      expect(evidence.source).toBe(source);
      expect(evidence.snippet).toBeDefined();
      expect(evidence.snippet!.length).toBeLessThanOrEqual(1024);
      expect(evidence.extra).toEqual({
        protocol: expected.protocol,
        supported: data.supported,
        error: data.error,
      });
    }

    const legacyData = expectedLegacy.map(
      (expected) => findingById(result, expected.id).data as unknown as TlsProtocolProbeFactData,
    );
    expect(result.data).toEqual({
      host: '127.0.0.1',
      port: server.port,
      protocol: handshakeData.protocol,
      cipher: handshakeData.cipher,
      authorized: false,
      hostnameValid: true,
      legacyProbes: legacyData.map((probe) => ({
        protocol: probe.protocol,
        supported: probe.supported,
      })),
      requestsMade: 3,
      rateLimitPerSecond: 10,
      timeoutMs: 5000,
      scope: ['127.0.0.1'],
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(result.summary).toContain(source);
    expect(result.summary).toContain(String(handshakeData.protocol));
    expect(result.summary).toContain(String(handshakeData.cipher));
    expect(result.summary).toContain('trusted=false');
    expect(result.summary).toContain('hostnameValid=true');
    expect(result.summary).toContain('3 observation(s) and 0 conclusion(s)');
    expect(server.requests).toHaveLength(0);
    expect(serialized).not.toContain('BEGIN CERTIFICATE');
    expect(serialized).not.toContain('BEGIN PRIVATE KEY');
  });

  it('records certificate chain length and issuer metadata without certificate body content', async () => {
    const server = await httpsFixture(simpleOkHandler, {
      cert: TEST_TLS_CHAIN_CERT_PEM,
      key: TEST_TLS_CHAIN_LEAF_KEY_PEM,
    });
    const result = await runAudit(
      `${server.origin}/`,
      {
        scope: ['127.0.0.1'],
        rules: 'none',
        timeoutMs: 5000,
        rateLimitPerSecond: 10,
      },
      'website_tls_audit',
    );
    expect(validateToolRunResult(result)).toEqual(result);
    const handshake = findingById(result, 'website_tls_audit:obs:handshake');
    const handshakeData = handshake.data as unknown as TlsHandshakeFactData;
    const cert = handshakeData.certificate;
    expect(cert).not.toBeNull();
    expect(cert!.subject).toContain('CN=localhost');
    expect(cert!.issuer).toContain('CN=Ward Test Intermediate CA');
    expect(cert!.signatureAlgorithm).toBe('sha256WithRSAEncryption');
    expect(cert!.publicKeyType).toBe('rsa');
    expect(cert!.publicKeyBits).toBe(2048);
    expect(cert!.namedCurve).toBeNull();
    expect(cert!.selfSigned).toBe(false);
    expect(cert!.chainLength).toBe(3);
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('BEGIN CERTIFICATE');
    expect(serialized).not.toContain('BEGIN PRIVATE KEY');
    expect(serialized).not.toContain('Ward Test Root CA');
    expect(
      result.limitations.some((limitation) => /chain inspection stopped/i.test(limitation)),
    ).toBe(false);
  });

  it('records EC public key type, bit size and named curve metadata', async () => {
    const server = await httpsFixture(simpleOkHandler, {
      cert: TEST_TLS_EC_CERT_PEM,
      key: TEST_TLS_EC_KEY_PEM,
    });
    const result = await runAudit(
      `${server.origin}/`,
      {
        scope: ['127.0.0.1'],
        rules: 'none',
        timeoutMs: 5000,
        rateLimitPerSecond: 10,
      },
      'website_tls_audit',
    );
    expect(validateToolRunResult(result)).toEqual(result);
    const handshakeData = findingById(result, 'website_tls_audit:obs:handshake')
      .data as unknown as TlsHandshakeFactData;
    const cert = handshakeData.certificate;
    expect(cert).not.toBeNull();
    expect(cert!.signatureAlgorithm).toBe('ecdsa-with-SHA256');
    expect(cert!.publicKeyType).toBe('ec');
    expect(cert!.publicKeyBits).toBe(256);
    expect(cert!.namedCurve).toBe('prime256v1');
    expect(cert!.selfSigned).toBe(true);
    expect(cert!.chainLength).toBe(1);
  });

  it('rejects http targets with an actionable https hint without connecting', async () => {
    const server = await httpsFixture(simpleOkHandler);
    const error = await expectWardError(
      runAudit(
        `http://127.0.0.1:${server.port}/`,
        { scope: ['127.0.0.1'], rules: 'none', rateLimitPerSecond: 10 },
        'website_tls_audit',
      ),
    );
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.hint).toBe(
      'Pass an https:// URL to website_tls_audit (use website_audit for plain HTTP checks).',
    );
    expect(server.connectionCount()).toBe(0);
  });

  it('rejects an out-of-scope TLS target before opening a socket', async () => {
    const server = await httpsFixture(simpleOkHandler);
    const error = await expectWardError(
      runAudit(
        `${server.origin}/`,
        { scope: ['example.com'], rules: 'none', rateLimitPerSecond: 10 },
        'website_tls_audit',
      ),
    );
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.message).toBe('Target host "127.0.0.1" is outside the declared scope');
    expect(error.hint).toContain('Allowed hosts: example.com');
    expect(error.details).toEqual({ host: '127.0.0.1', scope: ['example.com'] });
    expect(server.connectionCount()).toBe(0);
  });

  it('fails with TOOL_EXECUTION_FAILED when the target is a plain HTTP port', async () => {
    const httpServer = await httpFixture(simpleOkHandler);
    const error = await expectWardError(
      runAudit(
        `https://127.0.0.1:${httpServer.port}/`,
        { scope: ['127.0.0.1'], rules: 'none', timeoutMs: 800, rateLimitPerSecond: 10 },
        'website_tls_audit',
      ),
    );
    expect(error.code).toBe('TOOL_EXECUTION_FAILED');
    expect(error.message).toContain(`TLS handshake with "127.0.0.1:${httpServer.port}" failed:`);
    expect(error.hint).toBeDefined();
    expect(error.hint!.toLowerCase()).toContain('tls');
    expect(error.details).toEqual({
      host: '127.0.0.1',
      port: httpServer.port,
      cause: expect.any(String),
    });
  });
});

describe('website_tls_audit certificate output bounds', () => {
  it('bounds formatted DNs and SAN entries and reports truncation', () => {
    const longDn = formatDn({ CN: 'a'.repeat(600) });
    expect(longDn.length).toBe(MAX_DN_LENGTH);
    expect(longDn.endsWith('...')).toBe(true);
    expect(formatDn({ CN: 'localhost' })).toBe('CN=localhost');

    const manySan = Array.from(
      { length: MAX_SAN_ENTRIES + 16 },
      (_value, index) => `DNS:host${index}.example.com`,
    ).join(', ');
    const manySummary = parseSubjectAltNames(manySan);
    expect(manySummary.truncated).toBe(true);
    expect(manySummary.entries).toHaveLength(MAX_SAN_ENTRIES);

    const longEntry = parseSubjectAltNames(`DNS:${'b'.repeat(400)}`);
    expect(longEntry.truncated).toBe(true);
    expect(longEntry.entries).toHaveLength(1);
    expect(longEntry.entries[0]!.length).toBe(MAX_SAN_ENTRY_LENGTH);
    expect(longEntry.entries[0]!.endsWith('...')).toBe(true);

    const normal = parseSubjectAltNames('IP Address:127.0.0.1, DNS:localhost');
    expect(normal.truncated).toBe(false);
    expect(normal.entries).toEqual(['IP Address:127.0.0.1', 'DNS:localhost']);
  });
});

describe('website adapter catalog and descriptors', () => {
  it('registers both tools under the website adapter with url-kind metadata', () => {
    const tools = listTools().filter((record) => record.adapterId === 'website');
    expect(tools.map((record) => record.tool.name).sort()).toEqual([
      'website_audit',
      'website_tls_audit',
    ]);
    for (const record of tools) {
      expect(record.tool.readOnly).toBe(true);
      expect(record.tool.description.length).toBeGreaterThan(0);
      expect(record.tool.returns.length).toBeGreaterThan(0);
      expect(record.tool.limitations.length).toBeGreaterThan(0);
      for (const limitation of record.tool.limitations) {
        expect(limitation.trim().length).toBeGreaterThan(0);
      }
      expect(checkSchemaCompiles(record.tool.inputSchema)).toBeNull();
      expect(record.tool.inputSchema['required']).toEqual(['scope']);
      expect(record.tool.inputSchema['additionalProperties']).toBe(false);
      expect(record.targetKinds.map((kind) => kind.id)).toEqual(['website']);
      expect(record.targetKinds[0]!.source).toBe('url');
    }

    const selected = listTools(undefined, 'website');
    expect(selected.map((record) => record.tool.name).sort()).toEqual([
      'website_audit',
      'website_tls_audit',
    ]);

    const targets = listTargets();
    const websiteTarget = targets.find((entry) => entry.kind.id === 'website');
    expect(websiteTarget).toBeDefined();
    expect(websiteTarget?.kind.source).toBe('url');
    expect(websiteTarget?.kind.label).toBe('Website (URL)');
    expect(websiteTarget?.adapterId).toBe('website');
    expect(websiteTarget?.adapterName).toBe('Website security baseline');
    expect(websiteTarget?.tools).toEqual(['website_audit', 'website_tls_audit']);
  });

  it('exposes adapter metadata, detection and target validation', async () => {
    expect(websiteAdapter.id).toBe('website');
    expect(websiteAdapter.name).toBe('Website security baseline');
    expect(websiteAdapter.externalTools).toEqual([]);
    expect(websiteAdapter.targetKinds).toEqual([
      {
        id: 'website',
        label: 'Website (URL)',
        description:
          'Authorized HTTP(S) website URL locator (http:// or https://); URL targets do not use local file paths.',
        source: 'url',
      },
    ]);
    expect(
      await websiteAdapter.detect?.({ raw: 'https://example.com/', path: 'https://example.com/' }),
    ).toBeGreaterThan(0);
    expect(
      await websiteAdapter.detect?.({ raw: 'http://example.com', path: 'http://example.com' }),
    ).toBeGreaterThan(0);
    expect(await websiteAdapter.detect?.({ raw: 'example.com', path: 'example.com' })).toBe(0);

    expect(
      websiteAdapter.validateTarget({
        path: 'https://example.com/path?x=1',
        kind: 'website',
        raw: 'https://example.com/path?x=1',
      }),
    ).toEqual({ ok: true });
    expect(
      websiteAdapter.validateTarget({
        path: 'http://127.0.0.1:8080/',
        kind: 'website',
        raw: 'http://127.0.0.1:8080/',
      }),
    ).toEqual({ ok: true });

    for (const bad of [
      'not a url',
      'ftp://example.com/',
      'https://user:secret@example.com/',
      'https://',
    ]) {
      const validation = await websiteAdapter.validateTarget({
        path: bad,
        kind: 'website',
        raw: bad,
      });
      expect(validation.ok).toBe(false);
      if (!validation.ok) {
        expect(validation.error).toBeInstanceOf(WardError);
        expect(validation.error.code).toBe('TARGET_REJECTED');
        expect(validation.error.details).toEqual({ target: bad });
      }
    }
  });
});
