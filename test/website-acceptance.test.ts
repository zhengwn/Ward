import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import Ajv2020 from 'ajv/dist/2020.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  WARD_VERSION,
  canonicalJson,
  deserializeResult,
  listTools,
  runTool,
  serializeResult,
  validateToolRunResult,
} from '../src/core/index.js';
import type {
  ErrorPayload,
  Evidence,
  Finding,
  JsonObject,
  JsonValue,
  ToolRunResult,
} from '../src/core/index.js';
import { WardError } from '../src/core/errors.js';
import { BUILTIN_RULE_COUNT } from './fixtures/builtin-rules.js';
import { TEST_TLS_CERT_PEM, TEST_TLS_KEY_PEM } from './fixtures/tls.js';
import { startHttpFixture, startHttpsFixture } from './website-fixtures.js';
import type { FixtureHandler, FixtureServer, TlsFixtureServer } from './website-fixtures.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const PROBE_ORIGIN = 'https://ward-probe.invalid';
const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));
const distMcp = fileURLToPath(new URL('../dist/mcp/server.js', import.meta.url));

const SCHEMA = JSON.parse(
  readFileSync(new URL('../schema/ward-result.schema.json', import.meta.url), 'utf8'),
) as object;
const ajv = new Ajv2020({ allErrors: true, strict: true });
const validateSchema = ajv.compile(SCHEMA);

function expectSchemaValid(value: unknown): void {
  const ok = validateSchema(value);
  if (!ok) {
    throw new Error('Schema rejected value: ' + JSON.stringify(validateSchema.errors));
  }
  expect(ok).toBe(true);
}

const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
const VERIFICATION_STATUSES = new Set(['unverified', 'verified', 'refuted']);
const CWE_PATTERN = /^CWE-[1-9][0-9]*$/;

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

async function httpsFixture(handler: FixtureHandler): Promise<TlsFixtureServer> {
  const server = await startHttpsFixture(
    { cert: TEST_TLS_CERT_PEM, key: TEST_TLS_KEY_PEM },
    handler,
  );
  closers.push(server);
  return server;
}

function simpleOkHandler(_req: IncomingMessage, res: ServerResponse): void {
  res.statusCode = 200;
  res.setHeader('Content-Type', 'text/plain');
  res.end('ok');
}

/**
 * Weak configuration: missing security headers, no CSP, an insecure cookie,
 * version-disclosing server headers and exposed .git/.env probes.
 */
function weakHandler(req: IncomingMessage, res: ServerResponse): void {
  const path = req.url ?? '/';
  if (path === '/') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Server', 'WardWeakFixture/1.0');
    res.setHeader('X-Powered-By', 'WeakLang');
    res.setHeader('Set-Cookie', 'sessionid=WEAK_SECRET_COOKIE; Path=/');
    res.end('<html><body>weak baseline</body></html>');
    return;
  }
  if (path === '/.git/HEAD') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/plain');
    res.end('ref: refs/heads/main\n');
    return;
  }
  if (path === '/.env') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/plain');
    res.end('DB_PASSWORD=weak\n');
    return;
  }
  res.statusCode = 404;
  res.setHeader('Content-Type', 'text/plain');
  res.end('not found');
}

/**
 * Hardened HTTP response: all baseline security headers, a Secure + HttpOnly +
 * SameSite=Strict cookie, no CORS headers, no version-disclosing headers and no
 * exposed probe indicators. Only the HTTP-to-HTTPS redirect rule should fire on
 * this plain-HTTP target.
 */
function hardenedHandler(req: IncomingMessage, res: ServerResponse): void {
  const path = req.url ?? '/';
  if (path === '/') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'geolocation=()');
    res.setHeader('Set-Cookie', 'sid=HARDENED_SECRET; Path=/; Secure; HttpOnly; SameSite=Strict');
    res.end('<html><body>hardened</body></html>');
    return;
  }
  res.statusCode = 404;
  res.setHeader('Content-Type', 'text/plain');
  res.end('not found');
}

const WEAK_EXPECTED_RULE_IDS = [
  'web.cookie.missing-httponly',
  'web.cookie.missing-secure',
  'web.cookie.samesite-missing',
  'web.exposure.env-file',
  'web.exposure.git-head',
  'web.headers.missing-csp',
  'web.headers.missing-frame-protection',
  'web.headers.missing-nosniff',
  'web.headers.missing-permissions-policy',
  'web.headers.missing-referrer-policy',
  'web.headers.version-disclosure',
  'web.transport.https-redirect-missing',
].sort();

function runAudit(
  target: string,
  args: JsonObject,
  tool = 'website_audit',
): Promise<ToolRunResult> {
  return runTool({ tool, target, args }, { now: () => FIXED_NOW, version: WARD_VERSION });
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

function observations(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'observation');
}

function conclusions(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'conclusion');
}

function conclusionRuleIds(result: ToolRunResult): string[] {
  return conclusions(result)
    .map((finding) => finding.rule?.id)
    .filter((id): id is string => typeof id === 'string');
}

function expectSingleLineJson(text: string): JsonValue {
  expect(text.endsWith('\n')).toBe(true);
  expect(text.slice(0, -1)).not.toContain('\n');
  const parsed = JSON.parse(text) as JsonValue;
  expect(text).toBe(canonicalJson(parsed) + '\n');
  return parsed;
}

function assertRuleConclusionShape(
  finding: Finding,
  toolName: 'website_audit' | 'website_tls_audit',
  observationById: Map<string, Finding>,
  expectedEvidenceKind: 'http' | 'tls',
): void {
  expect(finding.findingType).toBe('conclusion');
  expect(finding.id.startsWith(`${toolName}:rule:`)).toBe(true);
  const rule = finding.rule;
  expect(rule).toBeDefined();
  expect(rule?.pack).toBe('website');
  expect(rule?.version).toBe('1.1.0');
  expect(typeof rule?.id).toBe('string');
  expect(finding.id).toBe(`${toolName}:rule:${rule?.id ?? ''}`);
  expect(Array.isArray(finding.cwe)).toBe(true);
  expect(finding.cwe!.length).toBeGreaterThan(0);
  for (const cwe of finding.cwe!) expect(cwe).toMatch(CWE_PATTERN);
  expect(SEVERITIES.has(finding.severity ?? '')).toBe(true);
  expect(typeof finding.confidence).toBe('number');
  expect(finding.confidence!).toBeGreaterThanOrEqual(0);
  expect(finding.confidence!).toBeLessThanOrEqual(1);
  expect(finding.verification).toBeDefined();
  expect(VERIFICATION_STATUSES.has(finding.verification?.status ?? '')).toBe(true);
  expect(typeof finding.verification?.method).toBe('string');
  expect((finding.verification?.method ?? '').trim().length).toBeGreaterThan(0);

  const references = finding.references ?? [];
  expect(references.length).toBeGreaterThan(0);
  for (const reference of references) {
    const backing = observationById.get(reference);
    expect(backing).toBeDefined();
    expect(backing?.findingType).toBe('observation');
  }
  const backing = observationById.get(references[0]!);
  expect(backing).toBeDefined();
  expect(finding.references).toEqual([backing!.id]);

  expect(finding.evidence.length).toBeGreaterThan(0);
  for (const evidence of finding.evidence) {
    expect(evidence.kind).toBe(expectedEvidenceKind);
    expect(typeof evidence.source).toBe('string');
    expect(evidence.source.length).toBeGreaterThan(0);
    expect(typeof evidence.snippet).toBe('string');
    expect(evidence.snippet!.length).toBeGreaterThan(0);
    expect(evidence.snippet!.length).toBeLessThanOrEqual(1024);
    expect(typeof evidence.note).toBe('string');
    expect((evidence.note ?? '').length).toBeGreaterThan(0);
    expect(evidence.offset).toBeUndefined();
    expect(evidence.length).toBeUndefined();
    expect(evidence.location).toBeUndefined();
    expect(typeof evidence.extra).toBe('object');
    expect(evidence.extra).not.toBeNull();
  }
  // Rule conclusions copy evidence from their backing observation.
  expect(finding.evidence).toEqual(backing!.evidence);

  expect(finding.limitations.length).toBeGreaterThan(0);
  for (const limitation of finding.limitations) {
    expect(limitation.trim().length).toBeGreaterThan(0);
  }
  expect(finding.remediation).toBeDefined();
  expect((finding.remediation?.summary ?? '').trim().length).toBeGreaterThan(0);
  expect(Array.isArray(finding.remediation?.steps)).toBe(true);
  expect(finding.remediation!.steps!.length).toBeGreaterThan(0);
  for (const step of finding.remediation!.steps!) expect(step.trim().length).toBeGreaterThan(0);
  expect(Array.isArray(finding.remediation?.links)).toBe(true);
  expect(finding.remediation!.links!.length).toBeGreaterThan(0);
  for (const link of finding.remediation!.links!) expect(link).toMatch(/^https:\/\//);
}

function assertObservationOrder(result: ToolRunResult): void {
  const firstConclusion = result.findings.findIndex(
    (finding) => finding.findingType === 'conclusion',
  );
  expect(firstConclusion).toBeGreaterThan(0);
  for (let index = 0; index < firstConclusion; index += 1) {
    expect(result.findings[index]!.findingType).toBe('observation');
  }
  for (let index = firstConclusion; index < result.findings.length; index += 1) {
    expect(result.findings[index]!.findingType).toBe('conclusion');
  }
}

function expectHttpRootEvidenceShape(evidence: Evidence, expectedUrl: string): void {
  expect(evidence.kind).toBe('http');
  expect(evidence.source).toBe(expectedUrl);
  expect(evidence.extra).toMatchObject({
    method: 'GET',
    status: 200,
    finalUrl: expectedUrl,
    redirectChain: [],
    cors: {
      allowOrigin: null,
      allowCredentials: false,
      probeOrigin: PROBE_ORIGIN,
      reflected: false,
    },
  });
  expect(Array.isArray((evidence.extra as JsonObject)['redirectChain'])).toBe(true);
  expect(typeof evidence.snippet).toBe('string');
  expect(evidence.snippet!).toMatch(/^HTTP\/1\.1 200/);
}

interface CliOutcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(args: string[], extraEnv: Record<string, string> = {}): Promise<CliOutcome> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [distCli, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, ...extraEnv },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

describe('phase 2 option A acceptance: default rules end to end', () => {
  it('website_audit emits observations and rule conclusions with verifiable evidence', async () => {
    const server = await httpFixture(weakHandler);
    const targetUrl = `${server.origin}/`;
    const result = await runAudit(targetUrl, {
      scope: ['127.0.0.1'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.tool).toBe('website_audit');
    expect(result.meta.adapter).toBe('website');
    expect(result.meta.timestamp).toBe(FIXED_NOW);
    expect(result.meta.target).toEqual({ path: targetUrl, kind: 'website', adapter: 'website' });

    const observationFindings = observations(result);
    const conclusionFindings = conclusions(result);
    expect(observationFindings.length).toBe(7);
    expect(conclusionFindings.length).toBe(WEAK_EXPECTED_RULE_IDS.length);
    assertObservationOrder(result);

    expect(conclusionRuleIds(result).sort()).toEqual(WEAK_EXPECTED_RULE_IDS);

    const observationById = new Map(
      observationFindings.map((finding) => [finding.id, finding] as const),
    );
    for (const conclusion of conclusionFindings) {
      assertRuleConclusionShape(conclusion, 'website_audit', observationById, 'http');
      const backingId = conclusion.references![0]!;
      const backing = observationById.get(backingId)!;
      if (backingId === 'website_audit:obs:http-root') {
        expect(backing.kind).toBe('http.response');
        expectHttpRootEvidenceShape(conclusion.evidence[0]!, targetUrl);
      } else if (backingId === 'website_audit:obs:cookie-1') {
        expect(backing.kind).toBe('http.cookie');
        expect(conclusion.evidence[0]!.extra).toEqual({
          url: targetUrl,
          cookie: {
            name: 'sessionid',
            secure: false,
            httpOnly: false,
            sameSite: null,
            domain: null,
            path: '/',
            expires: null,
            maxAge: null,
          },
        });
      } else if (backingId === 'website_audit:obs:probe-1') {
        expect(backing.kind).toBe('http.probe');
        expect(conclusion.evidence[0]!.extra).toEqual({
          path: '/.git/HEAD',
          status: 200,
          contentType: 'text/plain',
          indicators: { gitHead: true, envFile: false, backupFile: false, serverStatus: false },
        });
      } else if (backingId === 'website_audit:obs:probe-2') {
        expect(backing.kind).toBe('http.probe');
        expect(conclusion.evidence[0]!.extra).toEqual({
          path: '/.env',
          status: 200,
          contentType: 'text/plain',
          indicators: { gitHead: false, envFile: true, backupFile: false, serverStatus: false },
        });
      } else {
        throw new Error(`Unexpected backing observation for ${conclusion.id}: ${backingId}`);
      }
      expect(conclusion.summary).toBeDefined();
      expect(conclusion.tags).toBeDefined();
    }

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
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: conclusionFindings.length,
    });
    expect(result.summary).toContain('7 observation(s) and 12 conclusion(s)');
  });

  it('website_tls_audit emits TLS observations and rule conclusions with tls evidence', async () => {
    const server = await httpsFixture(simpleOkHandler);
    const targetUrl = `${server.origin}/`;
    const result = await runAudit(
      targetUrl,
      { scope: ['127.0.0.1'], timeoutMs: 5000, rateLimitPerSecond: 10 },
      'website_tls_audit',
    );

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.tool).toBe('website_tls_audit');
    expect(result.meta.adapter).toBe('website');
    expect(result.meta.timestamp).toBe(FIXED_NOW);

    const observationFindings = observations(result);
    const conclusionFindings = conclusions(result);
    expect(observationFindings.map((finding) => finding.id)).toEqual([
      'website_tls_audit:obs:handshake',
      'website_tls_audit:obs:legacy-tlsv1',
      'website_tls_audit:obs:legacy-tlsv1_1',
    ]);
    expect(conclusionFindings.map((finding) => finding.id)).toEqual([
      'website_tls_audit:rule:tls.certificate.untrusted',
    ]);
    assertObservationOrder(result);

    const observationById = new Map(
      observationFindings.map((finding) => [finding.id, finding] as const),
    );
    const source = `127.0.0.1:${server.port}`;
    for (const conclusion of conclusionFindings) {
      assertRuleConclusionShape(conclusion, 'website_tls_audit', observationById, 'tls');
      const evidence = conclusion.evidence[0]!;
      expect(evidence.source).toBe(source);
      expect(evidence.snippet).toContain('TLS ');
      expect(evidence.extra).toMatchObject({
        authorized: false,
        hostnameValid: true,
        hostnameError: null,
      });
      const extra = evidence.extra as JsonObject;
      expect(typeof extra['protocol']).toBe('string');
      expect(typeof extra['cipher']).toBe('string');
      expect(typeof extra['authorizationError']).toBe('string');
      const certificate = extra['certificate'] as JsonObject;
      expect(typeof certificate['subject']).toBe('string');
      expect(typeof certificate['issuer']).toBe('string');
      expect(Array.isArray(certificate['san'])).toBe(true);
      expect(typeof certificate['validFrom']).toBe('string');
      expect(typeof certificate['validTo']).toBe('string');
      expect(certificate['fingerprintSha256']).toMatch(/^[0-9a-f]{64}$/);
      expect(certificate['signatureAlgorithm']).toBe('sha256WithRSAEncryption');
      expect(certificate['publicKeyType']).toBe('rsa');
      expect(certificate['publicKeyBits']).toBe(2048);
      expect(certificate['namedCurve']).toBeNull();
      expect(certificate['selfSigned']).toBe(true);
      expect(certificate['chainLength']).toBe(1);
      expect(conclusion.cwe).toEqual(['CWE-295']);
      expect(conclusion.severity).toBe('high');
    }

    expect(result.data).toMatchObject({
      host: '127.0.0.1',
      port: server.port,
      authorized: false,
      hostnameValid: true,
      requestsMade: 3,
      rateLimitPerSecond: 10,
      timeoutMs: 5000,
      scope: ['127.0.0.1'],
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 1,
    });
    expect(result.summary).toContain('3 observation(s) and 1 conclusion(s)');
  });
});

describe('phase 2 option A acceptance: weak vs hardened fixtures', () => {
  it('a weak configuration produces the expected rule conclusions', async () => {
    const server = await httpFixture(weakHandler);
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    expect(conclusionRuleIds(result).sort()).toEqual(WEAK_EXPECTED_RULE_IDS);
    const ids = new Set(conclusionRuleIds(result));
    for (const expected of [
      'web.headers.missing-csp',
      'web.headers.missing-nosniff',
      'web.headers.missing-frame-protection',
      'web.headers.missing-referrer-policy',
      'web.headers.version-disclosure',
      'web.transport.https-redirect-missing',
      'web.cookie.missing-secure',
      'web.cookie.missing-httponly',
      'web.cookie.samesite-missing',
      'web.exposure.git-head',
      'web.exposure.env-file',
    ]) {
      expect(ids.has(expected)).toBe(true);
    }
    // HSTS and CORS rules do not apply to this HTTP response without CSP/CORS headers.
    for (const absent of [
      'web.headers.missing-hsts',
      'web.headers.hsts-weak',
      'web.headers.csp-unsafe-directives',
      'web.headers.csp-unsafe-sources',
      'web.headers.csp-missing-baseline',
      'web.headers.csp-report-only',
      'web.headers.referrer-policy-weak',
      'web.headers.permissions-policy-wildcard',
      'web.headers.cross-origin-policy-weak',
      'web.cors.allow-origin-null',
      'web.cors.wildcard-with-credentials',
      'web.transport.https-downgrade',
      'web.cookie.host-prefix-invalid',
      'web.cookie.secure-prefix-invalid',
      'web.cookie.samesite-none-without-secure',
      'web.cors.wildcard-origin',
      'web.cors.reflected-origin-with-credentials',
      'web.exposure.backup-file',
      'web.exposure.server-status',
    ]) {
      expect(ids.has(absent)).toBe(false);
    }
  });

  it('a hardened HTTP configuration does not trigger header, cookie, CORS or exposure rules', async () => {
    const server = await httpFixture(hardenedHandler);
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    // Plain HTTP cannot satisfy the HTTPS-redirect rule; every other rule must stay silent.
    expect(conclusionRuleIds(result)).toEqual(['web.transport.https-redirect-missing']);
    const ids = new Set(conclusionRuleIds(result));
    for (const absent of [
      ...WEAK_EXPECTED_RULE_IDS,
      'web.headers.missing-hsts',
      'web.headers.hsts-weak',
      'web.headers.csp-unsafe-directives',
      'web.headers.csp-unsafe-sources',
      'web.headers.csp-missing-baseline',
      'web.headers.csp-report-only',
      'web.headers.referrer-policy-weak',
      'web.headers.missing-permissions-policy',
      'web.headers.permissions-policy-wildcard',
      'web.headers.cross-origin-policy-weak',
      'web.cors.wildcard-origin',
      'web.cors.allow-origin-null',
      'web.cors.wildcard-with-credentials',
      'web.transport.https-downgrade',
      'web.cookie.host-prefix-invalid',
      'web.cookie.secure-prefix-invalid',
      'web.cookie.samesite-none-without-secure',
      'web.cors.reflected-origin-with-credentials',
      'web.exposure.directory-listing',
      'web.exposure.backup-file',
      'web.exposure.server-status',
    ]) {
      if (absent === 'web.transport.https-redirect-missing') continue;
      expect(ids.has(absent)).toBe(false);
    }
    const cookie = result.findings.find((finding) => finding.id === 'website_audit:obs:cookie-1');
    expect(cookie).toBeDefined();
    expect(cookie?.data).toEqual({
      url: `${server.origin}/`,
      name: 'sid',
      secure: true,
      httpOnly: true,
      sameSite: 'strict',
      domain: null,
      path: '/',
      expires: null,
      maxAge: null,
    });
    const root = result.findings.find((finding) => finding.id === 'website_audit:obs:http-root');
    expect(root?.data).toMatchObject({
      headers: {
        'strict-transport-security': 'max-age=63072000; includeSubDomains',
        'content-security-policy':
          "default-src 'none'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'referrer-policy': 'no-referrer',
        server: null,
        'x-powered-by': null,
      },
      directoryListing: false,
      cors: {
        allowOrigin: null,
        allowCredentials: false,
        probeOrigin: PROBE_ORIGIN,
        reflected: false,
      },
    });
  });
});

describe('phase 6B-2 acceptance: value-level website rules on local fixtures', () => {
  it('evaluates HSTS/CSP/XFO/Referrer/Permissions/COOP/cookie value rules through website_audit', async () => {
    const server = await httpsFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('Strict-Transport-Security', 'max-age=0; includeSubDomains');
        res.setHeader(
          'Content-Security-Policy',
          "default-src 'self'; script-src * http: data: frame-ancestors",
        );
        res.setHeader('Content-Security-Policy-Report-Only', "default-src 'self'; report-uri /csp");
        res.setHeader('X-Frame-Options', 'ALLOWALL');
        res.setHeader('Referrer-Policy', 'unsafe-url');
        res.setHeader('Permissions-Policy', 'geolocation=*, camera=()');
        res.setHeader('Cross-Origin-Opener-Policy', 'unsafe-none');
        res.setHeader('Cross-Origin-Embedder-Policy', 'unsafe-none');
        res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
        res.setHeader('Set-Cookie', [
          '__Host-hostcookie=PHASE6B_SECRET_A; Secure; HttpOnly; SameSite=Lax; Path=/app; Domain=example.com',
          '__Secure-securecookie=PHASE6B_SECRET_B; HttpOnly; SameSite=Lax; Path=/',
          'nonecookie=PHASE6B_SECRET_C; HttpOnly; SameSite=None; Path=/',
        ]);
        res.end('<html><body>phase6b</body></html>');
        return;
      }
      res.statusCode = 404;
      res.end('not found');
    });
    const tempDir = mkdtempSync(join(tmpdir(), 'ward-tls-'));
    const caPath = join(tempDir, 'cert.pem');
    writeFileSync(caPath, TEST_TLS_CERT_PEM);
    try {
      const targetUrl = `${server.origin}/`;
      const outcome = await runCli(
        [
          'run',
          'website_audit',
          '--target',
          targetUrl,
          '--args',
          JSON.stringify({
            scope: ['127.0.0.1'],
            timeoutMs: 5000,
            rateLimitPerSecond: 10,
            maxRequests: 1,
          }),
          '--json',
        ],
        { NODE_EXTRA_CA_CERTS: caPath },
      );
      expect(outcome.status).toBe(0);
      expect(outcome.stderr).toBe('');
      const parsedJson = expectSingleLineJson(outcome.stdout);
      const result = deserializeResult(outcome.stdout);
      expect(result).toEqual(parsedJson);
      expect(validateToolRunResult(result)).toEqual(result);
      expectSchemaValid(parsedJson);

      const ids = new Set(conclusionRuleIds(result));
      for (const expected of [
        'web.headers.hsts-weak',
        'web.headers.csp-unsafe-sources',
        'web.headers.csp-missing-baseline',
        'web.headers.csp-report-only',
        'web.headers.missing-frame-protection',
        'web.headers.referrer-policy-weak',
        'web.headers.permissions-policy-wildcard',
        'web.headers.cross-origin-policy-weak',
        'web.cookie.host-prefix-invalid',
        'web.cookie.secure-prefix-invalid',
        'web.cookie.missing-secure',
        'web.cookie.samesite-none-without-secure',
      ]) {
        expect(ids.has(expected), expected).toBe(true);
      }
      expect(ids.has('web.headers.csp-unsafe-directives')).toBe(false);
      expect(ids.has('web.headers.missing-csp')).toBe(false);
      const serialized = serializeResult(result);
      for (const secret of ['PHASE6B_SECRET_A', 'PHASE6B_SECRET_B', 'PHASE6B_SECRET_C']) {
        expect(serialized).not.toContain(secret);
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }, 15000);

  it('reports CORS null and wildcard+credentials combinations from local fixtures', async () => {
    const nullServer = await httpFixture((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html');
      res.setHeader('Access-Control-Allow-Origin', 'null');
      res.end('<html>null</html>');
    });
    const nullResult = await runAudit(`${nullServer.origin}/`, {
      scope: ['127.0.0.1'],
      rules: 'website',
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
      maxRequests: 1,
    });
    expect(validateToolRunResult(nullResult)).toEqual(nullResult);
    expect(conclusionRuleIds(nullResult)).toContain('web.cors.allow-origin-null');

    const wildcardServer = await httpFixture((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html');
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.end('<html>wildcard</html>');
    });
    const wildcardResult = await runAudit(`${wildcardServer.origin}/`, {
      scope: ['127.0.0.1'],
      rules: ['web.cors.wildcard-with-credentials', 'web.cors.wildcard-origin'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
      maxRequests: 1,
    });
    expect(validateToolRunResult(wildcardResult)).toEqual(wildcardResult);
    expect(conclusionRuleIds(wildcardResult).sort()).toEqual([
      'web.cors.wildcard-origin',
      'web.cors.wildcard-with-credentials',
    ]);
  });
});

describe('phase 2 option A acceptance: rule selection through the adapter tool', () => {
  it('rules: none returns observations only and pack selection matches the default', async () => {
    const server = await httpFixture(weakHandler);
    const targetUrl = `${server.origin}/`;
    const baseArgs = { scope: ['127.0.0.1'], timeoutMs: 5000, rateLimitPerSecond: 10 };

    const none = await runAudit(targetUrl, { ...baseArgs, rules: 'none' });
    expect(validateToolRunResult(none)).toEqual(none);
    expect(conclusions(none)).toHaveLength(0);
    for (const finding of none.findings) expect(finding.findingType).toBe('observation');
    expect(none.findings.map((finding) => finding.id)).toEqual([
      'website_audit:obs:http-root',
      'website_audit:obs:cookie-1',
      'website_audit:obs:probe-1',
      'website_audit:obs:probe-2',
      'website_audit:obs:probe-3',
      'website_audit:obs:probe-4',
      'website_audit:obs:probe-5',
    ]);
    expect(none.data?.['rulePacks']).toEqual([]);
    expect(none.data?.['rulesEvaluated']).toBe(0);
    expect(none.data?.['rulesMatched']).toBe(0);

    const byDefault = await runAudit(targetUrl, baseArgs);
    const byPackString = await runAudit(targetUrl, { ...baseArgs, rules: 'website' });
    const byPackArray = await runAudit(targetUrl, { ...baseArgs, rules: ['website'] });
    for (const selected of [byPackString, byPackArray]) {
      expect(validateToolRunResult(selected)).toEqual(selected);
      expect(selected.findings.map((finding) => finding.id)).toEqual(
        byDefault.findings.map((finding) => finding.id),
      );
      expect(selected.data?.['rulePacks']).toEqual([{ id: 'website', version: '1.1.0' }]);
      expect(selected.data?.['rulesEvaluated']).toBe(43);
      expect(selected.data?.['rulesMatched']).toBe(conclusions(selected).length);
      expect(selected.data?.['rulesMatched']).toBe(conclusions(byDefault).length);
      expect(observations(selected).map((finding) => finding.id)).toEqual(
        none.findings.map((finding) => finding.id),
      );
    }
  });

  it('a single rule id selects only that rule and unknown selections fail with INVALID_ARGUMENT', async () => {
    const server = await httpFixture(weakHandler);
    const targetUrl = `${server.origin}/`;
    const baseArgs = { scope: ['127.0.0.1'], timeoutMs: 5000, rateLimitPerSecond: 10 };

    const single = await runAudit(targetUrl, {
      ...baseArgs,
      rules: 'web.headers.missing-csp',
    });
    expect(validateToolRunResult(single)).toEqual(single);
    expect(conclusionRuleIds(single)).toEqual(['web.headers.missing-csp']);
    expect(conclusions(single).map((finding) => finding.id)).toEqual([
      'website_audit:rule:web.headers.missing-csp',
    ]);
    expect(single.data?.['rulePacks']).toEqual([{ id: 'website', version: '1.1.0' }]);
    expect(single.data?.['rulesEvaluated']).toBe(1);
    expect(single.data?.['rulesMatched']).toBe(1);

    const unknownString = await expectWardError(
      runAudit(targetUrl, {
        ...baseArgs,
        rules: 'definitely-not-a-rule-or-pack',
        maxRequests: 1,
      }),
    );
    expect(unknownString.code).toBe('INVALID_ARGUMENT');
    expect(unknownString.hint).toBeDefined();
    expect(unknownString.hint).toContain('website (43 rules)');
    expect(unknownString.hint).toContain('details.availableRules');
    expect(unknownString.hint).not.toContain('web.headers.missing-csp');
    expect(unknownString.details?.['availableRules']).toContain('web.headers.missing-csp');

    const unknownInArray = await expectWardError(
      runAudit(targetUrl, {
        ...baseArgs,
        rules: ['website', 'definitely-not-a-rule-or-pack'],
        maxRequests: 1,
      }),
    );
    expect(unknownInArray.code).toBe('INVALID_ARGUMENT');
    expect(unknownInArray.hint).toContain('website');
  });
});

describe('phase 2 option A acceptance: schema consistency and guardrails', () => {
  it('real default-rule results from both tools pass the published JSON Schema and round-trip', async () => {
    const httpServer = await httpFixture(weakHandler);
    const httpsServer = await httpsFixture(simpleOkHandler);
    const httpResult = await runAudit(`${httpServer.origin}/`, {
      scope: ['127.0.0.1'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const tlsResult = await runAudit(
      `${httpsServer.origin}/`,
      { scope: ['127.0.0.1'], timeoutMs: 5000, rateLimitPerSecond: 10 },
      'website_tls_audit',
    );

    for (const result of [httpResult, tlsResult]) {
      expect(validateToolRunResult(result)).toEqual(result);
      expectSchemaValid(result);
      const serialized = serializeResult(result);
      expect(serialized).toBe(canonicalJson(result as unknown as JsonValue));
      expectSchemaValid(JSON.parse(serialized) as unknown);
      const roundTrip = deserializeResult(serialized);
      expect(roundTrip).toEqual(result);
      expect(serializeResult(roundTrip)).toBe(serialized);
    }
    expect(conclusions(httpResult).length).toBeGreaterThan(0);
    expect(conclusions(tlsResult).length).toBeGreaterThan(0);
  });

  it('default-rule website_audit sends only GET requests to local fixtures', async () => {
    const server = await httpFixture(weakHandler);
    const result = await runAudit(`${server.origin}/`, {
      scope: ['127.0.0.1'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    expect(conclusions(result).length).toBeGreaterThan(0);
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
      expect(['GET', 'HEAD']).toContain(request.method);
      expect(request.method).toBe('GET');
      expect(request.headers['authorization']).toBeUndefined();
      expect(request.headers['cookie']).toBeUndefined();
    }
  });

  it('rejects an out-of-scope target with TARGET_REJECTED before any request under default rules', async () => {
    const server = await httpFixture(weakHandler);
    const error = await expectWardError(
      runAudit(`${server.origin}/`, {
        scope: ['example.com'],
        timeoutMs: 5000,
        rateLimitPerSecond: 10,
      }),
    );
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.hint).toContain('example.com');
    expect(server.requests).toHaveLength(0);
  });

  it('does not follow a cross-scope redirect under default rules', async () => {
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
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    expect(validateToolRunResult(result)).toEqual(result);
    expect(conclusions(result).length).toBeGreaterThan(0);
    expect(second.requests).toHaveLength(0);
    expect(first.requests.some((request) => request.url === '/secret')).toBe(false);
    const root = result.findings.find((finding) => finding.id === 'website_audit:obs:http-root');
    expect(root?.data).toMatchObject({ status: 302, finalUrl: targetUrl, redirectChain: [] });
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
});

describe('phase 2 option A acceptance: CLI end to end', () => {
  it('website_audit default rules --json emits a schema/validator-valid canonical result with conclusions', async () => {
    const server = await httpFixture(weakHandler);
    const args = JSON.stringify({
      scope: ['127.0.0.1'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const outcome = await runCli([
      'run',
      'website_audit',
      '--target',
      `${server.origin}/`,
      '--args',
      args,
      '--json',
    ]);
    expect(outcome.status).toBe(0);
    expect(outcome.stderr).toBe('');
    const parsedJson = expectSingleLineJson(outcome.stdout);
    const result = deserializeResult(outcome.stdout);
    expect(result).toEqual(parsedJson);
    expect(serializeResult(result) + '\n').toBe(outcome.stdout);
    expect(validateToolRunResult(result)).toEqual(result);
    expectSchemaValid(parsedJson);
    expect(observations(result).length).toBeGreaterThan(0);
    expect(conclusions(result).length).toBe(WEAK_EXPECTED_RULE_IDS.length);
    expect(result.data?.['rulesEvaluated']).toBe(BUILTIN_RULE_COUNT);
    expect(result.data?.['rulePacks']).toEqual([
      { id: 'website', version: '1.1.0' },
      { id: 'frontend', version: '1.0.0' },
      { id: 'electron', version: '1.0.0' },
      { id: 'server-config', version: '1.0.0' },
      { id: 'generic-secrets', version: '1.0.0' },
      { id: 'go-binary', version: '1.0.0' },
    ]);
    expect(conclusionRuleIds(result)).toContain('web.headers.missing-csp');
  }, 15000);

  it('website_audit human output includes severity, rule, remediation and step lines', async () => {
    const server = await httpFixture(weakHandler);
    const args = JSON.stringify({
      scope: ['127.0.0.1'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const outcome = await runCli([
      'run',
      'website_audit',
      '--target',
      `${server.origin}/`,
      '--args',
      args,
    ]);
    expect(outcome.status).toBe(0);
    expect(outcome.stderr).toBe('');
    expect(outcome.stdout).toContain('Tool: website_audit');
    expect(outcome.stdout).toContain('website_audit:rule:web.headers.missing-csp');
    expect(outcome.stdout).toMatch(/^\s+severity: \S+/m);
    expect(outcome.stdout).toMatch(
      /^\s+rule: web\.headers\.missing-csp \(pack website v1\.1\.0\)$/m,
    );
    expect(outcome.stdout).toMatch(/^\s+remediation: \S+/m);
    expect(outcome.stdout).toMatch(/^\s+step: \S+/m);
  }, 15000);

  it('website_audit rules none emits only observations', async () => {
    const server = await httpFixture(weakHandler);
    const args = JSON.stringify({
      scope: ['127.0.0.1'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
      rules: 'none',
    });
    const outcome = await runCli([
      'run',
      'website_audit',
      '--target',
      `${server.origin}/`,
      '--args',
      args,
      '--json',
    ]);
    expect(outcome.status).toBe(0);
    expect(outcome.stderr).toBe('');
    expectSingleLineJson(outcome.stdout);
    const result = deserializeResult(outcome.stdout);
    expect(validateToolRunResult(result)).toEqual(result);
    expect(conclusions(result)).toHaveLength(0);
    for (const finding of result.findings) expect(finding.findingType).toBe('observation');
    expect(result.data?.['rulePacks']).toEqual([]);
    expect(result.data?.['rulesEvaluated']).toBe(0);
    expect(result.data?.['rulesMatched']).toBe(0);
  }, 15000);

  it('website_audit rejects an out-of-scope target with TARGET_REJECTED and makes no requests', async () => {
    const server = await httpFixture(weakHandler);
    const args = JSON.stringify({
      scope: ['example.com'],
      timeoutMs: 5000,
      rateLimitPerSecond: 10,
    });
    const outcome = await runCli([
      'run',
      'website_audit',
      '--target',
      `${server.origin}/`,
      '--args',
      args,
      '--json',
    ]);
    expect(outcome.status).toBe(3);
    expect(outcome.stdout).toBe('');
    const payload = expectSingleLineJson(outcome.stderr) as unknown as ErrorPayload;
    expect(payload.error.code).toBe('TARGET_REJECTED');
    expect(payload.error.hint).toBeTruthy();
    expect(server.requests).toHaveLength(0);
  }, 15000);
});

describe('phase 6A website transport fixes', () => {
  it('blocks an HTTPS-to-HTTP redirect downgrade and records it without following', async () => {
    const plain = await httpFixture(simpleOkHandler);
    const secure = await httpsFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', `${plain.origin}/downgrade`);
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        res.setHeader('Content-Type', 'application/json');
        res.end();
        return;
      }
      res.statusCode = 404;
      res.setHeader('Content-Type', 'application/json');
      res.end('{}');
    });
    const tempDir = mkdtempSync(join(tmpdir(), 'ward-tls-'));
    const caPath = join(tempDir, 'cert.pem');
    writeFileSync(caPath, TEST_TLS_CERT_PEM);
    try {
      const targetUrl = `${secure.origin}/`;
      const outcome = await runCli(
        [
          'run',
          'website_audit',
          '--target',
          targetUrl,
          '--args',
          JSON.stringify({ scope: ['127.0.0.1'], timeoutMs: 5000, rateLimitPerSecond: 10 }),
          '--json',
        ],
        { NODE_EXTRA_CA_CERTS: caPath },
      );
      expect(outcome.status).toBe(0);
      expect(outcome.stderr).toBe('');
      expectSingleLineJson(outcome.stdout);
      const result = deserializeResult(outcome.stdout);
      expect(validateToolRunResult(result)).toEqual(result);
      expectSchemaValid(JSON.parse(outcome.stdout) as unknown);

      expect(plain.requests).toHaveLength(0);
      expect(secure.requests[0]?.url).toBe('/');
      const root = result.findings.find((finding) => finding.id === 'website_audit:obs:http-root');
      expect(root?.data).toMatchObject({
        status: 302,
        finalUrl: targetUrl,
        isHttps: true,
        redirectChain: [],
        blockedDowngrade: {
          url: targetUrl,
          status: 302,
          location: `${plain.origin}/downgrade`,
          targetUrl: `${plain.origin}/downgrade`,
        },
      });
      expect(result.data?.['finalUrl']).toBe(targetUrl);
      expect(result.data?.['truncated']).toBe(true);
      expect(
        result.limitations.some(
          (limitation) =>
            /blocked redirect/i.test(limitation) &&
            /HTTPS-to-HTTP/i.test(limitation) &&
            limitation.includes(`${plain.origin}/downgrade`),
        ),
      ).toBe(true);
      expect(conclusionRuleIds(result)).not.toContain('web.transport.https-redirect-missing');
      expect(conclusionRuleIds(result)).toEqual(['web.transport.https-downgrade']);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }, 15000);

  it('sends exposure probes to the final HTTPS origin after an HTTP-to-HTTPS redirect', async () => {
    const secure = await httpsFixture((req, res) => {
      res.statusCode = req.url === '/home' ? 200 : 404;
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      res.setHeader('Content-Type', 'application/json');
      res.end('{}');
    });
    const entry = await httpFixture((req, res) => {
      if (req.url === '/') {
        res.statusCode = 302;
        res.setHeader('Location', `${secure.origin}/home`);
        res.end();
        return;
      }
      res.statusCode = 404;
      res.end();
    });
    const tempDir = mkdtempSync(join(tmpdir(), 'ward-tls-'));
    const caPath = join(tempDir, 'cert.pem');
    writeFileSync(caPath, TEST_TLS_CERT_PEM);
    try {
      const targetUrl = `${entry.origin}/`;
      const outcome = await runCli(
        [
          'run',
          'website_audit',
          '--target',
          targetUrl,
          '--args',
          JSON.stringify({ scope: ['127.0.0.1'], timeoutMs: 5000, rateLimitPerSecond: 10 }),
          '--json',
        ],
        { NODE_EXTRA_CA_CERTS: caPath },
      );
      expect(outcome.status).toBe(0);
      expect(outcome.stderr).toBe('');
      const result = deserializeResult(outcome.stdout);
      expect(validateToolRunResult(result)).toEqual(result);

      expect(entry.requests.map((request) => request.url)).toEqual(['/']);
      expect(secure.requests.map((request) => request.url)).toEqual([
        '/home',
        '/.git/HEAD',
        '/.env',
        '/backup.zip',
        '/server-status',
        '/robots.txt',
      ]);
      const root = result.findings.find((finding) => finding.id === 'website_audit:obs:http-root');
      expect(root?.data).toMatchObject({
        finalUrl: `${secure.origin}/home`,
        isHttps: true,
        redirectChain: [{ url: targetUrl, status: 302, location: `${secure.origin}/home` }],
        blockedDowngrade: null,
      });
      for (let index = 0; index < 5; index += 1) {
        const probe = result.findings.find(
          (finding) => finding.id === `website_audit:obs:probe-${index + 1}`,
        );
        const probeData = probe?.data as JsonObject | undefined;
        expect(probeData?.['url']).toBe(
          `${secure.origin}/${['.git/HEAD', '.env', 'backup.zip', 'server-status', 'robots.txt'][index]}`,
        );
      }
      expect(result.data?.['requestsMade']).toBe(7);
      expect(conclusionRuleIds(result)).not.toContain('web.transport.https-redirect-missing');
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }, 15000);
});

describe('phase 2 option A acceptance: MCP stdio end to end', () => {
  let client: Client;

  beforeAll(async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    client = new Client({ name: 'ward-acceptance-test', version: '0.0.0' });
    await client.connect(transport);
  });

  afterAll(async () => {
    await client?.close();
  });

  function textContent(result: CallToolResult): string {
    const block = result.content[0];
    if (block === undefined || block.type !== 'text') {
      throw new Error('Expected the first CallToolResult content block to be text');
    }
    return block.text;
  }

  it('tools/list exposes website_audit and website_tls_audit with injected target/kind and scope', async () => {
    const listed = await client.listTools();
    const names = listed.tools.map((tool) => tool.name);
    expect(names).toContain('generic_strings_extract');
    expect(names).toContain('website_audit');
    expect(names).toContain('website_tls_audit');

    const catalog = listTools();
    for (const name of ['website_audit', 'website_tls_audit']) {
      const entry = catalog.find((candidate) => candidate.tool.name === name);
      if (entry === undefined) throw new Error(`${name} missing from core catalog`);
      const mcpTool = listed.tools.find((tool) => tool.name === name);
      if (mcpTool === undefined) throw new Error(`${name} missing from MCP tool list`);
      const descriptor = entry.tool;

      expect(mcpTool.description.length).toBeLessThan(2500);
      expect(mcpTool.description).not.toContain(descriptor.returns);
      expect(mcpTool.description).toContain('Returns: ');
      expect(mcpTool.description).toContain(
        `Limitations (showing 2 of ${descriptor.limitations.length};`,
      );
      expect(mcpTool.description).toContain('skills/ward/SKILL.md');
      expect(mcpTool.description).toContain('Target arguments:');

      const schema = mcpTool.inputSchema;
      expect(schema.type).toBe('object');
      expect(schema.additionalProperties).toBe(false);
      const required = (schema.required ?? []) as string[];
      expect(required).toEqual(['target', 'scope']);
      expect(required).toContain('target');
      expect(required).toContain('scope');

      const properties = (schema.properties ?? {}) as Record<string, JsonObject>;
      for (const key of ['target', 'kind', 'scope', 'rules', 'timeoutMs', 'rateLimitPerSecond']) {
        expect(properties).toHaveProperty(key);
      }
      expect((properties['target'] as { type?: string }).type).toBe('string');
      expect((properties['kind'] as { type?: string }).type).toBe('string');
      const descriptorProperties = descriptor.inputSchema['properties'] as Record<
        string,
        JsonObject
      >;
      for (const [key, value] of Object.entries(descriptorProperties)) {
        expect(properties[key]).toEqual(value);
      }
      const scopeProperty = properties['scope']!;
      expect(scopeProperty['type']).toBe('array');
      expect(scopeProperty['minItems']).toBe(1);
      expect(scopeProperty['maxItems']).toBe(32);
      expect(typeof scopeProperty['description']).toBe('string');
      const rulesProperty = properties['rules']!;
      expect(Array.isArray(rulesProperty['oneOf'])).toBe(true);
      if (name === 'website_audit') {
        expect(properties).toHaveProperty('maxRequests');
      } else {
        expect(properties).not.toHaveProperty('maxRequests');
      }
      expect(mcpTool.annotations?.readOnlyHint).toBe(true);
    }
  });

  it('tools/call website_audit returns a valid ToolRunResult with observations and conclusions', async () => {
    const server = await httpFixture(weakHandler);
    const result = await client.callTool({
      name: 'website_audit',
      arguments: {
        target: `${server.origin}/`,
        scope: ['127.0.0.1'],
        timeoutMs: 5000,
        rateLimitPerSecond: 10,
      },
    });
    expect(result.isError).not.toBe(true);
    expect(result.content[0]?.type).toBe('text');
    const text = textContent(result);
    const parsed = deserializeResult(text);
    expect(serializeResult(parsed)).toBe(text);
    expect(result.structuredContent).toEqual(parsed);
    expect(validateToolRunResult(parsed)).toEqual(parsed);
    expectSchemaValid(parsed);

    expect(observations(parsed).length).toBeGreaterThan(0);
    expect(conclusions(parsed).length).toBe(WEAK_EXPECTED_RULE_IDS.length);
    const observationById = new Map(
      observations(parsed).map((finding) => [finding.id, finding] as const),
    );
    for (const conclusion of conclusions(parsed)) {
      assertRuleConclusionShape(conclusion, 'website_audit', observationById, 'http');
    }
    expect(parsed.data?.['rulePacks']).toEqual([
      { id: 'website', version: '1.1.0' },
      { id: 'frontend', version: '1.0.0' },
      { id: 'electron', version: '1.0.0' },
      { id: 'server-config', version: '1.0.0' },
      { id: 'generic-secrets', version: '1.0.0' },
      { id: 'go-binary', version: '1.0.0' },
    ]);
    expect(parsed.data?.['rulesEvaluated']).toBe(BUILTIN_RULE_COUNT);
    expect(parsed.data?.['rulesMatched']).toBe(conclusions(parsed).length);
  }, 15000);

  it('tools/call website_audit with rules none returns observations only', async () => {
    const server = await httpFixture(weakHandler);
    const result = await client.callTool({
      name: 'website_audit',
      arguments: {
        target: `${server.origin}/`,
        scope: ['127.0.0.1'],
        rules: 'none',
        timeoutMs: 5000,
        rateLimitPerSecond: 10,
      },
    });
    expect(result.isError).not.toBe(true);
    const text = textContent(result);
    expect(text).toBe(serializeResult(deserializeResult(text)));
    const parsed = deserializeResult(text);
    expect(validateToolRunResult(parsed)).toEqual(parsed);
    expect(conclusions(parsed)).toHaveLength(0);
    for (const finding of parsed.findings) expect(finding.findingType).toBe('observation');
    expect(parsed.data?.['rulePacks']).toEqual([]);
    expect(parsed.data?.['rulesEvaluated']).toBe(0);
    expect(parsed.data?.['rulesMatched']).toBe(0);
  }, 15000);

  it('tools/call website_audit rejects an out-of-scope target with TARGET_REJECTED and no requests', async () => {
    const server = await httpFixture(weakHandler);
    const result = await client.callTool({
      name: 'website_audit',
      arguments: {
        target: `${server.origin}/`,
        scope: ['example.com'],
        timeoutMs: 5000,
        rateLimitPerSecond: 10,
      },
    });
    expect(result.isError).toBe(true);
    const text = textContent(result);
    const payload = JSON.parse(text) as ErrorPayload;
    expect(text).toBe(canonicalJson(payload as unknown as JsonValue));
    expect(payload.error.code).toBe('TARGET_REJECTED');
    expect(payload.error.hint).toBeTruthy();
    expect(server.requests).toHaveLength(0);
  }, 15000);
});
