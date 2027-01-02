import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { readAsarHeader } from '../src/adapters/electron/asar.js';
import { electronAdapter } from '../src/adapters/electron/index.js';
import {
  findSecretsInText,
  redactSecretsInText,
  scanSecretsInText,
} from '../src/adapters/shared/secrets.js';
import { WardError, toErrorPayload } from '../src/core/errors.js';
import { deserializeResult, serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, ToolRunResult } from '../src/core/types.js';
import { cleanupFixtureDirs } from './electron-fixtures.js';
import { cleanupTempDirs, createTempDir, writeFixtureTree } from './frontend-fixtures.js';
import { buildAsarFromHeaderText } from './fixtures/asar.js';

const FIXED_NOW = '2028-03-03T00:00:00.000Z';
const VERSION = '0.1.0-qa2';
const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));
const distMcp = fileURLToPath(new URL('../dist/mcp/server.js', import.meta.url));

afterEach(() => {
  cleanupTempDirs();
  cleanupFixtureDirs();
});

async function run(
  tool: string,
  target: string,
  kind: string,
  args: JsonObject = {},
): Promise<ToolRunResult> {
  return runTool({ tool, target, kind, args }, { now: () => FIXED_NOW, version: VERSION });
}

async function expectWardError(promise: Promise<unknown>): Promise<WardError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof WardError) return error;
    throw error;
  }
  throw new Error('Expected a WardError');
}

const STORAGE_RAW_VALUES = [
  'brackettokenvalue1234',
  'bracketSessionToken1234',
  'bracketApiKeyValue1234',
  'dotSecretKeyValue1234',
  'dotAuthTokenValue1234',
  'short12',
  'abc12345',
] as const;

function storageFixtureFiles(): Record<string, string> {
  return {
    'src/storage.js': [
      'localStorage["token"] = "brackettokenvalue1234";',
      "sessionStorage['authToken'] = 'bracketSessionToken1234';",
      'window.localStorage["api_key"] = "bracketApiKeyValue1234";',
      'globalThis.localStorage.secret_key = "dotSecretKeyValue1234";',
      "localStorage.authToken = 'dotAuthTokenValue1234';",
      'localStorage.setItem("token", "short12");',
      'localStorage.setItem("api_key", "abc12345");',
      '',
    ].join('\n'),
  };
}

function expectNoStorageRaws(serialized: string, label: string): void {
  for (const raw of STORAGE_RAW_VALUES) {
    expect(serialized, label + ' leaked ' + raw).not.toContain(raw);
  }
}

function expectStorageSnippetsMasked(result: ToolRunResult, label: string): void {
  expect(validateToolRunResult(result)).toEqual(result);
  const serialized = serializeResult(result);
  expectNoStorageRaws(serialized, label);

  const tokenPatterns = result.findings.filter(
    (finding) =>
      finding.findingType === 'observation' &&
      finding.kind === 'frontend.pattern' &&
      (finding.data as { patternId?: string }).patternId === 'token-storage',
  );
  expect(tokenPatterns).toHaveLength(7);
  for (const finding of tokenPatterns) {
    const snippet = String((finding.data as { snippet?: string }).snippet ?? '');
    expect(snippet.length).toBeGreaterThan(0);
    expect(snippet.length).toBeLessThanOrEqual(200);
    expectNoStorageRaws(snippet, label + ' observation data.snippet');
    expectNoStorageRaws(finding.evidence[0]?.snippet ?? '', label + ' observation evidence');
  }
  const maskedMarkers = tokenPatterns.map((finding) =>
    String((finding.data as { snippet?: string }).snippet ?? ''),
  );
  expect(maskedMarkers.some((snippet) => snippet.includes('…'))).toBe(true);
  expect(maskedMarkers.some((snippet) => snippet.includes('<redacted>'))).toBe(true);

  const conclusions = result.findings.filter(
    (finding) =>
      finding.findingType === 'conclusion' && finding.rule?.id === 'frontend.pattern.token-storage',
  );
  expect(conclusions).toHaveLength(7);
  for (const conclusion of conclusions) {
    const snippet = String((conclusion.data as { snippet?: string }).snippet ?? '');
    expect(snippet.length).toBeGreaterThan(0);
    expectNoStorageRaws(snippet, label + ' conclusion data.snippet');
    for (const evidence of conclusion.evidence) {
      expectNoStorageRaws(evidence.snippet ?? '', label + ' conclusion evidence');
    }
  }

  const secretObservations = result.findings.filter(
    (finding) => finding.findingType === 'observation' && finding.kind === 'frontend.secret',
  );
  expect(secretObservations.length).toBeGreaterThanOrEqual(7);
  for (const finding of secretObservations) {
    expectNoStorageRaws(
      String((finding.data as { maskedValue?: string }).maskedValue ?? ''),
      label + ' maskedValue',
    );
    expectNoStorageRaws(
      String((finding.data as { snippet?: string }).snippet ?? ''),
      label + ' secret data.snippet',
    );
    for (const evidence of finding.evidence) {
      expectNoStorageRaws(evidence.snippet ?? '', label + ' secret evidence');
    }
  }
}

describe('QA round 2 B2 residual: token storage masking', () => {
  it('masks bracket, dot, prefixed and short literal storage assignments end to end', async () => {
    const root = createTempDir('ward-qa2-storage-');
    writeFixtureTree(root, storageFixtureFiles());

    const audit = await run('frontend_audit', root, 'web-frontend');
    expectStorageSnippetsMasked(audit, 'frontend_audit');

    const scan = await run('frontend_secret_scan', root, 'web-frontend');
    expect(validateToolRunResult(scan)).toEqual(scan);
    expectNoStorageRaws(serializeResult(scan), 'frontend_secret_scan');
    const scanSecrets = scan.findings.filter(
      (finding) => finding.findingType === 'observation' && finding.kind === 'frontend.secret',
    );
    expect(scanSecrets.length).toBeGreaterThanOrEqual(7);
    expect(
      scanSecrets.some(
        (finding) => (finding.data as { maskedValue?: string }).maskedValue === '<redacted>',
      ),
    ).toBe(true);
    for (const finding of scanSecrets) {
      const data = finding.data as { maskedValue?: string };
      expectNoStorageRaws(String(data.maskedValue ?? ''), 'secret_scan maskedValue');
      for (const evidence of finding.evidence) {
        expectNoStorageRaws(evidence.snippet ?? '', 'secret_scan evidence');
      }
    }
  });

  it('redacts every storage form and short literal in shared text helpers', () => {
    const cases: Array<[string, string]> = [
      ['localStorage["token"] = "brackettokenvalue1234";', 'brac…34'],
      ["sessionStorage['authToken'] = 'bracketSessionToken1234';", 'brac…34'],
      ['window.localStorage["api_key"] = "bracketApiKeyValue1234";', 'brac…34'],
      ['localStorage.authToken = "dotAuthTokenValue1234";', 'dotA…34'],
      ['localStorage.setItem("token", "short12");', '<redacted>'],
      ['localStorage.setItem("api_key", "abc12345");', '<redacted>'],
      ['localStorage.token = "tiny7";', '<redacted>'],
    ];
    for (const [text, masked] of cases) {
      const matches = findSecretsInText(text);
      expect(matches, text).toHaveLength(1);
      expect(matches[0]?.maskedValue, text).toBe(masked);
      const redacted = redactSecretsInText(text);
      expect(redacted, text).toContain(masked);
      for (const raw of STORAGE_RAW_VALUES.concat(['tiny7'])) {
        expect(redacted, text).not.toContain(raw);
      }
      expect(redactSecretsInText(redacted), text).toBe(redacted);
    }
    expect(findSecretsInText('localStorage.setItem("uiTheme", "short12")')).toEqual([]);
  });

  it('covers serializeResult, CLI --json, CLI human output and MCP tools/call without raw values', async () => {
    const root = createTempDir('ward-qa2-storage-cli-');
    writeFixtureTree(root, storageFixtureFiles());

    const result = await run('frontend_audit', root, 'web-frontend');
    expectStorageSnippetsMasked(result, 'runTool serializeResult');

    const cliJson = spawnSync(
      process.execPath,
      [distCli, 'run', 'frontend_audit', '--target', root, '--kind', 'web-frontend', '--json'],
      { encoding: 'utf8' },
    );
    expect(cliJson.status).toBe(0);
    expect(cliJson.stderr).toBe('');
    expectNoStorageRaws(cliJson.stdout, 'CLI --json');
    const cliParsed = deserializeResult(cliJson.stdout);
    expectStorageSnippetsMasked(cliParsed, 'CLI --json result');

    const cliHuman = spawnSync(
      process.execPath,
      [distCli, 'run', 'frontend_audit', '--target', root, '--kind', 'web-frontend'],
      { encoding: 'utf8' },
    );
    expect(cliHuman.status).toBe(0);
    expect(cliHuman.stderr).toBe('');
    expectNoStorageRaws(cliHuman.stdout, 'CLI human output');
    expect(cliHuman.stdout).toContain('token-storage');

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    const client = new Client({ name: 'ward-qa2-test', version: '0.0.0' });
    await client.connect(transport);
    try {
      const called = await client.callTool({
        name: 'frontend_audit',
        arguments: { target: root, kind: 'web-frontend' },
      });
      const callResult = called as CallToolResult;
      expect(callResult.isError).not.toBe(true);
      const block = callResult.content[0];
      if (block === undefined || block.type !== 'text') throw new Error('Expected text block');
      expectNoStorageRaws(block.text, 'MCP tools/call text');
      expectNoStorageRaws(JSON.stringify(callResult.structuredContent), 'MCP structuredContent');
      const parsed = deserializeResult(block.text);
      expectStorageSnippetsMasked(parsed, 'MCP result');
      expect(
        parsed.findings.some(
          (finding) =>
            finding.findingType === 'conclusion' &&
            finding.rule?.id === 'frontend.pattern.token-storage',
        ),
      ).toBe(true);
    } finally {
      await client.close();
    }
  }, 30000);
});

describe('QA round 2 generic-assignment false positive tightening', () => {
  it('does not flag plain lowercase words or dotted identifier-like values', () => {
    for (const text of [
      'const auth = "authentication";',
      'const token = "document.cookie";',
      "const auth = 'authentication-service';",
      'const token = "window.location.href";',
      'const secret = "document.cookie.value";',
    ]) {
      expect(findSecretsInText(text), text).toEqual([]);
      expect(redactSecretsInText(text), text).toBe(text);
    }
  });

  it('still flags secret-like values', () => {
    for (const text of [
      'const token = "abc1234567890";',
      'const auth = "AuthTokenValue12345";',
      'const apiKey = "FAKEVALUE_1234567890";',
    ]) {
      const matches = findSecretsInText(text);
      expect(matches, text).toHaveLength(1);
      expect(matches[0]?.patternId).toBe('generic-assignment');
    }
  });

  it('keeps benign lines out of frontend_audit secret findings', async () => {
    const root = createTempDir('ward-qa2-generic-');
    writeFixtureTree(root, {
      'src/config.js': [
        'const auth = "authentication";',
        'const token = "document.cookie";',
        'const apiKey = "RealSecretValue12345";',
        '',
      ].join('\n'),
    });
    const result = await run('frontend_audit', root, 'web-frontend');
    const secrets = result.findings.filter(
      (finding) => finding.findingType === 'observation' && finding.kind === 'frontend.secret',
    );
    expect(secrets).toHaveLength(1);
    expect((secrets[0]?.data as { keyName?: string }).keyName).toBe('apiKey');
    expect(serializeResult(result)).not.toContain('RealSecretValue12345');
  });
});

describe('QA round 2 PEM performance and bounded secret findings', () => {
  it('merges 60000 repeated unterminated headers in linear time with bounded output', () => {
    for (const [label, text] of [
      ['newlines', Array(60000).fill('-----BEGIN PRIVATE KEY-----').join('\n')],
      ['no-newlines', '-----BEGIN PRIVATE KEY-----'.repeat(60000)],
    ] as Array<[string, string]>) {
      const start = performance.now();
      const scan = scanSecretsInText(text, { maxMatches: 1000 });
      const elapsed = performance.now() - start;
      // Generous wall-clock regression guard (not a benchmark): catches quadratic blow-ups
      // without being flaky on slow or loaded machines.
      expect(elapsed, label + ' scan time').toBeLessThan(10000);
      expect(scan.matches, label).toHaveLength(1);
      expect(scan.truncated, label).toBe(true);
      expect(scan.capped, label).toBe(false);
      expect(scan.mergedPrivateKeyHeaders, label).toBe(59999);
      expect(scan.matches[0]?.maskedValue, label).toBe('-----BEGIN PRIVATE KEY----- <redacted>');
      expect(JSON.stringify(scan), label).not.toContain('-----BEGIN PRIVATE KEY----------BEGIN');
      expect(redactSecretsInText(text), label).toBe('-----BEGIN PRIVATE KEY----- <redacted>');
    }
  });

  it('caps matches at maxMatches and reports capped/truncated', () => {
    const block =
      '-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n-----END PRIVATE KEY-----\n';
    const text = block.repeat(20);
    const scan = scanSecretsInText(text, { maxMatches: 5 });
    expect(scan.totalMatches).toBe(20);
    expect(scan.matches).toHaveLength(5);
    expect(scan.capped).toBe(true);
    expect(scan.truncated).toBe(true);
    expect(JSON.stringify(scan)).not.toContain('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo');
    const redacted = redactSecretsInText(text);
    expect(redacted).toBe('-----BEGIN PRIVATE KEY----- <redacted>\n'.repeat(20));
  });

  it('frontend_secret_scan finishes in seconds on a 1.7 MB repeated-header bundle with bounded JSON', async () => {
    for (const [label, content] of [
      ['newlines', Array(60000).fill('-----BEGIN PRIVATE KEY-----').join('\n')],
      ['no-newlines', '-----BEGIN PRIVATE KEY-----'.repeat(60000)],
    ] as Array<[string, string]>) {
      const root = createTempDir('ward-qa2-pem-');
      const bundlePath = path.join(root, 'bundle.js');
      writeFileSync(bundlePath, content);
      const start = performance.now();
      const result = await run('frontend_secret_scan', bundlePath, 'javascript-bundle');
      const elapsed = performance.now() - start;
      expect(validateToolRunResult(result)).toEqual(result);
      // Generous wall-clock regression guard (not a benchmark).
      expect(elapsed, label + ' frontend_secret_scan time').toBeLessThan(15000);
      const serialized = serializeResult(result);
      expect(serialized.length, label + ' serialized length').toBeLessThan(100_000);
      expect(result.data?.['truncated'], label).toBe(true);
      expect(
        result.limitations.some((line) => line.includes('Merged 59999')),
        label + ' merge limitation',
      ).toBe(true);
      expect(result.findings.filter((finding) => finding.kind === 'frontend.secret')).toHaveLength(
        1,
      );
      expect(serialized).not.toContain('-----BEGIN PRIVATE KEY----------BEGIN');
    }
  });

  it('caps frontend_secret_scan findings at 1000 with truncated and a limitation', async () => {
    const block =
      '-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n-----END PRIVATE KEY-----\n';
    const root = createTempDir('ward-qa2-cap-');
    writeFixtureTree(root, { 'src/many.js': block.repeat(1005) });
    const result = await run('frontend_secret_scan', root, 'web-frontend', { rules: 'none' });
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.findings.filter((finding) => finding.kind === 'frontend.secret')).toHaveLength(
      1000,
    );
    expect(result.data?.['secretsFound']).toBe(1000);
    expect(result.data?.['truncated']).toBe(true);
    expect(result.limitations.some((line) => line.includes('capped at 1000'))).toBe(true);
    const serialized = serializeResult(result);
    expect(serialized.length).toBeLessThan(4_000_000);
    expect(serialized).not.toContain('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo');
  });
});

describe('QA round 2 ASAR error label redaction', () => {
  it('redacts secret-like ASAR entry names from error messages, details and validation errors', async () => {
    const rawName = 'AKIAZ7Q2XK9MPL4RTUVW.js';
    const header = JSON.stringify({ files: { [rawName]: { offset: '0', size: -1 } } });
    const dir = createTempDir('ward-qa2-asar-');
    const asarPath = path.join(dir, 'bad.asar');
    writeFileSync(asarPath, buildAsarFromHeaderText(header, Buffer.from('x')));

    let headerError: unknown;
    try {
      await readAsarHeader(asarPath);
    } catch (caught) {
      headerError = caught;
    }
    expect(headerError).toBeInstanceOf(Error);
    expect((headerError as Error).message).not.toContain('AKIAZ7Q2XK9MPL4RTUVW');
    expect((headerError as Error).message).toContain('AKIA…VW.js');

    const error = await expectWardError(run('electron_audit', asarPath, 'asar-archive'));
    expect(error.code).toBe('TARGET_REJECTED');
    const payload = JSON.stringify(toErrorPayload(error));
    expect(payload).not.toContain('AKIAZ7Q2XK9MPL4RTUVW');
    expect(payload).toContain('AKIA…VW.js');
    expect(payload).not.toContain('    at ');
    expect(payload).not.toContain('"stack"');

    const validation = await electronAdapter.validateTarget({
      path: asarPath,
      kind: 'asar-archive',
      raw: asarPath,
    });
    expect(validation.ok).toBe(false);
    if (!validation.ok) {
      const validationPayload = JSON.stringify(toErrorPayload(validation.error));
      expect(validation.error.code).toBe('TARGET_REJECTED');
      expect(validationPayload).not.toContain('AKIAZ7Q2XK9MPL4RTUVW');
      expect(validationPayload).toContain('AKIA…VW.js');
    }
  });
});

describe('QA round 2 snippet bound after redaction inflation', () => {
  it('keeps dependency observation and conclusion snippets <= 200 characters after redaction', async () => {
    const deps: Record<string, string> = {};
    for (let index = 0; index < 8; index += 1) {
      deps['pkg' + index + 'xxx'] =
        'https://registry.example.invalid/package-' +
        String(index) +
        '.tgz?token=abc&api_key=xyz&foo=zzzzz';
    }
    const root = createTempDir('ward-qa2-snippet-');
    writeFixtureTree(root, {
      'package.json': JSON.stringify({
        name: 'snippet-fixture',
        version: '1.0.0',
        dependencies: deps,
      }),
    });
    const result = await run('frontend_audit', root, 'web-frontend');
    expect(validateToolRunResult(result)).toEqual(result);
    let maxSnippet = 0;
    let sawDependency = false;
    for (const finding of result.findings) {
      if (finding.kind === 'frontend.dependency') sawDependency = true;
      for (const evidence of finding.evidence) {
        if (evidence.snippet !== undefined) {
          expect(evidence.snippet.length).toBeLessThanOrEqual(200);
          maxSnippet = Math.max(maxSnippet, evidence.snippet.length);
        }
      }
      const data = finding.data;
      if (typeof data === 'object' && data !== null && !Array.isArray(data)) {
        const snippet = data['snippet'];
        if (typeof snippet === 'string') {
          expect(snippet.length).toBeLessThanOrEqual(200);
          maxSnippet = Math.max(maxSnippet, snippet.length);
        }
      }
    }
    expect(sawDependency).toBe(true);
    expect(maxSnippet).toBeGreaterThan(0);
    expect(maxSnippet).toBeLessThanOrEqual(200);
    expect(serializeResult(result)).toContain('token=<redacted>');
  });
});
