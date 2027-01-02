import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { builtinAdapters } from '../src/adapters/index.js';
import { maskSecret, scanSecretsInText } from '../src/adapters/shared/secrets.js';
import {
  WARD_VERSION,
  createRegistry,
  deserializeResult,
  runTool,
  serializeResult,
  validateToolRunResult,
} from '../src/index.js';
import type { Finding, JsonObject, ToolRunResult } from '../src/core/index.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));
const distMcp = fileURLToPath(new URL('../dist/mcp/server.js', import.meta.url));
const registry = createRegistry({ adapters: [...builtinAdapters] });

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-phase6a-secrets-'));
  tempDirs.push(dir);
  return dir;
}

function writeFixtureFile(root: string, relativePath: string, content: string): string {
  const filePath = path.join(root, relativePath);
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, content);
  return filePath;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function run(
  tool: string,
  target: string,
  kind: string,
  args?: JsonObject,
): Promise<ToolRunResult> {
  return runTool(
    { tool, target, kind, ...(args === undefined ? {} : { args }) },
    { registry, now: () => FIXED_NOW, version: WARD_VERSION },
  );
}

function observations(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'observation');
}

function conclusions(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'conclusion');
}

function expectNoRaw(serialized: string, raws: readonly string[], label: string): void {
  for (const raw of raws) {
    expect(serialized, label + ' leaked ' + raw.slice(0, 8)).not.toContain(raw);
  }
}

describe('Phase 6A F2: Compose environment/env_file curated value patterns', () => {
  const secrets = {
    map: 'sk_live_00000000000000000001',
    list: 'sk_live_00000000000000000002',
    envFile: 'sk_live_00000000000000000003',
    github: 'ghp_00000000000000000000000000000000',
  } as const;

  function buildComposeFixture(): string {
    const root = makeTempDir();
    writeFixtureFile(
      root,
      'docker-compose.yml',
      [
        'services:',
        '  app:',
        '    image: nginx:1.27',
        '    user: "1000:1000"',
        '    environment:',
        '      STRIPE_KEY: ' + secrets.map,
        '      SAFE_SETTING: enabled',
        '    env_file:',
        '      - app.env',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  list:',
        '    image: nginx:1.27',
        '    environment:',
        '      - STRIPE_KEY=' + secrets.list,
        '      - GH_KEY=' + secrets.github,
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '',
      ].join('\n'),
    );
    writeFixtureFile(
      root,
      'app.env',
      ['# referenced env file', 'STRIPE_KEY=' + secrets.envFile, 'SAFE_SETTING=enabled', ''].join(
        '\n',
      ),
    );
    return root;
  }

  it('detects and masks environment map/list and env_file value-pattern secrets', async () => {
    const root = buildComposeFixture();
    const result = await run('server_config_audit', root, 'server-config', { rules: 'none' });
    expect(validateToolRunResult(result)).toEqual(result);
    const plaintext = observations(result).filter(
      (finding) => finding.data['check'] === 'plaintext-secret',
    );
    expect(
      plaintext.map((finding) => ({
        service: finding.data['service'],
        file: finding.data['file'],
        keyName: finding.data['keyName'],
        maskedValue: finding.data['maskedValue'],
      })),
    ).toEqual([
      {
        service: 'app',
        file: 'docker-compose.yml',
        keyName: 'stripe-live-key',
        maskedValue: maskSecret(secrets.map),
      },
      {
        service: 'app',
        file: 'app.env',
        keyName: 'stripe-live-key',
        maskedValue: maskSecret(secrets.envFile),
      },
      {
        service: 'list',
        file: 'docker-compose.yml',
        keyName: 'stripe-live-key',
        maskedValue: maskSecret(secrets.list),
      },
      {
        service: 'list',
        file: 'docker-compose.yml',
        keyName: 'github-token',
        maskedValue: maskSecret(secrets.github),
      },
    ]);
    for (const finding of plaintext) {
      expect(finding.data['value']).toBeNull();
      expect(finding.evidence[0]?.kind).toBe('location');
      expect((finding.evidence[0]?.snippet ?? '').length).toBeLessThanOrEqual(200);
      expect(finding.evidence[0]?.snippet ?? '').toContain('…');
      expect(finding.evidence[0]?.note?.length ?? 0).toBeLessThanOrEqual(200);
    }
    const serialized = serializeResult(result);
    expectNoRaw(serialized, Object.values(secrets), 'F2 result');
    expect(serialized).toContain(maskSecret(secrets.map));
    expect(serialized).toContain(maskSecret(secrets.envFile));
    expect(serialized).not.toContain('SAFE_SETTING=enabled');
    // SAFE_SETTING is not a sensitive key or pattern match.
    expect(plaintext.some((finding) => finding.data['keyName'] === 'SAFE_SETTING')).toBe(false);
  });

  it('emits matching server-config.compose.plaintext-secret conclusions', async () => {
    const root = buildComposeFixture();
    const result = await run('server_config_audit', root, 'server-config', {
      rules: 'server-config',
    });
    expect(validateToolRunResult(result)).toEqual(result);
    const plaintext = observations(result).filter(
      (finding) => finding.data['check'] === 'plaintext-secret',
    );
    const matched = conclusions(result).filter(
      (finding) => finding.rule?.id === 'server-config.compose.plaintext-secret',
    );
    expect(matched).toHaveLength(plaintext.length);
    for (const finding of matched) {
      expect(finding.references?.length ?? 0).toBeGreaterThan(0);
      const observation = observations(result).find(
        (candidate) => candidate.id === finding.references?.[0],
      );
      expect(observation?.kind).toBe('server-config.compose');
      expect(observation?.data['check']).toBe('plaintext-secret');
      expect(finding.evidence).toEqual(observation?.evidence);
      expect(finding.severity).toBe('high');
      expect(finding.cwe).toEqual(['CWE-798']);
    }
    expectNoRaw(serializeResult(result), Object.values(secrets), 'F2 conclusions');
  });

  it('keeps raw Compose secrets out of CLI --json/human and MCP output', async () => {
    const root = buildComposeFixture();
    const raws = Object.values(secrets);

    const jsonOutcome = spawnSync(
      process.execPath,
      [
        distCli,
        'run',
        'server_config_audit',
        '--target',
        root,
        '--kind',
        'server-config',
        '--args',
        '{"rules":"none"}',
        '--json',
      ],
      { encoding: 'utf8' },
    );
    expect(jsonOutcome.status).toBe(0);
    expect(jsonOutcome.stderr).toBe('');
    expectNoRaw(jsonOutcome.stdout, raws, 'F2 CLI --json');
    const parsed = deserializeResult(jsonOutcome.stdout);
    expect(validateToolRunResult(parsed)).toEqual(parsed);
    expect(jsonOutcome.stdout).toContain(maskSecret(secrets.map));

    const humanOutcome = spawnSync(
      process.execPath,
      [
        distCli,
        'run',
        'server_config_audit',
        '--target',
        root,
        '--kind',
        'server-config',
        '--args',
        '{"rules":"none"}',
      ],
      { encoding: 'utf8' },
    );
    expect(humanOutcome.status).toBe(0);
    expect(humanOutcome.stderr).toBe('');
    expectNoRaw(humanOutcome.stdout, raws, 'F2 CLI human');
    expect(humanOutcome.stdout).toContain(maskSecret(secrets.github));

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    const client = new Client({ name: 'ward-phase6a-f2', version: '0.0.0' });
    await client.connect(transport);
    try {
      const called = await client.callTool({
        name: 'server_config_audit',
        arguments: { target: root, kind: 'server-config', rules: 'none' },
      });
      const callResult = called as CallToolResult;
      expect(callResult.isError).not.toBe(true);
      const block = callResult.content[0];
      if (block === undefined || block.type !== 'text') throw new Error('Expected text block');
      expectNoRaw(block.text, raws, 'F2 MCP text');
      expectNoRaw(JSON.stringify(callResult.structuredContent), raws, 'F2 MCP structured');
      expect(block.text).toContain(maskSecret(secrets.envFile));
    } finally {
      await client.close();
    }
  }, 30000);
});

describe('Phase 6A F3: unified frontend/Electron secret scanning and .env policy', () => {
  const secrets = {
    envToken: 'ViteEnvSecretToken12345',
    envPassword: 'EnvPasswordSecret67890',
    prodToken: 'ViteProdSecretToken12345',
    electronToken: 'ElectronSecretToken12345',
  } as const;

  function buildFrontendFixture(): string {
    const root = makeTempDir();
    writeFixtureFile(
      root,
      '.env',
      [
        'VITE_SECRET_TOKEN=' + secrets.envToken,
        'DB_PASSWORD=' + secrets.envPassword,
        'PUBLIC_TITLE=Hello',
        '',
      ].join('\n'),
    );
    writeFixtureFile(
      root,
      '.env.production',
      [
        'VITE_SECRET_TOKEN=' + secrets.prodToken,
        'VITE_API_URL=https://app.example.invalid',
        '',
      ].join('\n'),
    );
    writeFixtureFile(root, '.env.example', ['VITE_SECRET_TOKEN=your_token_here', ''].join('\n'));
    writeFixtureFile(
      root,
      'src/app.js',
      [
        'const auth = "authentication";',
        'const token = "document.cookie";',
        'export const ok = true;',
        '',
      ].join('\n'),
    );
    return root;
  }

  it('frontend_secret_scan reports VITE_SECRET_TOKEN and other sensitive env assignments masked', async () => {
    const root = buildFrontendFixture();
    const result = await run('frontend_secret_scan', root, 'web-frontend');
    expect(validateToolRunResult(result)).toEqual(result);
    const secretObservations = observations(result);
    expect(secretObservations.every((finding) => finding.kind === 'frontend.secret')).toBe(true);
    expect(
      secretObservations.map((finding) => ({
        file: finding.data['file'],
        keyName: finding.data['keyName'],
        maskedValue: finding.data['maskedValue'],
      })),
    ).toEqual([
      {
        file: '.env',
        keyName: 'VITE_SECRET_TOKEN',
        maskedValue: maskSecret(secrets.envToken),
      },
      {
        file: '.env',
        keyName: 'DB_PASSWORD',
        maskedValue: maskSecret(secrets.envPassword),
      },
      {
        file: '.env.production',
        keyName: 'VITE_SECRET_TOKEN',
        maskedValue: maskSecret(secrets.prodToken),
      },
    ]);
    const serialized = serializeResult(result);
    expectNoRaw(serialized, Object.values(secrets), 'F3 frontend_secret_scan');
    expect(serialized).toContain(maskSecret(secrets.prodToken));
    expect(result.data?.['secretsFound']).toBe(3);
    expect(conclusions(result)).toHaveLength(3);
    for (const conclusion of conclusions(result)) {
      expect(conclusion.rule?.id).toBe('frontend.secret.generic-assignment');
    }
  });

  it('frontend_secret_scan detects a single .env.production file target', async () => {
    const root = buildFrontendFixture();
    const target = path.join(root, '.env.production');
    const result = await run('frontend_secret_scan', target, 'javascript-bundle');
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data?.['secretsFound']).toBe(1);
    const finding = observations(result)[0];
    expect(finding?.data).toMatchObject({
      file: '.env.production',
      patternId: 'generic-assignment',
      keyName: 'VITE_SECRET_TOKEN',
      maskedValue: maskSecret(secrets.prodToken),
    });
    expectNoRaw(serializeResult(result), [secrets.prodToken], 'F3 single .env.production');
  });

  it('frontend_audit keeps .env env-file facts key-name-only while masking text secrets', async () => {
    const root = buildFrontendFixture();
    const result = await run('frontend_audit', root, 'web-frontend');
    expect(validateToolRunResult(result)).toEqual(result);
    expectNoRaw(serializeResult(result), Object.values(secrets), 'F3 frontend_audit');

    const envFiles = observations(result).filter((finding) => finding.kind === 'frontend.env-file');
    expect(
      envFiles.map((finding) => ({
        file: finding.data['file'],
        keyNames: finding.data['keyNames'],
      })),
    ).toEqual([
      { file: '.env', keyNames: ['DB_PASSWORD', 'PUBLIC_TITLE', 'VITE_SECRET_TOKEN'] },
      { file: '.env.production', keyNames: ['VITE_API_URL', 'VITE_SECRET_TOKEN'] },
    ]);
    for (const finding of envFiles) {
      const text = JSON.stringify(finding);
      expectNoRaw(text, Object.values(secrets), 'F3 env-file observation');
    }

    const secretObservations = observations(result).filter(
      (finding) => finding.kind === 'frontend.secret',
    );
    expect(secretObservations).toHaveLength(3);
    const serialized = serializeResult(result);
    expect(serialized).toContain(maskSecret(secrets.envToken));
    expect(serialized).toContain(maskSecret(secrets.envPassword));
    expect(serialized).toContain(maskSecret(secrets.prodToken));
    expect(secretObservations.some((finding) => finding.data['file'] === 'src/app.js')).toBe(false);
  });

  it('electron_audit uses the same extended sensitive-key detection and masks values', async () => {
    const root = makeTempDir();
    writeFixtureFile(
      root,
      'dist/main.js',
      [
        'const auth = "authentication";',
        'const apiToken = "' + secrets.electronToken + '";',
        '',
      ].join('\n'),
    );
    writeFixtureFile(root, 'package.json', JSON.stringify({ name: 'phase6a-electron' }));
    const result = await run('electron_audit', root, 'electron-app', { rules: 'none' });
    expect(validateToolRunResult(result)).toEqual(result);
    const secretObservations = observations(result).filter(
      (finding) => finding.kind === 'electron.secret',
    );
    expect(secretObservations).toHaveLength(1);
    expect(secretObservations[0]?.data).toMatchObject({
      file: 'dist/main.js',
      patternId: 'generic-assignment',
      keyName: 'apiToken',
      maskedValue: maskSecret(secrets.electronToken),
    });
    const serialized = serializeResult(result);
    expectNoRaw(serialized, Object.values(secrets), 'F3 electron_audit');
    expect(serialized).toContain(maskSecret(secrets.electronToken));
  });

  it('keeps frontend env secrets out of CLI --json/human and MCP output', async () => {
    const root = buildFrontendFixture();
    const raws = Object.values(secrets);

    const jsonOutcome = spawnSync(
      process.execPath,
      [
        distCli,
        'run',
        'frontend_secret_scan',
        '--target',
        root,
        '--kind',
        'web-frontend',
        '--json',
      ],
      { encoding: 'utf8' },
    );
    expect(jsonOutcome.status).toBe(0);
    expect(jsonOutcome.stderr).toBe('');
    expectNoRaw(jsonOutcome.stdout, raws, 'F3 CLI --json');
    expect(jsonOutcome.stdout).toContain(maskSecret(secrets.prodToken));

    const humanOutcome = spawnSync(
      process.execPath,
      [distCli, 'run', 'frontend_secret_scan', '--target', root, '--kind', 'web-frontend'],
      { encoding: 'utf8' },
    );
    expect(humanOutcome.status).toBe(0);
    expect(humanOutcome.stderr).toBe('');
    expectNoRaw(humanOutcome.stdout, raws, 'F3 CLI human');

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    const client = new Client({ name: 'ward-phase6a-f3', version: '0.0.0' });
    await client.connect(transport);
    try {
      const called = await client.callTool({
        name: 'frontend_secret_scan',
        arguments: { target: root, kind: 'web-frontend', rules: 'none' },
      });
      const callResult = called as CallToolResult;
      expect(callResult.isError).not.toBe(true);
      const block = callResult.content[0];
      if (block === undefined || block.type !== 'text') throw new Error('Expected text block');
      expectNoRaw(block.text, raws, 'F3 MCP text');
      expectNoRaw(JSON.stringify(callResult.structuredContent), raws, 'F3 MCP structured');
      expect(block.text).toContain(maskSecret(secrets.envPassword));
    } finally {
      await client.close();
    }
  }, 30000);
});

describe('Phase 6A F4: benign extended-assignment noise filtering', () => {
  it('skips benign semantic and same-key values but keeps real secrets masked', async () => {
    const root = makeTempDir();
    const realSecret = 'RealSyntheticSecret12345';
    const target = writeFixtureFile(
      root,
      'config.ts',
      [
        'auth: "authentication";',
        'authScheme: "basic";',
        'token: "document.cookie";',
        'password: "password";',
        'api_token: "' + realSecret + '";',
        '',
      ].join('\n'),
    );
    const result = await run('generic_secret_scan', target, 'generic-file');
    expect(validateToolRunResult(result)).toEqual(result);
    const secretObservations = observations(result);
    expect(
      secretObservations.map((finding) => ({
        keyName: finding.data['keyName'],
        patternId: finding.data['patternId'],
        maskedValue: finding.data['maskedValue'],
      })),
    ).toEqual([
      { keyName: 'authScheme', patternId: 'generic-assignment', maskedValue: '<redacted>' },
      { keyName: 'password', patternId: 'generic-assignment', maskedValue: '<redacted>' },
      {
        keyName: 'api_token',
        patternId: 'generic-assignment',
        maskedValue: maskSecret(realSecret),
      },
    ]);
    expect(conclusions(result)).toHaveLength(1);
    expect(conclusions(result)[0]?.rule?.id).toBe('generic-secrets.generic-assignment');
    expect(conclusions(result)[0]?.references).toEqual([secretObservations[2]?.id]);
    const serialized = serializeResult(result);
    expectNoRaw(serialized, [realSecret], 'F4 generic_secret_scan');
    expect(serialized).not.toContain('auth: "authentication"');
    expect(serialized).not.toContain('token: "document.cookie"');
    expect(serialized).not.toContain('password: "password"');
    expect(serialized).toContain(maskSecret(realSecret));
    // Short benign values remain masked observations only (no conclusion).
    const short = scanSecretsInText('"auth": "true"\n"password": "short"\n', {
      extendedAssignments: true,
    });
    expect(short.matches.map((match) => match.maskedValue)).toEqual(['<redacted>', '<redacted>']);
  });

  it('keeps frontend and electron short masked values as observations without conclusions', async () => {
    const shortSource = ['const password = "short";', 'const auth = "true";', ''].join('\n');

    const frontendRoot = makeTempDir();
    writeFixtureFile(frontendRoot, 'src/app.js', shortSource);
    for (const tool of ['frontend_secret_scan', 'frontend_audit'] as const) {
      const result = await run(tool, frontendRoot, 'web-frontend');
      expect(validateToolRunResult(result)).toEqual(result);
      const shortObservations = observations(result).filter(
        (finding) =>
          finding.kind === 'frontend.secret' && finding.data['maskedValue'] === '<redacted>',
      );
      expect(shortObservations, tool).toHaveLength(2);
      expect(
        conclusions(result).filter(
          (finding) => finding.rule?.id === 'frontend.secret.generic-assignment',
        ),
        tool,
      ).toEqual([]);
      expect(result.data?.['rulesMatched'], tool).toBe(0);
    }

    const electronRoot = makeTempDir();
    writeFixtureFile(electronRoot, 'dist/main.js', shortSource);
    writeFixtureFile(electronRoot, 'package.json', JSON.stringify({ name: 'short-secret-app' }));
    const electron = await run('electron_audit', electronRoot, 'electron-app');
    expect(validateToolRunResult(electron)).toEqual(electron);
    const electronShort = observations(electron).filter(
      (finding) =>
        finding.kind === 'electron.secret' && finding.data['maskedValue'] === '<redacted>',
    );
    expect(electronShort).toHaveLength(2);
    expect(
      conclusions(electron).filter(
        (finding) => finding.rule?.id === 'electron.secret.generic-assignment',
      ),
    ).toEqual([]);
    expect(electron.data?.['rulesMatched']).toBe(0);
  });

  it('does not emit a medium generic-assignment conclusion for auth: "authentication"', async () => {
    const root = makeTempDir();
    const target = writeFixtureFile(root, 'auth.ts', 'const auth = "authentication";\n');
    const result = await run('generic_secret_scan', target, 'generic-file');
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.findings).toEqual([]);
    expect(result.data?.['rulesMatched']).toBe(0);
    expect(result.data?.['returned']).toBe(0);
    expect(serializeResult(result)).not.toContain('const auth = "authentication";');
  });
});
