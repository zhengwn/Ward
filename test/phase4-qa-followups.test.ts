import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { builtinAdapters } from '../src/adapters/index.js';
import { findPlaintextSecretInText } from '../src/adapters/server-config/common.js';
import { serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, ToolRunResult } from '../src/core/types.js';
import { WARD_VERSION } from '../src/core/version.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const AWS_KEY = 'AKIAZ7Q2W8N4R6T1Y3UP';

const registry = createRegistry({ adapters: [...builtinAdapters] });
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-phase4-qa-followups-'));
  tempDirs.push(dir);
  return dir;
}

function writeFixtureFile(root: string, relativePath: string, content: string): string {
  const filePath = path.join(root, relativePath);
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, content);
  return filePath;
}

function runAudit(target: string, args: JsonObject = { rules: 'none' }): Promise<ToolRunResult> {
  return runTool(
    { target, tool: 'server_config_audit', kind: 'server-config', args },
    { registry, now: () => FIXED_NOW, version: WARD_VERSION },
  );
}

function plaintextSecretFindings(result: ToolRunResult): JsonObject[] {
  return result.findings
    .filter(
      (finding) =>
        finding.kind === 'server-config.systemd' || finding.kind === 'server-config.dockerfile',
    )
    .map((finding) => finding.data as JsonObject)
    .filter((data) => data['check'] === 'plaintext-secret');
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('item #24: meta.target.path redaction in core runner', () => {
  it('redacts secret-like target paths in meta without breaking adapter reads', async () => {
    const dir = makeTempDir();
    const targetPath = writeFixtureFile(
      dir,
      AWS_KEY + '.service',
      '[Service]\nUser=root\nExecStart=/bin/true\n',
    );

    const result = await runAudit(targetPath);
    const expectedPath = path.join(dir, 'AKIA\u2026UP.service');

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target.path).toBe(expectedPath);
    expect(result.meta.target.kind).toBe('server-config');
    expect(result.meta.target.sizeBytes).toBe(
      Buffer.byteLength('[Service]\nUser=root\nExecStart=/bin/true\n'),
    );
    expect(result.findings.length).toBeGreaterThan(0);
    for (const finding of result.findings) {
      expect(finding.meta.target.path).toBe(expectedPath);
    }
    expect((result.data as JsonObject)['filesScanned']).toBe(1);
    expect(serializeResult(result)).not.toContain(AWS_KEY);
  });
});

describe('item #24: shell assignment maskedValue trailing punctuation', () => {
  it('trims trailing shell punctuation from unquoted assignment values', () => {
    expect(findPlaintextSecretInText('DB_PASSWORD=hunter2secret; echo done')).toEqual({
      keyName: 'DB_PASSWORD',
      maskedValue: 'hunt\u2026et',
    });
    expect(findPlaintextSecretInText('DB_PASSWORD=hunter2secret;|&,')).toEqual({
      keyName: 'DB_PASSWORD',
      maskedValue: 'hunt\u2026et',
    });
    expect(findPlaintextSecretInText('DB_PASSWORD=${DB_PASSWORD}')).toBeNull();
    expect(findPlaintextSecretInText('DB_PASSWORD=$(cat)')).toBeNull();
    expect(findPlaintextSecretInText('DB_PASSWORD=changeme; echo done')).toBeNull();
    // Quoted values keep literal punctuation.
    expect(findPlaintextSecretInText('DB_PASSWORD="hunter2secret;"')).toEqual({
      keyName: 'DB_PASSWORD',
      maskedValue: 'hunt\u2026t;',
    });
  });

  it('does not leak semicolons into systemd ExecStart maskedValue', async () => {
    const dir = makeTempDir();
    const targetPath = writeFixtureFile(
      dir,
      'app.service',
      [
        '[Service]',
        'User=10001',
        "ExecStart=/bin/sh -c 'API_TOKEN=super-secret-token-1; echo started'",
        '',
      ].join('\n'),
    );

    const result = await runAudit(targetPath);
    const secrets = plaintextSecretFindings(result);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(secrets).toHaveLength(1);
    expect(secrets[0]?.['keyName']).toBe('API_TOKEN');
    expect(secrets[0]?.['maskedValue']).toBe('supe\u2026-1');
    expect(serializeResult(result)).not.toContain('super-secret-token-1');
  });

  it('does not leak semicolons into Dockerfile RUN maskedValue', async () => {
    const dir = makeTempDir();
    const targetPath = writeFixtureFile(
      dir,
      'Dockerfile',
      ['FROM alpine:3.19', 'USER 10001', 'RUN DB_PASSWORD=hunter2secret; echo done', ''].join('\n'),
    );

    const result = await runAudit(targetPath);
    const secrets = plaintextSecretFindings(result);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(secrets).toHaveLength(1);
    expect(secrets[0]?.['keyName']).toBe('DB_PASSWORD');
    expect(secrets[0]?.['maskedValue']).toBe('hunt\u2026et');
    expect(serializeResult(result)).not.toContain('hunter2secret');
  });
});
