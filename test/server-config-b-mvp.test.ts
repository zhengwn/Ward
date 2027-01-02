import { spawn } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { builtinAdapters } from '../src/adapters/index.js';
import { serverConfigAuditTool } from '../src/adapters/server-config/index.js';
import { parseEnvFile } from '../src/adapters/server-config/env-file.js';
import {
  MAX_COMPOSE_EXTENDS_DEPTH,
  MAX_COMPOSE_REFERENCED_FILES,
  MAX_COMPOSE_REFERENCED_FILE_BYTES,
  MAX_COMPOSE_REFERENCED_TOTAL_BYTES,
  MAX_KUBERNETES_LIST_ITEMS,
  MAX_KUBERNETES_LIST_NESTING_DEPTH,
} from '../src/adapters/server-config/references.js';
import { maskSecret } from '../src/adapters/shared/secrets.js';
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
const SERVER_CONFIG_TOOL = 'server_config_audit';
const SERVER_CONFIG_KIND = 'server-config';
const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));
const distMcp = fileURLToPath(new URL('../dist/mcp/server.js', import.meta.url));
const registry = createRegistry({ adapters: [...builtinAdapters] });
const STATIC_LIMITATIONS = serverConfigAuditTool.limitations.length;

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-server-config-b-mvp-'));
  tempDirs.push(dir);
  return dir;
}

function writeFile(root: string, relativePath: string, content: string): string {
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

function runAudit(target: string, args: JsonObject = { rules: 'none' }): Promise<ToolRunResult> {
  return runTool(
    { tool: SERVER_CONFIG_TOOL, target, kind: SERVER_CONFIG_KIND, args },
    { registry, now: () => FIXED_NOW, version: WARD_VERSION },
  );
}

function dynamicLimitations(result: ToolRunResult): string[] {
  return result.limitations.slice(STATIC_LIMITATIONS);
}

function observations(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'observation');
}

function conclusions(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'conclusion');
}

function serializeAll(result: ToolRunResult): string {
  return serializeResult(result);
}

function expectNoRawSecrets(text: string, secrets: readonly string[]): void {
  for (const secret of secrets) {
    expect(text.includes(secret), 'raw secret leaked: ' + secret).toBe(false);
  }
}

function fixture(lines: readonly string[]): string {
  return lines.join('\n') + '\n';
}

describe('parseEnvFile', () => {
  it('parses supported dotenv syntax and reports unsupported lines without raw values', () => {
    const content = [
      '\uFEFF# comment',
      '',
      'PLAIN=value',
      'export EXPORTED=exported-value',
      'DOUBLE="double quoted #{value}"',
      "SINGLE='single # value'",
      'ESCAPED="line1\\nline2\\t\\"quoted\\"" # trailing comment',
      'INLINE=inline-value # inline comment',
      'HASH=abc#def',
      'EMPTY=',
      'not a valid line',
      'BAD KEY=value',
      'UNTERMINATED="oops',
      'TRAILING="ok" extra',
      'CONTINUED=abc\\',
      'export',
    ].join('\n');
    const parsed = parseEnvFile(content);
    expect(parsed.variables.map((entry) => [entry.key, entry.rawValue])).toEqual([
      ['PLAIN', 'value'],
      ['EXPORTED', 'exported-value'],
      ['DOUBLE', 'double quoted #{value}'],
      ['SINGLE', 'single # value'],
      ['ESCAPED', 'line1\nline2\t"quoted"'],
      ['INLINE', 'inline-value'],
      ['HASH', 'abc#def'],
      ['EMPTY', ''],
    ]);
    expect(parsed.variables[0]?.line).toBe(3);
    expect(parsed.variables[0]?.column).toBe(1);
    expect(parsed.variables[1]?.line).toBe(4);
    expect(parsed.variables[1]?.column).toBe(8);
    expect(parsed.limitations.length).toBe(6);
    for (const limitation of parsed.limitations) {
      expect(limitation).toMatch(/^Unsupported \.env syntax at line \d+:/);
      expect(limitation).not.toContain('oops');
      expect(limitation).not.toContain('exported-value');
    }
  });
});

describe('compose env_file resolution', () => {
  it('resolves scalar, array and object env_file forms in the target root with masked secrets only', async () => {
    const root = makeTempDir();
    const envA = 'EnvFileSecretA12345';
    const envB = 'EnvFileSecretB12345';
    const envC = 'EnvFileSecretC12345';
    writeFile(
      root,
      '.env',
      fixture([
        '# root env file',
        'export DB_PASSWORD="' + envA + '"',
        'PLACEHOLDER_SECRET=changeme',
        'EMPTY_SECRET=',
        'SAFE_SETTING=enabled',
        'INLINE_TOKEN=' + envC + ' # inline comment',
      ]),
    );
    writeFile(
      root,
      'secrets.env',
      fixture([
        "API_TOKEN='" + envB + "'",
        'PLACEHOLDER=ok',
        'not a valid line',
        'MALFORMED="unterminated',
      ]),
    );
    writeFile(
      root,
      'docker-compose.yml',
      fixture([
        'services:',
        '  scalar:',
        '    image: nginx:1.27',
        '    user: "1000:1000"',
        '    env_file: .env',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  list:',
        '    image: nginx:1.27',
        '    user: "1000:1000"',
        '    env_file:',
        '      - secrets.env',
        '      - path: optional-missing.env',
        '        required: false',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  object:',
        '    image: nginx:1.27',
        '    user: "1000:1000"',
        '    env_file:',
        '      path: .env',
        '      required: true',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const target = path.join(root, 'docker-compose.yml');
    const result = await runAudit(target);
    expect(validateToolRunResult(result)).toEqual(result);
    const serialized = serializeAll(result);
    expectNoRawSecrets(serialized, [envA, envB, envC]);
    expect(result.meta.target.kind).toBe(SERVER_CONFIG_KIND);

    const secrets = observations(result).filter(
      (finding) => finding.data['check'] === 'plaintext-secret',
    );
    const summary = secrets.map((finding) => ({
      service: finding.data['service'],
      file: finding.data['file'],
      keyName: finding.data['keyName'],
      maskedValue: finding.data['maskedValue'],
      line: finding.data['line'],
      source: finding.evidence[0]?.source,
    }));
    expect(summary).toEqual([
      {
        service: 'scalar',
        file: '.env',
        keyName: 'DB_PASSWORD',
        maskedValue: maskSecret(envA),
        line: 2,
        source: '.env',
      },
      {
        service: 'scalar',
        file: '.env',
        keyName: 'INLINE_TOKEN',
        maskedValue: maskSecret(envC),
        line: 6,
        source: '.env',
      },
      {
        service: 'list',
        file: 'secrets.env',
        keyName: 'API_TOKEN',
        maskedValue: maskSecret(envB),
        line: 1,
        source: 'secrets.env',
      },
      {
        service: 'object',
        file: '.env',
        keyName: 'DB_PASSWORD',
        maskedValue: maskSecret(envA),
        line: 2,
        source: '.env',
      },
      {
        service: 'object',
        file: '.env',
        keyName: 'INLINE_TOKEN',
        maskedValue: maskSecret(envC),
        line: 6,
        source: '.env',
      },
    ]);
    expect(summary.every((item) => item.keyName !== 'SAFE_SETTING')).toBe(true);
    expect(summary.every((item) => item.keyName !== 'PLACEHOLDER_SECRET')).toBe(true);
    expect(result.data).toMatchObject({ filesScanned: 1, truncated: false, parseErrors: 0 });

    const dynamic = dynamicLimitations(result);
    expect(dynamic).toContainEqual(
      expect.stringMatching(/^In \.env file secrets\.env: Unsupported \.env syntax at line 3:/),
    );
    expect(dynamic).toContainEqual(
      expect.stringMatching(/^In \.env file secrets\.env: Unsupported \.env syntax at line 4:/),
    );
    // required: false missing env_file is skipped silently (Compose optional semantics).
    expect(dynamic.join('\n')).not.toContain('optional-missing.env');
    expect(result.data).toMatchObject({ truncated: false });
    for (const evidence of secrets.flatMap((finding) => finding.evidence)) {
      expect(evidence.kind).toBe('location');
      expect((evidence.snippet ?? '').length).toBeLessThanOrEqual(200);
      expect(evidence.snippet).toContain('…');
      expect(evidence.note?.length ?? 0).toBeLessThanOrEqual(200);
    }
    expect(secrets[0]?.evidence[0]?.snippet).toBe('export DB_PASSWORD="' + maskSecret(envA) + '"');
    expect(secrets[1]?.evidence[0]?.snippet).toContain('INLINE_TOKEN=' + maskSecret(envC));

    const withRules = await runAudit(target, {});
    expect(validateToolRunResult(withRules)).toEqual(withRules);
    expectNoRawSecrets(serializeAll(withRules), [envA, envB, envC]);
    const ruleConclusions = conclusions(withRules).filter(
      (finding) => finding.rule?.id === 'server-config.compose.plaintext-secret',
    );
    expect(ruleConclusions.length).toBe(5);
    for (const conclusion of ruleConclusions) {
      expect(conclusion.references?.length).toBeGreaterThan(0);
      expect(conclusion.evidence[0]?.source).toMatch(/^(\.env|secrets\.env)$/);
    }
  });

  it('does not walk .env files as standalone candidates in directory targets', async () => {
    const root = makeTempDir();
    const raw = 'DirectoryEnvSecret12345';
    writeFile(root, 'app/.env', 'DB_PASSWORD=' + raw + '\n');
    writeFile(
      root,
      'app/docker-compose.yml',
      fixture([
        'services:',
        '  web:',
        '    image: nginx:1.27',
        '    env_file: .env',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const result = await runAudit(root);
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toMatchObject({
      filesScanned: 1,
      filesByFormat: { compose: 1 },
    });
    expect(
      observations(result).filter((finding) => finding.data['check'] === 'plaintext-secret'),
    ).toHaveLength(1);
    expectNoRawSecrets(serializeAll(result), [raw]);
    expect(serializeAll(result)).toContain(maskSecret(raw));
    expect(dynamicLimitations(result)).toContain(
      'Skipped 1 other file(s) or entry(ies) excluded by the text-like allowlist or unsupported entry type.',
    );
  });

  it('rejects env_file syntax/options that are not supported with clear limitations', async () => {
    const root = makeTempDir();
    writeFile(root, 'raw.env', 'RAW_SECRET=RawFormatSecret12345\n');
    writeFile(
      root,
      'docker-compose.yml',
      fixture([
        'services:',
        '  web:',
        '    image: nginx:1.27',
        '    env_file:',
        '      - path: raw.env',
        '        format: raw',
        '      - path:',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const result = await runAudit(path.join(root, 'docker-compose.yml'));
    expect(validateToolRunResult(result)).toEqual(result);
    expectNoRawSecrets(serializeAll(result), ['RawFormatSecret12345']);
    const dynamic = dynamicLimitations(result);
    expect(dynamic).toContainEqual(
      expect.stringMatching(
        /Invalid env_file entry in service "web".*only the dotenv env_file format is supported/,
      ),
    );
    expect(dynamic).toContainEqual(
      expect.stringMatching(
        /Invalid env_file entry in service "web".*object form requires a non-empty string path/,
      ),
    );
  });
});

describe('compose extends resolution', () => {
  it('keeps observation order, locations and references across nested source directories', async () => {
    const root = makeTempDir();
    const values = {
      inherited: 'ParentValue67890',
      overridden: 'ReplaceValue34567',
      inline: 'ChildValue12345',
      parentFile: 'ParentEnvTest123',
      childFile: 'ChildEnvTest456',
    };
    writeFile(
      root,
      'defs/base.yml',
      fixture([
        'services:',
        '  base:',
        '    user: "0"',
        '    environment:',
        '      DB_PASSWORD: ' + values.inherited,
        '      API_TOKEN: ' + values.overridden,
        '    env_file: .env',
        '    image: example:latest',
      ]),
    );
    writeFile(root, 'defs/.env', fixture(['# parent', 'DB_TOKEN=' + values.parentFile]));
    writeFile(root, '.env', fixture(['# app', 'export API_KEY=' + values.childFile]));
    const content = fixture([
      'services:',
      '  app:',
      '    extends: { file: defs/base.yml, service: base }',
      '    environment:',
      '      - API_TOKEN=' + values.inline,
      '    env_file: [.env, defs/.env]',
    ]);
    const target = writeFile(root, 'compose.yml', content);
    const result = await runAudit(target, { rules: 'server-config' });
    expectNoRawSecrets(serializeAll(result), Object.values(values));
    expect(dynamicLimitations(result)).toEqual([]);
    expect(result.data).toMatchObject({
      filesScanned: 1,
      bytesRead: Buffer.byteLength(content),
      parseErrors: 0,
      truncated: false,
      observations: { compose: 7 },
      rulesMatched: 7,
    });
    const expected = [
      ['root-user', undefined, 'defs/base.yml', 3, 5],
      ['plaintext-secret', 'DB_PASSWORD', 'defs/base.yml', 5, 7],
      ['plaintext-secret', 'API_TOKEN', 'compose.yml', 5, 9],
      ['plaintext-secret', 'DB_TOKEN', 'defs/.env', 2, 1],
      ['plaintext-secret', 'API_KEY', '.env', 2, 8],
      ['latest-image', undefined, 'defs/base.yml', 8, 5],
      ['missing-healthcheck', undefined, 'compose.yml', 2, 3],
    ] as const;
    const observed = observations(result);
    expect(observed).toHaveLength(expected.length);
    expected.forEach(([check, keyName, file, line, column], index) => {
      const finding = observed[index]!;
      expect(finding.id).toBe(`server_config_audit:obs:compose-${index + 1}`);
      expect(finding.data).toMatchObject({ service: 'app', check, file, line, column });
      if (keyName) expect(finding.data).toMatchObject({ keyName });
      else expect(finding.data).not.toHaveProperty('keyName');
      expect(finding.evidence[0]).toMatchObject({
        kind: 'location',
        source: file,
        location: { line, column },
      });
    });
    expect(
      conclusions(result).map(({ references, evidence }) => ({ references, evidence })),
    ).toEqual(observed.map(({ id, evidence }) => ({ references: [id], evidence })));
  });

  it('merges same-file extends with base fields, overrides and environment/sequence merging', async () => {
    const root = makeTempDir();
    const baseSecret = 'BaseMapSecret12345';
    const overriddenSecret = 'OverriddenSecret12345';
    const childSecret = 'ChildTokenSecret12345';
    writeFile(
      root,
      'docker-compose.yml',
      fixture([
        'services:',
        '  base:',
        '    image: nginx:latest',
        '    privileged: true',
        '    user: root',
        '    cap_add:',
        '      - SYS_ADMIN',
        '    volumes:',
        '      - /var/run/docker.sock:/var/run/docker.sock',
        '    environment:',
        '      DB_PASSWORD: ' + baseSecret,
        '      BASE_ONLY: keep-me',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  child:',
        '    extends: base',
        '    image: nginx:1.27',
        '    user: "1000:1000"',
        '    environment:',
        '      API_TOKEN: ' + childSecret,
        '      DB_PASSWORD: ' + overriddenSecret,
      ]),
    );
    const result = await runAudit(path.join(root, 'docker-compose.yml'));
    expect(validateToolRunResult(result)).toEqual(result);
    expectNoRawSecrets(serializeAll(result), [baseSecret, overriddenSecret, childSecret]);
    const childFindings = observations(result).filter(
      (finding) => finding.data['service'] === 'child',
    );
    const checks = childFindings.map((finding) => finding.data['check']).sort();
    expect(checks).toEqual([
      'dangerous-capability',
      'docker-sock',
      'plaintext-secret',
      'plaintext-secret',
      'privileged',
    ]);
    expect(childFindings.some((finding) => finding.data['check'] === 'root-user')).toBe(false);
    expect(childFindings.some((finding) => finding.data['check'] === 'latest-image')).toBe(false);
    expect(childFindings.some((finding) => finding.data['check'] === 'missing-healthcheck')).toBe(
      false,
    );
    const childSecrets = childFindings
      .filter((finding) => finding.data['check'] === 'plaintext-secret')
      .map((finding) => ({
        keyName: finding.data['keyName'],
        maskedValue: finding.data['maskedValue'],
        line: finding.data['line'],
        snippet: finding.evidence[0]?.snippet,
      }));
    expect(childSecrets).toEqual([
      {
        keyName: 'DB_PASSWORD',
        maskedValue: maskSecret(overriddenSecret),
        line: 21,
        snippet: 'DB_PASSWORD: ' + maskSecret(overriddenSecret),
      },
      {
        keyName: 'API_TOKEN',
        maskedValue: maskSecret(childSecret),
        line: 20,
        snippet: 'API_TOKEN: ' + maskSecret(childSecret),
      },
    ]);
    for (const finding of childFindings) {
      expect(finding.evidence[0]?.source).toBe('docker-compose.yml');
    }
    expect(dynamicLimitations(result)).toEqual([]);
  });

  it('merges cross-file extends relative to the target root and keeps referenced-file provenance', async () => {
    const root = makeTempDir();
    const baseSecret = 'BaseFileSecret12345';
    const childSecret = 'ChildFileToken12345';
    writeFile(
      root,
      'base-services.yml',
      fixture([
        'services:',
        '  api-base:',
        '    image: nginx:latest',
        '    user: root',
        '    environment:',
        '      DB_PASSWORD: ' + baseSecret,
        '    healthcheck:',
        '      disable: true',
      ]),
    );
    writeFile(
      root,
      'docker-compose.yml',
      fixture([
        'services:',
        '  api:',
        '    extends:',
        '      file: base-services.yml',
        '      service: api-base',
        '    image: nginx:1.27',
        '    environment:',
        '      API_TOKEN: ' + childSecret,
        '  child-of-api:',
        '    extends: api',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const result = await runAudit(path.join(root, 'docker-compose.yml'));
    expect(validateToolRunResult(result)).toEqual(result);
    expectNoRawSecrets(serializeAll(result), [baseSecret, childSecret]);
    const apiFindings = observations(result).filter((finding) => finding.data['service'] === 'api');
    expect(apiFindings.map((finding) => finding.data['check']).sort()).toEqual([
      'missing-healthcheck',
      'plaintext-secret',
      'plaintext-secret',
      'root-user',
    ]);
    const inheritedSecret = apiFindings.find(
      (finding) => finding.data['keyName'] === 'DB_PASSWORD',
    );
    expect(inheritedSecret?.data).toMatchObject({
      file: 'base-services.yml',
      line: 6,
      service: 'api',
      keyName: 'DB_PASSWORD',
      maskedValue: maskSecret(baseSecret),
    });
    expect(inheritedSecret?.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'base-services.yml',
      location: { line: 6, column: 7 },
      snippet: 'DB_PASSWORD: ' + maskSecret(baseSecret),
    });
    const inheritedHealthcheck = apiFindings.find(
      (finding) => finding.data['check'] === 'missing-healthcheck',
    );
    expect(inheritedHealthcheck?.data).toMatchObject({
      file: 'base-services.yml',
      line: 8,
      value: 'disabled',
    });
    expect(inheritedHealthcheck?.evidence[0]?.source).toBe('base-services.yml');
    const childFindings = observations(result).filter(
      (finding) => finding.data['service'] === 'child-of-api',
    );
    expect(childFindings.some((finding) => finding.data['keyName'] === 'DB_PASSWORD')).toBe(true);
    expect(
      childFindings.some(
        (finding) =>
          finding.data['check'] === 'missing-healthcheck' && finding.data['value'] === 'missing',
      ),
    ).toBe(false);
    expect(
      childFindings.some(
        (finding) =>
          finding.data['check'] === 'missing-healthcheck' && finding.data['value'] === 'disabled',
      ),
    ).toBe(true);
    expect(dynamicLimitations(result)).toEqual([]);
  });

  it('notes duplicate findings when a directory scan audits a base Compose file standalone and via extends', async () => {
    const root = makeTempDir();
    writeFile(
      root,
      'base.yml',
      fixture([
        'services:',
        '  base:',
        '    privileged: true',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    writeFile(
      root,
      'docker-compose.yml',
      fixture([
        'services:',
        '  web:',
        '    extends:',
        '      file: base.yml',
        '      service: base',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const result = await runAudit(root, { rules: 'none' });
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toMatchObject({
      filesScanned: 2,
      filesByFormat: { compose: 2 },
    });
    const privileged = observations(result).filter(
      (finding) => finding.data['check'] === 'privileged',
    );
    expect(
      privileged.map((finding) => [
        finding.data['service'],
        finding.data['file'],
        finding.evidence[0]?.source,
      ]),
    ).toEqual([
      ['base', 'base.yml', 'base.yml'],
      ['web', 'base.yml', 'base.yml'],
    ]);
    expect(privileged[0]?.id).not.toBe(privileged[1]?.id);
    expect(dynamicLimitations(result)).toContainEqual(
      expect.stringContaining('Compose extends findings may be duplicated in directory targets'),
    );

    const single = await runAudit(path.join(root, 'docker-compose.yml'), { rules: 'none' });
    expect(dynamicLimitations(single)).toEqual([]);
  });

  it('merges env_file across extends for scalar+scalar, object+object, seq+scalar, scalar+seq and seq+seq forms', async () => {
    const root = makeTempDir();
    const baseSecret = 'BaseEnvSecret12345';
    const childSecret = 'ChildEnvSecret12345';
    writeFile(root, 'base.env', 'DB_PASSWORD=' + baseSecret + '\n');
    writeFile(root, 'child.env', 'API_TOKEN=' + childSecret + '\n');
    writeFile(
      root,
      'base.yml',
      fixture([
        'services:',
        '  baseScalar:',
        '    image: nginx:1.27',
        '    env_file: base.env',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  baseSeq:',
        '    image: nginx:1.27',
        '    env_file:',
        '      - base.env',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  baseObject:',
        '    image: nginx:1.27',
        '    env_file:',
        '      path: base.env',
        '      required: true',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const children: Array<{ name: string; extendsName: string; envFileLines: string[] }> = [
      {
        name: 'scalarScalar',
        extendsName: 'baseScalar',
        envFileLines: ['    env_file: child.env'],
      },
      {
        name: 'objectObject',
        extendsName: 'baseObject',
        envFileLines: ['    env_file:', '      path: child.env', '      required: true'],
      },
      {
        name: 'seqScalar',
        extendsName: 'baseSeq',
        envFileLines: ['    env_file: child.env'],
      },
      {
        name: 'scalarSeq',
        extendsName: 'baseScalar',
        envFileLines: ['    env_file:', '      - child.env'],
      },
      {
        name: 'seqSeq',
        extendsName: 'baseSeq',
        envFileLines: ['    env_file:', '      - child.env'],
      },
    ];
    const lines: string[] = ['services:'];
    for (const child of children) {
      lines.push(
        '  ' + child.name + ':',
        '    extends:',
        '      file: base.yml',
        '      service: ' + child.extendsName,
        '    image: nginx:1.27',
        ...child.envFileLines,
      );
    }
    writeFile(root, 'docker-compose.yml', fixture(lines));
    const result = await runAudit(path.join(root, 'docker-compose.yml'));
    expect(validateToolRunResult(result)).toEqual(result);
    expectNoRawSecrets(serializeAll(result), [baseSecret, childSecret]);
    expect(observations(result)).toHaveLength(children.length * 2);
    for (const child of children) {
      const secrets = observations(result)
        .filter(
          (finding) =>
            finding.data['service'] === child.name && finding.data['check'] === 'plaintext-secret',
        )
        .map((finding) => ({
          keyName: finding.data['keyName'],
          file: finding.data['file'],
          maskedValue: finding.data['maskedValue'],
          source: finding.evidence[0]?.source,
        }));
      expect(secrets, child.name).toEqual([
        {
          keyName: 'DB_PASSWORD',
          file: 'base.env',
          maskedValue: maskSecret(baseSecret),
          source: 'base.env',
        },
        {
          keyName: 'API_TOKEN',
          file: 'child.env',
          maskedValue: maskSecret(childSecret),
          source: 'child.env',
        },
      ]);
    }
    expect(dynamicLimitations(result)).toEqual([]);
  });

  it('masks multi-line YAML scalar environment secrets in inline and extended base services', async () => {
    const root = makeTempDir();
    const inlinePart1 = 'InlineMultiPart1';
    const inlinePart2 = 'InlineMultiPart2';
    const inlineFull = inlinePart1 + ' ' + inlinePart2;
    const basePart1 = 'BaseMultiPart1';
    const basePart2 = 'BaseMultiPart2';
    const baseFull = basePart1 + ' ' + basePart2;
    writeFile(
      root,
      'base.yml',
      fixture([
        'services:',
        '  base:',
        '    image: nginx:1.27',
        '    user: "1000:1000"',
        '    environment:',
        '      DB_PASSWORD: ' + basePart1,
        '        ' + basePart2,
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    writeFile(
      root,
      'docker-compose.yml',
      fixture([
        'services:',
        '  inline:',
        '    image: nginx:1.27',
        '    user: "1000:1000"',
        '    environment:',
        '      DB_PASSWORD: ' + inlinePart1,
        '        ' + inlinePart2,
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  inherited:',
        '    extends:',
        '      file: base.yml',
        '      service: base',
        '    image: nginx:1.27',
      ]),
    );
    const result = await runAudit(path.join(root, 'docker-compose.yml'));
    expect(validateToolRunResult(result)).toEqual(result);
    const serialized = serializeAll(result);
    for (const raw of [inlinePart1, inlinePart2, inlineFull, basePart1, basePart2, baseFull]) {
      expect(serialized.includes(raw), 'raw multiline scalar leaked: ' + raw).toBe(false);
    }
    const secrets = observations(result)
      .filter((finding) => finding.data['check'] === 'plaintext-secret')
      .map((finding) => ({
        service: finding.data['service'],
        file: finding.data['file'],
        keyName: finding.data['keyName'],
        maskedValue: finding.data['maskedValue'],
        snippet: finding.evidence[0]?.snippet,
      }));
    expect(secrets).toEqual([
      {
        service: 'inline',
        file: 'docker-compose.yml',
        keyName: 'DB_PASSWORD',
        maskedValue: maskSecret(inlineFull),
        snippet: 'DB_PASSWORD: ' + maskSecret(inlineFull),
      },
      {
        service: 'inherited',
        file: 'base.yml',
        keyName: 'DB_PASSWORD',
        maskedValue: maskSecret(baseFull),
        snippet: 'DB_PASSWORD: ' + maskSecret(baseFull),
      },
    ]);
    expect(dynamicLimitations(result)).toEqual([]);
  });

  it('detects same-file and cross-file extends cycles and excessive depth without crashing', async () => {
    const root = makeTempDir();
    writeFile(
      root,
      'a.yml',
      fixture([
        'services:',
        '  a:',
        '    extends: b',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  b:',
        '    extends: a',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const cycleSame = await runAudit(path.join(root, 'a.yml'));
    expect(validateToolRunResult(cycleSame)).toEqual(cycleSame);
    expect(dynamicLimitations(cycleSame)).toContainEqual(
      expect.stringMatching(/Compose service extends cycle detected at "(a|b)" in a\.yml/),
    );
    expect(cycleSame.data).toMatchObject({ parseErrors: 0, truncated: false });

    writeFile(
      root,
      'main.yml',
      fixture([
        'services:',
        '  main:',
        '    extends:',
        '      file: other.yml',
        '      service: other',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    writeFile(
      root,
      'other.yml',
      fixture([
        'services:',
        '  other:',
        '    extends:',
        '      file: main.yml',
        '      service: main',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const cycleCross = await runAudit(path.join(root, 'main.yml'));
    expect(validateToolRunResult(cycleCross)).toEqual(cycleCross);
    expect(dynamicLimitations(cycleCross)).toContainEqual(
      expect.stringMatching(/Compose service extends cycle detected at "main" in main\.yml/),
    );
    expect(cycleCross.data).toMatchObject({ parseErrors: 0, truncated: false });

    const chainLines = ['services:'];
    chainLines.push(
      '  s0:',
      '    environment:',
      '      DB_PASSWORD: DeepChainSecret12345',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
    );
    for (let index = 1; index <= MAX_COMPOSE_EXTENDS_DEPTH + 2; index += 1) {
      chainLines.push(
        '  s' + String(index) + ':',
        '    extends: s' + String(index - 1),
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      );
    }
    writeFile(root, 'deep.yml', fixture(chainLines));
    const deep = await runAudit(path.join(root, 'deep.yml'));
    expect(validateToolRunResult(deep)).toEqual(deep);
    expect(deep.data).toMatchObject({ truncated: true });
    expect(dynamicLimitations(deep)).toContainEqual(
      expect.stringMatching(
        new RegExp(
          'Compose extends depth limit \\(' + String(MAX_COMPOSE_EXTENDS_DEPTH) + '\\) exceeded',
        ),
      ),
    );
    expectNoRawSecrets(serializeAll(deep), ['DeepChainSecret12345']);
  });

  it('reports missing services and malformed referenced YAML as limitations and parse errors', async () => {
    const root = makeTempDir();
    writeFile(root, 'broken.yml', 'services:\n  base: [unclosed\n');
    writeFile(root, 'empty.yml', '# only comments\n');
    writeFile(root, 'good.yml', 'services:\n  present:\n    image: nginx:1.27\n');
    writeFile(
      root,
      'docker-compose.yml',
      fixture([
        'services:',
        '  missingService:',
        '    extends:',
        '      file: good.yml',
        '      service: nope',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  malformed:',
        '    extends:',
        '      file: broken.yml',
        '      service: base',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  empty:',
        '    extends:',
        '      file: empty.yml',
        '      service: base',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  badEntry:',
        '    extends: {}',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const result = await runAudit(path.join(root, 'docker-compose.yml'));
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toMatchObject({ parseErrors: 2, truncated: false });
    const dynamic = dynamicLimitations(result);
    expect(dynamic).toContain(
      'Extended service "nope" was not found in good.yml; inheritance was skipped.',
    );
    expect(dynamic).toContainEqual(expect.stringMatching(/^Failed to parse YAML in broken\.yml: /));
    expect(dynamic).toContain('Failed to parse YAML in empty.yml: no YAML document found');
    expect(dynamic).toContainEqual(
      expect.stringMatching(/Invalid extends entry in service "badEntry" in docker-compose\.yml/),
    );
    expect(dynamic.join('\n')).not.toContain('unclosed');
  });
});

describe('compose referenced-file security boundary and caps', () => {
  it('never reads absolute, escaping or symlink-outside references and keeps sentinel secrets out', async () => {
    const parent = makeTempDir();
    const root = path.join(parent, 'root');
    const outside = path.join(parent, 'outside');
    mkdirSync(path.join(root, 'app'), { recursive: true });
    mkdirSync(outside, { recursive: true });
    const sentinelSecret = 'OutsideSentinelSecret12345';
    const sentinelEnv = writeFile(outside, 'sentinel.env', 'DB_PASSWORD=' + sentinelSecret + '\n');
    const sentinelCompose = writeFile(
      outside,
      'sentinel.yml',
      fixture(['services:', '  base:', '    environment:', '      DB_PASSWORD: ' + sentinelSecret]),
    );
    chmodSync(sentinelEnv, 0o000);
    chmodSync(sentinelCompose, 0o000);
    writeFile(
      root,
      'app/docker-compose.yml',
      fixture([
        'services:',
        '  escape:',
        '    env_file:',
        '      - ../../outside/sentinel.env',
        '      - ' + sentinelEnv,
        '      - link.env',
        '      - broken.link',
        '    extends:',
        '      file: ../../outside/sentinel.yml',
        '      service: base',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  absExtends:',
        '    extends:',
        '      file: ' + sentinelCompose,
        '      service: base',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  symlinkExtends:',
        '    extends:',
        '      file: link.yml',
        '      service: base',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '  loop:',
        '    env_file: loop.env',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    symlinkSync(sentinelEnv, path.join(root, 'app/link.env'));
    symlinkSync(sentinelCompose, path.join(root, 'app/link.yml'));
    symlinkSync(path.join(root, 'app/missing-target'), path.join(root, 'app/broken.link'));
    symlinkSync(path.join(root, 'app/loop2.env'), path.join(root, 'app/loop.env'));
    symlinkSync(path.join(root, 'app/loop.env'), path.join(root, 'app/loop2.env'));

    const result = await runAudit(path.join(root, 'app/docker-compose.yml'));
    expect(validateToolRunResult(result)).toEqual(result);
    const serialized = serializeAll(result);
    expectNoRawSecrets(serialized, [sentinelSecret]);
    expect(result.data).toMatchObject({ truncated: false, parseErrors: 0 });
    const dynamic = dynamicLimitations(result).join('\n');
    expect(dynamic).toContain('../../outside/sentinel.env');
    expect(dynamic).toContain('resolves outside the target root (including symbolic links)');
    expect(dynamic).toContain(sentinelEnv);
    expect(dynamic).toContain('absolute paths are not allowed');
    expect(dynamic).toContain('link.env');
    expect(dynamic).toContain('link.yml');
    expect(dynamic).toContain('broken.link');
    expect(dynamic).toContain('file not found (or broken symbolic link)');
    expect(dynamic).toContain('loop.env');
    expect(dynamic).toContain('could not be read');
    expect(result.findings).toHaveLength(0);
  });

  it('skips missing, directory, binary, oversize and malformed references with explicit limitations', async () => {
    const root = makeTempDir();
    mkdirSync(path.join(root, 'dir.env'));
    writeFile(root, 'binary.env', 'DB_PASSWORD=BinarySecret12345\u0000\n');
    writeFile(
      root,
      'huge.env',
      'DB_PASSWORD=' + 'x'.repeat(MAX_COMPOSE_REFERENCED_FILE_BYTES) + '\n',
    );
    writeFile(root, 'malformed.env', 'VALID=ok\nnot a valid line\nBAD="unterminated\n');
    writeFile(
      root,
      'docker-compose.yml',
      fixture([
        'services:',
        '  web:',
        '    image: nginx:1.27',
        '    env_file:',
        '      - missing.env',
        '      - dir.env',
        '      - binary.env',
        '      - huge.env',
        '      - malformed.env',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const result = await runAudit(path.join(root, 'docker-compose.yml'));
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toMatchObject({ truncated: true, parseErrors: 0 });
    expectNoRawSecrets(serializeAll(result), ['BinarySecret12345', 'x'.repeat(64)]);
    const dynamic = dynamicLimitations(result).join('\n');
    expect(dynamic).toContain('missing.env');
    expect(dynamic).toContain('file not found (or broken symbolic link)');
    expect(dynamic).toContain('dir.env');
    expect(dynamic).toContain('not a regular file');
    expect(dynamic).toContain('binary.env');
    expect(dynamic).toContain('binary file (NUL byte in the first 8192 bytes)');
    expect(dynamic).toContain('huge.env');
    expect(dynamic).toContain(
      'larger than MAX_COMPOSE_REFERENCED_FILE_BYTES=' +
        String(MAX_COMPOSE_REFERENCED_FILE_BYTES) +
        ' bytes',
    );
    expect(dynamic).toContain('In .env file malformed.env: Unsupported .env syntax at line 2');
    expect(dynamic).toContain('In .env file malformed.env: Unsupported .env syntax at line 3');
  });

  it('enforces referenced file and total byte caps with data.truncated and limitations', async () => {
    const fileCapRoot = makeTempDir();
    const fileCapNames: string[] = [];
    for (let index = 0; index < MAX_COMPOSE_REFERENCED_FILES + 1; index += 1) {
      const name = 'env' + String(index) + '.env';
      writeFile(fileCapRoot, name, 'PLAIN=ok\n');
      fileCapNames.push(name);
    }
    writeFile(
      fileCapRoot,
      'docker-compose.yml',
      fixture([
        'services:',
        '  web:',
        '    image: nginx:1.27',
        '    env_file:',
        ...fileCapNames.map((name) => '      - ' + name),
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const fileCap = await runAudit(path.join(fileCapRoot, 'docker-compose.yml'));
    expect(validateToolRunResult(fileCap)).toEqual(fileCap);
    expect(fileCap.data).toMatchObject({ truncated: true });
    expect(dynamicLimitations(fileCap)).toContain(
      'Referenced-file limit (' +
        String(MAX_COMPOSE_REFERENCED_FILES) +
        ') reached; remaining compose references were skipped.',
    );

    const byteCapRoot = makeTempDir();
    const chunk = '#' + 'a'.repeat(39) + '\n';
    const padding = chunk.repeat(6250);
    const byteFileNames: string[] = [];
    for (let index = 0; index < 5; index += 1) {
      const name = 'bytes' + String(index) + '.env';
      const secret = 'DB_PASSWORD=ByteCapSecret' + String(index) + '12345\n';
      const content = secret + padding;
      expect(Buffer.byteLength(content, 'utf8')).toBeLessThanOrEqual(
        MAX_COMPOSE_REFERENCED_FILE_BYTES,
      );
      writeFile(byteCapRoot, name, content);
      byteFileNames.push(name);
    }
    writeFile(
      byteCapRoot,
      'docker-compose.yml',
      fixture([
        'services:',
        '  web:',
        '    image: nginx:1.27',
        '    env_file:',
        ...byteFileNames.map((name) => '      - ' + name),
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    const byteCap = await runAudit(path.join(byteCapRoot, 'docker-compose.yml'));
    expect(validateToolRunResult(byteCap)).toEqual(byteCap);
    expect(byteCap.data).toMatchObject({ truncated: true });
    expect(dynamicLimitations(byteCap)).toContain(
      'Referenced-file byte limit (' +
        String(MAX_COMPOSE_REFERENCED_TOTAL_BYTES) +
        ') reached; remaining compose references were skipped.',
    );
  });
});

describe('Kubernetes kind: List and JSON manifests', () => {
  it('expands top-level and nested kind: List items with correct kinds, names, sources and positions', async () => {
    const root = makeTempDir();
    const rawSecret = 'ListEnvSecret12345';
    writeFile(
      root,
      'list.yaml',
      fixture([
        'apiVersion: v1',
        'kind: ConfigMap',
        'metadata:',
        '  name: ignored',
        'data:',
        '  key: value',
        '---',
        'apiVersion: v1',
        'kind: List',
        'items:',
        '  - apiVersion: v1',
        '    kind: Pod',
        '    metadata:',
        '      name: p1',
        '    spec:',
        '      hostPID: true',
        '      containers:',
        '        - name: app',
        '          env:',
        '            - name: DB_PASSWORD',
        '              value: ' + rawSecret,
        '  - apiVersion: apps/v1',
        '    kind: Deployment',
        '    metadata:',
        '      name: d1',
        '    spec:',
        '      template:',
        '        spec:',
        '          containers:',
        '            - name: web',
        '              securityContext:',
        '                privileged: true',
        '  - apiVersion: v1',
        '    kind: List',
        '    items:',
        '      - apiVersion: v1',
        '        kind: Pod',
        '        metadata:',
        '          name: nested-pod',
        '        spec:',
        '          hostNetwork: true',
        '          containers:',
        '            - name: nested-app',
        '  - kind: BrokenItem',
        '  - apiVersion: v1',
        '    kind: ConfigMap',
        '    metadata:',
        '      name: cm',
        '  - apiVersion: v1',
        '    kind: List',
        '    items: []',
      ]),
    );
    const result = await runAudit(path.join(root, 'list.yaml'));
    expect(validateToolRunResult(result)).toEqual(result);
    expectNoRawSecrets(serializeAll(result), [rawSecret]);
    expect(result.data).toMatchObject({ filesScanned: 1, parseErrors: 0, truncated: false });
    const listFindings = observations(result);
    expect(
      listFindings.map((finding) => ({
        documentIndex: finding.data['documentIndex'],
        kind: finding.data['kind'],
        name: finding.data['name'],
        check: finding.data['check'],
        line: finding.data['line'],
        value: finding.data['value'],
      })),
    ).toEqual([
      {
        documentIndex: 1,
        kind: 'Pod',
        name: 'p1',
        check: 'host-namespace',
        line: 16,
        value: 'hostPID',
      },
      {
        documentIndex: 1,
        kind: 'Pod',
        name: 'p1',
        check: 'missing-run-as-non-root',
        line: 18,
        value: 'container app',
      },
      {
        documentIndex: 1,
        kind: 'Pod',
        name: 'p1',
        check: 'secret-plaintext',
        line: 20,
        value: 'env DB_PASSWORD',
      },
      {
        documentIndex: 1,
        kind: 'Deployment',
        name: 'd1',
        check: 'privileged',
        line: 32,
        value: 'true',
      },
      {
        documentIndex: 1,
        kind: 'Deployment',
        name: 'd1',
        check: 'missing-run-as-non-root',
        line: 30,
        value: 'container web',
      },
      {
        documentIndex: 1,
        kind: 'Pod',
        name: 'nested-pod',
        check: 'host-namespace',
        line: 41,
        value: 'hostNetwork',
      },
      {
        documentIndex: 1,
        kind: 'Pod',
        name: 'nested-pod',
        check: 'missing-run-as-non-root',
        line: 43,
        value: 'container nested-app',
      },
    ]);
    for (const finding of listFindings) {
      expect(finding.data['file']).toBe('list.yaml');
      expect(finding.evidence[0]).toMatchObject({ kind: 'location', source: 'list.yaml' });
    }
    expect(listFindings[2]?.data['maskedValue']).toBe(maskSecret(rawSecret));
    expect(listFindings[2]?.evidence[0]?.source).toBe('list.yaml');
    expect(dynamicLimitations(result)).toEqual([
      'Skipped 1 item(s) in Kubernetes kind: List without string apiVersion and kind.',
    ]);
  });

  it('handles malformed or missing List items and enforces List nesting and item caps', async () => {
    const root = makeTempDir();
    writeFile(
      root,
      'bad-list.yaml',
      fixture([
        'apiVersion: v1',
        'kind: List',
        'items: not-a-list',
        '---',
        'apiVersion: v1',
        'kind: List',
        'metadata:',
        '  name: no-items',
        '---',
        'apiVersion: v1',
        'kind: List',
        'items:',
        '  - null',
      ]),
    );
    const bad = await runAudit(path.join(root, 'bad-list.yaml'));
    expect(validateToolRunResult(bad)).toEqual(bad);
    expect(bad.findings).toEqual([]);
    expect(dynamicLimitations(bad)).toEqual([
      'Kubernetes kind: List items is not a sequence; the wrapper was skipped.',
      'Kubernetes kind: List has no items sequence; the wrapper was skipped.',
      'Skipped 1 item(s) in Kubernetes kind: List without string apiVersion and kind.',
    ]);

    let nested =
      'apiVersion: v1\nkind: Pod\nmetadata:\n  name: leaf\nspec:\n  hostPID: true\n  containers:\n    - name: app\n';
    for (let depth = 0; depth < MAX_KUBERNETES_LIST_NESTING_DEPTH + 1; depth += 1) {
      const indented = nested
        .trimEnd()
        .split('\n')
        .map((line) => '  ' + line)
        .join('\n');
      nested =
        'apiVersion: v1\nkind: List\nitems:\n  - ' +
        indented.slice(2).replace(/\n/g, '\n  ') +
        '\n';
    }
    writeFile(root, 'deep-list.yaml', nested);
    const deep = await runAudit(path.join(root, 'deep-list.yaml'));
    expect(validateToolRunResult(deep)).toEqual(deep);
    expect(deep.data).toMatchObject({ truncated: true });
    expect(dynamicLimitations(deep)).toContainEqual(
      expect.stringMatching(
        new RegExp(
          'Kubernetes kind: List nesting depth limit \\(' +
            String(MAX_KUBERNETES_LIST_NESTING_DEPTH) +
            '\\) exceeded',
        ),
      ),
    );
    expect(deep.findings).toEqual([]);

    const itemLines = ['apiVersion: v1', 'kind: List', 'items:'];
    for (let index = 0; index < MAX_KUBERNETES_LIST_ITEMS + 1; index += 1) {
      itemLines.push(
        '  - apiVersion: v1',
        '    kind: ConfigMap',
        '    metadata:',
        '      name: cm' + String(index),
      );
    }
    writeFile(root, 'items-cap.yaml', fixture(itemLines));
    const capped = await runAudit(path.join(root, 'items-cap.yaml'));
    expect(validateToolRunResult(capped)).toEqual(capped);
    expect(capped.data).toMatchObject({ truncated: true, observations: { kubernetes: 0 } });
    expect(dynamicLimitations(capped)).toContain(
      'Kubernetes kind: List item limit (' +
        String(MAX_KUBERNETES_LIST_ITEMS) +
        ') reached; remaining items were skipped.',
    );
  });

  it('classifies and audits JSON Kubernetes manifests (including List and .yaml JSON content) with masked secrets', async () => {
    const root = makeTempDir();
    const rawSecret = 'JsonEnvSecret12345';
    const secretManifest = {
      apiVersion: 'v1',
      kind: 'Pod',
      metadata: { name: 'json-pod' },
      spec: {
        hostPID: true,
        containers: [
          {
            name: 'app',
            securityContext: { privileged: true },
            env: [{ name: 'DB_PASSWORD', value: rawSecret }],
          },
        ],
      },
    };
    const manifestPath = writeFile(
      root,
      'manifest.json',
      JSON.stringify(secretManifest, null, 2) + '\n',
    );
    const result = await runAudit(manifestPath);
    expect(validateToolRunResult(result)).toEqual(result);
    expectNoRawSecrets(serializeAll(result), [rawSecret]);
    expect(result.data).toMatchObject({
      filesScanned: 1,
      filesByFormat: { kubernetes: 1 },
      parseErrors: 0,
      truncated: false,
    });
    const findings = observations(result);
    const checks = findings.map((finding) => ({
      check: finding.data['check'],
      kind: finding.data['kind'],
      name: finding.data['name'],
      line: finding.data['line'],
      snippet: finding.evidence[0]?.snippet,
    }));
    expect(checks).toEqual([
      {
        check: 'host-namespace',
        kind: 'Pod',
        name: 'json-pod',
        line: 8,
        snippet: '"hostPID": true,',
      },
      {
        check: 'privileged',
        kind: 'Pod',
        name: 'json-pod',
        line: 13,
        snippet: '"privileged": true',
      },
      {
        check: 'missing-run-as-non-root',
        kind: 'Pod',
        name: 'json-pod',
        line: 11,
        snippet: '"name": "app",',
      },
      {
        check: 'secret-plaintext',
        kind: 'Pod',
        name: 'json-pod',
        line: 16,
        snippet: '{',
      },
    ]);
    expect(findings[3]?.data['maskedValue']).toBe(maskSecret(rawSecret));
    expect(findings.every((finding) => finding.data['file'] === 'manifest.json')).toBe(true);

    const jsonList = writeFile(
      root,
      'k8s-list.json',
      JSON.stringify({
        apiVersion: 'v1',
        kind: 'List',
        items: [
          {
            apiVersion: 'v1',
            kind: 'Pod',
            metadata: { name: 'json-list-pod' },
            spec: { hostNetwork: true, containers: [{ name: 'app' }] },
          },
        ],
      }) + '\n',
    );
    const listResult = await runAudit(jsonList);
    expect(validateToolRunResult(listResult)).toEqual(listResult);
    expect(
      observations(listResult).some((finding) => finding.data['name'] === 'json-list-pod'),
    ).toBe(true);
    expect(observations(listResult)[0]?.data['value']).toBe('hostNetwork');

    const yamlJson = writeFile(
      root,
      'embedded/app.yaml',
      JSON.stringify({
        apiVersion: 'v1',
        kind: 'Pod',
        metadata: { name: 'yaml-json' },
        spec: { hostIPC: true, containers: [{ name: 'app' }] },
      }) + '\n',
    );
    const yamlJsonResult = await runAudit(yamlJson);
    expect(validateToolRunResult(yamlJsonResult)).toEqual(yamlJsonResult);
    expect(yamlJsonResult.data).toMatchObject({ filesByFormat: { kubernetes: 1 } });
    expect(observations(yamlJsonResult)[0]?.data['name']).toBe('yaml-json');

    const rulesResult = await runAudit(manifestPath, { rules: 'server-config' });
    expect(validateToolRunResult(rulesResult)).toEqual(rulesResult);
    expect(conclusions(rulesResult).length).toBeGreaterThan(0);
    expectNoRawSecrets(serializeAll(rulesResult), [rawSecret]);
  });

  it('masks multi-line Kubernetes env scalar values in snippets and never leaks raw parts', async () => {
    const root = makeTempDir();
    const part1 = 'K8sMultiPart1';
    const part2 = 'K8sMultiPart2';
    const full = part1 + ' ' + part2;
    writeFile(
      root,
      'multiline.yaml',
      fixture([
        'apiVersion: v1',
        'kind: Pod',
        'metadata:',
        '  name: multiline-secret',
        'spec:',
        '  containers:',
        '    - name: app',
        '      securityContext:',
        '        runAsNonRoot: true',
        '      env:',
        '        - value: ' + part1,
        '            ' + part2,
        '          name: DB_PASSWORD',
      ]),
    );
    const result = await runAudit(path.join(root, 'multiline.yaml'));
    expect(validateToolRunResult(result)).toEqual(result);
    const serialized = serializeAll(result);
    for (const raw of [part1, part2, full]) {
      expect(serialized.includes(raw), 'raw multiline k8s secret leaked: ' + raw).toBe(false);
    }
    const secret = observations(result).find(
      (finding) => finding.data['check'] === 'secret-plaintext',
    );
    expect(secret?.data).toMatchObject({
      file: 'multiline.yaml',
      keyName: 'DB_PASSWORD',
      maskedValue: maskSecret(full),
    });
    expect(secret?.evidence[0]?.snippet).toBe('- value: ' + maskSecret(full));
    expect(secret?.evidence[0]?.snippet).not.toContain(part1);
    expect(secret?.evidence[0]?.snippet).not.toContain(part2);
  });

  it('strictly validates JSON manifests, rejects YAML-only syntax and skips non-Kubernetes JSON candidates', async () => {
    const root = makeTempDir();
    writeFile(root, 'k8s-bad.json', '{"apiVersion": "v1", "kind": "Pod",\n');
    writeFile(
      root,
      'k8s-comments.json',
      '{\n  // JSON does not allow comments\n  "apiVersion": "v1",\n  "kind": "Pod"\n}\n',
    );
    writeFile(root, 'package.json', '{"name":"app","version":"1.0.0"}\n');
    writeFile(root, 'plain.json', '{"foo":"bar"}\n');
    writeFile(
      root,
      'valid.yaml',
      fixture([
        'apiVersion: v1',
        'kind: Pod',
        'metadata:',
        '  name: ok',
        'spec:',
        '  containers:',
        '    - name: app',
        '      securityContext:',
        '        runAsNonRoot: true',
      ]),
    );
    const result = await runAudit(root);
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toMatchObject({
      filesScanned: 3,
      filesSkipped: 2,
      filesByFormat: { kubernetes: 3 },
      parseErrors: 2,
      truncated: false,
    });
    const dynamic = dynamicLimitations(result);
    expect(dynamic).toContainEqual(
      expect.stringMatching(/^Failed to parse JSON in k8s-bad\.json: /),
    );
    expect(dynamic).toContainEqual(
      expect.stringMatching(/^Failed to parse JSON in k8s-comments\.json: /),
    );
    expect(dynamic).toContain(
      'Skipped 2 file(s) not recognized as a supported server-config format.',
    );
  });
});

describe('server_config_audit B-MVP CLI and MCP end to end', () => {
  let client: Client;

  beforeAll(async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    client = new Client({ name: 'ward-server-config-b-mvp-test', version: '0.0.0' });
    await client.connect(transport);
  });

  afterAll(async () => {
    await client?.close();
  });

  function runCli(
    args: string[],
  ): Promise<{ status: number | null; stdout: string; stderr: string }> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [distCli, ...args], {
        stdio: ['ignore', 'pipe', 'pipe'],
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

  function buildE2eFixture(): { root: string; secrets: string[] } {
    const root = makeTempDir();
    const envSecret = 'CliEnvSecret12345';
    const baseSecret = 'CliBaseSecret12345';
    const k8sSecret = 'McpK8sSecret12345';
    writeFile(root, 'compose/.env', 'DB_PASSWORD=' + envSecret + '\n');
    writeFile(
      root,
      'compose/base.yml',
      fixture([
        'services:',
        '  base:',
        '    privileged: true',
        '    environment:',
        '      API_TOKEN: ' + baseSecret,
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]),
    );
    writeFile(
      root,
      'compose/docker-compose.yml',
      fixture([
        'services:',
        '  web:',
        '    extends:',
        '      file: base.yml',
        '      service: base',
        '    image: nginx:1.27',
        '    env_file: .env',
      ]),
    );
    writeFile(
      root,
      'k8s/list.yaml',
      fixture([
        'apiVersion: v1',
        'kind: List',
        'items:',
        '  - apiVersion: v1',
        '    kind: Pod',
        '    metadata:',
        '      name: listed',
        '    spec:',
        '      hostPID: true',
        '      containers:',
        '        - name: app',
        '          env:',
        '            - name: DB_PASSWORD',
        '              value: ' + k8sSecret,
      ]),
    );
    return { root, secrets: [envSecret, baseSecret, k8sSecret] };
  }

  it('runs CLI --json and human output without leaking raw secrets or outside files', async () => {
    const { root, secrets } = buildE2eFixture();
    const jsonOutcome = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      root,
      '--kind',
      SERVER_CONFIG_KIND,
      '--args',
      '{"rules":"none"}',
      '--json',
    ]);
    expect(jsonOutcome.status).toBe(0);
    expect(jsonOutcome.stderr).toBe('');
    expectNoRawSecrets(jsonOutcome.stdout, secrets);
    expect(jsonOutcome.stdout.endsWith('\n')).toBe(true);
    expect(jsonOutcome.stdout.slice(0, -1)).not.toContain('\n');
    const parsed = deserializeResult(jsonOutcome.stdout);
    expect(serializeResult(parsed) + '\n').toBe(jsonOutcome.stdout);
    expect(validateToolRunResult(parsed)).toEqual(parsed);
    expect(parsed.findings.some((finding) => finding.data['keyName'] === 'DB_PASSWORD')).toBe(true);
    expect(
      parsed.findings.some(
        (finding) =>
          finding.data['check'] === 'host-namespace' && finding.data['value'] === 'hostPID',
      ),
    ).toBe(true);

    const humanOutcome = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      root,
      '--kind',
      SERVER_CONFIG_KIND,
    ]);
    expect(humanOutcome.status).toBe(0);
    expect(humanOutcome.stderr).toBe('');
    expectNoRawSecrets(humanOutcome.stdout, secrets);
    expect(humanOutcome.stdout).toContain('Tool: server_config_audit');
    expect(humanOutcome.stdout).toContain(maskSecret(secrets[0] as string));
    expect(humanOutcome.stdout).toContain(maskSecret(secrets[1] as string));
    expect(humanOutcome.stdout).toContain('hostPID');
  }, 30000);

  it('returns canonical MCP structuredContent with masked env_file/extends/List findings', async () => {
    const { root, secrets } = buildE2eFixture();
    const call = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: root, kind: SERVER_CONFIG_KIND, rules: 'none' },
    });
    expect(call.isError).not.toBe(true);
    const block = call.content[0];
    if (block === undefined || block.type !== 'text') {
      throw new Error('Expected text content block');
    }
    const text = block.text;
    const parsed = deserializeResult(text);
    expect(serializeResult(parsed)).toBe(text);
    expect(call.structuredContent).toEqual(parsed);
    expect(validateToolRunResult(parsed)).toEqual(parsed);
    expectNoRawSecrets(text, secrets);
    expectNoRawSecrets(JSON.stringify(call.structuredContent), secrets);
    const serialized = serializeResult(parsed);
    expect(serialized).toContain(maskSecret(secrets[0] as string));
    expect(serialized).toContain(maskSecret(secrets[1] as string));
    expect(serialized).toContain('listed');
    expect(serialized).toContain('privileged');
    const data = parsed.data as JsonObject;
    expect(data['filesScanned']).toBe(3);
    expect(data['parseErrors']).toBe(0);
    expect(data['truncated']).toBe(false);
  }, 30000);
});
