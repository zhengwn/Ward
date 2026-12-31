import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { builtinAdapters } from '../src/adapters/index.js';
import {
  analyzeFile as analyzeCompose,
  format as composeFormat,
} from '../src/adapters/server-config/compose.js';
import { serverConfigAdapter, serverConfigAuditTool } from '../src/adapters/server-config/index.js';
import {
  analyzeFile as analyzeKubernetes,
  format as kubernetesFormat,
} from '../src/adapters/server-config/kubernetes.js';
import { maskSecret } from '../src/adapters/shared/secrets.js';
import type {
  ServerConfigFileAnalysis,
  ServerConfigFinding,
} from '../src/adapters/server-config/types.js';
import { serializeResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, RunRequest, ToolRunResult } from '../src/core/types.js';
import { WARD_VERSION } from '../src/core/version.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';

const registry = createRegistry({ adapters: [...builtinAdapters, serverConfigAdapter] });

function runWith(request: RunRequest): Promise<ToolRunResult> {
  return runTool(request, { registry, now: () => FIXED_NOW, version: WARD_VERSION });
}

function runAudit(target: string, args: JsonObject = { rules: 'none' }): Promise<ToolRunResult> {
  return runWith({ target, tool: 'server_config_audit', kind: 'server-config', args });
}

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-server-config-parsers-c-'));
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

function fixture(lines: readonly string[]): string {
  return lines.join('\n') + '\n';
}

function dynamicLimitations(result: ToolRunResult): string[] {
  return result.limitations.slice(serverConfigAuditTool.limitations.length);
}

function findingsByCheck(
  findings: readonly ServerConfigFinding[],
  check: string,
): ServerConfigFinding[] {
  return findings.filter((finding) => finding.data['check'] === check);
}

function expectLocation(
  finding: ServerConfigFinding,
  expected: { source: string; line: number; column: number; snippet: string },
): void {
  expect(finding.evidence).toHaveLength(1);
  expect(finding.evidence[0]).toMatchObject({
    kind: 'location',
    source: expected.source,
    location: { line: expected.line, column: expected.column },
    snippet: expected.snippet,
    note: expect.any(String),
  });
  expect((finding.evidence[0]?.note ?? '').length).toBeGreaterThan(0);
  expect((finding.evidence[0]?.snippet ?? '').length).toBeLessThanOrEqual(200);
}

const COMPOSE_VULNERABLE_LINES: readonly string[] = [
  '# vulnerable compose fixture',
  'services:',
  '  web:',
  '    image: nginx:latest',
  '    privileged: true',
  '    user: root',
  '    network_mode: host',
  '    cap_add:',
  '      - SYS_ADMIN',
  '      - NET_ADMIN',
  '      - CHOWN',
  '    volumes:',
  '      - /var/run/docker.sock:/var/run/docker.sock:ro',
  '      - type: bind',
  '        source: /var/run/docker.sock',
  '        target: /var/run/docker.sock',
  '    environment:',
  '      DB_PASSWORD: super-secret-value-1',
  '      SAFE_SETTING: enabled',
  '      API_KEY: "${API_KEY}"',
  '    healthcheck:',
  '      disable: true',
  '  api:',
  '    image: ghcr.io/team/api',
  '    user: "0:0"',
  '    cap_add: [NET_ADMIN, SYS_ADMIN]',
  '    environment:',
  '      - API_TOKEN=another-secret-value-2',
  '      - NORMAL=ok',
  '  worker:',
  '    image: busybox@sha256:abcdef0123456789',
  '    user: "1000"',
  '    cap_drop:',
  '      - ALL',
  '    healthcheck:',
  '      test: ["CMD", "true"]',
];

describe('compose format module', () => {
  it('declares format "compose"', () => {
    expect(composeFormat).toBe('compose');
  });

  it('emits every compose check with exact data, line/column and evidence', () => {
    const content = fixture(COMPOSE_VULNERABLE_LINES);
    const result = analyzeCompose({ relativePath: 'docker-compose.yml', content, now: FIXED_NOW });
    expect(result.parseErrors).toBe(0);
    expect(result.limitations).toEqual([]);
    expect(result.findings).toHaveLength(14);

    const summaries = result.findings.map((finding) => ({
      check: finding.data['check'],
      service: finding.data['service'],
      line: finding.data['line'],
      column: finding.data['column'],
      value: finding.data['value'],
    }));
    expect(summaries).toEqual([
      { check: 'privileged', service: 'web', line: 5, column: 5, value: 'true' },
      { check: 'root-user', service: 'web', line: 6, column: 5, value: 'root' },
      {
        check: 'docker-sock',
        service: 'web',
        line: 13,
        column: 9,
        value: '/var/run/docker.sock',
      },
      {
        check: 'docker-sock',
        service: 'web',
        line: 14,
        column: 9,
        value: '/var/run/docker.sock',
      },
      {
        check: 'dangerous-capability',
        service: 'web',
        line: 9,
        column: 9,
        value: 'NET_ADMIN, SYS_ADMIN',
      },
      { check: 'host-network', service: 'web', line: 7, column: 5, value: 'host' },
      { check: 'plaintext-secret', service: 'web', line: 18, column: 7, value: null },
      { check: 'latest-image', service: 'web', line: 4, column: 5, value: 'nginx:latest' },
      { check: 'missing-healthcheck', service: 'web', line: 22, column: 7, value: 'disabled' },
      { check: 'root-user', service: 'api', line: 25, column: 5, value: '0:0' },
      {
        check: 'dangerous-capability',
        service: 'api',
        line: 26,
        column: 15,
        value: 'NET_ADMIN, SYS_ADMIN',
      },
      { check: 'plaintext-secret', service: 'api', line: 28, column: 9, value: null },
      { check: 'latest-image', service: 'api', line: 24, column: 5, value: 'ghcr.io/team/api' },
      { check: 'missing-healthcheck', service: 'api', line: 23, column: 3, value: 'missing' },
    ]);

    for (const finding of result.findings) {
      expect(finding.factKind).toBe('server-config.compose');
      expect(finding.data['file']).toBe('docker-compose.yml');
      expect(finding.evidence).toHaveLength(1);
      expect(finding.evidence[0]?.kind).toBe('location');
      expect(finding.evidence[0]?.source).toBe('docker-compose.yml');
      expect((finding.evidence[0]?.snippet ?? '').length).toBeLessThanOrEqual(200);
    }

    const privileged = findingsByCheck(result.findings, 'privileged')[0];
    expect(privileged?.data).toEqual({
      file: 'docker-compose.yml',
      line: 5,
      column: 5,
      service: 'web',
      check: 'privileged',
      value: 'true',
    });
    expectLocation(privileged as ServerConfigFinding, {
      source: 'docker-compose.yml',
      line: 5,
      column: 5,
      snippet: 'privileged: true',
    });

    const secret = findingsByCheck(result.findings, 'plaintext-secret')[0];
    expect(secret?.data).toEqual({
      file: 'docker-compose.yml',
      line: 18,
      column: 7,
      service: 'web',
      check: 'plaintext-secret',
      value: null,
      keyName: 'DB_PASSWORD',
      maskedValue: 'supe…-1',
    });
    expectLocation(secret as ServerConfigFinding, {
      source: 'docker-compose.yml',
      line: 18,
      column: 7,
      snippet: 'DB_PASSWORD: supe…-1',
    });

    const listSecret = findingsByCheck(result.findings, 'plaintext-secret')[1];
    expect(listSecret?.data).toEqual({
      file: 'docker-compose.yml',
      line: 28,
      column: 9,
      service: 'api',
      check: 'plaintext-secret',
      value: null,
      keyName: 'API_TOKEN',
      maskedValue: 'anot…-2',
    });
    expectLocation(listSecret as ServerConfigFinding, {
      source: 'docker-compose.yml',
      line: 28,
      column: 9,
      snippet: '- API_TOKEN=anot…-2',
    });

    const rawJson = JSON.stringify(result);
    expect(rawJson).not.toContain('super-secret-value-1');
    expect(rawJson).not.toContain('another-secret-value-2');
  });

  it('reports zero findings for a hardened compose file', () => {
    const content = fixture([
      'services:',
      '  app:',
      '    image: ghcr.io/acme/app:1.4.2',
      '    user: "1000:1000"',
      '    cap_drop:',
      '      - ALL',
      '    read_only: true',
      '    environment:',
      '      LOG_LEVEL: info',
      '      DB_PASSWORD: ${DB_PASSWORD}',
      '    env_file:',
      '      - .env',
      '    secrets:',
      '      - db_password',
      '    volumes:',
      '      - data:/var/lib/app',
      '    healthcheck:',
      '      test: ["CMD", "curl", "-f", "http://localhost/health"]',
      '      interval: 30s',
      '  pinned:',
      '    image: busybox@sha256:abcdef0123456789',
      '    user: 1000',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
    ]);
    const result = analyzeCompose({ relativePath: 'docker-compose.yml', content, now: FIXED_NOW });
    expect(result).toEqual({ findings: [], limitations: [], parseErrors: 0 });
  });

  it('flags only root user forms (root, 0, root:*, 0:*)', () => {
    const cases: Array<{ user: string; flagged: boolean; value?: string }> = [
      { user: 'root', flagged: true, value: 'root' },
      { user: 'ROOT', flagged: true, value: 'ROOT' },
      { user: '0', flagged: true, value: '0' },
      { user: '"0"', flagged: true, value: '0' },
      { user: 'root:root', flagged: true, value: 'root:root' },
      { user: '0:1000', flagged: true, value: '0:1000' },
      { user: '"1000:1000"', flagged: false },
      { user: '1000', flagged: false },
      { user: 'app', flagged: false },
    ];
    for (const testCase of cases) {
      const content = fixture([
        'services:',
        '  app:',
        '    image: alpine:3.19',
        '    user: ' + testCase.user,
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]);
      const result = analyzeCompose({
        relativePath: 'docker-compose.yml',
        content,
        now: FIXED_NOW,
      });
      const facts = findingsByCheck(result.findings, 'root-user');
      if (testCase.flagged) {
        expect(facts, testCase.user).toHaveLength(1);
        expect(facts[0]?.data['value']).toBe(testCase.value);
        expect(facts[0]?.data['line']).toBe(4);
        expect(facts[0]?.data['column']).toBe(5);
      } else {
        expect(facts, testCase.user).toHaveLength(0);
      }
    }
  });

  it('flags unpinned or latest images and accepts pinned tags, digests and variables', () => {
    const cases: Array<{ image: string; flagged: boolean; value?: string }> = [
      { image: 'nginx', flagged: true, value: 'nginx' },
      { image: 'nginx:latest', flagged: true, value: 'nginx:latest' },
      { image: 'nginx:LATEST', flagged: true, value: 'nginx:LATEST' },
      { image: 'registry:5000/team/app', flagged: true, value: 'registry:5000/team/app' },
      { image: 'nginx:1.25', flagged: false },
      { image: 'registry:5000/team/app:stable', flagged: false },
      { image: 'busybox@sha256:abcdef0123456789', flagged: false },
      { image: 'nginx:$TAG', flagged: false },
      { image: 'nginx:${TAG:-latest}', flagged: false },
    ];
    for (const testCase of cases) {
      const content = fixture([
        'services:',
        '  app:',
        '    image: ' + testCase.image,
        '    healthcheck:',
        '      test: ["CMD", "true"]',
      ]);
      const result = analyzeCompose({
        relativePath: 'docker-compose.yml',
        content,
        now: FIXED_NOW,
      });
      const facts = findingsByCheck(result.findings, 'latest-image');
      if (testCase.flagged) {
        expect(facts, testCase.image).toHaveLength(1);
        expect(facts[0]?.data['value']).toBe(testCase.value);
        expect(facts[0]?.data['line']).toBe(3);
        expect(facts[0]?.data['column']).toBe(5);
      } else {
        expect(facts, testCase.image).toHaveLength(0);
      }
    }
  });

  it('matches the dangerous capability set with sorted unique values', () => {
    const content = fixture([
      'services:',
      '  safe:',
      '    image: alpine:3.19',
      '    cap_add: [CHOWN, FOWNER]',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
      '  risky:',
      '    image: alpine:3.19',
      '    cap_add:',
      '      - setuid',
      '      - mknod',
      '      - CHOWN',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
    ]);
    const result = analyzeCompose({ relativePath: 'docker-compose.yml', content, now: FIXED_NOW });
    const facts = findingsByCheck(result.findings, 'dangerous-capability');
    expect(facts).toHaveLength(1);
    expect(facts[0]?.data).toEqual({
      file: 'docker-compose.yml',
      line: 10,
      column: 9,
      service: 'risky',
      check: 'dangerous-capability',
      value: 'MKNOD, SETUID',
    });
  });

  it('skips placeholders, env references, non-sensitive keys and empty values but masks secrets', () => {
    const mapContent = fixture([
      'services:',
      '  app:',
      '    image: alpine:3.19',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
      '    environment:',
      '      DB_PASSWORD: super-secret-value-1',
      '      API_TOKEN: another-secret-value-2',
      '      PWD: Qz7!',
      '      PLAIN: hello',
      '      API_KEY: ${API_KEY}',
      '      TOKEN_REF: $MY_TOKEN',
      '      EMPTY_SECRET: ""',
      '      NULL_SECRET:',
      '      PLACEHOLDER_SECRET: changeme',
    ]);
    const mapResult = analyzeCompose({
      relativePath: 'docker-compose.yml',
      content: mapContent,
      now: FIXED_NOW,
    });
    expect(mapResult.findings).toHaveLength(3);
    expect(
      mapResult.findings.map((finding) => ({
        keyName: finding.data['keyName'],
        maskedValue: finding.data['maskedValue'],
        value: finding.data['value'],
      })),
    ).toEqual([
      { keyName: 'DB_PASSWORD', maskedValue: maskSecret('super-secret-value-1'), value: null },
      { keyName: 'API_TOKEN', maskedValue: maskSecret('another-secret-value-2'), value: null },
      { keyName: 'PWD', maskedValue: '<redacted>', value: null },
    ]);
    expect(maskSecret('super-secret-value-1')).toBe('supe…-1');
    expect(maskSecret('another-secret-value-2')).toBe('anot…-2');

    const rawText = JSON.stringify(mapResult);
    for (const raw of ['super-secret-value-1', 'another-secret-value-2', 'Qz7!']) {
      expect(rawText).not.toContain(raw);
    }
    expect(mapResult.findings.map((finding) => finding.evidence[0]?.snippet)).toEqual([
      'DB_PASSWORD: supe…-1',
      'API_TOKEN: anot…-2',
      'PWD: <redacted>',
    ]);

    const listResult = analyzeCompose({
      relativePath: 'docker-compose.yml',
      content: fixture([
        'services:',
        '  app:',
        '    image: alpine:3.19',
        '    healthcheck:',
        '      test: ["CMD", "true"]',
        '    environment:',
        '      - DB_PASSWORD=super-secret-value-1',
        '      - PLAIN=ok',
        '      - API_KEY=${API_KEY}',
        '      - TOKEN_REF=$MY_TOKEN',
        '      - NO_VALUE',
        '      - EMPTY_SECRET=',
      ]),
      now: FIXED_NOW,
    });
    expect(listResult.findings).toHaveLength(1);
    expect(listResult.findings[0]?.data).toEqual({
      file: 'docker-compose.yml',
      line: 7,
      column: 9,
      service: 'app',
      check: 'plaintext-secret',
      value: null,
      keyName: 'DB_PASSWORD',
      maskedValue: 'supe…-1',
    });
    expect(listResult.findings[0]?.evidence[0]?.snippet).toBe('- DB_PASSWORD=supe…-1');
    expect(JSON.stringify(listResult)).not.toContain('super-secret-value-1');
  });

  it('reports no services mapping without parse errors for non-compose roots', () => {
    const cases: Array<{ name: string; content: string }> = [
      { name: 'mapping without services', content: 'name: demo\nversion: "3"\n' },
      { name: 'empty services mapping', content: 'services: {}\n' },
      { name: 'services sequence', content: 'services:\n  - web\n' },
      { name: 'root sequence', content: '- web\n- api\n' },
      { name: 'root scalar', content: 'hello\n' },
    ];
    for (const testCase of cases) {
      const result = analyzeCompose({
        relativePath: 'docker-compose.yml',
        content: testCase.content,
        now: FIXED_NOW,
      });
      expect(result, testCase.name).toEqual({
        findings: [],
        limitations: ['No services mapping found in docker-compose.yml.'],
        parseErrors: 0,
      });
    }
  });

  it('reports parseErrors and a bounded limitation for malformed or empty YAML', () => {
    const malformed = analyzeCompose({
      relativePath: 'docker-compose.yml',
      content: 'services:\n  web: [unclosed\n',
      now: FIXED_NOW,
    });
    expect(malformed.findings).toEqual([]);
    expect(malformed.parseErrors).toBe(1);
    expect(malformed.limitations).toHaveLength(1);
    expect(malformed.limitations[0]).toMatch(/^Failed to parse YAML in docker-compose\.yml: /);
    expect((malformed.limitations[0] ?? '').length).toBeLessThan(320);

    const empty = analyzeCompose({
      relativePath: 'docker-compose.yml',
      content: '',
      now: FIXED_NOW,
    });
    expect(empty.findings).toEqual([]);
    expect(empty.parseErrors).toBe(1);
    expect(empty.limitations).toEqual([
      'Failed to parse YAML in docker-compose.yml: no YAML document found',
    ]);

    const commentsOnly = analyzeCompose({
      relativePath: 'docker-compose.yml',
      content: '# only a comment\n',
      now: FIXED_NOW,
    });
    expect(commentsOnly.findings).toEqual([]);
    expect(commentsOnly.parseErrors).toBe(1);
    expect(commentsOnly.limitations).toHaveLength(1);

    const explicitNull = analyzeCompose({
      relativePath: 'docker-compose.yml',
      content: '---\n',
      now: FIXED_NOW,
    });
    expect(explicitNull.findings).toEqual([]);
    expect(explicitNull.parseErrors).toBe(1);
    expect(explicitNull.limitations).toEqual([
      'Failed to parse YAML in docker-compose.yml: no YAML document found',
    ]);
  });

  it('bounds long snippets and values after redaction', () => {
    const longToken = 'x'.repeat(260);
    const content = fixture([
      'services:',
      '  app:',
      '    image: nginx:latest   # ' + longToken,
      '    healthcheck:',
      '      test: ["CMD", "true"]',
    ]);
    const result = analyzeCompose({ relativePath: 'docker-compose.yml', content, now: FIXED_NOW });
    expect(result.findings).toHaveLength(1);
    const finding = result.findings[0] as ServerConfigFinding;
    expect((finding.evidence[0]?.snippet ?? '').length).toBeLessThanOrEqual(200);
    expect((finding.evidence[0]?.snippet ?? '').endsWith('...')).toBe(true);
  });

  it('bounds alias expansion and survives alias bombs without hanging', () => {
    // More alias dereferences than the per-document budget (100).
    const lines: string[] = [
      'services:',
      '  base: &base',
      '    image: nginx:1.25',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
    ];
    for (let index = 0; index < 105; index += 1) {
      lines.push('  alias' + String(index) + ': *base');
    }
    const budgeted = analyzeCompose({
      relativePath: 'docker-compose.yml',
      content: fixture(lines),
      now: FIXED_NOW,
    });
    expect(budgeted.findings).toEqual([]);
    expect(budgeted.parseErrors).toBe(1);
    expect(budgeted.limitations).toEqual([
      'YAML alias expansion limit exceeded in docker-compose.yml; the document was not analyzed.',
    ]);

    // Classic billion-laughs style nested alias bomb placed outside scanned fields.
    const bombLines: string[] = ['a0: &a0 ["x", "x", "x", "x", "x", "x", "x", "x", "x"]'];
    for (let level = 1; level < 26; level += 1) {
      const previous = 'a' + String(level - 1);
      const refs = Array.from({ length: 9 }, () => '*' + previous).join(', ');
      bombLines.push('a' + String(level) + ': &a' + String(level) + ' [' + refs + ']');
    }
    bombLines.push(
      'services:',
      '  web:',
      '    image: nginx:1.25',
      '    user: "1000"',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
    );
    const started = Date.now();
    const bombResult = analyzeCompose({
      relativePath: 'docker-compose.yml',
      content: fixture(bombLines),
      now: FIXED_NOW,
    });
    expect(Date.now() - started).toBeLessThan(2000);
    expect(bombResult).toEqual({ findings: [], limitations: [], parseErrors: 0 });
  });

  it('masks quoted/escaped YAML scalars in secrets without leaking source text', () => {
    const rawQuoted = "quo'ted-secret-value-9";
    const rawFlow = 'flow-secret-value-8';
    const content = fixture([
      'services:',
      '  app:',
      '    image: alpine:3.19',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
      '    environment:',
      "      DB_PASSWORD: 'quo''ted-secret-value-9'",
      '      API_TOKEN: "' + rawFlow + '"',
      '  flow:',
      '    image: alpine:3.19',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
      '    environment: { SECRET_KEY: "quoted-in-flow-secret-7" }',
    ]);
    const result = analyzeCompose({ relativePath: 'docker-compose.yml', content, now: FIXED_NOW });
    expect(result.findings).toHaveLength(3);
    expect(result.findings[0]?.data).toMatchObject({
      line: 7,
      column: 7,
      keyName: 'DB_PASSWORD',
      maskedValue: maskSecret(rawQuoted),
    });
    expect(result.findings[0]?.evidence[0]?.snippet).toBe('DB_PASSWORD: ' + maskSecret(rawQuoted));
    expect(result.findings[1]?.data).toMatchObject({
      line: 8,
      column: 7,
      keyName: 'API_TOKEN',
      maskedValue: maskSecret(rawFlow),
    });
    expect(result.findings[1]?.evidence[0]?.snippet).toBe(
      'API_TOKEN: "' + maskSecret(rawFlow) + '"',
    );
    expect(result.findings[2]?.data).toMatchObject({
      line: 13,
      service: 'flow',
      keyName: 'SECRET_KEY',
      maskedValue: maskSecret('quoted-in-flow-secret-7'),
    });
    const rawJson = JSON.stringify(result);
    for (const raw of [rawQuoted, rawFlow, 'quoted-in-flow-secret-7', "quo''ted-secret-value-9"]) {
      expect(rawJson).not.toContain(raw);
    }
    expect(rawJson).not.toContain('quoted-in-flow-secret');
  });

  it('resolves bounded YAML aliases for service definitions', () => {
    const content = fixture([
      'services:',
      '  template: &tmpl',
      '    image: nginx:latest',
      '    healthcheck:',
      '      test: ["CMD", "true"]',
      '  clone: *tmpl',
    ]);
    const result = analyzeCompose({ relativePath: 'docker-compose.yml', content, now: FIXED_NOW });
    expect(result.parseErrors).toBe(0);
    const latest = findingsByCheck(result.findings, 'latest-image');
    expect(latest).toHaveLength(2);
    expect(latest.map((finding) => finding.data['service'])).toEqual(['template', 'clone']);
  });

  it('is deterministic across repeated analysis', () => {
    const content = fixture(COMPOSE_VULNERABLE_LINES);
    const first = analyzeCompose({ relativePath: 'docker-compose.yml', content, now: FIXED_NOW });
    const second = analyzeCompose({ relativePath: 'docker-compose.yml', content, now: FIXED_NOW });
    expect(JSON.stringify(first)).toBe(JSON.stringify(second));
  });
});

const K8S_VULNERABLE_LINES: readonly string[] = [
  'apiVersion: v1',
  'kind: Pod',
  'metadata:',
  '  name: web',
  'spec:',
  '  hostNetwork: true',
  '  hostPID: true',
  '  hostIPC: true',
  '  securityContext:',
  '    runAsUser: 0',
  '  volumes:',
  '    - name: docker-sock',
  '      hostPath:',
  '        path: /var/run/docker.sock',
  '    - name: data',
  '      emptyDir: {}',
  '  containers:',
  '    - name: app',
  '      image: nginx:1.25',
  '      securityContext:',
  '        privileged: true',
  '        allowPrivilegeEscalation: true',
  '        runAsUser: 0',
  '      env:',
  '        - name: DB_PASSWORD',
  '          value: k8s-super-secret-1',
  '        - name: NORMAL_SETTING',
  '          value: plain',
  '        - name: FROM_SECRET',
  '          valueFrom:',
  '            secretKeyRef:',
  '              name: app-secret',
  '              key: password',
  '        - name: TEMPLATE_REF',
  '          value: $(DB_PASSWORD)',
  '    - name: init',
  '      image: busybox',
  '      securityContext:',
  '        runAsNonRoot: true',
  '  initContainers:',
  '    - name: sidecar',
  '      image: busybox:1.36',
  '      securityContext:',
  '        runAsUser: "0"',
  '      env:',
  '        - name: API_TOKEN',
  '          value: k8s-secret-token-2',
  '---',
  'apiVersion: rbac.authorization.k8s.io/v1',
  'kind: Role',
  'metadata:',
  '  name: reader',
  'rules:',
  '  - apiGroups: ["*"]',
  '    resources: ["pods", "services"]',
  '    verbs: ["get"]',
  '  - apiGroups: [""]',
  '    resources: ["pods"]',
  '    verbs: ["*"]',
  '    nonResourceURLs: ["*"]',
  '---',
  'apiVersion: networking.k8s.io/v1',
  'kind: Ingress',
  'metadata:',
  '  name: public',
  'spec:',
  '  rules: []',
  '---',
  'apiVersion: v1',
  'kind: Secret',
  'metadata:',
  '  name: app-secret',
  'stringData:',
  '  username: admin',
  '  password: k8s-secret-value-3',
  '  token: k8s-secret-token-4',
  '---',
  'apiVersion: v1',
  'kind: Secret',
  'metadata:',
  '  name: sealed',
  '  annotations:',
  '    sealedsecrets.bitnami.com/managed: "true"',
  'stringData: {}',
  '---',
  'apiVersion: v1',
  'kind: List',
  'items: []',
];

const K8S_CLEAN_LINES: readonly string[] = [
  'apiVersion: apps/v1',
  'kind: Deployment',
  'metadata:',
  '  name: hardened',
  'spec:',
  '  template:',
  '    spec:',
  '      automountServiceAccountToken: false',
  '      securityContext:',
  '        runAsNonRoot: true',
  '        runAsUser: 1000',
  '      containers:',
  '        - name: app',
  '          image: registry.example.com/app:1.2.3',
  '          securityContext:',
  '            privileged: false',
  '            allowPrivilegeEscalation: false',
  '            runAsNonRoot: true',
  '            readOnlyRootFilesystem: true',
  '            capabilities:',
  '              drop: ["ALL"]',
  '          env:',
  '            - name: DB_PASSWORD',
  '              valueFrom:',
  '                secretKeyRef:',
  '                  name: db',
  '                  key: password',
  '            - name: API_TOKEN',
  '              value: $(DB_PASSWORD)',
  '          volumeMounts:',
  '            - name: config',
  '              mountPath: /etc/config',
  '      volumes:',
  '        - name: config',
  '          configMap:',
  '            name: app-config',
  '---',
  'apiVersion: rbac.authorization.k8s.io/v1',
  'kind: Role',
  'metadata:',
  '  name: reader',
  'rules:',
  '  - apiGroups: [""]',
  '    resources: ["pods", "services"]',
  '    verbs: ["get", "list"]',
  '    nonResourceURLs: ["/healthz"]',
  '---',
  'apiVersion: networking.k8s.io/v1',
  'kind: Ingress',
  'metadata:',
  '  name: secure',
  'spec:',
  '  tls:',
  '    - hosts: ["example.com"]',
  '      secretName: tls-cert',
  '  rules: []',
  '---',
  'apiVersion: v1',
  'kind: Secret',
  'metadata:',
  '  name: encrypted-secret',
  '  annotations:',
  '    encryption.ward/enabled: "true"',
  'type: Opaque',
  'data:',
  '  password: c2VjcmV0',
  '---',
  'apiVersion: bitnami.com/v1alpha1',
  'kind: SealedSecret',
  'metadata:',
  '  name: sealed',
  'spec:',
  '  encryptedData:',
  '    password: AgBy',
  '---',
  'apiVersion: v1',
  'kind: ConfigMap',
  'metadata:',
  '  name: normal',
  'data:',
  '  key: value',
];

describe('kubernetes format module', () => {
  it('declares format "kubernetes"', () => {
    expect(kubernetesFormat).toBe('kubernetes');
  });

  it('emits every kubernetes check across multi-document YAML with exact data and locations', () => {
    const content = fixture(K8S_VULNERABLE_LINES);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    expect(result.parseErrors).toBe(0);
    expect(result.limitations).toEqual(['kind: List wrappers are not expanded.']);
    expect(result.findings).toHaveLength(18);

    const summaries = result.findings.map((finding) => ({
      documentIndex: finding.data['documentIndex'],
      kind: finding.data['kind'],
      check: finding.data['check'],
      line: finding.data['line'],
      column: finding.data['column'],
      value: finding.data['value'],
    }));
    expect(summaries).toEqual([
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'host-namespace',
        line: 6,
        column: 3,
        value: 'hostNetwork',
      },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'host-namespace',
        line: 7,
        column: 3,
        value: 'hostPID',
      },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'host-namespace',
        line: 8,
        column: 3,
        value: 'hostIPC',
      },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'hostpath-mount',
        line: 14,
        column: 9,
        value: '/var/run/docker.sock',
      },
      { documentIndex: 0, kind: 'Pod', check: 'run-as-root', line: 10, column: 5, value: '0' },
      { documentIndex: 0, kind: 'Pod', check: 'privileged', line: 21, column: 9, value: 'true' },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'allow-privilege-escalation',
        line: 22,
        column: 9,
        value: 'true',
      },
      { documentIndex: 0, kind: 'Pod', check: 'run-as-root', line: 23, column: 9, value: '0' },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'missing-run-as-non-root',
        line: 18,
        column: 7,
        value: 'container app',
      },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'secret-plaintext',
        line: 25,
        column: 11,
        value: 'env DB_PASSWORD',
      },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'run-as-root',
        line: 44,
        column: 9,
        value: '0',
      },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'missing-run-as-non-root',
        line: 41,
        column: 7,
        value: 'container sidecar',
      },
      {
        documentIndex: 0,
        kind: 'Pod',
        check: 'secret-plaintext',
        line: 46,
        column: 11,
        value: 'env API_TOKEN',
      },
      {
        documentIndex: 1,
        kind: 'Role',
        check: 'rbac-wildcard',
        line: 54,
        column: 5,
        value: 'wildcards: apiGroups',
      },
      {
        documentIndex: 1,
        kind: 'Role',
        check: 'rbac-wildcard',
        line: 57,
        column: 5,
        value: 'wildcards: nonResourceURLs, verbs',
      },
      {
        documentIndex: 2,
        kind: 'Ingress',
        check: 'ingress-missing-tls',
        line: 66,
        column: 1,
        value: 'missing',
      },
      {
        documentIndex: 3,
        kind: 'Secret',
        check: 'secret-plaintext',
        line: 73,
        column: 1,
        value: 'stringData keys: password, token, username',
      },
      {
        documentIndex: 3,
        kind: 'Secret',
        check: 'secret-missing-encryption-annotation',
        line: 71,
        column: 1,
        value: 'missing encryption/sealed-secret annotation',
      },
    ]);

    for (const finding of result.findings) {
      expect(finding.factKind).toBe('server-config.kubernetes');
      expect(finding.data['file']).toBe('app.yaml');
      expect(typeof finding.data['name']).toBe('string');
      expect(finding.evidence).toHaveLength(1);
      expect((finding.evidence[0]?.snippet ?? '').length).toBeLessThanOrEqual(200);
    }

    expect(result.findings[0]?.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'app.yaml',
      location: { line: 6, column: 3 },
      snippet: 'hostNetwork: true',
    });
    expect(result.findings[0]?.data).toEqual({
      file: 'app.yaml',
      line: 6,
      column: 3,
      documentIndex: 0,
      kind: 'Pod',
      name: 'web',
      check: 'host-namespace',
      value: 'hostNetwork',
    });

    const envSecret = result.findings[9];
    expect(envSecret?.data).toEqual({
      file: 'app.yaml',
      line: 25,
      column: 11,
      documentIndex: 0,
      kind: 'Pod',
      name: 'web',
      check: 'secret-plaintext',
      value: 'env DB_PASSWORD',
      keyName: 'DB_PASSWORD',
      maskedValue: 'k8s-…-1',
    });
    expectLocation(envSecret as ServerConfigFinding, {
      source: 'app.yaml',
      line: 25,
      column: 11,
      snippet: '- name: DB_PASSWORD',
    });

    const stringData = result.findings[16];
    expect(stringData?.data).toEqual({
      file: 'app.yaml',
      line: 73,
      column: 1,
      documentIndex: 3,
      kind: 'Secret',
      name: 'app-secret',
      check: 'secret-plaintext',
      value: 'stringData keys: password, token, username',
    });
    expect(stringData?.data['keyName']).toBeUndefined();
    expect(stringData?.data['maskedValue']).toBeUndefined();
    expectLocation(stringData as ServerConfigFinding, {
      source: 'app.yaml',
      line: 73,
      column: 1,
      snippet: 'stringData keys: password, token, username',
    });

    const missingAnnotation = result.findings[17];
    expectLocation(missingAnnotation as ServerConfigFinding, {
      source: 'app.yaml',
      line: 71,
      column: 1,
      snippet: 'metadata:',
    });

    const rawJson = JSON.stringify(result);
    for (const raw of [
      'k8s-super-secret-1',
      'k8s-secret-token-2',
      'k8s-secret-value-3',
      'k8s-secret-token-4',
    ]) {
      expect(rawJson).not.toContain(raw);
    }
  });

  it('reports zero findings for a hardened multi-document manifest', () => {
    const content = fixture(K8S_CLEAN_LINES);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    expect(result).toEqual({ findings: [], limitations: [], parseErrors: 0 });
  });

  it('handles Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob pod specs', () => {
    const cases: Array<{ kind: string; path: string[]; apiVersion: string }> = [
      { kind: 'Pod', path: [], apiVersion: 'v1' },
      { kind: 'Deployment', path: ['Deployment'], apiVersion: 'apps/v1' },
      { kind: 'StatefulSet', path: ['Deployment'], apiVersion: 'apps/v1' },
      { kind: 'DaemonSet', path: ['Deployment'], apiVersion: 'apps/v1' },
      { kind: 'ReplicaSet', path: ['Deployment'], apiVersion: 'apps/v1' },
      { kind: 'Job', path: ['Deployment'], apiVersion: 'batch/v1' },
      { kind: 'CronJob', path: ['Deployment'], apiVersion: 'batch/v1' },
    ];
    for (const testCase of cases) {
      let lines: string[];
      if (testCase.kind === 'Pod') {
        lines = [
          'apiVersion: v1',
          'kind: Pod',
          'metadata:',
          '  name: pod',
          'spec:',
          '  hostPID: true',
          '  containers:',
          '    - name: app',
        ];
      } else if (testCase.kind === 'CronJob') {
        lines = [
          'apiVersion: ' + testCase.apiVersion,
          'kind: CronJob',
          'metadata:',
          '  name: cron',
          'spec:',
          '  jobTemplate:',
          '    spec:',
          '      template:',
          '        spec:',
          '          hostPID: true',
          '          containers:',
          '            - name: app',
        ];
      } else {
        lines = [
          'apiVersion: ' + testCase.apiVersion,
          'kind: ' + testCase.kind,
          'metadata:',
          '  name: workload',
          'spec:',
          '  template:',
          '    spec:',
          '      hostPID: true',
          '      containers:',
          '        - name: app',
        ];
      }
      const result = analyzeKubernetes({
        relativePath: 'app.yaml',
        content: fixture(lines),
        now: FIXED_NOW,
      });
      const hostNamespace = findingsByCheck(result.findings, 'host-namespace');
      expect(hostNamespace, testCase.kind).toHaveLength(1);
      expect(hostNamespace[0]?.data['value']).toBe('hostPID');
      expect(hostNamespace[0]?.data['kind']).toBe(testCase.kind);
    }
  });

  it('computes effective runAsNonRoot inheritance between pod and container', () => {
    const cases: Array<{
      name: string;
      podSc: string[];
      containerSc: string[];
      flagged: boolean;
      value?: string;
    }> = [
      {
        name: 'pod true and container unset inherits',
        podSc: ['    runAsNonRoot: true'],
        containerSc: [],
        flagged: false,
      },
      {
        name: 'pod true and container false overrides',
        podSc: ['    runAsNonRoot: true'],
        containerSc: ['        runAsNonRoot: false'],
        flagged: true,
        value: 'container app',
      },
      {
        name: 'container true without pod setting',
        podSc: [],
        containerSc: ['        runAsNonRoot: true'],
        flagged: false,
      },
      {
        name: 'neither sets runAsNonRoot',
        podSc: [],
        containerSc: [],
        flagged: true,
        value: 'container app',
      },
    ];
    for (const testCase of cases) {
      const lines: string[] = ['apiVersion: v1', 'kind: Pod', 'metadata:', '  name: test', 'spec:'];
      if (testCase.podSc.length > 0) {
        lines.push('  securityContext:', ...testCase.podSc);
      }
      lines.push('  containers:', '    - name: app');
      if (testCase.containerSc.length > 0) {
        lines.push('      securityContext:', ...testCase.containerSc);
      }
      const result = analyzeKubernetes({
        relativePath: 'app.yaml',
        content: fixture(lines),
        now: FIXED_NOW,
      });
      const facts = findingsByCheck(result.findings, 'missing-run-as-non-root');
      if (testCase.flagged) {
        expect(facts, testCase.name).toHaveLength(1);
        expect(facts[0]?.data['value']).toBe(testCase.value);
      } else {
        expect(facts, testCase.name).toHaveLength(0);
      }
    }
  });

  it('labels unnamed containers by array position and emits run-as-root for each occurrence', () => {
    const content = fixture([
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: unnamed',
      'spec:',
      '  securityContext:',
      '    runAsUser: "0"',
      '  containers:',
      '    - image: nginx:1.25',
      '      securityContext:',
      '        runAsUser: 0',
      '    - image: busybox:1.36',
      '  initContainers:',
      '    - image: alpine:3.19',
      '      securityContext:',
      '        runAsNonRoot: true',
    ]);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    const runAsRoot = findingsByCheck(result.findings, 'run-as-root');
    expect(runAsRoot.map((finding) => finding.data['line'])).toEqual([7, 11]);
    expect(runAsRoot.map((finding) => finding.data['value'])).toEqual(['0', '0']);

    const missingNonRoot = findingsByCheck(result.findings, 'missing-run-as-non-root');
    expect(
      missingNonRoot.map((finding) => ({
        value: finding.data['value'],
        line: finding.data['line'],
      })),
    ).toEqual([
      { value: 'container #1', line: 9 },
      { value: 'container #2', line: 12 },
    ]);
  });

  it('handles wrong shapes defensively without throwing or emitting findings', () => {
    const content = fixture([
      'apiVersion: 123',
      'kind: Pod',
      'metadata: broken',
      'spec: not-a-map',
      '---',
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: broken',
      'spec:',
      '  containers: not-a-list',
      '  volumes: "nope"',
      '  securityContext: "nope"',
      '  hostNetwork: "true"',
      '---',
      'apiVersion: v1',
      'kind: Deployment',
      'metadata: [a, b]',
      'spec:',
      '  template: "nope"',
      '---',
      'apiVersion: v1',
      'kind: Ingress',
      'metadata:',
      '  name: weird',
      'spec: "not-a-map"',
      '---',
      'apiVersion: v1',
      'kind: Secret',
      'metadata:',
      '  name: weird',
      '  annotations:',
      '    encryption.ward/enabled: "true"',
      'stringData: "not-a-map"',
      '---',
      'apiVersion: v1',
      'kind: Role',
      'rules: "not-a-list"',
      '---',
      'null',
      '---',
      'just-a-scalar-doc',
    ]);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    expect(result).toEqual({ findings: [], limitations: [], parseErrors: 0 });
  });

  it('fails the whole file with parseErrors when any document has a YAML syntax error', () => {
    const content = fixture([
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: ok',
      'spec:',
      '  containers:',
      '    - name: app',
      '---',
      'apiVersion: v1',
      'kind: Pod',
      'spec: [unclosed',
    ]);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    expect(result.findings).toEqual([]);
    expect(result.parseErrors).toBe(1);
    expect(result.limitations).toHaveLength(1);
    expect(result.limitations[0]).toMatch(/^Failed to parse YAML in app\.yaml: /);
    expect(result.limitations[0]).not.toContain('k8s-super');
  });

  it('skips documents without string apiVersion and kind and keeps parsed document indexes', () => {
    const content = fixture([
      '---',
      '---',
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: indexed',
      'spec:',
      '  hostIPC: true',
      '---',
      'apiVersion: v1',
      'kind: ConfigMap',
      'metadata:',
      '  name: ignored',
      'data:',
      '  key: value',
    ]);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.data['documentIndex']).toBe(1);
    expect(result.findings[0]?.data['kind']).toBe('Pod');
    expect(result.findings[0]?.data['name']).toBe('indexed');
    expect(result.findings[0]?.data['value']).toBe('hostIPC');
  });

  it('adds the kind: List limitation once even with multiple List documents', () => {
    const content = fixture([
      'apiVersion: v1',
      'kind: List',
      'items: []',
      '---',
      'apiVersion: v1',
      'kind: List',
      'items: []',
      '---',
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: real',
      'spec:',
      '  hostPID: true',
      '  containers:',
      '    - name: app',
      '      securityContext:',
      '        runAsNonRoot: true',
    ]);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    expect(result.limitations).toEqual(['kind: List wrappers are not expanded.']);
    expect(result.parseErrors).toBe(0);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.data['check']).toBe('host-namespace');
    expect(result.findings[0]?.data['documentIndex']).toBe(2);
  });

  it('handles Ingress TLS presence, empty arrays and missing spec', () => {
    const makeIngress = (specLines: string[]): ServerConfigFileAnalysis =>
      analyzeKubernetes({
        relativePath: 'ingress.yaml',
        content: fixture([
          'apiVersion: networking.k8s.io/v1',
          'kind: Ingress',
          'metadata:',
          '  name: web',
          'spec:',
          ...specLines,
        ]),
        now: FIXED_NOW,
      });

    const absent = makeIngress(['  rules: []']);
    expect(findingsByCheck(absent.findings, 'ingress-missing-tls')).toHaveLength(1);
    expect(absent.findings[0]?.data['line']).toBe(5);
    expect(absent.findings[0]?.data['column']).toBe(1);

    const empty = makeIngress(['  tls: []', '  rules: []']);
    expect(findingsByCheck(empty.findings, 'ingress-missing-tls')).toHaveLength(1);
    expect(empty.findings[0]?.data['line']).toBe(5);

    const present = makeIngress([
      '  tls:',
      '    - hosts: ["example.com"]',
      '      secretName: cert',
      '  rules: []',
    ]);
    expect(present.findings).toEqual([]);

    const noSpec = analyzeKubernetes({
      relativePath: 'ingress.yaml',
      content: fixture([
        'apiVersion: networking.k8s.io/v1',
        'kind: Ingress',
        'metadata:',
        '  name: bare',
      ]),
      now: FIXED_NOW,
    });
    expect(noSpec.findings).toHaveLength(1);
    expect(noSpec.findings[0]?.data).toMatchObject({
      check: 'ingress-missing-tls',
      line: 2,
      column: 1,
      value: 'missing',
    });
  });

  it('recognizes every encryption/sealed-secret allow-list annotation and flags missing ones', () => {
    const allowed = [
      'sealedsecrets.bitnami.com/managed',
      'sealedsecrets.bitnami.com/name',
      'external-secrets.io/managed',
      'vault.hashicorp.com/agent-inject',
      'encryption.ward/enabled',
    ];
    for (const annotation of allowed) {
      const content = fixture([
        'apiVersion: v1',
        'kind: Secret',
        'metadata:',
        '  name: annotated',
        '  annotations:',
        '    ' + annotation + ': "true"',
        'type: Opaque',
      ]);
      const result = analyzeKubernetes({ relativePath: 'secret.yaml', content, now: FIXED_NOW });
      expect(result.findings, annotation).toEqual([]);
    }

    const unrelated = analyzeKubernetes({
      relativePath: 'secret.yaml',
      content: fixture([
        'apiVersion: v1',
        'kind: Secret',
        'metadata:',
        '  name: unannotated',
        '  annotations:',
        '    example.com/owner: team',
      ]),
      now: FIXED_NOW,
    });
    expect(unrelated.findings).toHaveLength(1);
    expect(unrelated.findings[0]?.data).toMatchObject({
      check: 'secret-missing-encryption-annotation',
      line: 3,
      column: 1,
      kind: 'Secret',
      name: 'unannotated',
      value: 'missing encryption/sealed-secret annotation',
    });

    const noMetadata = analyzeKubernetes({
      relativePath: 'secret.yaml',
      content: fixture(['apiVersion: v1', 'kind: Secret', 'type: Opaque']),
      now: FIXED_NOW,
    });
    expect(noMetadata.findings).toHaveLength(1);
    expect(noMetadata.findings[0]?.data).toMatchObject({
      check: 'secret-missing-encryption-annotation',
      line: 2,
      column: 1,
      name: null,
    });
  });

  it('reports Secret stringData key names only and never leaks values (block, flow, env)', () => {
    const rawEnv = 'k8s-env-secret-raw-99';
    const rawFlowEnv = 'k8s-flow-env-secret-raw-88';
    const rawBlockData = 'k8s-stringdata-raw-77';
    const rawBlockData2 = 'k8s-stringdata-raw-66';
    const rawInline = 'k8s-inline-raw-55';
    const rawInline2 = 'k8s-inline-raw-44';
    const content = fixture([
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: masked',
      'spec:',
      '  containers:',
      '    - name: app',
      '      securityContext:',
      '        runAsNonRoot: true',
      '      env:',
      '        - name: DB_PASSWORD',
      '          value: ' + rawEnv,
      '        - {name: API_TOKEN, value: ' + rawFlowEnv + '}',
      '---',
      'apiVersion: v1',
      'kind: Secret',
      'metadata:',
      '  name: block-secret',
      'stringData:',
      '  password: ' + rawBlockData,
      '  token: ' + rawBlockData2,
      '---',
      'apiVersion: v1',
      'kind: Secret',
      'metadata:',
      '  name: inline-secret',
      '  annotations:',
      '    encryption.ward/enabled: "true"',
      'stringData: {password: ' + rawInline + ', token: ' + rawInline2 + '}',
    ]);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    const rawJson = JSON.stringify(result);
    for (const raw of [rawEnv, rawFlowEnv, rawBlockData, rawBlockData2, rawInline, rawInline2]) {
      expect(rawJson).not.toContain(raw);
    }

    const envFacts = findingsByCheck(result.findings, 'secret-plaintext').filter((finding) =>
      String(finding.data['value']).startsWith('env '),
    );
    expect(envFacts).toHaveLength(2);
    expect(envFacts[0]?.data).toMatchObject({
      value: 'env DB_PASSWORD',
      keyName: 'DB_PASSWORD',
      maskedValue: maskSecret(rawEnv),
    });
    expect(envFacts[1]?.data).toMatchObject({
      value: 'env API_TOKEN',
      keyName: 'API_TOKEN',
      maskedValue: maskSecret(rawFlowEnv),
    });
    for (const fact of envFacts) {
      expect(fact.data['value']).not.toBe(rawEnv);
      expect(fact.data['maskedValue']).not.toBe(rawEnv);
      expect(JSON.stringify(fact.evidence)).not.toContain('raw');
    }
    expect(envFacts[1]?.evidence[0]?.snippet).toBe('- {name: API_TOKEN, value: k8s-…88}');

    const secretFacts = findingsByCheck(result.findings, 'secret-plaintext').filter((finding) =>
      String(finding.data['value']).startsWith('stringData keys:'),
    );
    expect(secretFacts).toHaveLength(2);
    expect(secretFacts[0]?.data).toEqual({
      file: 'app.yaml',
      line: 19,
      column: 1,
      documentIndex: 1,
      kind: 'Secret',
      name: 'block-secret',
      check: 'secret-plaintext',
      value: 'stringData keys: password, token',
    });
    expect(secretFacts[1]?.data).toEqual({
      file: 'app.yaml',
      line: 29,
      column: 1,
      documentIndex: 2,
      kind: 'Secret',
      name: 'inline-secret',
      check: 'secret-plaintext',
      value: 'stringData keys: password, token',
    });
    expect(secretFacts[1]?.evidence[0]?.snippet).toBe('stringData keys: password, token');
    expect(JSON.stringify(secretFacts)).not.toContain('raw');
  });

  it('masks quoted and escaped env values in flow mappings', () => {
    const rawEscaped = 'escaped"-secret-77';
    const content = fixture([
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: escaped',
      'spec:',
      '  containers:',
      '    - name: app',
      '      securityContext:',
      '        runAsNonRoot: true',
      '      env:',
      '        - {name: API_TOKEN, value: "escaped\\"-secret-77"}',
    ]);
    const result = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.data).toMatchObject({
      line: 11,
      value: 'env API_TOKEN',
      keyName: 'API_TOKEN',
      maskedValue: maskSecret(rawEscaped),
    });
    expect(result.findings[0]?.evidence[0]?.snippet).toBe(
      '- {name: API_TOKEN, value: ' + maskSecret(rawEscaped) + '}',
    );
    const rawJson = JSON.stringify(result);
    expect(rawJson).not.toContain(rawEscaped);
    expect(rawJson).not.toContain('secret-77');
  });

  it('bounds alias expansion for kubernetes YAML and survives deep alias bombs', () => {
    const envLines: string[] = [
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: aliased',
      'spec:',
      '  containers:',
      '    - name: app',
      '      securityContext:',
      '        runAsNonRoot: true',
      '      env:',
      '        - &secretEntry',
      '          name: DB_PASSWORD',
      '          value: alias-raw-secret-value',
    ];
    for (let index = 0; index < 105; index += 1) {
      envLines.push('        - *secretEntry');
    }
    const budgeted = analyzeKubernetes({
      relativePath: 'app.yaml',
      content: fixture(envLines),
      now: FIXED_NOW,
    });
    expect(budgeted.findings).toEqual([]);
    expect(budgeted.parseErrors).toBe(1);
    expect(budgeted.limitations).toEqual([
      'YAML alias expansion limit exceeded in app.yaml; the document was not analyzed.',
    ]);
    expect(JSON.stringify(budgeted)).not.toContain('alias-raw-secret-value');

    const bombLines: string[] = ['a0: &a0 ["x", "x", "x", "x", "x", "x", "x", "x", "x"]'];
    for (let level = 1; level < 26; level += 1) {
      const previous = 'a' + String(level - 1);
      const refs = Array.from({ length: 9 }, () => '*' + previous).join(', ');
      bombLines.push('a' + String(level) + ': &a' + String(level) + ' [' + refs + ']');
    }
    bombLines.push(
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: bomb',
      'spec:',
      '  hostPID: true',
      '  containers:',
      '    - name: app',
      '      securityContext:',
      '        runAsNonRoot: true',
    );
    const started = Date.now();
    const bombResult = analyzeKubernetes({
      relativePath: 'app.yaml',
      content: fixture(bombLines),
      now: FIXED_NOW,
    });
    expect(Date.now() - started).toBeLessThan(2000);
    expect(bombResult.parseErrors).toBe(0);
    expect(bombResult.findings).toHaveLength(1);
    expect(bombResult.findings[0]?.data['check']).toBe('host-namespace');
  });

  it('is deterministic across repeated analysis', () => {
    const content = fixture(K8S_VULNERABLE_LINES);
    const first = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    const second = analyzeKubernetes({ relativePath: 'app.yaml', content, now: FIXED_NOW });
    expect(JSON.stringify(first)).toBe(JSON.stringify(second));
  });
});

describe('server_config_audit integration (compose and kubernetes)', () => {
  it('returns compose observations through the shared runner with rules none', async () => {
    const root = makeTempDir();
    const content = fixture(COMPOSE_VULNERABLE_LINES);
    const target = writeFixtureFile(root, 'docker-compose.yml', content);
    const result = await runAudit(target);
    expect(result.findings).toHaveLength(14);
    expect(result.findings.map((finding) => finding.id)).toEqual(
      Array.from(
        { length: 14 },
        (_, index) => 'server_config_audit:obs:compose-' + String(index + 1),
      ),
    );
    for (const finding of result.findings) {
      expect(finding.findingType).toBe('observation');
      expect(finding.kind).toBe('server-config.compose');
      expect(finding.data['file']).toBe('docker-compose.yml');
    }
    expect(result.data).toMatchObject({
      targetKind: 'server-config',
      filesScanned: 1,
      filesSkipped: 0,
      filesByFormat: {
        nginx: 0,
        sshd: 0,
        systemd: 0,
        dockerfile: 0,
        compose: 1,
        kubernetes: 0,
        tls: 0,
      },
      observations: {
        nginx: 0,
        sshd: 0,
        systemd: 0,
        dockerfile: 0,
        compose: 14,
        kubernetes: 0,
        tls: 0,
      },
      parseErrors: 0,
      truncated: false,
      rulesEvaluated: 0,
      rulesMatched: 0,
      rulePacks: [],
    });
    expect(dynamicLimitations(result)).toEqual([]);
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('super-secret-value-1');
    expect(serialized).not.toContain('another-secret-value-2');
  });

  it('returns kubernetes observations with List limitation and no raw secret values', async () => {
    const root = makeTempDir();
    const target = writeFixtureFile(root, 'app.yaml', fixture(K8S_VULNERABLE_LINES));
    const result = await runAudit(target);
    expect(result.findings).toHaveLength(18);
    expect(result.findings.map((finding) => finding.id)[0]).toBe(
      'server_config_audit:obs:kubernetes-1',
    );
    expect(result.findings.map((finding) => finding.id)[17]).toBe(
      'server_config_audit:obs:kubernetes-18',
    );
    for (const finding of result.findings) {
      expect(finding.findingType).toBe('observation');
      expect(finding.kind).toBe('server-config.kubernetes');
      expect(finding.data['file']).toBe('app.yaml');
    }
    expect(result.data).toMatchObject({
      filesScanned: 1,
      parseErrors: 0,
      observations: {
        nginx: 0,
        sshd: 0,
        systemd: 0,
        dockerfile: 0,
        compose: 0,
        kubernetes: 18,
        tls: 0,
      },
      rulesEvaluated: 0,
      rulePacks: [],
    });
    expect(dynamicLimitations(result)).toEqual(['kind: List wrappers are not expanded.']);
    const serialized = serializeResult(result);
    for (const raw of [
      'k8s-super-secret-1',
      'k8s-secret-token-2',
      'k8s-secret-value-3',
      'k8s-secret-token-4',
    ]) {
      expect(serialized).not.toContain(raw);
    }
  });

  it('scans a directory with both formats and keeps per-format observation counters', async () => {
    const root = makeTempDir();
    writeFixtureFile(root, 'compose/docker-compose.yml', fixture(COMPOSE_VULNERABLE_LINES));
    writeFixtureFile(root, 'k8s/app.yaml', fixture(K8S_CLEAN_LINES));
    const result = await runAudit(root);
    expect(result.findings).toHaveLength(14);
    expect(result.findings.every((finding) => finding.kind === 'server-config.compose')).toBe(true);
    expect(result.data).toMatchObject({
      filesScanned: 2,
      filesSkipped: 0,
      filesByFormat: {
        nginx: 0,
        sshd: 0,
        systemd: 0,
        dockerfile: 0,
        compose: 1,
        kubernetes: 1,
        tls: 0,
      },
      observations: {
        nginx: 0,
        sshd: 0,
        systemd: 0,
        dockerfile: 0,
        compose: 14,
        kubernetes: 0,
        tls: 0,
      },
      parseErrors: 0,
      truncated: false,
    });
    expect(dynamicLimitations(result)).toEqual([]);
  });

  it('merges parse errors and limitations for malformed YAML alongside valid files', async () => {
    const root = makeTempDir();
    writeFixtureFile(root, 'a-compose/docker-compose.yml', 'services:\n  web: [unclosed\n');
    writeFixtureFile(root, 'b-k8s/app.yaml', fixture(K8S_VULNERABLE_LINES));
    const result = await runAudit(root);
    expect(result.data).toMatchObject({
      filesScanned: 2,
      parseErrors: 1,
      observations: {
        compose: 0,
        kubernetes: 18,
      },
    });
    expect(result.findings.map((finding) => finding.id)[0]).toBe(
      'server_config_audit:obs:kubernetes-1',
    );
    expect(dynamicLimitations(result)).toContainEqual(
      expect.stringMatching(/^Failed to parse YAML in a-compose\/docker-compose\.yml: /),
    );
    expect(dynamicLimitations(result)).toContain('kind: List wrappers are not expanded.');
  });

  it('is deterministic across repeated integrated runs', async () => {
    const root = makeTempDir();
    const target = writeFixtureFile(root, 'docker-compose.yml', fixture(COMPOSE_VULNERABLE_LINES));
    const first = await runAudit(target);
    const second = await runAudit(target);
    expect(JSON.stringify(first.findings)).toBe(JSON.stringify(second.findings));
    expect(JSON.stringify(first.data)).toBe(JSON.stringify(second.data));
    expect(dynamicLimitations(first)).toEqual(dynamicLimitations(second));
  });
});
