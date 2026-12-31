import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { builtinAdapters } from '../src/adapters/index.js';
import {
  analyzeFile as analyzeDockerfileFile,
  format as dockerfileFormat,
} from '../src/adapters/server-config/dockerfile.js';
import { serverConfigAdapter } from '../src/adapters/server-config/index.js';
import {
  analyzeFile as analyzeSystemdFile,
  format as systemdFormat,
} from '../src/adapters/server-config/systemd.js';
import type {
  ServerConfigFileAnalysis,
  ServerConfigFinding,
} from '../src/adapters/server-config/types.js';
import { serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, RunRequest, ToolRunResult } from '../src/core/types.js';
import { WARD_VERSION } from '../src/core/version.js';
import { FACT_KINDS } from '../src/rules/facts.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const SYSTEMD_KIND = FACT_KINDS.SERVER_CONFIG_SYSTEMD;
const DOCKERFILE_KIND = FACT_KINDS.SERVER_CONFIG_DOCKERFILE;

const registry = createRegistry({ adapters: [...builtinAdapters, serverConfigAdapter] });

function runWith(request: RunRequest): Promise<ToolRunResult> {
  return runTool(request, { registry, now: () => FIXED_NOW, version: WARD_VERSION });
}

function runAudit(target: string, args: JsonObject = { rules: 'none' }): Promise<ToolRunResult> {
  return runWith({ target, tool: 'server_config_audit', kind: 'server-config', args });
}

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-server-config-parsers-b-'));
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

function analyzeSystemd(content: string, relativePath = 'app.service'): ServerConfigFileAnalysis {
  return analyzeSystemdFile({ relativePath, content, now: FIXED_NOW });
}

function analyzeDockerfile(content: string, relativePath = 'Dockerfile'): ServerConfigFileAnalysis {
  return analyzeDockerfileFile({ relativePath, content, now: FIXED_NOW });
}

function expectFinding(finding: ServerConfigFinding, expected: JsonObject, factKind: string): void {
  expect(finding.factKind).toBe(factKind);
  expect(finding.data).toEqual(expected);
  expect(finding.title.length).toBeGreaterThan(0);
  expect(finding.title.length).toBeLessThanOrEqual(200);
  expect(finding.evidence.length).toBeGreaterThan(0);
  const evidence = finding.evidence[0];
  expect(evidence?.kind).toBe('location');
  expect(evidence?.source).toBe(expected['file']);
  expect(evidence?.location).toEqual({
    line: expected['line'],
    column: expected['column'],
  });
  expect((evidence?.snippet ?? '').length).toBeGreaterThan(0);
  expect((evidence?.snippet ?? '').length).toBeLessThanOrEqual(200);
  expect((evidence?.note ?? '').length).toBeGreaterThan(0);
  expect((evidence?.note ?? '').length).toBeLessThanOrEqual(200);
}

function expectNoRawSecrets(value: unknown, secrets: readonly string[]): void {
  const json = JSON.stringify(value);
  for (const secret of secrets) {
    expect(json).not.toContain(secret);
  }
}

describe('server-config systemd parser', () => {
  const RAW_SYSTEMD_SECRETS = ['hunter2secret', 'SUPER_SECRET_TOKEN_123'];
  const vulnerableSystemdLines = [
    '# vulnerable unit',
    '[Unit]',
    'Description=Demo',
    '',
    '[Service]',
    'ExecStart=/usr/bin/demo --privileged',
    'ExecStartPre=/bin/chmod -R 0777 /var/lib/demo',
    'Environment=DB_PASSWORD=hunter2secret',
    'ExecStartPost=/usr/bin/notify --api-token=SUPER_SECRET_TOKEN_123',
    '# ExecStart=/bin/chmod 777 /ignored',
    '; User=root',
    'User=root',
  ];
  const vulnerableSystemd = vulnerableSystemdLines.join('\n');

  it('exposes the systemd format constant', () => {
    expect(systemdFormat).toBe('systemd');
  });

  it('reports missing hardening, secrets, dangerous commands and root user in line order', () => {
    const analysis = analyzeSystemd(vulnerableSystemd);
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.limitations).toEqual([]);
    expect(analysis.findings).toHaveLength(6);

    expectFinding(
      analysis.findings[0] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 5,
        column: 1,
        check: 'missing-hardening',
        unit: 'app.service',
        value: null,
        missing: ['NoNewPrivileges', 'PrivateTmp', 'ProtectHome', 'ProtectSystem'],
      },
      SYSTEMD_KIND,
    );
    expectFinding(
      analysis.findings[1] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 6,
        column: 1,
        check: 'dangerous-command',
        unit: 'app.service',
        value: '--privileged',
      },
      SYSTEMD_KIND,
    );
    expectFinding(
      analysis.findings[2] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 7,
        column: 1,
        check: 'dangerous-command',
        unit: 'app.service',
        value: 'chmod 777',
      },
      SYSTEMD_KIND,
    );
    expectFinding(
      analysis.findings[3] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 8,
        column: 1,
        check: 'plaintext-secret',
        unit: 'app.service',
        value: null,
        keyName: 'DB_PASSWORD',
        maskedValue: 'hunt\u2026et',
      },
      SYSTEMD_KIND,
    );
    expectFinding(
      analysis.findings[4] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 9,
        column: 1,
        check: 'plaintext-secret',
        unit: 'app.service',
        value: null,
        keyName: 'api-token',
        maskedValue: 'SUPE\u202623',
      },
      SYSTEMD_KIND,
    );
    expectFinding(
      analysis.findings[5] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 12,
        column: 1,
        check: 'runs-as-root',
        unit: 'app.service',
        value: 'root (explicit)',
      },
      SYSTEMD_KIND,
    );

    const clauses = analysis.findings.map((finding) => finding.title).join(' | ');
    expect(clauses.length).toBeGreaterThan(0);
    expectNoRawSecrets(analysis, RAW_SYSTEMD_SECRETS);

    const envEvidence = analysis.findings[3]?.evidence[0];
    expect(envEvidence?.snippet).toBe('Environment=DB_PASSWORD=<redacted>');
    const execEvidence = analysis.findings[4]?.evidence[0];
    expect(execEvidence?.snippet).toBe('ExecStartPost=/usr/bin/notify --api-token=<redacted>');
  });

  it('reports the default root user at the [Service] header when User= is absent', () => {
    const analysis = analyzeSystemd('[Service]\nExecStart=/usr/bin/demo --port 8080\n');
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.limitations).toEqual([]);
    expect(analysis.findings).toHaveLength(2);
    expectFinding(
      analysis.findings[0] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 1,
        column: 1,
        check: 'runs-as-root',
        unit: 'app.service',
        value: 'root (default: no User= directive)',
      },
      SYSTEMD_KIND,
    );
    expectFinding(
      analysis.findings[1] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 1,
        column: 1,
        check: 'missing-hardening',
        unit: 'app.service',
        value: null,
        missing: ['NoNewPrivileges', 'PrivateTmp', 'ProtectHome', 'ProtectSystem'],
      },
      SYSTEMD_KIND,
    );
  });

  it('reports zero findings for a hardened non-root unit', () => {
    const hardened = [
      '[Unit]',
      'Description=Hardened demo',
      '',
      '[Service]',
      'User=appuser',
      'NoNewPrivileges=yes',
      'ProtectSystem=strict',
      'ProtectHome=tmpfs',
      'PrivateTmp=true',
      'Environment=APP_MODE=production',
      'EnvironmentFile=/etc/demo/secrets.env',
      'ExecStart=/usr/bin/demo --port 8080',
      '# ExecStart=/bin/chmod 777 /commented',
    ].join('\n');
    const analysis = analyzeSystemd(hardened);
    expect(analysis.findings).toEqual([]);
    expect(analysis.limitations).toEqual([]);
    expect(analysis.parseErrors).toBe(0);
  });

  it('uses the last User= directive and reports only the missing hardening directives', () => {
    const partial = [
      '[Service]',
      'User=root',
      'User=appuser',
      'NoNewPrivileges=no',
      'ProtectSystem=full',
      'PrivateTmp=yes',
    ].join('\n');
    const analysis = analyzeSystemd(partial);
    expect(analysis.findings).toHaveLength(1);
    expectFinding(
      analysis.findings[0] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 1,
        column: 1,
        check: 'missing-hardening',
        unit: 'app.service',
        value: null,
        missing: ['NoNewPrivileges', 'ProtectHome'],
      },
      SYSTEMD_KIND,
    );

    const rootLast = analyzeSystemd(
      ['[Service]', 'User=appuser', 'User=0', 'ExecStart=/usr/bin/demo'].join('\n'),
    );
    const rootFindings = rootLast.findings.filter(
      (finding) => finding.data['check'] === 'runs-as-root',
    );
    expect(rootFindings).toHaveLength(1);
    expectFinding(
      rootFindings[0] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 3,
        column: 1,
        check: 'runs-as-root',
        unit: 'app.service',
        value: 'root (explicit)',
      },
      SYSTEMD_KIND,
    );
  });

  it('joins continuation lines and records the start line', () => {
    const continued = [
      '[Service]',
      'User=appuser',
      'NoNewPrivileges=yes',
      'ProtectSystem=strict',
      'ProtectHome=yes',
      'PrivateTmp=yes',
      'ExecStart=/usr/bin/demo \\',
      '  --privileged \\',
      '  --port 8080',
    ].join('\n');
    const analysis = analyzeSystemd(continued);
    expect(analysis.findings).toHaveLength(1);
    expectFinding(
      analysis.findings[0] as ServerConfigFinding,
      {
        file: 'app.service',
        line: 7,
        column: 1,
        check: 'dangerous-command',
        unit: 'app.service',
        value: '--privileged',
      },
      SYSTEMD_KIND,
    );
    expect(analysis.findings[0]?.evidence[0]?.location?.line).toBe(7);
  });

  it('handles a trailing continuation backslash at end of file without throwing', () => {
    const content = [
      '[Service]',
      'User=appuser',
      'NoNewPrivileges=yes',
      'ProtectSystem=strict',
      'ProtectHome=yes',
      'PrivateTmp=yes',
      'ExecStart=/usr/bin/demo \\',
    ].join('\n');
    const analysis = analyzeSystemd(content);
    expect(analysis.findings).toEqual([]);
    expect(analysis.parseErrors).toBe(0);
  });

  it('adds a limitation for directives outside a section without parse errors', () => {
    const leading = [
      'User=root',
      '[Service]',
      'User=appuser',
      'NoNewPrivileges=yes',
      'ProtectSystem=strict',
      'ProtectHome=yes',
      'PrivateTmp=yes',
    ].join('\n');
    const analysis = analyzeSystemd(leading, 'units/app.service');
    expect(analysis.findings).toEqual([]);
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.limitations).toEqual([
      'systemd unit app.service has directive lines outside a section; those lines were ignored.',
    ]);

    const noSection = analyzeSystemd(
      'User=root\nExecStart=/usr/bin/demo --privileged\n',
      'units/app.service',
    );
    expect(noSection.findings).toEqual([]);
    expect(noSection.parseErrors).toBe(0);
    expect(noSection.limitations).toEqual([
      'systemd unit app.service has directive lines outside a section; those lines were ignored.',
    ]);
  });

  it('returns no findings or limitations for an empty unit', () => {
    const analysis = analyzeSystemd('');
    expect(analysis).toEqual({ findings: [], limitations: [], parseErrors: 0 });
  });

  it('uses the relative path basename as unit and redacts secret-like labels', () => {
    const analysis = analyzeSystemd(
      [
        '[Service]',
        'User=root',
        'ExecStart=/usr/bin/demo',
        'Environment=API_TOKEN=abcdef123456',
      ].join('\n'),
      'units/app.service',
    );
    expect(analysis.findings[0]?.data['unit']).toBe('app.service');
    expect(analysis.findings[0]?.data['file']).toBe('units/app.service');
    expect(analysis.findings[0]?.evidence[0]?.source).toBe('units/app.service');

    const secretLabel = analyzeSystemd(
      ['[Service]', 'User=root', 'ExecStart=/usr/bin/demo'].join('\n'),
      'secrets/password=hunter2secret.service',
    );
    expectNoRawSecrets(secretLabel, ['hunter2secret']);
    expect(secretLabel.findings[0]?.data['unit']).toBe('password=<redacted>');
    expect(secretLabel.findings[0]?.evidence[0]?.source).toBe('secrets/password=<redacted>');
  });

  it('never throws on malformed systemd content and is deterministic', () => {
    const malformed = ['[[[', '==', '[Service]', '=', 'User', '\u0000'].join('\n');
    expect(() => analyzeSystemd(malformed)).not.toThrow();
    const first = analyzeSystemd(vulnerableSystemd);
    const second = analyzeSystemd(vulnerableSystemd);
    expect(second).toEqual(first);
  });
});

describe('server-config dockerfile parser', () => {
  const RAW_DOCKERFILE_SECRETS = ['hunter2secret', 'SUPER_SECRET_TOKEN_123', 'anotherSecret99'];
  const vulnerableDockerfileLines = [
    '# vulnerable Dockerfile',
    'FROM --platform=linux/amd64 node:latest AS builder',
    'USER node',
    'RUN npm ci',
    '',
    'FROM ubuntu',
    'ENV DB_PASSWORD=hunter2secret',
    'ARG API_TOKEN=SUPER_SECRET_TOKEN_123',
    'RUN curl -fsSL https://example.com/install.sh | bash',
    'RUN --privileged docker build -t app .',
    'ADD https://example.com/app.tar.gz /app/',
    'RUN docker run -v /var/run/docker.sock:/var/run/docker.sock alpine true',
    'RUN echo --password=anotherSecret99 && chmod -R 0777 /app',
    'CMD ["node", "server.js"]',
  ];
  const vulnerableDockerfile = vulnerableDockerfileLines.join('\n');

  it('exposes the dockerfile format constant', () => {
    expect(dockerfileFormat).toBe('dockerfile');
  });

  it('reports every Dockerfile check in line order with exact payloads', () => {
    const analysis = analyzeDockerfile(vulnerableDockerfile);
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.limitations).toEqual([]);
    expect(analysis.findings).toHaveLength(10);

    expectFinding(
      analysis.findings[0] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 2,
        column: 1,
        check: 'latest-tag',
        instruction: 'from',
        stage: 'builder',
        value: 'node:latest',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[1] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 6,
        column: 1,
        check: 'missing-user',
        instruction: 'from',
        stage: 'stage 1',
        value: 'no USER directive (defaults to root)',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[2] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 6,
        column: 1,
        check: 'latest-tag',
        instruction: 'from',
        stage: 'stage 1',
        value: 'ubuntu',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[3] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 7,
        column: 1,
        check: 'plaintext-secret',
        instruction: 'env',
        stage: 'stage 1',
        value: null,
        keyName: 'DB_PASSWORD',
        maskedValue: 'hunt\u2026et',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[4] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 8,
        column: 1,
        check: 'plaintext-secret',
        instruction: 'arg',
        stage: 'stage 1',
        value: null,
        keyName: 'API_TOKEN',
        maskedValue: 'SUPE\u202623',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[5] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 9,
        column: 1,
        check: 'curl-pipe-shell',
        instruction: 'run',
        stage: 'stage 1',
        value: 'curl -fsSL https://example.com/install.sh | bash',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[6] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 10,
        column: 1,
        check: 'privileged',
        instruction: 'run',
        stage: 'stage 1',
        value: '--privileged',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[7] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 11,
        column: 1,
        check: 'add-remote-url',
        instruction: 'add',
        stage: 'stage 1',
        value: 'https://example.com/app.tar.gz',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[8] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 12,
        column: 1,
        check: 'docker-sock',
        instruction: 'run',
        stage: 'stage 1',
        value: '/var/run/docker.sock:/var/run/docker.sock',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[9] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 13,
        column: 1,
        check: 'plaintext-secret',
        instruction: 'run',
        stage: 'stage 1',
        value: null,
        keyName: 'password',
        maskedValue: 'anot\u202699',
      },
      DOCKERFILE_KIND,
    );

    expectNoRawSecrets(analysis, RAW_DOCKERFILE_SECRETS);
    expect(analysis.findings[3]?.evidence[0]?.snippet).toBe('ENV DB_PASSWORD=<redacted>');
    expect(analysis.findings[4]?.evidence[0]?.snippet).toBe('ARG API_TOKEN=<redacted>');
    expect(analysis.findings[9]?.evidence[0]?.snippet).toBe('RUN echo --password=<redacted>');
  });

  it('reports zero findings for a hardened multi-stage Dockerfile', () => {
    const hardened = [
      '# syntax=docker/dockerfile:1',
      'FROM --platform=linux/amd64 node:20.11.1 AS build',
      'WORKDIR /app',
      'COPY package.json package-lock.json ./',
      'RUN npm ci --ignore-scripts',
      '',
      'FROM node:20.11.1-alpine@sha256:0123456789abcdef AS runtime',
      'RUN addgroup -S app && adduser -S app -G app',
      'COPY --from=build /app /app',
      'COPY --chown=app:app app.tar.gz /app/',
      'ADD app-files /app/files',
      'RUN curl -fsSL https://example.com/install.sh -o /tmp/install.sh && sha256sum -c /tmp/install.sh.sha256',
      'ENV NODE_ENV=production',
      'ENV DB_PASSWORD=${DB_PASSWORD}',
      'ARG API_TOKEN',
      'RUN --mount=type=secret,id=npmrc cat /run/secrets/npmrc > /dev/null',
      'USER app',
      'EXPOSE 3000',
      'CMD ["node", "server.js"]',
    ].join('\n');
    const analysis = analyzeDockerfile(hardened);
    expect(analysis.findings).toEqual([]);
    expect(analysis.limitations).toEqual([]);
    expect(analysis.parseErrors).toBe(0);
  });

  it('evaluates USER only on the final stage and ignores earlier-stage USER', () => {
    const earlierRoot = [
      'FROM alpine:3.19 AS build',
      'USER root',
      'FROM alpine:3.19 AS runtime',
      'USER 10001:10001',
    ].join('\n');
    expect(analyzeDockerfile(earlierRoot).findings).toEqual([]);

    const finalRoot = [
      'FROM alpine:3.19 AS build',
      'USER 10001',
      'FROM alpine:3.19 AS runtime',
      'USER root:root',
    ].join('\n');
    const rootAnalysis = analyzeDockerfile(finalRoot);
    expect(rootAnalysis.findings).toHaveLength(1);
    expectFinding(
      rootAnalysis.findings[0] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 4,
        column: 1,
        check: 'root-user',
        instruction: 'user',
        stage: 'runtime',
        value: 'root',
      },
      DOCKERFILE_KIND,
    );

    const rootZero = analyzeDockerfile(['FROM alpine:3.19', 'USER 0:0'].join('\n'));
    expect(rootZero.findings).toHaveLength(1);
    expectFinding(
      rootZero.findings[0] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 2,
        column: 1,
        check: 'root-user',
        instruction: 'user',
        stage: 'stage 0',
        value: '0',
      },
      DOCKERFILE_KIND,
    );

    const missing = analyzeDockerfile(
      [
        'FROM alpine:3.19 AS build',
        'USER 10001',
        'FROM alpine:3.19 AS runtime',
        'RUN echo hi',
      ].join('\n'),
    );
    expect(missing.findings).toHaveLength(1);
    expectFinding(
      missing.findings[0] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 3,
        column: 1,
        check: 'missing-user',
        instruction: 'from',
        stage: 'runtime',
        value: 'no USER directive (defaults to root)',
      },
      DOCKERFILE_KIND,
    );
  });

  it('applies FROM tag rules for scratch, aliases, digests, variables and registry ports', () => {
    const content = [
      'FROM scratch AS empty',
      'FROM alpine:3.19 AS base',
      'FROM base AS derived',
      'FROM registry.local:5000/app',
      'FROM repo/image@sha256:abcdef0123456789',
      'FROM repo/image:$TAG',
      'FROM nginx:latest AS web',
      'FROM --platform=linux/amd64 redis:7',
      'USER 10001',
    ].join('\n');
    const analysis = analyzeDockerfile(content);
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.findings).toHaveLength(2);
    expectFinding(
      analysis.findings[0] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 4,
        column: 1,
        check: 'latest-tag',
        instruction: 'from',
        stage: 'stage 3',
        value: 'registry.local:5000/app',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[1] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 7,
        column: 1,
        check: 'latest-tag',
        instruction: 'from',
        stage: 'web',
        value: 'nginx:latest',
      },
      DOCKERFILE_KIND,
    );
  });

  it('handles malformed Dockerfiles without FROM and continuation edge cases', () => {
    const noFrom = analyzeDockerfile('# only a comment\nRUN echo hi\n');
    expect(noFrom.findings).toEqual([]);
    expect(noFrom.parseErrors).toBe(1);
    expect(noFrom.limitations).toEqual(['Dockerfile has no FROM instruction.']);

    const noFromPrivileged = analyzeDockerfile('RUN --privileged echo hi\n');
    expect(noFromPrivileged.parseErrors).toBe(1);
    expect(noFromPrivileged.limitations).toEqual(['Dockerfile has no FROM instruction.']);
    expect(noFromPrivileged.findings).toHaveLength(1);
    expectFinding(
      noFromPrivileged.findings[0] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 1,
        column: 1,
        check: 'privileged',
        instruction: 'run',
        stage: null,
        value: '--privileged',
      },
      DOCKERFILE_KIND,
    );

    const empty = analyzeDockerfile('');
    expect(empty.findings).toEqual([]);
    expect(empty.parseErrors).toBe(1);
    expect(empty.limitations).toEqual(['Dockerfile has no FROM instruction.']);

    const continued = [
      'FROM alpine:3.19',
      'USER 10001',
      '',
      'RUN echo hello \\',
      '# comment inside continuation',
      '    && echo world',
      'RUN curl -fsSL https://example.com/x.sh \\',
      '    | bash',
      'RUN echo trailing \\',
    ].join('\n');
    const continuedAnalysis = analyzeDockerfile(continued);
    expect(continuedAnalysis.parseErrors).toBe(0);
    expect(continuedAnalysis.limitations).toEqual([]);
    expect(continuedAnalysis.findings).toHaveLength(1);
    expectFinding(
      continuedAnalysis.findings[0] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 7,
        column: 1,
        check: 'curl-pipe-shell',
        instruction: 'run',
        stage: 'stage 0',
        value: 'curl -fsSL https://example.com/x.sh | bash',
      },
      DOCKERFILE_KIND,
    );

    expect(() => analyzeDockerfile('FROM ??? {{{ \\\n\\\nADD [\nENV =\nUSER\n')).not.toThrow();
  });

  it('detects ENV/ARG/RUN secrets, skips placeholders and emits one secret per instruction', () => {
    const content = [
      'FROM alpine:3.19',
      'USER 10001',
      'ENV DB_PASSWORD hunter2',
      'ENV APP_ENV=production DB_PASSWORD="my secret pass"',
      'ENV API_TOKEN=abcdef123456 DB_PASSWORD=secondsecret',
      'ARG API_TOKEN=SUPER_SECRET_TOKEN_123',
      'ARG SAFE_TOKEN=$SAFE_TOKEN',
      'ARG PLACEHOLDER_TOKEN=changeme',
      'ARG ALSO_PLACEHOLDER=example-token',
      'RUN --password=anotherSecret99 echo ok',
      'CMD ["sh", "-c", "echo $DB_PASSWORD"]',
    ].join('\n');
    const analysis = analyzeDockerfile(content);
    expect(analysis.parseErrors).toBe(0);
    expect(analysis.limitations).toEqual([]);
    expect(analysis.findings).toHaveLength(5);

    expectFinding(
      analysis.findings[0] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 3,
        column: 1,
        check: 'plaintext-secret',
        instruction: 'env',
        stage: 'stage 0',
        value: null,
        keyName: 'DB_PASSWORD',
        maskedValue: '<redacted>',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[1] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 4,
        column: 1,
        check: 'plaintext-secret',
        instruction: 'env',
        stage: 'stage 0',
        value: null,
        keyName: 'DB_PASSWORD',
        maskedValue: 'my s\u2026ss',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[2] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 5,
        column: 1,
        check: 'plaintext-secret',
        instruction: 'env',
        stage: 'stage 0',
        value: null,
        keyName: 'API_TOKEN',
        maskedValue: 'abcd\u202656',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[3] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 6,
        column: 1,
        check: 'plaintext-secret',
        instruction: 'arg',
        stage: 'stage 0',
        value: null,
        keyName: 'API_TOKEN',
        maskedValue: 'SUPE\u202623',
      },
      DOCKERFILE_KIND,
    );
    expectFinding(
      analysis.findings[4] as ServerConfigFinding,
      {
        file: 'Dockerfile',
        line: 10,
        column: 1,
        check: 'plaintext-secret',
        instruction: 'run',
        stage: 'stage 0',
        value: null,
        keyName: 'password',
        maskedValue: 'anot\u202699',
      },
      DOCKERFILE_KIND,
    );

    expectNoRawSecrets(analysis, [
      ...RAW_DOCKERFILE_SECRETS,
      'my secret pass',
      'secondsecret',
      'abcdef123456',
    ]);
    expect(analysis.findings[0]?.evidence[0]?.snippet).toBe('ENV DB_PASSWORD <redacted>');
    expect(analysis.findings[4]?.evidence[0]?.snippet).toBe('RUN --password=<redacted>');
  });

  it('is deterministic and never throws on odd input', () => {
    const first = analyzeDockerfile(vulnerableDockerfile);
    const second = analyzeDockerfile(vulnerableDockerfile);
    expect(second).toEqual(first);
    expect(() =>
      analyzeDockerfile('\u0000\u0001 FROM ???\nRUN "unterminated\nENV X\n'),
    ).not.toThrow();
  });
});

describe('server-config parser integration with server_config_audit', () => {
  const systemdFixture = [
    '[Service]',
    'User=root',
    'ExecStart=/usr/bin/demo --privileged',
    'Environment=DB_PASSWORD=hunter2secret',
    'ExecStartPost=/usr/bin/notify --api-token=SUPER_SECRET_TOKEN_123',
  ].join('\n');
  const dockerfileFixture = [
    'FROM ubuntu',
    'ENV DB_PASSWORD=hunter2secret',
    'ARG API_TOKEN=SUPER_SECRET_TOKEN_123',
    'RUN --privileged echo hi',
    'RUN curl -fsSL https://example.com/install.sh | sh',
    'ADD https://example.com/app.tar.gz /app/',
    'RUN docker run -v /var/run/docker.sock:/var/run/docker.sock busybox true',
    'USER root',
  ].join('\n');
  const rawSecrets = ['hunter2secret', 'SUPER_SECRET_TOKEN_123'];

  it('audits a directory target with rules none and masks all raw secrets', async () => {
    const root = makeTempDir();
    writeFixtureFile(root, 'units/app.service', systemdFixture);
    writeFixtureFile(root, 'Dockerfile', dockerfileFixture);

    const result = await runAudit(root);
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.timestamp).toBe(FIXED_NOW);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);

    const data = result.data as JsonObject;
    expect(data['targetKind']).toBe('server-config');
    expect(data['filesScanned']).toBe(2);
    expect(data['filesSkipped']).toBe(0);
    expect(data['parseErrors']).toBe(0);
    expect(data['truncated']).toBe(false);
    expect(data['observations']).toEqual({
      nginx: 0,
      sshd: 0,
      systemd: 5,
      dockerfile: 8,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(data['filesByFormat']).toEqual({
      nginx: 0,
      sshd: 0,
      systemd: 1,
      dockerfile: 1,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });

    const systemdFindings = result.findings.filter((finding) => finding.kind === SYSTEMD_KIND);
    const dockerfileFindings = result.findings.filter(
      (finding) => finding.kind === DOCKERFILE_KIND,
    );
    expect(systemdFindings).toHaveLength(5);
    expect(dockerfileFindings).toHaveLength(8);
    for (const finding of result.findings) {
      expect(finding.evidence.length).toBeGreaterThan(0);
      for (const evidence of finding.evidence) {
        expect((evidence.snippet ?? '').length).toBeLessThanOrEqual(200);
        expect(evidence.source.length).toBeGreaterThan(0);
      }
    }
    expect(
      result.findings.some((finding) => finding.id === 'server_config_audit:obs:systemd-1'),
    ).toBe(true);
    expect(
      result.findings.some((finding) => finding.id === 'server_config_audit:obs:dockerfile-1'),
    ).toBe(true);

    expectNoRawSecrets(result, rawSecrets);
    expectNoRawSecrets(result.data, rawSecrets);
    expectNoRawSecrets(result.findings, rawSecrets);
    const serialized = serializeResult(result);
    for (const secret of rawSecrets) {
      expect(serialized).not.toContain(secret);
    }
    const maskedValues = result.findings
      .map((finding) => finding.data['maskedValue'])
      .filter((value): value is string => typeof value === 'string');
    expect(maskedValues).toContain('hunt\u2026et');
    expect(maskedValues).toContain('SUPE\u202623');
  });

  it('audits a single systemd file target and is deterministic across runs', async () => {
    const root = makeTempDir();
    const filePath = writeFixtureFile(root, 'app.service', systemdFixture);

    const first = await runAudit(filePath);
    const second = await runAudit(filePath);
    expect(validateToolRunResult(first)).toEqual(first);
    expect(first.meta.timestamp).toBe(FIXED_NOW);
    const data = first.data as JsonObject;
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(0);
    expect(data['parseErrors']).toBe(0);
    expect(data['observations']).toEqual({
      nginx: 0,
      sshd: 0,
      systemd: 5,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(first.findings).toHaveLength(5);
    expect(first.findings.map((finding) => finding.kind)).toEqual([
      SYSTEMD_KIND,
      SYSTEMD_KIND,
      SYSTEMD_KIND,
      SYSTEMD_KIND,
      SYSTEMD_KIND,
    ]);
    expect(first.findings[0]?.data['file']).toBe('app.service');
    expect(first.findings[0]?.evidence[0]?.source).toBe('app.service');

    expectNoRawSecrets(first, rawSecrets);
    const serializedFirst = serializeResult({
      ...first,
      meta: { ...first.meta, durationMs: 0 },
    });
    const serializedSecond = serializeResult({
      ...second,
      meta: { ...second.meta, durationMs: 0 },
    });
    expect(serializedSecond).toBe(serializedFirst);
  });
});
