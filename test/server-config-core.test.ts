import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { builtinAdapters } from '../src/adapters/index.js';
import {
  classifyServerConfigFormat,
  findPlaintextSecretInText,
  isPlaceholderValue,
  isSensitiveKey,
  isServerConfigCandidate,
  makeLocationEvidence,
  redactAndBoundText,
  redactLabel,
  redactSnippetLine,
} from '../src/adapters/server-config/common.js';
import {
  collectServerConfig,
  MAX_SERVER_CONFIG_OBSERVATIONS,
  SERVER_CONFIG_ANALYZERS,
} from '../src/adapters/server-config/collect.js';
import { serverConfigAdapter, serverConfigAuditTool } from '../src/adapters/server-config/index.js';
import { SERVER_CONFIG_FORMATS } from '../src/adapters/server-config/types.js';
import type {
  CollectServerConfigFile,
  FormatAnalysisInput,
  ServerConfigAnalyzerMap,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigFormat,
  ServerConfigFormatAnalyzer,
} from '../src/adapters/server-config/types.js';
import { checkSchemaCompiles } from '../src/core/args.js';
import { WardError } from '../src/core/errors.js';
import { deserializeResult, serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, RunRequest, ToolRunResult } from '../src/core/types.js';
import { WARD_VERSION } from '../src/core/version.js';
import { FACT_KINDS } from '../src/rules/facts.js';
import { TEST_TLS_CERT_PEM } from './fixtures/tls.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const SUPPORTED_HINT =
  'Pass a supported server-config format: nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON manifest, or PEM TLS certificate/private key.';
const BINARY_HINT = 'Pass a text configuration file (binary files are not supported).';
const RAW_AWS = 'AKIAZ7Q2W8N4R6T1Y3UP';
const RAW_GENERIC = 'S3cretPassw0rd!Xy';

const registry = createRegistry({ adapters: [...builtinAdapters] });

function runWith(request: RunRequest): Promise<ToolRunResult> {
  return runTool(request, { registry, now: () => FIXED_NOW, version: WARD_VERSION });
}

function runAudit(target: string, args: JsonObject = { rules: 'none' }): Promise<ToolRunResult> {
  return runWith({ target, tool: 'server_config_audit', kind: 'server-config', args });
}

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-server-config-core-'));
  tempDirs.push(dir);
  return dir;
}

function writeFixtureFile(root: string, relativePath: string, content: string | Buffer): string {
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

async function expectWardError(promise: Promise<unknown>, code: string): Promise<WardError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(WardError);
    const wardError = error as WardError;
    expect(wardError.code).toBe(code);
    expect(wardError.hint).toBeTruthy();
    return wardError;
  }
  throw new Error('Expected a WardError with code ' + code);
}

function dataOf(result: ToolRunResult): JsonObject {
  expect(result.data).toBeDefined();
  return result.data as JsonObject;
}

function expectFormatCounts(
  value: unknown,
  expected: Partial<Record<ServerConfigFormat, number>>,
): void {
  const base: Record<ServerConfigFormat, number> = {
    nginx: 0,
    sshd: 0,
    systemd: 0,
    dockerfile: 0,
    compose: 0,
    kubernetes: 0,
    tls: 0,
  };
  expect(value).toEqual({ ...base, ...expected });
}

function withoutDuration(result: ToolRunResult): ToolRunResult {
  return { ...result, meta: { ...result.meta, durationMs: 0 } };
}

const FACT_KINDS_BY_FORMAT: Record<ServerConfigFormat, string> = {
  nginx: FACT_KINDS.SERVER_CONFIG_NGINX,
  sshd: FACT_KINDS.SERVER_CONFIG_SSHD,
  systemd: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
  dockerfile: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
  compose: FACT_KINDS.SERVER_CONFIG_COMPOSE,
  kubernetes: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
  tls: FACT_KINDS.SERVER_CONFIG_TLS,
};

function syntheticFinding(
  format: ServerConfigFormat,
  input: FormatAnalysisInput,
  index = 1,
  overrides: Partial<ServerConfigFinding> = {},
): ServerConfigFinding {
  const base: ServerConfigFinding = {
    factKind: FACT_KINDS_BY_FORMAT[format] as ServerConfigFinding['factKind'],
    title: format + ' synthetic finding ' + String(index) + ' in ' + input.relativePath,
    summary: 'Synthetic finding for collector core tests.',
    data: {
      file: input.relativePath,
      line: 1,
      column: 1,
      check: 'synthetic-check',
      value: format + '-' + String(index),
    },
    evidence: [
      makeLocationEvidence(input.relativePath, input.content, 0, format + ' synthetic check'),
    ],
    tags: ['synthetic', format],
  };
  return { ...base, ...overrides };
}

function makeAnalyzer(
  format: ServerConfigFormat,
  analyzeFile: ServerConfigFormatAnalyzer['analyzeFile'],
): ServerConfigFormatAnalyzer {
  return { format, analyzeFile };
}

function analyzersWith(
  overrides: Partial<Record<ServerConfigFormat, ServerConfigFormatAnalyzer['analyzeFile']>>,
): ServerConfigAnalyzerMap {
  const analyzers: ServerConfigAnalyzerMap = { ...SERVER_CONFIG_ANALYZERS };
  for (const format of SERVER_CONFIG_FORMATS) {
    const override = overrides[format];
    if (override !== undefined) analyzers[format] = makeAnalyzer(format, override);
  }
  return analyzers;
}

function singleFile(
  format: ServerConfigFormat,
  input: FormatAnalysisInput,
): ServerConfigFileAnalysis {
  return { findings: [syntheticFinding(format, input)], limitations: [], parseErrors: 0 };
}

describe('server-config adapter descriptor and catalog', () => {
  it('declares the adapter, path-source target kind, single tool and safe detection', async () => {
    expect(serverConfigAdapter.id).toBe('server-config');
    expect(serverConfigAdapter.name).toBe('Server config baseline');
    expect(serverConfigAdapter.description.length).toBeGreaterThan(80);
    expect(serverConfigAdapter.externalTools).toEqual([]);
    expect(serverConfigAdapter.targetKinds).toHaveLength(1);
    const kind = serverConfigAdapter.targetKinds[0]!;
    expect(kind.id).toBe('server-config');
    expect(kind.source).toBe('path');
    expect(kind.label.length).toBeGreaterThan(0);
    expect(kind.description.length).toBeGreaterThan(0);
    expect(serverConfigAdapter.detect).toBeDefined();
    expect(
      await serverConfigAdapter.detect?.({ path: '/tmp/nginx.conf', raw: '/tmp/nginx.conf' }),
    ).toBe(0);
    expect(await serverConfigAdapter.detect?.({ path: '/tmp/conf.d', raw: '/tmp/conf.d' })).toBe(0);
    expect(serverConfigAdapter.tools).toHaveLength(1);
    expect(serverConfigAdapter.tools[0]).toBe(serverConfigAuditTool);
    expect(serverConfigAdapter.tools[0]?.name).toBe('server_config_audit');
    expect(serverConfigAdapter.tools[0]?.readOnly).toBe(true);
    expect(serverConfigAuditTool.description.toLowerCase()).toContain('offline');
    expect(serverConfigAuditTool.description.toLowerCase()).toContain('read-only');
    expect(serverConfigAuditTool.description).toContain('--kind server-config');
  });

  it('declares static limitations covering offline, static parsing, secret masking, caps and TLS', () => {
    const limitations = serverConfigAuditTool.limitations;
    expect(limitations.length).toBeGreaterThan(0);
    expect(new Set(limitations).size).toBe(limitations.length);
    for (const limitation of limitations) {
      expect(typeof limitation).toBe('string');
      expect(limitation.trim().length).toBeGreaterThan(0);
    }
    const joined = limitations.join('\n').toLowerCase();
    expect(joined).toContain('offline');
    expect(joined).toContain('no network connections');
    expect(joined).toContain('include directives are not followed');
    expect(joined).toContain('match blocks');
    expect(joined).toContain('drop-ins');
    expect(joined).toContain('env_file');
    expect(joined).toContain('admission controllers');
    expect(joined).toContain('kind: list');
    expect(joined).toContain('certificate-chain');
    expect(joined).toContain('revocation');
    expect(joined).toContain('run timestamp');
    expect(joined).toContain('exactly one certificate and one private key');
    expect(joined).toContain('encrypted private keys are not inspected');
    expect(joined).toContain('yaml');
    expect(joined).toContain('parse errors');
    expect(joined).toContain('maskedvalue');
    expect(joined).toContain('masksecret');
    expect(joined).toContain('snippet fields are bounded to <= 200');
    expect(joined).toContain('node_modules');
    expect(joined).toContain('maxfiles');
    expect(joined).toContain('maxfilesizebytes');
    expect(joined).toContain('maxtotalbytes');
    expect(joined).toContain('2000');
    expect(joined).toContain('binary');
    expect(joined).toContain('rule-backed conclusions');
  });

  it('documents observation ids, fact kinds, evidence, output.data and summary in returns', () => {
    const returns = serverConfigAuditTool.returns;
    expect(returns.length).toBeGreaterThan(400);
    expect(returns).toContain('server_config_audit:obs:<format>-<n>');
    expect(returns).toContain('server_config_audit:rule:<rule-id>');
    for (const format of SERVER_CONFIG_FORMATS) {
      expect(returns).toContain('server-config.' + format);
    }
    expect(returns).toContain('weak-ssl-protocols');
    expect(returns).toContain('permit-root-login');
    expect(returns).toContain('missing-hardening');
    expect(returns).toContain('curl-pipe-shell');
    expect(returns).toContain('dangerous-capability');
    expect(returns).toContain('rbac-wildcard');
    expect(returns).toContain('certificate-expired');
    expect(returns).toContain('location');
    expect(returns).toContain('snippet');
    expect(returns).toContain('<= 200');
    expect(returns).toContain('maskSecret');
    expect(returns).toContain('targetKind');
    expect(returns).toContain('filesScanned');
    expect(returns).toContain('filesSkipped');
    expect(returns).toContain('bytesRead');
    expect(returns).toContain('truncated');
    expect(returns).toContain('filesByFormat');
    expect(returns).toContain('observations');
    expect(returns).toContain('parseErrors');
    expect(returns).toContain('rulePacks');
    expect(returns).toContain('rulesEvaluated');
    expect(returns).toContain('rulesMatched');
    expect(returns).toContain('output.summary');
    expect(returns).toContain(
      'Observation limit (2000) reached; remaining findings were not recorded.',
    );
  });

  it('declares a draft 2020-12 input schema with defaults, bounds and rules oneOf', () => {
    const schema = serverConfigAuditTool.inputSchema;
    expect(schema['type']).toBe('object');
    expect(schema['additionalProperties']).toBe(false);
    expect(schema['$schema']).toBeUndefined();
    const properties = schema['properties'] as JsonObject;
    expect(Object.keys(properties).sort()).toEqual([
      'maxFileSizeBytes',
      'maxFiles',
      'maxTotalBytes',
      'rules',
    ]);
    expect(properties['target']).toBeUndefined();
    expect(properties['kind']).toBeUndefined();

    const maxFiles = properties['maxFiles'] as JsonObject;
    expect(maxFiles['type']).toBe('integer');
    expect(maxFiles['minimum']).toBe(1);
    expect(maxFiles['maximum']).toBe(5000);
    expect(maxFiles['default']).toBe(1000);
    expect(typeof maxFiles['description']).toBe('string');
    expect(String(maxFiles['description']).length).toBeGreaterThan(0);

    const maxFileSizeBytes = properties['maxFileSizeBytes'] as JsonObject;
    expect(maxFileSizeBytes['type']).toBe('integer');
    expect(maxFileSizeBytes['minimum']).toBe(1024);
    expect(maxFileSizeBytes['maximum']).toBe(16777216);
    expect(maxFileSizeBytes['default']).toBe(2097152);
    expect(String(maxFileSizeBytes['description']).length).toBeGreaterThan(0);

    const maxTotalBytes = properties['maxTotalBytes'] as JsonObject;
    expect(maxTotalBytes['type']).toBe('integer');
    expect(maxTotalBytes['minimum']).toBe(1024);
    expect(maxTotalBytes['maximum']).toBe(67108864);
    expect(maxTotalBytes['default']).toBe(16777216);
    expect(String(maxTotalBytes['description']).length).toBeGreaterThan(0);

    const rules = properties['rules'] as JsonObject;
    expect(typeof rules['description']).toBe('string');
    expect(String(rules['description'])).toContain('server-config');
    const oneOf = rules['oneOf'] as JsonObject[];
    expect(Array.isArray(oneOf)).toBe(true);
    expect(oneOf).toHaveLength(2);
    expect(oneOf[0]).toMatchObject({ type: 'string', minLength: 1 });
    expect(oneOf[1]).toMatchObject({ type: 'array', minItems: 1, maxItems: 50 });
    expect((oneOf[1] as JsonObject)['items']).toMatchObject({ type: 'string', minLength: 1 });

    expect(checkSchemaCompiles(schema)).toBeNull();
  });

  it('registers the path-source kind and tool in an explicit registry', () => {
    const kinds = registry.listTargetKinds().map((record) => ({
      id: record.kind.id,
      source: record.kind.source,
      adapter: record.adapter.id,
    }));
    expect(kinds).toContainEqual({ id: 'server-config', source: 'path', adapter: 'server-config' });
    const tools = registry.listTools('server-config');
    expect(tools.map((record) => record.tool.name)).toEqual(['server_config_audit']);
    expect(registry.findTool('server_config_audit')?.adapter.id).toBe('server-config');
  });
});

describe('format classification', () => {
  const cases: Array<{
    name: string;
    relativePath: string;
    content: string;
    expected: ServerConfigFormat | null;
  }> = [
    { name: 'tls extension .pem', relativePath: 'cert.pem', content: 'not a pem', expected: 'tls' },
    { name: 'tls extension .crt', relativePath: 'cert.crt', content: '', expected: 'tls' },
    { name: 'tls extension .cer', relativePath: 'cert.cer', content: '', expected: 'tls' },
    { name: 'tls extension .key', relativePath: 'server.key', content: 'random', expected: 'tls' },
    { name: 'tls extension .pub', relativePath: 'server.pub', content: '', expected: 'tls' },
    { name: 'tls extension .cert', relativePath: 'server.cert', content: '', expected: 'tls' },
    { name: 'tls extension uppercase', relativePath: 'CERT.PEM', content: '', expected: 'tls' },
    {
      name: 'tls PEM marker fallback',
      relativePath: 'bundle.ini',
      content: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
      expected: 'tls',
    },
    {
      name: 'tls PEM private key marker fallback',
      relativePath: 'key.bak',
      content: '-----BEGIN RSA PRIVATE KEY-----\nMIIE\n',
      expected: 'tls',
    },
    {
      name: 'tls PEM public key marker fallback',
      relativePath: 'unknown.txt',
      content: '-----BEGIN PUBLIC KEY-----\nMIIB\n',
      expected: 'tls',
    },
    {
      name: 'sshd exact basename',
      relativePath: 'sshd_config',
      content: 'PermitRootLogin no',
      expected: 'sshd',
    },
    {
      name: 'sshd absolute path basename',
      relativePath: '/etc/ssh/sshd_config',
      content: '',
      expected: 'sshd',
    },
    {
      name: 'sshd_config.* basename',
      relativePath: 'sshd_config.prod',
      content: '',
      expected: 'sshd',
    },
    {
      name: '*.sshd_config basename',
      relativePath: 'configs/prod.sshd_config',
      content: '',
      expected: 'sshd',
    },
    {
      name: 'sshd_config.d path',
      relativePath: 'sshd_config.d/50-cloud-init.conf',
      content: '# empty\n',
      expected: 'sshd',
    },
    {
      name: 'sshd basename case-insensitive',
      relativePath: 'SSHD_CONFIG',
      content: '',
      expected: 'sshd',
    },
    {
      name: 'sshd content heuristic',
      relativePath: 'app.conf',
      content: 'PermitRootLogin yes\n',
      expected: 'sshd',
    },
    {
      name: 'sshd content heuristic in txt',
      relativePath: 'notes.txt',
      content: 'PasswordAuthentication yes\n',
      expected: 'sshd',
    },
    {
      name: 'nginx.conf basename',
      relativePath: 'nginx.conf',
      content: 'events {}',
      expected: 'nginx',
    },
    {
      name: 'nginx*.conf basename',
      relativePath: 'nginx-prod.conf',
      content: '',
      expected: 'nginx',
    },
    {
      name: 'conf.d segment with .conf',
      relativePath: 'conf.d/site.conf',
      content: '# empty',
      expected: 'nginx',
    },
    {
      name: 'sites-enabled segment with .conf',
      relativePath: 'sites-enabled/app.conf',
      content: '# empty',
      expected: 'nginx',
    },
    {
      name: 'sites-available segment with .conf',
      relativePath: 'sites-available/app.conf',
      content: '# empty',
      expected: 'nginx',
    },
    {
      name: 'nginx path segment with .conf',
      relativePath: 'etc/nginx/ssl.conf',
      content: '',
      expected: 'nginx',
    },
    {
      name: 'nginx .conf content server block',
      relativePath: 'app.conf',
      content: 'server {\n  listen 80;\n}\n',
      expected: 'nginx',
    },
    {
      name: 'nginx .conf content directive',
      relativePath: 'app.conf',
      content: 'listen 443 ssl;\n',
      expected: 'nginx',
    },
    {
      name: 'nginx .conf content proxy_pass directive',
      relativePath: 'app.conf',
      content: 'proxy_pass http://backend;\n',
      expected: 'nginx',
    },
    {
      name: 'nginx content heuristic gated to .conf',
      relativePath: 'app.cfg',
      content: 'server { listen 80; }\n',
      expected: null,
    },
    {
      name: 'unrecognized .conf',
      relativePath: 'app.conf',
      content: 'foo = bar\n',
      expected: null,
    },
    { name: 'unsupported markdown', relativePath: 'README.md', content: 'hello', expected: null },
    {
      name: 'unsupported plain text',
      relativePath: 'notes.txt',
      content: 'just notes',
      expected: null,
    },
    {
      name: 'nginx name wins over sshd content',
      relativePath: 'nginx.conf',
      content: 'PermitRootLogin yes\nserver {\n}\n',
      expected: 'nginx',
    },
    {
      name: 'sshd content wins over nginx content in .conf',
      relativePath: 'app.conf',
      content: 'PermitRootLogin yes\nserver {\n}\n',
      expected: 'sshd',
    },
    {
      name: 'systemd .service extension',
      relativePath: 'app.service',
      content: '',
      expected: 'systemd',
    },
    {
      name: 'systemd .socket extension',
      relativePath: 'app.socket',
      content: '',
      expected: 'systemd',
    },
    {
      name: 'systemd .timer extension',
      relativePath: 'app.timer',
      content: '',
      expected: 'systemd',
    },
    {
      name: 'systemd .mount extension',
      relativePath: 'app.mount',
      content: '',
      expected: 'systemd',
    },
    { name: 'systemd .path extension', relativePath: 'app.path', content: '', expected: 'systemd' },
    {
      name: 'systemd .target extension',
      relativePath: 'app.target',
      content: '',
      expected: 'systemd',
    },
    {
      name: 'systemd .slice extension',
      relativePath: 'app.slice',
      content: '',
      expected: 'systemd',
    },
    {
      name: 'systemd .scope extension',
      relativePath: 'app.scope',
      content: '',
      expected: 'systemd',
    },
    {
      name: 'systemd content heuristic Unit+Service',
      relativePath: 'custom.ini',
      content: '[Unit]\nDescription=foo\n[Service]\nExecStart=/bin/true\n',
      expected: 'systemd',
    },
    {
      name: 'systemd content heuristic Service only',
      relativePath: 'unit.ini',
      content: '[Service]\nUser=app\n',
      expected: 'systemd',
    },
    {
      name: 'systemd content heuristic extensionless',
      relativePath: 'unit',
      content: '[Unit]\nDescription=x\n',
      expected: 'systemd',
    },
    { name: 'Dockerfile exact', relativePath: 'Dockerfile', content: '', expected: 'dockerfile' },
    {
      name: 'dockerfile lowercase',
      relativePath: 'dockerfile',
      content: '',
      expected: 'dockerfile',
    },
    {
      name: 'Dockerfile.* basename',
      relativePath: 'Dockerfile.prod',
      content: '',
      expected: 'dockerfile',
    },
    {
      name: '*.Dockerfile basename',
      relativePath: 'app.Dockerfile',
      content: '',
      expected: 'dockerfile',
    },
    {
      name: '*.dockerfile basename',
      relativePath: 'app.dockerfile',
      content: '',
      expected: 'dockerfile',
    },
    {
      name: 'Dockerfile content FROM heuristic',
      relativePath: 'Containerfile',
      content: 'FROM node:22-alpine\n',
      expected: 'dockerfile',
    },
    {
      name: 'Dockerfile content after comment',
      relativePath: 'recipe.txt',
      content: '# comment\nFROM alpine:3.20\nRUN true\n',
      expected: 'dockerfile',
    },
    {
      name: 'Dockerfile content in .cfg',
      relativePath: 'recipe.cfg',
      content: 'FROM alpine\n',
      expected: 'dockerfile',
    },
    {
      name: 'Dockerfile content requires first non-comment FROM',
      relativePath: 'notdocker.txt',
      content: 'ARG X=1\nFROM alpine\n',
      expected: null,
    },
    {
      name: 'Dockerfile name wins over PEM marker',
      relativePath: 'Dockerfile',
      content: 'RUN echo "-----BEGIN CERTIFICATE-----"\n',
      expected: 'dockerfile',
    },
    {
      name: 'compose filename docker-compose.yml',
      relativePath: 'docker-compose.yml',
      content: 'services:\n  web:\n    image: nginx:1.27\n',
      expected: 'compose',
    },
    {
      name: 'compose filename docker-compose.prod.yaml',
      relativePath: 'docker-compose.prod.yaml',
      content: 'services:\n  web:\n    image: nginx:1.27\n',
      expected: 'compose',
    },
    {
      name: 'compose filename compose.yaml',
      relativePath: 'compose.yaml',
      content: 'services:\n  db:\n    image: postgres:16\n',
      expected: 'compose',
    },
    {
      name: 'malformed YAML with compose filename still compose',
      relativePath: 'compose.yaml',
      content: 'services: [\n',
      expected: 'compose',
    },
    {
      name: 'empty compose filename still compose',
      relativePath: 'docker-compose.yml',
      content: '',
      expected: 'compose',
    },
    {
      name: 'kubernetes content wins over compose filename',
      relativePath: 'compose.yml',
      content: 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n',
      expected: 'kubernetes',
    },
    {
      name: 'kubernetes YAML content apiVersion+kind',
      relativePath: 'manifests/app.yaml',
      content: 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n',
      expected: 'kubernetes',
    },
    {
      name: 'kubernetes multi-document YAML',
      relativePath: 'manifests/app.yml',
      content:
        'apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n---\napiVersion: v1\nkind: ConfigMap\n',
      expected: 'kubernetes',
    },
    {
      name: 'kubernetes List document',
      relativePath: 'manifests/app.yaml',
      content: 'apiVersion: v1\nkind: List\nitems: []\n',
      expected: 'kubernetes',
    },
    {
      name: 'YAML services mapping classifies compose',
      relativePath: 'manifests/app.yaml',
      content: 'services:\n  web:\n    image: nginx:1.27\n',
      expected: 'compose',
    },
    {
      name: 'malformed YAML with k8s filename still kubernetes',
      relativePath: 'k8s.yaml',
      content: 'apiVersion: [\n',
      expected: 'kubernetes',
    },
    {
      name: 'malformed unnamed YAML unsupported',
      relativePath: 'broken.yaml',
      content: 'services: [\n',
      expected: null,
    },
    {
      name: 'plain YAML mapping unsupported',
      relativePath: 'plain.yaml',
      content: 'foo: bar\n',
      expected: null,
    },
    { name: 'empty YAML unsupported', relativePath: 'plain.yml', content: '', expected: null },
    {
      name: 'JSON kubernetes manifest recognized by content',
      relativePath: 'manifest.json',
      content: '{"apiVersion":"v1","kind":"Pod"}',
      expected: 'kubernetes',
    },
    {
      name: 'JSON kubernetes List manifest recognized by content',
      relativePath: 'manifests.json',
      content: '{"apiVersion":"v1","kind":"List","items":[]}',
      expected: 'kubernetes',
    },
    {
      name: 'non-kubernetes JSON unsupported',
      relativePath: 'package.json',
      content: '{"name":"app","version":"1.0.0"}',
      expected: null,
    },
    {
      name: 'malformed JSON with kubernetes filename stays kubernetes',
      relativePath: 'k8s-manifest.json',
      content: '{"apiVersion":"v1",',
      expected: 'kubernetes',
    },
    {
      name: 'malformed JSON without kubernetes filename unsupported',
      relativePath: 'manifest.json',
      content: '{"apiVersion":"v1",',
      expected: null,
    },
    {
      name: 'YAML filename containing JSON kubernetes manifest',
      relativePath: 'manifests/app.yaml',
      content: '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"}}\n',
      expected: 'kubernetes',
    },
    {
      name: 'PEM marker fallback extensionless',
      relativePath: 'unnamed',
      content: '-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n',
      expected: 'tls',
    },
    {
      name: 'nginx .conf content wins over inline PEM marker',
      relativePath: 'inline.conf',
      content: 'server {\n  listen 443 ssl;\n}\n# -----BEGIN CERTIFICATE-----\n',
      expected: 'nginx',
    },
  ];

  for (const testCase of cases) {
    it(testCase.name, () => {
      expect(classifyServerConfigFormat(testCase.relativePath, testCase.content)).toBe(
        testCase.expected,
      );
    });
  }

  it('handles backslash paths consistently', () => {
    expect(classifyServerConfigFormat('etc\\nginx\\nginx.conf', 'events {}')).toBe('nginx');
    expect(classifyServerConfigFormat('sshd_config.d\\50.conf', '')).toBe('sshd');
    expect(classifyServerConfigFormat('docker-compose.yml', 'services:\n  web: {}\n')).toBe(
      'compose',
    );
  });

  it('never throws on malformed YAML or content', () => {
    expect(() => classifyServerConfigFormat('broken.yaml', 'a: [1, 2\n  b: : :')).not.toThrow();
    expect(() => classifyServerConfigFormat('broken.yaml', '&a [*a, *a]')).not.toThrow();
    expect(() => classifyServerConfigFormat('x.conf', '\u0000\u0001')).not.toThrow();
    expect(() => classifyServerConfigFormat('', '')).not.toThrow();
    expect(classifyServerConfigFormat('', '')).toBeNull();
  });

  it('matches directory candidate names and extensions', () => {
    const candidates = [
      'app.conf',
      'APP.CONF',
      'app.cfg',
      'app.cnf',
      'app.ini',
      'app.service',
      'app.socket',
      'app.timer',
      'app.mount',
      'app.path',
      'app.target',
      'app.slice',
      'app.scope',
      'app.yaml',
      'app.yml',
      'app.json',
      'k8s-manifest.json',
      'cert.pem',
      'cert.crt',
      'cert.cer',
      'key.key',
      'key.pub',
      'cert.cert',
      'sshd_config',
      'SSHD_CONFIG',
      'sshd_config.prod',
      'prod.sshd_config',
      'sshd_config.d/50.conf',
      'nginx.conf',
      'nginx-prod.conf',
      'Dockerfile',
      'dockerfile',
      'Dockerfile.prod',
      'prod.Dockerfile',
      'app.dockerfile',
      'docker-compose.yml',
      'docker-compose.override.yaml',
      'compose.yml',
      'compose.prod.yaml',
      'conf\\nginx.conf',
      'dir\\sub\\Dockerfile',
    ];
    for (const candidate of candidates) {
      expect(isServerConfigCandidate(candidate), candidate).toBe(true);
    }
    const nonCandidates = [
      'README.md',
      'notes.txt',
      'app.js',
      'app.xml',
      'Makefile',
      '.env',
      'app.conf.bak',
      'nginx.conf.bak',
      'docker-compose.txt',
      'notDockerfile',
      '',
    ];
    for (const nonCandidate of nonCandidates) {
      expect(isServerConfigCandidate(nonCandidate), nonCandidate).toBe(false);
    }
  });
});

describe('shared redaction and helper functions', () => {
  it('redacts and bounds snippet lines and labels', () => {
    const rawLine = '  password = "' + RAW_GENERIC + '"  ';
    const snippet = redactSnippetLine(rawLine);
    expect(snippet).not.toContain(RAW_GENERIC);
    expect(snippet.startsWith(' ')).toBe(false);
    expect(snippet.length).toBeLessThanOrEqual(200);
    expect(snippet).toContain('password');

    const longLine = 'x'.repeat(150) + ' password = "' + RAW_GENERIC + '" ' + 'y'.repeat(100);
    const bounded = redactSnippetLine(longLine);
    expect(bounded.length).toBeLessThanOrEqual(200);
    expect(bounded.endsWith('...')).toBe(true);
    expect(bounded).not.toContain(RAW_GENERIC);

    const label = redactLabel('api_key=' + RAW_AWS + '.conf');
    expect(label).not.toContain(RAW_AWS);
    expect(label).toContain('AKIA\u2026UP');

    expect(redactAndBoundText('a'.repeat(500), 200).length).toBe(200);
    expect(redactAndBoundText('a'.repeat(500), 200).endsWith('...')).toBe(true);
    const redactedNote = redactAndBoundText('token=' + RAW_AWS + ' ' + 'z'.repeat(400), 300);
    expect(redactedNote.length).toBeLessThanOrEqual(300);
    expect(redactedNote).not.toContain(RAW_AWS);
  });

  it('builds 1-based location evidence with redacted labels, snippets and notes', () => {
    const content = 'line1\nserver {\n  listen 80;\n}\n';
    const index = content.indexOf('server');
    const evidence = makeLocationEvidence(
      'api_key=' + RAW_AWS + '.conf',
      content,
      index,
      'check ' + RAW_AWS,
    );
    expect(evidence.kind).toBe('location');
    expect(evidence.source).not.toContain(RAW_AWS);
    expect(evidence.location).toEqual({ line: 2, column: 1 });
    expect(evidence.snippet).toBe('server {');
    expect(evidence.note).not.toContain(RAW_AWS);
    expect((evidence.note ?? '').length).toBeLessThanOrEqual(200);

    const byPosition = makeLocationEvidence(
      'nginx.conf',
      content,
      { line: 3, column: 3 },
      'listen check',
    );
    expect(byPosition.location).toEqual({ line: 3, column: 3 });
    expect(byPosition.snippet).toBe('listen 80;');
    expect(byPosition.source).toBe('nginx.conf');

    const clamped = makeLocationEvidence('nginx.conf', content, { line: 0, column: 0 }, 'clamped');
    expect(clamped.location).toEqual({ line: 1, column: 1 });
    expect(clamped.snippet).toBe('line1');

    const override = makeLocationEvidence('nginx.conf', content, 0, 'note '.repeat(100), {
      snippet: 'setup password = "' + RAW_GENERIC + '"',
    });
    expect(override.snippet).not.toContain(RAW_GENERIC);
    expect((override.snippet ?? '').length).toBeLessThanOrEqual(200);
    expect((override.note ?? '').length).toBeLessThanOrEqual(200);

    const emptyPath = makeLocationEvidence('', content, 0, 'note');
    expect(emptyPath.source.length).toBeGreaterThan(0);
  });

  it('classifies sensitive keys without matching author-style words', () => {
    const sensitive = [
      'password',
      'PASSWORD',
      'db_password',
      'DB_PASSWORD',
      'passwd',
      'PWD',
      'api_key',
      'API_KEY',
      'apiKey',
      'api-key',
      'apikey',
      'APIKEY',
      'access_key',
      'AWS_ACCESS_KEY_ID',
      'private_key',
      'PRIVATE_KEY_PATH',
      'secret',
      'client_secret',
      'MY_SECRET',
      'token',
      'AUTH_TOKEN',
      'auth',
      'authToken',
      'jwt',
      'JWT_SECRET',
      'credential',
      'credentials',
      'database_url',
      'DATABASE_URL',
      'databaseUrl',
      'connection_string',
      'CONNECTION_STRING',
      'connectionString',
      'dsn',
      'DSN',
      'MYSQLPASSWORD',
      'S3_SECRET_KEY',
      'Authorization',
    ];
    for (const key of sensitive) {
      expect(isSensitiveKey(key), key).toBe(true);
    }
    const benign = [
      'author',
      'AUTHOR',
      'username',
      'user',
      'host',
      'port',
      'image',
      'name',
      'value',
      'key',
      'access',
      'private',
      'comment',
      'description',
      'listen',
      'proxy_pass',
    ];
    for (const key of benign) {
      expect(isSensitiveKey(key), key).toBe(false);
    }
  });

  it('detects placeholder and env reference values', () => {
    const placeholders = [
      '',
      '   ',
      '${DB_PASSWORD}',
      'postgres://user:${PASS}@db/app',
      '$(SECRET_TOKEN)',
      '$DB_PASSWORD',
      'prefix/$VAR',
      '%DB_PASSWORD%',
      'changeme',
      'change-me',
      'CHANGE_ME',
      'your_password',
      'your-secret',
      'example',
      'placeholder',
      'redacted',
      'undefined',
      'null',
      'none',
      'xxx',
      '****',
      'todo',
      'replace-me',
      '<password>',
      '"changeme"',
      'my-example-secret',
      'example.com',
    ];
    for (const value of placeholders) {
      expect(isPlaceholderValue(value), JSON.stringify(value)).toBe(true);
    }
    const realValues = [
      RAW_GENERIC,
      'hunter2',
      RAW_AWS,
      'xyzEXAMPLESecret',
      'mysecretvalue123',
      'p@ss$word123',
      'abc%20def',
      'noneofyourbusiness',
    ];
    for (const value of realValues) {
      expect(isPlaceholderValue(value), JSON.stringify(value)).toBe(false);
    }
  });

  it('finds plaintext secrets in assignments and curated patterns without exposing raw values', () => {
    const flag = findPlaintextSecretInText('ExecStart=/usr/bin/app --password ' + RAW_GENERIC);
    expect(flag).toEqual({ keyName: 'password', maskedValue: 'S3cr\u2026Xy' });
    expect(JSON.stringify(flag)).not.toContain(RAW_GENERIC);

    const env = findPlaintextSecretInText('Environment=DB_PASSWORD=hunter2');
    expect(env).toEqual({ keyName: 'DB_PASSWORD', maskedValue: '<redacted>' });

    const quoted = findPlaintextSecretInText('password: "' + RAW_GENERIC + '"');
    expect(quoted).toEqual({ keyName: 'password', maskedValue: 'S3cr\u2026Xy' });

    const apiKey = findPlaintextSecretInText('API_KEY="api-secret-value-123"');
    expect(apiKey?.keyName).toBe('API_KEY');
    expect(apiKey?.maskedValue).not.toContain('api-secret-value-123');
    expect(apiKey?.maskedValue).toContain('api-');
    expect(apiKey?.maskedValue).toContain('23');

    const placeholder = findPlaintextSecretInText('password=changeme');
    expect(placeholder).toBeNull();
    expect(findPlaintextSecretInText('password="changeme"')).toBeNull();
    expect(findPlaintextSecretInText('password=${DB_PASSWORD}')).toBeNull();
    expect(findPlaintextSecretInText('password=$DB_PASSWORD')).toBeNull();
    expect(findPlaintextSecretInText('Environment=APP_MODE=production')).toBeNull();
    expect(findPlaintextSecretInText('ExecStart=/usr/bin/app --port 8080')).toBeNull();
    expect(findPlaintextSecretInText('User=app')).toBeNull();
    expect(findPlaintextSecretInText('')).toBeNull();

    const curated = findPlaintextSecretInText('key id ' + RAW_AWS);
    expect(curated).toEqual({ keyName: 'aws-access-key', maskedValue: 'AKIA\u2026UP' });

    const earliestCurated = findPlaintextSecretInText(RAW_AWS + ' password=' + RAW_GENERIC);
    expect(earliestCurated?.keyName).toBe('aws-access-key');
    const earliestAssignment = findPlaintextSecretInText('password=' + RAW_GENERIC + ' ' + RAW_AWS);
    expect(earliestAssignment?.keyName).toBe('password');

    const privateKey = findPlaintextSecretInText(
      '-----BEGIN PRIVATE KEY-----\nMIIEsecretbody\n-----END PRIVATE KEY-----\n',
    );
    expect(privateKey?.keyName).toBe('private-key');
    expect(JSON.stringify(privateKey)).not.toContain('MIIEsecretbody');

    const camel = findPlaintextSecretInText('clientSecret = "' + RAW_GENERIC + '"');
    expect(camel?.keyName).toBe('clientSecret');
    expect(JSON.stringify(camel)).not.toContain(RAW_GENERIC);

    expect(findPlaintextSecretInText('ExecStart=/usr/bin/app --password ' + RAW_GENERIC)).toEqual(
      flag,
    );
  });
});

const NGINX_ADD_HEADER_LIMITATION =
  'nginx add_header inheritance rules and context overrides are not resolved; headers are matched statically per server block.';

const CLEAN_NGINX =
  'server {\n' +
  '  listen 443 ssl;\n' +
  '  ssl_protocols TLSv1.2 TLSv1.3;\n' +
  '  ssl_ciphers HIGH:!aNULL:!MD5;\n' +
  '  add_header X-Content-Type-Options nosniff always;\n' +
  '  add_header X-Frame-Options DENY always;\n' +
  '  add_header Referrer-Policy no-referrer always;\n' +
  '  add_header Content-Security-Policy "default-src \'self\'" always;\n' +
  '  add_header Strict-Transport-Security "max-age=31536000" always;\n' +
  '}\n';

const validSamples: Array<{ format: ServerConfigFormat; file: string; content: string }> = [
  { format: 'nginx', file: 'nginx.conf', content: CLEAN_NGINX },
  {
    format: 'sshd',
    file: 'sshd_config',
    content:
      'PermitRootLogin no\n' +
      'PermitEmptyPasswords no\n' +
      'PasswordAuthentication no\n' +
      'MaxAuthTries 4\n' +
      'X11Forwarding no\n' +
      'AllowTcpForwarding no\n' +
      'PermitUserEnvironment no\n' +
      'KexAlgorithms curve25519-sha256\n' +
      'Ciphers chacha20-poly1305@openssh.com\n' +
      'MACs hmac-sha2-256\n',
  },
  {
    format: 'systemd',
    file: 'app.service',
    content:
      '[Unit]\nDescription=Test\n[Service]\nUser=app\nExecStart=/bin/true\n' +
      'NoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\nProtectHome=yes\n',
  },
  { format: 'dockerfile', file: 'Dockerfile', content: 'FROM node:22-alpine\nUSER node\n' },
  {
    format: 'compose',
    file: 'docker-compose.yml',
    content:
      'services:\n  web:\n    image: nginx:1.27\n    user: "10001:10001"\n' +
      '    healthcheck:\n      test: ["CMD", "true"]\n',
  },
  {
    format: 'kubernetes',
    file: 'deployment.yaml',
    content:
      'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n' +
      '  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n' +
      '      containers:\n        - name: web\n          image: nginx:1.27\n',
  },
  { format: 'tls', file: 'cert.pem', content: TEST_TLS_CERT_PEM },
];

describe('validateTarget', () => {
  it('accepts a directory target', async () => {
    const dir = makeTempDir();
    const validation = await serverConfigAdapter.validateTarget({
      path: dir,
      kind: 'server-config',
      raw: dir,
    });
    expect(validation).toEqual({ ok: true });
  });

  it('accepts valid single-file samples for every supported format', async () => {
    const root = makeTempDir();
    for (const sample of validSamples) {
      const filePath = writeFixtureFile(root, sample.file, sample.content);
      const validation = await serverConfigAdapter.validateTarget({
        path: filePath,
        kind: 'server-config',
        raw: filePath,
      });
      expect(validation, sample.format).toEqual({ ok: true });
    }
  });

  it('rejects unsupported formats with an actionable supported-format hint', async () => {
    const root = makeTempDir();
    const plain = writeFixtureFile(root, 'notes.txt', 'hello world');
    const plainValidation = await serverConfigAdapter.validateTarget({
      path: plain,
      kind: 'server-config',
      raw: plain,
    });
    expect(plainValidation.ok).toBe(false);
    if (!plainValidation.ok) {
      expect(plainValidation.error).toBeInstanceOf(WardError);
      expect(plainValidation.error.code).toBe('TARGET_REJECTED');
      expect(plainValidation.error.hint).toBe(SUPPORTED_HINT);
      expect(plainValidation.error.details).toMatchObject({
        target: plain,
        path: plain,
        kind: 'server-config',
      });
      expect(JSON.stringify(plainValidation.error)).not.toContain('hello world');
    }

    const randomConf = writeFixtureFile(root, 'mystery.conf', 'foo = bar\n');
    const confError = await expectWardError(runAudit(randomConf), 'TARGET_REJECTED');
    expect(confError.hint).toBe(SUPPORTED_HINT);
    expect(confError.details?.['kind']).toBe('server-config');
  });

  it('rejects binary files before format classification', async () => {
    const root = makeTempDir();
    const binary = writeFixtureFile(
      root,
      'nginx.conf',
      Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x01]),
    );
    const validation = await serverConfigAdapter.validateTarget({
      path: binary,
      kind: 'server-config',
      raw: binary,
    });
    expect(validation.ok).toBe(false);
    if (!validation.ok) {
      expect(validation.error.code).toBe('TARGET_REJECTED');
      expect(validation.error.hint).toBe(BINARY_HINT);
      expect(validation.error.details).toMatchObject({
        target: binary,
        path: binary,
        kind: 'server-config',
      });
    }
    const runnerError = await expectWardError(runAudit(binary), 'TARGET_REJECTED');
    expect(runnerError.hint).toBe(BINARY_HINT);
  });

  it('rejects a non-regular, non-directory path', async () => {
    if (process.platform !== 'win32') {
      const root = makeTempDir();
      const fifoPath = path.join(root, 'pipe.fifo');
      execFileSync('mkfifo', [fifoPath]);
      const validation = await serverConfigAdapter.validateTarget({
        path: fifoPath,
        kind: 'server-config',
        raw: fifoPath,
      });
      expect(validation.ok).toBe(false);
      if (!validation.ok) {
        expect(validation.error.code).toBe('TARGET_REJECTED');
        expect(validation.error.message).toContain('is not a regular file or directory');
        expect(validation.error.hint).toBe('Pass a file or directory path.');
      }
      const runnerError = await expectWardError(runAudit(fifoPath), 'TARGET_REJECTED');
      expect(runnerError.message).toBe(
        'Target "' + fifoPath + '" is not a regular file or directory',
      );
      expect(runnerError.hint).toBe('Pass a file or directory path.');
    }
  });

  it('reports TARGET_NOT_FOUND for a missing path via the runner', async () => {
    const root = makeTempDir();
    const missing = path.join(root, 'missing.conf');
    const error = await expectWardError(runAudit(missing), 'TARGET_NOT_FOUND');
    expect(error.message).toBe('Target "' + missing + '" does not exist');
    expect(error.hint).toBe('Check the path and try again.');
    expect(error.details).toEqual({ target: missing, path: path.resolve(missing) });
  });

  it('rejects an unknown target kind and redacts secret-like labels in errors', async () => {
    const root = makeTempDir();
    const filePath = writeFixtureFile(root, 'nginx.conf', 'server {}\n');
    const wrongKind = await serverConfigAdapter.validateTarget({
      path: filePath,
      kind: 'generic-file',
      raw: filePath,
    });
    expect(wrongKind.ok).toBe(false);
    if (!wrongKind.ok) {
      expect(wrongKind.error.code).toBe('TARGET_REJECTED');
      expect(wrongKind.error.hint).toContain('server-config');
    }

    const secretNamed = writeFixtureFile(root, 'notes-api_key=' + RAW_AWS + '.txt', 'plain notes');
    const error = await expectWardError(runAudit(secretNamed), 'TARGET_REJECTED');
    expect(error.hint).toBe(SUPPORTED_HINT);
    expect(JSON.stringify(error.message)).not.toContain(RAW_AWS);
    expect(JSON.stringify(error.details)).not.toContain(RAW_AWS);
  });
});

describe('directory guardrails', () => {
  it('skips traps, symlinks, binaries, oversize and unsupported candidates with limitations', async () => {
    const root = makeTempDir();
    const outside = makeTempDir();
    const nginxContent = CLEAN_NGINX;
    const deployContent = 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n';
    writeFixtureFile(root, 'nginx.conf', nginxContent);
    writeFixtureFile(root, 'deploy.yaml', deployContent);
    writeFixtureFile(root, 'mystery.conf', 'foo = bar\n');
    writeFixtureFile(root, 'notes.txt', 'not a candidate\n');
    writeFixtureFile(root, '.git/hooks/evil.conf', nginxContent);
    writeFixtureFile(root, 'node_modules/pkg/ssl.conf', nginxContent);
    writeFixtureFile(root, 'binary.conf', Buffer.from([0x00, 0x01, 0x02, 0x03]));
    const bigContent = 'server {\n# ' + 'x'.repeat(1200) + '\n}\n';
    writeFixtureFile(root, 'big.conf', bigContent);
    const outsideFile = writeFixtureFile(outside, 'outside.conf', nginxContent);
    symlinkSync(outsideFile, path.join(root, 'link.conf'));

    const result = await runAudit(root, { rules: 'none', maxFileSizeBytes: 1024 });
    expect(validateToolRunResult(result)).toEqual(result);
    const data = dataOf(result);
    expect(data['targetKind']).toBe('server-config');
    expect(data['filesScanned']).toBe(2);
    expect(data['filesSkipped']).toBe(5);
    expect(data['bytesRead']).toBe(
      Buffer.byteLength(nginxContent, 'utf8') + Buffer.byteLength(deployContent, 'utf8'),
    );
    expect(data['truncated']).toBe(true);
    expectFormatCounts(data['filesByFormat'], { nginx: 1, kubernetes: 1 });
    expectFormatCounts(data['observations'], {});
    expect(data['parseErrors']).toBe(0);
    expect(data['rulePacks']).toEqual([]);
    expect(data['rulesEvaluated']).toBe(0);
    expect(data['rulesMatched']).toBe(0);
    expect(result.findings).toEqual([]);
    expect(result.meta.target).toEqual({
      path: root,
      kind: 'server-config',
      adapter: 'server-config',
    });
    expect('sizeBytes' in result.meta.target).toBe(false);
    expect('sha256' in result.meta.target).toBe(false);

    expect(result.limitations.slice(0, serverConfigAuditTool.limitations.length)).toEqual(
      serverConfigAuditTool.limitations,
    );
    const dynamic = result.limitations.slice(serverConfigAuditTool.limitations.length);
    expect(dynamic).toContain('Skipped 1 symbolic link(s); symbolic links are not followed.');
    expect(dynamic).toContain('Skipped 1 binary file(s) (NUL byte in the first 8192 bytes).');
    expect(dynamic).toContain(
      'Skipped 1 other file(s) or entry(ies) excluded by the text-like allowlist or unsupported entry type.',
    );
    expect(dynamic).toContain('Skipped 1 file(s) larger than maxFileSizeBytes=1024.');
    expect(dynamic).toContain(
      'Skipped 1 file(s) not recognized as a supported server-config format.',
    );
    const joined = result.limitations.join('\n');
    expect(joined).not.toContain('evil.conf');
    expect(joined).not.toContain('outside.conf');
    expect(result.summary).toContain('Scanned 2 server-config file(s)');
    expect(result.summary).toContain('truncated');
    expect(result.summary).toContain('nginx 1');
    expect(result.summary).toContain('kubernetes 1');
  });

  it('enforces maxFiles and reports truncation once', async () => {
    const root = makeTempDir();
    const content = CLEAN_NGINX;
    for (const name of ['a/nginx-a.conf', 'b/nginx-b.conf', 'c/nginx-c.conf']) {
      writeFixtureFile(root, name, content);
    }
    const result = await runAudit(root, { rules: 'none', maxFiles: 1 });
    validateToolRunResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(0);
    expect(data['truncated']).toBe(true);
    expectFormatCounts(data['filesByFormat'], { nginx: 1 });
    expectFormatCounts(data['observations'], {});
    const dynamic = result.limitations.slice(serverConfigAuditTool.limitations.length);
    expect(dynamic.filter((line) => line.includes('maxFiles limit'))).toEqual([
      'Stopped scanning after 1 file(s) (maxFiles limit); remaining files were not scanned.',
    ]);
    expect(result.summary).toContain('truncated');
  });

  it('clarifies candidate vs recognized counts when maxFiles stops after an unrecognized file', async () => {
    const root = makeTempDir();
    writeFixtureFile(root, 'a-invalid.yaml', 'not: [valid\n');
    writeFixtureFile(root, 'nginx.conf', CLEAN_NGINX);
    const result = await runAudit(root, { rules: 'none', maxFiles: 1 });
    validateToolRunResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(0);
    expect(data['filesSkipped']).toBe(1);
    expect(data['truncated']).toBe(true);
    expectFormatCounts(data['filesByFormat'], {});
    const dynamic = result.limitations.slice(serverConfigAuditTool.limitations.length);
    expect(dynamic).toContain(
      'Stopped scanning after 1 candidate file(s) (maxFiles limit); 0 recognized and analyzed, 1 unrecognized; remaining files were not scanned.',
    );
    expect(dynamic).not.toContain(
      'Stopped scanning after 1 file(s) (maxFiles limit); remaining files were not scanned.',
    );
    expect(dynamic).toContain(
      'Skipped 1 file(s) not recognized as a supported server-config format.',
    );
    expect(result.summary).toContain('truncated');
  });

  it('enforces maxTotalBytes and reports truncation', async () => {
    const root = makeTempDir();
    const content = CLEAN_NGINX + '# ' + 'a'.repeat(450) + '\n';
    writeFixtureFile(root, 'a.conf', content);
    writeFixtureFile(root, 'b.conf', content);
    const result = await runAudit(root, {
      rules: 'none',
      maxFileSizeBytes: 2048,
      maxTotalBytes: 1024,
    });
    validateToolRunResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(0);
    expect(data['truncated']).toBe(true);
    expect(data['bytesRead']).toBe(Buffer.byteLength(content, 'utf8'));
    expectFormatCounts(data['filesByFormat'], { nginx: 1 });
    const dynamic = result.limitations.slice(serverConfigAuditTool.limitations.length);
    expect(
      dynamic.some(
        (line) =>
          line.includes('Stopped scanning after ') && line.includes('(maxTotalBytes=1024 limit)'),
      ),
    ).toBe(true);
  });

  it('handles an empty directory and a directory with only non-candidates', async () => {
    const emptyDir = makeTempDir();
    const emptyResult = await runAudit(emptyDir);
    expect(validateToolRunResult(emptyResult)).toEqual(emptyResult);
    const emptyData = dataOf(emptyResult);
    expect(emptyData['filesScanned']).toBe(0);
    expect(emptyData['filesSkipped']).toBe(0);
    expect(emptyData['bytesRead']).toBe(0);
    expect(emptyData['truncated']).toBe(false);
    expect(emptyData['parseErrors']).toBe(0);
    expectFormatCounts(emptyData['filesByFormat'], {});
    expectFormatCounts(emptyData['observations'], {});
    expect(emptyResult.findings).toEqual([]);
    expect(emptyResult.limitations).toEqual(serverConfigAuditTool.limitations);
    expect(emptyResult.summary).toContain('Scanned 0 server-config file(s)');
    expect(emptyResult.summary).toContain('files by format: nginx 0');

    const onlyNotes = makeTempDir();
    writeFixtureFile(onlyNotes, 'notes.txt', 'notes\n');
    const notesResult = await runAudit(onlyNotes);
    validateToolRunResult(notesResult);
    const notesData = dataOf(notesResult);
    expect(notesData['filesScanned']).toBe(0);
    expect(notesData['filesSkipped']).toBe(1);
    expect(notesData['truncated']).toBe(false);
    expect(notesResult.limitations.slice(serverConfigAuditTool.limitations.length)).toEqual([
      'Skipped 1 other file(s) or entry(ies) excluded by the text-like allowlist or unsupported entry type.',
    ]);
  });
});

describe('single-file targets', () => {
  it('partially reads files larger than min(maxFileSizeBytes, maxTotalBytes) and marks truncation', async () => {
    const root = makeTempDir();
    const content = CLEAN_NGINX + '# ' + 'x'.repeat(3000) + '\n';
    const filePath = writeFixtureFile(root, 'nginx.conf', content);
    const result = await runAudit(filePath, { rules: 'none', maxFileSizeBytes: 1024 });
    expect(validateToolRunResult(result)).toEqual(result);
    const data = dataOf(result);
    expect(data['targetKind']).toBe('server-config');
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(0);
    expect(data['bytesRead']).toBe(1024);
    expect(data['truncated']).toBe(true);
    expectFormatCounts(data['filesByFormat'], { nginx: 1 });
    expectFormatCounts(data['observations'], {});
    expect(data['parseErrors']).toBe(0);
    expect(data['rulePacks']).toEqual([]);
    expect(data['rulesEvaluated']).toBe(0);
    expect(data['rulesMatched']).toBe(0);
    expect(result.findings).toEqual([]);
    expect(result.meta.target).toEqual({
      path: filePath,
      kind: 'server-config',
      adapter: 'server-config',
      sizeBytes: Buffer.byteLength(content, 'utf8'),
      sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
    });
    const dynamic = result.limitations.slice(serverConfigAuditTool.limitations.length);
    expect(dynamic).toEqual([
      'File read was truncated at the effective cap; only the read portion was analyzed (effective cap: 1024 bytes = min(maxFileSizeBytes, maxTotalBytes)).',
      NGINX_ADD_HEADER_LIMITATION,
    ]);
    expect(result.summary).toContain('truncated');

    const minLimit = await runAudit(filePath, {
      rules: 'none',
      maxFileSizeBytes: 4096,
      maxTotalBytes: 1024,
    });
    validateToolRunResult(minLimit);
    expect(dataOf(minLimit)['bytesRead']).toBe(1024);
    expect(dataOf(minLimit)['truncated']).toBe(true);
    expect(minLimit.limitations.slice(serverConfigAuditTool.limitations.length)[0]).toContain(
      '(effective cap: 1024 bytes = min(maxFileSizeBytes, maxTotalBytes))',
    );
  });

  it('runs a single-file sample for every format with clean fixtures', async () => {
    const root = makeTempDir();
    for (const sample of validSamples) {
      const filePath = writeFixtureFile(root, sample.file, sample.content);
      const result = await runAudit(filePath);
      expect(validateToolRunResult(result)).toEqual(result);
      const data = dataOf(result);
      expect(data['targetKind'], sample.format).toBe('server-config');
      expect(data['filesScanned'], sample.format).toBe(1);
      expect(data['filesSkipped'], sample.format).toBe(0);
      expect(data['bytesRead'], sample.format).toBe(Buffer.byteLength(sample.content, 'utf8'));
      expect(data['truncated'], sample.format).toBe(false);
      expect(data['parseErrors'], sample.format).toBe(0);
      expectFormatCounts(data['filesByFormat'], { [sample.format]: 1 });
      expectFormatCounts(data['observations'], {});
      expect(data['rulePacks'], sample.format).toEqual([]);
      expect(data['rulesEvaluated'], sample.format).toBe(0);
      expect(data['rulesMatched'], sample.format).toBe(0);
      expect(result.findings, sample.format).toEqual([]);
      expect(result.limitations, sample.format).toEqual([
        ...serverConfigAuditTool.limitations,
        ...(sample.format === 'nginx' ? [NGINX_ADD_HEADER_LIMITATION] : []),
      ]);
      expect(result.meta.tool, sample.format).toBe('server_config_audit');
      expect(result.meta.adapter, sample.format).toBe('server-config');
      expect(result.meta.timestamp, sample.format).toBe(FIXED_NOW);
      expect(result.meta.target.kind, sample.format).toBe('server-config');
      expect(result.meta.target.sizeBytes, sample.format).toBe(
        Buffer.byteLength(sample.content, 'utf8'),
      );
      expect(result.meta.target.sha256, sample.format).toMatch(/^[0-9a-f]{64}$/);
      expect(result.summary, sample.format).toContain(
        'files by format: ' +
          SERVER_CONFIG_FORMATS.map((format) =>
            format === sample.format ? format + ' 1' : format + ' 0',
          ).join(', '),
      );
      expect(deserializeResult(serializeResult(result))).toEqual(result);
    }
  });

  it('runs a directory with every format plus an unsupported candidate deterministically', async () => {
    const root = makeTempDir();
    let expectedBytes = 0;
    for (const sample of validSamples) {
      writeFixtureFile(root, sample.file, sample.content);
      expectedBytes += Buffer.byteLength(sample.content, 'utf8');
    }
    writeFixtureFile(root, 'unknown.conf', 'foo = bar\n');

    const first = await runAudit(root);
    const second = await runAudit(root);
    expect(validateToolRunResult(first)).toEqual(first);
    expect(first.findings).toEqual([]);
    expect(first.data).toEqual(second.data);
    expect(first.summary).toBe(second.summary);
    expect(first.limitations).toEqual(second.limitations);
    expect(serializeResult(withoutDuration(first))).toBe(serializeResult(withoutDuration(second)));

    const data = dataOf(first);
    expect(data['filesScanned']).toBe(7);
    expect(data['filesSkipped']).toBe(1);
    expect(data['bytesRead']).toBe(expectedBytes);
    expect(data['truncated']).toBe(false);
    expect(data['parseErrors']).toBe(0);
    expectFormatCounts(data['filesByFormat'], {
      nginx: 1,
      sshd: 1,
      systemd: 1,
      dockerfile: 1,
      compose: 1,
      kubernetes: 1,
      tls: 1,
    });
    expectFormatCounts(data['observations'], {});
    expect(data['rulePacks']).toEqual([]);
    expect(data['rulesEvaluated']).toBe(0);
    expect(data['rulesMatched']).toBe(0);
    expect(first.limitations.slice(0, serverConfigAuditTool.limitations.length)).toEqual(
      serverConfigAuditTool.limitations,
    );
    expect(first.limitations.slice(serverConfigAuditTool.limitations.length)).toEqual([
      NGINX_ADD_HEADER_LIMITATION,
      'Skipped 1 file(s) not recognized as a supported server-config format.',
    ]);
    expect(first.summary).toContain('Scanned 7 server-config file(s)');
    expect(first.summary).toContain('1 skipped');
    expect(first.summary).toContain('tls 1');
    expect(first.summary).toContain('rule packs: (none), rules evaluated 0, rules matched 0');
  });

  it('handles an empty recognized file without crashing', async () => {
    const root = makeTempDir();
    const filePath = writeFixtureFile(root, 'nginx.conf', '');
    const result = await runAudit(filePath);
    validateToolRunResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(1);
    expect(data['bytesRead']).toBe(0);
    expect(data['truncated']).toBe(false);
    expectFormatCounts(data['filesByFormat'], { nginx: 1 });
    expectFormatCounts(data['observations'], {});
    expect(result.findings).toEqual([]);
    expect(result.limitations).toEqual(serverConfigAuditTool.limitations);
  });

  it('rejects unsupported and binary single files through the runner', async () => {
    const root = makeTempDir();
    const unsupported = writeFixtureFile(root, 'notes.txt', 'plain notes');
    const unsupportedError = await expectWardError(runAudit(unsupported), 'TARGET_REJECTED');
    expect(unsupportedError.hint).toBe(SUPPORTED_HINT);
    expect(unsupportedError.details).toMatchObject({
      target: unsupported,
      path: unsupported,
      kind: 'server-config',
    });

    const binary = writeFixtureFile(root, 'cert.pem', Buffer.from([0x00, 0x01, 0x02]));
    const binaryError = await expectWardError(runAudit(binary), 'TARGET_REJECTED');
    expect(binaryError.hint).toBe(BINARY_HINT);
  });

  it('rejects invalid arguments and unknown rules with INVALID_ARGUMENT', async () => {
    const root = makeTempDir();
    const filePath = writeFixtureFile(root, 'nginx.conf', 'server { listen 80; }\n');
    const invalidArgs: JsonObject[] = [
      { rules: 'none', maxFiles: 0 },
      { rules: 'none', maxFiles: 5001 },
      { rules: 'none', maxFiles: 'many' },
      { rules: 'none', maxFileSizeBytes: 512 },
      { rules: 'none', maxFileSizeBytes: 16777217 },
      { rules: 'none', maxTotalBytes: 512 },
      { rules: 'none', maxTotalBytes: 67108865 },
      { rules: [] },
      { rules: 'none', extra: true },
    ];
    for (const args of invalidArgs) {
      const error = await expectWardError(runAudit(filePath, args), 'INVALID_ARGUMENT');
      expect(error.details?.['tool']).toBe('server_config_audit');
    }

    const unknownRules = await expectWardError(
      runAudit(filePath, { rules: 'does-not-exist' }),
      'INVALID_ARGUMENT',
    );
    expect(unknownRules.message).toContain('does-not-exist');
    expect(unknownRules.hint).toContain('Available rule packs:');
    expect(unknownRules.hint).toContain('details.availableRules');
    expect(unknownRules.hint).not.toContain('server-config.nginx.weak-ssl-protocols');
    expect(Array.isArray(unknownRules.details?.['availablePacks'])).toBe(true);
    expect(Array.isArray(unknownRules.details?.['availableRules'])).toBe(true);

    const unknownArrayRules = await expectWardError(
      runAudit(filePath, { rules: ['definitely-unknown', 'also-unknown'] }),
      'INVALID_ARGUMENT',
    );
    expect(unknownArrayRules.message).toContain('definitely-unknown');
    expect(unknownArrayRules.message).toContain('also-unknown');
  });

  it('reports TOOL_NOT_FOUND for unknown tools via runner and direct execution', async () => {
    const root = makeTempDir();
    const filePath = writeFixtureFile(root, 'nginx.conf', 'server { listen 80; }\n');
    const runnerError = await expectWardError(
      runWith({
        target: filePath,
        tool: 'not_a_tool',
        kind: 'server-config',
        args: { rules: 'none' },
      }),
      'TOOL_NOT_FOUND',
    );
    expect(runnerError.message).toContain('not_a_tool');
    expect(runnerError.hint).toContain('server_config_audit');

    const directError = await expectWardError(
      serverConfigAdapter.execute('bad_tool', {
        target: { path: filePath, kind: 'server-config', adapter: 'server-config' },
        args: { rules: 'none' },
        timestamp: FIXED_NOW,
      }),
      'TOOL_NOT_FOUND',
    );
    expect(directError.hint).toBe('Available server-config tools: server_config_audit.');
    expect(directError.details).toEqual({ tool: 'bad_tool', adapter: 'server-config' });
  });
});

describe('collectServerConfig orchestration', () => {
  it('assigns deterministic per-format ids, counts, facts and merged limitations', () => {
    const files: CollectServerConfigFile[] = [
      { relativePath: 'nginx.conf', content: 'server {\n  listen 80;\n}\n', sizeBytes: 25 },
      { relativePath: 'mystery.conf', content: 'foo = bar\n', sizeBytes: 10 },
      { relativePath: 'sshd_config', content: 'PermitRootLogin no\n', sizeBytes: 19 },
      { relativePath: 'app.service', content: '[Service]\nUser=app\n', sizeBytes: 20 },
      { relativePath: 'Dockerfile', content: 'FROM node:22-alpine\n', sizeBytes: 19 },
      {
        relativePath: 'docker-compose.yml',
        content: 'services:\n  web:\n    image: nginx:1.27\n',
        sizeBytes: 40,
      },
      {
        relativePath: 'deploy.yaml',
        content: 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n',
        sizeBytes: 60,
      },
      {
        relativePath: 'cert.pem',
        content: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
        sizeBytes: 50,
      },
    ];
    const analyzers = analyzersWith({
      nginx: (input) => ({
        findings: [syntheticFinding('nginx', input, 1), syntheticFinding('nginx', input, 2)],
        limitations: ['nginx module limitation', 'shared limitation'],
        parseErrors: 1,
      }),
      sshd: (input) => ({
        findings: [syntheticFinding('sshd', input)],
        limitations: ['sshd module limitation'],
        parseErrors: 0,
      }),
      systemd: (input) => ({
        findings: [syntheticFinding('systemd', input)],
        limitations: ['systemd module limitation'],
        parseErrors: 0,
      }),
      dockerfile: (input) => ({
        findings: [syntheticFinding('dockerfile', input)],
        limitations: ['dockerfile module limitation'],
        parseErrors: 0,
      }),
      compose: (input) => ({
        findings: [syntheticFinding('compose', input)],
        limitations: ['compose module limitation'],
        parseErrors: 0,
      }),
      kubernetes: (input) => ({
        findings: [syntheticFinding('kubernetes', input)],
        limitations: ['kubernetes module limitation'],
        parseErrors: 0,
      }),
      tls: (input) => ({
        findings: [syntheticFinding('tls', input)],
        limitations: ['tls module limitation'],
        parseErrors: 0,
      }),
    });

    const result = collectServerConfig({
      files,
      now: FIXED_NOW,
      extraSkipped: 2,
      walkerLimitations: ['walker limitation one', 'shared limitation'],
      analyzers,
    });

    expect(result.observations.map((entry) => entry.id)).toEqual([
      'server_config_audit:obs:nginx-1',
      'server_config_audit:obs:nginx-2',
      'server_config_audit:obs:sshd-1',
      'server_config_audit:obs:systemd-1',
      'server_config_audit:obs:dockerfile-1',
      'server_config_audit:obs:compose-1',
      'server_config_audit:obs:kubernetes-1',
      'server_config_audit:obs:tls-1',
    ]);
    expect(result.counts).toEqual({
      nginx: 2,
      sshd: 1,
      systemd: 1,
      dockerfile: 1,
      compose: 1,
      kubernetes: 1,
      tls: 1,
    });
    expect(result.filesByFormat).toEqual({
      nginx: 1,
      sshd: 1,
      systemd: 1,
      dockerfile: 1,
      compose: 1,
      kubernetes: 1,
      tls: 1,
    });
    expect(result.filesScanned).toBe(7);
    expect(result.filesSkipped).toBe(3);
    expect(result.bytesRead).toBe(25 + 19 + 20 + 19 + 40 + 60 + 50);
    expect(result.parseErrors).toBe(1);
    expect(result.truncated).toBe(false);
    expect(result.facts).toHaveLength(8);
    expect(result.limitations).toEqual([
      'walker limitation one',
      'shared limitation',
      'nginx module limitation',
      'sshd module limitation',
      'systemd module limitation',
      'dockerfile module limitation',
      'compose module limitation',
      'kubernetes module limitation',
      'tls module limitation',
      'Skipped 1 file(s) not recognized as a supported server-config format.',
    ]);
    result.observations.forEach((observation, index) => {
      expect(observation.findingType).toBe('observation');
      expect(observation.kind).toBe(
        FACT_KINDS_BY_FORMAT[
          SERVER_CONFIG_FORMATS.find((format) =>
            observation.id?.includes(':' + format + '-'),
          ) as ServerConfigFormat
        ],
      );
      const fact = result.facts[index]!;
      expect(fact.kind).toBe(observation.kind);
      expect(fact.observationId).toBe(observation.id);
      expect(fact.data).toEqual(observation.data);
      expect(observation.title).toContain('synthetic finding');
      expect(Array.isArray(observation.evidence)).toBe(true);
      expect(observation.evidence?.length).toBeGreaterThan(0);
    });
    expect(result.observations[0]?.kind).toBe(FACT_KINDS.SERVER_CONFIG_NGINX);
    expect(result.observations[2]?.kind).toBe(FACT_KINDS.SERVER_CONFIG_SSHD);
    expect(result.observations[7]?.kind).toBe(FACT_KINDS.SERVER_CONFIG_TLS);

    const repeat = collectServerConfig({
      files,
      now: FIXED_NOW,
      extraSkipped: 2,
      walkerLimitations: ['walker limitation one', 'shared limitation'],
      analyzers,
    });
    expect(JSON.stringify(repeat)).toBe(JSON.stringify(result));
  });

  it('turns analyzer throws into parseErrors and redacted limitations', () => {
    const files: CollectServerConfigFile[] = [
      { relativePath: 'nginx.conf', content: 'server {}\n', sizeBytes: 10 },
      { relativePath: 'broken.conf', content: 'server {\n', sizeBytes: 9 },
      { relativePath: 'sshd_config', content: 'PermitRootLogin no\n', sizeBytes: 19 },
    ];
    const analyzers = analyzersWith({
      nginx: (input) => {
        if (input.relativePath === 'broken.conf') {
          throw new Error('unexpected parser failure');
        }
        throw new Error('boom password="' + RAW_GENERIC + '"');
      },
      sshd: (input) => singleFile('sshd', input),
    });
    const result = collectServerConfig({ files, now: FIXED_NOW, analyzers });
    expect(result.filesScanned).toBe(3);
    expect(result.filesByFormat).toEqual({
      nginx: 2,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(result.bytesRead).toBe(38);
    expect(result.parseErrors).toBe(2);
    expect(result.observations).toHaveLength(1);
    expect(result.observations[0]?.id).toBe('server_config_audit:obs:sshd-1');
    expect(result.facts).toHaveLength(1);
    expect(result.limitations[0]).toBe(
      'Failed to analyze nginx.conf: boom password="S3cr\u2026Xy"',
    );
    expect(result.limitations[1]).toBe('Failed to analyze broken.conf: unexpected parser failure');
    expect(JSON.stringify(result)).not.toContain(RAW_GENERIC);
    expect(result.truncated).toBe(false);
  });

  it('marks unsupported files, extraSkipped and baseTruncated', () => {
    const files: CollectServerConfigFile[] = [
      { relativePath: 'a.conf', content: 'foo = bar\n', sizeBytes: 10 },
      { relativePath: 'b.conf', content: 'baz = qux\n', sizeBytes: 12 },
    ];
    const result = collectServerConfig({
      files,
      now: FIXED_NOW,
      extraSkipped: 3,
      walkerLimitations: ['walker limitation', 'walker limitation'],
      baseTruncated: true,
    });
    expect(result.filesScanned).toBe(0);
    expect(result.filesSkipped).toBe(5);
    expect(result.bytesRead).toBe(0);
    expect(result.observations).toEqual([]);
    expect(result.facts).toEqual([]);
    expect(result.truncated).toBe(true);
    expect(result.limitations).toEqual([
      'walker limitation',
      'Skipped 2 file(s) not recognized as a supported server-config format.',
    ]);
  });

  it('caps observations at the default 2000 and reports truncation once', () => {
    expect(MAX_SERVER_CONFIG_OBSERVATIONS).toBe(2000);
    let analyzeCalls = 0;
    const analyzers = analyzersWith({
      nginx: (input) => {
        analyzeCalls += 1;
        const findings = Array.from({ length: 2005 }, (_, index) =>
          syntheticFinding('nginx', input, index),
        );
        return { findings, limitations: [], parseErrors: 0 };
      },
    });
    const result = collectServerConfig({
      files: [{ relativePath: 'nginx.conf', content: 'server {}\n', sizeBytes: 10 }],
      now: FIXED_NOW,
      analyzers,
    });
    expect(analyzeCalls).toBe(1);
    expect(result.observations).toHaveLength(2000);
    expect(result.facts).toHaveLength(2000);
    expect(result.counts.nginx).toBe(2000);
    expect(result.filesByFormat.nginx).toBe(1);
    expect(result.filesScanned).toBe(1);
    expect(result.bytesRead).toBe(10);
    expect(result.parseErrors).toBe(0);
    expect(result.truncated).toBe(true);
    expect(result.limitations).toEqual([
      'Observation limit (2000) reached; remaining findings were not recorded.',
    ]);
    expect(result.observations[0]?.id).toBe('server_config_audit:obs:nginx-1');
    expect(result.observations[1999]?.id).toBe('server_config_audit:obs:nginx-2000');
    expect(result.facts[1999]?.observationId).toBe('server_config_audit:obs:nginx-2000');
  });

  it('caps observations across formats with a custom cap and tool name', () => {
    const analyzers = analyzersWith({
      nginx: (input) => ({
        findings: [syntheticFinding('nginx', input, 1), syntheticFinding('nginx', input, 2)],
        limitations: [],
        parseErrors: 0,
      }),
      sshd: (input) => ({
        findings: [syntheticFinding('sshd', input, 1), syntheticFinding('sshd', input, 2)],
        limitations: ['sshd limitation'],
        parseErrors: 1,
      }),
    });
    const files: CollectServerConfigFile[] = [
      { relativePath: 'nginx.conf', content: 'server {}\n', sizeBytes: 10 },
      { relativePath: 'sshd_config', content: 'PermitRootLogin no\n', sizeBytes: 19 },
    ];
    const result = collectServerConfig({
      files,
      now: FIXED_NOW,
      analyzers,
      toolName: 'custom_tool',
      maxObservations: 3,
    });
    expect(result.observations.map((entry) => entry.id)).toEqual([
      'custom_tool:obs:nginx-1',
      'custom_tool:obs:nginx-2',
      'custom_tool:obs:sshd-1',
    ]);
    expect(result.facts.map((fact) => fact.observationId)).toEqual([
      'custom_tool:obs:nginx-1',
      'custom_tool:obs:nginx-2',
      'custom_tool:obs:sshd-1',
    ]);
    expect(result.counts).toEqual({
      nginx: 2,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(result.filesByFormat).toEqual({
      nginx: 1,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(result.filesScanned).toBe(2);
    expect(result.parseErrors).toBe(1);
    expect(result.truncated).toBe(true);
    expect(result.limitations).toEqual([
      'sshd limitation',
      'Observation limit (3) reached; remaining findings were not recorded.',
    ]);
  });

  it('sanitizes secrets in data, evidence, labels, titles, summaries, tags and limitations', () => {
    const secretFile = 'api_key=' + RAW_AWS + '.conf';
    const longSnippet = 'A'.repeat(190) + ' -----BEGIN PRIVATE KEY-----';
    const analyzers = analyzersWith({
      nginx: (input) => {
        const first: ServerConfigFinding = {
          factKind: FACT_KINDS.SERVER_CONFIG_NGINX,
          title:
            'Leaked password="' + RAW_GENERIC + '" and ' + RAW_AWS + ' in ' + input.relativePath,
          summary: 'summary password="' + RAW_GENERIC + '" file=' + input.relativePath,
          data: {
            file: input.relativePath,
            line: 1,
            column: 1,
            check: 'autoindex-enabled',
            value: 'api_key=' + RAW_AWS,
            snippet: longSnippet,
            note: 'password="' + RAW_GENERIC + '"',
            inner: { snippet: longSnippet },
          },
          evidence: [
            {
              kind: 'location',
              source: input.relativePath,
              location: { line: 1, column: 1 },
              snippet: longSnippet,
              note: 'note with token=' + RAW_AWS + ' password="' + RAW_GENERIC + '"',
              extra: {
                raw: RAW_AWS,
                assignment: 'password="' + RAW_GENERIC + '"',
                snippet: longSnippet,
              },
            },
            {
              kind: 'string',
              source: 'api_key=' + RAW_AWS,
              snippet: 'password="' + RAW_GENERIC + '"',
              note: 'password="' + RAW_GENERIC + '"',
            },
          ],
          tags: ['tag-' + RAW_AWS],
          limitations: ['finding limitation password="' + RAW_GENERIC + '"'],
        };
        const fallback: ServerConfigFinding = {
          factKind: FACT_KINDS.SERVER_CONFIG_NGINX,
          title: 'Finding without evidence',
          data: {
            file: input.relativePath,
            line: 1,
            column: 1,
            check: 'autoindex-enabled',
            value: 'on',
          },
          evidence: [],
        };
        return {
          findings: [first, fallback],
          limitations: ['module limitation token: ' + RAW_AWS + ' password="' + RAW_GENERIC + '"'],
          parseErrors: 0,
        };
      },
    });
    const result = collectServerConfig({
      files: [{ relativePath: secretFile, content: 'server {}\n', sizeBytes: 10 }],
      now: FIXED_NOW,
      analyzers,
    });
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(RAW_AWS);
    expect(serialized).not.toContain(RAW_GENERIC);
    expect(serialized).not.toContain(secretFile);

    expect(result.filesByFormat.nginx).toBe(1);
    expect(result.observations).toHaveLength(2);
    const observation = result.observations[0]!;
    const data = observation.data as JsonObject;
    expect(data['file']).toBe(redactLabel(secretFile));
    expect(data['file']).not.toBe(secretFile);
    expect(String(data['value'])).not.toContain(RAW_AWS);
    expect(String(data['snippet']).length).toBeLessThanOrEqual(200);
    expect(String(data['note'])).not.toContain(RAW_GENERIC);
    const inner = data['inner'] as JsonObject;
    expect(String(inner['snippet']).length).toBeLessThanOrEqual(200);

    expect(observation.title).not.toContain(RAW_GENERIC);
    expect(observation.title).not.toContain(RAW_AWS);
    expect(observation.title.length).toBeLessThanOrEqual(200);
    expect(observation.summary).toBeDefined();
    expect(observation.summary).not.toContain(RAW_GENERIC);
    expect(observation.summary).not.toContain(RAW_AWS);
    expect(observation.summary?.length).toBeLessThanOrEqual(300);
    expect(observation.tags ?? []).toHaveLength(1);
    expect(observation.tags?.[0]).not.toContain(RAW_AWS);
    expect(observation.limitations).toHaveLength(1);
    expect(observation.limitations?.[0]).not.toContain(RAW_GENERIC);

    const evidence = observation.evidence ?? [];
    expect(evidence).toHaveLength(2);
    for (const entry of evidence) {
      expect(entry.source).not.toContain(RAW_AWS);
      if (entry.snippet !== undefined) {
        expect(entry.snippet.length).toBeLessThanOrEqual(200);
        expect(entry.snippet).not.toContain(RAW_GENERIC);
      }
      if (entry.note !== undefined) {
        expect(entry.note.length).toBeLessThanOrEqual(200);
        expect(entry.note).not.toContain(RAW_AWS);
        expect(entry.note).not.toContain(RAW_GENERIC);
      }
      if (entry.extra !== undefined) {
        expect(JSON.stringify(entry.extra)).not.toContain(RAW_GENERIC);
        expect(String(entry.extra['snippet']).length).toBeLessThanOrEqual(200);
      }
    }
    expect(evidence[0]?.snippet?.endsWith('...')).toBe(true);
    expect(evidence[1]?.source).toBe(redactLabel('api_key=' + RAW_AWS));

    const factData = result.facts[0]!.data;
    expect(factData).toEqual(data);
    expect(JSON.stringify(factData)).not.toContain(RAW_AWS);

    expect(result.limitations).toHaveLength(1);
    expect(result.limitations[0]).toContain('module limitation');
    expect(result.limitations[0]).not.toContain(RAW_AWS);
    expect(result.limitations[0]).not.toContain(RAW_GENERIC);

    const fallbackObservation = result.observations[1]!;
    expect(fallbackObservation.id).toBe('server_config_audit:obs:nginx-2');
    expect(fallbackObservation.evidence).toHaveLength(1);
    const fallbackEvidence = fallbackObservation.evidence![0]!;
    expect(fallbackEvidence.kind).toBe('location');
    expect(fallbackEvidence.source).toBe(redactLabel(secretFile));
    expect(fallbackEvidence.location).toEqual({ line: 1, column: 1 });
    expect(fallbackEvidence.note).toBe('Server-config finding');
    expect((fallbackEvidence.snippet ?? '').length).toBeLessThanOrEqual(200);
  });
});
