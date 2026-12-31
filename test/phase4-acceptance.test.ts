import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  readFileSync,
  readdirSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import Ajv2020 from 'ajv/dist/2020.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { builtinAdapters } from '../src/adapters/index.js';
import { MAX_SERVER_CONFIG_OBSERVATIONS } from '../src/adapters/server-config/collect.js';
import { serverConfigAdapter, serverConfigAuditTool } from '../src/adapters/server-config/index.js';
import {
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  DEFAULT_MAX_TOTAL_BYTES,
} from '../src/adapters/shared/directory.js';
import { maskSecret } from '../src/adapters/shared/secrets.js';
import { checkSchemaCompiles } from '../src/core/args.js';
import { ERROR_EXIT_CODES, WardError } from '../src/core/errors.js';
import type {
  ErrorPayload,
  Evidence,
  Finding,
  JsonObject,
  JsonValue,
  ToolRunResult,
} from '../src/core/index.js';
import {
  WARD_VERSION,
  canonicalJson,
  deserializeResult,
  listTargets,
  listTools,
  runTool,
  serializeResult,
  validateToolRunResult,
} from '../src/index.js';
import { FACT_KINDS } from '../src/rules/facts.js';
import { getBuiltinRulePacks } from '../src/rules/index.js';
import { serverConfigRulePack } from '../src/rules/packs/server-config/index.js';
import {
  ALL_RAW_SECRETS,
  EXPECTED_SERVER_CONFIG_RULES,
  EXPIRED_CERT_PEM,
  FUTURE_CERT_PEM,
  MALFORMED_CERT_PEM,
  NGINX_VULNERABLE,
  OTHER_KEY_PEM,
  RAW_SECRETS,
  RSA1024_CERT_PEM,
  RSA1024_KEY_PEM,
  SHA1_CERT_PEM,
  TEST_TLS_CERT_IMPORT,
  TEST_TLS_KEY_IMPORT,
  cleanFixtureFiles,
  cleanupTempDirs,
  createTempDir,
  vulnerableFixtureFiles,
  writeFixtureTree,
} from './server-config-fixtures.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const SERVER_CONFIG_TOOL = 'server_config_audit';
const SERVER_CONFIG_KIND = 'server-config';
const SERVER_CONFIG_PACK_ID = 'server-config';
const SERVER_CONFIG_PACK_VERSION = '1.0.0';
const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));
const distMcp = fileURLToPath(new URL('../dist/mcp/server.js', import.meta.url));
const SCHEMA = JSON.parse(
  readFileSync(new URL('../schema/ward-result.schema.json', import.meta.url), 'utf8'),
) as object;
const ajv = new Ajv2020({ allErrors: true, strict: true });
const validateSchema = ajv.compile(SCHEMA);

const FORMATS = ['nginx', 'sshd', 'systemd', 'dockerfile', 'compose', 'kubernetes', 'tls'] as const;
const SUPPORTED_FORMATS_HINT =
  'Pass a supported server-config format: nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON manifest, or PEM TLS certificate/private key.';
const BINARY_HINT = 'Pass a text configuration file (binary files are not supported).';
const OBSERVATION_CAP_LIMITATION =
  'Observation limit (2000) reached; remaining findings were not recorded.';

const PACKS = getBuiltinRulePacks();
const SERVER_CONFIG_PACK_LOOKUP = PACKS.find((pack) => pack.id === SERVER_CONFIG_PACK_ID);
if (SERVER_CONFIG_PACK_LOOKUP === undefined) {
  throw new Error('server-config rule pack is not registered');
}
const SERVER_CONFIG_PACK = SERVER_CONFIG_PACK_LOOKUP;

const TLS_BODY_MARKERS: readonly string[] = [
  EXPIRED_CERT_PEM,
  FUTURE_CERT_PEM,
  SHA1_CERT_PEM,
  RSA1024_CERT_PEM,
  RSA1024_KEY_PEM,
  OTHER_KEY_PEM,
  TEST_TLS_CERT_IMPORT,
  TEST_TLS_KEY_IMPORT,
].flatMap(pemBodyMarkers);

function pemBodyMarkers(pem: string): string[] {
  for (const line of pem.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith('-----')) continue;
    if (trimmed.length >= 24) return [trimmed.slice(0, 24)];
    return [trimmed];
  }
  return [];
}

afterEach(() => {
  cleanupTempDirs();
});

function isRecord(value: unknown): value is Record<string, JsonValue> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireRecord(value: unknown, label: string): Record<string, JsonValue> {
  if (!isRecord(value)) throw new Error('Expected JSON object for ' + label);
  return value;
}

function dataOf(result: ToolRunResult): Record<string, JsonValue> {
  return requireRecord(result.data, 'result.data');
}

function findingData(finding: Finding): Record<string, JsonValue> {
  return requireRecord(finding.data, finding.id + '.data');
}

function expectSchemaValid(value: unknown): void {
  const ok = validateSchema(value);
  if (!ok) {
    throw new Error('Schema rejected value: ' + JSON.stringify(validateSchema.errors));
  }
  expect(ok).toBe(true);
}

function runServerConfig(target: string, args?: JsonObject): Promise<ToolRunResult> {
  return runTool(
    {
      tool: SERVER_CONFIG_TOOL,
      target,
      kind: SERVER_CONFIG_KIND,
      ...(args === undefined ? {} : { args }),
    },
    { now: () => FIXED_NOW, version: WARD_VERSION },
  );
}

function expectValidResult(
  result: ToolRunResult,
  options: { fixedNow?: boolean; tool?: string; adapter?: string } = {},
): void {
  expect(validateToolRunResult(result)).toEqual(result);
  const serialized = serializeResult(result);
  const parsedJson = JSON.parse(serialized) as unknown;
  expectSchemaValid(parsedJson);
  expect(parsedJson).toEqual(result);
  expect(deserializeResult(serialized)).toEqual(result);
  expect(serializeResult(result)).toBe(serialized);
  expect(result.schemaVersion).toBe(1);
  expect(result.meta.tool).toBe(options.tool ?? SERVER_CONFIG_TOOL);
  expect(result.meta.adapter).toBe(options.adapter ?? SERVER_CONFIG_ADAPTER_ID);
  expect(result.meta.wardVersion).toBe(WARD_VERSION);
  expect(typeof result.meta.durationMs).toBe('number');
  expect(result.meta.durationMs).toBeGreaterThanOrEqual(0);
  for (const finding of result.findings) {
    expect(finding.meta.tool).toBe(result.meta.tool);
    expect(finding.meta.adapter).toBe(result.meta.adapter);
    expect(finding.meta.target).toEqual(result.meta.target);
    expect(finding.meta.timestamp).toBe(result.meta.timestamp);
    expect(finding.limitations.length).toBeGreaterThan(0);
  }
  if (options.fixedNow === false) {
    expect(result.meta.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(Number.isNaN(Date.parse(result.meta.timestamp))).toBe(false);
  } else {
    expect(result.meta.timestamp).toBe(FIXED_NOW);
  }
  expect(result.limitations.length).toBeGreaterThan(0);
}

const SERVER_CONFIG_ADAPTER_ID = 'server-config';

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

function expectNoRawValues(text: string, rawValues: readonly string[]): void {
  for (const raw of rawValues) {
    if (raw.length === 0) continue;
    expect(text.includes(raw), 'raw value leaked: ' + raw.slice(0, 8) + '...').toBe(false);
  }
}

function expectRuleCatalogMatchesPlan(): void {
  expect(EXPECTED_SERVER_CONFIG_RULES).toHaveLength(53);
  expect(SERVER_CONFIG_PACK.id).toBe(SERVER_CONFIG_PACK_ID);
  expect(SERVER_CONFIG_PACK.version).toBe(SERVER_CONFIG_PACK_VERSION);
  expect(SERVER_CONFIG_PACK.title).toBe('Server configuration security baseline');
  expect(SERVER_CONFIG_PACK.description.length).toBeGreaterThan(0);
  expect(SERVER_CONFIG_PACK.rules).toHaveLength(53);
  SERVER_CONFIG_PACK.rules.forEach((rule, index) => {
    const expected = EXPECTED_SERVER_CONFIG_RULES[index];
    if (expected === undefined) throw new Error('Missing expected rule at index ' + String(index));
    const label = 'rule ' + expected.id;
    expect(rule.id, label + ' id').toBe(expected.id);
    expect(rule.kind, label + ' kind').toBe(expected.id);
    expect(rule.appliesTo, label + ' appliesTo').toBe(expected.appliesTo);
    expect(rule.severity, label + ' severity').toBe(expected.severity);
    expect(rule.cwe, label + ' cwe').toEqual([...expected.cwe]);
    expect(rule.confidence, label + ' confidence').toBe(expected.confidence);
    expect(rule.verification.status, label + ' verification').toBe(expected.verification);
    expect((rule.verification.method ?? '').length, label + ' verification.method').toBeGreaterThan(
      0,
    );
    expect(rule.title.trim().length, label + ' title').toBeGreaterThan(0);
    expect(rule.description.trim().length, label + ' description').toBeGreaterThan(0);
    if (rule.tags !== undefined) {
      expect(rule.tags.length, label + ' tags').toBeGreaterThan(0);
      for (const tag of rule.tags) expect(tag.trim().length).toBeGreaterThan(0);
    }
    expect(rule.remediation.summary.trim().length, label + ' remediation.summary').toBeGreaterThan(
      0,
    );
    expect((rule.remediation.steps ?? []).length, label + ' remediation.steps').toBeGreaterThan(0);
    for (const step of rule.remediation.steps ?? []) {
      expect(step.trim().length, label + ' remediation step').toBeGreaterThan(0);
    }
    expect((rule.remediation.links ?? []).length, label + ' remediation.links').toBeGreaterThan(0);
    for (const link of rule.remediation.links ?? []) {
      expect(link.startsWith('https://'), label + ' link ' + link).toBe(true);
    }
    expect(rule.limitations.length, label + ' limitations').toBeGreaterThan(0);
    for (const limitation of rule.limitations) {
      expect(limitation.trim().length, label + ' limitation').toBeGreaterThan(0);
    }
    expect(typeof rule.evaluate, label + ' evaluate').toBe('function');
  });
}

function assertLocationEvidence(evidence: Evidence, label: string): void {
  expect(evidence.kind, label + '.kind').toBe('location');
  expect(evidence.source.length, label + '.source').toBeGreaterThan(0);
  expect(evidence.location, label + '.location').toBeDefined();
  if (evidence.location !== undefined) {
    expect(evidence.location.line, label + '.line').toBeGreaterThanOrEqual(1);
    expect(evidence.location.column, label + '.column').toBeGreaterThanOrEqual(1);
  }
  if (evidence.snippet !== undefined) {
    expect(evidence.snippet.length, label + '.snippet length').toBeLessThanOrEqual(200);
  }
  if (evidence.note !== undefined) {
    expect(evidence.note.length, label + '.note length').toBeLessThanOrEqual(200);
  }
}

function assertObservationConventions(result: ToolRunResult): void {
  const obs = observations(result);
  const cons = conclusions(result);
  let seenConclusion = false;
  for (const finding of result.findings) {
    if (finding.findingType === 'conclusion') {
      seenConclusion = true;
    } else {
      expect(seenConclusion, 'observations must precede conclusions').toBe(false);
    }
  }
  const seenIds = new Set<string>();
  for (const finding of result.findings) {
    expect(seenIds.has(finding.id), 'duplicate finding id ' + finding.id).toBe(false);
    seenIds.add(finding.id);
  }
  const counters: Record<string, number> = {};
  const observedFiles: string[] = [];
  let previousFile: string | null = null;
  for (const finding of obs) {
    expect(finding.findingType).toBe('observation');
    expect(finding.rule).toBeUndefined();
    const match =
      /^server_config_audit:obs:(nginx|sshd|systemd|dockerfile|compose|kubernetes|tls)-(\d+)$/.exec(
        finding.id,
      );
    if (match === null) throw new Error('Unexpected observation id ' + finding.id);
    const format = match[1] ?? '';
    const sequence = Number(match[2]);
    const expectedSequence = (counters[format] ?? 0) + 1;
    counters[format] = sequence;
    expect(sequence, finding.id + ' sequence').toBe(expectedSequence);
    expect(finding.kind, finding.id + ' kind').toBe('server-config.' + format);
    const data = findingData(finding);
    expect(typeof data['file'], finding.id + ' data.file').toBe('string');
    expect(typeof data['line'], finding.id + ' data.line').toBe('number');
    expect(Number(data['line']), finding.id + ' data.line').toBeGreaterThanOrEqual(1);
    expect(typeof data['column'], finding.id + ' data.column').toBe('number');
    expect(Number(data['column']), finding.id + ' data.column').toBeGreaterThanOrEqual(1);
    expect(typeof data['check'], finding.id + ' data.check').toBe('string');
    const check = String(data['check']);
    const allowedChecks = new Set(
      EXPECTED_SERVER_CONFIG_RULES.filter((rule) => rule.appliesTo === finding.kind).flatMap(
        (rule) => rule.checks,
      ),
    );
    expect(allowedChecks.has(check), finding.id + ' check ' + check).toBe(true);
    expect(finding.evidence.length, finding.id + ' evidence').toBeGreaterThan(0);
    finding.evidence.forEach((evidence, index) =>
      assertLocationEvidence(evidence, finding.id + '.evidence[' + String(index) + ']'),
    );
    expect(
      finding.evidence.some((evidence) => evidence.source === data['file']),
      finding.id + ' evidence source matches data.file',
    ).toBe(true);
    expect(finding.limitations.length, finding.id + ' limitations').toBeGreaterThan(0);
    const file = String(data['file']);
    if (previousFile !== file) {
      if (!observedFiles.includes(file)) observedFiles.push(file);
      previousFile = file;
    }
  }
  const sortedFiles = [...observedFiles].sort();
  expect(observedFiles, 'observation file order').toEqual(sortedFiles);
  for (const conclusion of cons) {
    expect(conclusion.findingType).toBe('conclusion');
    expect(conclusion.evidence.length).toBeGreaterThan(0);
    conclusion.evidence.forEach((evidence, index) =>
      assertLocationEvidence(evidence, conclusion.id + '.evidence[' + String(index) + ']'),
    );
    expect(conclusion.references?.length ?? 0).toBeGreaterThan(0);
    for (const reference of conclusion.references ?? []) {
      expect(seenIds.has(reference), conclusion.id + ' reference ' + reference).toBe(true);
    }
  }
}

function assertRuleConclusions(
  result: ToolRunResult,
  options: { requireAllRules?: boolean } = {},
): void {
  expectRuleCatalogMatchesPlan();
  const obs = observations(result);
  const cons = conclusions(result);
  const obsById = new Map(obs.map((observation) => [observation.id, observation]));
  const expectedById = new Map(EXPECTED_SERVER_CONFIG_RULES.map((rule) => [rule.id, rule]));
  const occurrence = new Map<string, number>();
  for (const conclusion of cons) {
    expect(conclusion.findingType).toBe('conclusion');
    const ruleRef = conclusion.rule;
    expect(ruleRef, conclusion.id + ' rule metadata').toBeDefined();
    if (ruleRef === undefined) throw new Error('Missing rule metadata on ' + conclusion.id);
    expect(ruleRef.pack).toBe(SERVER_CONFIG_PACK_ID);
    expect(ruleRef.version).toBe(SERVER_CONFIG_PACK_VERSION);
    const expected = expectedById.get(ruleRef.id);
    if (expected === undefined) throw new Error('Unexpected rule id ' + ruleRef.id);
    const label = conclusion.id;
    expect(conclusion.kind, label + ' kind').toBe(expected.id);
    expect(conclusion.severity, label + ' severity').toBe(expected.severity);
    expect(conclusion.cwe, label + ' cwe').toEqual([...expected.cwe]);
    expect(conclusion.confidence, label + ' confidence').toBe(expected.confidence);
    expect(conclusion.verification?.status, label + ' verification').toBe(expected.verification);
    expect(
      (conclusion.verification?.method ?? '').length,
      label + ' verification.method',
    ).toBeGreaterThan(0);
    expect(conclusion.title.trim().length, label + ' title').toBeGreaterThan(0);
    expect((conclusion.summary ?? '').trim().length, label + ' summary').toBeGreaterThan(0);
    const count = (occurrence.get(expected.id) ?? 0) + 1;
    occurrence.set(expected.id, count);
    const expectedId =
      count === 1
        ? SERVER_CONFIG_TOOL + ':rule:' + expected.id
        : SERVER_CONFIG_TOOL + ':rule:' + expected.id + ':' + String(count);
    expect(conclusion.id, label + ' id').toBe(expectedId);
    expect(conclusion.references?.length, label + ' references length').toBe(1);
    const reference = conclusion.references?.[0];
    if (reference === undefined) throw new Error('Missing reference on ' + conclusion.id);
    const backing = obsById.get(reference);
    if (backing === undefined) throw new Error('Missing backing observation ' + reference);
    expect(backing.kind, label + ' backing kind').toBe(expected.appliesTo);
    const backingData = findingData(backing);
    expect(expected.checks, label + ' backing check').toContain(String(backingData['check']));
    const factData = findingData(backing);
    const alwaysNormalizesSecretFields =
      backing.kind === FACT_KINDS.SERVER_CONFIG_DOCKERFILE ||
      backing.kind === FACT_KINDS.SERVER_CONFIG_COMPOSE ||
      backing.kind === FACT_KINDS.SERVER_CONFIG_KUBERNETES;
    const normalizedFactData: JsonObject = alwaysNormalizesSecretFields
      ? {
          ...factData,
          keyName: factData['keyName'] ?? null,
          maskedValue: factData['maskedValue'] ?? null,
        }
      : factData;
    expect(conclusion.data, label + ' data mirrors normalized fact').toEqual(normalizedFactData);
    expect(conclusion.evidence, label + ' evidence copied').toEqual(backing.evidence);
    conclusion.evidence.forEach((evidence, index) =>
      assertLocationEvidence(evidence, label + '.evidence[' + String(index) + ']'),
    );
    expect(conclusion.remediation, label + ' remediation').toBeDefined();
    if (conclusion.remediation !== undefined) {
      expect(
        conclusion.remediation.summary.trim().length,
        label + ' remediation.summary',
      ).toBeGreaterThan(0);
      expect(
        (conclusion.remediation.steps ?? []).length,
        label + ' remediation.steps',
      ).toBeGreaterThan(0);
      for (const step of conclusion.remediation.steps ?? []) {
        expect(step.trim().length, label + ' remediation step').toBeGreaterThan(0);
      }
      expect(
        (conclusion.remediation.links ?? []).length,
        label + ' remediation.links',
      ).toBeGreaterThan(0);
      for (const link of conclusion.remediation.links ?? []) {
        expect(link.startsWith('https://') || link.startsWith('http://')).toBe(true);
        expect(() => new URL(link)).not.toThrow();
      }
    }
    expect(conclusion.limitations.length, label + ' limitations').toBeGreaterThan(0);
    for (const limitation of conclusion.limitations) {
      expect(limitation.trim().length, label + ' limitation').toBeGreaterThan(0);
    }
  }
  if (options.requireAllRules === true) {
    const allRuleIds = cons
      .map((conclusion) => conclusion.rule?.id)
      .filter((id): id is string => id !== undefined);
    const firstSeen = allRuleIds.filter((id, index) => allRuleIds.indexOf(id) === index);
    expect(firstSeen).toEqual(EXPECTED_SERVER_CONFIG_RULES.map((rule) => rule.id));
  }
}

function normalizedDuration(result: ToolRunResult): ToolRunResult {
  const copy = JSON.parse(JSON.stringify(result)) as ToolRunResult;
  copy.meta.durationMs = 0;
  return copy;
}

function writeMaskedAuditDir(): string {
  const dir = createTempDir();
  writeFixtureTree(dir, vulnerableFixtureFiles());
  writeFixtureTree(dir, {
    '.git/nginx.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
    'node_modules/pkg/evil.conf':
      'http { server { autoindex on; } } # ' + RAW_SECRETS.trapNodeModules + '\n',
    ['api_key=' + RAW_SECRETS.secretFilenameAws + '.crt']: EXPIRED_CERT_PEM,
  });
  return dir;
}

function writeCleanDir(): string {
  const dir = createTempDir();
  writeFixtureTree(dir, cleanFixtureFiles());
  return dir;
}

describe('phase 4 acceptance: registration, catalog and descriptor', () => {
  it('registers the server-config adapter last with 8 tools, 7 kinds, 5 packs and 124 rules', () => {
    expect(builtinAdapters.map((adapter) => adapter.id)).toEqual([
      'generic-strings',
      'website',
      'frontend',
      'electron',
      'server-config',
    ]);
    expect(builtinAdapters[builtinAdapters.length - 1]).toBe(serverConfigAdapter);
    expect(serverConfigAdapter.id).toBe(SERVER_CONFIG_ADAPTER_ID);
    expect(serverConfigAdapter.name).toBe('Server config baseline');
    expect(serverConfigAdapter.externalTools).toEqual([]);
    expect(serverConfigAdapter.detect('anything', 'file')).toBe(0);
    expect(serverConfigAdapter.tools).toEqual([serverConfigAuditTool]);

    const targets = listTargets();
    expect(targets).toHaveLength(7);
    expect(targets.map((entry) => entry.kind.id)).toEqual([
      'asar-archive',
      'electron-app',
      'generic-file',
      'javascript-bundle',
      'server-config',
      'web-frontend',
      'website',
    ]);
    const targetEntry = targets.find((entry) => entry.kind.id === SERVER_CONFIG_KIND);
    if (targetEntry === undefined) throw new Error('Missing server-config target kind');
    expect(targetEntry.adapterId).toBe(SERVER_CONFIG_ADAPTER_ID);
    expect(targetEntry.kind.source).toBe('path');
    expect(targetEntry.tools).toEqual([SERVER_CONFIG_TOOL]);

    const tools = listTools();
    expect(tools).toHaveLength(8);
    expect(tools.map((entry) => entry.tool.name)).toEqual([
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]);
    const toolEntry = tools.find((entry) => entry.tool.name === SERVER_CONFIG_TOOL);
    if (toolEntry === undefined) throw new Error('Missing server_config_audit tool');
    expect(toolEntry.adapterId).toBe(SERVER_CONFIG_ADAPTER_ID);
    expect(toolEntry.targetKinds.map((kind) => kind.id)).toEqual([SERVER_CONFIG_KIND]);

    expect(PACKS.map((pack) => pack.id)).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
    ]);
    expect(PACKS.map((pack) => pack.rules.length)).toEqual([25, 17, 25, 53, 4]);
    expect(PACKS.reduce((sum, pack) => sum + pack.rules.length, 0)).toBe(124);
    expectRuleCatalogMatchesPlan();
    expect(serverConfigRulePack).toBe(SERVER_CONFIG_PACK);

    const factValues = Object.values(FACT_KINDS);
    expect(factValues).toHaveLength(29);
    expect(new Set(factValues).size).toBe(29);
    expect(factValues).toContain('generic.secret');
    const serverConfigFacts = factValues.filter((kind) => kind.startsWith('server-config.')).sort();
    expect(serverConfigFacts).toEqual([
      'server-config.compose',
      'server-config.dockerfile',
      'server-config.kubernetes',
      'server-config.nginx',
      'server-config.sshd',
      'server-config.systemd',
      'server-config.tls',
    ]);
    for (const rule of SERVER_CONFIG_PACK.rules) {
      expect(factValues).toContain(rule.appliesTo);
    }
  });

  it('declares the documented read-only offline descriptor, arguments and limitations', () => {
    const descriptor = serverConfigAuditTool;
    expect(descriptor.name).toBe(SERVER_CONFIG_TOOL);
    expect(/^[a-z0-9_]+$/.test(descriptor.name)).toBe(true);
    expect(descriptor.readOnly).toBe(true);
    expect(descriptor.description.length).toBeGreaterThan(0);
    expect(descriptor.description.toLowerCase()).toContain('offline');
    expect(descriptor.description.toLowerCase()).toContain('read-only');
    expect(descriptor.returns.length).toBeGreaterThan(0);
    expect(checkSchemaCompiles(descriptor.inputSchema)).toBeNull();
    expect(descriptor.inputSchema['type']).toBe('object');
    expect(descriptor.inputSchema['additionalProperties']).toBe(false);
    const dialect = descriptor.inputSchema['$schema'];
    if (dialect !== undefined) {
      expect(dialect).toBe('https://json-schema.org/draft/2020-12/schema');
    }
    const properties = requireRecord(
      descriptor.inputSchema['properties'],
      'inputSchema.properties',
    );
    expect(Object.keys(properties).sort()).toEqual([
      'maxFileSizeBytes',
      'maxFiles',
      'maxTotalBytes',
      'rules',
    ]);
    expect(properties).not.toHaveProperty('target');
    expect(properties).not.toHaveProperty('kind');
    const rulesSchema = requireRecord(properties['rules'], 'properties.rules');
    expect(rulesSchema['oneOf']).toEqual([
      { type: 'string', minLength: 1 },
      {
        type: 'array',
        minItems: 1,
        maxItems: 50,
        items: { type: 'string', minLength: 1 },
      },
    ]);
    const expectedRanges = [
      {
        name: 'maxFiles',
        default: DEFAULT_MAX_FILES,
        min: 1,
        max: 5000,
      },
      {
        name: 'maxFileSizeBytes',
        default: DEFAULT_MAX_FILE_SIZE_BYTES,
        min: 1024,
        max: 16777216,
      },
      {
        name: 'maxTotalBytes',
        default: DEFAULT_MAX_TOTAL_BYTES,
        min: 1024,
        max: 67108864,
      },
    ] as const;
    for (const range of expectedRanges) {
      const schemaProp = requireRecord(properties[range.name], 'properties.' + range.name);
      expect(schemaProp['type'], range.name + ' type').toBe('integer');
      expect(schemaProp['default'], range.name + ' default').toBe(range.default);
      expect(schemaProp['minimum'], range.name + ' min').toBe(range.min);
      expect(schemaProp['maximum'], range.name + ' max').toBe(range.max);
      expect(
        String(schemaProp['description'] ?? '').length,
        range.name + ' description',
      ).toBeGreaterThan(0);
    }
    expect(descriptor.limitations.length).toBeGreaterThanOrEqual(11);
    const limitationsText = descriptor.limitations.join('\n');
    for (const needle of [
      'Local read-only offline static analysis only',
      'no network connections, host probing, port scanning, live checks or configuration tests',
      'configuration content is never executed',
      'nginx include directives are not followed',
      'add_header inheritance',
      'sshd Match blocks and Include directives are not resolved',
      'systemd drop-ins and unit overrides are not resolved',
      'compose env_file (string, list and object path form, basic dotenv syntax',
      'extends (same-file service or target-root-relative compose file with limited merge semantics',
      'compose includes',
      'Kubernetes admission controllers',
      'kind: List wrappers are expanded recursively',
      'Docker Compose and Kubernetes YAML parsing uses the local yaml package',
      'safe defaults (no custom tags or code execution, bounded alias expansion)',
      'TLS checks are static',
      'no certificate-chain building, revocation (CRL/OCSP), hostname or network checks',
      'certificate/private-key mismatch is checked only when a file contains exactly one certificate and one private key',
      'encrypted private keys are not inspected',
      'TLS evidence never includes certificate or private key body material',
      'Directory targets skip .git, .hg, .svn, node_modules, .cache, .turbo, .parcel-cache, __pycache__ and .venv',
      'symbolic links are never followed',
      'binary files (NUL byte in the first 8192 bytes)',
      'maxFiles (default 1000), maxFileSizeBytes (default 2097152) and maxTotalBytes (default 16777216)',
      'candidate files that do not classify as a supported format are skipped with a limitation',
      'Observation findings are capped at 2000 per run',
      'binary files and unsupported formats are rejected with TARGET_REJECTED',
      'partially read, data.truncated is set to true and a run limitation is added',
    ]) {
      expect(limitationsText.includes(needle), 'limitation missing: ' + needle).toBe(true);
    }
    for (const needle of [
      'server_config_audit:obs:<format>-<n>',
      'output.data = { targetKind: "server-config", filesScanned, filesSkipped, bytesRead, truncated, filesByFormat',
      'observations: { nginx, sshd, systemd, dockerfile, compose, kubernetes, tls }',
      'parseErrors',
      'rulePacks',
      'rulesEvaluated',
      'rulesMatched',
      'keyName',
      'maskedValue',
      'Observation limit (2000) reached; remaining findings were not recorded.',
    ]) {
      expect(descriptor.returns.includes(needle), 'returns missing: ' + needle).toBe(true);
    }
    for (const format of FORMATS) {
      expect(descriptor.returns.includes('server-config.' + format)).toBe(true);
    }
  });
});

describe('phase 4 acceptance: default audit and clean fixtures', () => {
  it('audits vulnerable fixtures through all 53 server-config rules with complete evidence and remediation', async () => {
    const dir = createTempDir();
    writeFixtureTree(dir, vulnerableFixtureFiles());
    const result = await runServerConfig(dir);
    expectValidResult(result);
    expect(result.meta.target.kind).toBe(SERVER_CONFIG_KIND);
    expect(result.meta.target.path).toBe(dir);
    expect(result.meta.target.sizeBytes).toBeUndefined();
    expect(result.meta.target.sha256).toBeUndefined();
    const data = dataOf(result);
    expect(data).toEqual({
      targetKind: SERVER_CONFIG_KIND,
      filesScanned: 11,
      filesSkipped: 0,
      bytesRead: 9395,
      truncated: false,
      filesByFormat: {
        nginx: 1,
        sshd: 1,
        systemd: 1,
        dockerfile: 1,
        compose: 1,
        kubernetes: 1,
        tls: 5,
      },
      observations: {
        nginx: 10,
        sshd: 10,
        systemd: 7,
        dockerfile: 10,
        compose: 12,
        kubernetes: 13,
        tls: 5,
      },
      parseErrors: 0,
      rulePacks: [
        { id: 'website', version: '1.0.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
      ],
      rulesEvaluated: 124,
      rulesMatched: 67,
    });
    const obs = observations(result);
    const cons = conclusions(result);
    expect(obs).toHaveLength(67);
    expect(cons).toHaveLength(67);
    expect(result.findings).toHaveLength(134);
    expect(data['rulesMatched']).toBe(cons.length);
    expect(obs).toHaveLength(67);
    assertObservationConventions(result);
    assertRuleConclusions(result, { requireAllRules: true });
    const matchedRuleIds = new Set(cons.map((conclusion) => conclusion.rule?.id));
    expect(matchedRuleIds.size).toBe(53);
    for (const rule of EXPECTED_SERVER_CONFIG_RULES) {
      expect(matchedRuleIds.has(rule.id), 'rule matched: ' + rule.id).toBe(true);
      const ruleConclusions = cons.filter((conclusion) => conclusion.rule?.id === rule.id);
      expect(ruleConclusions.length, 'conclusion count for ' + rule.id).toBeGreaterThanOrEqual(1);
      expect(
        ruleConclusions.some((conclusion) => conclusion.verification?.status === rule.verification),
        'verification for ' + rule.id,
      ).toBe(true);
    }
    expect(cons.reduce((sum, conclusion) => sum + (conclusion.rule === undefined ? 0 : 1), 0)).toBe(
      67,
    );
    expect(result.summary).toContain('Scanned 11 server-config file(s)');
    expect(result.summary).toContain('rules evaluated 124, rules matched 67');
    expect(result.summary).toContain('67 conclusion(s)');
    expect(result.summary).toContain('nginx 10');
    const serialized = serializeResult(result);
    expectNoRawValues(serialized, [...ALL_RAW_SECRETS, ...TLS_BODY_MARKERS]);
    expect(serialized).not.toContain('BEGIN CERTIFICATE-----\nMII');
    for (const finding of result.findings) {
      for (const evidence of finding.evidence) {
        if (evidence.snippet !== undefined) {
          expect(evidence.snippet.length).toBeLessThanOrEqual(200);
          expect(evidence.snippet).not.toContain('\n');
        }
      }
    }

    // Per-format payload shapes.
    const byFormat = new Map<string, Finding[]>();
    for (const observation of obs) {
      const list = byFormat.get(observation.kind) ?? [];
      list.push(observation);
      byFormat.set(observation.kind, list);
    }
    for (const format of FORMATS) {
      const list = byFormat.get('server-config.' + format) ?? [];
      expect(list.length, 'observations for ' + format).toBe(
        Number(requireRecord(data['observations'], 'data.observations')[format]),
      );
    }
    for (const observation of obs) {
      const dataRecord = findingData(observation);
      const check = String(dataRecord['check']);
      switch (observation.kind) {
        case 'server-config.nginx': {
          expect(dataRecord).toHaveProperty('value');
          if (check === 'missing-security-headers') {
            expect(Array.isArray(dataRecord['missing'])).toBe(true);
            const missing = dataRecord['missing'];
            if (Array.isArray(missing)) {
              expect(missing).toEqual([...missing].sort());
            }
          }
          break;
        }
        case 'server-config.sshd': {
          expect(typeof dataRecord['directive']).toBe('string');
          expect(dataRecord).toHaveProperty('value');
          if (check === 'weak-kex' || check === 'weak-ciphers' || check === 'weak-macs') {
            expect(Array.isArray(dataRecord['matched'])).toBe(true);
            const matched = dataRecord['matched'];
            if (Array.isArray(matched)) expect(matched).toEqual([...matched].sort());
          }
          break;
        }
        case 'server-config.systemd': {
          expect(dataRecord).toHaveProperty('unit');
          expect(dataRecord).toHaveProperty('value');
          if (check === 'plaintext-secret') {
            expect(dataRecord['value']).toBeNull();
            expect(typeof dataRecord['keyName']).toBe('string');
            expect(typeof dataRecord['maskedValue']).toBe('string');
          }
          if (check === 'missing-hardening') {
            const missing = dataRecord['missing'];
            expect(Array.isArray(missing)).toBe(true);
            if (Array.isArray(missing)) expect(missing).toEqual([...missing].sort());
          }
          break;
        }
        case 'server-config.dockerfile': {
          expect(typeof dataRecord['instruction']).toBe('string');
          expect(dataRecord).toHaveProperty('stage');
          expect(dataRecord).toHaveProperty('value');
          if (check === 'plaintext-secret') {
            expect(dataRecord['value']).toBeNull();
            expect(typeof dataRecord['keyName']).toBe('string');
            expect(typeof dataRecord['maskedValue']).toBe('string');
          }
          break;
        }
        case 'server-config.compose': {
          expect(typeof dataRecord['service']).toBe('string');
          expect(dataRecord).toHaveProperty('value');
          if (check === 'plaintext-secret') {
            expect(dataRecord['value']).toBeNull();
            expect(typeof dataRecord['keyName']).toBe('string');
            expect(typeof dataRecord['maskedValue']).toBe('string');
          }
          break;
        }
        case 'server-config.kubernetes': {
          expect(typeof dataRecord['documentIndex']).toBe('number');
          expect(typeof dataRecord['kind']).toBe('string');
          expect(dataRecord).toHaveProperty('name');
          expect(dataRecord).toHaveProperty('value');
          if (check === 'secret-plaintext') {
            const value = String(dataRecord['value']);
            if (value.startsWith('stringData keys:')) {
              expect(value).toBe('stringData keys: password, username');
              expect(dataRecord['keyName']).toBeUndefined();
              expect(dataRecord['maskedValue']).toBeUndefined();
            } else {
              expect(value.startsWith('env ')).toBe(true);
              expect(typeof dataRecord['keyName']).toBe('string');
              expect(typeof dataRecord['maskedValue']).toBe('string');
            }
          }
          break;
        }
        case 'server-config.tls': {
          expect(typeof dataRecord['blockIndex']).toBe('number');
          expect(typeof dataRecord['subject']).toBe('string');
          expect(typeof dataRecord['issuer']).toBe('string');
          expect(typeof dataRecord['validFrom']).toBe('string');
          expect(typeof dataRecord['validTo']).toBe('string');
          expect(typeof dataRecord['signatureAlgorithm']).toBe('string');
          expect(typeof dataRecord['publicKeyType']).toBe('string');
          expect(typeof dataRecord['publicKeyBits']).toBe('number');
          expect(dataRecord).toHaveProperty('value');
          for (const evidence of observation.evidence) {
            if (evidence.snippet !== undefined) {
              expect(evidence.snippet).toMatch(
                /^-----BEGIN (CERTIFICATE|[A-Z0-9 ]*PRIVATE KEY)-----$/,
              );
            }
          }
          break;
        }
        default:
          throw new Error('Unexpected observation kind ' + observation.kind);
      }
    }
    const tlsChecks = new Set(
      (byFormat.get('server-config.tls') ?? []).map((observation) =>
        String(findingData(observation)['check']),
      ),
    );
    expect(tlsChecks).toEqual(
      new Set([
        'certificate-expired',
        'certificate-not-yet-valid',
        'weak-signature-algorithm',
        'weak-public-key',
        'certificate-key-mismatch',
      ]),
    );
  });

  it('produces deterministic ids, order and serialized output for identical input and timestamp', async () => {
    const dir = createTempDir();
    writeFixtureTree(dir, vulnerableFixtureFiles());
    const first = await runServerConfig(dir);
    const second = await runServerConfig(dir);
    expectValidResult(first);
    expectValidResult(second);
    expect(first.findings.map((finding) => finding.id)).toEqual(
      second.findings.map((finding) => finding.id),
    );
    expect(serializeResult(normalizedDuration(first))).toBe(
      serializeResult(normalizedDuration(second)),
    );
    expect(normalizedDuration(first)).toEqual(normalizedDuration(second));
    expect(first.findings).toEqual(second.findings);
  });

  it('reports zero findings on clean/hardened fixtures under default rules and rules selection', async () => {
    const dir = writeCleanDir();
    const result = await runServerConfig(dir);
    expectValidResult(result);
    const data = dataOf(result);
    expect(data).toEqual({
      targetKind: SERVER_CONFIG_KIND,
      filesScanned: 7,
      filesSkipped: 0,
      bytesRead: 6044,
      truncated: false,
      filesByFormat: {
        nginx: 1,
        sshd: 1,
        systemd: 1,
        dockerfile: 1,
        compose: 1,
        kubernetes: 1,
        tls: 1,
      },
      observations: {
        nginx: 0,
        sshd: 0,
        systemd: 0,
        dockerfile: 0,
        compose: 0,
        kubernetes: 0,
        tls: 0,
      },
      parseErrors: 0,
      rulePacks: [
        { id: 'website', version: '1.0.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
      ],
      rulesEvaluated: 124,
      rulesMatched: 0,
    });
    expect(result.findings).toEqual([]);
    expect(result.summary).toContain('0 conclusion(s)');
    expect(result.summary).toContain('rules matched 0');
    expect(result.limitations.join('\n')).toContain('Local read-only offline static analysis only');
    expect(result.limitations.join('\n')).toContain('nginx include directives are not followed');
    expect(result.limitations.join('\n')).toContain('sshd Match blocks and Include directives');

    const explicit = await runServerConfig(dir, { rules: SERVER_CONFIG_PACK_ID });
    expectValidResult(explicit);
    const explicitData = dataOf(explicit);
    expect(explicitData['rulePacks']).toEqual([
      { id: SERVER_CONFIG_PACK_ID, version: SERVER_CONFIG_PACK_VERSION },
    ]);
    expect(explicitData['rulesEvaluated']).toBe(53);
    expect(explicitData['rulesMatched']).toBe(0);
    expect(explicit.findings).toEqual([]);
  });
});

describe('phase 4 acceptance: secret masking', () => {
  it('keeps raw secrets and PEM bodies out of results, CLI output and MCP output while showing masked values and key names', async () => {
    const dir = writeMaskedAuditDir();
    const rawValues = [...ALL_RAW_SECRETS, ...TLS_BODY_MARKERS];
    const result = await runServerConfig(dir);
    expectValidResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(12);
    expect(data['filesSkipped']).toBe(0);
    expect(data['truncated']).toBe(false);
    expect(data['filesByFormat']).toEqual({
      nginx: 1,
      sshd: 1,
      systemd: 1,
      dockerfile: 1,
      compose: 1,
      kubernetes: 1,
      tls: 6,
    });
    expect(data['observations']).toEqual({
      nginx: 10,
      sshd: 10,
      systemd: 7,
      dockerfile: 10,
      compose: 12,
      kubernetes: 13,
      tls: 6,
    });
    expect(data['rulesMatched']).toBe(68);
    expect(observations(result)).toHaveLength(68);
    expect(conclusions(result)).toHaveLength(68);
    assertObservationConventions(result);
    assertRuleConclusions(result, { requireAllRules: true });

    const serialized = serializeResult(result);
    expectNoRawValues(serialized, rawValues);
    expect(JSON.stringify(result)).not.toContain(RAW_SECRETS.secretFilenameAws);
    expect(serialized).not.toContain(RAW_SECRETS.trapGit);
    expect(serialized).not.toContain(RAW_SECRETS.trapNodeModules);
    expect(serialized).not.toContain('MII');

    const secretLabelObservation = observations(result).find(
      (observation) =>
        observation.kind === 'server-config.tls' &&
        findingData(observation)['file'] === 'api_key=AKIA…UP.crt',
    );
    expect(secretLabelObservation, 'secret-like filename redaction').toBeDefined();
    if (secretLabelObservation !== undefined) {
      expect(secretLabelObservation.evidence[0]?.source).toBe('api_key=AKIA…UP.crt');
      expect(secretLabelObservation.evidence[0]?.snippet).toBe('-----BEGIN CERTIFICATE-----');
    }
    const trapObservations = observations(result).filter((observation) => {
      const file = String(findingData(observation)['file']);
      return (
        file.startsWith('.git/') ||
        file.startsWith('node_modules/') ||
        file.includes(RAW_SECRETS.trapGit) ||
        file.includes(RAW_SECRETS.trapNodeModules)
      );
    });
    expect(trapObservations).toEqual([]);
    expect(
      observations(result).some(
        (observation) => findingData(observation)['file'] === '.git/nginx.conf',
      ),
    ).toBe(false);
    expect(
      observations(result).some(
        (observation) => findingData(observation)['file'] === 'node_modules/pkg/evil.conf',
      ),
    ).toBe(false);

    const plaintextObservations = observations(result).filter(
      (observation) => String(findingData(observation)['check']) === 'plaintext-secret',
    );
    expect(plaintextObservations.length).toBeGreaterThanOrEqual(4);
    const keyNames = new Set<string>();
    const maskedValues = new Set<string>();
    for (const observation of plaintextObservations) {
      const record = findingData(observation);
      expect(record['value']).toBeNull();
      expect(typeof record['keyName']).toBe('string');
      expect(typeof record['maskedValue']).toBe('string');
      if (typeof record['keyName'] === 'string') keyNames.add(record['keyName']);
      if (typeof record['maskedValue'] === 'string') maskedValues.add(record['maskedValue']);
      expect(record['keyName']).not.toBe(RAW_SECRETS.shortSecret);
      expect(record['maskedValue']).not.toBe(RAW_SECRETS.shortSecret);
    }
    for (const expectedKey of ['API_TOKEN', 'DB_PASSWORD', 'SHORT_PASSWORD', 'SHORT_TOKEN']) {
      expect(keyNames.has(expectedKey), 'key name ' + expectedKey).toBe(true);
    }
    const kubernetesSecretObservations = observations(result).filter(
      (observation) => String(findingData(observation)['check']) === 'secret-plaintext',
    );
    expect(kubernetesSecretObservations.length).toBeGreaterThanOrEqual(2);
    for (const observation of kubernetesSecretObservations) {
      const masked = findingData(observation)['maskedValue'];
      if (typeof masked === 'string') maskedValues.add(masked);
    }
    for (const rawSecret of [
      RAW_SECRETS.systemdEnv,
      RAW_SECRETS.systemdExecKey,
      RAW_SECRETS.dockerfileArg,
      RAW_SECRETS.dockerfileEnv,
      RAW_SECRETS.composeMap,
      RAW_SECRETS.composeList,
      RAW_SECRETS.k8sEnv,
    ]) {
      expect(
        maskedValues.has(maskSecret(rawSecret)),
        'masked value for ' + rawSecret.slice(0, 4),
      ).toBe(true);
    }
    expect(maskedValues.has('<redacted>')).toBe(true);
    const k8sEnvObservation = observations(result).find((observation) => {
      const record = findingData(observation);
      return (
        observation.kind === 'server-config.kubernetes' &&
        record['check'] === 'secret-plaintext' &&
        record['value'] === 'env DB_PASSWORD'
      );
    });
    expect(k8sEnvObservation, 'k8s env secret observation').toBeDefined();
    if (k8sEnvObservation !== undefined) {
      expect(findingData(k8sEnvObservation)['keyName']).toBe('DB_PASSWORD');
      expect(findingData(k8sEnvObservation)['maskedValue']).toBe(maskSecret(RAW_SECRETS.k8sEnv));
    }
    const k8sStringDataObservation = observations(result).find(
      (observation) =>
        observation.kind === 'server-config.kubernetes' &&
        findingData(observation)['check'] === 'secret-plaintext' &&
        String(findingData(observation)['value']).startsWith('stringData keys:'),
    );
    expect(k8sStringDataObservation, 'k8s stringData observation').toBeDefined();
    if (k8sStringDataObservation !== undefined) {
      expect(findingData(k8sStringDataObservation)['value']).toBe(
        'stringData keys: password, username',
      );
      expect(findingData(k8sStringDataObservation)['keyName']).toBeUndefined();
      expect(findingData(k8sStringDataObservation)['maskedValue']).toBeUndefined();
    }
    const nginxProxyObservation = observations(result).find(
      (observation) => findingData(observation)['check'] === 'proxy-pass-http',
    );
    expect(nginxProxyObservation, 'nginx proxy_pass observation').toBeDefined();
    if (nginxProxyObservation !== undefined) {
      expect(String(findingData(nginxProxyObservation)['value'])).not.toContain(
        RAW_SECRETS.nginxProxyPassword,
      );
      expect(nginxProxyObservation.evidence[0]?.snippet).not.toContain(
        RAW_SECRETS.nginxProxyPassword,
      );
    }
    for (const observation of observations(result)) {
      if (observation.kind !== 'server-config.tls') continue;
      for (const evidence of observation.evidence) {
        if (evidence.snippet !== undefined) {
          expect(evidence.snippet).toMatch(/^-----BEGIN (CERTIFICATE|[A-Z0-9 ]*PRIVATE KEY)-----$/);
          expect(evidence.snippet.length).toBeLessThanOrEqual(200);
        }
      }
    }
    for (const expectedMasked of [
      maskSecret(RAW_SECRETS.systemdEnv),
      maskSecret(RAW_SECRETS.dockerfileEnv),
      maskSecret(RAW_SECRETS.composeMap),
      maskSecret(RAW_SECRETS.k8sEnv),
      '<redacted>',
    ]) {
      expect(serialized.includes(expectedMasked), 'serialized shows ' + expectedMasked).toBe(true);
    }
    for (const expectedKey of [
      'API_TOKEN',
      'DB_PASSWORD',
      'SHORT_PASSWORD',
      'SHORT_TOKEN',
      'stringData keys: password, username',
    ]) {
      expect(serialized.includes(expectedKey), 'serialized shows ' + expectedKey).toBe(true);
    }

    // CLI --json and human outputs.
    const cliJson = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      dir,
      '--kind',
      SERVER_CONFIG_KIND,
      '--json',
    ]);
    expect(cliJson.status).toBe(0);
    expect(cliJson.stderr).toBe('');
    expectNoRawValues(cliJson.stdout, rawValues);
    const cliParsed = cliResultFromJson(cliJson.stdout);
    expect(cliParsed.meta.tool).toBe(SERVER_CONFIG_TOOL);
    expect(cliParsed.data?.['rulesMatched']).toBe(68);
    expect(cliJson.stdout.includes(maskSecret(RAW_SECRETS.systemdEnv))).toBe(true);
    expect(cliJson.stdout.includes('API_TOKEN')).toBe(true);
    const cliHuman = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      dir,
      '--kind',
      SERVER_CONFIG_KIND,
    ]);
    expect(cliHuman.status).toBe(0);
    expect(cliHuman.stderr).toBe('');
    expectNoRawValues(cliHuman.stdout, rawValues);
    expect(cliHuman.stdout).toContain('Tool: server_config_audit');
    expect(cliHuman.stdout).toContain('server_config_audit:rule:');
    expect(cliHuman.stdout).toContain('severity:');
    expect(cliHuman.stdout).toContain('rule: server-config.');
    expect(cliHuman.stdout).toContain('remediation:');
    expect(cliHuman.stdout).toContain('step:');
    expect(cliHuman.stdout).toContain('link: https://');
    expect(cliHuman.stdout).toContain('maskedValue');
    expect(cliHuman.stdout).toContain('API_TOKEN');
    expect(cliHuman.stdout).toContain(maskSecret(RAW_SECRETS.systemdEnv));
  }, 30000);
});

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makeSshdPadFile(targetBytes: number): string {
  const base = 'PermitRootLogin yes\n';
  const padLength = targetBytes - Buffer.byteLength(base);
  if (padLength < 2) throw new Error('target size too small');
  return base + '#' + 'x'.repeat(padLength - 2) + '\n';
}

function aliasBombCompose(): string {
  const entries = Array.from({ length: 101 }, () => '- *v').join('\n      ');
  return [
    'x-value: &v "NODE_ENV=production"',
    'services:',
    '  app:',
    '    image: nginx:1.27.3',
    '    environment:',
    '      ' + entries,
  ].join('\n');
}

function aliasBombKubernetes(): string {
  const containers = Array.from({ length: 101 }, () => '- *c').join('\n      ');
  return [
    'x-container: &c',
    '  name: app',
    '  image: nginx:1.27.3',
    '  securityContext:',
    '    privileged: true',
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: bomb',
    'spec:',
    '  template:',
    '    spec:',
    '      containers:',
    '      ' + containers,
  ].join('\n');
}

describe('phase 4 acceptance: directory guardrails, caps and target errors', () => {
  it('skips guarded directories, binary files, non-candidates and symlinks without findings leaks', async () => {
    const dir = createTempDir();
    const outside = createTempDir();
    writeFixtureTree(outside, {
      'outside.conf': 'PermitRootLogin yes\n# ' + RAW_SECRETS.trapGit + '\n',
    });
    writeFixtureTree(dir, {
      sshd_config: 'PermitRootLogin yes\n',
      '.git/nginx.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
      '.hg/nginx.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
      '.svn/nginx.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
      'node_modules/pkg/evil.conf':
        'http { server { autoindex on; } } # ' + RAW_SECRETS.trapNodeModules + '\n',
      '.cache/cached.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
      '.turbo/x.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
      '.parcel-cache/x.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
      '__pycache__/x.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
      '.venv/x.conf': 'http { server { autoindex on; } } # ' + RAW_SECRETS.trapGit + '\n',
      'readme.txt': 'not a candidate ' + RAW_SECRETS.trapGit + '\n',
      'binary.conf': Buffer.from(
        '\u0000PermitRootLogin yes\n# ' + RAW_SECRETS.trapGit + '\n',
        'utf8',
      ),
    });
    symlinkSync(path.join(outside, 'outside.conf'), path.join(dir, 'link.conf'));
    const result = await runServerConfig(dir, { rules: 'none' });
    expectValidResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(3);
    expect(data['bytesRead']).toBe(20);
    expect(data['truncated']).toBe(false);
    expect(data['parseErrors']).toBe(0);
    expect(data['filesByFormat']).toEqual({
      nginx: 0,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(data['observations']).toEqual({
      nginx: 0,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(observations(result)).toHaveLength(1);
    expect(observations(result)[0]?.id).toBe('server_config_audit:obs:sshd-1');
    expect(findingData(observations(result)[0] as Finding)['file']).toBe('sshd_config');
    const limitations = result.limitations.join('\n');
    expect(limitations).toContain('Skipped 1 symbolic link(s); symbolic links are not followed.');
    expect(limitations).toContain('Skipped 1 binary file(s) (NUL byte in the first 8192 bytes).');
    expect(limitations).toContain(
      'Skipped 1 other file(s) or entry(ies) excluded by the text-like allowlist or unsupported entry type.',
    );
    const serialized = serializeResult(result);
    expectNoRawValues(serialized, [RAW_SECRETS.trapGit, RAW_SECRETS.trapNodeModules]);
    expect(serialized).not.toContain('outside.conf');
    expect(serialized).not.toContain('autoindex');
    for (const skippedDir of [
      '.git/',
      '.hg/',
      '.svn/',
      'node_modules/',
      '.cache/',
      '.turbo/',
      '.parcel-cache/',
      '__pycache__/',
      '.venv/',
    ]) {
      expect(serialized.includes(skippedDir), 'skipped path leaked: ' + skippedDir).toBe(false);
    }
  });

  it('honors maxFiles, maxFileSizeBytes and maxTotalBytes caps with truncated and limitations', async () => {
    const filesDir = createTempDir();
    for (let index = 1; index <= 5; index += 1) {
      writeFixtureTree(filesDir, {
        ['sshd_config.' + String(index)]: 'PermitRootLogin yes\n',
      });
    }
    const maxFilesResult = await runServerConfig(filesDir, { rules: 'none', maxFiles: 2 });
    expectValidResult(maxFilesResult);
    const maxFilesData = dataOf(maxFilesResult);
    expect(maxFilesData['filesScanned']).toBe(2);
    expect(maxFilesData['filesSkipped']).toBe(0);
    expect(maxFilesData['bytesRead']).toBe(40);
    expect(maxFilesData['truncated']).toBe(true);
    expect(maxFilesData['observations']).toEqual({
      nginx: 0,
      sshd: 2,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(observations(maxFilesResult)).toHaveLength(2);
    expect(maxFilesResult.limitations).toContain(
      'Stopped scanning after 2 file(s) (maxFiles limit); remaining files were not scanned.',
    );

    const sizeDir = createTempDir();
    writeFixtureTree(sizeDir, {
      'sshd_config.big': 'PermitRootLogin yes\n'.repeat(100),
      'sshd_config.small': 'PermitRootLogin yes\n',
    });
    const maxFileSizeResult = await runServerConfig(sizeDir, {
      rules: 'none',
      maxFileSizeBytes: 1024,
    });
    expectValidResult(maxFileSizeResult);
    const maxFileSizeData = dataOf(maxFileSizeResult);
    expect(maxFileSizeData['filesScanned']).toBe(1);
    expect(maxFileSizeData['filesSkipped']).toBe(1);
    expect(maxFileSizeData['bytesRead']).toBe(20);
    expect(maxFileSizeData['truncated']).toBe(true);
    expect(maxFileSizeData['observations']).toEqual({
      nginx: 0,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(maxFileSizeResult.limitations).toContain(
      'Skipped 1 file(s) larger than maxFileSizeBytes=1024.',
    );
    expect(observations(maxFileSizeResult)).toHaveLength(1);
    expect(findingData(observations(maxFileSizeResult)[0] as Finding)['file']).toBe(
      'sshd_config.small',
    );

    const totalDir = createTempDir();
    writeFixtureTree(totalDir, {
      'sshd_config.a': makeSshdPadFile(600),
      'sshd_config.b': makeSshdPadFile(600),
    });
    const maxTotalResult = await runServerConfig(totalDir, {
      rules: 'none',
      maxFileSizeBytes: 2048,
      maxTotalBytes: 1024,
    });
    expectValidResult(maxTotalResult);
    const maxTotalData = dataOf(maxTotalResult);
    expect(maxTotalData['filesScanned']).toBe(1);
    expect(maxTotalData['filesSkipped']).toBe(0);
    expect(maxTotalData['bytesRead']).toBe(600);
    expect(maxTotalData['truncated']).toBe(true);
    expect(maxTotalData['observations']).toEqual({
      nginx: 0,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(maxTotalResult.limitations).toContain(
      'Stopped scanning after 600 byte(s) (maxTotalBytes=1024 limit); remaining files were not scanned.',
    );
    expect(observations(maxTotalResult)).toHaveLength(1);
    expect(findingData(observations(maxTotalResult)[0] as Finding)['file']).toBe('sshd_config.a');
  });

  it('skips unrecognized directory candidates with a limitation without marking the run truncated', async () => {
    const dir = createTempDir();
    writeFixtureTree(dir, {
      sshd_config: 'PermitRootLogin yes\n',
      'mystery.conf': 'hello world ' + RAW_SECRETS.trapGit + '\n',
      'notes.txt': 'not a candidate\n',
    });
    const result = await runServerConfig(dir, { rules: 'none' });
    expectValidResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(2);
    expect(data['truncated']).toBe(false);
    expect(data['parseErrors']).toBe(0);
    expect(data['observations']).toEqual({
      nginx: 0,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(result.limitations).toContain(
      'Skipped 1 file(s) not recognized as a supported server-config format.',
    );
    expect(result.limitations).toContain(
      'Skipped 1 other file(s) or entry(ies) excluded by the text-like allowlist or unsupported entry type.',
    );
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('hello world');
    expect(serialized).not.toContain(RAW_SECRETS.trapGit);
    expect(serialized).not.toContain('mystery.conf');
  });

  it('rejects binary and unsupported single files, non-regular targets, nonexistent paths and wrong kinds', async () => {
    const dir = createTempDir();
    const binaryPath = path.join(dir, 'bina.conf');
    writeFileSync(binaryPath, Buffer.from('\u0000PermitRootLogin yes\n', 'utf8'));
    const binaryError = await expectWardError(runServerConfig(binaryPath, { rules: 'none' }));
    expect(binaryError.code).toBe('TARGET_REJECTED');
    expect(binaryError.message).toContain('looks like a binary file');
    expect(binaryError.hint).toBe(BINARY_HINT);
    expect(binaryError.details?.['kind']).toBe(SERVER_CONFIG_KIND);
    expect(binaryError.details?.['path']).toBe(binaryPath);

    const unsupportedPath = path.join(dir, 'mystery.conf');
    writeFileSync(unsupportedPath, 'hello world\n');
    const unsupportedError = await expectWardError(
      runServerConfig(unsupportedPath, { rules: 'none' }),
    );
    expect(unsupportedError.code).toBe('TARGET_REJECTED');
    expect(unsupportedError.message).toContain('is not a supported server configuration format');
    expect(unsupportedError.hint).toBe(SUPPORTED_FORMATS_HINT);
    expect(unsupportedError.details?.['kind']).toBe(SERVER_CONFIG_KIND);
    expect(unsupportedError.details?.['path']).toBe(unsupportedPath);

    const missingPath = path.join(dir, 'missing.conf');
    const missingError = await expectWardError(runServerConfig(missingPath, { rules: 'none' }));
    expect(missingError.code).toBe('TARGET_NOT_FOUND');
    expect(missingError.message).toContain('does not exist');
    expect(missingError.hint).toBe('Check the path and try again.');
    expect(missingError.details?.['path']).toBe(missingPath);

    const fifoPath = path.join(dir, 'pipe.conf');
    const fifo = spawnSync('mkfifo', [fifoPath]);
    if (fifo.status === 0) {
      const fifoError = await expectWardError(runServerConfig(fifoPath, { rules: 'none' }));
      expect(fifoError.code).toBe('TARGET_REJECTED');
      expect(fifoError.message).toContain('is not a regular file or directory');
      expect(fifoError.hint).toBe('Pass a file or directory path.');
      expect(fifoError.details?.['kind']).toBe(SERVER_CONFIG_KIND);
    }

    const secretName = 'secret=' + RAW_SECRETS.secretFilenameAws + '.conf';
    const secretPath = path.join(dir, secretName);
    writeFileSync(secretPath, 'hello world\n');
    const secretError = await expectWardError(runServerConfig(secretPath, { rules: 'none' }));
    expect(secretError.code).toBe('TARGET_REJECTED');
    const secretPayload = canonicalJson({
      code: secretError.code,
      message: secretError.message,
      hint: secretError.hint ?? null,
      details: (secretError.details ?? null) as JsonValue,
    });
    expectNoRawValues(secretPayload, [RAW_SECRETS.secretFilenameAws]);
    expect(secretPayload).toContain('AKIA…UP');
    expect(secretError.hint).toBe(SUPPORTED_FORMATS_HINT);

    const validFile = path.join(dir, 'nginx.conf');
    writeFileSync(validFile, NGINX_VULNERABLE + '\n');
    const dirWithoutKind = await expectWardError(
      runTool(
        { tool: SERVER_CONFIG_TOOL, target: dir },
        { now: () => FIXED_NOW, version: WARD_VERSION },
      ),
    );
    expect(dirWithoutKind.code).toBe('TARGET_NOT_A_FILE');
    expect(dirWithoutKind.hint).toBe('Pass a path to a regular file.');

    const wrongKind = await expectWardError(
      runTool(
        { tool: SERVER_CONFIG_TOOL, target: validFile, kind: 'generic-file' },
        { now: () => FIXED_NOW, version: WARD_VERSION },
      ),
    );
    expect(wrongKind.code).toBe('TOOL_NOT_FOUND');
    expect(wrongKind.message).toContain('server_config_audit');
    expect(wrongKind.message).toContain('not available');
    expect(wrongKind.hint).toContain(
      'Available tools for generic-file: generic_secret_scan, generic_strings_extract.',
    );
  });

  it('partially reads an oversize single file up to min(maxFileSizeBytes, maxTotalBytes)', async () => {
    const dir = createTempDir();
    const file = path.join(dir, 'sshd_config');
    const content = 'PermitRootLogin yes\n'.repeat(100);
    writeFileSync(file, content);
    const result = await runServerConfig(file, {
      rules: 'none',
      maxFileSizeBytes: 4096,
      maxTotalBytes: 1024,
    });
    expectValidResult(result);
    expect(result.meta.target.kind).toBe(SERVER_CONFIG_KIND);
    expect(result.meta.target.path).toBe(file);
    expect(result.meta.target.sizeBytes).toBe(Buffer.byteLength(content));
    expect(result.meta.target.sha256).toBe(createHash('sha256').update(content).digest('hex'));
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(0);
    expect(data['bytesRead']).toBe(1024);
    expect(data['truncated']).toBe(true);
    expect(data['parseErrors']).toBe(0);
    expect(data['filesByFormat']).toEqual({
      nginx: 0,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    const observationCounts = requireRecord(data['observations'], 'data.observations');
    expect(Number(observationCounts['sshd'])).toBeGreaterThanOrEqual(1);
    expect(observations(result)).toHaveLength(Number(observationCounts['sshd']));
    expect(result.limitations).toContain(
      'File read was truncated at the effective cap; only the read portion was analyzed (effective cap: 1024 bytes = min(maxFileSizeBytes, maxTotalBytes)).',
    );
    const second = await runServerConfig(file, { rules: 'none', maxFileSizeBytes: 1024 });
    expectValidResult(second);
    expect(dataOf(second)['bytesRead']).toBe(1024);
    expect(dataOf(second)['truncated']).toBe(true);
    expect(second.limitations).toContain(
      'File read was truncated at the effective cap; only the read portion was analyzed (effective cap: 1024 bytes = min(maxFileSizeBytes, maxTotalBytes)).',
    );
  });
});

describe('phase 4 acceptance: malformed inputs and YAML alias bombs', () => {
  it('records parse errors and redacted limitations without crashing, hanging or leaking raw content', async () => {
    const root = createTempDir();
    const planted = 'Pl4ntedMalformedS3cret!';
    writeFixtureTree(root, {
      'docker-compose.yml':
        'services:\n  app:\n    image: nginx:latest\n    environment:\n      API_TOKEN: "' +
        planted +
        '"\n    ports: [80\n',
      'k8s-bad.yaml':
        'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: bad\n  annotations:\n    note: "' +
        planted +
        '"\nspec:\n  template:\n    spec:\n      containers: [ { name: app\n',
      'tls/bad.crt': MALFORMED_CERT_PEM,
      'tls/bad.key': '-----BEGIN PRIVATE KEY-----\n' + planted + '\n-----END PRIVATE KEY-----\n',
      Dockerfile: 'RUN echo hello\n',
      'nosection.service': 'User=root\nEnvironment=API_TOKEN=' + planted + '\n',
      'nginx/nginx.conf':
        'http {\n  server {\n    listen 443 ssl;\n    ssl_protocols SSLv3;\n    autoindex on;\n    add_header X-Test "' +
        planted +
        '\n  }\n',
      'k8s-bomb.yaml': aliasBombKubernetes(),
      'docker-compose.bomb.yml': aliasBombCompose(),
    });
    const started = Date.now();
    const result = await runServerConfig(root, { rules: 'none' });
    const elapsed = Date.now() - started;
    expectValidResult(result);
    expect(elapsed).toBeLessThan(5000);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(9);
    expect(data['filesSkipped']).toBe(0);
    expect(data['truncated']).toBe(false);
    expect(data['parseErrors']).toBe(7);
    const limitations = result.limitations.join('\n');
    expect(limitations).toContain('Failed to parse YAML in docker-compose.yml:');
    expect(limitations).toContain('Failed to parse YAML in k8s-bad.yaml:');
    expect(limitations).toContain('Could not parse certificate');
    expect(limitations).toContain('bad.crt');
    expect(limitations).toContain('Could not parse private key');
    expect(limitations).toContain('bad.key');
    expect(limitations).toContain('Dockerfile has no FROM instruction.');
    expect(limitations).toContain(
      'systemd unit nosection.service has directive lines outside a section; those lines were ignored.',
    );
    expect(limitations).toContain(
      'YAML alias expansion limit exceeded in k8s-bomb.yaml; the document was not analyzed.',
    );
    expect(limitations).toContain(
      'YAML alias expansion limit exceeded in docker-compose.bomb.yml; the document was not analyzed.',
    );
    const serialized = serializeResult(result);
    expectNoRawValues(serialized, [planted, 'not-base64-data']);
    expect(serialized).not.toMatch(/\n\s+at\s/);
    expect(serialized).not.toContain('node:internal');
    const obs = observations(result);
    expect(obs.length).toBeGreaterThanOrEqual(1);
    expect(obs.every((observation) => observation.kind === 'server-config.nginx')).toBe(true);
    const counts = requireRecord(data['observations'], 'data.observations');
    expect(counts['dockerfile']).toBe(0);
    expect(counts['systemd']).toBe(0);
    expect(counts['compose']).toBe(0);
    expect(counts['kubernetes']).toBe(0);
    expect(counts['tls']).toBe(0);
    expect(Number(counts['nginx'])).toBe(obs.length);
    for (const observation of obs) {
      for (const evidence of observation.evidence) {
        if (evidence.snippet !== undefined) expect(evidence.snippet).not.toContain(planted);
      }
    }

    const cli = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      root,
      '--kind',
      SERVER_CONFIG_KIND,
      '--json',
    ]);
    expect(cli.status).toBe(0);
    expect(cli.stderr).toBe('');
    expectNoRawValues(cli.stdout, [planted, 'not-base64-data']);
    expect(cli.stdout).not.toContain('node:internal');
    const cliParsed = cliResultFromJson(cli.stdout);
    expect(cliParsed.data?.['parseErrors']).toBe(7);
    expect(cliParsed.limitations.join('\n')).toContain(
      'YAML alias expansion limit exceeded in docker-compose.bomb.yml; the document was not analyzed.',
    );
  }, 20000);
});

describe('phase 4 acceptance: optional yaml dependency and offline boundaries', () => {
  it('uses the ISC-licensed yaml package locally and imports no network or process modules', () => {
    const pkg = JSON.parse(readFileSync(path.join(repoRoot, 'package.json'), 'utf8')) as Record<
      string,
      JsonValue
    >;
    const deps = requireRecord(pkg['dependencies'], 'package.json dependencies');
    expect(Object.keys(deps).sort()).toEqual(['@modelcontextprotocol/sdk', 'ajv', 'yaml']);
    expect(deps['yaml']).toBe('^2.9.1');
    const lock = JSON.parse(
      readFileSync(path.join(repoRoot, 'package-lock.json'), 'utf8'),
    ) as Record<string, JsonValue>;
    const lockPackages = requireRecord(lock['packages'], 'package-lock packages');
    const lockYaml = requireRecord(lockPackages['node_modules/yaml'], 'package-lock yaml');
    expect(lockYaml['version']).toBe('2.9.1');
    expect(lockYaml['license']).toBe('ISC');
    const installedYamlPath = path.join(repoRoot, 'node_modules/yaml/package.json');
    if (existsSync(installedYamlPath)) {
      const installedYaml = JSON.parse(readFileSync(installedYamlPath, 'utf8')) as Record<
        string,
        JsonValue
      >;
      expect(installedYaml['version']).toBe('2.9.1');
      expect(installedYaml['license']).toBe('ISC');
    }

    const serverConfigDir = path.join(repoRoot, 'src/adapters/server-config');
    const rulesDir = path.join(repoRoot, 'src/rules/packs/server-config');
    const composeSource = readFileSync(path.join(serverConfigDir, 'compose.ts'), 'utf8');
    const k8sSource = readFileSync(path.join(serverConfigDir, 'kubernetes.ts'), 'utf8');
    expect(composeSource).toContain("from 'yaml'");
    expect(composeSource).toContain('parseAllDocuments');
    expect(k8sSource).toContain("from 'yaml'");
    expect(k8sSource).toContain('parseAllDocuments');
    const commonSource = readFileSync(path.join(serverConfigDir, 'common.ts'), 'utf8');
    expect(commonSource).toContain("from 'yaml'");
    expect(commonSource).toContain('parseAllDocuments');

    const sourceFiles = [
      ...readdirSync(serverConfigDir)
        .filter((name) => name.endsWith('.ts'))
        .map((name) => path.join(serverConfigDir, name)),
      ...readdirSync(rulesDir)
        .filter((name) => name.endsWith('.ts'))
        .map((name) => path.join(rulesDir, name)),
      path.join(repoRoot, 'src/rules/builtin.ts'),
    ];
    const forbiddenPatterns: Array<[string, RegExp]> = [
      ['network module import', /from ['"](?:node:)?(?:http|https|http2|net|tls|dgram|dns)['"]/],
      ['process module import', /from ['"](?:node:)?(?:child_process|cluster|worker_threads)['"]/],
      ['require call', /\brequire\s*\(/],
      ['fetch call', /\bfetch\s*\(/],
      ['XMLHttpRequest', /\bXMLHttpRequest\b/],
      ['WebSocket', /\bWebSocket\b/],
    ];
    for (const file of sourceFiles) {
      const source = readFileSync(file, 'utf8');
      for (const [label, pattern] of forbiddenPatterns) {
        expect(pattern.test(source), path.basename(file) + ' ' + label).toBe(false);
      }
    }
    expect(serverConfigAdapter.externalTools).toEqual([]);
    expect(serverConfigAdapter.detect('/any/path', 'file')).toBe(0);
    expect(serverConfigAdapter.detect('/any/dir', 'directory')).toBe(0);
    expect(serverConfigAuditTool.readOnly).toBe(true);
    expect(serverConfigAuditTool.description.toLowerCase()).toContain('never connects to hosts');
    expect(serverConfigAuditTool.limitations.join(' ').toLowerCase()).toContain(
      'no network connections',
    );
  });
});

describe('phase 4 acceptance: rules selection', () => {
  it('supports default, none, pack, other pack, single rule, rule arrays and mixed selections', async () => {
    const dir = createTempDir();
    writeFixtureTree(dir, vulnerableFixtureFiles());
    const defaultResult = await runServerConfig(dir);
    expectValidResult(defaultResult);
    expect(dataOf(defaultResult)['rulesEvaluated']).toBe(124);
    expect(dataOf(defaultResult)['rulesMatched']).toBe(67);
    expect(dataOf(defaultResult)['rulePacks']).toEqual([
      { id: 'website', version: '1.0.0' },
      { id: 'frontend', version: '1.0.0' },
      { id: 'electron', version: '1.0.0' },
      { id: 'server-config', version: '1.0.0' },
      { id: 'generic-secrets', version: '1.0.0' },
    ]);

    const explicitDefault = await runServerConfig(dir, { rules: 'default' });
    expectValidResult(explicitDefault);
    expect(dataOf(explicitDefault)['rulesEvaluated']).toBe(124);
    expect(dataOf(explicitDefault)['rulesMatched']).toBe(67);
    expect(dataOf(explicitDefault)['rulePacks']).toHaveLength(5);
    expect(conclusions(explicitDefault)).toHaveLength(67);

    const none = await runServerConfig(dir, { rules: 'none' });
    expectValidResult(none);
    const noneData = dataOf(none);
    expect(noneData['rulePacks']).toEqual([]);
    expect(noneData['rulesEvaluated']).toBe(0);
    expect(noneData['rulesMatched']).toBe(0);
    expect(observations(none)).toHaveLength(67);
    expect(conclusions(none)).toHaveLength(0);
    expect(none.findings).toHaveLength(67);
    expect(none.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(none.findings.every((finding) => finding.rule === undefined)).toBe(true);

    const pack = await runServerConfig(dir, { rules: SERVER_CONFIG_PACK_ID });
    expectValidResult(pack);
    const packData = dataOf(pack);
    expect(packData['rulePacks']).toEqual([
      { id: SERVER_CONFIG_PACK_ID, version: SERVER_CONFIG_PACK_VERSION },
    ]);
    expect(packData['rulesEvaluated']).toBe(53);
    expect(packData['rulesMatched']).toBe(67);
    expect(conclusions(pack)).toHaveLength(67);
    expect(conclusions(pack).every((finding) => finding.rule?.pack === SERVER_CONFIG_PACK_ID)).toBe(
      true,
    );
    assertRuleConclusions(pack, { requireAllRules: true });

    const otherPack = await runServerConfig(dir, { rules: 'website' });
    expectValidResult(otherPack);
    const otherPackData = dataOf(otherPack);
    expect(otherPackData['rulePacks']).toEqual([{ id: 'website', version: '1.0.0' }]);
    expect(otherPackData['rulesEvaluated']).toBe(25);
    expect(otherPackData['rulesMatched']).toBe(0);
    expect(conclusions(otherPack)).toHaveLength(0);
    expect(observations(otherPack)).toHaveLength(67);

    const single = await runServerConfig(dir, {
      rules: 'server-config.nginx.autoindex-enabled',
    });
    expectValidResult(single);
    const singleData = dataOf(single);
    expect(singleData['rulePacks']).toEqual([
      { id: SERVER_CONFIG_PACK_ID, version: SERVER_CONFIG_PACK_VERSION },
    ]);
    expect(singleData['rulesEvaluated']).toBe(1);
    expect(singleData['rulesMatched']).toBe(1);
    expect(conclusions(single)).toHaveLength(1);
    expect(conclusions(single)[0]?.id).toBe(
      'server_config_audit:rule:server-config.nginx.autoindex-enabled',
    );
    expect(conclusions(single)[0]?.rule?.id).toBe('server-config.nginx.autoindex-enabled');
    expect(conclusions(single)[0]?.references?.[0]).toMatch(/^server_config_audit:obs:nginx-\d+$/);
    assertRuleConclusions(single);

    const arrayIds = [
      'server-config.nginx.autoindex-enabled',
      'server-config.sshd.permit-root-login',
      'server-config.tls.certificate-expired',
    ];
    const arrayResult = await runServerConfig(dir, { rules: arrayIds });
    expectValidResult(arrayResult);
    const arrayData = dataOf(arrayResult);
    expect(arrayData['rulePacks']).toEqual([
      { id: SERVER_CONFIG_PACK_ID, version: SERVER_CONFIG_PACK_VERSION },
    ]);
    expect(arrayData['rulesEvaluated']).toBe(3);
    expect(arrayData['rulesMatched']).toBe(3);
    expect(conclusions(arrayResult)).toHaveLength(3);
    expect(
      conclusions(arrayResult)
        .map((finding) => finding.rule?.id)
        .sort(),
    ).toEqual([...arrayIds].sort());
    assertRuleConclusions(arrayResult);

    const mixed = await runServerConfig(dir, {
      rules: ['frontend', 'server-config.nginx.autoindex-enabled'],
    });
    expectValidResult(mixed);
    const mixedData = dataOf(mixed);
    expect(mixedData['rulePacks']).toEqual([
      { id: 'frontend', version: '1.0.0' },
      { id: SERVER_CONFIG_PACK_ID, version: SERVER_CONFIG_PACK_VERSION },
    ]);
    expect(mixedData['rulesEvaluated']).toBe(18);
    expect(mixedData['rulesMatched']).toBe(1);
    expect(conclusions(mixed)).toHaveLength(1);
    expect(conclusions(mixed)[0]?.rule?.id).toBe('server-config.nginx.autoindex-enabled');
    assertRuleConclusions(mixed);

    const mixedPackAndRule = await runServerConfig(dir, {
      rules: [SERVER_CONFIG_PACK_ID, 'server-config.nginx.autoindex-enabled'],
    });
    expectValidResult(mixedPackAndRule);
    expect(dataOf(mixedPackAndRule)['rulePacks']).toEqual([
      { id: SERVER_CONFIG_PACK_ID, version: SERVER_CONFIG_PACK_VERSION },
    ]);
    expect(dataOf(mixedPackAndRule)['rulesEvaluated']).toBe(53);
    expect(dataOf(mixedPackAndRule)['rulesMatched']).toBe(67);
    expect(conclusions(mixedPackAndRule)).toHaveLength(67);
  }, 20000);

  it('rejects unknown and malformed rules selections with INVALID_ARGUMENT and available ids hints', async () => {
    const dir = createTempDir();
    writeFixtureTree(dir, vulnerableFixtureFiles());
    const error = await expectWardError(runServerConfig(dir, { rules: 'no-such-rule' }));
    expect(error.code).toBe('INVALID_ARGUMENT');
    expect(error.message).toContain('Unknown rule pack or rule "no-such-rule"');
    expect(error.hint).toContain(
      'Available rule packs: website, frontend, electron, server-config, generic-secrets.',
    );
    expect(error.hint).toContain('server-config.nginx.weak-ssl-protocols');
    expect(error.details?.['selection']).toBe('no-such-rule');
    expect(error.details?.['availablePacks']).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
    ]);
    const availableRules = error.details?.['availableRules'];
    expect(Array.isArray(availableRules)).toBe(true);
    if (Array.isArray(availableRules)) {
      expect(availableRules).toHaveLength(124);
      expect(availableRules).toContain('server-config.tls.certificate-key-mismatch');
    }

    const multiError = await expectWardError(
      runServerConfig(dir, { rules: ['server-config', 'nope'] }),
    );
    expect(multiError.code).toBe('INVALID_ARGUMENT');
    expect(multiError.message).toContain('nope');
    expect(multiError.hint).toContain(
      'Available rule packs: website, frontend, electron, server-config, generic-secrets.',
    );

    const badArgsList: JsonObject[] = [
      { rules: [] },
      { rules: 123 },
      { rules: [''] },
      { rules: Array.from({ length: 51 }, (_value, index) => 'rule-' + String(index)) },
      { rules: { pack: 'server-config' } },
      { maxFiles: 0 },
      { maxFiles: 5001 },
      { maxFiles: 1.5 },
      { maxFileSizeBytes: 1023 },
      { maxFileSizeBytes: 16777217 },
      { maxTotalBytes: 1023 },
      { maxTotalBytes: 67108865 },
      { unknownArg: true },
    ];
    for (const args of badArgsList) {
      const argError = await expectWardError(runServerConfig(dir, args));
      expect(argError.code, JSON.stringify(args)).toBe('INVALID_ARGUMENT');
      expect(
        typeof argError.hint === 'string' && argError.hint.length > 0,
        JSON.stringify(args) + ' hint',
      ).toBe(true);
    }
  }, 20000);
});

interface CliOutcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(args: string[]): Promise<CliOutcome> {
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

function expectSingleLineJson(text: string): JsonValue {
  expect(text.endsWith('\n')).toBe(true);
  expect(text.slice(0, -1)).not.toContain('\n');
  const parsed = JSON.parse(text) as JsonValue;
  expect(text).toBe(canonicalJson(parsed) + '\n');
  return parsed;
}

function expectErrorPayload(stderr: string): ErrorPayload {
  const payload = expectSingleLineJson(stderr) as unknown as ErrorPayload;
  expect(stderr).not.toMatch(/^\s+at\s/m);
  expect(stderr).not.toContain('node:internal');
  expect(stderr).not.toContain('stack');
  return payload;
}

function cliResultFromJson(
  stdout: string,
  expected: { tool?: string; adapter?: string } = {},
): ToolRunResult {
  expectSingleLineJson(stdout);
  const result = deserializeResult(stdout);
  expect(serializeResult(result) + '\n').toBe(stdout);
  expectValidResult(result, { fixedNow: false, ...expected });
  return result;
}

function snapshotTree(
  root: string,
): Record<string, { type: string; size?: number; mtimeMs: number; sha256?: string }> {
  const entries: Record<string, { type: string; size?: number; mtimeMs: number; sha256?: string }> =
    {};
  const visit = (dir: string, relativeDir: string): void => {
    const dirEntries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    for (const entry of dirEntries) {
      const relative = relativeDir === '' ? entry.name : relativeDir + '/' + entry.name;
      const absolute = path.join(dir, entry.name);
      const stats = lstatSync(absolute);
      if (entry.isDirectory()) {
        entries[relative] = { type: 'dir', mtimeMs: stats.mtimeMs };
        visit(absolute, relative);
      } else if (entry.isFile()) {
        entries[relative] = {
          type: 'file',
          size: stats.size,
          mtimeMs: stats.mtimeMs,
          sha256: createHash('sha256').update(readFileSync(absolute)).digest('hex'),
        };
      } else {
        entries[relative] = { type: 'other', mtimeMs: stats.mtimeMs };
      }
    }
  };
  visit(root, '');
  return entries;
}

function collectEnums(value: JsonValue, enums: string[][]): void {
  if (Array.isArray(value)) {
    for (const item of value) collectEnums(item, enums);
    return;
  }
  if (typeof value === 'object' && value !== null) {
    const enumValue = value['enum'];
    if (Array.isArray(enumValue) && enumValue.every((item) => typeof item === 'string')) {
      enums.push(enumValue as string[]);
    }
    for (const item of Object.values(value)) collectEnums(item, enums);
  }
}

describe('phase 4 acceptance: CLI end to end', () => {
  it('lists 8 tools and 7 target kinds showing server-config and server_config_audit', async () => {
    const toolsHuman = await runCli(['tools']);
    expect(toolsHuman.status).toBe(0);
    expect(toolsHuman.stderr).toBe('');
    for (const name of [
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]) {
      expect(toolsHuman.stdout).toContain(name);
    }
    expect(toolsHuman.stdout).toContain('adapter: server-config');

    const toolsJson = await runCli(['tools', '--json']);
    expect(toolsJson.status).toBe(0);
    expect(toolsJson.stderr).toBe('');
    const parsedTools = expectSingleLineJson(toolsJson.stdout) as {
      tools: Array<{
        adapterId: string;
        adapterName: string;
        externalTools: unknown[];
        targetKinds: Array<{ id: string; source?: string }>;
        tool: {
          name: string;
          description: string;
          returns: string;
          readOnly: boolean;
          limitations: string[];
          inputSchema: JsonObject;
        };
      }>;
    };
    expect(parsedTools.tools).toHaveLength(8);
    expect(parsedTools.tools.map((entry) => entry.tool.name)).toEqual([
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]);
    const entry = parsedTools.tools.find((item) => item.tool.name === SERVER_CONFIG_TOOL);
    if (entry === undefined) throw new Error('Missing server_config_audit in tools --json');
    expect(entry.adapterId).toBe(SERVER_CONFIG_ADAPTER_ID);
    expect(entry.adapterName).toBe('Server config baseline');
    expect(entry.externalTools).toEqual([]);
    expect(entry.targetKinds.map((kind) => kind.id)).toEqual([SERVER_CONFIG_KIND]);
    expect(entry.targetKinds[0]?.source).toBe('path');
    expect(entry.tool.readOnly).toBe(true);
    expect(
      Object.keys(requireRecord(entry.tool.inputSchema['properties'], 'properties')).sort(),
    ).toEqual(['maxFileSizeBytes', 'maxFiles', 'maxTotalBytes', 'rules']);
    expect(entry.tool.returns).toContain('server_config_audit:obs:<format>-<n>');
    expect(entry.tool.limitations.length).toBeGreaterThanOrEqual(11);

    const filtered = await runCli(['tools', SERVER_CONFIG_KIND, '--json']);
    expect(filtered.status).toBe(0);
    expect(filtered.stderr).toBe('');
    const parsedFiltered = expectSingleLineJson(filtered.stdout) as {
      tools: Array<{ tool: { name: string } }>;
    };
    expect(parsedFiltered.tools).toHaveLength(1);
    expect(parsedFiltered.tools[0]?.tool.name).toBe(SERVER_CONFIG_TOOL);

    const targetsHuman = await runCli(['targets']);
    expect(targetsHuman.status).toBe(0);
    expect(targetsHuman.stderr).toBe('');
    expect(targetsHuman.stdout).toContain('server-config');
    expect(targetsHuman.stdout).toContain('server_config_audit');

    const targetsJson = await runCli(['targets', '--json']);
    expect(targetsJson.status).toBe(0);
    expect(targetsJson.stderr).toBe('');
    const parsedTargets = expectSingleLineJson(targetsJson.stdout) as {
      targets: Array<{
        adapterId: string;
        kind: { id: string; source?: string };
        tools: string[];
      }>;
    };
    expect(parsedTargets.targets).toHaveLength(7);
    const targetEntry = parsedTargets.targets.find((item) => item.kind.id === SERVER_CONFIG_KIND);
    if (targetEntry === undefined) throw new Error('Missing server-config in targets --json');
    expect(targetEntry.adapterId).toBe(SERVER_CONFIG_ADAPTER_ID);
    expect(targetEntry.kind.source).toBe('path');
    expect(targetEntry.tools).toEqual([SERVER_CONFIG_TOOL]);
  }, 20000);

  it('runs server_config_audit on directories and single files with human and JSON output', async () => {
    const dir = createTempDir();
    writeFixtureTree(dir, vulnerableFixtureFiles());
    const json = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      dir,
      '--kind',
      SERVER_CONFIG_KIND,
      '--json',
    ]);
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    expectNoRawValues(json.stdout, [...ALL_RAW_SECRETS, ...TLS_BODY_MARKERS]);
    const parsed = cliResultFromJson(json.stdout);
    expect(parsed.meta.target.kind).toBe(SERVER_CONFIG_KIND);
    const data = dataOf(parsed);
    expect(data['rulesEvaluated']).toBe(124);
    expect(data['rulesMatched']).toBe(67);
    expect(data['rulePacks']).toHaveLength(5);
    expect(observations(parsed)).toHaveLength(67);
    expect(conclusions(parsed)).toHaveLength(67);
    assertObservationConventions(parsed);
    assertRuleConclusions(parsed, { requireAllRules: true });

    const human = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      dir,
      '--kind',
      SERVER_CONFIG_KIND,
    ]);
    expect(human.status).toBe(0);
    expect(human.stderr).toBe('');
    expectNoRawValues(human.stdout, [...ALL_RAW_SECRETS, ...TLS_BODY_MARKERS]);
    for (const needle of [
      'Tool: server_config_audit',
      'adapter: server-config',
      'target kind: server-config',
      'Summary:',
      'Findings (',
      'observation',
      'conclusion',
      'server_config_audit:obs:nginx-1',
      'server_config_audit:rule:server-config.k8s.privileged',
      'severity: critical',
      'severity: high',
      'rule: server-config.',
      'remediation:',
      'step:',
      'link: https://',
      'Limitations:',
    ]) {
      expect(human.stdout.includes(needle), 'human output missing ' + needle).toBe(true);
    }

    const fileDir = createTempDir();
    const nginxContent = NGINX_VULNERABLE + '\n';
    const file = path.join(fileDir, 'nginx.conf');
    writeFileSync(file, nginxContent);
    const fileJson = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      file,
      '--kind',
      SERVER_CONFIG_KIND,
      '--json',
    ]);
    expect(fileJson.status).toBe(0);
    expect(fileJson.stderr).toBe('');
    expectNoRawValues(fileJson.stdout, [...ALL_RAW_SECRETS, ...TLS_BODY_MARKERS]);
    const fileResult = cliResultFromJson(fileJson.stdout);
    expect(fileResult.meta.target.kind).toBe(SERVER_CONFIG_KIND);
    expect(fileResult.meta.target.path).toBe(file);
    expect(fileResult.meta.target.sizeBytes).toBe(Buffer.byteLength(nginxContent));
    expect(fileResult.meta.target.sha256).toBe(
      createHash('sha256').update(nginxContent).digest('hex'),
    );
    const fileData = dataOf(fileResult);
    expect(fileData['filesScanned']).toBe(1);
    expect(fileData['filesSkipped']).toBe(0);
    expect(fileData['bytesRead']).toBe(Buffer.byteLength(nginxContent));
    expect(fileData['filesByFormat']).toEqual({
      nginx: 1,
      sshd: 0,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(requireRecord(fileData['observations'], 'observations')['nginx']).toBe(10);
    expect(fileData['rulesEvaluated']).toBe(124);
    expect(conclusions(fileResult).length).toBeGreaterThan(0);
    assertObservationConventions(fileResult);
    assertRuleConclusions(fileResult);

    const noneJson = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      dir,
      '--kind',
      SERVER_CONFIG_KIND,
      '--args',
      '{"rules":"none"}',
      '--json',
    ]);
    expect(noneJson.status).toBe(0);
    expect(noneJson.stderr).toBe('');
    const noneParsed = cliResultFromJson(noneJson.stdout);
    expect(dataOf(noneParsed)['rulesEvaluated']).toBe(0);
    expect(dataOf(noneParsed)['rulesMatched']).toBe(0);
    expect(dataOf(noneParsed)['rulePacks']).toEqual([]);
    expect(conclusions(noneParsed)).toHaveLength(0);
    expect(observations(noneParsed)).toHaveLength(67);

    const packJson = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      dir,
      '--kind',
      SERVER_CONFIG_KIND,
      '--args',
      '{"rules":"server-config"}',
      '--json',
    ]);
    expect(packJson.status).toBe(0);
    expect(packJson.stderr).toBe('');
    const packParsed = cliResultFromJson(packJson.stdout);
    expect(dataOf(packParsed)['rulePacks']).toEqual([
      { id: SERVER_CONFIG_PACK_ID, version: SERVER_CONFIG_PACK_VERSION },
    ]);
    expect(dataOf(packParsed)['rulesEvaluated']).toBe(53);
    expect(dataOf(packParsed)['rulesMatched']).toBe(67);
    expect(conclusions(packParsed)).toHaveLength(67);
  }, 30000);

  it('returns documented exit codes and canonical error payloads for invalid args, rules and targets', async () => {
    const dir = createTempDir();
    const nginxFile = path.join(dir, 'nginx.conf');
    writeFileSync(nginxFile, NGINX_VULNERABLE + '\n');
    const binaryPath = path.join(dir, 'bina.conf');
    writeFileSync(binaryPath, Buffer.from('\u0000PermitRootLogin yes\n', 'utf8'));
    const unsupportedPath = path.join(dir, 'mystery.conf');
    writeFileSync(unsupportedPath, 'hello world\n');
    const missingPath = path.join(dir, 'missing.conf');
    const secretPath = path.join(dir, 'secret=' + RAW_SECRETS.secretFilenameAws + '.conf');
    writeFileSync(secretPath, 'hello world\n');

    interface CliErrorCase {
      label: string;
      args: string[];
      exitCode: number;
      code: string;
      hint?: string;
      hintContains?: string;
    }
    const cases: CliErrorCase[] = [
      {
        label: 'unknown rule',
        args: [
          'run',
          SERVER_CONFIG_TOOL,
          '--target',
          nginxFile,
          '--kind',
          SERVER_CONFIG_KIND,
          '--args',
          '{"rules":"no-such-rule"}',
          '--json',
        ],
        exitCode: ERROR_EXIT_CODES.INVALID_ARGUMENT,
        code: 'INVALID_ARGUMENT',
        hintContains:
          'Available rule packs: website, frontend, electron, server-config, generic-secrets.',
      },
      {
        label: 'empty rules array',
        args: [
          'run',
          SERVER_CONFIG_TOOL,
          '--target',
          nginxFile,
          '--kind',
          SERVER_CONFIG_KIND,
          '--args',
          '{"rules":[]}',
          '--json',
        ],
        exitCode: ERROR_EXIT_CODES.INVALID_ARGUMENT,
        code: 'INVALID_ARGUMENT',
      },
      {
        label: 'maxFiles zero',
        args: [
          'run',
          SERVER_CONFIG_TOOL,
          '--target',
          nginxFile,
          '--kind',
          SERVER_CONFIG_KIND,
          '--args',
          '{"maxFiles":0}',
          '--json',
        ],
        exitCode: ERROR_EXIT_CODES.INVALID_ARGUMENT,
        code: 'INVALID_ARGUMENT',
      },
      {
        label: 'binary single file',
        args: [
          'run',
          SERVER_CONFIG_TOOL,
          '--target',
          binaryPath,
          '--kind',
          SERVER_CONFIG_KIND,
          '--json',
        ],
        exitCode: ERROR_EXIT_CODES.TARGET_REJECTED,
        code: 'TARGET_REJECTED',
        hint: BINARY_HINT,
      },
      {
        label: 'unsupported single file',
        args: [
          'run',
          SERVER_CONFIG_TOOL,
          '--target',
          unsupportedPath,
          '--kind',
          SERVER_CONFIG_KIND,
          '--json',
        ],
        exitCode: ERROR_EXIT_CODES.TARGET_REJECTED,
        code: 'TARGET_REJECTED',
        hint: SUPPORTED_FORMATS_HINT,
      },
      {
        label: 'missing target',
        args: [
          'run',
          SERVER_CONFIG_TOOL,
          '--target',
          missingPath,
          '--kind',
          SERVER_CONFIG_KIND,
          '--json',
        ],
        exitCode: ERROR_EXIT_CODES.TARGET_NOT_FOUND,
        code: 'TARGET_NOT_FOUND',
        hint: 'Check the path and try again.',
      },
      {
        label: 'directory without kind',
        args: ['run', SERVER_CONFIG_TOOL, '--target', dir, '--json'],
        exitCode: ERROR_EXIT_CODES.TARGET_NOT_A_FILE,
        code: 'TARGET_NOT_A_FILE',
        hint: 'Pass a path to a regular file.',
      },
      {
        label: 'wrong target kind',
        args: [
          'run',
          SERVER_CONFIG_TOOL,
          '--target',
          nginxFile,
          '--kind',
          'generic-file',
          '--json',
        ],
        exitCode: ERROR_EXIT_CODES.TOOL_NOT_FOUND,
        code: 'TOOL_NOT_FOUND',
        hintContains:
          'Available tools for generic-file: generic_secret_scan, generic_strings_extract.',
      },
    ];
    for (const testCase of cases) {
      const outcome = await runCli(testCase.args);
      expect(outcome.status, testCase.label + ' exit code').toBe(testCase.exitCode);
      expect(outcome.stdout, testCase.label + ' stdout').toBe('');
      const payload = expectErrorPayload(outcome.stderr);
      expect(payload.error.code, testCase.label + ' error code').toBe(testCase.code);
      expect(payload.error.hint, testCase.label + ' hint').toBeTruthy();
      if (testCase.hint !== undefined) {
        expect(payload.error.hint, testCase.label + ' hint').toBe(testCase.hint);
      }
      if (testCase.hintContains !== undefined) {
        expect(payload.error.hint, testCase.label + ' hint').toContain(testCase.hintContains);
      }
    }

    const secretOutcome = await runCli([
      'run',
      SERVER_CONFIG_TOOL,
      '--target',
      secretPath,
      '--kind',
      SERVER_CONFIG_KIND,
      '--json',
    ]);
    expect(secretOutcome.status).toBe(ERROR_EXIT_CODES.TARGET_REJECTED);
    expect(secretOutcome.stdout).toBe('');
    expectNoRawValues(secretOutcome.stderr, [RAW_SECRETS.secretFilenameAws]);
    const secretPayload = expectErrorPayload(secretOutcome.stderr);
    expect(secretPayload.error.code).toBe('TARGET_REJECTED');
    expect(secretPayload.error.hint).toBe(SUPPORTED_FORMATS_HINT);
    expect(secretOutcome.stderr).toContain('AKIA…UP');
  }, 30000);

  it('keeps Phase 1-3 CLI smoke coverage working', async () => {
    const dir = createTempDir();
    const sample = path.join(dir, 'sample.bin');
    writeFileSync(sample, 'hello flag{smoke} world\n', 'utf8');
    const generic = await runCli(['run', 'generic_strings_extract', '--target', sample, '--json']);
    expect(generic.status).toBe(0);
    expect(generic.stderr).toBe('');
    const genericResult = cliResultFromJson(generic.stdout, {
      tool: 'generic_strings_extract',
      adapter: 'generic-strings',
    });
    expect(genericResult.meta.tool).toBe('generic_strings_extract');
    expect(genericResult.findings.length).toBeGreaterThan(0);
    expect(genericResult.findings.every((finding) => finding.findingType === 'observation')).toBe(
      true,
    );

    const webDir = createTempDir();
    writeFixtureTree(webDir, {
      'site/index.html': '<html><head><title>Hello</title></head><body>hello</body></html>\n',
      'site/app.js': 'console.log("hello");\n',
    });
    const frontend = await runCli([
      'run',
      'frontend_audit',
      '--target',
      webDir,
      '--kind',
      'web-frontend',
      '--args',
      '{"rules":"frontend"}',
      '--json',
    ]);
    expect(frontend.status).toBe(0);
    expect(frontend.stderr).toBe('');
    const frontendResult = cliResultFromJson(frontend.stdout, {
      tool: 'frontend_audit',
      adapter: 'frontend',
    });
    expect(frontendResult.meta.tool).toBe('frontend_audit');
    expect(frontendResult.data?.['rulesEvaluated']).toBe(17);
    expect(frontendResult.data?.['rulePacks']).toEqual([{ id: 'frontend', version: '1.0.0' }]);

    const websiteTools = await runCli(['tools', 'website', '--json']);
    expect(websiteTools.status).toBe(0);
    const parsedWebsiteTools = expectSingleLineJson(websiteTools.stdout) as {
      tools: Array<{ tool: { name: string } }>;
    };
    expect(parsedWebsiteTools.tools.map((entry) => entry.tool.name).sort()).toEqual([
      'website_audit',
      'website_tls_audit',
    ]);
  }, 30000);
});

describe('phase 4 acceptance: MCP stdio end to end', () => {
  let client: Client;

  beforeAll(async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    client = new Client({ name: 'ward-phase4-acceptance-test', version: '0.0.0' });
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

  function expectMcpSuccess(result: CallToolResult): ToolRunResult {
    expect(result.isError).not.toBe(true);
    expect(result.content[0]?.type).toBe('text');
    const text = textContent(result);
    const parsed = deserializeResult(text);
    expect(serializeResult(parsed)).toBe(text);
    expect(result.structuredContent).toEqual(parsed);
    expectValidResult(parsed, { fixedNow: false });
    return parsed;
  }

  function expectMcpError(result: CallToolResult, expectedCode: string): ErrorPayload {
    expect(result.isError).toBe(true);
    const text = textContent(result);
    const payload = JSON.parse(text) as ErrorPayload;
    expect(text).toBe(canonicalJson(payload as unknown as JsonValue));
    expect(payload.error.code).toBe(expectedCode);
    expect(payload.error.hint).toBeTruthy();
    expect(text).not.toContain('stack');
    return payload;
  }

  it('lists all 8 tools dynamically and marks server_config_audit closed-world', async () => {
    const listed = await client.listTools();
    const names = listed.tools.map((tool) => tool.name);
    expect(names).toHaveLength(8);
    expect([...names].sort()).toEqual([
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]);
    const catalog = listTools();
    expect(catalog.map((entry) => entry.tool.name)).toEqual(names);
    const mcpTool = listed.tools.find((tool) => tool.name === SERVER_CONFIG_TOOL);
    if (mcpTool === undefined) throw new Error('Missing server_config_audit MCP tool');
    const descriptor = serverConfigAuditTool;
    expect(mcpTool.description).toContain(descriptor.description);
    expect(mcpTool.description).toContain('Returns: ' + descriptor.returns);
    expect(mcpTool.description).toContain('Limitations:');
    for (const limitation of descriptor.limitations) {
      expect(mcpTool.description).toContain('- ' + limitation);
    }
    expect(mcpTool.description).toContain('Target arguments:');
    expect(mcpTool.annotations?.readOnlyHint).toBe(true);
    expect(mcpTool.annotations?.destructiveHint).toBe(false);
    expect(mcpTool.annotations?.idempotentHint).toBe(true);
    expect(mcpTool.annotations?.openWorldHint).toBe(false);
    for (const tool of listed.tools) {
      const expectedOpenWorld = tool.name === 'website_audit' || tool.name === 'website_tls_audit';
      expect(tool.annotations?.openWorldHint, tool.name + ' openWorldHint').toBe(expectedOpenWorld);
    }
    const schema = mcpTool.inputSchema;
    expect(schema.type).toBe('object');
    expect(schema.additionalProperties).toBe(false);
    expect((schema.required ?? []) as string[]).toEqual(['target']);
    const properties = (schema.properties ?? {}) as Record<string, JsonObject>;
    expect(properties).toHaveProperty('target');
    expect(properties).toHaveProperty('kind');
    expect(properties).not.toHaveProperty('scope');
    const descriptorProperties = descriptor.inputSchema['properties'] as Record<string, JsonObject>;
    for (const [key, value] of Object.entries(descriptorProperties)) {
      expect(properties[key]).toEqual(value);
    }
  }, 15000);

  it('tools/call returns valid structured results for directory, file and rules none while masking secrets', async () => {
    const dir = writeMaskedAuditDir();
    const rawValues = [...ALL_RAW_SECRETS, ...TLS_BODY_MARKERS];
    const dirCall = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: dir, kind: SERVER_CONFIG_KIND },
    });
    const dirResult = expectMcpSuccess(dirCall);
    expect(dirResult.meta.tool).toBe(SERVER_CONFIG_TOOL);
    expect(dirResult.meta.target.kind).toBe(SERVER_CONFIG_KIND);
    const dirData = dataOf(dirResult);
    expect(dirData['rulesEvaluated']).toBe(124);
    expect(dirData['rulesMatched']).toBe(68);
    expect(dirData['rulePacks']).toHaveLength(5);
    expect(observations(dirResult)).toHaveLength(68);
    expect(conclusions(dirResult)).toHaveLength(68);
    assertObservationConventions(dirResult);
    assertRuleConclusions(dirResult, { requireAllRules: true });
    const dirText = textContent(dirCall);
    expect(dirText).toBe(serializeResult(dirResult));
    expectNoRawValues(dirText, rawValues);
    expectNoRawValues(JSON.stringify(dirCall.structuredContent), rawValues);
    expectNoRawValues(serializeResult(dirResult), rawValues);
    expect(dirText).toContain(maskSecret(RAW_SECRETS.systemdEnv));
    expect(dirText).toContain('API_TOKEN');
    expect(dirText).toContain('stringData keys: password, username');
    expect(dirText).toContain('api_key=AKIA…UP.crt');
    expect(dirText).not.toContain(RAW_SECRETS.trapGit);
    expect(dirText).not.toContain(RAW_SECRETS.trapNodeModules);
    expect(dirText).not.toContain('.git/');
    expect(dirText).not.toContain('node_modules/');

    const fileDir = createTempDir();
    const nginxContent = NGINX_VULNERABLE + '\n';
    const file = path.join(fileDir, 'nginx.conf');
    writeFileSync(file, nginxContent);
    const fileCall = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: file, kind: SERVER_CONFIG_KIND },
    });
    const fileResult = expectMcpSuccess(fileCall);
    expect(fileResult.meta.target.kind).toBe(SERVER_CONFIG_KIND);
    expect(fileResult.meta.target.sizeBytes).toBe(Buffer.byteLength(nginxContent));
    expect(fileResult.meta.target.sha256).toBe(
      createHash('sha256').update(nginxContent).digest('hex'),
    );
    const fileData = dataOf(fileResult);
    expect(fileData['filesScanned']).toBe(1);
    expect(fileData['filesSkipped']).toBe(0);
    expect(fileData['filesByFormat']).toEqual({
      nginx: 1,
      sshd: 0,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(Number(requireRecord(fileData['observations'], 'observations')['nginx'])).toBe(10);
    expect(conclusions(fileResult).length).toBeGreaterThan(0);
    expectNoRawValues(textContent(fileCall), rawValues);

    const noneCall = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: dir, kind: SERVER_CONFIG_KIND, rules: 'none' },
    });
    const noneResult = expectMcpSuccess(noneCall);
    const noneData = dataOf(noneResult);
    expect(noneData['rulesEvaluated']).toBe(0);
    expect(noneData['rulesMatched']).toBe(0);
    expect(noneData['rulePacks']).toEqual([]);
    expect(conclusions(noneResult)).toHaveLength(0);
    expect(observations(noneResult)).toHaveLength(68);

    const packCall = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: dir, kind: SERVER_CONFIG_KIND, rules: SERVER_CONFIG_PACK_ID },
    });
    const packResult = expectMcpSuccess(packCall);
    expect(dataOf(packResult)['rulePacks']).toEqual([
      { id: SERVER_CONFIG_PACK_ID, version: SERVER_CONFIG_PACK_VERSION },
    ]);
    expect(dataOf(packResult)['rulesEvaluated']).toBe(53);
    expect(dataOf(packResult)['rulesMatched']).toBe(68);
    expect(conclusions(packResult)).toHaveLength(68);
  }, 30000);

  it('tools/call returns canonical error payloads and treats malformed YAML as a result', async () => {
    const dir = createTempDir();
    const nginxFile = path.join(dir, 'nginx.conf');
    writeFileSync(nginxFile, NGINX_VULNERABLE + '\n');

    const unknownRules = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: nginxFile, kind: SERVER_CONFIG_KIND, rules: 'no-such-rule' },
    });
    const unknownPayload = expectMcpError(unknownRules, 'INVALID_ARGUMENT');
    expect(unknownPayload.error.hint).toContain(
      'Available rule packs: website, frontend, electron, server-config, generic-secrets.',
    );
    expect(unknownPayload.error.details?.['availablePacks']).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
    ]);
    const availableRules = unknownPayload.error.details?.['availableRules'];
    expect(Array.isArray(availableRules)).toBe(true);
    if (Array.isArray(availableRules)) {
      expect(availableRules).toHaveLength(124);
    }

    const badArgs = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: nginxFile, kind: SERVER_CONFIG_KIND, rules: [] },
    });
    expectMcpError(badArgs, 'INVALID_ARGUMENT');

    const badMaxFiles = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: nginxFile, kind: SERVER_CONFIG_KIND, maxFiles: 0 },
    });
    expectMcpError(badMaxFiles, 'INVALID_ARGUMENT');

    const missingTarget = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: {
        target: path.join(createTempDir(), 'missing.conf'),
        kind: SERVER_CONFIG_KIND,
      },
    });
    expectMcpError(missingTarget, 'TARGET_NOT_FOUND');

    const unsupportedPath = path.join(createTempDir(), 'mystery.conf');
    writeFileSync(unsupportedPath, 'hello world\n');
    const unsupported = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: unsupportedPath, kind: SERVER_CONFIG_KIND },
    });
    const unsupportedPayload = expectMcpError(unsupported, 'TARGET_REJECTED');
    expect(unsupportedPayload.error.hint).toBe(SUPPORTED_FORMATS_HINT);

    const binaryPath = path.join(createTempDir(), 'bina.conf');
    writeFileSync(binaryPath, Buffer.from('\u0000PermitRootLogin yes\n', 'utf8'));
    const binary = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: binaryPath, kind: SERVER_CONFIG_KIND },
    });
    const binaryPayload = expectMcpError(binary, 'TARGET_REJECTED');
    expect(binaryPayload.error.hint).toBe(BINARY_HINT);

    const dirWithoutKind = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: dir },
    });
    expectMcpError(dirWithoutKind, 'TARGET_NOT_A_FILE');

    const wrongKind = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: nginxFile, kind: 'generic-file' },
    });
    const wrongKindPayload = expectMcpError(wrongKind, 'TOOL_NOT_FOUND');
    expect(wrongKindPayload.error.hint).toContain(
      'Available tools for generic-file: generic_secret_scan, generic_strings_extract.',
    );

    const malformedDir = createTempDir();
    const planted = 'Pl4ntedMalformedS3cret!';
    writeFixtureTree(malformedDir, {
      'docker-compose.yml':
        'services:\n  app:\n    environment:\n      API_TOKEN: "' + planted + '"\n    ports: [80\n',
    });
    const malformedCall = await client.callTool({
      name: SERVER_CONFIG_TOOL,
      arguments: { target: malformedDir, kind: SERVER_CONFIG_KIND },
    });
    const malformedResult = expectMcpSuccess(malformedCall);
    expect(dataOf(malformedResult)['parseErrors']).toBe(1);
    expect(malformedResult.limitations.join('\n')).toContain(
      'Failed to parse YAML in docker-compose.yml:',
    );
    expectNoRawValues(textContent(malformedCall), [planted]);
    expectNoRawValues(serializeResult(malformedResult), [planted]);
  }, 30000);
});

describe('phase 4 acceptance: observation cap, read-only and determinism', () => {
  it('caps observations at 2000, marks truncated with the documented limitation and still counts later files', async () => {
    expect(MAX_SERVER_CONFIG_OBSERVATIONS).toBe(2000);
    const dir = createTempDir();
    const singleObservationNginx = [
      'http {',
      '  server {',
      '    listen 80;',
      '    add_header X-Content-Type-Options nosniff;',
      '    add_header X-Frame-Options DENY;',
      '    add_header Referrer-Policy no-referrer;',
      '    add_header Content-Security-Policy "default-src \'self\'";',
      '    server_tokens on;',
      '  }',
      '}',
      '',
    ].join('\n');
    const sshdContent = 'PermitRootLogin yes\n'.repeat(2105);
    writeFixtureTree(dir, {
      'a-nginx.conf': singleObservationNginx,
      sshd_config: sshdContent,
      'z-nginx.conf': singleObservationNginx,
    });
    const result = await runServerConfig(dir, { rules: 'none' });
    expectValidResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(3);
    expect(data['filesSkipped']).toBe(0);
    expect(data['bytesRead']).toBe(
      Buffer.byteLength(singleObservationNginx) * 2 + Buffer.byteLength(sshdContent),
    );
    expect(data['truncated']).toBe(true);
    expect(data['parseErrors']).toBe(0);
    expect(data['filesByFormat']).toEqual({
      nginx: 2,
      sshd: 1,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    expect(data['observations']).toEqual({
      nginx: 1,
      sshd: 1999,
      systemd: 0,
      dockerfile: 0,
      compose: 0,
      kubernetes: 0,
      tls: 0,
    });
    const obs = observations(result);
    expect(obs).toHaveLength(2000);
    expect(result.findings).toHaveLength(2000);
    expect(conclusions(result)).toHaveLength(0);
    expect(obs[0]?.id).toBe('server_config_audit:obs:nginx-1');
    expect(obs[1]?.id).toBe('server_config_audit:obs:sshd-1');
    expect(obs[1999]?.id).toBe('server_config_audit:obs:sshd-1999');
    expect(
      obs.filter((observation) => findingData(observation)['file'] === 'z-nginx.conf'),
    ).toEqual([]);
    expect(result.limitations.filter((line) => line === OBSERVATION_CAP_LIMITATION)).toHaveLength(
      1,
    );
    expect(result.summary).toContain('truncated');
    expect(data['rulesEvaluated']).toBe(0);
    expect(data['rulePacks']).toEqual([]);
  }, 30000);

  it('leaves the target untouched, stays deterministic and keeps schemaVersion 1', async () => {
    const dir = createTempDir();
    writeFixtureTree(dir, vulnerableFixtureFiles());
    const before = snapshotTree(dir);
    const first = await runServerConfig(dir);
    const second = await runServerConfig(dir);
    const after = snapshotTree(dir);
    expect(after).toEqual(before);
    expectValidResult(first);
    expectValidResult(second);
    expect(serializeResult(normalizedDuration(first))).toBe(
      serializeResult(normalizedDuration(second)),
    );
    expect(first.findings).toEqual(second.findings);
    expect(first.meta.timestamp).toBe(FIXED_NOW);
    expect(second.meta.timestamp).toBe(FIXED_NOW);
    expect(first.schemaVersion).toBe(1);
    expect(first.meta.target.kind).toBe(SERVER_CONFIG_KIND);
    expect(first.meta.target.adapter).toBe(SERVER_CONFIG_ADAPTER_ID);
    for (const finding of first.findings) {
      for (const evidence of finding.evidence) {
        expect(evidence.kind).toBe('location');
      }
    }
    const schema = JSON.parse(
      readFileSync(new URL('../schema/ward-result.schema.json', import.meta.url), 'utf8'),
    ) as JsonValue;
    const schemaProps = requireRecord(
      requireRecord(schema, 'schema').properties,
      'schema.properties',
    );
    expect(requireRecord(schemaProps['schemaVersion'], 'schemaVersion')['const']).toBe(1);
    const enums: string[][] = [];
    collectEnums(schema, enums);
    const evidenceEnum = enums.find(
      (values) => values.includes('http') && values.includes('location') && values.includes('tls'),
    );
    expect(evidenceEnum).toBeDefined();
    expect([...(evidenceEnum ?? [])].sort()).toEqual([
      'address',
      'file',
      'http',
      'json',
      'location',
      'string',
      'tls',
    ]);
  }, 20000);
});
