import { spawn } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import Ajv2020 from 'ajv/dist/2020.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { checkSchemaCompiles } from '../src/core/args.js';
import { WardError, toErrorPayload } from '../src/core/errors.js';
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
  createBuiltinRegistry,
  deserializeResult,
  getDefaultRegistry,
  listTargets,
  listTools,
  runTool,
  serializeResult,
  validateToolRunResult,
} from '../src/index.js';
import {
  ASAR_INVALID_HINT,
  DEFAULT_MAX_ASAR_ENTRIES,
  DEFAULT_MAX_ASAR_ENTRY_BYTES,
} from '../src/adapters/electron/audit.js';
import { electronAdapter, electronAuditTool } from '../src/adapters/electron/index.js';
import {
  frontendAdapter,
  frontendAuditTool,
  frontendSecretScanTool,
} from '../src/adapters/frontend/index.js';
import { genericStringsAdapter } from '../src/adapters/generic-strings/index.js';
import { websiteAdapter } from '../src/adapters/website/index.js';
import {
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  DEFAULT_MAX_TOTAL_BYTES,
} from '../src/adapters/shared/directory.js';
import { maskSecret } from '../src/adapters/shared/secrets.js';
import { FACT_KINDS } from '../src/rules/facts.js';
import { builtinRulePacks, getBuiltinRulePacks } from '../src/rules/index.js';
import { BUILTIN_RULE_COUNT, BUILTIN_RULE_IDS } from './fixtures/builtin-rules.js';
import { MALFORMED_ASAR, MALFORMED_ASAR_HEADER_KINDS, buildAsar } from './fixtures/asar.js';
import {
  CLEAN_FILES,
  FIXTURE_PEM_END,
  FIXTURE_PEM_HEADER,
  FIXTURE_SECRETS,
  GIT_HOOK_EVIL_FILES,
  NODE_MODULES_EVIL_FILES,
  RAW_FIXTURE_SECRETS,
  VULNERABLE_FILES,
  cleanAsarEntries,
  cleanupFixtureDirs,
  createAsarFixture,
  createFixtureDir,
  vulnerableAsarEntries,
} from './electron-fixtures.js';
import {
  ALL_RAW_SECRETS,
  RAW_SECRETS,
  cleanFrontendFiles,
  cleanupTempDirs,
  createSymlink,
  createTempDir,
  vulnerableFrontendFiles,
  writeFixtureTree,
} from './frontend-fixtures.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));
const distMcp = fileURLToPath(new URL('../dist/mcp/server.js', import.meta.url));
const SCHEMA = JSON.parse(
  readFileSync(new URL('../schema/ward-result.schema.json', import.meta.url), 'utf8'),
) as object;
const ajv = new Ajv2020({ allErrors: true, strict: true });
const validateSchema = ajv.compile(SCHEMA);

const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
const VERIFICATION_STATUSES = new Set(['unverified', 'verified', 'refuted']);
const CWE_PATTERN = /^CWE-[1-9][0-9]*$/;
const PHASE3_EVIDENCE_KINDS = new Set(['file', 'string', 'json', 'location']);
const OBSERVATION_ID_PATTERNS: Record<string, RegExp> = {
  frontend_audit:
    /^frontend_audit:obs:(?:(?:secret|sourcemap|env|debug|pattern|sri|csp)-\d+|dependencies)$/,
  frontend_secret_scan: /^frontend_secret_scan:obs:secret-\d+$/,
  electron_audit:
    /^electron_audit:obs:(?:(?:web-preferences|csp|context-bridge|navigation|open-external|cert-validation|auto-update|secret)-\d+|package)$/,
};

const EXPECTED_FRONTEND_RULE_IDS = [
  'frontend.secret.private-key',
  'frontend.secret.cloud-key',
  'frontend.secret.token',
  'frontend.secret.generic-assignment',
  'frontend.sourcemap.exposed',
  'frontend.sourcemap.sources-content',
  'frontend.env.committed',
  'frontend.debug.config',
  'frontend.dependency.unpinned',
  'frontend.pattern.postmessage-wildcard',
  'frontend.pattern.eval',
  'frontend.pattern.innerhtml',
  'frontend.pattern.target-blank',
  'frontend.pattern.token-storage',
  'frontend.sri.missing',
  'frontend.csp.missing-meta',
  'frontend.csp.weak-meta',
];

const EXPECTED_ELECTRON_RULE_IDS = [
  'electron.web-preferences.node-integration',
  'electron.web-preferences.context-isolation-disabled',
  'electron.web-preferences.sandbox-disabled',
  'electron.web-preferences.web-security-disabled',
  'electron.web-preferences.allow-running-insecure-content',
  'electron.web-preferences.remote-module',
  'electron.csp.missing-meta',
  'electron.csp.weak-meta',
  'electron.context-bridge.exposes-ipc-renderer',
  'electron.context-bridge.generic-ipc-passthrough',
  'electron.context-bridge.dangerous-modules',
  'electron.navigation.missing-will-navigate',
  'electron.navigation.missing-window-open-handler',
  'electron.navigation.missing-permission-handler',
  'electron.navigation.insecure-http-load',
  'electron.open-external.dynamic-url',
  'electron.open-external.insecure-http',
  'electron.cert.validation-disabled',
  'electron.auto-update.insecure-http-feed',
  'electron.auto-update.downgrade-allowed',
  'electron.auto-update.missing-signature-verification',
  'electron.secret.private-key',
  'electron.secret.cloud-key',
  'electron.secret.token',
  'electron.secret.generic-assignment',
];

afterEach(() => {
  cleanupTempDirs();
  cleanupFixtureDirs();
});

function expectSchemaValid(value: unknown): void {
  const ok = validateSchema(value);
  if (!ok) {
    throw new Error('Schema rejected value: ' + JSON.stringify(validateSchema.errors));
  }
  expect(ok).toBe(true);
}

function runPhase3(
  tool: string,
  target: string,
  kind: string | undefined,
  args?: JsonObject,
): Promise<ToolRunResult> {
  return runTool(
    {
      tool,
      target,
      ...(kind === undefined ? {} : { kind }),
      ...(args === undefined ? {} : { args }),
    },
    { now: () => FIXED_NOW, version: WARD_VERSION },
  );
}

function expectValidResult(result: ToolRunResult, options: { fixedNow?: boolean } = {}): void {
  expect(validateToolRunResult(result)).toEqual(result);
  const serialized = serializeResult(result);
  const parsedJson = JSON.parse(serialized) as unknown;
  expectSchemaValid(parsedJson);
  expect(parsedJson).toEqual(result);
  expect(deserializeResult(serialized)).toEqual(result);
  expect(serializeResult(result)).toBe(serialized);
  expect(result.schemaVersion).toBe(1);
  if (options.fixedNow === false) {
    expect(result.meta.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(Number.isNaN(Date.parse(result.meta.timestamp))).toBe(false);
  } else {
    expect(result.meta.timestamp).toBe(FIXED_NOW);
  }
  expect(result.limitations.length).toBeGreaterThan(0);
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

function observationById(result: ToolRunResult, id: string): Finding {
  const finding = result.findings.find((candidate) => candidate.id === id);
  if (finding === undefined) throw new Error('Missing finding ' + id);
  return finding;
}

function conclusionRuleIds(result: ToolRunResult): string[] {
  return conclusions(result)
    .map((finding) => finding.rule?.id)
    .filter((id): id is string => typeof id === 'string');
}

function lineColumnAt(content: string, index: number): { line: number; column: number } {
  let line = 1;
  let column = 1;
  for (let i = 0; i < index; i += 1) {
    if (content.charCodeAt(i) === 10) {
      line += 1;
      column = 1;
    } else {
      column += 1;
    }
  }
  return { line, column };
}

function expectNoRawSecrets(result: ToolRunResult, rawSecrets: readonly string[]): void {
  const serialized = serializeResult(result);
  for (const raw of rawSecrets) {
    expect(raw.length).toBeGreaterThan(0);
    expect(serialized).not.toContain(raw);
  }
}

function expectDirectoryMeta(
  result: ToolRunResult,
  targetDir: string,
  kind: string,
  adapter: string,
): void {
  expect(result.meta.target).toEqual({
    path: path.resolve(targetDir),
    kind,
    adapter,
  });
  expect(result.meta.adapter).toBe(adapter);
  expect(result.meta.target.sizeBytes).toBeUndefined();
  expect(result.meta.target.sha256).toBeUndefined();
}

function expectFileMeta(
  result: ToolRunResult,
  targetPath: string,
  kind: string,
  adapter: string,
): void {
  expect(result.meta.target.path).toBe(path.resolve(targetPath));
  expect(result.meta.target.kind).toBe(kind);
  expect(result.meta.target.adapter).toBe(adapter);
  expect(result.meta.adapter).toBe(adapter);
  expect(typeof result.meta.target.sizeBytes).toBe('number');
  expect(result.meta.target.sizeBytes).toBeGreaterThanOrEqual(0);
  expect(result.meta.target.sha256).toMatch(/^[0-9a-f]{64}$/);
}

function assertObservationIdConventions(result: ToolRunResult, toolName: string): void {
  const pattern = OBSERVATION_ID_PATTERNS[toolName];
  if (pattern === undefined) throw new Error('Missing id pattern for ' + toolName);
  const ids = result.findings.map((finding) => finding.id);
  expect(new Set(ids).size).toBe(ids.length);
  for (const finding of observations(result)) {
    expect(finding.id, toolName).toMatch(pattern);
    expect(finding.findingType).toBe('observation');
    expect(finding.rule).toBeUndefined();
  }
  const conclusionIdPattern = new RegExp(
    '^' + toolName + ':rule:[a-z0-9]+(?:[.-][a-z0-9]+)+(?::[0-9]+)?$',
  );
  for (const finding of conclusions(result)) {
    expect(finding.id).toMatch(conclusionIdPattern);
  }
}

function assertObservationOrder(result: ToolRunResult): void {
  let seenConclusion = false;
  for (const finding of result.findings) {
    if (finding.findingType === 'conclusion') seenConclusion = true;
    else expect(seenConclusion).toBe(false);
  }
}

function assertRuleConclusions(
  result: ToolRunResult,
  toolName: string,
  packId: string,
): { findings: Finding[]; uniqueRuleIds: string[] } {
  const pack = getBuiltinRulePacks().find((candidate) => candidate.id === packId);
  if (pack === undefined) throw new Error('Missing pack ' + packId);
  const rulesById = new Map(pack.rules.map((rule) => [rule.id, rule] as const));
  const observationByIdMap = new Map(
    observations(result).map((finding) => [finding.id, finding] as const),
  );
  const findings = conclusions(result);
  for (const conclusion of findings) {
    expect(conclusion.findingType).toBe('conclusion');
    expect(conclusion.id.startsWith(toolName + ':rule:')).toBe(true);
    expect(conclusion.rule).toBeDefined();
    const ruleRef = conclusion.rule!;
    expect(ruleRef.pack).toBe(packId);
    expect(ruleRef.version).toBe('1.0.0');
    const rule = rulesById.get(ruleRef.id);
    expect(rule, ruleRef.id).toBeDefined();
    if (rule === undefined) continue;
    expect(conclusion.kind).toBe(rule.kind);
    expect(conclusion.title.length).toBeGreaterThan(0);
    expect(conclusion.summary?.length ?? 0).toBeGreaterThan(0);
    expect(conclusion.severity).toBe(rule.severity);
    expect(SEVERITIES.has(conclusion.severity ?? '')).toBe(true);
    expect(conclusion.cwe).toEqual(rule.cwe);
    expect(conclusion.cwe?.length ?? 0).toBeGreaterThan(0);
    for (const cwe of conclusion.cwe ?? []) expect(cwe).toMatch(CWE_PATTERN);
    expect(conclusion.confidence).toBe(rule.confidence);
    expect(conclusion.confidence).toBeGreaterThanOrEqual(0);
    expect(conclusion.confidence).toBeLessThanOrEqual(1);
    expect(conclusion.verification).toEqual(rule.verification);
    expect(VERIFICATION_STATUSES.has(conclusion.verification?.status ?? '')).toBe(true);
    expect((conclusion.verification?.method ?? '').trim().length).toBeGreaterThan(0);
    expect(conclusion.tags).toEqual(rule.tags);
    expect(conclusion.remediation).toEqual(rule.remediation);
    const remediation = conclusion.remediation!;
    expect(remediation.summary.trim().length).toBeGreaterThan(0);
    expect(remediation.steps?.length ?? 0).toBeGreaterThan(0);
    for (const step of remediation.steps ?? []) expect(step.trim().length).toBeGreaterThan(0);
    expect(remediation.links?.length ?? 0).toBeGreaterThan(0);
    for (const link of remediation.links ?? []) {
      expect(link.startsWith('https://')).toBe(true);
      expect(new URL(link).protocol).toBe('https:');
    }
    expect(conclusion.limitations.length).toBeGreaterThan(0);

    expect(conclusion.references?.length ?? 0).toBeGreaterThan(0);
    const referenceEvidence: Evidence[] = [];
    for (const reference of conclusion.references ?? []) {
      const backing = observationByIdMap.get(reference);
      expect(backing, reference).toBeDefined();
      expect(backing?.findingType).toBe('observation');
      if (backing !== undefined) referenceEvidence.push(...backing.evidence);
    }
    expect(conclusion.evidence.length).toBeGreaterThan(0);
    for (const evidence of conclusion.evidence) {
      expect(PHASE3_EVIDENCE_KINDS.has(evidence.kind)).toBe(true);
      expect(evidence.source.trim().length).toBeGreaterThan(0);
      expect(path.isAbsolute(evidence.source)).toBe(false);
      expect(evidence.source.includes('\\')).toBe(false);
      expect(referenceEvidence).toContainEqual(evidence);
      if (evidence.kind === 'location' || evidence.kind === 'json') {
        expect(Number.isInteger(evidence.location?.line)).toBe(true);
        expect(Number.isInteger(evidence.location?.column)).toBe(true);
        expect(evidence.location?.line).toBeGreaterThanOrEqual(1);
        expect(evidence.location?.column).toBeGreaterThanOrEqual(1);
        if (evidence.snippet !== undefined) {
          expect(evidence.snippet.length).toBeLessThanOrEqual(200);
        }
      }
    }
  }
  const uniqueRuleIds = Array.from(
    new Set(
      findings.map((finding) => finding.rule?.id).filter((id): id is string => id !== undefined),
    ),
  ).sort();
  return { findings, uniqueRuleIds };
}

function assertBoundedEvidence(result: ToolRunResult): void {
  for (const finding of result.findings) {
    for (const evidence of finding.evidence) {
      if (evidence.snippet !== undefined) expect(evidence.snippet.length).toBeLessThanOrEqual(200);
      if (evidence.kind === 'location' || evidence.kind === 'json') {
        expect(evidence.location?.line).toBeGreaterThanOrEqual(1);
        expect(evidence.location?.column).toBeGreaterThanOrEqual(1);
      }
    }
  }
}

function writeVulnerableFrontendRoot(): string {
  const root = createTempDir();
  writeFixtureTree(root, vulnerableFrontendFiles());
  return root;
}

function writeCleanFrontendRoot(): string {
  const root = createTempDir();
  writeFixtureTree(root, cleanFrontendFiles());
  return root;
}

describe('phase 3 acceptance: builtin registration and catalog', () => {
  it('registers frontend and electron adapters and the expected pack metadata', () => {
    expect(builtinRulePacks.map((pack) => pack.id)).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
      'go-binary',
    ]);
    expect(getBuiltinRulePacks()).toBe(builtinRulePacks);
    expect(builtinRulePacks.map((pack) => pack.version)).toEqual([
      '1.1.0',
      '1.0.0',
      '1.0.0',
      '1.0.0',
      '1.0.0',
      '1.0.0',
    ]);
    expect(builtinRulePacks.map((pack) => pack.title)).toEqual([
      'Website security baseline',
      'Web frontend security baseline',
      'Electron security baseline',
      'Server configuration security baseline',
      'Generic file secret scan baseline',
      'Go binary build metadata baseline',
    ]);
    expect(Object.values(FACT_KINDS)).toHaveLength(32);
    expect(Object.values(FACT_KINDS)).toContain(FACT_KINDS.FRONTEND_SECRET);
    expect(Object.values(FACT_KINDS)).toContain(FACT_KINDS.ELECTRON_SECRET);
    expect(Object.values(FACT_KINDS)).toContain(FACT_KINDS.SERVER_CONFIG_TLS);

    expect(frontendAdapter.id).toBe('frontend');
    expect(frontendAdapter.name).toBe('Web frontend audit');
    expect(frontendAdapter.detect?.({ path: '/x/app.js', raw: '/x/app.js' })).toBe(0);
    expect(frontendAdapter.targetKinds.map((kind) => [kind.id, kind.source])).toEqual([
      ['web-frontend', 'directory'],
      ['javascript-bundle', 'file'],
    ]);
    expect(frontendAdapter.tools.map((tool) => tool.name)).toEqual([
      'frontend_audit',
      'frontend_secret_scan',
    ]);
    expect(electronAdapter.id).toBe('electron');
    expect(electronAdapter.name).toBe('Electron app audit');
    expect(electronAdapter.detect?.({ path: '/x/app.asar', raw: '/x/app.asar' })).toBe(0);
    expect(electronAdapter.targetKinds.map((kind) => [kind.id, kind.source])).toEqual([
      ['electron-app', 'directory'],
      ['asar-archive', 'file'],
    ]);
    expect(electronAdapter.tools.map((tool) => tool.name)).toEqual(['electron_audit']);
    expect(genericStringsAdapter.targetKinds.map((kind) => kind.id)).toEqual(['generic-file']);
    expect(websiteAdapter.targetKinds.map((kind) => kind.id)).toEqual(['website']);

    const registry = createBuiltinRegistry();
    const expectedTools = [
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'go_binary_audit',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ];
    expect(listTools(registry).map((entry) => entry.tool.name)).toEqual(expectedTools);
    expect(listTools(getDefaultRegistry()).map((entry) => entry.tool.name)).toEqual(expectedTools);
    expect(
      registry
        .listTools()
        .map((record) => record.tool.name)
        .sort(),
    ).toEqual(expectedTools);
    expect(listTools(registry, 'frontend').map((entry) => entry.tool.name)).toEqual([
      'frontend_audit',
      'frontend_secret_scan',
    ]);
    expect(listTools(registry, 'web-frontend').map((entry) => entry.tool.name)).toEqual([
      'frontend_audit',
      'frontend_secret_scan',
    ]);
    expect(listTools(registry, 'javascript-bundle').map((entry) => entry.tool.name)).toEqual([
      'frontend_audit',
      'frontend_secret_scan',
    ]);
    expect(listTools(registry, 'electron').map((entry) => entry.tool.name)).toEqual([
      'electron_audit',
    ]);
    expect(listTools(registry, 'electron-app').map((entry) => entry.tool.name)).toEqual([
      'electron_audit',
    ]);
    expect(listTools(registry, 'asar-archive').map((entry) => entry.tool.name)).toEqual([
      'electron_audit',
    ]);
    expect(listTools(registry, 'generic-strings').map((entry) => entry.tool.name)).toEqual([
      'generic_secret_scan',
      'generic_strings_extract',
    ]);
    expect(listTools(registry, 'generic-file').map((entry) => entry.tool.name)).toEqual([
      'generic_secret_scan',
      'generic_strings_extract',
    ]);
    expect(listTools(registry, 'website').map((entry) => entry.tool.name)).toEqual([
      'website_audit',
      'website_tls_audit',
    ]);

    const targets = listTargets(registry);
    expect(targets.map((entry) => entry.kind.id)).toEqual([
      'asar-archive',
      'electron-app',
      'generic-file',
      'go-binary',
      'javascript-bundle',
      'server-config',
      'web-frontend',
      'website',
    ]);
    const targetById = new Map(targets.map((entry) => [entry.kind.id, entry] as const));
    expect(targetById.get('web-frontend')).toMatchObject({
      adapterId: 'frontend',
      tools: ['frontend_audit', 'frontend_secret_scan'],
      kind: { source: 'directory' },
    });
    expect(targetById.get('javascript-bundle')).toMatchObject({
      adapterId: 'frontend',
      tools: ['frontend_audit', 'frontend_secret_scan'],
      kind: { source: 'file' },
    });
    expect(targetById.get('electron-app')).toMatchObject({
      adapterId: 'electron',
      tools: ['electron_audit'],
      kind: { source: 'directory' },
    });
    expect(targetById.get('asar-archive')).toMatchObject({
      adapterId: 'electron',
      tools: ['electron_audit'],
      kind: { source: 'file' },
    });
    expect(targetById.get('website')?.kind.source).toBe('url');
    expect(targetById.get('generic-file')?.kind.source ?? 'file').toBe('file');
    expect(targetById.get('generic-file')?.tools).toEqual([
      'generic_secret_scan',
      'generic_strings_extract',
    ]);

    const catalog = listTools(registry);
    const frontendAuditEntry = catalog.find((entry) => entry.tool.name === 'frontend_audit');
    expect(frontendAuditEntry?.adapterId).toBe('frontend');
    expect(frontendAuditEntry?.targetKinds.map((kind) => kind.id)).toEqual([
      'web-frontend',
      'javascript-bundle',
    ]);
    const electronEntry = catalog.find((entry) => entry.tool.name === 'electron_audit');
    expect(electronEntry?.adapterId).toBe('electron');
    expect(electronEntry?.targetKinds.map((kind) => kind.id)).toEqual([
      'electron-app',
      'asar-archive',
    ]);
  });
});

describe('phase 3 acceptance: frontend clean fixtures', () => {
  it('frontend_audit on the clean fixture yields zero rule conclusions under default rules', async () => {
    const root = writeCleanFrontendRoot();
    const result = await runPhase3('frontend_audit', root, 'web-frontend');
    expectValidResult(result);
    expectDirectoryMeta(result, root, 'web-frontend', 'frontend');
    expect(result.meta.tool).toBe('frontend_audit');

    expect(result.data).toMatchObject({
      targetKind: 'web-frontend',
      filesScanned: 5,
      filesSkipped: 0,
      truncated: false,
      observations: {
        secrets: 0,
        sourceMaps: 0,
        envFiles: 0,
        debugConfigs: 0,
        dependencies: 4,
        patterns: 0,
        sri: 0,
        csp: 1,
      },
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 0,
    });
    expect(Number(result.data?.['bytesRead'])).toBeGreaterThan(0);
    expect(conclusions(result)).toHaveLength(0);
    expect(result.findings.map((finding) => finding.id).sort()).toEqual([
      'frontend_audit:obs:csp-1',
      'frontend_audit:obs:dependencies',
    ]);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    assertObservationIdConventions(result, 'frontend_audit');
    assertBoundedEvidence(result);
    expect(result.limitations).toEqual(frontendAuditTool.limitations);
    expect(result.summary).toContain('Scanned 5 file(s)');
    expect(result.summary).toContain('0 conclusion(s)');
    expectNoRawSecrets(result, ALL_RAW_SECRETS);
  });

  it('frontend_secret_scan on the clean fixture finds no secrets and no conclusions', async () => {
    const root = writeCleanFrontendRoot();
    const result = await runPhase3('frontend_secret_scan', root, 'web-frontend');
    expectValidResult(result);
    expectDirectoryMeta(result, root, 'web-frontend', 'frontend');
    expect(result.data).toEqual({
      targetKind: 'web-frontend',
      filesScanned: 5,
      filesSkipped: 0,
      bytesRead: Number(result.data?.['bytesRead']),
      truncated: false,
      secretsFound: 0,
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 0,
    });
    expect(Number(result.data?.['bytesRead'])).toBeGreaterThan(0);
    expect(result.findings).toEqual([]);
    expect(result.summary).toContain('0 potential secret(s) found');
    expect(result.summary).toContain('0 conclusion(s)');
  });
});

describe('phase 3 acceptance: frontend vulnerable fixtures', () => {
  it('frontend_audit emits every frontend fact category and all 17 frontend rules with evidence', async () => {
    const root = writeVulnerableFrontendRoot();
    const result = await runPhase3('frontend_audit', root, 'web-frontend');
    expectValidResult(result);
    expectDirectoryMeta(result, root, 'web-frontend', 'frontend');
    expect(result.meta.tool).toBe('frontend_audit');

    expect(result.data).toMatchObject({
      targetKind: 'web-frontend',
      filesScanned: 12,
      filesSkipped: 0,
      truncated: false,
      observations: {
        secrets: 12,
        sourceMaps: 2,
        envFiles: 1,
        debugConfigs: 4,
        dependencies: 7,
        patterns: 6,
        sri: 3,
        csp: 2,
      },
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 35,
    });
    expect(Number(result.data?.['bytesRead'])).toBeGreaterThan(0);
    expect(result.summary).toContain('Scanned 12 file(s)');
    expect(result.summary).toContain('35 conclusion(s)');
    expectNoRawSecrets(result, ALL_RAW_SECRETS);
    assertObservationIdConventions(result, 'frontend_audit');
    assertObservationOrder(result);
    assertBoundedEvidence(result);

    const observationFindings = observations(result);
    const conclusionFindings = conclusions(result);
    expect(observationFindings).toHaveLength(31);
    expect(conclusionFindings).toHaveLength(35);
    const checked = assertRuleConclusions(result, 'frontend_audit', 'frontend');
    expect(checked.findings).toHaveLength(35);
    expect(checked.uniqueRuleIds.sort()).toEqual([...EXPECTED_FRONTEND_RULE_IDS].sort());

    const env = observationById(result, 'frontend_audit:obs:env-1');
    expect(env.kind).toBe('frontend.env-file');
    expect(env.data).toMatchObject({
      file: '.env',
      keyNames: ['API_KEY', 'DB_PASSWORD', 'EMPTY_LINE', 'JWT_SECRET'],
      keyCount: 4,
    });
    expect(env.evidence[0]?.kind).toBe('location');
    expect(env.evidence[0]?.source).toBe('.env');

    const mapFromDirective = observationById(result, 'frontend_audit:obs:sourcemap-1');
    expect(mapFromDirective.data).toMatchObject({
      file: 'dist/app.js',
      mappingUrl: 'app.js.map',
      mapFile: 'dist/app.js.map',
      mapIsPresent: true,
      mapHasSourcesContent: true,
      mapSourcesCount: 2,
      mapParseError: null,
    });
    expect(mapFromDirective.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'dist/app.js',
    });

    const bareMap = observationById(result, 'frontend_audit:obs:sourcemap-2');
    expect(bareMap.data).toMatchObject({
      file: 'public/orphan.js.map',
      mappingUrl: null,
      mapFile: 'public/orphan.js.map',
      mapIsPresent: true,
      mapHasSourcesContent: true,
      mapSourcesCount: 1,
      mapParseError: null,
    });

    const mapSecrets = observationFindings.filter(
      (finding) => finding.data?.['file'] === 'dist/app.js.map \u2192 src/config.ts',
    );
    expect(mapSecrets).toHaveLength(1);
    expect(mapSecrets[0]?.data).toMatchObject({
      patternId: 'generic-assignment',
      category: 'generic',
      keyName: 'password',
      maskedValue: maskSecret(RAW_SECRETS.mapSource),
      line: 1,
    });
    expect((mapSecrets[0]?.data?.['column'] as number) >= 1).toBe(true);

    const dependencyFinding = observationById(result, 'frontend_audit:obs:dependencies');
    expect(dependencyFinding.kind).toBe('frontend.dependency');
    expect(dependencyFinding.data).toMatchObject({
      files: ['package.json'],
      dependencyCount: 7,
    });
    expect(dependencyFinding.evidence.length).toBe(7);
    for (const evidence of dependencyFinding.evidence) {
      expect(evidence.kind).toBe('json');
      expect(evidence.source).toBe('package.json');
      expect(typeof evidence.extra?.['keyPath']).toBe('string');
      expect(evidence.snippet?.length ?? 0).toBeLessThanOrEqual(200);
    }

    const evalPattern = observationFindings.find(
      (finding) => finding.data?.['patternId'] === 'eval',
    );
    expect(evalPattern?.data).toMatchObject({
      file: 'src/utils.js',
      line: 2,
      column: 3,
    });
    expect(evalPattern?.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'src/utils.js',
      location: { line: 2, column: 3 },
      snippet: 'eval(userInput);',
    });
    const evalConclusion = conclusionFindings.find(
      (finding) => finding.rule?.id === 'frontend.pattern.eval',
    );
    expect(evalConclusion?.references).toEqual([evalPattern?.id]);
    expect(evalConclusion?.evidence).toEqual(evalPattern?.evidence);

    const debugConclusion = conclusionFindings.find(
      (finding) => finding.rule?.id === 'frontend.debug.config',
    );
    expect(debugConclusion?.evidence[0]?.kind).toBe('location');
    expect(debugConclusion?.evidence[0]?.source).toBe('src/debug.js');

    const unpinned = conclusionFindings.filter(
      (finding) => finding.rule?.id === 'frontend.dependency.unpinned',
    );
    expect(unpinned).toHaveLength(3);
    for (const conclusion of unpinned) {
      expect(conclusion.evidence[0]?.kind).toBe('json');
      expect(conclusion.evidence.every((evidence) => evidence.source === 'package.json')).toBe(
        true,
      );
    }
  });

  it('frontend_secret_scan emits only secret observations and secret rule conclusions', async () => {
    const root = writeVulnerableFrontendRoot();
    const result = await runPhase3('frontend_secret_scan', root, 'web-frontend');
    expectValidResult(result);
    expectDirectoryMeta(result, root, 'web-frontend', 'frontend');
    expect(result.meta.tool).toBe('frontend_secret_scan');
    expect(result.data).toMatchObject({
      targetKind: 'web-frontend',
      filesScanned: 12,
      filesSkipped: 0,
      truncated: false,
      secretsFound: 12,
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 12,
    });
    expectNoRawSecrets(result, ALL_RAW_SECRETS);
    assertObservationIdConventions(result, 'frontend_secret_scan');
    assertObservationOrder(result);
    assertBoundedEvidence(result);
    expect(observations(result)).toHaveLength(12);
    expect(observations(result).every((finding) => finding.kind === 'frontend.secret')).toBe(true);
    expect(conclusions(result)).toHaveLength(12);
    const checked = assertRuleConclusions(result, 'frontend_secret_scan', 'frontend');
    expect(checked.findings).toHaveLength(12);
    expect(new Set(checked.uniqueRuleIds)).toEqual(
      new Set([
        'frontend.secret.private-key',
        'frontend.secret.cloud-key',
        'frontend.secret.token',
        'frontend.secret.generic-assignment',
      ]),
    );
    expect(result.findings.some((finding) => finding.kind === 'frontend.env-file')).toBe(false);
    expect(result.findings.some((finding) => finding.kind === 'frontend.source-map')).toBe(false);
    expect(result.summary).toContain('12 potential secret(s) found');
    expect(result.summary).toContain('12 conclusion(s)');
  });

  it('supports javascript-bundle single-file targets for both frontend tools', async () => {
    const dir = createTempDir();
    const bundleContent = [
      "const awsKey = '" + RAW_SECRETS.aws + "';",
      'const apiKey = "' + RAW_SECRETS.generic + '";',
      'export function risky(userInput) {',
      '  eval(userInput);',
      "  document.querySelector('#out').innerHTML = userInput;",
      "  window.parent.postMessage({ ok: true }, '*');",
      "  localStorage.setItem('authToken', userInput);",
      '}',
      '//# sourceMappingURL=bundle.js.map',
      '',
    ].join('\n');
    writeFixtureTree(dir, {
      'bundle.js': bundleContent,
      'bundle.js.map': JSON.stringify({
        version: 3,
        sources: ['src/bundle.ts'],
        sourcesContent: ['export const mapOnlySecret = "' + RAW_SECRETS.mapSource + '";\n'],
      }),
    });
    const bundlePath = path.join(dir, 'bundle.js');

    const audit = await runPhase3('frontend_audit', bundlePath, 'javascript-bundle');
    expectValidResult(audit);
    expectFileMeta(audit, bundlePath, 'javascript-bundle', 'frontend');
    expect(audit.data).toMatchObject({
      targetKind: 'javascript-bundle',
      filesScanned: 1,
      filesSkipped: 0,
      truncated: false,
      observations: {
        secrets: 2,
        sourceMaps: 1,
        envFiles: 0,
        debugConfigs: 0,
        dependencies: 0,
        patterns: 4,
        sri: 0,
        csp: 0,
      },
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 6,
    });
    expect(audit.findings.every((finding) => finding.id.startsWith('frontend_audit:'))).toBe(true);
    expectNoRawSecrets(audit, [RAW_SECRETS.aws, RAW_SECRETS.generic, RAW_SECRETS.mapSource]);
    assertObservationIdConventions(audit, 'frontend_audit');
    assertObservationOrder(audit);
    assertBoundedEvidence(audit);
    const mapObservation = observationById(audit, 'frontend_audit:obs:sourcemap-1');
    expect(mapObservation.data).toMatchObject({
      file: 'bundle.js',
      mappingUrl: 'bundle.js.map',
      mapFile: null,
      mapIsPresent: false,
      mapHasSourcesContent: false,
      mapSourcesCount: 0,
      mapParseError: null,
    });
    expect(mapObservation.evidence[0]?.source).toBe('bundle.js');
    expect(JSON.stringify(audit)).not.toContain(RAW_SECRETS.mapSource);
    const checked = assertRuleConclusions(audit, 'frontend_audit', 'frontend');
    expect(checked.findings).toHaveLength(6);
    expect(new Set(checked.uniqueRuleIds)).toEqual(
      new Set([
        'frontend.secret.cloud-key',
        'frontend.secret.generic-assignment',
        'frontend.pattern.eval',
        'frontend.pattern.innerhtml',
        'frontend.pattern.postmessage-wildcard',
        'frontend.pattern.token-storage',
      ]),
    );
    for (const finding of audit.findings) {
      for (const evidence of finding.evidence) expect(evidence.source).toBe('bundle.js');
    }

    const secretScan = await runPhase3('frontend_secret_scan', bundlePath, 'javascript-bundle');
    expectValidResult(secretScan);
    expectFileMeta(secretScan, bundlePath, 'javascript-bundle', 'frontend');
    expect(secretScan.data).toMatchObject({
      targetKind: 'javascript-bundle',
      filesScanned: 1,
      secretsFound: 2,
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 2,
      truncated: false,
    });
    expect(observations(secretScan)).toHaveLength(2);
    expect(conclusions(secretScan)).toHaveLength(2);
    expect(
      secretScan.findings.every((finding) => finding.id.startsWith('frontend_secret_scan:')),
    ).toBe(true);
    expectNoRawSecrets(secretScan, [RAW_SECRETS.aws, RAW_SECRETS.generic, RAW_SECRETS.mapSource]);
    const secretChecked = assertRuleConclusions(secretScan, 'frontend_secret_scan', 'frontend');
    expect(secretChecked.findings).toHaveLength(2);
    expect(secretChecked.uniqueRuleIds.sort()).toEqual([
      'frontend.secret.cloud-key',
      'frontend.secret.generic-assignment',
    ]);
    for (const finding of secretScan.findings) {
      for (const evidence of finding.evidence) expect(evidence.source).toBe('bundle.js');
    }
  });

  it('keeps raw secrets out of every serialized field and emits masked placeholders', async () => {
    const root = createTempDir();
    const files = vulnerableFrontendFiles();
    const packageJson = JSON.parse(files['package.json'] ?? '{}') as Record<string, unknown>;
    packageJson['api_key'] = RAW_SECRETS.malformedPackage;
    files['package.json'] = JSON.stringify(packageJson, null, 2) + '\n';
    writeFixtureTree(root, files);
    const rawSecrets = [...ALL_RAW_SECRETS, RAW_SECRETS.malformedPackage];

    const audit = await runPhase3('frontend_audit', root, 'web-frontend');
    expectValidResult(audit);
    expectNoRawSecrets(audit, rawSecrets);
    const auditJson = serializeResult(audit);
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.aws));
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.google));
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.stripe));
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.github));
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.slack));
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.jwt));
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.generic));
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.mapSource));
    expect(auditJson).toContain(maskSecret(RAW_SECRETS.malformedPackage));
    expect(auditJson).toContain('-----BEGIN RSA PRIVATE KEY----- <redacted>');
    expect(auditJson).toContain('dist/app.js.map \u2192 src/config.ts');
    expect(auditJson).toContain('<redacted>');
    expect(auditJson).not.toContain(RAW_SECRETS.privateKeyBody);
    expect(auditJson).not.toContain(RAW_SECRETS.privateKeyEnd);
    expect(auditJson).not.toContain(RAW_SECRETS.envPassword);
    expect(auditJson).not.toContain(RAW_SECRETS.envApiKey);
    expect(auditJson).not.toContain(RAW_SECRETS.envJwtSecret);
    for (const finding of audit.findings) {
      const text = JSON.stringify(finding);
      for (const raw of rawSecrets) expect(text).not.toContain(raw);
    }
    for (const limitation of audit.limitations) {
      for (const raw of rawSecrets) expect(limitation).not.toContain(raw);
    }
    const packageSecret = observations(audit).find(
      (finding) =>
        finding.data?.['file'] === 'package.json' && finding.data?.['keyName'] === 'api_key',
    );
    expect(packageSecret?.data?.['maskedValue']).toBe(maskSecret(RAW_SECRETS.malformedPackage));
    expect(audit.data?.['observations']).toMatchObject({ secrets: 13 });
    const envObservation = observationById(audit, 'frontend_audit:obs:env-1');
    expect(JSON.stringify(envObservation.data)).not.toContain(RAW_SECRETS.envPassword);
    expect(envObservation.data?.['keyNames']).toContain('DB_PASSWORD');
    expect(envObservation.data?.['keyNames']).toContain('API_KEY');
    expect(envObservation.data?.['keyNames']).toContain('JWT_SECRET');

    const scan = await runPhase3('frontend_secret_scan', root, 'web-frontend');
    expectValidResult(scan);
    expectNoRawSecrets(scan, rawSecrets);
    expect(scan.data?.['secretsFound']).toBe(13);
    expect(serializeResult(scan)).toContain(maskSecret(RAW_SECRETS.malformedPackage));
    expect(serializeResult(scan)).toContain('-----BEGIN RSA PRIVATE KEY----- <redacted>');

    const electronDir = createFixtureDir(VULNERABLE_FILES);
    const electronResult = await runPhase3('electron_audit', electronDir, 'electron-app');
    expectValidResult(electronResult);
    const electronRaw = [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END];
    expectNoRawSecrets(electronResult, electronRaw);
    const electronJson = serializeResult(electronResult);
    expect(electronJson).not.toContain(FIXTURE_SECRETS.nodeModules);
    expect(electronJson).toContain(maskSecret(FIXTURE_SECRETS.aws));
    expect(electronJson).toContain(maskSecret(FIXTURE_SECRETS.genericValue));
    expect(electronJson).toContain(FIXTURE_PEM_HEADER + ' <redacted>');
    expect(electronJson).toContain('<redacted>');
    expect(electronJson).not.toContain(FIXTURE_SECRETS.pemBody);
    for (const finding of electronResult.findings) {
      const text = JSON.stringify(finding);
      for (const raw of electronRaw) expect(text).not.toContain(raw);
    }

    const asarFixture = createAsarFixture(vulnerableAsarEntries(), 'masked.asar');
    const asarResult = await runPhase3('electron_audit', asarFixture.path, 'asar-archive');
    expectValidResult(asarResult);
    expectNoRawSecrets(asarResult, electronRaw);
    const asarJson = serializeResult(asarResult);
    expect(asarJson).not.toContain(FIXTURE_SECRETS.nodeModules);
    expect(asarJson).toContain(maskSecret(FIXTURE_SECRETS.aws));
    expect(asarJson).toContain(FIXTURE_PEM_HEADER + ' <redacted>');
    expect(asarResult.data?.['observations']).toMatchObject({ secrets: 8 });
  });
});

describe('phase 3 acceptance: directory guardrails through the adapters', () => {
  it('skips node_modules, .git and cache traps for frontend and electron directory targets', async () => {
    const root = createTempDir();
    writeFixtureTree(root, {
      'src/app.js': 'const ok = true;\n',
      'node_modules/evil/index.js': "const apiKey = '" + RAW_SECRETS.aws + "';\n",
      '.git/hooks/pre-commit.js': "const token = '" + RAW_SECRETS.github + "';\n",
      '.cache/bad.js': 'eval(x);\n',
      '.turbo/bad.js': 'eval(x);\n',
    });
    const result = await runPhase3('frontend_audit', root, 'web-frontend');
    expectValidResult(result);
    expect(result.data).toMatchObject({
      targetKind: 'web-frontend',
      filesScanned: 1,
      filesSkipped: 0,
      truncated: false,
      observations: {
        secrets: 0,
        sourceMaps: 0,
        envFiles: 0,
        debugConfigs: 0,
        dependencies: 0,
        patterns: 0,
        sri: 0,
        csp: 0,
      },
      rulesMatched: 0,
    });
    expect(conclusions(result)).toHaveLength(0);
    const serialized = serializeResult(result);
    expect(serialized).not.toContain(RAW_SECRETS.aws);
    expect(serialized).not.toContain(RAW_SECRETS.github);
    expect(serialized).not.toContain('eval(x)');

    const electronDir = createFixtureDir({
      ...CLEAN_FILES,
      ...NODE_MODULES_EVIL_FILES,
      ...GIT_HOOK_EVIL_FILES,
    });
    const electronResult = await runPhase3('electron_audit', electronDir, 'electron-app');
    expectValidResult(electronResult);
    expect(electronResult.data).toMatchObject({
      targetKind: 'electron-app',
      filesScanned: 4,
      filesSkipped: 0,
      truncated: false,
      observations: {
        webPreferences: 1,
        csp: 1,
        contextBridge: 1,
        navigation: 1,
        openExternal: 1,
        certValidation: 0,
        autoUpdate: 1,
        secrets: 0,
      },
      rulesMatched: 0,
    });
    expect(conclusions(electronResult)).toHaveLength(0);
    expectNoRawSecrets(electronResult, [FIXTURE_SECRETS.nodeModules, FIXTURE_SECRETS.github]);
    expect(
      electronResult.limitations.some(
        (line) => line.includes('node_modules') && line.includes('VCS metadata'),
      ),
    ).toBe(true);
  });

  it('never follows symbolic links outside the target root', async () => {
    const outside = createTempDir();
    writeFixtureTree(outside, {
      'leak.js': "const apiKey = '" + RAW_SECRETS.aws + "';\n",
    });
    const root = createTempDir();
    writeFixtureTree(root, { 'src/app.js': 'const ok = true;\n' });
    createSymlink(path.join(outside, 'leak.js'), path.join(root, 'linked-secret.js'));
    createSymlink(outside, path.join(root, 'linked-dir'));

    const result = await runPhase3('frontend_audit', root, 'web-frontend');
    expectValidResult(result);
    expect(result.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 2,
      truncated: false,
      observations: {
        secrets: 0,
        patterns: 0,
      },
      rulesMatched: 0,
    });
    expect(conclusions(result)).toHaveLength(0);
    expect(serializeResult(result)).not.toContain(RAW_SECRETS.aws);
    expect(result.limitations).toContain(
      'Skipped 2 symbolic link(s); symbolic links are not followed.',
    );

    const electronOutside = createFixtureDir({
      'leak.js': "const apiKey = '" + FIXTURE_SECRETS.genericValue + "';\n",
    });
    const electronDir = createFixtureDir({ 'dist/main.js': 'const ok = true;\n' });
    createSymlink(path.join(electronOutside, 'leak.js'), path.join(electronDir, 'linked.js'));
    createSymlink(electronOutside, path.join(electronDir, 'linked-dir'));
    const electronResult = await runPhase3('electron_audit', electronDir, 'electron-app');
    expectValidResult(electronResult);
    expect(electronResult.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 2,
      truncated: false,
      observations: { secrets: 0 },
      rulesMatched: 0,
    });
    expect(conclusions(electronResult)).toHaveLength(0);
    expect(serializeResult(electronResult)).not.toContain(FIXTURE_SECRETS.genericValue);
    expect(electronResult.limitations).toContain(
      'Skipped 2 symbolic link(s); symbolic links are not followed.',
    );
  });

  it('enforces maxFiles, maxFileSizeBytes and maxTotalBytes caps with limitations', async () => {
    const manyDir = createTempDir();
    const files: Record<string, string> = {};
    for (const name of ['a.js', 'b.js', 'c.js', 'd.js']) {
      files[name] = 'export const value = 1;\n';
    }
    writeFixtureTree(manyDir, files);
    const maxFilesResult = await runPhase3('frontend_audit', manyDir, 'web-frontend', {
      rules: 'none',
      maxFiles: 2,
    });
    expectValidResult(maxFilesResult);
    expect(maxFilesResult.data).toMatchObject({
      filesScanned: 2,
      filesSkipped: 0,
      truncated: true,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(maxFilesResult.data?.['bytesRead']).toBe(
      Buffer.byteLength(files['a.js'] ?? '', 'utf8') +
        Buffer.byteLength(files['b.js'] ?? '', 'utf8'),
    );
    expect(
      maxFilesResult.limitations.some((line) =>
        line.includes('Stopped scanning after 2 file(s) (maxFiles limit)'),
      ),
    ).toBe(true);
    expect(conclusions(maxFilesResult)).toHaveLength(0);

    const largeDir = createTempDir();
    const smallContent = 'export const ok = true;\n';
    const largeContent = "const apiKey = '" + RAW_SECRETS.generic + "';\n// " + 'x'.repeat(2000);
    writeFixtureTree(largeDir, { 'small.js': smallContent, 'large.js': largeContent });
    const maxFileSizeResult = await runPhase3('frontend_audit', largeDir, 'web-frontend', {
      rules: 'none',
      maxFileSizeBytes: 1024,
    });
    expectValidResult(maxFileSizeResult);
    expect(maxFileSizeResult.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 1,
      truncated: true,
      observations: { secrets: 0, patterns: 0 },
    });
    expect(maxFileSizeResult.data?.['bytesRead']).toBe(Buffer.byteLength(smallContent, 'utf8'));
    expect(
      maxFileSizeResult.limitations.some((line) =>
        line.includes('Skipped 1 file(s) larger than maxFileSizeBytes=1024'),
      ),
    ).toBe(true);
    expect(serializeResult(maxFileSizeResult)).not.toContain(RAW_SECRETS.generic);

    const totalDir = createTempDir();
    const first = '//' + 'a'.repeat(698);
    const second = '//' + 'b'.repeat(698);
    writeFixtureTree(totalDir, { 'a.js': first, 'b.js': second });
    const maxTotalResult = await runPhase3('frontend_audit', totalDir, 'web-frontend', {
      rules: 'none',
      maxTotalBytes: 1024,
    });
    expectValidResult(maxTotalResult);
    expect(maxTotalResult.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 0,
      truncated: true,
    });
    expect(maxTotalResult.data?.['bytesRead']).toBe(700);
    expect(
      maxTotalResult.limitations.some((line) =>
        line.includes('Stopped scanning after 700 byte(s) (maxTotalBytes=1024 limit)'),
      ),
    ).toBe(true);

    const electronMany = createFixtureDir({
      'a.js': 'const a = 1;\n',
      'b.js': 'const b = 2;\n',
      'c.js': 'const c = 3;\n',
    });
    const electronMaxFiles = await runPhase3('electron_audit', electronMany, 'electron-app', {
      rules: 'none',
      maxFiles: 2,
    });
    expectValidResult(electronMaxFiles);
    expect(electronMaxFiles.data).toMatchObject({
      targetKind: 'electron-app',
      filesScanned: 2,
      filesSkipped: 0,
      truncated: true,
    });
    expect(
      electronMaxFiles.limitations.some((line) =>
        line.includes('Stopped scanning after 2 file(s) (maxFiles limit)'),
      ),
    ).toBe(true);

    const electronLarge = createFixtureDir({
      'small.js': 'const ok = true;\n',
      'large.js': '//' + 'x'.repeat(2000),
    });
    const electronMaxSize = await runPhase3('electron_audit', electronLarge, 'electron-app', {
      rules: 'none',
      maxFileSizeBytes: 1024,
    });
    expectValidResult(electronMaxSize);
    expect(electronMaxSize.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 1,
      truncated: true,
    });
    expect(
      electronMaxSize.limitations.some((line) =>
        line.includes('Skipped 1 file(s) larger than maxFileSizeBytes=1024'),
      ),
    ).toBe(true);

    const electronTotal = createFixtureDir({ 'a.js': first, 'b.js': second });
    const electronMaxTotal = await runPhase3('electron_audit', electronTotal, 'electron-app', {
      rules: 'none',
      maxTotalBytes: 1024,
    });
    expectValidResult(electronMaxTotal);
    expect(electronMaxTotal.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 0,
      truncated: true,
    });
    expect(electronMaxTotal.data?.['bytesRead']).toBe(700);
    expect(
      electronMaxTotal.limitations.some((line) =>
        line.includes('Stopped scanning after 700 byte(s) (maxTotalBytes=1024 limit)'),
      ),
    ).toBe(true);
  });
});

describe('phase 3 acceptance: tool schemas, defaults and invalid arguments', () => {
  function propsOf(tool: { inputSchema: JsonObject }): Record<string, JsonObject> {
    return tool.inputSchema['properties'] as Record<string, JsonObject>;
  }

  function expectIntegerProperty(
    property: JsonObject | undefined,
    expectedDefault: number,
    minimum: number,
    maximum: number,
  ): void {
    expect(property).toBeDefined();
    expect(property?.['type']).toBe('integer');
    expect(property?.['default']).toBe(expectedDefault);
    expect(property?.['minimum']).toBe(minimum);
    expect(property?.['maximum']).toBe(maximum);
    expect(typeof property?.['description']).toBe('string');
    expect((property?.['description'] as string).length).toBeGreaterThan(0);
  }

  it('declares the planned defaults, bounds, rules schema and limitations', () => {
    expect(DEFAULT_MAX_FILES).toBe(1000);
    expect(DEFAULT_MAX_FILE_SIZE_BYTES).toBe(2097152);
    expect(DEFAULT_MAX_TOTAL_BYTES).toBe(16777216);
    expect(DEFAULT_MAX_ASAR_ENTRIES).toBe(2000);
    expect(DEFAULT_MAX_ASAR_ENTRY_BYTES).toBe(2097152);

    for (const tool of [frontendAuditTool, frontendSecretScanTool]) {
      expect(tool.readOnly).toBe(true);
      expect(tool.limitations.length).toBeGreaterThan(0);
      for (const limitation of tool.limitations) {
        expect(limitation.trim().length).toBeGreaterThan(0);
      }
      expect(tool.returns.length).toBeGreaterThan(0);
      expect(checkSchemaCompiles(tool.inputSchema)).toBeNull();
      expect(tool.inputSchema['type']).toBe('object');
      expect(tool.inputSchema['additionalProperties']).toBe(false);
      const schemaDialect = tool.inputSchema['$schema'];
      if (schemaDialect !== undefined) {
        expect(schemaDialect).toBe('https://json-schema.org/draft/2020-12/schema');
      }
      const props = propsOf(tool);
      expect(Object.keys(props).sort()).toEqual([
        'maxFileSizeBytes',
        'maxFiles',
        'maxTotalBytes',
        'rules',
      ]);
      expect(props).not.toHaveProperty('target');
      expect(props).not.toHaveProperty('kind');
      expectIntegerProperty(props['maxFiles'], 1000, 1, 5000);
      expectIntegerProperty(props['maxFileSizeBytes'], 2097152, 1024, 16777216);
      expectIntegerProperty(props['maxTotalBytes'], 16777216, 1024, 67108864);
      const rules = props['rules'];
      expect(rules?.['description']).toEqual(expect.any(String));
      expect(rules?.['oneOf']).toEqual([
        { type: 'string', minLength: 1 },
        {
          type: 'array',
          minItems: 1,
          maxItems: 50,
          items: { type: 'string', minLength: 1 },
        },
      ]);
    }

    expect(electronAuditTool.readOnly).toBe(true);
    expect(electronAuditTool.limitations.length).toBeGreaterThan(0);
    expect(checkSchemaCompiles(electronAuditTool.inputSchema)).toBeNull();
    expect(electronAuditTool.inputSchema['type']).toBe('object');
    expect(electronAuditTool.inputSchema['additionalProperties']).toBe(false);
    const props = propsOf(electronAuditTool);
    expect(Object.keys(props).sort()).toEqual([
      'maxAsarEntries',
      'maxAsarEntryBytes',
      'maxFileSizeBytes',
      'maxFiles',
      'maxTotalBytes',
      'rules',
    ]);
    expect(props).not.toHaveProperty('target');
    expect(props).not.toHaveProperty('kind');
    expectIntegerProperty(props['maxFiles'], 1000, 1, 5000);
    expectIntegerProperty(props['maxFileSizeBytes'], 2097152, 1024, 16777216);
    expectIntegerProperty(props['maxTotalBytes'], 16777216, 1024, 67108864);
    expectIntegerProperty(props['maxAsarEntries'], 2000, 1, 10000);
    expectIntegerProperty(props['maxAsarEntryBytes'], 2097152, 1024, 16777216);
    expect(props['rules']?.['oneOf']).toEqual([
      { type: 'string', minLength: 1 },
      {
        type: 'array',
        minItems: 1,
        maxItems: 50,
        items: { type: 'string', minLength: 1 },
      },
    ]);
  });

  it('rejects out-of-range and malformed arguments with INVALID_ARGUMENT', async () => {
    const frontendDir = writeCleanFrontendRoot();
    const invalidFrontend: JsonObject[] = [
      { maxFiles: 0 },
      { maxFiles: 5001 },
      { maxFiles: 1.5 },
      { maxFiles: '100' },
      { maxFileSizeBytes: 1023 },
      { maxFileSizeBytes: 16777217 },
      { maxTotalBytes: 1023 },
      { maxTotalBytes: 67108865 },
      { maxFiles: 1, unexpected: true },
      { target: 'x' },
      { kind: 'x' },
      { rules: 42 },
      { rules: '' },
      { rules: [] },
      { rules: ['none', 7] },
      { rules: Array.from({ length: 51 }, () => 'frontend') },
    ];
    for (const tool of ['frontend_audit', 'frontend_secret_scan']) {
      for (const args of invalidFrontend) {
        const error = await expectWardError(runPhase3(tool, frontendDir, 'web-frontend', args));
        expect(error.code, tool + ' ' + JSON.stringify(args)).toBe('INVALID_ARGUMENT');
        expect(error.hint ?? '').not.toBe('');
        expect(error.details).toBeDefined();
      }
    }

    const electronDir = createFixtureDir(CLEAN_FILES);
    const invalidElectron: JsonObject[] = [
      ...invalidFrontend,
      { maxAsarEntries: 0 },
      { maxAsarEntries: 10001 },
      { maxAsarEntries: 1.5 },
      { maxAsarEntryBytes: 1023 },
      { maxAsarEntryBytes: 16777217 },
      { maxAsarEntryBytes: '1024' },
    ];
    for (const args of invalidElectron) {
      const error = await expectWardError(
        runPhase3('electron_audit', electronDir, 'electron-app', args),
      );
      expect(error.code, JSON.stringify(args)).toBe('INVALID_ARGUMENT');
      expect(error.hint ?? '').not.toBe('');
      expect(error.details).toBeDefined();
    }
  });
});

describe('phase 3 acceptance: rules selection with default builtin packs', () => {
  it('frontend_audit and frontend_secret_scan honour default, none, pack, rule and array selection', async () => {
    const root = writeVulnerableFrontendRoot();
    const cases: Array<{
      args: JsonObject;
      packs: Array<{ id: string; version: string }>;
      evaluated: number;
      matched: number;
      selectedRules: string[] | null;
    }> = [
      {
        args: {},
        packs: [
          { id: 'website', version: '1.1.0' },
          { id: 'frontend', version: '1.0.0' },
          { id: 'electron', version: '1.0.0' },
          { id: 'server-config', version: '1.0.0' },
          { id: 'generic-secrets', version: '1.0.0' },
          { id: 'go-binary', version: '1.0.0' },
        ],
        evaluated: BUILTIN_RULE_COUNT,
        matched: 35,
        selectedRules: EXPECTED_FRONTEND_RULE_IDS,
      },
      {
        args: { rules: 'default' },
        packs: [
          { id: 'website', version: '1.1.0' },
          { id: 'frontend', version: '1.0.0' },
          { id: 'electron', version: '1.0.0' },
          { id: 'server-config', version: '1.0.0' },
          { id: 'generic-secrets', version: '1.0.0' },
          { id: 'go-binary', version: '1.0.0' },
        ],
        evaluated: BUILTIN_RULE_COUNT,
        matched: 35,
        selectedRules: EXPECTED_FRONTEND_RULE_IDS,
      },
      {
        args: { rules: 'none' },
        packs: [],
        evaluated: 0,
        matched: 0,
        selectedRules: [],
      },
      {
        args: { rules: 'frontend' },
        packs: [{ id: 'frontend', version: '1.0.0' }],
        evaluated: 17,
        matched: 35,
        selectedRules: EXPECTED_FRONTEND_RULE_IDS,
      },
      {
        args: { rules: ['frontend'] },
        packs: [{ id: 'frontend', version: '1.0.0' }],
        evaluated: 17,
        matched: 35,
        selectedRules: EXPECTED_FRONTEND_RULE_IDS,
      },
      {
        args: { rules: 'electron' },
        packs: [{ id: 'electron', version: '1.0.0' }],
        evaluated: 25,
        matched: 0,
        selectedRules: [],
      },
      {
        args: { rules: 'frontend.pattern.eval' },
        packs: [{ id: 'frontend', version: '1.0.0' }],
        evaluated: 1,
        matched: 1,
        selectedRules: ['frontend.pattern.eval'],
      },
      {
        args: { rules: ['frontend.secret.token', 'frontend.pattern.eval'] },
        packs: [{ id: 'frontend', version: '1.0.0' }],
        evaluated: 2,
        matched: 4,
        selectedRules: ['frontend.secret.token', 'frontend.pattern.eval'],
      },
    ];
    for (const testCase of cases) {
      const result = await runPhase3('frontend_audit', root, 'web-frontend', testCase.args);
      expectValidResult(result);
      expect(result.data?.['rulePacks']).toEqual(testCase.packs);
      expect(result.data?.['rulesEvaluated']).toBe(testCase.evaluated);
      expect(result.data?.['rulesMatched']).toBe(testCase.matched);
      expect(result.data?.['rulesMatched']).toBe(conclusions(result).length);
      assertObservationIdConventions(result, 'frontend_audit');
      assertObservationOrder(result);
      if (testCase.matched === 0) {
        expect(conclusions(result)).toHaveLength(0);
        continue;
      }
      expect(conclusions(result)).toHaveLength(testCase.matched);
      const checked = assertRuleConclusions(result, 'frontend_audit', 'frontend');
      for (const finding of checked.findings) {
        expect(testCase.selectedRules).toContain(finding.rule?.id);
      }
      if (testCase.matched === 1) {
        expect(conclusionRuleIds(result)).toEqual(['frontend.pattern.eval']);
      }
      if (testCase.evaluated === 2) {
        expect(
          conclusionRuleIds(result).filter((id) => id === 'frontend.secret.token'),
        ).toHaveLength(3);
        expect(
          conclusionRuleIds(result).filter((id) => id === 'frontend.pattern.eval'),
        ).toHaveLength(1);
      }
    }

    const scanNone = await runPhase3('frontend_secret_scan', root, 'web-frontend', {
      rules: 'none',
    });
    expectValidResult(scanNone);
    expect(scanNone.data).toMatchObject({
      secretsFound: 12,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(observations(scanNone)).toHaveLength(12);
    expect(conclusions(scanNone)).toHaveLength(0);
    for (const finding of scanNone.findings) expect(finding.findingType).toBe('observation');

    const scanFrontend = await runPhase3('frontend_secret_scan', root, 'web-frontend', {
      rules: 'frontend',
    });
    expectValidResult(scanFrontend);
    expect(scanFrontend.data).toMatchObject({
      secretsFound: 12,
      rulePacks: [{ id: 'frontend', version: '1.0.0' }],
      rulesEvaluated: 17,
      rulesMatched: 12,
    });
    expect(conclusions(scanFrontend)).toHaveLength(12);
    assertRuleConclusions(scanFrontend, 'frontend_secret_scan', 'frontend');
  });

  it('electron_audit honours default, none, pack, rule and array selection', async () => {
    const dir = createFixtureDir(VULNERABLE_FILES);
    const cases: Array<{
      args: JsonObject;
      packs: Array<{ id: string; version: string }>;
      evaluated: number;
      matched: number;
      selectedRules: string[] | null;
    }> = [
      {
        args: {},
        packs: [
          { id: 'website', version: '1.1.0' },
          { id: 'frontend', version: '1.0.0' },
          { id: 'electron', version: '1.0.0' },
          { id: 'server-config', version: '1.0.0' },
          { id: 'generic-secrets', version: '1.0.0' },
          { id: 'go-binary', version: '1.0.0' },
        ],
        evaluated: BUILTIN_RULE_COUNT,
        matched: 31,
        selectedRules: EXPECTED_ELECTRON_RULE_IDS,
      },
      {
        args: { rules: 'default' },
        packs: [
          { id: 'website', version: '1.1.0' },
          { id: 'frontend', version: '1.0.0' },
          { id: 'electron', version: '1.0.0' },
          { id: 'server-config', version: '1.0.0' },
          { id: 'generic-secrets', version: '1.0.0' },
          { id: 'go-binary', version: '1.0.0' },
        ],
        evaluated: BUILTIN_RULE_COUNT,
        matched: 31,
        selectedRules: EXPECTED_ELECTRON_RULE_IDS,
      },
      {
        args: { rules: 'none' },
        packs: [],
        evaluated: 0,
        matched: 0,
        selectedRules: [],
      },
      {
        args: { rules: 'electron' },
        packs: [{ id: 'electron', version: '1.0.0' }],
        evaluated: 25,
        matched: 31,
        selectedRules: EXPECTED_ELECTRON_RULE_IDS,
      },
      {
        args: { rules: ['electron'] },
        packs: [{ id: 'electron', version: '1.0.0' }],
        evaluated: 25,
        matched: 31,
        selectedRules: EXPECTED_ELECTRON_RULE_IDS,
      },
      {
        args: { rules: 'frontend' },
        packs: [{ id: 'frontend', version: '1.0.0' }],
        evaluated: 17,
        matched: 0,
        selectedRules: [],
      },
      {
        args: { rules: 'electron.web-preferences.node-integration' },
        packs: [{ id: 'electron', version: '1.0.0' }],
        evaluated: 1,
        matched: 1,
        selectedRules: ['electron.web-preferences.node-integration'],
      },
      {
        args: {
          rules: ['electron.cert.validation-disabled', 'electron.secret.token'],
        },
        packs: [{ id: 'electron', version: '1.0.0' }],
        evaluated: 2,
        matched: 6,
        selectedRules: ['electron.cert.validation-disabled', 'electron.secret.token'],
      },
    ];
    for (const testCase of cases) {
      const result = await runPhase3('electron_audit', dir, 'electron-app', testCase.args);
      expectValidResult(result);
      expect(result.data?.['rulePacks']).toEqual(testCase.packs);
      expect(result.data?.['rulesEvaluated']).toBe(testCase.evaluated);
      expect(result.data?.['rulesMatched']).toBe(testCase.matched);
      expect(result.data?.['rulesMatched']).toBe(conclusions(result).length);
      assertObservationIdConventions(result, 'electron_audit');
      assertObservationOrder(result);
      if (testCase.matched === 0) {
        expect(conclusions(result)).toHaveLength(0);
        continue;
      }
      expect(conclusions(result)).toHaveLength(testCase.matched);
      const checked = assertRuleConclusions(result, 'electron_audit', 'electron');
      for (const finding of checked.findings) {
        expect(testCase.selectedRules).toContain(finding.rule?.id);
      }
      if (testCase.matched === 1) {
        expect(conclusionRuleIds(result)).toEqual(['electron.web-preferences.node-integration']);
      }
      if (testCase.evaluated === 2) {
        expect(
          conclusionRuleIds(result).filter((id) => id === 'electron.cert.validation-disabled'),
        ).toHaveLength(3);
        expect(
          conclusionRuleIds(result).filter((id) => id === 'electron.secret.token'),
        ).toHaveLength(3);
      }
    }
  });

  it('rejects unknown rule selections with INVALID_ARGUMENT and available ids diagnostics', async () => {
    const frontendRoot = writeVulnerableFrontendRoot();
    const electronDir = createFixtureDir(VULNERABLE_FILES);
    const tools: Array<{ tool: string; target: string; kind: string; selection: string }> = [
      {
        tool: 'frontend_audit',
        target: frontendRoot,
        kind: 'web-frontend',
        selection: 'no-such-rule',
      },
      {
        tool: 'frontend_secret_scan',
        target: frontendRoot,
        kind: 'web-frontend',
        selection: 'frontend.no-such-rule',
      },
      {
        tool: 'electron_audit',
        target: electronDir,
        kind: 'electron-app',
        selection: 'electron.no-such-rule',
      },
    ];
    for (const entry of tools) {
      const error = await expectWardError(
        runPhase3(entry.tool, entry.target, entry.kind, { rules: entry.selection }),
      );
      expect(error.code).toBe('INVALID_ARGUMENT');
      expect(error.message).toContain(entry.selection);
      expect(error.message).toContain('Unknown rule pack or rule');
      expect(error.hint).toContain(
        'Available rule packs: website (43 rules), frontend (17 rules), electron (25 rules), server-config (53 rules), generic-secrets (4 rules), go-binary (5 rules).',
      );
      expect(error.hint).toContain('details.availableRules');
      expect(error.hint).not.toContain('frontend.secret.private-key');
      expect(error.hint).not.toContain('electron.web-preferences.node-integration');
      expect(error.details?.['availablePacks']).toEqual([
        'website',
        'frontend',
        'electron',
        'server-config',
        'generic-secrets',
        'go-binary',
      ]);
      const availableRules = error.details?.['availableRules'];
      expect(availableRules).toEqual(BUILTIN_RULE_IDS);
      expect(availableRules).toContain('web.headers.missing-hsts');
      expect(error.details?.['selection']).toBe(entry.selection);
      const payload = toErrorPayload(error);
      const serialized = JSON.stringify(payload);
      expect(serialized).not.toContain('stack');
      expect(payload.error.code).toBe('INVALID_ARGUMENT');
    }

    const arrayError = await expectWardError(
      runPhase3('frontend_audit', frontendRoot, 'web-frontend', {
        rules: ['frontend', 'frontend.no-such-rule'],
      }),
    );
    expect(arrayError.code).toBe('INVALID_ARGUMENT');
    expect(arrayError.details?.['selection']).toEqual(['frontend', 'frontend.no-such-rule']);
    expect(arrayError.details?.['availablePacks']).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
      'go-binary',
    ]);
  });
});

describe('phase 3 acceptance: electron-app directory targets', () => {
  it('vulnerable electron fixture emits all 25 electron rules with file/line evidence and remediation', async () => {
    const dir = createFixtureDir(VULNERABLE_FILES);
    const result = await runPhase3('electron_audit', dir, 'electron-app');
    expectValidResult(result);
    expectDirectoryMeta(result, dir, 'electron-app', 'electron');
    expect(result.meta.tool).toBe('electron_audit');
    expect(result.data).toMatchObject({
      targetKind: 'electron-app',
      filesScanned: 6,
      filesSkipped: 0,
      truncated: false,
      asarEntriesScanned: null,
      asarEntriesSkipped: null,
      observations: {
        webPreferences: 1,
        csp: 2,
        contextBridge: 1,
        navigation: 1,
        openExternal: 2,
        certValidation: 3,
        autoUpdate: 1,
        secrets: 8,
      },
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 31,
    });
    expect(Number(result.data?.['bytesRead'])).toBeGreaterThan(0);
    expect(result.summary).toContain('Electron audit (electron-app)');
    expect(result.summary).toContain('31 conclusion(s)');
    expectNoRawSecrets(result, [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]);
    assertObservationIdConventions(result, 'electron_audit');
    assertObservationOrder(result);
    assertBoundedEvidence(result);
    expect(observations(result)).toHaveLength(20);
    expect(conclusions(result)).toHaveLength(31);
    const checked = assertRuleConclusions(result, 'electron_audit', 'electron');
    expect(checked.findings).toHaveLength(31);
    expect(checked.uniqueRuleIds.sort()).toEqual([...EXPECTED_ELECTRON_RULE_IDS].sort());

    const main = VULNERABLE_FILES['dist/main.js'] ?? '';
    const webPreferencesPosition = lineColumnAt(main, main.indexOf('webPreferences'));
    const webPreferences = observationById(result, 'electron_audit:obs:web-preferences-1');
    expect(webPreferences.kind).toBe('electron.web-preferences');
    expect(webPreferences.data).toMatchObject({
      file: 'dist/main.js',
      line: webPreferencesPosition.line,
      column: webPreferencesPosition.column,
      nodeIntegration: true,
      contextIsolation: false,
      sandbox: false,
      webSecurity: false,
      allowRunningInsecureContent: true,
      enableRemoteModule: true,
      preload: './preload.js',
    });
    expect(webPreferences.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'dist/main.js',
      location: webPreferencesPosition,
    });

    const navigation = observationById(result, 'electron_audit:obs:navigation-1');
    expect(navigation.data).toMatchObject({
      mainFiles: ['dist/main.js'],
      hasWillNavigate: false,
      hasWindowOpenHandler: false,
      hasPermissionRequestHandler: false,
      loadsHttpUrl: true,
    });
    expect(navigation.evidence.every((evidence) => evidence.kind === 'file')).toBe(true);
    expect(navigation.evidence[0]?.source).toBe('dist/main.js');

    const autoUpdate = observationById(result, 'electron_audit:obs:auto-update-1');
    expect(autoUpdate.data).toMatchObject({
      files: ['dist/main.js', 'package.json'],
      feedUrl: 'http://updates.example.com/feed',
      feedScheme: 'http',
      allowDowngrade: true,
      hasSignatureVerification: false,
    });
    expect(autoUpdate.evidence.every((evidence) => evidence.kind === 'file')).toBe(true);
    expect(autoUpdate.evidence.map((evidence) => evidence.source).sort()).toEqual([
      'dist/main.js',
      'package.json',
    ]);

    const certIndicators = observations(result)
      .filter((finding) => finding.id.startsWith('electron_audit:obs:cert-validation-'))
      .map((finding) => finding.data?.['indicator']);
    expect(certIndicators).toEqual([
      'certificate-error-allow',
      'set-certificate-verify-proc-zero',
      'reject-unauthorized-false',
    ]);

    const openExternal = observations(result)
      .filter((finding) => finding.id.startsWith('electron_audit:obs:open-external-'))
      .map((finding) => finding.data);
    expect(openExternal).toHaveLength(2);
    expect(openExternal[0]).toMatchObject({ isLiteral: false, literalUrlScheme: null });
    expect(openExternal[1]).toMatchObject({
      isLiteral: true,
      literalUrlScheme: 'http',
      argument: "'http://example.com/help'",
    });

    const nodeIntegrationConclusion = conclusions(result).find(
      (finding) => finding.rule?.id === 'electron.web-preferences.node-integration',
    );
    expect(nodeIntegrationConclusion?.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'dist/main.js',
      location: webPreferencesPosition,
    });
    expect(nodeIntegrationConclusion?.references).toEqual(['electron_audit:obs:web-preferences-1']);
    expect(nodeIntegrationConclusion?.remediation?.steps?.length ?? 0).toBeGreaterThan(0);
    expect(
      nodeIntegrationConclusion?.remediation?.links?.every((link) => link.startsWith('https://')),
    ).toBe(true);

    const navigationConclusion = conclusions(result).find(
      (finding) => finding.rule?.id === 'electron.navigation.missing-will-navigate',
    );
    expect(navigationConclusion?.evidence[0]?.kind).toBe('file');
    expect(navigationConclusion?.evidence[0]?.source).toBe('dist/main.js');
    expect(navigationConclusion?.references).toEqual(['electron_audit:obs:navigation-1']);

    const packageObservation = observationById(result, 'electron_audit:obs:package');
    expect(packageObservation.kind).toBe('electron.package');
    expect(packageObservation.evidence[0]?.kind).toBe('json');
    expect(packageObservation.evidence[0]?.source).toBe('package.json');
  });

  it('clean electron fixture yields zero rule conclusions under default rules', async () => {
    const dir = createFixtureDir(CLEAN_FILES);
    const result = await runPhase3('electron_audit', dir, 'electron-app');
    expectValidResult(result);
    expectDirectoryMeta(result, dir, 'electron-app', 'electron');
    expect(result.data).toMatchObject({
      targetKind: 'electron-app',
      filesScanned: 4,
      filesSkipped: 0,
      truncated: false,
      asarEntriesScanned: null,
      asarEntriesSkipped: null,
      observations: {
        webPreferences: 1,
        csp: 1,
        contextBridge: 1,
        navigation: 1,
        openExternal: 1,
        certValidation: 0,
        autoUpdate: 1,
        secrets: 0,
      },
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 0,
    });
    expect(conclusions(result)).toHaveLength(0);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(result.findings.map((finding) => finding.id).sort()).toEqual([
      'electron_audit:obs:auto-update-1',
      'electron_audit:obs:context-bridge-1',
      'electron_audit:obs:csp-1',
      'electron_audit:obs:navigation-1',
      'electron_audit:obs:open-external-1',
      'electron_audit:obs:package',
      'electron_audit:obs:web-preferences-1',
    ]);
    assertObservationIdConventions(result, 'electron_audit');
    assertBoundedEvidence(result);
    expect(result.summary).toContain('0 conclusion(s)');
    expectNoRawSecrets(result, [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]);
  });
});

describe('phase 3 acceptance: ASAR archive targets', () => {
  it('vulnerable ASAR emits all 25 electron rules with archive entry evidence and no disk writes', async () => {
    const fixture = createAsarFixture(vulnerableAsarEntries(), 'app.asar');
    expect(readdirSync(fixture.dir)).toEqual(['app.asar']);
    const result = await runPhase3('electron_audit', fixture.path, 'asar-archive');
    expectValidResult(result);
    expectFileMeta(result, fixture.path, 'asar-archive', 'electron');
    expect(result.meta.tool).toBe('electron_audit');
    expect(result.data).toMatchObject({
      targetKind: 'asar-archive',
      filesScanned: 6,
      filesSkipped: 2,
      truncated: false,
      asarEntriesScanned: 6,
      asarEntriesSkipped: 2,
      observations: {
        webPreferences: 1,
        csp: 2,
        contextBridge: 1,
        navigation: 1,
        openExternal: 2,
        certValidation: 3,
        autoUpdate: 1,
        secrets: 8,
      },
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 31,
    });
    expect(Number(result.data?.['bytesRead'])).toBeGreaterThan(0);
    expect(result.limitations.some((line) => line.includes('node_modules'))).toBe(true);
    expect(result.limitations.some((line) => line.includes('text-like file allowlist'))).toBe(true);
    expect(readdirSync(fixture.dir)).toEqual(['app.asar']);
    expect(existsSync(path.join(fixture.dir, 'extracted'))).toBe(false);
    expectNoRawSecrets(result, [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]);
    assertObservationIdConventions(result, 'electron_audit');
    assertObservationOrder(result);
    assertBoundedEvidence(result);
    expect(observations(result)).toHaveLength(20);
    expect(conclusions(result)).toHaveLength(31);
    const checked = assertRuleConclusions(result, 'electron_audit', 'electron');
    expect(checked.findings).toHaveLength(31);
    expect(checked.uniqueRuleIds.sort()).toEqual([...EXPECTED_ELECTRON_RULE_IDS].sort());
    for (const finding of result.findings) {
      for (const evidence of finding.evidence) {
        expect(evidence.source.startsWith('app.asar:')).toBe(true);
      }
    }

    const main = VULNERABLE_FILES['dist/main.js'] ?? '';
    const webPreferencesPosition = lineColumnAt(main, main.indexOf('webPreferences'));
    const webPreferences = observationById(result, 'electron_audit:obs:web-preferences-1');
    expect(webPreferences.data).toMatchObject({
      file: 'app.asar:dist/main.js',
      line: webPreferencesPosition.line,
      column: webPreferencesPosition.column,
      nodeIntegration: true,
      contextIsolation: false,
    });
    expect(webPreferences.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'app.asar:dist/main.js',
      location: webPreferencesPosition,
    });

    const nodeIntegrationConclusion = conclusions(result).find(
      (finding) => finding.rule?.id === 'electron.web-preferences.node-integration',
    );
    expect(nodeIntegrationConclusion?.id).toBe(
      'electron_audit:rule:electron.web-preferences.node-integration',
    );
    expect(nodeIntegrationConclusion?.references).toEqual(['electron_audit:obs:web-preferences-1']);
    expect(nodeIntegrationConclusion?.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'app.asar:dist/main.js',
      location: webPreferencesPosition,
    });
    expect(nodeIntegrationConclusion?.evidence[0]?.snippet?.length ?? 0).toBeLessThanOrEqual(200);
    expect(nodeIntegrationConclusion?.remediation?.summary.trim().length ?? 0).toBeGreaterThan(0);
    expect(nodeIntegrationConclusion?.severity).toBe('high');
    expect(nodeIntegrationConclusion?.cwe).toEqual(['CWE-749']);
    expect(nodeIntegrationConclusion?.verification?.status).toBe('verified');

    const navConclusion = conclusions(result).find(
      (finding) => finding.rule?.id === 'electron.navigation.missing-will-navigate',
    );
    expect(navConclusion?.evidence[0]).toMatchObject({
      kind: 'file',
      source: 'app.asar:dist/main.js',
    });
  });

  it('clean ASAR yields zero rule conclusions under default rules', async () => {
    const fixture = createAsarFixture(cleanAsarEntries(), 'clean.asar');
    const result = await runPhase3('electron_audit', fixture.path, 'asar-archive');
    expectValidResult(result);
    expectFileMeta(result, fixture.path, 'asar-archive', 'electron');
    expect(result.data).toMatchObject({
      targetKind: 'asar-archive',
      filesScanned: 4,
      filesSkipped: 0,
      truncated: false,
      asarEntriesScanned: 4,
      asarEntriesSkipped: 0,
      observations: {
        webPreferences: 1,
        csp: 1,
        contextBridge: 1,
        navigation: 1,
        openExternal: 1,
        certValidation: 0,
        autoUpdate: 1,
        secrets: 0,
      },
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 0,
    });
    expect(conclusions(result)).toHaveLength(0);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    assertObservationIdConventions(result, 'electron_audit');
    expect(result.summary).toContain('0 conclusion(s)');
    expectNoRawSecrets(result, [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]);
  });

  it('rejects malformed ASAR headers with TARGET_REJECTED, actionable hint and no stack', async () => {
    const valid = buildAsar({ 'index.js': 'console.log(1);' });
    const cases: Array<{ name: string; buffer: Buffer }> = MALFORMED_ASAR_HEADER_KINDS.map(
      (kind) => ({ name: kind, buffer: MALFORMED_ASAR[kind]() }),
    );
    cases.push({
      name: 'truncated-header',
      buffer: valid.subarray(0, Math.floor(valid.length / 2)),
    });
    for (const testCase of cases) {
      const dir = createFixtureDir({ 'bad.asar': testCase.buffer });
      const asarPath = path.join(dir, 'bad.asar');
      const error = await expectWardError(runPhase3('electron_audit', asarPath, 'asar-archive'));
      expect(error.code, testCase.name).toBe('TARGET_REJECTED');
      expect(error.hint, testCase.name).toBe(ASAR_INVALID_HINT);
      expect(error.hint).toContain('electron-app');
      expect(typeof error.details?.['reason'], testCase.name).toBe('string');
      const payload = toErrorPayload(error);
      const serialized = JSON.stringify(payload);
      expect(serialized, testCase.name).not.toContain('stack');
      expect(serialized, testCase.name).not.toContain('    at ');
      expect(payload.error.code).toBe('TARGET_REJECTED');
      expect(payload.error.hint).toBe(ASAR_INVALID_HINT);
      const validation = await electronAdapter.validateTarget({
        path: asarPath,
        kind: 'asar-archive',
        raw: asarPath,
      });
      expect(validation.ok, testCase.name).toBe(false);
      if (!validation.ok) {
        expect(validation.error.code).toBe('TARGET_REJECTED');
        expect(validation.error.hint).toBe(ASAR_INVALID_HINT);
      }
    }
  });

  it('skips oversize, capped and out-of-bounds ASAR entries with truncation limitations', async () => {
    const bigContent = "const token = '" + FIXTURE_SECRETS.aws + "';\n// " + 'x'.repeat(2048);
    const smallContent = 'const ok = true;\n';
    const oversize = createAsarFixture(
      { 'big.js': bigContent, 'small.js': smallContent },
      'oversize.asar',
    );
    const oversizeResult = await runPhase3('electron_audit', oversize.path, 'asar-archive', {
      maxAsarEntryBytes: 1024,
    });
    expectValidResult(oversizeResult);
    expect(oversizeResult.data).toMatchObject({
      targetKind: 'asar-archive',
      filesScanned: 1,
      filesSkipped: 1,
      bytesRead: Buffer.byteLength(smallContent, 'utf8'),
      asarEntriesScanned: 1,
      asarEntriesSkipped: 1,
      truncated: true,
      observations: {
        webPreferences: 0,
        csp: 0,
        contextBridge: 0,
        navigation: 0,
        openExternal: 0,
        certValidation: 0,
        autoUpdate: 0,
        secrets: 0,
      },
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 0,
    });
    expect(oversizeResult.findings).toEqual([]);
    expect(
      oversizeResult.limitations.some((line) =>
        line.includes('larger than maxAsarEntryBytes=1024'),
      ),
    ).toBe(true);
    expect(oversizeResult.limitations.some((line) => line.includes('not partially read'))).toBe(
      true,
    );
    expect(serializeResult(oversizeResult)).not.toContain(FIXTURE_SECRETS.aws);

    const capped = createAsarFixture(
      { 'a.js': 'const a = 1;\n', 'b.js': 'const b = 2;\n', 'c.js': 'const c = 3;\n' },
      'cap.asar',
    );
    const cappedResult = await runPhase3('electron_audit', capped.path, 'asar-archive', {
      rules: 'none',
      maxAsarEntries: 1,
    });
    expectValidResult(cappedResult);
    expect(cappedResult.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 2,
      asarEntriesScanned: 1,
      asarEntriesSkipped: 2,
      truncated: true,
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(
      cappedResult.limitations.some((line) =>
        line.includes('Stopped scanning ASAR entries after maxAsarEntries=1 examined'),
      ),
    ).toBe(true);

    const outOfBoundsDir = createFixtureDir({ 'oob.asar': MALFORMED_ASAR.outOfBoundsEntry() });
    const outOfBounds = await runPhase3(
      'electron_audit',
      path.join(outOfBoundsDir, 'oob.asar'),
      'asar-archive',
    );
    expectValidResult(outOfBounds);
    expect(outOfBounds.data).toMatchObject({
      targetKind: 'asar-archive',
      filesScanned: 0,
      filesSkipped: 1,
      asarEntriesScanned: 0,
      asarEntriesSkipped: 1,
      bytesRead: 0,
      truncated: true,
    });
    expect(outOfBounds.findings).toEqual([]);
    expect(conclusions(outOfBounds)).toHaveLength(0);
    expect(
      outOfBounds.limitations.some((line) => line.includes('outside the archive bounds')),
    ).toBe(true);
    expect(serializeResult(outOfBounds)).not.toContain('"stack"');

    const valid = buildAsar({ 'index.js': 'console.log(1);' });
    const dataTruncatedDir = createFixtureDir({
      'data-truncated.asar': valid.subarray(0, valid.length - 3),
    });
    const dataTruncated = await runPhase3(
      'electron_audit',
      path.join(dataTruncatedDir, 'data-truncated.asar'),
      'asar-archive',
    );
    expectValidResult(dataTruncated);
    expect(dataTruncated.data).toMatchObject({
      filesScanned: 0,
      filesSkipped: 1,
      asarEntriesScanned: 0,
      asarEntriesSkipped: 1,
      truncated: true,
    });
    expect(dataTruncated.findings).toEqual([]);
    expect(
      dataTruncated.limitations.some(
        (line) =>
          line.includes('outside the archive bounds') ||
          line.includes('could not be read completely'),
      ),
    ).toBe(true);
  });

  it('skips unpacked ASAR entries and never reads their archive data', async () => {
    const fixture = createAsarFixture(
      {
        'dist/main.js': 'const ok = true;\n',
        'native/module.js': {
          content: "const apiKey = '" + FIXTURE_SECRETS.aws + "';\n",
          unpacked: true,
        },
      },
      'unpacked.asar',
    );
    const result = await runPhase3('electron_audit', fixture.path, 'asar-archive');
    expectValidResult(result);
    expect(result.data).toMatchObject({
      targetKind: 'asar-archive',
      filesScanned: 1,
      filesSkipped: 1,
      asarEntriesScanned: 1,
      asarEntriesSkipped: 1,
      bytesRead: Buffer.byteLength('const ok = true;\n', 'utf8'),
      truncated: false,
      observations: { secrets: 0 },
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 0,
    });
    expect(observations(result)).toHaveLength(0);
    expect(conclusions(result)).toHaveLength(0);
    expect(result.limitations.some((line) => line.includes('unpacked ASAR entry(ies)'))).toBe(true);
    expect(serializeResult(result)).not.toContain(FIXTURE_SECRETS.aws);
  });
});

describe('phase 3 acceptance: schema/validator agreement and round-trip', () => {
  it('validates every Phase 3 result shape against schema and validator and round-trips canonically', async () => {
    const frontendVulnerable = writeVulnerableFrontendRoot();
    const frontendClean = writeCleanFrontendRoot();
    const electronVulnerable = createFixtureDir(VULNERABLE_FILES);
    const electronClean = createFixtureDir(CLEAN_FILES);
    const asarVulnerable = createAsarFixture(vulnerableAsarEntries(), 'schema.asar');
    const asarClean = createAsarFixture(cleanAsarEntries(), 'schema-clean.asar');
    const bundleDir = createTempDir();
    writeFixtureTree(bundleDir, {
      'bundle.js': "const apiKey = '" + RAW_SECRETS.generic + "';\neval(input);\n",
    });
    const bundlePath = path.join(bundleDir, 'bundle.js');
    const runs: Array<{ tool: string; target: string; kind: string; args?: JsonObject }> = [
      { tool: 'frontend_audit', target: frontendVulnerable, kind: 'web-frontend' },
      { tool: 'frontend_audit', target: frontendClean, kind: 'web-frontend' },
      {
        tool: 'frontend_audit',
        target: frontendVulnerable,
        kind: 'web-frontend',
        args: { rules: 'none', maxFiles: 2 },
      },
      { tool: 'frontend_secret_scan', target: frontendVulnerable, kind: 'web-frontend' },
      { tool: 'frontend_secret_scan', target: frontendClean, kind: 'web-frontend' },
      { tool: 'frontend_audit', target: bundlePath, kind: 'javascript-bundle' },
      { tool: 'frontend_secret_scan', target: bundlePath, kind: 'javascript-bundle' },
      { tool: 'electron_audit', target: electronVulnerable, kind: 'electron-app' },
      { tool: 'electron_audit', target: electronClean, kind: 'electron-app' },
      {
        tool: 'electron_audit',
        target: electronVulnerable,
        kind: 'electron-app',
        args: { rules: 'electron' },
      },
      { tool: 'electron_audit', target: asarVulnerable.path, kind: 'asar-archive' },
      { tool: 'electron_audit', target: asarClean.path, kind: 'asar-archive' },
    ];
    for (const run of runs) {
      const result = await runPhase3(run.tool, run.target, run.kind, run.args);
      expectValidResult(result);
      assertObservationIdConventions(result, run.tool);
      const rawSecrets =
        run.tool === 'electron_audit'
          ? [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]
          : [RAW_SECRETS.aws, RAW_SECRETS.generic, RAW_SECRETS.mapSource];
      expectNoRawSecrets(result, rawSecrets);
      const serialized = serializeResult(result);
      expect(serialized).toBe(serializeResult(deserializeResult(serialized)));
      for (const finding of result.findings) {
        for (const evidence of finding.evidence) {
          expect(['file', 'string', 'address', 'json', 'location', 'http', 'tls']).toContain(
            evidence.kind,
          );
        }
        if (finding.findingType === 'conclusion') {
          expect(finding.rule).toBeDefined();
          expect(finding.severity).toBeDefined();
          expect(finding.cwe?.length ?? 0).toBeGreaterThan(0);
          expect(finding.remediation).toBeDefined();
          expect(finding.verification).toBeDefined();
          expect(finding.references?.length ?? 0).toBeGreaterThan(0);
        } else {
          expect(finding.rule).toBeUndefined();
        }
      }
    }
    const schemaText = readFileSync(
      new URL('../schema/ward-result.schema.json', import.meta.url),
      'utf8',
    );
    expect(schemaText).toContain(
      '"enum": ["file", "string", "address", "json", "location", "http", "tls"]',
    );
  });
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

function cliResultFromJson(stdout: string): ToolRunResult {
  expectSingleLineJson(stdout);
  const result = deserializeResult(stdout);
  expect(serializeResult(result) + '\n').toBe(stdout);
  expectValidResult(result, { fixedNow: false });
  return result;
}

describe('phase 3 acceptance: CLI end to end', () => {
  it('lists all 8 tools and 7 target kinds through tools/targets human and JSON output', async () => {
    const toolsHuman = await runCli(['tools']);
    expect(toolsHuman.status).toBe(0);
    expect(toolsHuman.stderr).toBe('');
    for (const name of [
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'go_binary_audit',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]) {
      expect(toolsHuman.stdout).toContain(name);
    }
    expect(toolsHuman.stdout).toContain('adapter: frontend');
    expect(toolsHuman.stdout).toContain('adapter: electron');

    const toolsJson = await runCli(['tools', '--json']);
    expect(toolsJson.status).toBe(0);
    expect(toolsJson.stderr).toBe('');
    const parsedTools = expectSingleLineJson(toolsJson.stdout) as {
      tools: Array<{
        adapterId: string;
        tool: { name: string };
        targetKinds: Array<{ id: string }>;
      }>;
    };
    expect(parsedTools.tools.map((entry) => entry.tool.name)).toEqual([
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'go_binary_audit',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]);
    const frontendAudit = parsedTools.tools.find((entry) => entry.tool.name === 'frontend_audit');
    expect(frontendAudit?.adapterId).toBe('frontend');
    expect(frontendAudit?.targetKinds.map((kind) => kind.id)).toEqual([
      'web-frontend',
      'javascript-bundle',
    ]);
    const electronAudit = parsedTools.tools.find((entry) => entry.tool.name === 'electron_audit');
    expect(electronAudit?.adapterId).toBe('electron');
    expect(electronAudit?.targetKinds.map((kind) => kind.id)).toEqual([
      'electron-app',
      'asar-archive',
    ]);

    const targetsJson = await runCli(['targets', '--json']);
    expect(targetsJson.status).toBe(0);
    expect(targetsJson.stderr).toBe('');
    const parsedTargets = expectSingleLineJson(targetsJson.stdout) as {
      targets: Array<{ adapterId: string; kind: { id: string; source?: string }; tools: string[] }>;
    };
    expect(parsedTargets.targets.map((entry) => entry.kind.id)).toEqual([
      'asar-archive',
      'electron-app',
      'generic-file',
      'go-binary',
      'javascript-bundle',
      'server-config',
      'web-frontend',
      'website',
    ]);
    const targetById = new Map(
      parsedTargets.targets.map((entry) => [entry.kind.id, entry] as const),
    );
    expect(targetById.get('web-frontend')).toMatchObject({
      adapterId: 'frontend',
      tools: ['frontend_audit', 'frontend_secret_scan'],
      kind: { source: 'directory' },
    });
    expect(targetById.get('javascript-bundle')).toMatchObject({
      adapterId: 'frontend',
      tools: ['frontend_audit', 'frontend_secret_scan'],
      kind: { source: 'file' },
    });
    expect(targetById.get('electron-app')).toMatchObject({
      adapterId: 'electron',
      tools: ['electron_audit'],
      kind: { source: 'directory' },
    });
    expect(targetById.get('asar-archive')).toMatchObject({
      adapterId: 'electron',
      tools: ['electron_audit'],
      kind: { source: 'file' },
    });
  });

  it('frontend_audit human and --json output include conclusions, evidence and remediation', async () => {
    const root = writeVulnerableFrontendRoot();
    const human = await runCli([
      'run',
      'frontend_audit',
      '--target',
      root,
      '--kind',
      'web-frontend',
    ]);
    expect(human.status).toBe(0);
    expect(human.stderr).toBe('');
    expect(human.stdout).toContain('Tool: frontend_audit');
    expect(human.stdout).toContain('frontend_audit:rule:frontend.pattern.eval');
    expect(human.stdout).toMatch(/^\s+severity: \S+/m);
    expect(human.stdout).toMatch(/^\s+rule: frontend\.pattern\.eval \(pack frontend v1\.0\.0\)$/m);
    expect(human.stdout).toMatch(/^\s+remediation: \S+/m);
    expect(human.stdout).toMatch(/^\s+step: \S+/m);
    expect(human.stdout).toMatch(/^\s+link: https:\/\//m);
    expect(human.stdout).toContain('frontend_audit:obs:secret-1');
    expect(human.stdout).toContain('AKIA\u202645');
    for (const raw of ALL_RAW_SECRETS) expect(human.stdout).not.toContain(raw);

    const json = await runCli([
      'run',
      'frontend_audit',
      '--target',
      root,
      '--kind',
      'web-frontend',
      '--json',
    ]);
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    const result = cliResultFromJson(json.stdout);
    expect(result.meta.tool).toBe('frontend_audit');
    expect(result.meta.target.kind).toBe('web-frontend');
    expect(result.meta.target.adapter).toBe('frontend');
    expect(result.data?.['rulesEvaluated']).toBe(BUILTIN_RULE_COUNT);
    expect(result.data?.['rulesMatched']).toBe(35);
    expect(result.data?.['rulePacks']).toEqual([
      { id: 'website', version: '1.1.0' },
      { id: 'frontend', version: '1.0.0' },
      { id: 'electron', version: '1.0.0' },
      { id: 'server-config', version: '1.0.0' },
      { id: 'generic-secrets', version: '1.0.0' },
      { id: 'go-binary', version: '1.0.0' },
    ]);
    expect(conclusions(result)).toHaveLength(35);
    assertRuleConclusions(result, 'frontend_audit', 'frontend');
    expectNoRawSecrets(result, ALL_RAW_SECRETS);
  }, 15000);

  it('frontend_secret_scan and javascript-bundle JSON output round-trip and validate', async () => {
    const root = writeVulnerableFrontendRoot();
    const scan = await runCli([
      'run',
      'frontend_secret_scan',
      '--target',
      root,
      '--kind',
      'web-frontend',
      '--json',
    ]);
    expect(scan.status).toBe(0);
    expect(scan.stderr).toBe('');
    const scanResult = cliResultFromJson(scan.stdout);
    expect(scanResult.meta.tool).toBe('frontend_secret_scan');
    expect(scanResult.data?.['secretsFound']).toBe(12);
    expect(scanResult.data?.['rulesMatched']).toBe(12);
    expect(observations(scanResult)).toHaveLength(12);
    expect(conclusions(scanResult)).toHaveLength(12);
    expectNoRawSecrets(scanResult, ALL_RAW_SECRETS);

    const bundleDir = createTempDir();
    writeFixtureTree(bundleDir, {
      'bundle.js': "const apiKey = '" + RAW_SECRETS.generic + "';\neval(input);\n",
    });
    const bundlePath = path.join(bundleDir, 'bundle.js');
    const bundle = await runCli([
      'run',
      'frontend_audit',
      '--target',
      bundlePath,
      '--kind',
      'javascript-bundle',
      '--args',
      JSON.stringify({ rules: 'frontend' }),
      '--json',
    ]);
    expect(bundle.status).toBe(0);
    expect(bundle.stderr).toBe('');
    const bundleResult = cliResultFromJson(bundle.stdout);
    expect(bundleResult.meta.target.kind).toBe('javascript-bundle');
    expect(bundleResult.meta.target.adapter).toBe('frontend');
    expect(typeof bundleResult.meta.target.sizeBytes).toBe('number');
    expect(bundleResult.meta.target.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(bundleResult.data?.['rulePacks']).toEqual([{ id: 'frontend', version: '1.0.0' }]);
    expect(bundleResult.data?.['rulesEvaluated']).toBe(17);
    expect(conclusions(bundleResult)).toHaveLength(2);
    expect(
      conclusions(bundleResult).every((finding) => finding.evidence[0]?.source === 'bundle.js'),
    ).toBe(true);
    expectNoRawSecrets(bundleResult, [RAW_SECRETS.generic]);
  }, 15000);

  it('electron_audit human and --json output for electron-app and asar-archive', async () => {
    const dir = createFixtureDir(VULNERABLE_FILES);
    const human = await runCli([
      'run',
      'electron_audit',
      '--target',
      dir,
      '--kind',
      'electron-app',
    ]);
    expect(human.status).toBe(0);
    expect(human.stderr).toBe('');
    expect(human.stdout).toContain('Tool: electron_audit');
    expect(human.stdout).toContain('electron_audit:rule:electron.web-preferences.node-integration');
    expect(human.stdout).toMatch(/^\s+severity: \S+/m);
    expect(human.stdout).toMatch(
      /^\s+rule: electron\.web-preferences\.node-integration \(pack electron v1\.0\.0\)$/m,
    );
    expect(human.stdout).toMatch(/^\s+remediation: \S+/m);
    expect(human.stdout).toMatch(/^\s+step: \S+/m);
    expect(human.stdout).toMatch(/^\s+link: https:\/\//m);
    for (const raw of [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]) {
      expect(human.stdout).not.toContain(raw);
    }

    const json = await runCli([
      'run',
      'electron_audit',
      '--target',
      dir,
      '--kind',
      'electron-app',
      '--json',
    ]);
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    const result = cliResultFromJson(json.stdout);
    expect(result.meta.target.kind).toBe('electron-app');
    expect(result.meta.target.adapter).toBe('electron');
    expect(result.data?.['rulesEvaluated']).toBe(BUILTIN_RULE_COUNT);
    expect(result.data?.['rulesMatched']).toBe(31);
    expect(result.data?.['asarEntriesScanned']).toBeNull();
    expect(conclusions(result)).toHaveLength(31);
    assertRuleConclusions(result, 'electron_audit', 'electron');
    expectNoRawSecrets(result, [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]);

    const asarFixture = createAsarFixture(vulnerableAsarEntries(), 'cli.asar');
    const asarJson = await runCli([
      'run',
      'electron_audit',
      '--target',
      asarFixture.path,
      '--kind',
      'asar-archive',
      '--json',
    ]);
    expect(asarJson.status).toBe(0);
    expect(asarJson.stderr).toBe('');
    const asarResult = cliResultFromJson(asarJson.stdout);
    expect(asarResult.meta.target.kind).toBe('asar-archive');
    expect(asarResult.meta.target.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(asarResult.data?.['asarEntriesScanned']).toBe(6);
    expect(asarResult.data?.['asarEntriesSkipped']).toBe(2);
    expect(conclusions(asarResult)).toHaveLength(31);
    assertRuleConclusions(asarResult, 'electron_audit', 'electron');
    expectNoRawSecrets(asarResult, [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]);
  }, 15000);

  it('CLI rules selection, kind errors and rules errors use documented exit codes', async () => {
    const root = writeVulnerableFrontendRoot();
    const none = await runCli([
      'run',
      'frontend_audit',
      '--target',
      root,
      '--kind',
      'web-frontend',
      '--args',
      JSON.stringify({ rules: 'none' }),
      '--json',
    ]);
    expect(none.status).toBe(0);
    expect(none.stderr).toBe('');
    const noneResult = cliResultFromJson(none.stdout);
    expect(conclusions(noneResult)).toHaveLength(0);
    expect(noneResult.data?.['rulePacks']).toEqual([]);
    expect(noneResult.data?.['rulesEvaluated']).toBe(0);
    expect(noneResult.data?.['rulesMatched']).toBe(0);
    for (const finding of noneResult.findings) {
      expect(finding.findingType).toBe('observation');
    }

    const unknownRules = await runCli([
      'run',
      'frontend_audit',
      '--target',
      root,
      '--kind',
      'web-frontend',
      '--args',
      JSON.stringify({ rules: 'no-such-rule' }),
      '--json',
    ]);
    expect(unknownRules.status).toBe(2);
    expect(unknownRules.stdout).toBe('');
    const unknownPayload = expectErrorPayload(unknownRules.stderr);
    expect(unknownPayload.error.code).toBe('INVALID_ARGUMENT');
    expect(unknownPayload.error.hint).toContain(
      'Available rule packs: website (43 rules), frontend (17 rules), electron (25 rules), server-config (53 rules), generic-secrets (4 rules), go-binary (5 rules).',
    );
    expect(unknownPayload.error.hint).toContain('details.availableRules');
    expect(unknownPayload.error.hint).not.toContain('frontend.secret.private-key');
    expect(unknownPayload.error.details?.['availableRules']).toEqual(BUILTIN_RULE_IDS);
    expect(unknownPayload.error.details?.['availablePacks']).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
      'go-binary',
    ]);

    const badArgs = await runCli([
      'run',
      'electron_audit',
      '--target',
      createFixtureDir(CLEAN_FILES),
      '--kind',
      'electron-app',
      '--args',
      JSON.stringify({ rules: 'none', maxFiles: 0 }),
      '--json',
    ]);
    expect(badArgs.status).toBe(2);
    expect(badArgs.stdout).toBe('');
    expect(expectErrorPayload(badArgs.stderr).error.code).toBe('INVALID_ARGUMENT');

    const bundleDir = createTempDir();
    writeFixtureTree(bundleDir, { 'bundle.js': 'eval(x);\n' });
    const bundlePath = path.join(bundleDir, 'bundle.js');
    const missingKindFile = await runCli([
      'run',
      'frontend_audit',
      '--target',
      bundlePath,
      '--json',
    ]);
    expect(missingKindFile.status).toBe(2);
    expect(missingKindFile.stdout).toBe('');
    const missingKindFilePayload = expectErrorPayload(missingKindFile.stderr);
    expect(missingKindFilePayload.error.code).toBe('INVALID_ARGUMENT');
    expect(missingKindFilePayload.error.details).toMatchObject({
      field: 'kind',
      tool: 'frontend_audit',
      allowedKinds: ['web-frontend', 'javascript-bundle'],
    });
    expect(missingKindFilePayload.error.hint).toContain('--kind');
    expect(missingKindFilePayload.error.hint).toContain('web-frontend');
    expect(missingKindFilePayload.error.hint).toContain('javascript-bundle');

    const missingKindDir = await runCli(['run', 'frontend_audit', '--target', root, '--json']);
    expect(missingKindDir.status).toBe(2);
    expect(missingKindDir.stdout).toBe('');
    const missingKindDirPayload = expectErrorPayload(missingKindDir.stderr);
    expect(missingKindDirPayload.error.code).toBe('INVALID_ARGUMENT');
    expect(missingKindDirPayload.error.details).toMatchObject({
      field: 'kind',
      tool: 'frontend_audit',
      allowedKinds: ['web-frontend', 'javascript-bundle'],
    });

    const unknownKind = await runCli([
      'run',
      'frontend_audit',
      '--target',
      bundlePath,
      '--kind',
      'bogus-kind',
      '--json',
    ]);
    expect(unknownKind.status).toBe(3);
    expect(unknownKind.stdout).toBe('');
    const unknownKindPayload = expectErrorPayload(unknownKind.stderr);
    expect(unknownKindPayload.error.code).toBe('TARGET_UNSUPPORTED');
    expect(unknownKindPayload.error.hint).toContain('Known target kinds');
    expect(unknownKindPayload.error.hint).toContain('web-frontend');

    const wrongKind = await runCli([
      'run',
      'electron_audit',
      '--target',
      root,
      '--kind',
      'web-frontend',
      '--json',
    ]);
    expect(wrongKind.status).toBe(4);
    expect(wrongKind.stdout).toBe('');
    const wrongKindPayload = expectErrorPayload(wrongKind.stderr);
    expect(wrongKindPayload.error.code).toBe('TOOL_NOT_FOUND');
    expect(wrongKindPayload.error.details?.['availableTools']).toEqual([
      'frontend_audit',
      'frontend_secret_scan',
    ]);

    const badAsarDir = createFixtureDir({ 'bad.asar': MALFORMED_ASAR.invalidJson() });
    const badAsar = await runCli([
      'run',
      'electron_audit',
      '--target',
      path.join(badAsarDir, 'bad.asar'),
      '--kind',
      'asar-archive',
      '--json',
    ]);
    expect(badAsar.status).toBe(3);
    expect(badAsar.stdout).toBe('');
    const badAsarPayload = expectErrorPayload(badAsar.stderr);
    expect(badAsarPayload.error.code).toBe('TARGET_REJECTED');
    expect(badAsarPayload.error.hint).toBe(ASAR_INVALID_HINT);
    expect(badAsarPayload.error.details?.['reason']).toBe('invalid-json');
  }, 15000);

  it('keeps Phase 1 generic_strings_extract behavior unchanged', async () => {
    const dir = createTempDir();
    writeFixtureTree(dir, {
      'sample.bin': 'WARD_TOOL_PROBE_STRING\u0000\u0001more',
      'other.bin': 'OTHER_SAMPLE',
    });
    const samplePath = path.join(dir, 'sample.bin');
    const auto = await runCli(['run', 'generic_strings_extract', '--target', samplePath, '--json']);
    expect(auto.status).toBe(0);
    expect(auto.stderr).toBe('');
    const autoResult = cliResultFromJson(auto.stdout);
    expect(autoResult.meta.tool).toBe('generic_strings_extract');
    expect(autoResult.meta.adapter).toBe('generic-strings');
    expect(autoResult.meta.target.kind).toBe('generic-file');
    expect(autoResult.findings.length).toBeGreaterThan(0);
    expect(autoResult.findings.every((finding) => finding.findingType === 'observation')).toBe(
      true,
    );
    expect(JSON.stringify(autoResult)).toContain('WARD_TOOL_PROBE_STRING');
    expect(JSON.stringify(autoResult)).not.toContain('OTHER_SAMPLE');

    const explicit = await runCli([
      'run',
      'generic_strings_extract',
      '--target',
      samplePath,
      '--kind',
      'generic-file',
      '--json',
    ]);
    expect(explicit.status).toBe(0);
    expect(explicit.stderr).toBe('');
    const explicitResult = deserializeResult(explicit.stdout);
    expectValidResult(explicitResult, { fixedNow: false });
    const withoutTiming = (value: ToolRunResult): ToolRunResult => ({
      ...value,
      meta: { ...value.meta, timestamp: '<timestamp>', durationMs: 0 },
      findings: value.findings.map((finding) => ({
        ...finding,
        meta: { ...finding.meta, timestamp: '<timestamp>' },
      })),
    });
    expect(withoutTiming(explicitResult)).toEqual(withoutTiming(autoResult));

    const dirError = await runCli(['run', 'generic_strings_extract', '--target', dir, '--json']);
    expect(dirError.status).toBe(3);
    expect(dirError.stdout).toBe('');
    expect(expectErrorPayload(dirError.stderr).error.code).toBe('TARGET_NOT_A_FILE');
  }, 15000);
});

describe('phase 3 acceptance: MCP stdio end to end', () => {
  let client: Client;

  beforeAll(async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    client = new Client({ name: 'ward-phase3-acceptance-test', version: '0.0.0' });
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

  it('tools/list includes all 8 tools dynamically with consistent descriptors and annotations', async () => {
    const listed = await client.listTools();
    const names = listed.tools.map((tool) => tool.name);
    expect(names).toHaveLength(9);
    expect([...names].sort()).toEqual([
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'go_binary_audit',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]);
    const catalog = listTools();
    expect(catalog.map((entry) => entry.tool.name)).toEqual(names);

    for (const entry of catalog) {
      const mcpTool = listed.tools.find((tool) => tool.name === entry.tool.name);
      if (mcpTool === undefined) throw new Error('Missing MCP tool ' + entry.tool.name);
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
      expect(required).toEqual([
        'target',
        ...(entry.targetKinds.every((kind) => kind.requiresExplicitKind) ? ['kind'] : []),
        ...((descriptor.inputSchema['required'] as string[] | undefined) ?? []),
      ]);
      const properties = (schema.properties ?? {}) as Record<string, JsonObject>;
      expect(properties).toHaveProperty('target');
      expect(properties).toHaveProperty('kind');
      const descriptorProperties = descriptor.inputSchema['properties'] as Record<
        string,
        JsonObject
      >;
      for (const [key, value] of Object.entries(descriptorProperties)) {
        expect(properties[key]).toEqual(value);
      }
      const isWebsite =
        entry.tool.name === 'website_audit' || entry.tool.name === 'website_tls_audit';
      expect(mcpTool.annotations?.readOnlyHint).toBe(true);
      expect(mcpTool.annotations?.destructiveHint).toBe(false);
      expect(mcpTool.annotations?.idempotentHint).toBe(true);
      expect(mcpTool.annotations?.openWorldHint).toBe(isWebsite);
      if (!isWebsite) {
        expect(properties).not.toHaveProperty('scope');
      }
    }
  });

  it('tools/call frontend_audit and frontend_secret_scan return valid structured results', async () => {
    const root = writeVulnerableFrontendRoot();
    const audit = await client.callTool({
      name: 'frontend_audit',
      arguments: { target: root, kind: 'web-frontend' },
    });
    const parsedAudit = expectMcpSuccess(audit);
    expect(parsedAudit.meta.tool).toBe('frontend_audit');
    expect(parsedAudit.meta.target.kind).toBe('web-frontend');
    expect(parsedAudit.data?.['rulesEvaluated']).toBe(BUILTIN_RULE_COUNT);
    expect(parsedAudit.data?.['rulesMatched']).toBe(35);
    expect(parsedAudit.data?.['rulePacks']).toEqual([
      { id: 'website', version: '1.1.0' },
      { id: 'frontend', version: '1.0.0' },
      { id: 'electron', version: '1.0.0' },
      { id: 'server-config', version: '1.0.0' },
      { id: 'generic-secrets', version: '1.0.0' },
      { id: 'go-binary', version: '1.0.0' },
    ]);
    expect(conclusions(parsedAudit)).toHaveLength(35);
    const checked = assertRuleConclusions(parsedAudit, 'frontend_audit', 'frontend');
    expect(checked.findings).toHaveLength(35);
    expectNoRawSecrets(parsedAudit, ALL_RAW_SECRETS);

    const scan = await client.callTool({
      name: 'frontend_secret_scan',
      arguments: { target: root, kind: 'web-frontend' },
    });
    const parsedScan = expectMcpSuccess(scan);
    expect(parsedScan.meta.tool).toBe('frontend_secret_scan');
    expect(parsedScan.data?.['secretsFound']).toBe(12);
    expect(parsedScan.data?.['rulesMatched']).toBe(12);
    expect(observations(parsedScan)).toHaveLength(12);
    expect(conclusions(parsedScan)).toHaveLength(12);
    expectNoRawSecrets(parsedScan, ALL_RAW_SECRETS);

    const none = await client.callTool({
      name: 'frontend_audit',
      arguments: { target: root, kind: 'web-frontend', rules: 'none' },
    });
    const parsedNone = expectMcpSuccess(none);
    expect(conclusions(parsedNone)).toHaveLength(0);
    expect(parsedNone.data?.['rulePacks']).toEqual([]);
    expect(parsedNone.data?.['rulesEvaluated']).toBe(0);
    expect(parsedNone.data?.['rulesMatched']).toBe(0);

    const selected = await client.callTool({
      name: 'frontend_audit',
      arguments: { target: root, kind: 'web-frontend', rules: 'frontend' },
    });
    const parsedSelected = expectMcpSuccess(selected);
    expect(parsedSelected.data?.['rulePacks']).toEqual([{ id: 'frontend', version: '1.0.0' }]);
    expect(parsedSelected.data?.['rulesEvaluated']).toBe(17);
    expect(parsedSelected.data?.['rulesMatched']).toBe(35);
    expect(conclusions(parsedSelected)).toHaveLength(35);
  }, 15000);

  it('tools/call electron_audit returns valid structured results for electron-app and asar-archive', async () => {
    const dir = createFixtureDir(VULNERABLE_FILES);
    const appResult = await client.callTool({
      name: 'electron_audit',
      arguments: { target: dir, kind: 'electron-app' },
    });
    const parsedApp = expectMcpSuccess(appResult);
    expect(parsedApp.meta.tool).toBe('electron_audit');
    expect(parsedApp.meta.target.kind).toBe('electron-app');
    expect(parsedApp.data?.['rulesEvaluated']).toBe(BUILTIN_RULE_COUNT);
    expect(parsedApp.data?.['rulesMatched']).toBe(31);
    expect(parsedApp.data?.['asarEntriesScanned']).toBeNull();
    expect(conclusions(parsedApp)).toHaveLength(31);
    const checked = assertRuleConclusions(parsedApp, 'electron_audit', 'electron');
    expect(checked.findings).toHaveLength(31);
    expectNoRawSecrets(parsedApp, [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]);

    const asarFixture = createAsarFixture(vulnerableAsarEntries(), 'mcp.asar');
    const asarResult = await client.callTool({
      name: 'electron_audit',
      arguments: { target: asarFixture.path, kind: 'asar-archive' },
    });
    const parsedAsar = expectMcpSuccess(asarResult);
    expect(parsedAsar.meta.target.kind).toBe('asar-archive');
    expect(parsedAsar.data?.['asarEntriesScanned']).toBe(6);
    expect(parsedAsar.data?.['asarEntriesSkipped']).toBe(2);
    expect(parsedAsar.data?.['rulesEvaluated']).toBe(BUILTIN_RULE_COUNT);
    expect(parsedAsar.data?.['rulesMatched']).toBe(31);
    expect(conclusions(parsedAsar)).toHaveLength(31);
    assertRuleConclusions(parsedAsar, 'electron_audit', 'electron');
    expectNoRawSecrets(parsedAsar, [...RAW_FIXTURE_SECRETS, FIXTURE_PEM_END]);
  }, 15000);

  it('tools/call error paths return canonical error payloads for bad rules, targets and kinds', async () => {
    const root = writeVulnerableFrontendRoot();
    const unknownRules = await client.callTool({
      name: 'frontend_audit',
      arguments: { target: root, kind: 'web-frontend', rules: 'no-such-rule' },
    });
    const unknownPayload = expectMcpError(unknownRules, 'INVALID_ARGUMENT');
    expect(unknownPayload.error.hint).toContain(
      'Available rule packs: website (43 rules), frontend (17 rules), electron (25 rules), server-config (53 rules), generic-secrets (4 rules), go-binary (5 rules).',
    );
    expect(unknownPayload.error.hint).toContain('details.availableRules');
    expect(unknownPayload.error.hint).not.toContain('web.headers.missing-hsts');
    expect(unknownPayload.error.details?.['availableRules']).toEqual(BUILTIN_RULE_IDS);
    expect(unknownPayload.error.details?.['availablePacks']).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
      'go-binary',
    ]);

    const missingTarget = await client.callTool({
      name: 'frontend_audit',
      arguments: { target: path.join(createTempDir(), 'missing'), kind: 'web-frontend' },
    });
    expectMcpError(missingTarget, 'TARGET_NOT_FOUND');

    const badAsarDir = createFixtureDir({ 'bad.asar': MALFORMED_ASAR.outOfBoundsEntry() });
    const outOfBounds = await client.callTool({
      name: 'electron_audit',
      arguments: { target: path.join(badAsarDir, 'bad.asar'), kind: 'asar-archive' },
    });
    const parsedOutOfBounds = expectMcpSuccess(outOfBounds);
    expect(parsedOutOfBounds.data?.['truncated']).toBe(true);
    expect(parsedOutOfBounds.data?.['asarEntriesSkipped']).toBe(1);
    expect(parsedOutOfBounds.findings).toEqual([]);

    const badAsarDir2 = createFixtureDir({ 'bad.asar': MALFORMED_ASAR.unsupportedEntryShape() });
    const invalidAsar = await client.callTool({
      name: 'electron_audit',
      arguments: { target: path.join(badAsarDir2, 'bad.asar'), kind: 'asar-archive' },
    });
    const invalidAsarPayload = expectMcpError(invalidAsar, 'TARGET_REJECTED');
    expect(invalidAsarPayload.error.hint).toBe(ASAR_INVALID_HINT);

    const bundleDir = createTempDir();
    writeFixtureTree(bundleDir, { 'bundle.js': 'eval(x);\n' });
    const missingKind = await client.callTool({
      name: 'frontend_audit',
      arguments: { target: path.join(bundleDir, 'bundle.js') },
    });
    expect(expectMcpError(missingKind, 'INVALID_ARGUMENT').error.hint).toContain(
      'javascript-bundle',
    );

    const dirWithoutKind = await client.callTool({
      name: 'frontend_audit',
      arguments: { target: root },
    });
    expect(expectMcpError(dirWithoutKind, 'INVALID_ARGUMENT').error.hint).toContain('web-frontend');

    const badArgs = await client.callTool({
      name: 'electron_audit',
      arguments: {
        target: createFixtureDir(CLEAN_FILES),
        kind: 'electron-app',
        rules: 'none',
        maxAsarEntries: 0,
      },
    });
    expectMcpError(badArgs, 'INVALID_ARGUMENT');
  }, 15000);
});
