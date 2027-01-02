import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  GO_BINARY_ADAPTER_ID,
  GO_BINARY_KIND,
  GO_BINARY_OBSERVATION_CAP_LIMITATION,
  GO_BINARY_PACK_ID,
  GO_BINARY_PACK_VERSION,
  GO_BINARY_TOOL,
  MAX_GO_BINARY_FIELD_LENGTH,
  MAX_GO_BINARY_MODULES,
  MAX_GO_BINARY_OBSERVATIONS,
  MAX_GO_BINARY_PARSE_ERROR_DETAILS,
  goBinaryAdapter,
  goBinaryAuditTool,
} from '../src/adapters/go-binary/index.js';
import { GO_BUILDINFO_MAGIC, inspectGoBinary } from '../src/adapters/go-binary/parser.js';
import { builtinAdapters } from '../src/adapters/index.js';
import { WardError } from '../src/core/errors.js';
import {
  listTargets,
  listTools,
  runTool,
  serializeResult,
  validateToolRunResult,
} from '../src/core/index.js';
import type { Finding, JsonObject, JsonValue, ToolRunResult } from '../src/core/index.js';
import { FACT_KINDS } from '../src/rules/facts.js';
import { getBuiltinRulePacks } from '../src/rules/index.js';
import {
  ALL_FIXTURE_RAW_SECRETS,
  FIXTURE_RAW_SECRETS,
  FIXTURE_TOOLCHAIN,
  buildElfFixture,
  buildFatMachOFixture,
  buildMachOFixture,
  buildPeFixture,
  cleanupGoBinaryTempDir,
  createGoBinaryTempDir,
  encodeBuildInfo,
  encodeLegacyBuildInfo,
  writeGoBinaryFixture,
} from './go-binary-fixtures.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const tempDirs: string[] = [];

function tempDir(): string {
  const dir = createGoBinaryTempDir();
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) cleanupGoBinaryTempDir(dir);
  }
});

function runGoBinary(
  target: string,
  args?: JsonObject,
  kind: string | null = GO_BINARY_KIND,
): Promise<ToolRunResult> {
  return runTool(
    {
      tool: GO_BINARY_TOOL,
      target,
      ...(kind === null ? {} : { kind }),
      ...(args === undefined ? {} : { args }),
    },
    { now: () => FIXED_NOW },
  );
}

function dataOf(result: ToolRunResult): JsonObject {
  if (typeof result.data !== 'object' || result.data === null || Array.isArray(result.data)) {
    throw new Error('Missing result.data');
  }
  return result.data;
}

function recordOf(value: JsonValue, label: string): Record<string, JsonValue> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('Expected object for ' + label);
  }
  return value;
}

function observations(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'observation');
}

function conclusions(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'conclusion');
}

function allSnippets(values: unknown): string[] {
  const snippets: string[] = [];
  function visit(value: unknown): void {
    if (Array.isArray(value)) {
      for (const entry of value) visit(entry);
      return;
    }
    if (typeof value === 'object' && value !== null) {
      for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
        if (key === 'snippet' && typeof entry === 'string') snippets.push(entry);
        else visit(entry);
      }
    }
  }
  visit(values);
  return snippets;
}

function expectNoRawValues(value: unknown, rawValues: readonly string[]): void {
  const serialized = typeof value === 'string' ? value : JSON.stringify(value);
  for (const rawValue of rawValues) {
    expect(serialized, 'raw value leaked: ' + rawValue).not.toContain(rawValue);
  }
}

async function runError(
  target: string,
  kind: string | null = GO_BINARY_KIND,
  args?: JsonObject,
): Promise<WardError> {
  const error = await runGoBinary(target, args, kind).catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(WardError);
  return error as WardError;
}

describe('go-binary adapter registration and catalog', () => {
  it('registers the go-binary adapter, explicit target kind and go_binary_audit tool', () => {
    expect(goBinaryAdapter.id).toBe(GO_BINARY_ADAPTER_ID);
    expect(goBinaryAdapter.name).toBe('Go binary buildinfo audit');
    expect(goBinaryAdapter.externalTools).toEqual([]);
    expect(goBinaryAdapter.detect?.({ path: '/x/app', raw: '/x/app' })).toBe(0);
    expect(goBinaryAdapter.targetKinds).toEqual([
      {
        id: GO_BINARY_KIND,
        label: 'Go binary',
        description:
          'Single local Go 1.18+ executable (ELF, Mach-O including fat/universal or PE) audited offline and read-only via its inline buildinfo; pass --kind go-binary explicitly.',
        requiresExplicitKind: true,
      },
    ]);
    expect(goBinaryAdapter.targetKinds[0]?.source).toBeUndefined();
    expect(goBinaryAdapter.tools).toEqual([goBinaryAuditTool]);
    expect(builtinAdapters).toContain(goBinaryAdapter);
    expect(builtinAdapters[builtinAdapters.length - 1]).toBe(goBinaryAdapter);

    expect(goBinaryAuditTool.name).toBe(GO_BINARY_TOOL);
    expect(goBinaryAuditTool.readOnly).toBe(true);
    expect(goBinaryAuditTool.description).toContain('Go 1.18+');
    expect(goBinaryAuditTool.returns).toContain('go_binary_audit:obs:buildinfo');
    expect(goBinaryAuditTool.returns).toContain('go_binary_audit:rule:<rule-id>');
    expect(goBinaryAuditTool.inputSchema['type']).toBe('object');
    expect(goBinaryAuditTool.inputSchema['additionalProperties']).toBe(false);
    const properties = recordOf(
      goBinaryAuditTool.inputSchema['properties'] as JsonValue,
      'inputSchema.properties',
    );
    expect(Object.keys(properties).sort()).toEqual(['maxModules', 'rules']);
    const maxModules = recordOf(properties['maxModules'] as JsonValue, 'maxModules');
    expect(maxModules).toMatchObject({
      type: 'integer',
      minimum: 1,
      maximum: MAX_GO_BINARY_MODULES,
      default: 1000,
    });
    const rules = recordOf(properties['rules'] as JsonValue, 'rules');
    expect(rules['oneOf']).toEqual([
      { type: 'string', minLength: 1 },
      {
        type: 'array',
        minItems: 1,
        maxItems: 50,
        items: { type: 'string', minLength: 1 },
      },
    ]);
    expect(goBinaryAuditTool.limitations.length).toBeGreaterThanOrEqual(8);

    const targets = listTargets();
    expect(targets).toHaveLength(8);
    const targetEntry = targets.find((entry) => entry.kind.id === GO_BINARY_KIND);
    expect(targetEntry?.adapterId).toBe(GO_BINARY_ADAPTER_ID);
    expect(targetEntry?.kind.requiresExplicitKind).toBe(true);
    expect(targetEntry?.tools).toEqual([GO_BINARY_TOOL]);

    const tools = listTools();
    expect(tools).toHaveLength(9);
    const toolEntry = tools.find((entry) => entry.tool.name === GO_BINARY_TOOL);
    expect(toolEntry?.adapterId).toBe(GO_BINARY_ADAPTER_ID);
    expect(toolEntry?.targetKinds.map((kind) => kind.id)).toEqual([GO_BINARY_KIND]);
  });

  it('does not steal automatic generic-file detection', async () => {
    const dir = tempDir();
    const fixture = buildElfFixture();
    const filePath = writeGoBinaryFixture(dir, 'ward-demo', fixture.buffer);
    const generic = await runTool({
      tool: 'generic_strings_extract',
      target: filePath,
      args: { minLength: 8, maxResults: 5 },
    });
    expect(generic.meta.target.kind).toBe('generic-file');
    expect(generic.meta.adapter).toBe('generic-strings');
  });
});

describe('go-binary target validation and error mapping', () => {
  it('requires explicit kind and maps missing paths, directories and unsupported targets', async () => {
    const dir = tempDir();
    const valid = writeGoBinaryFixture(dir, 'valid', buildElfFixture().buffer);

    const noKind = await runError(valid, null);
    expect(noKind.code).toBe('INVALID_ARGUMENT');
    expect(noKind.hint).toContain('go-binary');

    const missing = await runError(path.join(dir, 'missing.bin'), GO_BINARY_KIND);
    expect(missing.code).toBe('TARGET_NOT_FOUND');
    expect(missing.hint).toBeTruthy();

    const directory = await runError(dir, GO_BINARY_KIND);
    expect(directory.code).toBe('TARGET_NOT_A_FILE');

    const textPath = writeGoBinaryFixture(
      dir,
      'plain.txt',
      Buffer.from('#!/bin/sh\necho not a go binary\n'),
    );
    const text = await runError(textPath, GO_BINARY_KIND);
    expect(text.code).toBe('TARGET_REJECTED');
    expect(text.hint).toContain('Go 1.18');
    expect(text.details).toMatchObject({ kind: GO_BINARY_KIND, reason: 'unknown-container' });

    const wasmPath = writeGoBinaryFixture(
      dir,
      'app.wasm',
      Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    );
    const wasm = await runError(wasmPath, GO_BINARY_KIND);
    expect(wasm.code).toBe('TARGET_REJECTED');
    expect(wasm.message).toContain('WebAssembly');
    expect(wasm.hint).toContain('generic_strings_extract');
    expect(wasm.details).toMatchObject({ reason: 'unsupported-container', format: 'wasm' });

    const legacyPath = writeGoBinaryFixture(
      dir,
      'legacy',
      buildElfFixture({ buildInfo: encodeLegacyBuildInfo({ ptrSize: 8 }) }).buffer,
    );
    const legacy = await runError(legacyPath, GO_BINARY_KIND);
    expect(legacy.code).toBe('TARGET_REJECTED');
    expect(legacy.hint).toContain('Go 1.18');
    expect(legacy.details).toMatchObject({ reason: 'pre-go-1.18-layout' });

    const malformedPath = writeGoBinaryFixture(
      dir,
      'truncated.elf',
      buildElfFixture({ truncateTo: 20 }).buffer,
    );
    const malformed = await runError(malformedPath, GO_BINARY_KIND);
    expect(malformed.code).toBe('TARGET_REJECTED');
    expect(malformed.details).toMatchObject({ reason: 'truncated-container' });

    const noBuildInfoPath = writeGoBinaryFixture(
      dir,
      'ordinary.elf',
      buildElfFixture({ buildInfo: null, includeBuildInfoSection: false }).buffer,
    );
    const noBuildInfo = await runError(noBuildInfoPath, GO_BINARY_KIND);
    expect(noBuildInfo.code).toBe('TARGET_REJECTED');
    expect(noBuildInfo.hint).toContain('generic_strings_extract');
    expect(noBuildInfo.details).toMatchObject({ reason: 'no-buildinfo' });
  });

  it('rejects oversized buildinfo blobs with an actionable TARGET_REJECTED hint', async () => {
    const dir = tempDir();
    const oversizedToolchain = FIXTURE_TOOLCHAIN + 'x'.repeat(4 * 1024 * 1024 + 64);
    const fixture = buildElfFixture({
      buildInfo: encodeBuildInfo({ toolchain: oversizedToolchain }),
    });
    const filePath = writeGoBinaryFixture(dir, 'oversized', fixture.buffer);
    const error = await runError(filePath, GO_BINARY_KIND);
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.message).toContain('byte limit');
    expect(error.hint).toContain('maxBuildInfoBytes');
    expect(error.details).toMatchObject({ reason: 'buildinfo-too-large' });
  }, 20000);

  it('redacts secret-like target labels in errors and result metadata', async () => {
    const dir = tempDir();
    const rawSecret = 'AKIAFAKEFIXTURE12345';
    const badPath = writeGoBinaryFixture(
      dir,
      'token=' + rawSecret + '.txt',
      Buffer.from('not a go binary'),
    );
    const error = await runError(badPath, GO_BINARY_KIND);
    expect(error.code).toBe('TARGET_REJECTED');
    expectNoRawValues(JSON.stringify(error.toJSON()), [rawSecret]);
    expect(error.message).not.toContain(rawSecret);
    expect(JSON.stringify(error.details)).not.toContain(rawSecret);

    const goodPath = writeGoBinaryFixture(
      dir,
      'token=' + rawSecret + '.bin',
      buildElfFixture().buffer,
    );
    const result = await runGoBinary(goodPath, { rules: 'none' });
    expectNoRawValues(serializeResult(result), [rawSecret]);
    expect(result.meta.target.path).not.toContain(rawSecret);
    expect(result.meta.target.path).toContain('token');
  });
});

describe('go_binary_audit ELF audit', () => {
  it('emits deterministic observations, evidence and rule conclusions for a standard ELF fixture', async () => {
    const dir = tempDir();
    const fixture = buildElfFixture();
    const filePath = writeGoBinaryFixture(dir, 'ward-demo', fixture.buffer);
    const beforeBytes = readFileSync(filePath);
    const beforeStat = statSync(filePath);
    const shaBefore = createHash('sha256').update(beforeBytes).digest('hex');

    const result = await runGoBinary(filePath);
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.schemaVersion).toBe(1);
    expect(result.meta.tool).toBe(GO_BINARY_TOOL);
    expect(result.meta.adapter).toBe(GO_BINARY_ADAPTER_ID);
    expect(result.meta.target).toMatchObject({
      kind: GO_BINARY_KIND,
      adapter: GO_BINARY_ADAPTER_ID,
      sizeBytes: fixture.buffer.length,
      sha256: shaBefore,
    });
    expect(result.meta.wardVersion).toBeTruthy();

    const obs = observations(result);
    const cons = conclusions(result);
    expect(obs.map((finding) => finding.id)).toEqual([
      'go_binary_audit:obs:buildinfo',
      ...Array.from({ length: 14 }, (_, index) => 'go_binary_audit:obs:setting-' + (index + 1)),
      ...Array.from({ length: 7 }, (_, index) => 'go_binary_audit:obs:module-' + (index + 1)),
    ]);
    expect(result.findings.slice(0, obs.length)).toEqual(obs);
    expect(cons.map((finding) => finding.id)).toEqual([
      'go_binary_audit:rule:go-binary.replace.local-path',
    ]);
    const conclusion = cons[0]!;
    expect(conclusion).toMatchObject({
      findingType: 'conclusion',
      kind: 'go-binary.replace.local-path',
      severity: 'medium',
      cwe: ['CWE-1357'],
      confidence: 0.65,
      verification: { status: 'unverified' },
      rule: { id: 'go-binary.replace.local-path', pack: 'go-binary', version: '1.0.0' },
      references: ['go_binary_audit:obs:module-5'],
    });
    const backing = obs.find((finding) => finding.id === 'go_binary_audit:obs:module-5');
    expect(backing).toBeDefined();
    expect(conclusion.data).toEqual(backing?.data);
    expect(conclusion.evidence).toEqual(backing?.evidence);
    expect(conclusion.remediation?.summary.length).toBeGreaterThan(0);

    const data = dataOf(result);
    expect(data).toMatchObject({
      targetKind: GO_BINARY_KIND,
      container: 'elf',
      sliceIndex: null,
      buildInfoFound: true,
      toolchain: FIXTURE_TOOLCHAIN,
      moduleCount: 7,
      dependencyCount: 4,
      replaceCount: 2,
      buildSettingCount: 14,
      observations: { buildinfo: 1, settings: 14, modules: 7 },
      parseErrors: 0,
      parseErrorDetails: [],
      truncated: false,
      maxModules: 1000,
      rulesEvaluated: 147,
      rulesMatched: 1,
    });
    expect(data).not.toHaveProperty('slices');
    const packs = getBuiltinRulePacks();
    expect(data['rulePacks']).toEqual(
      packs.map((pack) => ({ id: pack.id, version: pack.version })),
    );
    expect(result.limitations.some((entry) => entry.includes('Local read-only offline'))).toBe(
      true,
    );
    expect(result.summary).toContain('Audited Go binary (elf)');
    expect(result.summary).toContain('toolchain go1.22.1');
    expect(result.summary).toContain('rules evaluated 147, rules matched 1');
    expect(result.summary).toContain('1 conclusion(s)');

    const parserResult = await inspectGoBinary(filePath);
    const fileBytes = readFileSync(filePath);
    for (const observation of obs) {
      expect(observation.evidence.length).toBeGreaterThanOrEqual(1);
      expect(observation.limitations.length).toBeGreaterThan(0);
      for (const evidence of observation.evidence) {
        expect(evidence.kind).toBe('file');
        expect(evidence.source).toBe('ward-demo');
        expect(typeof evidence.offset).toBe('number');
        expect(typeof evidence.length).toBe('number');
        expect(evidence.offset! + evidence.length!).toBeLessThanOrEqual(fileBytes.length);
        expect(evidence.snippet?.length ?? 0).toBeLessThanOrEqual(200);
        expect(evidence.note?.length ?? 0).toBeLessThanOrEqual(200);
        expect(evidence.extra).toMatchObject({ container: 'elf', section: '.go.buildinfo' });
      }
    }

    // Buildinfo evidence range starts with the magic and matches the parser range.
    const buildinfo = obs[0]!;
    const buildinfoData = recordOf(buildinfo.data, 'buildinfo.data');
    expect(buildinfoData).toMatchObject({
      container: 'elf',
      format: 'elf',
      bits: 64,
      endianness: 'little',
      sliceIndex: null,
      arch: null,
      section: '.go.buildinfo',
      sectionSource: 'named-section',
      sectionOffset: fixture.buildInfoOffset,
      toolchain: FIXTURE_TOOLCHAIN,
      modinfoPresent: true,
      packagePath: 'github.com/example/ward-demo/cmd/demo',
      mainModulePath: 'github.com/example/ward-demo',
      moduleCount: 7,
      dependencyCount: 4,
      replaceCount: 2,
      buildSettingCount: 14,
      hasTrimpath: true,
      vcsRevisionPresent: true,
      vcsModified: false,
      truncated: false,
    });
    expect(buildinfoData['fileOffset']).toBe(parserResult.fileOffset);
    expect(buildinfoData['length']).toBe(parserResult.length);
    const buildEv = buildinfo.evidence[0]!;
    expect(buildEv.offset).toBe(parserResult.fileOffset);
    expect(buildEv.length).toBe(parserResult.length);
    expect(buildEv.extra).toMatchObject({
      container: 'elf',
      section: '.go.buildinfo',
      sectionOffset: 0,
      record: 'buildinfo',
    });
    expect(
      fileBytes
        .subarray(buildEv.offset!, buildEv.offset! + GO_BUILDINFO_MAGIC.length)
        .equals(GO_BUILDINFO_MAGIC),
    ).toBe(true);

    // Settings order/offsets and secret masking.
    for (let index = 0; index < parserResult.settings.length; index += 1) {
      const setting = parserResult.settings[index]!;
      const observation = obs[index + 1]!;
      expect(observation.id).toBe('go_binary_audit:obs:setting-' + (index + 1));
      expect(observation.kind).toBe(FACT_KINDS.GO_BINARY_BUILD_SETTING);
      const ev = observation.evidence[0]!;
      expect(ev.offset).toBe(setting.offset);
      expect(ev.length).toBe(setting.length);
      expect(ev.extra).toMatchObject({
        container: 'elf',
        section: '.go.buildinfo',
        sectionOffset: setting.sectionOffset,
        record: 'build-setting',
        keyOffset: setting.keyOffset,
        valueOffset: setting.valueOffset,
      });
      expect(fileBytes.subarray(ev.offset!, ev.offset! + ev.length!).toString('utf8')).toBe(
        'build\t' + setting.key + '=' + setting.value,
      );
      const settingData = recordOf(observation.data, 'setting.data');
      expect(Object.keys(settingData).sort()).toEqual(['key', 'value']);
      expect(settingData['key']).toBe(setting.key);
      if (setting.key === '-trimpath') expect(settingData['value']).toBe('true');
      if (setting.key === 'custom.unknown.setting') expect(settingData['value']).toBe('kept-value');
      if (setting.key === 'custom.password') {
        expect(settingData['value']).not.toBe(FIXTURE_RAW_SECRETS.settingPassword);
        expect(String(settingData['value'])).not.toContain('FixturePassword');
      }
      if (setting.key === '-ldflags') {
        expect(String(settingData['value'])).not.toContain(FIXTURE_RAW_SECRETS.ldflagsAws);
      }
      expect(String(settingData['value']).length).toBeLessThanOrEqual(MAX_GO_BINARY_FIELD_LENGTH);
      expect((settingData['key'] as string).length).toBeLessThanOrEqual(MAX_GO_BINARY_FIELD_LENGTH);
    }

    // Module order/offsets, replace metadata and field bounds.
    const expectedRoles = [
      'main',
      'dependency',
      'dependency',
      'dependency',
      'replace',
      'dependency',
      'replace',
    ];
    const expectedPaths = [
      'github.com/example/ward-demo',
      'github.com/example/alpha',
      'github.com/example/beta',
      'github.com/example/local-dep',
      '../l…ep',
      'github.com/example/upstream',
      'github.com/example/fork',
    ];
    for (let index = 0; index < parserResult.modules.length; index += 1) {
      const record = parserResult.modules[index]!;
      const observation = obs[15 + index]!;
      expect(observation.id).toBe('go_binary_audit:obs:module-' + (index + 1));
      expect(observation.kind).toBe(FACT_KINDS.GO_BINARY_MODULE);
      const ev = observation.evidence[0]!;
      expect(ev.offset).toBe(record.offset);
      expect(ev.length).toBe(record.length);
      expect(ev.extra).toMatchObject({
        container: 'elf',
        section: '.go.buildinfo',
        sectionOffset: record.sectionOffset,
        record: record.role === 'main' ? 'mod' : record.role === 'dependency' ? 'dep' : '=>',
      });
      const moduleData = recordOf(observation.data, 'module.data');
      expect(moduleData['role']).toBe(expectedRoles[index]);
      expect(moduleData['path']).toBe(expectedPaths[index]);
      expect(moduleData['localPath']).toBe(index === 4);
      expect(Object.keys(moduleData).sort()).toEqual([
        'localPath',
        'path',
        'replaced',
        'replacesPath',
        'replacesVersion',
        'role',
        'sum',
        'truncated',
        'version',
      ]);
    }
    const localReplace = recordOf(obs[19]!.data, 'local replace');
    expect(localReplace).toMatchObject({
      role: 'replace',
      path: '../l…ep',
      version: '',
      sum: null,
      replacesPath: 'github.com/example/local-dep',
      replacesVersion: 'v0.0.0',
      localPath: true,
      truncated: false,
    });

    for (const snippet of allSnippets(result)) {
      expect(snippet.length).toBeLessThanOrEqual(200);
    }
    expectNoRawValues(serializeResult(result), ALL_FIXTURE_RAW_SECRETS);

    // Determinism and read-only behavior.
    const second = await runGoBinary(filePath);
    const normalize = (value: ToolRunResult): ToolRunResult => ({
      ...value,
      meta: { ...value.meta, durationMs: 0 },
    });
    expect(serializeResult(normalize(second))).toBe(serializeResult(normalize(result)));
    expect(readFileSync(filePath)).toEqual(beforeBytes);
    const afterStat = statSync(filePath);
    expect(afterStat.size).toBe(beforeStat.size);
    expect(afterStat.mtimeMs).toBe(beforeStat.mtimeMs);
    expect(createHash('sha256').update(readFileSync(filePath)).digest('hex')).toBe(shaBefore);
  });

  it('honors rules selection (none/default/pack/rule/array/unknown)', async () => {
    const dir = tempDir();
    const filePath = writeGoBinaryFixture(dir, 'ward-demo', buildElfFixture().buffer);

    const none = await runGoBinary(filePath, { rules: 'none' });
    expect(conclusions(none)).toHaveLength(0);
    expect(observations(none)).toHaveLength(22);
    expect(dataOf(none)).toMatchObject({
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(none.summary).toContain('rule packs: (none)');

    const explicitDefault = await runGoBinary(filePath, { rules: 'default' });
    expect(explicitDefault.findings).toEqual((await runGoBinary(filePath)).findings);
    expect(dataOf(explicitDefault)['rulesEvaluated']).toBe(147);

    const pack = await runGoBinary(filePath, { rules: 'go-binary' });
    expect(dataOf(pack)).toMatchObject({
      rulePacks: [{ id: GO_BINARY_PACK_ID, version: GO_BINARY_PACK_VERSION }],
      rulesEvaluated: 5,
      rulesMatched: 1,
    });

    const rule = await runGoBinary(filePath, { rules: 'go-binary.replace.local-path' });
    expect(dataOf(rule)).toMatchObject({
      rulePacks: [{ id: GO_BINARY_PACK_ID, version: GO_BINARY_PACK_VERSION }],
      rulesEvaluated: 1,
      rulesMatched: 1,
    });

    const array = await runGoBinary(filePath, {
      rules: ['go-binary.toolchain.old', 'go-binary.replace.local-path'],
    });
    expect(dataOf(array)).toMatchObject({
      rulePacks: [{ id: GO_BINARY_PACK_ID, version: GO_BINARY_PACK_VERSION }],
      rulesEvaluated: 2,
      rulesMatched: 1,
    });

    const unknown = await runGoBinary(filePath, { rules: 'go-binary.no-such-rule' }).catch(
      (caught: unknown) => caught,
    );
    expect(unknown).toBeInstanceOf(WardError);
    const wardError = unknown as WardError;
    expect(wardError.code).toBe('INVALID_ARGUMENT');
    expect(wardError.hint).toContain('go-binary');
    expect(wardError.details).toMatchObject({
      availablePacks: expect.arrayContaining(['go-binary']),
      availableRules: expect.arrayContaining(['go-binary.toolchain.old']),
    });
  });

  it('reports additional go-binary rule conclusions for old toolchain, missing trimpath, modified and missing VCS', async () => {
    const dir = tempDir();
    const lines = [
      'path\tgithub.com/example/old/cmd/app',
      'mod\tgithub.com/example/old\t(devel)\t',
      'dep\tgithub.com/example/alpha\tv1.2.3\th1:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=',
      'dep\tgithub.com/example/local-dep\tv0.0.0\th1:MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A=',
      '=>\t../local-dep\t\t',
      'build\tCGO_ENABLED=1',
      'build\tGOOS=linux',
      'build\tvcs.modified=true',
    ];
    const fixture = buildElfFixture({
      buildInfo: encodeBuildInfo({
        toolchain: 'go1.21.5',
        modinfo: lines.join('\n') + '\n',
      }),
    });
    const filePath = writeGoBinaryFixture(dir, 'old-app', fixture.buffer);
    const result = await runGoBinary(filePath);
    const cons = conclusions(result);
    expect(cons.map((finding) => finding.rule?.id).sort()).toEqual([
      'go-binary.build.missing-trimpath',
      'go-binary.replace.local-path',
      'go-binary.toolchain.old',
      'go-binary.vcs.missing',
      'go-binary.vcs.modified',
    ]);
    expect(dataOf(result)).toMatchObject({
      toolchain: 'go1.21.5',
      moduleCount: 4,
      dependencyCount: 2,
      replaceCount: 1,
      buildSettingCount: 3,
      rulesMatched: 5,
    });
    for (const conclusion of cons) {
      const backing = observations(result).find(
        (finding) => finding.id === conclusion.references?.[0],
      );
      expect(backing).toBeDefined();
      expect(conclusion.data).toEqual(backing?.data);
      expect(conclusion.evidence).toEqual(backing?.evidence);
      expect(conclusion.severity).toBe(
        conclusion.rule?.id === 'go-binary.replace.local-path' ? 'medium' : 'low',
      );
      expect(conclusion.verification?.status).toBe('unverified');
    }
    expect(result.findings.filter((finding) => finding.findingType === 'observation')).toHaveLength(
      8,
    );
  });

  it('does not emit rule conclusions when modinfo is absent or modinfoPresent=false', async () => {
    const dir = tempDir();
    const fixture = buildElfFixture({
      buildInfo: encodeBuildInfo({ omitModinfo: true }),
    });
    const filePath = writeGoBinaryFixture(dir, 'no-modinfo', fixture.buffer);
    const result = await runGoBinary(filePath);
    expect(conclusions(result)).toHaveLength(0);
    expect(observations(result).map((finding) => finding.id)).toEqual([
      'go_binary_audit:obs:buildinfo',
    ]);
    expect(recordOf(observations(result)[0]!.data, 'data')).toMatchObject({
      toolchain: FIXTURE_TOOLCHAIN,
      modinfoPresent: false,
      hasTrimpath: false,
      vcsRevisionPresent: false,
      vcsModified: null,
    });
    expect(
      result.limitations.some((entry) => entry.includes('No modinfo string was present')),
    ).toBe(true);
  });
});

describe('go_binary_audit containers (ELF32/64 BE, Mach-O, fat Mach-O, PE)', () => {
  it.each([
    { label: 'ELF32 BE', bits: 32 as const, endianness: 'big' as const },
    { label: 'ELF32 LE', bits: 32 as const, endianness: 'little' as const },
    { label: 'ELF64 BE', bits: 64 as const, endianness: 'big' as const },
  ])('parses $label with accurate offsets', async ({ bits, endianness }) => {
    const dir = tempDir();
    const fixture = buildElfFixture({ bits, endianness });
    const filePath = writeGoBinaryFixture(dir, 'elf-variant', fixture.buffer);
    const result = await runGoBinary(filePath, { rules: 'none' });
    const buildinfo = recordOf(observations(result)[0]!.data, 'buildinfo.data');
    expect(buildinfo).toMatchObject({
      container: 'elf',
      bits,
      endianness,
      section: '.go.buildinfo',
      toolchain: FIXTURE_TOOLCHAIN,
    });
    const ev = observations(result)[0]!.evidence[0]!;
    expect(ev.offset).toBe(fixture.buildInfoOffset);
    expect(ev.extra).toMatchObject({ container: 'elf', section: '.go.buildinfo' });
  });

  it('parses Mach-O and reports __go_buildinfo offsets', async () => {
    const dir = tempDir();
    const fixture = buildMachOFixture({ bits: 64 });
    const filePath = writeGoBinaryFixture(dir, 'macho-app', fixture.buffer);
    const result = await runGoBinary(filePath);
    const data = dataOf(result);
    expect(data).toMatchObject({
      container: 'macho',
      sliceIndex: null,
      toolchain: FIXTURE_TOOLCHAIN,
      rulesMatched: 1,
    });
    const buildinfo = observations(result)[0]!;
    expect(buildinfo.evidence[0]!.offset).toBe(fixture.buildInfoOffset);
    expect(buildinfo.evidence[0]!.extra).toMatchObject({
      container: 'macho',
      section: '__go_buildinfo',
      record: 'buildinfo',
    });
    expect(recordOf(buildinfo.data, 'buildinfo.data')).toMatchObject({
      container: 'macho',
      format: 'macho',
      section: '__go_buildinfo',
      sectionSource: 'named-section',
    });
    expect(conclusions(result)[0]?.rule?.id).toBe('go-binary.replace.local-path');
  });

  it('parses every parseable fat Mach-O slice with prefixed ids and absolute offsets', async () => {
    const dir = tempDir();
    const fixture = buildFatMachOFixture({
      slices: [
        { bits: 64, cputype: 0x01000007 },
        {
          bits: 64,
          cputype: 0x0100000c,
          buildInfoOptions: { toolchain: 'go1.21.5' },
        },
      ],
    });
    const filePath = writeGoBinaryFixture(dir, 'universal', fixture.buffer);
    const result = await runGoBinary(filePath);
    const data = dataOf(result);
    expect(data).toMatchObject({
      container: 'macho-fat',
      sliceIndex: 0,
      toolchain: FIXTURE_TOOLCHAIN,
      moduleCount: 7,
      rulesMatched: 3,
    });
    const slices = data['slices'] as JsonValue[];
    expect(Array.isArray(slices)).toBe(true);
    expect(slices).toHaveLength(2);
    expect(slices[0]).toMatchObject({
      sliceIndex: 0,
      parseable: true,
      toolchain: FIXTURE_TOOLCHAIN,
      skippedReason: null,
    });
    expect(slices[1]).toMatchObject({
      sliceIndex: 1,
      parseable: true,
      toolchain: 'go1.21.5',
      skippedReason: null,
    });
    const obs = observations(result);
    expect(obs[0]!.id).toBe('go_binary_audit:obs:buildinfo');
    const secondBuildinfo = obs.find(
      (finding) => finding.id === 'go_binary_audit:obs:slice-1-buildinfo',
    );
    expect(secondBuildinfo).toBeDefined();
    expect(secondBuildinfo?.evidence[0]).toMatchObject({
      offset: fixture.buildInfoOffsets[1],
      extra: { container: 'macho-fat', slice: 1, section: '__go_buildinfo' },
    });
    expect(secondBuildinfo?.evidence[0]?.offset).toBe(fixture.buildInfoOffsets[1]);
    expect(
      fixture.buffer
        .subarray(secondBuildinfo!.evidence[0]!.offset!, secondBuildinfo!.evidence[0]!.offset! + 4)
        .toString('latin1'),
    ).toBe('\xff Go'.slice(0, 4));
    expect(obs.some((finding) => finding.id === 'go_binary_audit:obs:slice-1-setting-1')).toBe(
      true,
    );
    expect(obs.some((finding) => finding.id === 'go_binary_audit:obs:slice-1-module-7')).toBe(true);
    const cons = conclusions(result);
    expect(cons.map((finding) => finding.rule?.id).sort()).toEqual([
      'go-binary.replace.local-path',
      'go-binary.replace.local-path',
      'go-binary.toolchain.old',
    ]);
    const slice1Replace = cons.find(
      (finding) =>
        finding.rule?.id === 'go-binary.replace.local-path' &&
        (finding.references?.[0] ?? '').startsWith('go_binary_audit:obs:slice-1-'),
    );
    expect(slice1Replace?.references?.[0]).toBe('go_binary_audit:obs:slice-1-module-5');
    const oldToolchain = cons.find((finding) => finding.rule?.id === 'go-binary.toolchain.old');
    expect(oldToolchain?.references?.[0]).toBe('go_binary_audit:obs:slice-1-buildinfo');
    expect(
      result.limitations.some((entry) => entry.includes('Fat Mach-O contains 2 slice(s)')),
    ).toBe(true);
    expectNoRawValues(serializeResult(result), ALL_FIXTURE_RAW_SECRETS);
  });

  it('records skipped fat Mach-O slices in parseErrors, data.slices and limitations', async () => {
    const dir = tempDir();
    const fixture = buildFatMachOFixture({
      slices: [
        { bits: 64, cputype: 0x01000007, buildInfo: null, includeBuildInfoSection: false },
        { bits: 64, cputype: 0x0100000c },
      ],
    });
    const filePath = writeGoBinaryFixture(dir, 'universal-skip', fixture.buffer);
    const result = await runGoBinary(filePath, { rules: 'none' });
    const data = dataOf(result);
    expect(data).toMatchObject({
      container: 'macho-fat',
      sliceIndex: 1,
      toolchain: FIXTURE_TOOLCHAIN,
      parseErrors: 1,
    });
    const details = data['parseErrorDetails'] as JsonObject[];
    expect(details).toHaveLength(1);
    expect(details[0]).toMatchObject({ sliceIndex: 0, code: 'no-buildinfo' });
    expect(details[0]?.['message']).not.toContain('.go.buildinfo');
    const slices = data['slices'] as JsonObject[];
    expect(slices[0]).toMatchObject({
      sliceIndex: 0,
      parseable: false,
      skippedReason: 'no-buildinfo',
    });
    expect(slices[1]).toMatchObject({ sliceIndex: 1, parseable: true });
    expect(observations(result)[0]!.id).toBe('go_binary_audit:obs:buildinfo');
    expect(
      result.limitations.some(
        (entry) =>
          entry.includes('Fat Mach-O slice 0') && entry.includes('no parseable Go buildinfo'),
      ),
    ).toBe(true);
  });

  it('replaces arbitrary raw PE section names with a safe placeholder in output', async () => {
    const dir = tempDir();
    const fixture = buildPeFixture({ bits: 64, sectionName: 'TOPSECRET' });
    const filePath = writeGoBinaryFixture(dir, 'opaque.exe', fixture.buffer);
    const result = await runGoBinary(filePath, { rules: 'none' });
    const data = dataOf(result);
    expect(data).toMatchObject({ container: 'pe' });
    const buildinfo = recordOf(observations(result)[0]!.data, 'buildinfo');
    expect(buildinfo['section']).toBe('other-section');
    expect(observations(result)[0]!.evidence[0]!.extra).toMatchObject({
      section: 'other-section',
    });
    expect(serializeResult(result)).not.toContain('TOPSECRET');
    expect(result.summary).not.toContain('TOPSECRET');
  });

  it('parses PE32/PE32+ fixtures with fallback-scan section metadata', async () => {
    const dir = tempDir();
    for (const bits of [32, 64] as const) {
      const fixture = buildPeFixture({ bits, leadingPad: 16 });
      const filePath = writeGoBinaryFixture(dir, 'app' + bits + '.exe', fixture.buffer);
      const result = await runGoBinary(filePath, { rules: 'none' });
      const data = dataOf(result);
      expect(data).toMatchObject({
        container: 'pe',
        toolchain: FIXTURE_TOOLCHAIN,
        buildSettingCount: 14,
      });
      const buildinfo = observations(result)[0]!;
      const buildData = recordOf(buildinfo.data, 'buildinfo.data');
      expect(buildData).toMatchObject({
        container: 'pe',
        format: 'pe',
        bits,
        endianness: 'little',
        section: '.data',
        sectionSource: 'fallback-scan',
        toolchain: FIXTURE_TOOLCHAIN,
      });
      const ev = buildinfo.evidence[0]!;
      expect(ev.offset).toBe(fixture.buildInfoOffset);
      expect(ev.extra).toMatchObject({ container: 'pe', section: '.data', record: 'buildinfo' });
      expect(
        fixture.buffer
          .subarray(ev.offset!, ev.offset! + GO_BUILDINFO_MAGIC.length)
          .equals(GO_BUILDINFO_MAGIC),
      ).toBe(true);
      expect(
        result.limitations.some((entry) => entry.includes('bounded magic fallback scan')),
      ).toBe(true);
    }
  });
});

describe('go_binary_audit caps, parse errors and truncation', () => {
  function moduleFixtureLines(dependencyCount: number): string {
    const lines = [
      'path\tgithub.com/example/cap/cmd/app',
      'mod\tgithub.com/example/cap\t(devel)\t',
    ];
    for (let index = 1; index <= dependencyCount; index += 1) {
      lines.push('dep\tgithub.com/example/dep' + index + '\tv1.0.' + index + '\th1:c3Vt' + index);
    }
    return lines.join('\n') + '\n';
  }

  it('applies maxModules, marks truncated and adds an explicit limitation', async () => {
    const dir = tempDir();
    const fixture = buildElfFixture({
      buildInfo: encodeBuildInfo({ modinfo: moduleFixtureLines(6) }),
    });
    const filePath = writeGoBinaryFixture(dir, 'capped', fixture.buffer);
    const result = await runGoBinary(filePath, { rules: 'none', maxModules: 3 });
    const data = dataOf(result);
    expect(data).toMatchObject({
      truncated: true,
      maxModules: 3,
      moduleCount: 3,
      dependencyCount: 2,
      replaceCount: 0,
      observations: { buildinfo: 1, settings: 0, modules: 3 },
    });
    expect(observations(result)).toHaveLength(4);
    expect(
      result.limitations.some(
        (entry) => entry.includes('maxModules=3') && entry.includes('truncated'),
      ),
    ).toBe(true);

    for (const invalid of [0, MAX_GO_BINARY_MODULES + 1, 1.5]) {
      const error = await runGoBinary(filePath, { maxModules: invalid }).catch(
        (caught: unknown) => caught,
      );
      expect(error).toBeInstanceOf(WardError);
      expect((error as WardError).code).toBe('INVALID_ARGUMENT');
    }
  });

  it('caps observations at 2000 and sets truncated plus the exact limitation', async () => {
    const dir = tempDir();
    const settingLines = Array.from(
      { length: 2100 },
      (_, index) => 'build\tcustom.setting' + index + '=value' + index,
    );
    const fixture = buildElfFixture({
      buildInfo: encodeBuildInfo({ modinfo: settingLines.join('\n') + '\n' }),
    });
    const filePath = writeGoBinaryFixture(dir, 'many-settings', fixture.buffer);
    const result = await runGoBinary(filePath, { rules: 'none' });
    const resultObs = observations(result);
    expect(resultObs).toHaveLength(MAX_GO_BINARY_OBSERVATIONS);
    expect(resultObs[resultObs.length - 1]?.id).toBe(
      'go_binary_audit:obs:setting-' + (MAX_GO_BINARY_OBSERVATIONS - 1),
    );
    expect(dataOf(result)).toMatchObject({
      truncated: true,
      buildSettingCount: 2100,
      observations: {
        buildinfo: 1,
        settings: MAX_GO_BINARY_OBSERVATIONS - 1,
        modules: 0,
      },
      parseErrors: 0,
    });
    expect(result.limitations).toContain(GO_BINARY_OBSERVATION_CAP_LIMITATION);
  }, 20000);

  it('redacts unknown modinfo record contents in parseErrors and output', async () => {
    const dir = tempDir();
    const secretLine = 'TOPSECRETSECRET1234567890\tbar';
    const modinfo = [
      'path\tgithub.com/example/parse/cmd/app',
      'unknown-opaque-value\topaque',
      secretLine,
      'build\tmissing-equals',
      'build\tcustom.password=' + FIXTURE_RAW_SECRETS.settingPassword,
    ].join('\n');
    const fixture = buildElfFixture({ buildInfo: encodeBuildInfo({ modinfo }) });
    const filePath = writeGoBinaryFixture(dir, 'parse-errors', fixture.buffer);
    const result = await runGoBinary(filePath, { rules: 'none' });
    const data = dataOf(result);
    expect(data).toMatchObject({
      parseErrors: 3,
      truncated: false,
    });
    const details = data['parseErrorDetails'] as JsonObject[];
    expect(details).toHaveLength(3);
    expect(details.map((entry) => entry['code'])).toEqual([
      'unknown-record',
      'unknown-record',
      'malformed-record',
    ]);
    for (const entry of details) {
      expect(String(entry['message']).length).toBeLessThanOrEqual(200);
      expect(String(entry['message'])).not.toContain('TOPSECRET');
      expect(String(entry['message'])).not.toContain('unknown-opaque-value');
    }
    expectNoRawValues(serializeResult(result), [
      ...ALL_FIXTURE_RAW_SECRETS,
      'TOPSECRETSECRET1234567890',
      'unknown-opaque-value',
    ]);
    expect(result.limitations.some((entry) => entry.includes('Recorded 3 parse issue(s)'))).toBe(
      true,
    );
  });

  it('bounds parseErrorDetails at 50 entries and marks truncation', async () => {
    const dir = tempDir();
    const lines = Array.from({ length: 60 }, (_, index) => 'unknown' + index + '\tvalue' + index);
    const fixture = buildElfFixture({
      buildInfo: encodeBuildInfo({ modinfo: lines.join('\n') + '\n' }),
    });
    const filePath = writeGoBinaryFixture(dir, 'many-errors', fixture.buffer);
    const result = await runGoBinary(filePath, { rules: 'none' });
    const data = dataOf(result);
    expect(data).toMatchObject({
      parseErrors: 60,
      truncated: true,
    });
    const details = data['parseErrorDetails'] as JsonObject[];
    expect(details).toHaveLength(MAX_GO_BINARY_PARSE_ERROR_DETAILS);
    expect(
      result.limitations.some((entry) => entry.includes('Parse error detail summary was capped')),
    ).toBe(true);
    expect(result.limitations.some((entry) => entry.includes('Recorded 60 parse issue(s)'))).toBe(
      true,
    );
  });

  it('redacts module paths, URL credentials and local replace paths in all output fields', async () => {
    const dir = tempDir();
    const secret = 'SuperSecretCredential123';
    const modinfo =
      [
        'path\tgithub.com/example/secret/cmd/app',
        'mod\tgithub.com/example/secret\t(devel)\t',
        'dep\thttps://user:' + secret + '@proxy.example/mod\tv1.0.0\th1:c3Vt',
        'dep\tgithub.com/example/local\tv0.0.0\th1:c3Vt',
        '=>\t../local/' + secret + '\t\t',
        'build\tcustom.token=' + secret,
        'build\tcustom.password=' + FIXTURE_RAW_SECRETS.settingPassword,
      ].join('\n') + '\n';
    const fixture = buildElfFixture({ buildInfo: encodeBuildInfo({ modinfo }) });
    const filePath = writeGoBinaryFixture(dir, 'secret-app', fixture.buffer);
    const result = await runGoBinary(filePath);
    const rawValues = [...ALL_FIXTURE_RAW_SECRETS, secret];
    expectNoRawValues(serializeResult(result), rawValues);
    for (const snippet of allSnippets(result)) {
      expect(snippet.length).toBeLessThanOrEqual(200);
      for (const raw of rawValues) expect(snippet).not.toContain(raw);
    }
    // Rule conclusion data mirrors the redacted observation data.
    const cons = conclusions(result);
    expect(cons.map((finding) => finding.rule?.id)).toContain('go-binary.replace.local-path');
    for (const conclusion of cons) {
      const backing = observations(result).find(
        (finding) => finding.id === conclusion.references?.[0],
      );
      expect(conclusion.data).toEqual(backing?.data);
    }
    expect(result.limitations.join('\n')).not.toContain(secret);
    expect(result.summary ?? '').not.toContain(secret);
  });
});
