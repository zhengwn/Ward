import { describe, expect, it } from 'vitest';
import { WardError } from '../src/core/errors.js';
import type { FindingDraft, JsonObject } from '../src/core/types.js';
import { evaluateRules } from '../src/rules/engine.js';
import { FACT_KINDS } from '../src/rules/facts.js';
import type { GoBinaryBuildInfoFactData, GoBinaryModuleFactData } from '../src/rules/facts.js';
import { getBuiltinRulePacks } from '../src/rules/builtin.js';
import {
  GO_BINARY_MIN_TOOLCHAIN_MAJOR,
  GO_BINARY_MIN_TOOLCHAIN_MINOR,
  goBinaryRulePack,
} from '../src/rules/packs/go-binary.js';
import type { Rule, RuleFact } from '../src/rules/types.js';

const FIXED_TIME = '2028-01-01T00:00:00.000Z';

function buildInfoData(
  overrides: Partial<GoBinaryBuildInfoFactData> = {},
): GoBinaryBuildInfoFactData {
  return {
    container: 'elf',
    format: 'elf',
    bits: 64,
    endianness: 'little',
    sliceIndex: null,
    arch: null,
    section: '.go.buildinfo',
    sectionSource: 'named-section',
    sectionOffset: 512,
    fileOffset: 512,
    length: 949,
    toolchain: 'go1.22.1',
    modinfoPresent: true,
    packagePath: 'github.com/example/app/cmd/app',
    mainModulePath: 'github.com/example/app',
    moduleCount: 3,
    dependencyCount: 1,
    replaceCount: 1,
    buildSettingCount: 3,
    hasTrimpath: true,
    vcsRevisionPresent: true,
    vcsModified: false,
    truncated: false,
    ...overrides,
  };
}

function moduleData(overrides: Partial<GoBinaryModuleFactData> = {}): GoBinaryModuleFactData {
  return {
    role: 'replace',
    path: '../l…ep',
    version: '',
    sum: null,
    replaced: false,
    replacesPath: 'github.com/example/local-dep',
    replacesVersion: 'v0.0.0',
    localPath: true,
    truncated: false,
    ...overrides,
  };
}

function toJson<T>(value: T): JsonObject {
  return JSON.parse(JSON.stringify(value)) as JsonObject;
}

function fact(kind: string, observationId: string, data: JsonObject): RuleFact {
  return { kind, observationId, data };
}

function observation(id: string, kind: string, data: JsonObject): FindingDraft {
  return {
    id,
    findingType: 'observation',
    kind,
    title: 'test observation',
    data,
    evidence: [
      {
        kind: 'file',
        source: 'app',
        offset: 512,
        length: 64,
        snippet: 'Go buildinfo',
      },
    ],
  };
}

function ruleById(id: string): Rule {
  const rule = goBinaryRulePack.rules.find((entry) => entry.id === id);
  if (rule === undefined) throw new Error('Missing rule ' + id);
  return rule;
}

function evaluateRule(
  ruleId: string,
  kind: string,
  data: JsonObject,
): ReturnType<Rule['evaluate']> {
  return ruleById(ruleId).evaluate(fact(kind, 'obs:1', data), { timestamp: FIXED_TIME });
}

describe('go-binary rule pack metadata and contracts', () => {
  it('registers the go-binary pack after the existing five packs', () => {
    const packs = getBuiltinRulePacks();
    expect(packs.map((pack) => pack.id)).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
      'go-binary',
    ]);
    expect(packs[packs.length - 1]).toBe(goBinaryRulePack);
    expect(goBinaryRulePack.id).toBe('go-binary');
    expect(goBinaryRulePack.version).toBe('1.0.0');
    expect(goBinaryRulePack.title).toBe('Go binary build metadata baseline');
    expect(goBinaryRulePack.description.trim().length).toBeGreaterThan(0);
    expect(goBinaryRulePack.rules).toHaveLength(5);
    expect(goBinaryRulePack.rules.map((rule) => rule.id)).toEqual([
      'go-binary.toolchain.old',
      'go-binary.build.missing-trimpath',
      'go-binary.vcs.modified',
      'go-binary.vcs.missing',
      'go-binary.replace.local-path',
    ]);
    expect(GO_BINARY_MIN_TOOLCHAIN_MAJOR).toBe(1);
    expect(GO_BINARY_MIN_TOOLCHAIN_MINOR).toBe(22);
  });

  it('declares complete, consistent metadata for all five unverified rules', () => {
    const expected = [
      {
        id: 'go-binary.toolchain.old',
        severity: 'low',
        cwe: ['CWE-1395'],
        confidence: 0.6,
        appliesTo: FACT_KINDS.GO_BINARY_BUILDINFO,
      },
      {
        id: 'go-binary.build.missing-trimpath',
        severity: 'low',
        cwe: ['CWE-200'],
        confidence: 0.6,
        appliesTo: FACT_KINDS.GO_BINARY_BUILDINFO,
      },
      {
        id: 'go-binary.vcs.modified',
        severity: 'low',
        cwe: ['CWE-1357'],
        confidence: 0.7,
        appliesTo: FACT_KINDS.GO_BINARY_BUILDINFO,
      },
      {
        id: 'go-binary.vcs.missing',
        severity: 'low',
        cwe: ['CWE-1357'],
        confidence: 0.6,
        appliesTo: FACT_KINDS.GO_BINARY_BUILDINFO,
      },
      {
        id: 'go-binary.replace.local-path',
        severity: 'medium',
        cwe: ['CWE-1357'],
        confidence: 0.65,
        appliesTo: FACT_KINDS.GO_BINARY_MODULE,
      },
    ];
    const factValues = Object.values(FACT_KINDS);
    for (const [index, rule] of goBinaryRulePack.rules.entries()) {
      const meta = expected[index]!;
      expect(rule.id).toBe(meta.id);
      expect(rule.kind).toBe(meta.id);
      expect(rule.severity).toBe(meta.severity);
      expect(rule.cwe).toEqual(meta.cwe);
      expect(rule.confidence).toBe(meta.confidence);
      expect(rule.appliesTo).toBe(meta.appliesTo);
      expect(factValues).toContain(rule.appliesTo);
      expect(rule.verification.status).toBe('unverified');
      expect((rule.verification.method ?? '').trim().length).toBeGreaterThan(0);
      expect(rule.title.trim().length).toBeGreaterThan(0);
      expect(rule.description.trim().length).toBeGreaterThan(0);
      expect(rule.limitations.length).toBeGreaterThan(0);
      for (const limitation of rule.limitations) {
        expect(limitation.trim().length).toBeGreaterThan(0);
      }
      expect(rule.remediation.summary.trim().length).toBeGreaterThan(0);
      expect((rule.remediation.steps ?? []).length).toBeGreaterThan(0);
      for (const step of rule.remediation.steps ?? []) {
        expect(step.trim().length).toBeGreaterThan(0);
      }
      expect((rule.remediation.links ?? []).length).toBeGreaterThan(0);
      for (const link of rule.remediation.links ?? []) {
        expect(link.startsWith('https://')).toBe(true);
      }
      expect(rule.tags?.length ?? 0).toBeGreaterThan(0);
      for (const cwe of rule.cwe) {
        expect(cwe).toMatch(/^CWE-[1-9][0-9]*$/);
      }
    }
  });

  it('registers exactly three new go-binary fact kinds (32 total)', () => {
    const values = Object.values(FACT_KINDS);
    expect(values).toHaveLength(32);
    expect(new Set(values).size).toBe(32);
    expect(FACT_KINDS.GO_BINARY_BUILDINFO).toBe('go-binary.buildinfo');
    expect(FACT_KINDS.GO_BINARY_BUILD_SETTING).toBe('go-binary.build-setting');
    expect(FACT_KINDS.GO_BINARY_MODULE).toBe('go-binary.module');
    expect(values.filter((kind) => kind.startsWith('go-binary.'))).toEqual([
      'go-binary.buildinfo',
      'go-binary.build-setting',
      'go-binary.module',
    ]);
  });
});

describe('go-binary.toolchain.old', () => {
  it.each([
    ['go1.21.5', true],
    ['go1.21', true],
    ['go1.21rc1', true],
    ['go1.20.14', true],
    ['go1.9', true],
    ['go1.22', false],
    ['go1.22.1', false],
    ['go1.22rc1', false],
    ['go1.23.0', false],
    ['go1.30.2', false],
    ['go2.0.0', false],
    ['devel go1.23-abc123', false],
    ['gccgo', false],
    ['tinygo', false],
    ['', false],
    ['go', false],
    ['1.21.0', false],
  ])('classifies %s as old=%s', (toolchain, expected) => {
    const data = buildInfoData({ toolchain });
    if (toolchain === '') {
      // Empty toolchain is malformed for the fact guard.
      expect(
        evaluateRule('go-binary.toolchain.old', FACT_KINDS.GO_BINARY_BUILDINFO, toJson(data)),
      ).toBeNull();
      return;
    }
    const match = evaluateRule(
      'go-binary.toolchain.old',
      FACT_KINDS.GO_BINARY_BUILDINFO,
      toJson(data),
    );
    if (expected) {
      expect(match).not.toBeNull();
      expect(match?.data).toEqual(toJson(data));
    } else {
      expect(match).toBeNull();
    }
  });

  it('returns null for malformed or missing buildinfo fields', () => {
    for (const data of [
      {},
      { toolchain: 'go1.21.0' },
      { ...buildInfoData(), toolchain: 42 },
      { ...buildInfoData(), modinfoPresent: 'true' },
      { ...buildInfoData(), hasTrimpath: null },
      { ...buildInfoData(), vcsRevisionPresent: undefined },
      { ...buildInfoData(), vcsModified: 'false' },
    ] as unknown[]) {
      expect(
        evaluateRule('go-binary.toolchain.old', FACT_KINDS.GO_BINARY_BUILDINFO, data as JsonObject),
      ).toBeNull();
    }
  });
});

describe('go-binary.build.missing-trimpath', () => {
  it('matches only when modinfo is present and -trimpath is not recorded', () => {
    const missing = buildInfoData({ modinfoPresent: true, hasTrimpath: false });
    expect(
      evaluateRule(
        'go-binary.build.missing-trimpath',
        FACT_KINDS.GO_BINARY_BUILDINFO,
        toJson(missing),
      )?.data,
    ).toEqual(toJson(missing));
    expect(
      evaluateRule(
        'go-binary.build.missing-trimpath',
        FACT_KINDS.GO_BINARY_BUILDINFO,
        toJson(buildInfoData({ hasTrimpath: true })),
      ),
    ).toBeNull();
    expect(
      evaluateRule(
        'go-binary.build.missing-trimpath',
        FACT_KINDS.GO_BINARY_BUILDINFO,
        toJson(buildInfoData({ modinfoPresent: false, hasTrimpath: false })),
      ),
    ).toBeNull();
    expect(
      evaluateRule('go-binary.build.missing-trimpath', FACT_KINDS.GO_BINARY_BUILDINFO, {
        modinfoPresent: true,
      }),
    ).toBeNull();
  });
});

describe('go-binary.vcs.modified and go-binary.vcs.missing', () => {
  it('matches vcs.modified only when recorded true', () => {
    const modified = buildInfoData({ vcsModified: true });
    expect(
      evaluateRule('go-binary.vcs.modified', FACT_KINDS.GO_BINARY_BUILDINFO, toJson(modified))
        ?.data,
    ).toEqual(toJson(modified));
    expect(
      evaluateRule(
        'go-binary.vcs.modified',
        FACT_KINDS.GO_BINARY_BUILDINFO,
        toJson(buildInfoData({ vcsModified: false })),
      ),
    ).toBeNull();
    expect(
      evaluateRule(
        'go-binary.vcs.modified',
        FACT_KINDS.GO_BINARY_BUILDINFO,
        toJson(buildInfoData({ vcsModified: null })),
      ),
    ).toBeNull();
    expect(
      evaluateRule('go-binary.vcs.modified', FACT_KINDS.GO_BINARY_BUILDINFO, {
        vcsModified: true,
      }),
    ).toBeNull();
  });

  it('matches vcs.missing when modinfo is present and vcs.revision is absent', () => {
    const missing = buildInfoData({ vcsRevisionPresent: false, modinfoPresent: true });
    expect(
      evaluateRule('go-binary.vcs.missing', FACT_KINDS.GO_BINARY_BUILDINFO, toJson(missing))?.data,
    ).toEqual(toJson(missing));
    expect(
      evaluateRule(
        'go-binary.vcs.missing',
        FACT_KINDS.GO_BINARY_BUILDINFO,
        toJson(buildInfoData({ vcsRevisionPresent: true })),
      ),
    ).toBeNull();
    expect(
      evaluateRule(
        'go-binary.vcs.missing',
        FACT_KINDS.GO_BINARY_BUILDINFO,
        toJson(buildInfoData({ modinfoPresent: false, vcsRevisionPresent: false })),
      ),
    ).toBeNull();
    expect(
      evaluateRule('go-binary.vcs.missing', FACT_KINDS.GO_BINARY_BUILDINFO, {
        modinfoPresent: true,
        vcsRevisionPresent: 'false',
      }),
    ).toBeNull();
  });
});

describe('go-binary.replace.local-path', () => {
  it('matches replace records with localPath=true and mirrors module data', () => {
    const local = moduleData();
    expect(
      evaluateRule('go-binary.replace.local-path', FACT_KINDS.GO_BINARY_MODULE, toJson(local))
        ?.data,
    ).toEqual(toJson(local));
    expect(
      evaluateRule(
        'go-binary.replace.local-path',
        FACT_KINDS.GO_BINARY_MODULE,
        toJson(moduleData({ localPath: false, path: 'github.com/example/fork' })),
      ),
    ).toBeNull();
    expect(
      evaluateRule(
        'go-binary.replace.local-path',
        FACT_KINDS.GO_BINARY_MODULE,
        toJson(moduleData({ role: 'dependency', localPath: true })),
      ),
    ).toBeNull();
    expect(
      evaluateRule(
        'go-binary.replace.local-path',
        FACT_KINDS.GO_BINARY_MODULE,
        toJson(moduleData({ role: 'main' })),
      ),
    ).toBeNull();
  });

  it('returns null for malformed module payloads', () => {
    for (const data of [
      {},
      { role: 'replace', localPath: true },
      { ...moduleData(), role: 'unknown' },
      { ...moduleData(), path: 5 },
      { ...moduleData(), sum: false },
      { ...moduleData(), replaced: 'false' },
      { ...moduleData(), replacesPath: 1 },
      { ...moduleData(), replacesVersion: [] },
      { ...moduleData(), localPath: 'true' },
      { ...moduleData(), truncated: null },
    ] as unknown[]) {
      expect(
        evaluateRule(
          'go-binary.replace.local-path',
          FACT_KINDS.GO_BINARY_MODULE,
          data as JsonObject,
        ),
      ).toBeNull();
    }
  });
});

describe('go-binary rules evaluation and data-mirroring contract', () => {
  it('evaluates selected rules only and produces conclusions mirroring observation data', () => {
    const data = buildInfoData({
      toolchain: 'go1.21.5',
      hasTrimpath: false,
      vcsModified: true,
      vcsRevisionPresent: false,
    });
    const factData = toJson(data);
    const facts = [
      fact(FACT_KINDS.GO_BINARY_BUILDINFO, 'go_binary_audit:obs:buildinfo', factData),
      fact(FACT_KINDS.GO_BINARY_MODULE, 'go_binary_audit:obs:module-2', toJson(moduleData())),
    ];
    const observations = [
      observation('go_binary_audit:obs:buildinfo', FACT_KINDS.GO_BINARY_BUILDINFO, factData),
      observation(
        'go_binary_audit:obs:module-2',
        FACT_KINDS.GO_BINARY_MODULE,
        toJson(moduleData()),
      ),
    ];

    const output = evaluateRules({
      toolName: 'go_binary_audit',
      facts,
      observations,
      timestamp: FIXED_TIME,
      packs: [goBinaryRulePack],
      selection: 'go-binary',
    });
    expect(output.rulePacks).toEqual([{ id: 'go-binary', version: '1.0.0' }]);
    expect(output.rulesEvaluated).toBe(5);
    expect(output.rulesMatched).toBe(5);
    expect(output.conclusions.map((finding) => finding.rule?.id).sort()).toEqual([
      'go-binary.build.missing-trimpath',
      'go-binary.replace.local-path',
      'go-binary.toolchain.old',
      'go-binary.vcs.missing',
      'go-binary.vcs.modified',
    ]);
    for (const conclusion of output.conclusions) {
      const reference = conclusion.references?.[0];
      const backing = observations.find((entry) => entry.id === reference);
      expect(backing).toBeDefined();
      expect(conclusion.data).toEqual(backing?.data);
      expect(conclusion.evidence).toEqual(backing?.evidence);
      expect(conclusion.rule).toMatchObject({
        pack: 'go-binary',
        version: '1.0.0',
      });
      expect(conclusion.verification?.status).toBe('unverified');
      expect(conclusion.references).toEqual([reference]);
    }

    const single = evaluateRules({
      toolName: 'go_binary_audit',
      facts,
      observations,
      timestamp: FIXED_TIME,
      packs: [goBinaryRulePack],
      selection: 'go-binary.replace.local-path',
    });
    expect(single.rulesEvaluated).toBe(1);
    expect(single.rulesMatched).toBe(1);
    expect(single.conclusions[0]?.id).toBe('go_binary_audit:rule:go-binary.replace.local-path');

    const array = evaluateRules({
      toolName: 'go_binary_audit',
      facts,
      observations,
      timestamp: FIXED_TIME,
      packs: [goBinaryRulePack],
      selection: ['go-binary.toolchain.old', 'go-binary.vcs.modified'],
    });
    expect(array.rulesEvaluated).toBe(2);
    expect(array.rulesMatched).toBe(2);

    const none = evaluateRules({
      toolName: 'go_binary_audit',
      facts,
      observations,
      timestamp: FIXED_TIME,
      packs: [goBinaryRulePack],
      selection: 'none',
    });
    expect(none).toEqual({
      conclusions: [],
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });

    const unknown = (() => {
      try {
        evaluateRules({
          toolName: 'go_binary_audit',
          facts,
          observations,
          timestamp: FIXED_TIME,
          packs: [goBinaryRulePack],
          selection: 'go-binary.unknown',
        });
        return null;
      } catch (error) {
        return error;
      }
    })();
    expect(unknown).toBeInstanceOf(WardError);
    expect((unknown as WardError).code).toBe('INVALID_ARGUMENT');
    expect((unknown as WardError).details).toMatchObject({
      availablePacks: ['go-binary'],
    });
  });

  it('does not match unrelated fact kinds and never throws on malformed payloads', () => {
    const malformed: Array<{ ruleId: string; kind: string; data: JsonObject }> = [];
    for (const rule of goBinaryRulePack.rules) {
      expect(
        rule.evaluate(fact(FACT_KINDS.HTTP_RESPONSE, 'obs:1', { url: 'https://example.test' }), {
          timestamp: FIXED_TIME,
        }),
      ).toBeNull();
      for (const data of [{}, { toolchain: 1 }, { role: 'replace' }] as JsonObject[]) {
        malformed.push({ ruleId: rule.id, kind: rule.appliesTo, data });
      }
    }
    for (const entry of malformed) {
      expect(() =>
        ruleById(entry.ruleId).evaluate(fact(entry.kind, 'obs:1', entry.data), {
          timestamp: FIXED_TIME,
        }),
      ).not.toThrow();
    }
  });

  it('is pure and deterministic', () => {
    const data = toJson(buildInfoData({ toolchain: 'go1.21.5', hasTrimpath: false }));
    const input = {
      toolName: 'go_binary_audit',
      facts: [fact(FACT_KINDS.GO_BINARY_BUILDINFO, 'obs:1', data)],
      observations: [observation('obs:1', FACT_KINDS.GO_BINARY_BUILDINFO, data)],
      timestamp: FIXED_TIME,
      packs: [goBinaryRulePack],
    };
    const before = JSON.parse(JSON.stringify(input)) as unknown;
    const first = evaluateRules(input);
    const second = evaluateRules(input);
    expect(second).toEqual(first);
    expect(JSON.parse(JSON.stringify(input))).toEqual(before);
  });
});
