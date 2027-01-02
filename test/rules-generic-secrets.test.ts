import { describe, expect, it } from 'vitest';
import type { Evidence, FindingDraft, JsonObject, Severity } from '../src/core/types.js';
import {
  FACT_KINDS,
  evaluateRules,
  type EvaluateRulesOutput,
  type FactKind,
  type GenericSecretFactData,
  type Rule,
  type RuleFact,
} from '../src/rules/index.js';
import { genericSecretsRulePack } from '../src/rules/packs/generic-secrets.js';

const FIXED_TIME = '2026-06-15T12:00:00.000Z';
const TOOL_NAME = 'generic_secret_scan';

interface ExpectedRule {
  id: string;
  kind: string;
  severity: Severity;
  cwe: string[];
  tags: string[];
  confidence: number;
  status: 'verified' | 'unverified';
  appliesTo: FactKind;
}

const EXPECTED_RULES: ExpectedRule[] = [
  {
    id: 'generic-secrets.private-key',
    kind: 'generic-secrets.private-key',
    severity: 'high',
    cwe: ['CWE-321'],
    tags: ['generic-secrets', 'secret', 'private-key'],
    confidence: 0.75,
    status: 'unverified',
    appliesTo: FACT_KINDS.GENERIC_SECRET,
  },
  {
    id: 'generic-secrets.cloud-key',
    kind: 'generic-secrets.cloud-key',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['generic-secrets', 'secret', 'credential'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.GENERIC_SECRET,
  },
  {
    id: 'generic-secrets.token',
    kind: 'generic-secrets.token',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['generic-secrets', 'secret', 'token'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.GENERIC_SECRET,
  },
  {
    id: 'generic-secrets.generic-assignment',
    kind: 'generic-secrets.generic-assignment',
    severity: 'medium',
    cwe: ['CWE-798'],
    tags: ['generic-secrets', 'secret', 'heuristic'],
    confidence: 0.5,
    status: 'unverified',
    appliesTo: FACT_KINDS.GENERIC_SECRET,
  },
];

function secretFact(overrides: Partial<GenericSecretFactData> = {}): GenericSecretFactData {
  return {
    patternId: 'aws-access-key',
    category: 'cloud-key',
    label: 'AWS access key id',
    maskedValue: 'AKIA\u2026UP',
    offset: 11,
    length: 20,
    line: 2,
    column: 8,
    binary: false,
    ...overrides,
  };
}

function factFor(
  data: JsonObject,
  observationId = 'generic_secret_scan:1',
  kind: string = FACT_KINDS.GENERIC_SECRET,
): RuleFact {
  return { kind, observationId, data };
}

function observationFor(
  id = 'generic_secret_scan:1',
  data: JsonObject = secretFact() as unknown as JsonObject,
): FindingDraft {
  const evidence: Evidence = {
    kind: 'location',
    source: '/abs/path/config.json',
    offset: 11,
    length: 20,
    location: { line: 2, column: 8 },
    snippet: 'aws = "AKIA\u2026UP"',
    note: 'AWS access key id matched by static secret detector at byte offset 0xb (length 20 bytes); the value is masked and was not validated.',
    extra: { patternId: 'aws-access-key', category: 'cloud-key' },
  };
  return {
    id,
    findingType: 'observation',
    kind: 'secret.match',
    title: 'AWS access key id detected at line 2, column 8',
    data,
    evidence: [evidence],
    tags: ['secret', 'cloud-key', 'aws-access-key'],
    verification: {
      status: 'unverified',
      method: 'Static pattern match on raw file bytes; the value was not validated or used.',
    },
  };
}

function runRules(
  facts: RuleFact[],
  observations: FindingDraft[] = [observationFor()],
  selection?: string | string[],
): EvaluateRulesOutput {
  return evaluateRules({
    toolName: TOOL_NAME,
    facts,
    observations,
    timestamp: FIXED_TIME,
    selection,
    packs: [genericSecretsRulePack],
  });
}

describe('generic-secrets rule pack', () => {
  it('exposes the planned metadata and rule order', () => {
    expect(genericSecretsRulePack.id).toBe('generic-secrets');
    expect(genericSecretsRulePack.version).toBe('1.0.0');
    expect(genericSecretsRulePack.title).toBe('Generic file secret scan baseline');
    expect(genericSecretsRulePack.rules).toHaveLength(EXPECTED_RULES.length);
    expect(genericSecretsRulePack.rules.map((rule) => rule.id)).toEqual(
      EXPECTED_RULES.map((rule) => rule.id),
    );
    expect(new Set(genericSecretsRulePack.rules.map((rule) => rule.id)).size).toBe(
      EXPECTED_RULES.length,
    );
    genericSecretsRulePack.rules.forEach((rule, index) => {
      const expected = EXPECTED_RULES[index]!;
      expect(rule.kind).toBe(expected.kind);
      expect(rule.severity).toBe(expected.severity);
      expect(rule.cwe).toEqual(expected.cwe);
      expect(rule.tags).toEqual(expected.tags);
      expect(rule.confidence).toBe(expected.confidence);
      expect(rule.verification.status).toBe(expected.status);
      expect(rule.appliesTo).toBe(expected.appliesTo);
      expect(rule.title.trim().length).toBeGreaterThan(0);
      expect(rule.description.trim().length).toBeGreaterThan(0);
      expect((rule.verification.method ?? '').trim().length).toBeGreaterThan(0);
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
      expect(typeof rule.evaluate).toBe('function');
    });
  });

  it.each([
    [
      'private-key',
      'private-key',
      'generic-secrets.private-key',
      'high',
      'CWE-321',
      0.75,
      {
        patternId: 'private-key',
        label: 'Private key block',
        maskedValue: '-----BEGIN RSA PRIVATE KEY----- <redacted>',
        binary: false,
      },
      { line: 1, column: 1 },
    ],
    [
      'cloud-key',
      'cloud-key',
      'generic-secrets.cloud-key',
      'high',
      'CWE-798',
      0.7,
      {
        patternId: 'aws-access-key',
        label: 'AWS access key id',
        maskedValue: 'AKIA\u2026UP',
        binary: false,
      },
      { line: 2, column: 8 },
    ],
    [
      'token',
      'token',
      'generic-secrets.token',
      'high',
      'CWE-798',
      0.7,
      {
        patternId: 'github-token',
        label: 'GitHub token',
        maskedValue: 'ghp_\u2026gh',
        binary: true,
      },
      {},
    ],
    [
      'generic',
      'generic',
      'generic-secrets.generic-assignment',
      'medium',
      'CWE-798',
      0.5,
      {
        patternId: 'generic-assignment',
        label: 'Generic secret assignment',
        maskedValue: 'Supe\u202645',
        keyName: 'api_token',
        binary: false,
      },
      { line: 3, column: 1 },
    ],
  ] as const)(
    'emits a masked conclusion for %s facts',
    (category, _categoryName, ruleId, severity, cwe, confidence, dataOverride, position) => {
      const data: GenericSecretFactData = {
        ...secretFact(),
        ...dataOverride,
        category: category as GenericSecretFactData['category'],
        ...position,
      };
      const observation = observationFor('generic_secret_scan:7', data as unknown as JsonObject);
      const output = runRules(
        [factFor(data as unknown as JsonObject, 'generic_secret_scan:7')],
        [observation],
      );
      expect(output.rulePacks).toEqual([{ id: 'generic-secrets', version: '1.0.0' }]);
      expect(output.rulesEvaluated).toBe(4);
      expect(output.rulesMatched).toBe(1);
      expect(output.conclusions).toHaveLength(1);
      const conclusion = output.conclusions[0]!;
      expect(conclusion.id).toBe(TOOL_NAME + ':rule:' + ruleId);
      expect(conclusion.findingType).toBe('conclusion');
      expect(conclusion.kind).toBe(ruleId);
      expect(conclusion.rule).toEqual({ id: ruleId, pack: 'generic-secrets', version: '1.0.0' });
      expect(conclusion.severity).toBe(severity);
      expect(conclusion.cwe).toEqual([cwe]);
      expect(conclusion.confidence).toBe(confidence);
      expect(conclusion.verification?.status).toBe('unverified');
      expect(conclusion.references).toEqual(['generic_secret_scan:7']);
      expect(conclusion.evidence).toEqual(observation.evidence);
      expect(conclusion.evidence).not.toBe(observation.evidence);
      expect(conclusion.evidence[0]).not.toBe(observation.evidence[0]);
      expect(conclusion.limitations?.length ?? 0).toBeGreaterThan(0);
      expect(conclusion.remediation?.summary.trim().length).toBeGreaterThan(0);
      expect(conclusion.data).toMatchObject({
        patternId: data.patternId,
        category: data.category,
        label: data.label,
        maskedValue: data.maskedValue,
        offset: data.offset,
        length: data.length,
        binary: data.binary,
      });
      if (data.keyName !== undefined) {
        expect(conclusion.data?.['keyName']).toBe(data.keyName);
      }
      if ('line' in position) {
        expect(conclusion.data?.['line']).toBe(position.line);
        expect(conclusion.data?.['column']).toBe(position.column);
      }
      expect(conclusion.data).toEqual(JSON.parse(JSON.stringify(data)) as JsonObject);
      const serialized = JSON.stringify(conclusion);
      expect(serialized).not.toContain('SuperSecret12345');
      expect(serialized).not.toContain('fakefakefake');
    },
  );

  it('suppresses short or briefly masked generic assignments (maskedValue <redacted>)', () => {
    const shortData: GenericSecretFactData = {
      ...secretFact(),
      patternId: 'generic-assignment',
      category: 'generic',
      label: 'Generic secret assignment',
      maskedValue: '<redacted>',
      keyName: 'auth',
    };
    const observation = observationFor('generic_secret_scan:1', shortData as unknown as JsonObject);
    const output = runRules([factFor(shortData as unknown as JsonObject)], [observation]);
    expect(output.conclusions).toEqual([]);
    expect(output.rulesMatched).toBe(0);
    expect(output.rulesEvaluated).toBe(4);
  });

  it('does not match categories or malformed payloads and never throws', () => {
    const observations = [
      observationFor('generic_secret_scan:1'),
      observationFor('generic_secret_scan:2'),
      observationFor('generic_secret_scan:3'),
    ];
    const malformed: Array<Record<string, unknown>> = [
      {},
      { category: 'cloud-key' },
      { category: 'cloud-key', maskedValue: '   ' },
      { category: 42, maskedValue: 'AKIA\u2026UP' },
      { category: 'unknown', maskedValue: 'AKIA\u2026UP' },
      { category: 'generic', maskedValue: null },
      { category: 'private-key', maskedValue: '' },
    ];
    const facts = malformed.map((data, index) =>
      factFor(data as JsonObject, 'generic_secret_scan:' + String(index + 1)),
    );
    for (const fact of facts) {
      const output = runRules([fact], observations);
      expect(Array.isArray(output.conclusions)).toBe(true);
    }
    // Wrong fact kind is ignored entirely.
    const wrongKind = runRules(
      [factFor(secretFact() as unknown as JsonObject, 'generic_secret_scan:1', 'frontend.secret')],
      observations,
    );
    expect(wrongKind.conclusions).toEqual([]);
    expect(wrongKind.rulesMatched).toBe(0);
  });

  it('supports pack, rule and array selection and reports only matched rules', () => {
    const facts = [
      factFor(
        secretFact({
          category: 'cloud-key',
          maskedValue: 'AKIA\u2026UP',
          line: 2,
          column: 8,
        }) as unknown as JsonObject,
        'generic_secret_scan:1',
      ),
      factFor(
        secretFact({
          patternId: 'generic-assignment',
          category: 'generic',
          label: 'Generic secret assignment',
          maskedValue: 'Supe\u202645',
          keyName: 'api_token',
          offset: 40,
          length: 26,
          line: 3,
          column: 1,
        }) as unknown as JsonObject,
        'generic_secret_scan:2',
      ),
    ];
    const observations = [
      observationFor('generic_secret_scan:1'),
      observationFor('generic_secret_scan:2'),
    ];

    const packOutput = runRules(facts, observations, 'generic-secrets');
    expect(packOutput.rulesEvaluated).toBe(4);
    expect(packOutput.rulesMatched).toBe(2);
    expect(packOutput.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
      'generic-secrets.cloud-key',
      'generic-secrets.generic-assignment',
    ]);

    const ruleOutput = runRules(facts, observations, 'generic-secrets.token');
    expect(ruleOutput.rulesEvaluated).toBe(1);
    expect(ruleOutput.conclusions).toEqual([]);

    const arrayOutput = runRules(facts, observations, [
      'generic-secrets.cloud-key',
      'generic-secrets.private-key',
    ]);
    expect(arrayOutput.rulesEvaluated).toBe(2);
    expect(arrayOutput.conclusions.map((conclusion) => conclusion.id)).toEqual([
      TOOL_NAME + ':rule:generic-secrets.cloud-key',
    ]);
    expect(arrayOutput.conclusions[0]?.data).toMatchObject({
      maskedValue: 'AKIA\u2026UP',
      line: 2,
      column: 8,
    });

    const noneOutput = runRules(facts, observations, 'none');
    expect(noneOutput).toEqual({
      conclusions: [],
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
  });

  it('keeps every rule unverified and masked-only for fact data', () => {
    const rules: Rule[] = genericSecretsRulePack.rules;
    for (const rule of rules) {
      expect(rule.verification.status).toBe('unverified');
      expect(rule.cwe.length).toBeGreaterThan(0);
      expect(rule.remediation.summary.trim().length).toBeGreaterThan(0);
      expect(rule.limitations.length).toBeGreaterThan(0);
    }
    // A fact with an unexpected extra raw-looking field must not be copied into
    // conclusion data by the rule context builders.
    const factData = {
      ...(secretFact() as unknown as Record<string, unknown>),
      rawSecret: 'ShouldNeverAppear12345',
    } as unknown as JsonObject;
    const output = runRules([factFor(factData)], [observationFor()]);
    expect(output.conclusions).toHaveLength(1);
    expect(JSON.stringify(output.conclusions[0])).not.toContain('ShouldNeverAppear12345');
  });
});
