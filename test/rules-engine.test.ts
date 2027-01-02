import { describe, expect, it } from 'vitest';
import { WardError } from '../src/core/errors.js';
import { validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type { FindingDraft, TargetAdapter, ToolDescriptor } from '../src/core/types.js';
import {
  FACT_KINDS,
  builtinRulePacks,
  evaluateRules,
  getBuiltinRulePacks,
  type EvaluateRulesInput,
  type Rule,
  type RuleFact,
  type RuleMatch,
  type RulePack,
} from '../src/rules/index.js';
import { BUILTIN_RULE_COUNT, BUILTIN_RULE_IDS } from './fixtures/builtin-rules.js';

const FIXED_TIME = '2026-01-02T03:04:05.000Z';

function makeRule(overrides: Partial<Rule> = {}): Rule {
  return {
    id: 'web.headers.missing-hsts',
    title: 'Strict-Transport-Security header is missing',
    description: 'HTTPS responses should instruct browsers to enforce HTTPS.',
    kind: 'web.header.missing',
    severity: 'medium',
    cwe: ['CWE-319'],
    tags: ['web', 'headers', 'tls'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.HTTP_RESPONSE,
    evaluate: () => ({ data: { header: 'strict-transport-security' } }),
    remediation: {
      summary: 'Send Strict-Transport-Security on every HTTPS response.',
      steps: ['Add Strict-Transport-Security: max-age=31536000; includeSubDomains.'],
      links: [
        'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
      ],
    },
    verification: {
      status: 'verified',
      method: 'GET response headers inspected directly.',
    },
    limitations: ['Checked only on the fetched HTTPS root response.'],
    ...overrides,
  };
}

function makePack(id: string, rules: Rule[], version = '1.0.0'): RulePack {
  return {
    id,
    version,
    title: `Pack ${id}`,
    description: `Rule pack ${id}`,
    rules,
  };
}

function makeObservation(id = 'website_audit:obs:http-root'): FindingDraft {
  return {
    id,
    kind: 'http.response',
    title: 'HTTP response for https://example.com/',
    data: { status: 200 },
    evidence: [
      {
        kind: 'http',
        source: 'https://example.com/',
        snippet: 'HTTP/1.1 200 OK\ncontent-type: text/html',
        note: 'Response headers for the root document.',
        extra: { status: 200 },
      },
    ],
  };
}

function makeFact(
  overrides: Partial<RuleFact> = {},
  observationId = 'website_audit:obs:http-root',
): RuleFact {
  return {
    kind: FACT_KINDS.HTTP_RESPONSE,
    observationId,
    data: { url: 'https://example.com/', status: 200 },
    ...overrides,
  };
}

function baseInput(overrides: Partial<EvaluateRulesInput> = {}): EvaluateRulesInput {
  const pack = makePack('website', [makeRule()]);
  return {
    toolName: 'website_audit',
    facts: [makeFact()],
    observations: [makeObservation()],
    timestamp: FIXED_TIME,
    packs: [pack],
    ...overrides,
  };
}

describe('evaluateRules', () => {
  it('builds a rule-backed conclusion with metadata, references and copied evidence', () => {
    const observation = makeObservation();
    const input = baseInput({ observations: [observation] });
    const output = evaluateRules(input);

    expect(output.rulePacks).toEqual([{ id: 'website', version: '1.0.0' }]);
    expect(output.rulesEvaluated).toBe(1);
    expect(output.rulesMatched).toBe(1);
    expect(output.conclusions).toHaveLength(1);

    const conclusion = output.conclusions[0]!;
    expect(conclusion.id).toBe('website_audit:rule:web.headers.missing-hsts');
    expect(conclusion.findingType).toBe('conclusion');
    expect(conclusion.kind).toBe('web.header.missing');
    expect(conclusion.title).toBe('Strict-Transport-Security header is missing');
    expect(conclusion.summary).toBe('HTTPS responses should instruct browsers to enforce HTTPS.');
    expect(conclusion.data).toEqual({ header: 'strict-transport-security' });
    expect(conclusion.evidence).toEqual(observation.evidence);
    expect(conclusion.evidence).not.toBe(observation.evidence);
    expect(conclusion.evidence[0]).not.toBe(observation.evidence[0]);
    expect(conclusion.limitations).toEqual(['Checked only on the fetched HTTPS root response.']);
    expect(conclusion.confidence).toBe(0.95);
    expect(conclusion.cwe).toEqual(['CWE-319']);
    expect(conclusion.tags).toEqual(['web', 'headers', 'tls']);
    expect(conclusion.verification).toEqual({
      status: 'verified',
      method: 'GET response headers inspected directly.',
    });
    expect(conclusion.remediation).toEqual({
      summary: 'Send Strict-Transport-Security on every HTTPS response.',
      steps: ['Add Strict-Transport-Security: max-age=31536000; includeSubDomains.'],
      links: [
        'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
      ],
    });
    expect(conclusion.rule).toEqual({
      id: 'web.headers.missing-hsts',
      pack: 'website',
      version: '1.0.0',
    });
    expect(conclusion.references).toEqual(['website_audit:obs:http-root']);
    expect(conclusion.severity).toBe('medium');
  });

  it('applies match overrides for title, summary, data, confidence, limitations and evidence', () => {
    const overrideEvidence = [
      { kind: 'http' as const, source: 'https://example.com/', snippet: 'override' },
    ];
    const rule = makeRule({
      evaluate: (): RuleMatch => ({
        title: 'Override title',
        summary: 'Override summary',
        data: { custom: true },
        evidence: overrideEvidence,
        limitations: [
          'Checked only on the fetched HTTPS root response.',
          'Extra match limitation.',
        ],
        confidence: 0.6,
      }),
    });
    const output = evaluateRules(
      baseInput({
        packs: [makePack('website', [rule])],
      }),
    );
    const conclusion = output.conclusions[0]!;
    expect(conclusion.title).toBe('Override title');
    expect(conclusion.summary).toBe('Override summary');
    expect(conclusion.data).toEqual({ custom: true });
    expect(conclusion.evidence).toEqual(overrideEvidence);
    expect(conclusion.confidence).toBe(0.6);
    expect(conclusion.limitations).toEqual([
      'Checked only on the fetched HTTPS root response.',
      'Extra match limitation.',
    ]);
  });

  it('omits limitations when neither rule nor match declare one (runner fallback)', () => {
    const rule = makeRule({ limitations: [] });
    const output = evaluateRules(baseInput({ packs: [makePack('website', [rule])] }));
    expect('limitations' in output.conclusions[0]!).toBe(false);
  });

  it('default selection evaluates every rule of every pack in declaration order', () => {
    const packA = makePack('website', [
      makeRule({ id: 'web.a.first', evaluate: () => ({ data: { rule: 'a1' } }) }),
      makeRule({ id: 'web.a.second', evaluate: () => ({ data: { rule: 'a2' } }) }),
    ]);
    const packB = makePack(
      'extra',
      [makeRule({ id: 'extra.b.first', evaluate: () => ({ data: { rule: 'b1' } }) })],
      '2.0.0',
    );
    const input = baseInput({
      packs: [packA, packB],
      facts: [makeFact(), makeFact({ kind: FACT_KINDS.HTTP_COOKIE })],
      selection: undefined,
    });
    const output = evaluateRules(input);
    expect(output.rulePacks).toEqual([
      { id: 'website', version: '1.0.0' },
      { id: 'extra', version: '2.0.0' },
    ]);
    expect(output.rulesEvaluated).toBe(3);
    expect(output.rulesMatched).toBe(3);
    expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
      'website_audit:rule:web.a.first',
      'website_audit:rule:web.a.second',
      'website_audit:rule:extra.b.first',
    ]);

    const explicitDefault = evaluateRules({ ...input, selection: 'default' });
    expect(explicitDefault).toEqual(output);
  });

  it('selection "none" returns no conclusions and evaluates no rules', () => {
    const output = evaluateRules(baseInput({ selection: 'none' }));
    expect(output).toEqual({ conclusions: [], rulePacks: [], rulesEvaluated: 0, rulesMatched: 0 });
  });

  it('selects all rules of a pack by pack id', () => {
    const website = makePack('website', [makeRule({ id: 'web.one' }), makeRule({ id: 'web.two' })]);
    const other = makePack('other', [makeRule({ id: 'other.one' })]);
    const output = evaluateRules(
      baseInput({
        packs: [website, other],
        selection: 'website',
      }),
    );
    expect(output.rulePacks).toEqual([{ id: 'website', version: '1.0.0' }]);
    expect(output.rulesEvaluated).toBe(2);
    expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
      'web.one',
      'web.two',
    ]);
  });

  it('selects a single rule by rule id', () => {
    const website = makePack('website', [makeRule({ id: 'web.one' }), makeRule({ id: 'web.two' })]);
    const other = makePack('other', [makeRule({ id: 'other.one' })]);
    const output = evaluateRules(
      baseInput({
        packs: [website, other],
        selection: 'web.two',
      }),
    );
    expect(output.rulePacks).toEqual([{ id: 'website', version: '1.0.0' }]);
    expect(output.rulesEvaluated).toBe(1);
    expect(output.conclusions).toHaveLength(1);
    expect(output.conclusions[0]!.rule?.id).toBe('web.two');
  });

  it('array selection deduplicates and preserves pack/rule declaration order', () => {
    const packA = makePack('website', [
      makeRule({ id: 'web.a.first' }),
      makeRule({ id: 'web.a.second' }),
    ]);
    const packB = makePack('extra', [makeRule({ id: 'extra.b.first' })]);
    const output = evaluateRules(
      baseInput({
        packs: [packA, packB],
        selection: ['extra.b.first', 'website', 'web.a.first', 'extra'],
      }),
    );
    expect(output.rulePacks).toEqual([
      { id: 'website', version: '1.0.0' },
      { id: 'extra', version: '1.0.0' },
    ]);
    expect(output.rulesEvaluated).toBe(3);
    expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
      'website_audit:rule:web.a.first',
      'website_audit:rule:web.a.second',
      'website_audit:rule:extra.b.first',
    ]);
  });

  it('rejects an unknown selection with INVALID_ARGUMENT, hint and details', () => {
    const pack = makePack('website', [makeRule({ id: 'web.headers.missing-hsts' })]);
    let caught: unknown;
    try {
      evaluateRules(
        baseInput({
          packs: [pack],
          selection: ['website', 'web.nope'],
        }),
      );
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const wardError = caught as WardError;
    expect(wardError.code).toBe('INVALID_ARGUMENT');
    expect(wardError.message).toBe('Unknown rule pack or rule "web.nope"');
    expect(wardError.hint).toContain('Available rule packs: website (1 rule).');
    expect(wardError.hint).toContain('details.availableRules');
    expect(wardError.hint).not.toContain('web.headers.missing-hsts');
    expect(wardError.hint.length).toBeLessThan(400);
    expect(wardError.details).toEqual({
      selection: ['website', 'web.nope'],
      availablePacks: ['website'],
      availableRules: ['web.headers.missing-hsts'],
    });
  });

  it('rejects duplicate rule ids across packs as INTERNAL_ERROR', () => {
    const packA = makePack('a', [makeRule({ id: 'dup.rule' })]);
    const packB = makePack('b', [makeRule({ id: 'dup.rule' })]);
    let caught: unknown;
    try {
      evaluateRules(baseInput({ packs: [packA, packB] }));
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const wardError = caught as WardError;
    expect(wardError.code).toBe('INTERNAL_ERROR');
    expect(wardError.details).toEqual({ ruleId: 'dup.rule', packs: ['a', 'b'] });
  });

  it('numbers duplicate rule matches as :1, :2, :3 ids', () => {
    const rule = makeRule();
    const output = evaluateRules(
      baseInput({
        packs: [makePack('website', [rule])],
        facts: [makeFact({}, 'obs:1'), makeFact({}, 'obs:2'), makeFact({}, 'obs:3')],
        observations: [
          makeObservation('obs:1'),
          makeObservation('obs:2'),
          makeObservation('obs:3'),
        ],
      }),
    );
    expect(output.rulesMatched).toBe(3);
    expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
      'website_audit:rule:web.headers.missing-hsts',
      'website_audit:rule:web.headers.missing-hsts:2',
      'website_audit:rule:web.headers.missing-hsts:3',
    ]);
    expect(output.conclusions.map((conclusion) => conclusion.references)).toEqual([
      ['obs:1'],
      ['obs:2'],
      ['obs:3'],
    ]);
  });

  it('throws RESULT_INVALID when the referenced observation is missing or has no evidence', () => {
    const rule = makeRule();
    const missing = baseInput({
      packs: [makePack('website', [rule])],
      facts: [makeFact({}, 'obs:missing')],
      observations: [makeObservation('obs:other')],
    });
    let caught: unknown;
    try {
      evaluateRules(missing);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const missingError = caught as WardError;
    expect(missingError.code).toBe('RESULT_INVALID');
    expect(missingError.message).toContain('web.headers.missing-hsts');
    expect(missingError.message).toContain('obs:missing');
    expect(missingError.hint).toContain('observation');
    expect(missingError.details).toEqual({
      ruleId: 'web.headers.missing-hsts',
      observationId: 'obs:missing',
    });

    const noEvidence = baseInput({
      packs: [makePack('website', [rule])],
      facts: [makeFact({}, 'obs:empty')],
      observations: [{ ...makeObservation('obs:empty'), evidence: [] }],
    });
    expect(() => evaluateRules(noEvidence)).toThrow(WardError);
  });

  it.each([true, false])(
    'requires a backing observation even with custom evidence = %s',
    (override) => {
      const observation = makeObservation();
      const rule = makeRule({
        evaluate: () => (override ? { evidence: observation.evidence } : {}),
      });
      const packs = [makePack('website', [rule])];
      const invalid: FindingDraft[][] = [
        [],
        [{ ...observation, findingType: 'conclusion' }],
        [{ ...observation, evidence: [] }],
      ];
      for (const observations of invalid) {
        expect(() => evaluateRules(baseInput({ packs, observations }))).toThrow(
          expect.objectContaining({
            code: 'RESULT_INVALID',
            details: { ruleId: rule.id, observationId: observation.id },
          }),
        );
      }
    },
  );

  it('throws RESULT_INVALID when match.evidence is explicitly empty', () => {
    const rule = makeRule({ evaluate: () => ({ evidence: [] }) });
    expect(() => evaluateRules(baseInput({ packs: [makePack('website', [rule])] }))).toThrowError(
      WardError,
    );
    try {
      evaluateRules(baseInput({ packs: [makePack('website', [rule])] }));
    } catch (error) {
      expect((error as WardError).code).toBe('RESULT_INVALID');
    }
  });

  it('evaluates only facts whose kind matches rule.appliesTo', () => {
    const seen: string[] = [];
    const rule = makeRule({
      evaluate: (fact) => {
        seen.push(fact.kind);
        return { data: { observedKind: fact.kind } };
      },
    });
    const output = evaluateRules(
      baseInput({
        packs: [makePack('website', [rule])],
        facts: [
          makeFact({ kind: FACT_KINDS.HTTP_COOKIE }),
          makeFact({ kind: FACT_KINDS.HTTP_RESPONSE }),
          makeFact({ kind: FACT_KINDS.TLS_HANDSHAKE }),
        ],
      }),
    );
    expect(seen).toEqual(['http.response']);
    expect(output.rulesMatched).toBe(1);
  });

  it('passes the result timestamp to evaluate()', () => {
    const timestamps: string[] = [];
    const rule = makeRule({
      evaluate: (_fact, context) => {
        timestamps.push(context.timestamp);
        return { data: { timestamp: context.timestamp } };
      },
    });
    const output = evaluateRules(
      baseInput({
        timestamp: '2026-03-04T05:06:07.000Z',
        packs: [makePack('website', [rule])],
      }),
    );
    expect(timestamps).toEqual(['2026-03-04T05:06:07.000Z']);
    expect(output.conclusions[0]!.data).toEqual({ timestamp: '2026-03-04T05:06:07.000Z' });
  });

  it('wraps non-Ward evaluate() errors as TOOL_EXECUTION_FAILED and preserves WardError', () => {
    const throwing = makeRule({
      id: 'web.boom',
      evaluate: () => {
        throw new Error('exploded');
      },
    });
    let caught: unknown;
    try {
      evaluateRules(
        baseInput({
          packs: [makePack('website', [throwing])],
        }),
      );
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const wrapped = caught as WardError;
    expect(wrapped.code).toBe('TOOL_EXECUTION_FAILED');
    expect(wrapped.message).toContain('web.boom');
    expect(wrapped.message).toContain('exploded');
    expect(wrapped.hint).toContain('web.boom');
    expect(wrapped.details?.['ruleId']).toBe('web.boom');
    expect(wrapped.details?.['cause']).toBe('exploded');

    const custom = new WardError({
      code: 'RESULT_INVALID',
      message: 'custom rule error',
      hint: 'fix the rule',
    });
    const wardThrowing = makeRule({
      evaluate: () => {
        throw custom;
      },
    });
    try {
      evaluateRules(baseInput({ packs: [makePack('website', [wardThrowing])] }));
      throw new Error('expected evaluateRules to throw');
    } catch (error) {
      expect(error).toBe(custom);
    }
  });

  it('is deterministic and does not mutate facts or observations', () => {
    const input = baseInput();
    const before = JSON.parse(JSON.stringify(input)) as unknown;
    const first = evaluateRules(input);
    const second = evaluateRules(input);
    expect(second).toEqual(first);
    expect(JSON.parse(JSON.stringify(input))).toEqual(before);
  });

  it('registers the expected packs in order with globally unique rule ids', () => {
    expect(getBuiltinRulePacks()).toBe(builtinRulePacks);
    // Independent catalog baseline. Review these sizes when adding or removing rules.
    expect(builtinRulePacks.map((pack) => [pack.id, pack.rules.length])).toEqual([
      ['website', 43],
      ['frontend', 17],
      ['electron', 25],
      ['server-config', 53],
      ['generic-secrets', 4],
      ['go-binary', 5],
    ]);
    expect(new Set(BUILTIN_RULE_IDS).size).toBe(BUILTIN_RULE_COUNT);
  });

  it('evaluates all built-in rules by default and only matches applicable facts', () => {
    const output = evaluateRules({
      toolName: 'website_audit',
      facts: [makeFact()],
      observations: [makeObservation()],
      timestamp: FIXED_TIME,
    });
    expect(output.rulePacks).toEqual([
      { id: 'website', version: '1.1.0' },
      { id: 'frontend', version: '1.0.0' },
      { id: 'electron', version: '1.0.0' },
      { id: 'server-config', version: '1.0.0' },
      { id: 'generic-secrets', version: '1.0.0' },
      { id: 'go-binary', version: '1.0.0' },
    ]);
    expect(output.rulesEvaluated).toBe(BUILTIN_RULE_COUNT);
    expect(output.rulesMatched).toBe(6);
    expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
      'website_audit:rule:web.headers.missing-csp',
      'website_audit:rule:web.headers.missing-nosniff',
      'website_audit:rule:web.headers.missing-frame-protection',
      'website_audit:rule:web.headers.missing-referrer-policy',
      'website_audit:rule:web.headers.missing-permissions-policy',
      'website_audit:rule:web.transport.https-redirect-missing',
    ]);
  });

  it('produces conclusions the runner accepts and validates end to end', async () => {
    const tool: ToolDescriptor = {
      name: 'website_audit',
      description: 'Test rule-scan tool',
      returns: 'observations plus rule conclusions',
      readOnly: true,
      limitations: ['Static tool limitation.'],
      inputSchema: { type: 'object', additionalProperties: false, properties: {} },
    };
    const adapter: TargetAdapter = {
      id: 'website',
      name: 'Website',
      description: 'Test website adapter',
      targetKinds: [{ id: 'website', label: 'Website', description: 'URL target', source: 'url' }],
      externalTools: [],
      tools: [tool],
      detect: () => 1,
      validateTarget: () => ({ ok: true }),
      execute: async (_tool, context) => {
        const observation = makeObservation('website_audit:obs:http-root');
        observation.evidence = [
          {
            kind: 'http',
            source: context.target.path,
            snippet: 'HTTP/1.1 200 OK',
            note: 'Root response headers.',
          },
        ];
        const evaluation = evaluateRules({
          toolName: 'website_audit',
          facts: [makeFact()],
          observations: [observation],
          timestamp: context.timestamp,
          packs: [makePack('website', [makeRule()])],
        });
        return { findings: [observation, ...evaluation.conclusions] };
      },
    };
    const registry = createRegistry({ adapters: [adapter] });
    const result = await runTool(
      { tool: 'website_audit', target: 'https://example.com/', kind: 'website' },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target).toEqual({
      path: 'https://example.com/',
      kind: 'website',
      adapter: 'website',
    });
    const conclusion = result.findings.find((finding) => finding.findingType === 'conclusion');
    expect(conclusion).toBeDefined();
    expect(conclusion?.rule).toEqual({
      id: 'web.headers.missing-hsts',
      pack: 'website',
      version: '1.0.0',
    });
    expect(conclusion?.references).toEqual(['website_audit:obs:http-root']);
  });
});
