import { describe, expect, it } from 'vitest';
import { WardError } from '../src/core/errors.js';
import {
  SEVERITIES,
  canonicalJson,
  deserializeResult,
  serializeResult,
  validateToolRunResult,
} from '../src/core/evidence.js';
import type { TargetRef, ToolRunResult } from '../src/core/types.js';

const target: TargetRef = {
  path: '/tmp/example.bin',
  kind: 'generic-file',
  adapter: 'example-adapter',
  sizeBytes: 12,
  sha256: '0'.repeat(64),
};

function makeResult(): ToolRunResult {
  return {
    schemaVersion: 1,
    meta: {
      target,
      tool: 'example_tool',
      adapter: 'example-adapter',
      timestamp: '2026-01-02T03:04:05.000Z',
      wardVersion: '0.1.0',
      durationMs: 12,
    },
    findings: [
      {
        id: 'example_tool:1',
        findingType: 'observation',
        kind: 'string.match',
        title: 'Example finding',
        summary: 'A short summary',
        data: { value: 'hello', offset: 0 },
        evidence: [
          {
            kind: 'string',
            source: target.path,
            offset: 0,
            length: 5,
            snippet: 'hello',
            note: 'Printable string at offset 0',
          },
        ],
        limitations: ['Only scanned raw bytes.'],
        meta: {
          target,
          tool: 'example_tool',
          adapter: 'example-adapter',
          timestamp: '2026-01-02T03:04:05.000Z',
        },
      },
    ],
    limitations: ['Only scanned raw bytes.'],
    summary: 'One finding.',
    data: { returned: 1 },
  };
}

function expectResultInvalid(value: unknown): WardError {
  let caught: unknown;
  try {
    validateToolRunResult(value);
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(WardError);
  const wardError = caught as WardError;
  expect(wardError.code).toBe('RESULT_INVALID');
  const issues = wardError.details?.['issues'];
  expect(Array.isArray(issues)).toBe(true);
  expect((issues as unknown[]).length).toBeGreaterThan(0);
  return wardError;
}

describe('canonicalJson', () => {
  it('sorts keys recursively and preserves array order', () => {
    const value = {
      z: 1,
      a: { beta: true, alpha: [3, 1, { y: 'y', x: 'x' }] },
      m: null,
    };
    expect(canonicalJson(value)).toBe(
      '{"a":{"alpha":[3,1,{"x":"x","y":"y"}],"beta":true},"m":null,"z":1}',
    );
  });

  it('produces identical output regardless of key insertion order', () => {
    const first = { b: 2, a: { d: 4, c: 3 } };
    const second = { a: { c: 3, d: 4 }, b: 2 };
    expect(canonicalJson(first)).toBe(canonicalJson(second));
  });
});

describe('serializeResult / deserializeResult', () => {
  it('round-trips a valid result', () => {
    const result = makeResult();
    const text = serializeResult(result);
    expect(deserializeResult(text)).toEqual(result);
  });

  it('is stable regardless of input key insertion order', () => {
    const a = makeResult();
    const b: ToolRunResult = {
      data: { returned: 1 },
      summary: 'One finding.',
      limitations: ['Only scanned raw bytes.'],
      findings: [
        {
          meta: {
            timestamp: '2026-01-02T03:04:05.000Z',
            adapter: 'example-adapter',
            tool: 'example_tool',
            target: {
              sha256: '0'.repeat(64),
              sizeBytes: 12,
              adapter: 'example-adapter',
              kind: 'generic-file',
              path: '/tmp/example.bin',
            },
          },
          limitations: ['Only scanned raw bytes.'],
          evidence: [
            {
              note: 'Printable string at offset 0',
              snippet: 'hello',
              length: 5,
              offset: 0,
              source: '/tmp/example.bin',
              kind: 'string',
            },
          ],
          data: { offset: 0, value: 'hello' },
          summary: 'A short summary',
          title: 'Example finding',
          kind: 'string.match',
          id: 'example_tool:1',
          findingType: 'observation',
        },
      ],
      meta: {
        durationMs: 12,
        wardVersion: '0.1.0',
        timestamp: '2026-01-02T03:04:05.000Z',
        adapter: 'example-adapter',
        tool: 'example_tool',
        target: {
          sha256: '0'.repeat(64),
          sizeBytes: 12,
          adapter: 'example-adapter',
          kind: 'generic-file',
          path: '/tmp/example.bin',
        },
      },
      schemaVersion: 1,
    };
    expect(serializeResult(a)).toBe(serializeResult(b));
  });

  it('validates before serializing', () => {
    const broken = makeResult();
    broken.findings[0]!.evidence = [];
    expect(() => serializeResult(broken)).toThrow(WardError);
    try {
      serializeResult(broken);
    } catch (error) {
      expect((error as WardError).code).toBe('RESULT_INVALID');
      expect(Array.isArray((error as WardError).details?.['issues'])).toBe(true);
    }
  });
});

describe('validateToolRunResult', () => {
  it('accepts a valid result', () => {
    const result = makeResult();
    expect(validateToolRunResult(result)).toEqual(result);
  });

  it('rejects missing or empty evidence', () => {
    const missing = makeResult() as unknown as { findings: Record<string, unknown>[] };
    delete missing.findings[0]!['evidence'];
    expectResultInvalid(missing);

    const empty = makeResult();
    empty.findings[0]!.evidence = [];
    expectResultInvalid(empty);

    const missingData = makeResult() as unknown as { findings: Record<string, unknown>[] };
    delete missingData.findings[0]!['data'];
    expectResultInvalid(missingData);
  });

  it('rejects empty limitations at finding and result level', () => {
    const findingLevel = makeResult();
    findingLevel.findings[0]!.limitations = [];
    const error = expectResultInvalid(findingLevel);
    expect(String(error.details?.['issues'])).toContain('limitations');

    const blankFinding = makeResult();
    blankFinding.findings[0]!.limitations = ['   '];
    expectResultInvalid(blankFinding);

    const resultLevel = makeResult();
    resultLevel.limitations = [];
    expectResultInvalid(resultLevel);
  });

  it('rejects missing or non-ISO timestamps', () => {
    const missing = makeResult();
    const meta = missing.meta as unknown as Record<string, unknown>;
    delete meta['timestamp'];
    expectResultInvalid(missing);

    const bad = makeResult();
    bad.meta.timestamp = '2026-12-31 01:25:00';
    expectResultInvalid(bad);

    const badFinding = makeResult();
    badFinding.findings[0]!.meta.timestamp = 'yesterday';
    const error = expectResultInvalid(badFinding);
    expect(String(error.details?.['issues'])).toContain('timestamp');
  });

  it('rejects duplicate finding ids', () => {
    const result = makeResult();
    const duplicate = structuredClone(result.findings[0]!);
    result.findings.push(duplicate);
    const error = expectResultInvalid(result);
    expect(String(error.details?.['issues'])).toContain('duplicate finding id');
  });

  it('rejects meta.target.adapter that differs from meta.adapter', () => {
    const result = makeResult();
    result.meta.target = { ...result.meta.target, adapter: 'other-adapter' };
    result.findings[0]!.meta.target = {
      ...result.findings[0]!.meta.target,
      adapter: 'other-adapter',
    };
    const error = expectResultInvalid(result);
    expect(String(error.details?.['issues'])).toContain(
      'meta.target.adapter: must equal meta.adapter',
    );
  });

  it('rejects finding meta that differs from the result meta', () => {
    const targetDiff = makeResult();
    targetDiff.findings[0]!.meta.target = {
      ...targetDiff.findings[0]!.meta.target,
      kind: 'other-kind',
    };
    expect(String(expectResultInvalid(targetDiff).details?.['issues'])).toContain(
      'findings[0].meta.target: must equal meta.target',
    );

    const toolDiff = makeResult();
    toolDiff.findings[0]!.meta.tool = 'other_tool';
    expect(String(expectResultInvalid(toolDiff).details?.['issues'])).toContain(
      'findings[0].meta.tool: must equal meta.tool',
    );

    const adapterDiff = makeResult();
    adapterDiff.findings[0]!.meta.adapter = 'other-adapter';
    expect(String(expectResultInvalid(adapterDiff).details?.['issues'])).toContain(
      'findings[0].meta.adapter: must equal meta.adapter',
    );

    const timestampDiff = makeResult();
    timestampDiff.findings[0]!.meta.timestamp = '2026-01-02T03:04:06.000Z';
    expect(String(expectResultInvalid(timestampDiff).details?.['issues'])).toContain(
      'findings[0].meta.timestamp: must equal meta.timestamp',
    );
  });

  it('rejects bad evidence kind and negative offset', () => {
    const badKind = makeResult() as unknown as {
      findings: { evidence: Record<string, unknown>[] }[];
    };
    badKind.findings[0]!.evidence[0]!['kind'] = 'bogus';
    expectResultInvalid(badKind);

    const negative = makeResult();
    negative.findings[0]!.evidence[0]!.offset = -1;
    expectResultInvalid(negative);
  });

  it('rejects malformed JSON in deserializeResult', () => {
    let caught: unknown;
    try {
      deserializeResult('{not valid json');
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const wardError = caught as WardError;
    expect(wardError.code).toBe('RESULT_INVALID');
    expect(Array.isArray(wardError.details?.['issues'])).toBe(true);
  });

  it('rejects non-object JSON in deserializeResult', () => {
    expect(() => deserializeResult('null')).toThrow(WardError);
    expect(() => deserializeResult('[]')).toThrow(WardError);
  });
});

function makeRuleResult(): ToolRunResult {
  const result = makeResult();
  const observation = result.findings[0]!;
  const finding = { ...observation };
  result.findings.unshift(finding);
  finding.id = 'example_tool:rule:web.headers.missing-hsts';
  finding.findingType = 'conclusion';
  finding.kind = 'web.header.missing';
  finding.title = 'HSTS header is missing';
  finding.confidence = 0.95;
  finding.cwe = ['CWE-319'];
  finding.tags = ['web', 'headers'];
  finding.verification = { status: 'verified', method: 'GET response headers inspected.' };
  finding.references = [observation.id];
  finding.severity = 'medium';
  finding.remediation = {
    summary: 'Send Strict-Transport-Security on every HTTPS response.',
    steps: ['Add Strict-Transport-Security to HTTPS responses.'],
    links: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security'],
  };
  finding.rule = { id: 'web.headers.missing-hsts', pack: 'website', version: '1.0.0' };
  finding.evidence = [
    {
      kind: 'http',
      source: 'https://example.com/',
      snippet: 'HTTP/1.1 200 OK',
      note: 'Root response headers.',
      extra: { status: 200 },
    },
    {
      kind: 'tls',
      source: 'example.com:443',
      snippet: 'TLSv1.3, cipher TLS_AES_256_GCM_SHA384',
    },
  ];
  observation.evidence = structuredClone(finding.evidence);
  return result;
}

describe('validateToolRunResult Phase 2 extensions', () => {
  it('exports the severity enum', () => {
    expect(SEVERITIES).toEqual(['info', 'low', 'medium', 'high', 'critical']);
  });

  it('accepts a valid rule-backed conclusion with http and tls evidence and round-trips it', () => {
    const result = makeRuleResult();
    expect(validateToolRunResult(result)).toEqual(result);
    const roundTrip = deserializeResult(serializeResult(result));
    expect(roundTrip).toEqual(result);
    expect(roundTrip.findings[0]!.rule).toEqual({
      id: 'web.headers.missing-hsts',
      pack: 'website',
      version: '1.0.0',
    });
  });

  it('does not report a broken reference when the observation has an unrelated title error', () => {
    const result = makeRuleResult();
    result.findings[1]!.title = '';
    expect(expectResultInvalid(result).details?.['issues']).toEqual([
      'findings[1].title: expected non-empty string',
    ]);
  });

  it('still detects duplicate ids when a finding also has a title error', () => {
    const result = makeResult();
    result.findings.push({ ...result.findings[0]!, title: '' });
    expect(expectResultInvalid(result).details?.['issues']).toEqual(
      expect.arrayContaining([
        'findings[1].title: expected non-empty string',
        'findings[1].id: duplicate finding id "example_tool:1"',
      ]),
    );
  });

  it('accepts optional severity and remediation on observations and agent conclusions', () => {
    const withExtras = makeResult();
    withExtras.findings[0]!.severity = 'low';
    withExtras.findings[0]!.remediation = { summary: 'Review the embedded value.' };
    expect(validateToolRunResult(withExtras)).toEqual(withExtras);

    const conclusion = makeResult();
    const finding = conclusion.findings[0]!;
    finding.findingType = 'conclusion';
    finding.confidence = 0.7;
    finding.references = ['example_tool:1'];
    finding.severity = 'high';
    finding.remediation = { summary: 'Rotate the credential.', steps: ['Revoke the old key.'] };
    expect(validateToolRunResult(conclusion)).toEqual(conclusion);
  });

  it('rejects an invalid severity', () => {
    const result = makeResult();
    (result.findings[0] as unknown as Record<string, unknown>)['severity'] = 'urgent';
    const error = expectResultInvalid(result);
    expect(String(error.details?.['issues'])).toContain('severity');
  });

  it('validates remediation shape', () => {
    const cases: Array<(remediation: Record<string, unknown>) => void> = [
      (remediation) => {
        delete remediation['summary'];
      },
      (remediation) => {
        remediation['summary'] = '   ';
      },
      (remediation) => {
        remediation['steps'] = [];
      },
      (remediation) => {
        remediation['steps'] = ['ok', '   '];
      },
      (remediation) => {
        remediation['links'] = [];
      },
      (remediation) => {
        remediation['links'] = ['  '];
      },
      (remediation) => {
        remediation['extra'] = true;
      },
    ];
    for (const mutate of cases) {
      const result = makeResult();
      const remediation: Record<string, unknown> = { summary: 'Fix it.', steps: ['Do this.'] };
      mutate(remediation);
      (result.findings[0] as unknown as Record<string, unknown>)['remediation'] = remediation;
      expectResultInvalid(result);
    }
  });

  it('validates rule metadata shape', () => {
    const goodRule = { id: 'web.headers.missing-hsts', pack: 'website', version: '1.0.0' };
    for (const field of ['id', 'pack', 'version']) {
      const result = makeRuleResult();
      const rule = { ...goodRule } as Record<string, unknown>;
      delete rule[field];
      (result.findings[0] as unknown as Record<string, unknown>)['rule'] = rule;
      const error = expectResultInvalid(result);
      expect(String(error.details?.['issues'])).toContain('rule.' + field);
    }
    const withUnknown = makeRuleResult();
    (withUnknown.findings[0] as unknown as Record<string, unknown>)['rule'] = {
      ...goodRule,
      extra: 'nope',
    };
    expect(String(expectResultInvalid(withUnknown).details?.['issues'])).toContain(
      'rule.extra: unexpected property',
    );
    const blank = makeRuleResult();
    (blank.findings[0] as unknown as Record<string, unknown>)['rule'] = { ...goodRule, id: '  ' };
    expectResultInvalid(blank);
  });

  it('rejects rule metadata on an observation', () => {
    const result = makeResult();
    const finding = result.findings[0]!;
    finding.rule = { id: 'web.headers.missing-hsts', pack: 'website', version: '1.0.0' };
    const error = expectResultInvalid(result);
    const issues = String(error.details?.['issues']);
    expect(issues).toContain('rule conclusions require findingType "conclusion"');
  });

  it('rejects rule conclusions missing required semantic fields', () => {
    for (const field of ['cwe', 'severity', 'remediation', 'verification'] as const) {
      const result = makeRuleResult();
      delete (result.findings[0] as unknown as Record<string, unknown>)[field];
      const error = expectResultInvalid(result);
      const issues = String(error.details?.['issues']);
      expect(issues).toContain(field);
      expect(issues).toContain('rule conclusions require');
    }
  });

  it('rejects a rule conclusion without confidence or references', () => {
    const noConfidence = makeRuleResult();
    delete noConfidence.findings[0]!.confidence;
    expect(String(expectResultInvalid(noConfidence).details?.['issues'])).toContain('confidence');

    const noReferences = makeRuleResult();
    delete noReferences.findings[0]!.references;
    expect(String(expectResultInvalid(noReferences).details?.['issues'])).toContain('references');
  });
});
