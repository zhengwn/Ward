import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import { afterEach, describe, expect, it } from 'vitest';
import { validateToolArgs } from '../src/core/args.js';
import { WardError } from '../src/core/errors.js';
import { deserializeResult, serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type {
  Finding,
  JsonObject,
  TargetAdapter,
  TargetRef,
  ToolDescriptor,
  ToolOutput,
  ToolRunResult,
} from '../src/core/types.js';

const FIXED_TIME = '2026-01-02T03:04:05.000Z';
const SCHEMA = JSON.parse(
  readFileSync(new URL('../schema/ward-result.schema.json', import.meta.url), 'utf8'),
) as object;
const ajv = new Ajv2020({ allErrors: true, strict: true });
const validateSchema = ajv.compile(SCHEMA);

function schemaAccepts(value: unknown): boolean {
  return validateSchema(value) === true;
}

function validatorAccepts(value: unknown): boolean {
  try {
    validateToolRunResult(value);
    return true;
  } catch {
    return false;
  }
}

function expectValidatorInvalid(value: unknown): WardError {
  let caught: unknown;
  try {
    validateToolRunResult(value);
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(WardError);
  const wardError = caught as WardError;
  expect(wardError.code).toBe('RESULT_INVALID');
  return wardError;
}

const target: TargetRef = {
  path: '/tmp/example.bin',
  kind: 'generic-file',
  adapter: 'example-adapter',
  sizeBytes: 24,
  sha256: 'a'.repeat(64),
};

const observationFinding: Finding = {
  id: 'example_tool:1',
  findingType: 'observation',
  kind: 'string.match',
  title: 'String "SECRET" at offset 0x4',
  data: { value: 'SECRET', offset: 4, length: 6 },
  evidence: [
    {
      kind: 'string',
      source: target.path,
      offset: 4,
      length: 6,
      snippet: 'SECRET',
      note: 'Printable ascii string at byte offset 0x4 (length 6 bytes).',
    },
  ],
  limitations: ['Only scanned raw bytes.'],
  meta: {
    target,
    tool: 'example_tool',
    adapter: 'example-adapter',
    timestamp: FIXED_TIME,
  },
};

function makeResult(findings: Finding[] = [observationFinding]): ToolRunResult {
  return {
    schemaVersion: 1,
    meta: {
      target,
      tool: 'example_tool',
      adapter: 'example-adapter',
      timestamp: FIXED_TIME,
      wardVersion: '0.1.0',
      durationMs: 8,
    },
    findings: findings.map((finding) => clone(finding)),
    limitations: ['Only scanned raw bytes.'],
  };
}

const conclusionFinding: Finding = {
  id: 'analyst:1',
  findingType: 'conclusion',
  kind: 'vulnerability.weakness',
  title: 'Hard-coded credential candidate',
  data: { candidate: 'SECRET' },
  evidence: [
    {
      kind: 'string',
      source: target.path,
      offset: 4,
      length: 6,
      snippet: 'SECRET',
    },
  ],
  limitations: ['Not validated against any live service.'],
  confidence: 0.72,
  cwe: ['CWE-798'],
  tags: ['credential'],
  verification: {
    status: 'unverified',
    method: 'Confirm in an authorized test environment before reporting.',
  },
  references: ['example_tool:1'],
  meta: {
    target,
    tool: 'example_tool',
    adapter: 'example-adapter',
    timestamp: FIXED_TIME,
  },
};

const ruleConclusionFinding: Finding = {
  id: 'example_tool:rule:web.headers.missing-hsts',
  findingType: 'conclusion',
  kind: 'web.header.missing',
  title: 'Strict-Transport-Security header is missing',
  summary: 'The HTTPS response does not send Strict-Transport-Security.',
  data: { url: 'https://example.com/', header: 'strict-transport-security' },
  evidence: [
    {
      kind: 'http',
      source: 'https://example.com/',
      snippet: 'HTTP/1.1 200 OK\ncontent-type: text/html',
      note: 'Response headers for the root document.',
      extra: { method: 'GET', status: 200 },
    },
    {
      kind: 'tls',
      source: 'example.com:443',
      snippet: 'TLSv1.3, cipher TLS_AES_256_GCM_SHA384',
      extra: { protocol: 'TLSv1.3' },
    },
  ],
  limitations: ['Checked only on the fetched HTTPS root response.'],
  confidence: 0.95,
  cwe: ['CWE-319'],
  tags: ['web', 'headers', 'tls'],
  verification: {
    status: 'verified',
    method: 'GET https://example.com/ response headers inspected directly.',
  },
  references: ['example_tool:1'],
  severity: 'medium',
  remediation: {
    summary: 'Send Strict-Transport-Security on every HTTPS response.',
    steps: [
      'Emit Strict-Transport-Security: max-age=31536000; includeSubDomains after verifying subdomains.',
    ],
    links: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security'],
  },
  rule: { id: 'web.headers.missing-hsts', pack: 'website', version: '1.0.0' },
  meta: {
    target,
    tool: 'example_tool',
    adapter: 'example-adapter',
    timestamp: FIXED_TIME,
  },
};

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

describe('schema/ward-result.schema.json and validateToolRunResult agreement', () => {
  it('compiles the published schema with Ajv 2020-12', () => {
    expect(SCHEMA).toMatchObject({
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      title: 'Ward ToolRunResult',
    });
  });

  it('accepts valid observation and conclusion results', () => {
    expect(validatorAccepts(makeResult())).toBe(true);
    expect(schemaAccepts(makeResult())).toBe(true);
    expect(schemaAccepts(makeResult([conclusionFinding]))).toBe(true);
    expect(validatorAccepts(makeResult([conclusionFinding]))).toBe(true);
    expect(serializeResult(makeResult([conclusionFinding]))).toContain(
      '"findingType":"conclusion"',
    );
  });

  it('accepts valid rule-backed conclusions and http/tls evidence', () => {
    const result = makeResult([observationFinding, clone(ruleConclusionFinding)]);
    expect(schemaAccepts(result)).toBe(true);
    expect(validatorAccepts(result)).toBe(true);
    const serialized = serializeResult(result);
    expect(serialized).toContain('"rule":{"id":"web.headers.missing-hsts"');
    expect(serialized).toContain('"severity":"medium"');
    expect(deserializeResult(serialized)).toEqual(result);
  });

  it('accepts optional severity and remediation on observations', () => {
    const result = makeResult();
    result.findings[0]!.severity = 'low';
    result.findings[0]!.remediation = { summary: 'Inspect the value.', steps: ['Open in hex.'] };
    expect(schemaAccepts(result)).toBe(true);
    expect(validatorAccepts(result)).toBe(true);
  });

  const invalidCases: Array<[string, (result: ToolRunResult) => void]> = [
    [
      'finding without evidence',
      (result) => {
        result.findings[0]!.evidence = [];
      },
    ],
    [
      'finding with empty limitations',
      (result) => {
        result.findings[0]!.limitations = [];
      },
    ],
    [
      'finding with whitespace-only title',
      (result) => {
        result.findings[0]!.title = '   ';
      },
    ],
    [
      'finding without findingType',
      (result) => {
        delete (result.findings[0] as Partial<Finding>).findingType;
      },
    ],
    [
      'finding with unknown property',
      (result) => {
        (result.findings[0] as unknown as Record<string, unknown>)['unexpected'] = true;
      },
    ],
    [
      'result with unknown property',
      (result) => {
        (result as unknown as Record<string, unknown>)['extraTopLevel'] = 1;
      },
    ],
    [
      'evidence with unknown property',
      (result) => {
        (result.findings[0]!.evidence[0] as unknown as Record<string, unknown>)['bogus'] = 1;
      },
    ],
    [
      'evidence with bad kind',
      (result) => {
        (result.findings[0]!.evidence[0] as unknown as Record<string, unknown>)['kind'] = 'memory';
      },
    ],
    [
      'evidence with negative offset',
      (result) => {
        result.findings[0]!.evidence[0]!.offset = -1;
      },
    ],
    [
      'objective confidence out of range',
      (result) => {
        result.findings[0]!.confidence = 1.5;
      },
    ],
    [
      'malformed CWE id',
      (result) => {
        result.findings[0]!.cwe = ['CWE-0'];
      },
    ],
    [
      'duplicate CWE ids',
      (result) => {
        result.findings[0]!.cwe = ['CWE-79', 'CWE-79'];
      },
    ],
    [
      'empty tags array',
      (result) => {
        result.findings[0]!.tags = [];
      },
    ],
    [
      'whitespace tag',
      (result) => {
        result.findings[0]!.tags = ['  '];
      },
    ],
    [
      'bad verification status',
      (result) => {
        result.findings[0]!.verification = {
          status: 'probably' as unknown as 'verified',
        };
      },
    ],
    [
      'conclusion without confidence',
      (result) => {
        const draft = clone(conclusionFinding);
        delete draft.confidence;
        result.findings = [draft];
      },
    ],
    [
      'conclusion without references',
      (result) => {
        const draft = clone(conclusionFinding);
        delete draft.references;
        result.findings = [draft];
      },
    ],
    [
      'conclusion with empty references',
      (result) => {
        const draft = clone(conclusionFinding);
        draft.references = [];
        result.findings = [draft];
      },
    ],
    [
      'non-ISO timestamp',
      (result) => {
        result.meta.timestamp = '2026-01-02 03:04:05';
      },
    ],
    [
      'result limitations empty',
      (result) => {
        result.limitations = [];
      },
    ],
    [
      'wrong schemaVersion',
      (result) => {
        (result as unknown as Record<string, unknown>)['schemaVersion'] = 2;
      },
    ],
    [
      'observation carrying rule metadata',
      (result) => {
        const draft = clone(observationFinding);
        draft.rule = { id: 'web.headers.missing-hsts', pack: 'website', version: '1.0.0' };
        result.findings = [draft];
      },
    ],
    [
      'rule conclusion without cwe',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete draft.cwe;
        result.findings = [draft];
      },
    ],
    [
      'rule conclusion without severity',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete draft.severity;
        result.findings = [draft];
      },
    ],
    [
      'rule conclusion without remediation',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete draft.remediation;
        result.findings = [draft];
      },
    ],
    [
      'rule conclusion without verification',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete draft.verification;
        result.findings = [draft];
      },
    ],
    [
      'rule conclusion without confidence',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete draft.confidence;
        result.findings = [draft];
      },
    ],
    [
      'rule conclusion without references',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete draft.references;
        result.findings = [draft];
      },
    ],
    [
      'invalid severity',
      (result) => {
        (result.findings[0] as unknown as Record<string, unknown>)['severity'] = 'urgent';
      },
    ],
    [
      'invalid severity on rule conclusion',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        (draft as unknown as Record<string, unknown>)['severity'] = 'urgent';
        result.findings = [draft];
      },
    ],
    [
      'remediation missing summary',
      (result) => {
        result.findings[0]!.remediation = {
          steps: ['Do this.'],
        } as unknown as Finding['remediation'];
      },
    ],
    [
      'remediation with whitespace summary',
      (result) => {
        result.findings[0]!.remediation = { summary: '   ' };
      },
    ],
    [
      'remediation with empty steps',
      (result) => {
        result.findings[0]!.remediation = { summary: 'Fix it.', steps: [] };
      },
    ],
    [
      'remediation with empty links',
      (result) => {
        result.findings[0]!.remediation = { summary: 'Fix it.', links: [] };
      },
    ],
    [
      'remediation with whitespace step',
      (result) => {
        result.findings[0]!.remediation = { summary: 'Fix it.', steps: ['  '] };
      },
    ],
    [
      'remediation with unknown property',
      (result) => {
        result.findings[0]!.remediation = {
          summary: 'Fix it.',
          extra: true,
        } as unknown as Finding['remediation'];
      },
    ],
    [
      'rule missing id',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete (draft.rule as unknown as Record<string, unknown>)['id'];
        result.findings = [draft];
      },
    ],
    [
      'rule missing pack',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete (draft.rule as unknown as Record<string, unknown>)['pack'];
        result.findings = [draft];
      },
    ],
    [
      'rule missing version',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        delete (draft.rule as unknown as Record<string, unknown>)['version'];
        result.findings = [draft];
      },
    ],
    [
      'rule with unknown property',
      (result) => {
        const draft = clone(ruleConclusionFinding);
        (draft.rule as unknown as Record<string, unknown>)['extra'] = 'no';
        result.findings = [draft];
      },
    ],
  ];

  for (const [name, mutate] of invalidCases) {
    it(`both reject: ${name}`, () => {
      const result = makeResult();
      mutate(result);
      expect(schemaAccepts(result)).toBe(false);
      expect(validatorAccepts(result)).toBe(false);
    });
  }

  it('validator additionally rejects duplicate finding ids (semantic rule)', () => {
    const result = makeResult();
    const duplicate = clone(observationFinding);
    result.findings = [observationFinding, duplicate];
    expect(validatorAccepts(result)).toBe(false);
  });

  it.each([
    ['a missing observation', 'missing:1'],
    ['an analyst conclusion', conclusionFinding.id],
    ['the rule conclusion itself', ruleConclusionFinding.id],
  ])('validator-only: rejects a rule reference to %s, even after a valid id', (_, id) => {
    const rule = clone(ruleConclusionFinding);
    rule.references = [observationFinding.id, id];
    const result = makeResult([rule, observationFinding, conclusionFinding]);
    expect(schemaAccepts(result)).toBe(true);
    const error = expectValidatorInvalid(result);
    expect(String(error.details?.['issues'])).toContain('findings[0].references[1]');
    expect(() => serializeResult(result)).toThrow(WardError);
    expect(() => deserializeResult(JSON.stringify(result))).toThrow(WardError);
  });

  it('resolves all rule references regardless of order and allows external analyst references', () => {
    const rule = clone(ruleConclusionFinding);
    const other = { ...observationFinding, id: 'example_tool:2' };
    rule.references = [other.id, observationFinding.id];
    const analyst = { ...conclusionFinding, references: ['other_run:1'] };
    const result = makeResult([other, rule, analyst, observationFinding]);
    expect(schemaAccepts(result)).toBe(true);
    expect(deserializeResult(serializeResult(result))).toEqual(result);
  });

  // The remaining rules are semantic (cross-field equality): the structural
  // JSON Schema cannot express them, so schemaAccepts stays true while the
  // validator rejects the fixture.
  it('validator-only: rejects meta.target.adapter that differs from meta.adapter', () => {
    const result = makeResult();
    result.meta.target = { ...result.meta.target, adapter: 'other-adapter' };
    result.findings[0]!.meta.target = {
      ...result.findings[0]!.meta.target,
      adapter: 'other-adapter',
    };
    expect(schemaAccepts(result)).toBe(true);
    const error = expectValidatorInvalid(result);
    expect(String(error.details?.['issues'])).toContain(
      'meta.target.adapter: must equal meta.adapter',
    );
  });

  it('validator-only: rejects finding.meta.target that differs from result meta.target', () => {
    const result = makeResult();
    result.findings[0]!.meta.target = {
      ...result.findings[0]!.meta.target,
      path: '/tmp/other.bin',
    };
    expect(schemaAccepts(result)).toBe(true);
    const error = expectValidatorInvalid(result);
    expect(String(error.details?.['issues'])).toContain(
      'findings[0].meta.target: must equal meta.target',
    );
  });

  it('validator-only: rejects finding.meta.tool, adapter or timestamp differing from result meta', () => {
    const cases: Array<[string, (meta: Finding['meta']) => void]> = [
      ['tool', (meta) => (meta.tool = 'other_tool')],
      ['adapter', (meta) => (meta.adapter = 'other-adapter')],
      ['timestamp', (meta) => (meta.timestamp = '2026-01-02T03:04:06.000Z')],
    ];
    for (const [field, mutate] of cases) {
      const result = makeResult();
      mutate(result.findings[0]!.meta);
      expect(schemaAccepts(result)).toBe(true);
      const error = expectValidatorInvalid(result);
      expect(String(error.details?.['issues'])).toContain(
        `findings[0].meta.${field}: must equal meta.${field}`,
      );
    }
  });
});

function makeSecurityAdapter(output: ToolOutput): TargetAdapter {
  const tool: ToolDescriptor = {
    name: 'security_tool',
    description: 'Test tool with security fields',
    returns: 'findings[].data = { ok: boolean }',
    readOnly: true,
    limitations: ['Static security-tool limitation.'],
    inputSchema: { type: 'object', additionalProperties: false, properties: {} },
  };
  return {
    id: 'security-adapter',
    name: 'Security Adapter',
    description: 'Adapter for security field tests',
    targetKinds: [{ id: 'security-kind', label: 'Security kind', description: 'Test kind' }],
    externalTools: [],
    tools: [tool],
    detect: () => 1,
    validateTarget: () => ({ ok: true }),
    execute: async () => output,
  };
}

describe('runTool security semantics', () => {
  const dirs: string[] = [];
  let filePath = '';
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });
  function makeFile(): string {
    const dir = mkdtempSync(path.join(tmpdir(), 'ward-security-'));
    dirs.push(dir);
    filePath = path.join(dir, 'sample.bin');
    writeFileSync(filePath, 'SECRET');
    return filePath;
  }
  function baseOutput(sourcePath: string, data: JsonObject = { ok: true }): ToolOutput {
    return {
      findings: [
        {
          kind: 'test.match',
          title: 'Test finding',
          data,
          evidence: [{ kind: 'file', source: sourcePath, offset: 0, length: 6, snippet: 'SECRET' }],
        },
      ],
    };
  }
  async function run(buildOutput: (sourcePath: string) => ToolOutput): Promise<ToolRunResult> {
    const sourcePath = makeFile();
    const registry = createRegistry({ adapters: [makeSecurityAdapter(buildOutput(sourcePath))] });
    return runTool(
      { tool: 'security_tool', target: sourcePath, kind: 'security-kind', args: {} },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );
  }

  it('defaults findingType to observation and omits unset optional fields', async () => {
    const result = await run((sourcePath) => baseOutput(sourcePath));
    const finding = result.findings[0]!;
    expect(finding.findingType).toBe('observation');
    expect('confidence' in finding).toBe(false);
    expect('cwe' in finding).toBe(false);
    expect('tags' in finding).toBe(false);
    expect('verification' in finding).toBe(false);
    expect('references' in finding).toBe(false);
    expect(finding.limitations).toEqual(['Static security-tool limitation.']);
  });

  it('passes through confidence, cwe, tags, verification, references and findingType', async () => {
    const result = await run((sourcePath) => {
      const output = baseOutput(sourcePath, { ok: true });
      const draft = output.findings[0]!;
      draft.findingType = 'conclusion';
      draft.confidence = 0.4;
      draft.cwe = ['CWE-798'];
      draft.tags = ['credential'];
      draft.verification = { status: 'unverified', method: 'Check manually.' };
      draft.references = ['security_tool:1'];
      draft.limitations = ['Finding-specific limitation.'];
      return output;
    });
    const finding = result.findings[0]!;
    expect(finding.findingType).toBe('conclusion');
    expect(finding.confidence).toBe(0.4);
    expect(finding.cwe).toEqual(['CWE-798']);
    expect(finding.tags).toEqual(['credential']);
    expect(finding.verification).toEqual({ status: 'unverified', method: 'Check manually.' });
    expect(finding.references).toEqual(['security_tool:1']);
    expect(finding.limitations).toEqual(['Finding-specific limitation.']);
    const roundTrip = deserializeResult(serializeResult(result));
    expect(roundTrip).toEqual(result);
  });

  it('passes through severity, remediation and rule on rule-backed conclusions', async () => {
    const result = await run((sourcePath) => {
      const output = baseOutput(sourcePath, { header: 'strict-transport-security' });
      const draft = { ...output.findings[0]! };
      output.findings.push(draft);
      draft.id = 'security_tool:rule:web.headers.missing-hsts';
      draft.findingType = 'conclusion';
      draft.kind = 'web.header.missing';
      draft.confidence = 0.95;
      draft.cwe = ['CWE-319'];
      draft.tags = ['web', 'headers'];
      draft.verification = { status: 'verified', method: 'GET headers inspected.' };
      draft.references = ['security_tool:1'];
      draft.severity = 'medium';
      draft.remediation = {
        summary: 'Send Strict-Transport-Security on every HTTPS response.',
        steps: ['Add the header.'],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
        ],
      };
      draft.rule = { id: 'web.headers.missing-hsts', pack: 'website', version: '1.0.0' };
      return output;
    });
    const finding = result.findings[1]!;
    expect(finding.references).toEqual([result.findings[0]!.id]);
    expect(finding.severity).toBe('medium');
    expect(finding.remediation).toEqual({
      summary: 'Send Strict-Transport-Security on every HTTPS response.',
      steps: ['Add the header.'],
      links: [
        'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
      ],
    });
    expect(finding.rule).toEqual({
      id: 'web.headers.missing-hsts',
      pack: 'website',
      version: '1.0.0',
    });
    expect(deserializeResult(serializeResult(result))).toEqual(result);
  });

  it('rejects a rule draft that cites a missing observation during finalization', async () => {
    await expect(run(() => ({ findings: [ruleConclusionFinding] }))).rejects.toMatchObject({
      code: 'RESULT_INVALID',
      details: { issues: [expect.stringContaining('findings[0].references[0]')] },
    });
  });

  it('rejects an observation carrying rule metadata as RESULT_INVALID', async () => {
    await expect(
      run((sourcePath) => {
        const output = baseOutput(sourcePath);
        output.findings[0]!.rule = { id: 'x.y', pack: 'p', version: '1' };
        return output;
      }),
    ).rejects.toMatchObject({ code: 'RESULT_INVALID' });
  });

  it('rejects a conclusion without confidence and references as RESULT_INVALID', async () => {
    let caught: unknown;
    try {
      await run((sourcePath) => {
        const output = baseOutput(sourcePath);
        output.findings[0]!.findingType = 'conclusion';
        return output;
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const wardError = caught as WardError;
    expect(wardError.code).toBe('RESULT_INVALID');
    const issues = wardError.details?.['issues'] as string[];
    expect(issues.join('\n')).toContain('confidence');
    expect(issues.join('\n')).toContain('references');
  });

  it('rejects invalid confidence and malformed CWE ids as RESULT_INVALID', async () => {
    await expect(
      run((sourcePath) => {
        const output = baseOutput(sourcePath);
        output.findings[0]!.confidence = 2;
        return output;
      }),
    ).rejects.toMatchObject({ code: 'RESULT_INVALID' });

    await expect(
      run((sourcePath) => {
        const output = baseOutput(sourcePath);
        output.findings[0]!.cwe = ['79'];
        return output;
      }),
    ).rejects.toMatchObject({ code: 'RESULT_INVALID' });
  });
});

describe('registry contract validation for tool descriptors', () => {
  function tool(overrides: Partial<ToolDescriptor> = {}): ToolDescriptor {
    return {
      name: 'contract_tool',
      description: 'Contract test tool',
      returns: 'Nothing useful, for tests only.',
      readOnly: true,
      limitations: ['Contract test limitation.'],
      inputSchema: { type: 'object', additionalProperties: false, properties: {} },
      ...overrides,
    };
  }
  function adapter(descriptor: ToolDescriptor): TargetAdapter {
    return {
      id: 'contract-adapter',
      name: 'Contract Adapter',
      description: 'Adapter for descriptor validation tests',
      targetKinds: [{ id: 'contract-kind', label: 'Contract kind', description: 'Test kind' }],
      externalTools: [],
      tools: [descriptor],
      validateTarget: () => ({ ok: true }),
      execute: async () => ({ findings: [] }),
    };
  }
  function expectInvalid(descriptor: ToolDescriptor): WardError {
    let caught: unknown;
    try {
      createRegistry({ adapters: [adapter(descriptor)] });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const wardError = caught as WardError;
    expect(wardError.code).toBe('INVALID_ARGUMENT');
    expect(typeof wardError.hint).toBe('string');
    return wardError;
  }

  it('rejects a tool without a returns description', () => {
    expectInvalid(tool({ returns: '' }));
    expectInvalid(tool({ returns: '   ' }));
  });

  it('reserves target and kind argument names for the CLI/MCP wrapper', () => {
    for (const reserved of ['target', 'kind']) {
      const error = expectInvalid(
        tool({
          inputSchema: {
            type: 'object',
            additionalProperties: false,
            properties: { [reserved]: { type: 'string' } },
          },
        }),
      );
      expect(error.message).toContain(reserved);
    }
  });

  it('accepts an inputSchema declaring JSON Schema draft 2020-12 and applies defaults', () => {
    const descriptor = tool({
      name: 'dialect_tool',
      inputSchema: {
        $schema: 'https://json-schema.org/draft/2020-12/schema',
        type: 'object',
        additionalProperties: false,
        properties: {
          minLength: { type: 'integer', minimum: 1, default: 4 },
        },
      },
    });
    const registry = createRegistry({ adapters: [adapter(descriptor)] });
    expect(registry.findTool('dialect_tool')?.tool).toBe(descriptor);
    expect(validateToolArgs(descriptor)).toEqual({ minLength: 4 });
    expect(validateToolArgs(descriptor, { minLength: 7 })).toEqual({ minLength: 7 });
    expect(() => validateToolArgs(descriptor, { minLength: 0 })).toThrow(WardError);
  });

  it('rejects an inputSchema declaring another dialect (draft-07) with an actionable hint', () => {
    const error = expectInvalid(
      tool({
        name: 'draft07_tool',
        inputSchema: {
          $schema: 'http://json-schema.org/draft-07/schema#',
          type: 'object',
          additionalProperties: false,
          properties: {},
        },
      }),
    );
    expect(error.message).toContain('invalid inputSchema');
    expect(error.hint).toContain('2020-12');
  });
});
