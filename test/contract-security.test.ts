import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import { afterEach, describe, expect, it } from 'vitest';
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

const target: TargetRef = {
  path: '/tmp/example.bin',
  kind: 'generic-file',
  adapter: 'generic-strings',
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
    tool: 'analyst',
    adapter: 'manual',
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
});
