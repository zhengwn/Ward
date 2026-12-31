import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { WardError } from '../src/core/errors.js';
import { validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { hasExecutableOnPath, runTool } from '../src/core/runner.js';
import type {
  RunOptions,
  TargetAdapter,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
} from '../src/core/types.js';

const FIXED_TIME = '2026-01-02T03:04:05.000Z';

const toolDescriptor: ToolDescriptor = {
  name: 'test_tool',
  description: 'Test tool used by runner tests',
  returns: 'Test tool returns.',
  readOnly: true,
  limitations: ['Static limitation one.', 'Static limitation two.'],
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      name: { type: 'string' },
      count: { type: 'integer', minimum: 1, default: 3 },
    },
    required: ['name'],
  },
};

interface FakeAdapterOptions {
  id?: string;
  kind?: string;
  tool?: ToolDescriptor;
  externalTools?: TargetAdapter['externalTools'];
  /** Omit to accept every target with score 1; pass null for no detect(). */
  detect?: TargetAdapter['detect'] | null;
  validateTarget?: TargetAdapter['validateTarget'];
  execute?: (tool: string, context: ToolContext) => Promise<ToolOutput>;
}

function makeAdapter(options: FakeAdapterOptions = {}): TargetAdapter {
  const id = options.id ?? 'test-adapter';
  const kindId = options.kind ?? 'test-kind';
  const tool = options.tool ?? toolDescriptor;
  return {
    id,
    name: `Adapter ${id}`,
    description: `Adapter ${id} for runner tests`,
    targetKinds: [{ id: kindId, label: `Kind ${kindId}`, description: `Test kind ${kindId}` }],
    externalTools: options.externalTools ?? [],
    tools: [tool],
    ...(options.detect === null ? {} : { detect: options.detect ?? (() => 1) }),
    validateTarget: options.validateTarget ?? (() => ({ ok: true })),
    execute:
      options.execute ??
      (async () => ({
        findings: [
          {
            kind: 'test.finding',
            title: 'Default finding',
            data: { ok: true },
            evidence: [{ kind: 'file', source: 'unknown' }],
          },
        ],
      })),
  };
}

function failureOutput(context: ToolContext): ToolOutput {
  return {
    findings: [
      {
        kind: 'test.finding',
        title: 'First finding',
        summary: 'First summary',
        data: { index: 1 },
        evidence: [
          {
            kind: 'string',
            source: context.target.path,
            offset: 0,
            length: 5,
            snippet: 'hello',
            note: 'Evidence for the first finding',
          },
        ],
      },
      {
        id: 'custom-id',
        kind: 'test.finding',
        title: 'Second finding',
        summary: 'Second summary',
        data: { index: 2 },
        evidence: [
          {
            kind: 'string',
            source: context.target.path,
            offset: 6,
            length: 4,
            snippet: 'ward',
          },
        ],
        limitations: ['Custom finding limitation.'],
      },
    ],
    limitations: ['Static limitation two.', 'Output-level limitation.'],
    summary: 'Two findings produced.',
    data: { total: 2 },
  };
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

describe('runTool', () => {
  let workDir: string;

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-runner-'));
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  function writeTarget(name: string, content: string | Buffer): string {
    const filePath = path.join(workDir, name);
    writeFileSync(filePath, content);
    return filePath;
  }

  it('finalizes a successful run with meta, target ref, defaults and limitations', async () => {
    const content = Buffer.from('hello ward');
    const targetPath = writeTarget('sample.bin', content);
    const captured: { tool?: string; context?: ToolContext } = {};
    const adapter = makeAdapter({
      execute: async (tool, context) => {
        captured.tool = tool;
        captured.context = context;
        return {
          ...failureOutput(context),
          findings: failureOutput(context).findings.map((draft) => ({
            ...draft,
            evidence: draft.evidence.map((evidence) => ({
              ...evidence,
              source: context.target.path,
            })),
          })),
        };
      },
    });
    const registry = createRegistry({ adapters: [adapter] });
    const callerArgs = { name: 'abc' };
    const result = await runTool(
      { tool: 'test_tool', target: targetPath, args: callerArgs },
      { registry, now: () => FIXED_TIME, version: '9.9.9' },
    );

    expect(captured.tool).toBe('test_tool');
    expect(captured.context?.args).toEqual({ name: 'abc', count: 3 });
    expect(callerArgs).toEqual({ name: 'abc' });
    expect(captured.context?.timestamp).toBe(FIXED_TIME);

    const expectedHash = createHash('sha256').update(content).digest('hex');
    expect(result.schemaVersion).toBe(1);
    expect(result.meta).toEqual({
      target: {
        path: targetPath,
        kind: 'test-kind',
        adapter: 'test-adapter',
        sizeBytes: content.length,
        sha256: expectedHash,
      },
      tool: 'test_tool',
      adapter: 'test-adapter',
      timestamp: FIXED_TIME,
      wardVersion: '9.9.9',
      durationMs: result.meta.durationMs,
    });
    expect(typeof result.meta.durationMs).toBe('number');
    expect(Number.isInteger(result.meta.durationMs)).toBe(true);
    expect(result.meta.durationMs).toBeGreaterThanOrEqual(0);

    expect(result.summary).toBe('Two findings produced.');
    expect(result.data).toEqual({ total: 2 });
    expect(result.limitations).toEqual([
      'Static limitation one.',
      'Static limitation two.',
      'Output-level limitation.',
    ]);

    expect(result.findings).toHaveLength(2);
    const first = result.findings[0]!;
    expect(first.id).toBe('test_tool:1');
    expect(first.kind).toBe('test.finding');
    expect(first.title).toBe('First finding');
    expect(first.summary).toBe('First summary');
    expect(first.data).toEqual({ index: 1 });
    expect(first.evidence).toEqual([
      {
        kind: 'string',
        source: targetPath,
        offset: 0,
        length: 5,
        snippet: 'hello',
        note: 'Evidence for the first finding',
      },
    ]);
    expect(first.limitations).toEqual(['Static limitation one.', 'Static limitation two.']);
    expect(first.meta).toEqual({
      target: result.meta.target,
      tool: 'test_tool',
      adapter: 'test-adapter',
      timestamp: FIXED_TIME,
    });

    const second = result.findings[1]!;
    expect(second.id).toBe('custom-id');
    expect(second.limitations).toEqual(['Custom finding limitation.']);
    expect(second.summary).toBe('Second summary');
    expect(validateToolRunResult(result)).toEqual(result);
  });

  it('uses the default ward version and omits absent optional fields', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const adapter = makeAdapter({
      execute: async () => ({
        findings: [
          {
            kind: 'test.finding',
            title: 'Only finding',
            data: null,
            evidence: [{ kind: 'file', source: targetPath }],
          },
        ],
      }),
    });
    const registry = createRegistry({ adapters: [adapter] });
    const result = await runTool(
      { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
      { registry, now: () => FIXED_TIME },
    );
    expect(result.meta.wardVersion).toBe('0.1.0');
    expect('summary' in result).toBe(false);
    expect('data' in result).toBe(false);
    expect('summary' in result.findings[0]!).toBe(false);
    expect(result.findings[0]!.limitations).toEqual(toolDescriptor.limitations);
    expect(result.limitations).toEqual(toolDescriptor.limitations);
  });

  it('deduplicates result limitations preserving order', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const adapter = makeAdapter({
      execute: async () => ({
        findings: [
          {
            kind: 'test.finding',
            title: 'Only finding',
            data: {},
            evidence: [{ kind: 'file', source: targetPath }],
          },
        ],
        limitations: ['Extra.', 'Static limitation one.', 'Extra.', '   '],
      }),
    });
    const registry = createRegistry({ adapters: [adapter] });
    const result = await runTool(
      { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
      { registry, now: () => FIXED_TIME },
    );
    expect(result.limitations).toEqual([
      'Static limitation one.',
      'Static limitation two.',
      'Extra.',
    ]);
  });

  it('rejects structurally invalid requests with INVALID_ARGUMENT', async () => {
    const registry = createRegistry({ adapters: [makeAdapter()] });
    const targetPath = writeTarget('sample.bin', 'hello');
    const options: RunOptions = { registry };

    const badTarget = await expectWardError(runTool({ tool: 'test_tool', target: '   ' }, options));
    expect(badTarget.code).toBe('INVALID_ARGUMENT');
    expect(badTarget.hint).toBeTruthy();
    expect(badTarget.details).toEqual({ field: 'target' });

    const badTool = await expectWardError(runTool({ tool: '', target: targetPath }, options));
    expect(badTool.code).toBe('INVALID_ARGUMENT');
    expect(badTool.hint).toBeTruthy();
    expect(badTool.details).toEqual({ field: 'tool' });

    const badKind = await expectWardError(
      runTool({ tool: 'test_tool', target: targetPath, kind: '' }, options),
    );
    expect(badKind.code).toBe('INVALID_ARGUMENT');
    expect(badKind.details).toEqual({ field: 'kind' });

    const badArgs = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: [] as unknown as Record<string, never> },
        options,
      ),
    );
    expect(badArgs.code).toBe('INVALID_ARGUMENT');
    expect(badArgs.details).toEqual({ field: 'args' });

    const nullArgs = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: null as unknown as Record<string, never> },
        options,
      ),
    );
    expect(nullArgs.code).toBe('INVALID_ARGUMENT');
  });

  it('reports TARGET_NOT_FOUND for missing files', async () => {
    const registry = createRegistry({ adapters: [makeAdapter()] });
    const missing = path.join(workDir, 'missing.bin');
    const error = await expectWardError(
      runTool({ tool: 'test_tool', target: missing, args: { name: 'x' } }, { registry }),
    );
    expect(error.code).toBe('TARGET_NOT_FOUND');
    expect(error.message).toBe(`Target "${missing}" does not exist`);
    expect(error.hint).toBe('Check the path and try again.');
    expect(error.details).toEqual({ target: missing, path: missing });
  });

  it('reports TARGET_NOT_A_FILE for directories', async () => {
    const registry = createRegistry({ adapters: [makeAdapter()] });
    const dir = path.join(workDir, 'subdir');
    mkdirSync(dir);
    const error = await expectWardError(
      runTool({ tool: 'test_tool', target: dir, args: { name: 'x' } }, { registry }),
    );
    expect(error.code).toBe('TARGET_NOT_A_FILE');
    expect(error.message).toBe(`Target "${dir}" is not a regular file`);
    expect(error.hint).toBe('Pass a path to a regular file.');
    expect(error.details).toEqual({ target: dir, path: dir });
  });

  it('reports TARGET_UNSUPPORTED for unknown kinds or undetectable targets', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const registry = createRegistry({ adapters: [makeAdapter()] });

    const unknownKind = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, kind: 'nope', args: { name: 'x' } },
        { registry },
      ),
    );
    expect(unknownKind.code).toBe('TARGET_UNSUPPORTED');
    expect(unknownKind.message).toBe('Target kind "nope" is not registered');
    expect(unknownKind.hint).toBe('Known target kinds: test-kind. Use --kind <kind>.');
    expect(unknownKind.details).toEqual({ kind: 'nope', knownKinds: ['test-kind'] });

    const noDetectRegistry = createRegistry({ adapters: [makeAdapter({ detect: null })] });
    const noDetect = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry: noDetectRegistry },
      ),
    );
    expect(noDetect.code).toBe('TARGET_UNSUPPORTED');
    expect(noDetect.message).toBe('No adapter can analyze this target');
    expect(noDetect.hint).toContain('test-kind');
    expect(noDetect.hint).toContain('--kind');
    expect(noDetect.details).toEqual({
      path: targetPath,
      raw: targetPath,
      knownKinds: ['test-kind'],
    });
  });

  it('rethrows adapter TARGET_REJECTED errors and wraps non-Ward rejections', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');

    const custom = new WardError({
      code: 'TARGET_REJECTED',
      message: 'Custom rejection',
      hint: 'Use another file.',
      details: { reason: 'test' },
    });
    const rejecting = createRegistry({
      adapters: [makeAdapter({ validateTarget: () => ({ ok: false, error: custom }) })],
    });
    const rethrown = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry: rejecting },
      ),
    );
    expect(rethrown).toBe(custom);

    const malformed = createRegistry({
      adapters: [
        makeAdapter({
          validateTarget: () => ({ ok: false, error: 'not a ward error' as unknown as WardError }),
        }),
      ],
    });
    const wrapped = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry: malformed },
      ),
    );
    expect(wrapped.code).toBe('TARGET_REJECTED');
    expect(wrapped.hint).toBeTruthy();
    expect(wrapped.details?.['adapter']).toBe('test-adapter');
  });

  it('reports TOOL_NOT_FOUND for unknown tools and tools of another adapter', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const registry = createRegistry({ adapters: [makeAdapter()] });

    const unknown = await expectWardError(
      runTool({ tool: 'nope_tool', target: targetPath, args: { name: 'x' } }, { registry }),
    );
    expect(unknown.code).toBe('TOOL_NOT_FOUND');
    expect(unknown.message).toBe('Unknown tool "nope_tool"');
    expect(unknown.hint).toBe(
      'Available tools for test-kind: test_tool. Run "ward tools test-kind".',
    );
    expect(unknown.details).toEqual({
      tool: 'nope_tool',
      kind: 'test-kind',
      adapter: 'test-adapter',
      availableTools: ['test_tool'],
    });

    const twoAdapters = createRegistry({
      adapters: [
        makeAdapter({
          id: 'adapter-a',
          kind: 'kind-a',
          tool: { ...toolDescriptor, name: 'a_tool' },
        }),
        makeAdapter({
          id: 'adapter-b',
          kind: 'kind-b',
          tool: { ...toolDescriptor, name: 'b_tool' },
        }),
      ],
    });
    const wrongAdapter = await expectWardError(
      runTool(
        { tool: 'b_tool', target: targetPath, kind: 'kind-a', args: { name: 'x' } },
        { registry: twoAdapters },
      ),
    );
    expect(wrongAdapter.code).toBe('TOOL_NOT_FOUND');
    expect(wrongAdapter.message).toBe('Tool "b_tool" is not available for target kind "kind-a"');
    expect(wrongAdapter.hint).toBe('Available tools for kind-a: a_tool. Run "ward tools kind-a".');
    expect(wrongAdapter.details).toEqual({
      tool: 'b_tool',
      kind: 'kind-a',
      adapter: 'adapter-a',
      availableTools: ['a_tool'],
    });
  });

  it('reports INVALID_ARGUMENT listing every schema issue', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const registry = createRegistry({ adapters: [makeAdapter()] });

    const missing = await expectWardError(
      runTool({ tool: 'test_tool', target: targetPath, args: {} }, { registry }),
    );
    expect(missing.code).toBe('INVALID_ARGUMENT');
    expect(missing.message).toBe('Invalid arguments for tool "test_tool"');
    expect(missing.hint).toBe(
      'Run "ward tools" (or "ward tools <kind>") to inspect the argument schema.',
    );
    const missingIssues = missing.details?.['issues'] as { path: string; message: string }[];
    expect(missing.details?.['tool']).toBe('test_tool');
    expect(missingIssues).toHaveLength(1);
    expect(missingIssues[0]!.path).toBe('/');
    expect(missingIssues[0]!.message).toContain('name');

    const wrongType = await expectWardError(
      runTool({ tool: 'test_tool', target: targetPath, args: { name: 5 } }, { registry }),
    );
    const typeIssues = wrongType.details?.['issues'] as { path: string; message: string }[];
    expect(typeIssues).toEqual([{ path: '/name', message: 'must be string' }]);

    const extra = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'ok', bogus: true } },
        { registry },
      ),
    );
    const extraIssues = extra.details?.['issues'] as { path: string; message: string }[];
    expect(extraIssues).toHaveLength(1);
    expect(extraIssues[0]!.path).toBe('/');
    expect(extraIssues[0]!.message).toContain('additional properties');

    const multiple = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { count: 'many', extra: 1 } },
        { registry },
      ),
    );
    const multipleIssues = multiple.details?.['issues'] as { path: string; message: string }[];
    expect(multipleIssues.length).toBeGreaterThanOrEqual(3);
    expect(multipleIssues.map((issue) => issue.path)).toEqual(
      expect.arrayContaining(['/', '/count']),
    );
  });

  it('reports MISSING_EXTERNAL_TOOL and never runs the tool without it', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const calls: string[] = [];
    const installHint = 'Install Ghidra from https://ghidra-sre.org and put it on PATH.';
    const adapter = makeAdapter({
      externalTools: [
        { name: 'ghidra', purpose: 'Decompile binaries', installHint, required: true },
        {
          name: 'optional-tool',
          purpose: 'Optional helper',
          installHint: 'Not needed',
          required: false,
        },
      ],
      execute: async (_tool, context) => {
        calls.push(context.target.path);
        return {
          findings: [
            {
              kind: 'test.finding',
              title: 'Ran',
              data: {},
              evidence: [{ kind: 'file', source: context.target.path }],
            },
          ],
        };
      },
    });
    const registry = createRegistry({ adapters: [adapter] });
    const probed: string[] = [];
    const missing = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        {
          registry,
          hasExternalTool: (name) => {
            probed.push(name);
            return false;
          },
        },
      ),
    );
    expect(missing.code).toBe('MISSING_EXTERNAL_TOOL');
    expect(missing.message).toBe('Required external tool "ghidra" was not found on PATH');
    expect(missing.hint).toBe(installHint);
    expect(missing.details).toEqual({
      tool: 'ghidra',
      purpose: 'Decompile binaries',
      installHint,
      adapter: 'test-adapter',
      requestedTool: 'test_tool',
    });
    expect(probed).toEqual(['ghidra']);
    expect(calls).toHaveLength(0);

    const ok = await runTool(
      { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
      { registry, hasExternalTool: async (name) => name === 'ghidra', now: () => FIXED_TIME },
    );
    expect(ok.findings).toHaveLength(1);
    expect(calls).toHaveLength(1);
  });

  it('reports TOOL_EXECUTION_FAILED for unexpected adapter errors', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const boom = new Error('boom');
    const adapter = makeAdapter({
      execute: async () => {
        throw boom;
      },
    });
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('TOOL_EXECUTION_FAILED');
    expect(error.message).toBe('Tool "test_tool" failed: boom');
    expect(error.hint).toBe(
      'This is likely a bug in adapter "test-adapter". Re-run with --json for the error details.',
    );
    expect(error.details).toEqual({
      tool: 'test_tool',
      adapter: 'test-adapter',
      cause: 'boom',
    });
    expect(error.cause).toBe(boom);
  });

  it('rethrows WardError from adapter execute unchanged', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const custom = new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Adapter level failure',
      hint: 'Fix the arguments.',
      details: { field: 'x' },
    });
    const adapter = makeAdapter({
      execute: async () => {
        throw custom;
      },
    });
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error).toBe(custom);
  });

  it('reports RESULT_INVALID for findings without evidence', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const adapter = makeAdapter({
      execute: async () => ({
        findings: [
          {
            kind: 'test.finding',
            title: 'Missing evidence',
            data: {},
            evidence: [],
          },
        ],
      }),
    });
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('RESULT_INVALID');
    expect(error.message).toContain('test_tool');
    expect(error.message).toContain('without evidence');
    expect(error.hint).toBeTruthy();
    expect(error.details).toEqual({ tool: 'test_tool', finding: '#1' });
  });

  it('reports RESULT_INVALID for duplicate explicit finding ids', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const evidence = [{ kind: 'file' as const, source: targetPath }];
    const adapter = makeAdapter({
      execute: async () => ({
        findings: [
          { id: 'dup', kind: 'test.finding', title: 'One', data: {}, evidence },
          { id: 'dup', kind: 'test.finding', title: 'Two', data: {}, evidence },
        ],
      }),
    });
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('RESULT_INVALID');
    expect(error.message).toContain('dup');
    expect(error.details).toEqual({ tool: 'test_tool', finding: 'dup' });
  });

  it('reports RESULT_INVALID when a generated id collides with an explicit id', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const evidence = [{ kind: 'file' as const, source: targetPath }];
    const adapter = makeAdapter({
      execute: async () => ({
        findings: [
          { id: 'test_tool:2', kind: 'test.finding', title: 'One', data: {}, evidence },
          { kind: 'test.finding', title: 'Two', data: {}, evidence },
        ],
      }),
    });
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('RESULT_INVALID');
    expect(error.details).toEqual({ tool: 'test_tool', finding: 'test_tool:2' });
  });

  it('reports RESULT_INVALID when the adapter returns a malformed output', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const adapter = makeAdapter({
      execute: async () => ({ findings: null }) as unknown as ToolOutput,
    });
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('RESULT_INVALID');
    expect(error.details?.['tool']).toBe('test_tool');
  });

  it('resolves the target kind through adapter detect() when kind is omitted', async () => {
    const targetPath = writeTarget('sample.bin', 'hello');
    const adapter = makeAdapter({
      detect: async () => 0.5,
      execute: async (_tool, context) => ({
        findings: [
          {
            kind: 'test.finding',
            title: 'Detected',
            data: {},
            evidence: [{ kind: 'file', source: context.target.path }],
          },
        ],
      }),
    });
    const registry = createRegistry({ adapters: [adapter] });
    const result = await runTool(
      { tool: 'test_tool', target: targetPath, args: { name: 'x' } },
      { registry, now: () => FIXED_TIME },
    );
    expect(result.meta.target.kind).toBe('test-kind');
    expect(result.meta.target.adapter).toBe('test-adapter');
  });
});

describe('hasExecutableOnPath', () => {
  let workDir: string;

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-path-'));
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  it('finds executable files on PATH and ignores non-executable ones', () => {
    const toolPath = path.join(workDir, 'ward_fake_tool');
    writeFileSync(toolPath, '#!/bin/sh\nexit 0\n');
    chmodSync(toolPath, 0o644);
    expect(hasExecutableOnPath('ward_fake_tool', { PATH: workDir })).toBe(false);
    chmodSync(toolPath, 0o755);
    expect(hasExecutableOnPath('ward_fake_tool', { PATH: workDir })).toBe(true);
    expect(hasExecutableOnPath('ward_missing_tool', { PATH: workDir })).toBe(false);
    expect(hasExecutableOnPath('ward_fake_tool', { PATH: '' })).toBe(false);
    expect(hasExecutableOnPath('ward_fake_tool', {})).toBe(false);
  });
});
