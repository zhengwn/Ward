import { describe, expect, it } from 'vitest';
import { listTargets, listTools as listCatalogTools } from '../src/core/catalog.js';
import { WardError } from '../src/core/errors.js';
import { createRegistry } from '../src/core/registry.js';
import type {
  AdapterPluginLoader,
  ExternalTool,
  TargetAdapter,
  TargetKind,
  ToolDescriptor,
} from '../src/core/types.js';

function makeTool(overrides: Partial<ToolDescriptor> = {}): ToolDescriptor {
  return {
    name: 'fake_tool',
    description: 'Fake tool for tests',
    returns: 'Fake tool returns.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: { minLength: { type: 'integer', minimum: 1 } },
    },
    limitations: ['Fake tool limitation.'],
    readOnly: true,
    ...overrides,
  };
}

function makeAdapter(id: string, overrides: Partial<TargetAdapter> = {}): TargetAdapter {
  return {
    id,
    name: `Adapter ${id}`,
    description: `Adapter ${id} for tests`,
    targetKinds: [{ id: `${id}-kind`, label: `Kind ${id}`, description: `Kind for ${id}` }],
    externalTools: [],
    tools: [makeTool({ name: `${id.replace(/-/g, '_')}_tool` })],
    validateTarget: () => ({ ok: true }),
    execute: async () => ({ findings: [] }),
    ...overrides,
  };
}

function expectInvalid(fn: () => unknown): WardError {
  let caught: unknown;
  try {
    fn();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(WardError);
  const wardError = caught as WardError;
  expect(wardError.code).toBe('INVALID_ARGUMENT');
  expect(typeof wardError.hint).toBe('string');
  expect((wardError.hint ?? '').length).toBeGreaterThan(0);
  return wardError;
}

const externalTool: ExternalTool = {
  name: 'ghidra',
  purpose: 'Decompile binaries',
  installHint: 'Install Ghidra from https://ghidra-sre.org',
  required: true,
};

describe('createRegistry', () => {
  it('registers adapters and lists them sorted', () => {
    const zeta = makeAdapter('zeta');
    const alpha = makeAdapter('alpha');
    const registry = createRegistry({ adapters: [zeta, alpha] });

    expect(registry.listAdapters().map((adapter) => adapter.id)).toEqual(['alpha', 'zeta']);
    expect(registry.getAdapter('alpha')).toBe(alpha);
    expect(registry.getAdapter('missing')).toBeUndefined();

    const kinds = registry.listTargetKinds();
    expect(kinds.map((record) => record.kind.id)).toEqual(['alpha-kind', 'zeta-kind']);
    expect(kinds[0]!.adapter.id).toBe('alpha');
    expect(kinds[0]!.tools.map((tool) => tool.name)).toEqual(['alpha_tool']);
    expect(kinds[0]!.externalTools).toEqual([]);
    expect(registry.getTargetKind('zeta-kind')?.adapter.id).toBe('zeta');
    expect(registry.getTargetKind('nope')).toBeUndefined();

    expect(registry.findTool('alpha_tool')?.adapter.id).toBe('alpha');
    expect(registry.findTool('nope')).toBeUndefined();
  });

  it('rejects invalid adapters without partially registering them', () => {
    const registry = createRegistry({ adapters: [makeAdapter('first')] });

    expectInvalid(() => registry.register(makeAdapter('first')));
    expect(registry.listAdapters()).toHaveLength(1);

    expectInvalid(() =>
      registry.register(
        makeAdapter('Bad_Id', { targetKinds: [{ id: 'ok-kind', label: 'Ok', description: 'Ok' }] }),
      ),
    );
    expect(registry.listAdapters()).toHaveLength(1);

    expectInvalid(() => registry.register(makeAdapter('second', { name: '' })));
    expectInvalid(() => registry.register(makeAdapter('second', { description: '   ' })));
    expectInvalid(() =>
      registry.register(makeAdapter('second', { supportsFileRanges: 'false' as never })),
    );
    expectInvalid(() => registry.register(makeAdapter('second', { targetKinds: [] })));
    expectInvalid(() =>
      registry.register(
        makeAdapter('second', {
          targetKinds: [{ id: 'Bad_Kind', label: 'Bad', description: 'Bad' }],
        }),
      ),
    );
    expectInvalid(() =>
      registry.register(
        makeAdapter('second', {
          targetKinds: [
            { id: 'dup-kind', label: 'Dup', description: 'Dup' },
            { id: 'dup-kind', label: 'Dup', description: 'Dup' },
          ],
        }),
      ),
    );
    expectInvalid(() => registry.register(makeAdapter('second', { tools: [] })));
    expectInvalid(() =>
      registry.register(makeAdapter('second', { externalTools: undefined as never })),
    );
  });

  it('validates requiresExplicitKind before publishing a target kind', () => {
    const registry = createRegistry();
    const adapter = makeAdapter('alpha');
    adapter.targetKinds[0]!.requiresExplicitKind = 'true' as never;
    const error = expectInvalid(() => registry.register(adapter));
    expect(error.hint).toContain('requiresExplicitKind');
    expect(registry.listTargetKinds()).toEqual([]);
  });

  it('rejects duplicate adapter ids, tool names and target kinds', () => {
    const registry = createRegistry({ adapters: [makeAdapter('alpha')] });

    const dupAdapter = expectInvalid(() => registry.register(makeAdapter('alpha')));
    expect(dupAdapter.message).toContain('alpha');

    const dupTool = expectInvalid(() =>
      registry.register(
        makeAdapter('beta', {
          targetKinds: [{ id: 'beta-kind', label: 'Beta', description: 'Beta kind' }],
          tools: [makeTool({ name: 'alpha_tool' })],
        }),
      ),
    );
    expect(dupTool.message).toContain('alpha_tool');
    expect(dupTool.message).toContain('alpha');

    const dupKind = expectInvalid(() =>
      registry.register(
        makeAdapter('beta', {
          targetKinds: [{ id: 'alpha-kind', label: 'Beta', description: 'Stolen kind' }],
          tools: [makeTool({ name: 'beta_tool' })],
        }),
      ),
    );
    expect(dupKind.message).toContain('alpha-kind');
    expect(dupKind.message).toContain('alpha');

    expect(registry.listAdapters().map((adapter) => adapter.id)).toEqual(['alpha']);
    expect(registry.findTool('beta_tool')).toBeUndefined();
  });

  it('rejects invalid tool metadata', () => {
    const registry = createRegistry();
    const badTool = (id: string, tool: ToolDescriptor): WardError =>
      expectInvalid(() =>
        registry.register(
          makeAdapter(id, {
            targetKinds: [{ id: `${id}-kind`, label: 'Kind', description: 'Kind' }],
            tools: [tool],
          }),
        ),
      );

    badTool('t1', makeTool({ name: 'Bad-Name' }));
    badTool('t2', makeTool({ name: 'has space' }));
    badTool('t3', makeTool({ readOnly: false }));
    badTool('t4', makeTool({ limitations: [] }));
    badTool('t5', makeTool({ limitations: ['ok', '  '] }));
    badTool('t6', makeTool({ description: '' }));
    badTool('t7', makeTool({ inputSchema: {} }));
    badTool('t8', makeTool({ inputSchema: { type: 'string' } }));
    badTool(
      't9',
      makeTool({ inputSchema: { type: 'object', properties: { x: { type: 'nope' } } } }),
    );
    badTool('t10', makeTool({ inputSchema: { type: 'object', required: 'x' } }));
    expect(registry.listAdapters()).toHaveLength(0);
  });

  it('validates external tool metadata', () => {
    const registry = createRegistry();
    const registerWith = (id: string, externalTools: ExternalTool[]): void => {
      registry.register(
        makeAdapter(id, {
          targetKinds: [{ id: `${id}-kind`, label: 'Kind', description: 'Kind' }],
          tools: [makeTool({ name: `${id}_tool` })],
          externalTools,
        }),
      );
    };

    registerWith('ok', [externalTool]);
    expect(registry.getAdapter('ok')?.externalTools).toEqual([externalTool]);

    expectInvalid(() => registerWith('bad1', [{ ...externalTool, name: '' }]));
    expectInvalid(() => registerWith('bad2', [{ ...externalTool, purpose: '' }]));
    expectInvalid(() => registerWith('bad3', [{ ...externalTool, installHint: ' ' }]));
    expectInvalid(() => registerWith('bad4', [externalTool, { ...externalTool }]));
  });

  it('lists tools by kind, by adapter and rejects unknown selectors', () => {
    const alpha = makeAdapter('alpha', {
      tools: [makeTool({ name: 'alpha_b' }), makeTool({ name: 'alpha_a' })],
    });
    const beta = makeAdapter('beta', {
      targetKinds: [
        { id: 'beta-kind', label: 'Beta', description: 'Beta kind' },
        { id: 'beta-extra', label: 'Beta extra', description: 'Other beta kind' },
      ],
      tools: [makeTool({ name: 'beta_tool' })],
    });
    const registry = createRegistry({ adapters: [beta, alpha] });

    expect(registry.listTools().map((record) => record.tool.name)).toEqual([
      'alpha_a',
      'alpha_b',
      'beta_tool',
    ]);
    expect(registry.listTools('alpha-kind').map((record) => record.tool.name)).toEqual([
      'alpha_a',
      'alpha_b',
    ]);
    expect(registry.listTools('beta').map((record) => record.tool.name)).toEqual(['beta_tool']);
    expect(registry.listTools('beta-extra').map((record) => record.tool.name)).toEqual([
      'beta_tool',
    ]);
    expect(registry.listTools('alpha-kind')[0]!.targetKinds.map((kind) => kind.id)).toEqual([
      'alpha-kind',
    ]);

    const error = expectInvalid(() => registry.listTools('does-not-exist'));
    expect(error.details?.['selector']).toBe('does-not-exist');
    expect(error.hint).toContain('alpha-kind');
    expect(error.hint).toContain('beta');
  });

  it('prefers a target kind id over an adapter id when a selector matches both', () => {
    const shared = makeAdapter('shared', {
      targetKinds: [{ id: 'shared-own-kind', label: 'Own', description: 'Own kind' }],
      tools: [makeTool({ name: 'shared_tool' })],
    });
    const other = makeAdapter('other', {
      targetKinds: [{ id: 'shared', label: 'Shared kind', description: 'Kind named like adapter' }],
      tools: [makeTool({ name: 'other_tool' })],
    });
    const registry = createRegistry({ adapters: [shared, other] });
    expect(registry.listTools('shared').map((record) => record.tool.name)).toEqual(['other_tool']);
  });

  it('exposes catalogs sorted by kind and tool id', () => {
    const registry = createRegistry({
      adapters: [
        makeAdapter('beta', {
          tools: [makeTool({ name: 'beta_tool' })],
          externalTools: [externalTool],
        }),
        makeAdapter('alpha'),
      ],
    });
    const targets = listTargets(registry);
    expect(targets.map((entry) => entry.kind.id)).toEqual(['alpha-kind', 'beta-kind']);
    expect(targets[1]).toMatchObject({
      adapterId: 'beta',
      adapterName: 'Adapter beta',
      tools: ['beta_tool'],
      externalTools: [externalTool],
    });

    const tools = listCatalogTools(registry);
    expect(tools.map((entry) => entry.tool.name)).toEqual(['alpha_tool', 'beta_tool']);
    expect(tools[1]?.adapterId).toBe('beta');
    expect(tools[1]?.targetKinds.map((kind) => kind.id)).toEqual(['beta-kind']);
    expect(tools[1]?.externalTools).toEqual([externalTool]);

    const filtered = listCatalogTools(registry, 'alpha-kind');
    expect(filtered.map((entry) => entry.tool.name)).toEqual(['alpha_tool']);

    expectInvalid(() => listCatalogTools(registry, 'nope'));
  });
});

describe('plugin loaders', () => {
  it('registers adapters from loaders and is idempotent', async () => {
    let calls = 0;
    const loader: AdapterPluginLoader = {
      id: 'extra-loader',
      load: async () => {
        calls++;
        return [makeAdapter('extra')];
      },
    };
    const registry = createRegistry();
    registry.registerLoader(loader);
    await registry.loadPlugins();
    await registry.loadPlugins();
    await registry.loadPlugins();

    expect(calls).toBe(1);
    expect(registry.listAdapters().map((adapter) => adapter.id)).toEqual(['extra']);
  });

  it('accepts loaders through options and rejects duplicate loader ids', async () => {
    const loader: AdapterPluginLoader = {
      id: 'opt-loader',
      load: async () => [makeAdapter('opt')],
    };
    const registry = createRegistry({ loaders: [loader] });
    expectInvalid(() => registry.registerLoader(loader));
    expectInvalid(() => registry.registerLoader({ id: 'opt-loader', load: async () => [] }));
    await registry.loadPlugins();
    expect(registry.getAdapter('opt')).toBeDefined();
  });

  it('wraps loader failures as INTERNAL_ERROR naming the loader', async () => {
    const failing: AdapterPluginLoader = {
      id: 'broken-loader',
      load: async () => {
        throw new Error('cannot reach plugin registry');
      },
    };
    const registry = createRegistry({ loaders: [failing] });
    let caught: unknown;
    try {
      await registry.loadPlugins();
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const wardError = caught as WardError;
    expect(wardError.code).toBe('INTERNAL_ERROR');
    expect(wardError.hint).toContain('broken-loader');
    expect(wardError.details?.['loader']).toBe('broken-loader');
    expect(wardError.message).toContain('cannot reach plugin registry');
    expect(wardError.cause).toBeInstanceOf(Error);

    await expect(registry.loadPlugins()).rejects.toBeInstanceOf(WardError);
  });

  it('rethrows WardError from a loader unchanged', async () => {
    const thrown = new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'loader misconfigured',
      hint: 'Fix the loader config.',
    });
    const registry = createRegistry({
      loaders: [
        {
          id: 'ward-loader',
          load: async () => {
            throw thrown;
          },
        },
      ],
    });
    await expect(registry.loadPlugins()).rejects.toBe(thrown);
  });
});

describe('resolveForPath', () => {
  const kind = (id: string): TargetKind => ({ id, label: id, description: `${id} kind` });

  it('uses an explicit kind when provided', async () => {
    const adapter = makeAdapter('alpha', { targetKinds: [kind('alpha-kind')] });
    const registry = createRegistry({ adapters: [adapter] });
    const resolved = await registry.resolveForPath({
      path: '/tmp/x',
      raw: 'x',
      kind: 'alpha-kind',
    });
    expect(resolved.adapter).toBe(adapter);
    expect(resolved.kind.id).toBe('alpha-kind');
  });

  it('preserves kind requirements in catalogs and only auto-selects eligible kinds', async () => {
    const explicit = { ...kind('explicit'), requiresExplicitKind: true };
    const automatic = { ...kind('automatic'), requiresExplicitKind: false };
    const mixed = makeAdapter('mixed', { targetKinds: [explicit, automatic], detect: () => 0.5 });
    const manual = makeAdapter('manual', {
      targetKinds: [{ ...kind('manual'), requiresExplicitKind: true }],
      detect: () => 1,
    });
    const registry = createRegistry({ adapters: [mixed, manual] });
    expect(registry.getTargetKind('explicit')?.kind).toEqual(explicit);
    expect(registry.findTool('mixed_tool')?.targetKinds).toEqual([explicit, automatic]);
    const input = { path: '/tmp/x', raw: 'x' };
    expect((await registry.resolveForPath(input)).kind).toEqual(automatic);
    expect((await registry.resolveForPath({ ...input, kind: 'explicit' })).kind).toEqual(explicit);
  });

  it('rejects an unknown explicit kind with TARGET_UNSUPPORTED', async () => {
    const registry = createRegistry({ adapters: [makeAdapter('alpha')] });
    await expect(
      registry.resolveForPath({ path: '/tmp/x', raw: 'x', kind: 'nope' }),
    ).rejects.toMatchObject({
      code: 'TARGET_UNSUPPORTED',
      message: 'Target kind "nope" is not registered',
      hint: 'Known target kinds: alpha-kind. Use --kind <kind>.',
      details: { kind: 'nope', knownKinds: ['alpha-kind'] },
    });
  });

  it('picks the highest detect score and tie-breaks by adapter id', async () => {
    const low = makeAdapter('low', {
      targetKinds: [kind('low-kind')],
      detect: async () => 0.2,
    });
    const high = makeAdapter('high', {
      targetKinds: [kind('high-kind')],
      detect: async () => 0.9,
    });
    const registry = createRegistry({ adapters: [low, high] });
    const resolved = await registry.resolveForPath({ path: '/tmp/x', raw: 'x' });
    expect(resolved.adapter.id).toBe('high');
    expect(resolved.kind.id).toBe('high-kind');

    const tieB = makeAdapter('b-tie', { targetKinds: [kind('b-kind')], detect: () => 0.5 });
    const tieA = makeAdapter('a-tie', { targetKinds: [kind('a-kind')], detect: () => 0.5 });
    const tied = createRegistry({ adapters: [tieB, makeAdapter('no-detect'), tieA] });
    const tiedResolved = await tied.resolveForPath({ path: '/tmp/x', raw: 'x' });
    expect(tiedResolved.adapter.id).toBe('a-tie');
    expect(tiedResolved.kind.id).toBe('a-kind');
  });

  it('rejects when no adapter can analyze the target', async () => {
    const registry = createRegistry({
      adapters: [
        makeAdapter('zero', { targetKinds: [kind('zero-kind')], detect: () => 0 }),
        makeAdapter('none', { targetKinds: [kind('none-kind')] }),
      ],
    });
    await expect(registry.resolveForPath({ path: '/tmp/x', raw: 'x' })).rejects.toMatchObject({
      code: 'TARGET_UNSUPPORTED',
      message: 'No adapter can analyze this target',
      details: { path: '/tmp/x', raw: 'x', knownKinds: ['none-kind', 'zero-kind'] },
    });
    try {
      await registry.resolveForPath({ path: '/tmp/x', raw: 'x' });
    } catch (error) {
      const wardError = error as WardError;
      expect(wardError.hint).toContain('zero-kind');
      expect(wardError.hint).toContain('--kind');
    }
  });

  it('wraps detect() failures as INTERNAL_ERROR', async () => {
    const registry = createRegistry({
      adapters: [
        makeAdapter('boom', {
          targetKinds: [kind('boom-kind')],
          detect: () => {
            throw new Error('detector exploded');
          },
        }),
      ],
    });
    await expect(registry.resolveForPath({ path: '/tmp/x', raw: 'x' })).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      details: { adapter: 'boom', path: '/tmp/x' },
    });
  });
});

describe('TargetKind source', () => {
  it('accepts and preserves file, directory and url sources', () => {
    const registry = createRegistry({
      adapters: [
        makeAdapter('web', {
          targetKinds: [
            { id: 'website', label: 'Website', description: 'Web target', source: 'url' },
          ],
        }),
        makeAdapter('dir', {
          targetKinds: [
            { id: 'frontend', label: 'Frontend', description: 'Directory', source: 'directory' },
          ],
        }),
        makeAdapter('explicit-file', {
          targetKinds: [
            { id: 'explicit-file-kind', label: 'File', description: 'File', source: 'file' },
          ],
        }),
      ],
    });
    expect(registry.getTargetKind('website')?.kind).toEqual({
      id: 'website',
      label: 'Website',
      description: 'Web target',
      source: 'url',
    });
    expect(registry.getTargetKind('frontend')?.kind.source).toBe('directory');
    expect(registry.getTargetKind('explicit-file-kind')?.kind.source).toBe('file');
  });

  it('omits source by default so existing catalog output is unchanged', () => {
    const registry = createRegistry({ adapters: [makeAdapter('alpha')] });
    const record = registry.listTargetKinds()[0]!;
    expect('source' in record.kind).toBe(false);
    expect(listTargets(registry)[0]!.kind).toEqual({
      id: 'alpha-kind',
      label: 'Kind alpha',
      description: 'Kind for alpha',
    });
  });

  it('rejects an invalid source with INVALID_ARGUMENT and leaves the registry unchanged', () => {
    const registry = createRegistry();
    const error = expectInvalid(() =>
      registry.register(
        makeAdapter('bad', {
          targetKinds: [
            {
              id: 'bad-kind',
              label: 'Bad',
              description: 'Bad kind',
              source: 'socket' as unknown as TargetKind['source'],
            },
          ],
        }),
      ),
    );
    expect(error.message).toContain('source');
    expect(error.hint).toContain('file');
    expect(error.hint).toContain('url');
    expect(error.details?.['source']).toBe('socket');
    expect(registry.listAdapters()).toHaveLength(0);
  });
});
