import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { WardError } from '../src/core/errors.js';
import { validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type {
  TargetAdapter,
  TargetInput,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
} from '../src/core/types.js';

const FIXED_TIME = '2026-01-02T03:04:05.000Z';

const pathTool: ToolDescriptor = {
  name: 'path_probe',
  description: 'Probe a path-source target',
  returns: 'Path observations',
  readOnly: true,
  limitations: ['Static path limitation.'],
  inputSchema: { type: 'object', additionalProperties: false, properties: {} },
};

const fileTool: ToolDescriptor = {
  name: 'file_probe',
  description: 'Probe a file target',
  returns: 'File observations',
  readOnly: true,
  limitations: ['Static file limitation.'],
  inputSchema: { type: 'object', additionalProperties: false, properties: {} },
};

const dirTool: ToolDescriptor = {
  name: 'dir_audit',
  description: 'Audit a directory target',
  returns: 'Directory observations',
  readOnly: true,
  limitations: ['Static directory limitation.'],
  inputSchema: { type: 'object', additionalProperties: false, properties: {} },
};

const urlTool: ToolDescriptor = {
  name: 'url_audit',
  description: 'Audit a URL target',
  returns: 'URL observations',
  readOnly: true,
  limitations: ['Static URL limitation.'],
  inputSchema: { type: 'object', additionalProperties: false, properties: {} },
};

interface Captured {
  validation?: TargetInput;
  context?: ToolContext;
}

interface AdapterOptions {
  detect?: TargetAdapter['detect'];
  validateTarget?: TargetAdapter['validateTarget'];
}

function makeAdapter(
  id: string,
  kind: {
    id: string;
    label: string;
    description: string;
    source?: 'file' | 'directory' | 'url' | 'path';
  },
  tool: ToolDescriptor,
  evidenceKind: 'file' | 'location' | 'http',
  options: AdapterOptions = {},
): { adapter: TargetAdapter; captured: Captured } {
  const captured: Captured = {};
  const adapter: TargetAdapter = {
    id,
    name: id,
    description: `${id} adapter for tests`,
    targetKinds: [kind],
    externalTools: [],
    tools: [tool],
    ...(options.detect !== undefined ? { detect: options.detect } : {}),
    validateTarget: (input) => {
      captured.validation = input;
      if (options.validateTarget !== undefined) return options.validateTarget(input);
      return { ok: true };
    },
    execute: async (_tool, context): Promise<ToolOutput> => {
      captured.context = context;
      return {
        findings: [
          {
            kind: 'probe.result',
            title: 'Probe result',
            data: { path: context.target.path, kind: context.target.kind },
            evidence: [{ kind: evidenceKind, source: context.target.path }],
          },
        ],
      };
    },
  };
  return { adapter, captured };
}

function makePathAdapter(detect?: TargetAdapter['detect']): {
  adapter: TargetAdapter;
  captured: Captured;
} {
  return makeAdapter(
    'path-source',
    {
      id: 'path-target',
      label: 'Path target',
      description: 'Regular file or directory path',
      source: 'path',
    },
    pathTool,
    'file',
    detect !== undefined ? { detect } : {},
  );
}

function makeFileAdapter(
  id = 'sample-files',
  kindId = 'sample-file',
  detect?: TargetAdapter['detect'],
): { adapter: TargetAdapter; captured: Captured } {
  return makeAdapter(
    id,
    { id: kindId, label: 'File target', description: 'Regular file', source: 'file' },
    fileTool,
    'file',
    detect !== undefined ? { detect } : {},
  );
}

function makeDirAdapter(detect?: TargetAdapter['detect']): {
  adapter: TargetAdapter;
  captured: Captured;
} {
  return makeAdapter(
    'directory-source',
    { id: 'directory-target', label: 'Directory', description: 'Directory', source: 'directory' },
    dirTool,
    'location',
    detect !== undefined ? { detect } : {},
  );
}

function makeUrlAdapter(detect?: TargetAdapter['detect']): {
  adapter: TargetAdapter;
  captured: Captured;
} {
  return makeAdapter(
    'url-source',
    { id: 'url-target', label: 'URL', description: 'HTTP(S) URL', source: 'url' },
    urlTool,
    'http',
    detect !== undefined ? { detect } : {},
  );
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

describe('target kind source "path"', () => {
  let workDir = '';

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-path-source-'));
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  it('runs a regular file target through the file flow with size and sha256', async () => {
    const filePath = path.join(workDir, 'app.conf');
    const content = 'server { listen 80; }';
    writeFileSync(filePath, content);
    const { adapter, captured } = makePathAdapter();
    const registry = createRegistry({ adapters: [adapter] });

    const result = await runTool(
      { tool: 'path_probe', target: filePath, kind: 'path-target' },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target).toEqual({
      path: filePath,
      kind: 'path-target',
      adapter: 'path-source',
      sizeBytes: Buffer.byteLength(content),
      sha256: createHash('sha256').update(content).digest('hex'),
    });
    expect(result.meta.timestamp).toBe(FIXED_TIME);
    expect(captured.validation).toEqual({ path: filePath, kind: 'path-target', raw: filePath });
    expect(captured.context?.target).toEqual(result.meta.target);
    expect(result.findings[0]!.evidence[0]!.kind).toBe('file');
  });

  it('runs a directory target through the directory flow without size or sha256', async () => {
    const dirPath = path.join(workDir, 'sites');
    mkdirSync(dirPath);
    const { adapter, captured } = makePathAdapter();
    const registry = createRegistry({ adapters: [adapter] });

    const result = await runTool(
      { tool: 'path_probe', target: dirPath, kind: 'path-target' },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target).toEqual({
      path: dirPath,
      kind: 'path-target',
      adapter: 'path-source',
    });
    expect('sizeBytes' in result.meta.target).toBe(false);
    expect('sha256' in result.meta.target).toBe(false);
    expect(captured.validation).toEqual({ path: dirPath, kind: 'path-target', raw: dirPath });
    expect(captured.context?.target).toEqual(result.meta.target);
  });

  it('reports TARGET_NOT_FOUND for a missing path target (ENOENT)', async () => {
    const missing = path.join(workDir, 'missing');
    const { adapter, captured } = makePathAdapter();
    const registry = createRegistry({ adapters: [adapter] });

    const error = await expectWardError(
      runTool({ tool: 'path_probe', target: missing, kind: 'path-target' }, { registry }),
    );

    expect(error.code).toBe('TARGET_NOT_FOUND');
    expect(error.message).toBe(`Target "${missing}" does not exist`);
    expect(error.hint).toBe('Check the path and try again.');
    expect(error.details).toEqual({ target: missing, path: missing });
    expect(captured.validation).toBeUndefined();
  });

  it('reports TARGET_NOT_FOUND when a path component is not a directory (ENOTDIR)', async () => {
    const filePath = path.join(workDir, 'plain.txt');
    writeFileSync(filePath, 'plain');
    const nested = path.join(filePath, 'child');
    const { adapter, captured } = makePathAdapter();
    const registry = createRegistry({ adapters: [adapter] });

    const error = await expectWardError(
      runTool({ tool: 'path_probe', target: nested, kind: 'path-target' }, { registry }),
    );

    expect(error.code).toBe('TARGET_NOT_FOUND');
    expect(error.message).toBe(`Target "${nested}" does not exist`);
    expect(error.details).toEqual({ target: nested, path: path.resolve(nested) });
    expect(captured.validation).toBeUndefined();
  });

  it.skipIf(process.platform === 'win32')(
    'rejects a non-regular, non-directory path target (FIFO) with TARGET_REJECTED',
    async () => {
      const fifoPath = path.join(workDir, 'pipe.fifo');
      execFileSync('mkfifo', [fifoPath]);
      const { adapter, captured } = makePathAdapter();
      const registry = createRegistry({ adapters: [adapter] });

      const error = await expectWardError(
        runTool({ tool: 'path_probe', target: fifoPath, kind: 'path-target' }, { registry }),
      );

      expect(error.code).toBe('TARGET_REJECTED');
      expect(error.message).toBe(`Target "${fifoPath}" is not a regular file or directory`);
      expect(error.hint).toBe('Pass a file or directory path.');
      expect(error.details).toEqual({
        target: fifoPath,
        path: fifoPath,
        kind: 'path-target',
      });
      expect(captured.validation).toBeUndefined();
    },
  );

  it('keeps file-kind rejection for a directory target and directory-kind rejection for a file target', async () => {
    const filePath = path.join(workDir, 'plain.txt');
    writeFileSync(filePath, 'plain');
    const dirPath = path.join(workDir, 'directory');
    mkdirSync(dirPath);

    const fileKind = makeFileAdapter();
    const fileRegistry = createRegistry({ adapters: [fileKind.adapter] });
    const fileError = await expectWardError(
      runTool(
        { tool: 'file_probe', target: dirPath, kind: 'sample-file' },
        { registry: fileRegistry },
      ),
    );
    expect(fileError.code).toBe('TARGET_NOT_A_FILE');
    expect(fileError.message).toBe(`Target "${dirPath}" is not a regular file`);
    expect(fileError.hint).toBe('Pass a path to a regular file.');
    expect(fileError.details).toEqual({ target: dirPath, path: dirPath });
    expect(fileKind.captured.validation).toBeUndefined();

    const dirKind = makeDirAdapter();
    const dirRegistry = createRegistry({ adapters: [dirKind.adapter] });
    const dirError = await expectWardError(
      runTool(
        { tool: 'dir_audit', target: filePath, kind: 'directory-target' },
        { registry: dirRegistry },
      ),
    );
    expect(dirError.code).toBe('TARGET_REJECTED');
    expect(dirError.message).toBe(`Target "${filePath}" is not a directory`);
    expect(dirError.hint).toBe('Pass a directory path for this target kind.');
    expect(dirError.details).toEqual({
      target: filePath,
      path: filePath,
      kind: 'directory-target',
    });
    expect(dirKind.captured.validation).toBeUndefined();
  });

  it('does not hijack default detection or the URL flow', async () => {
    const filePath = path.join(workDir, 'sample.txt');
    writeFileSync(filePath, 'hello');
    const pathKind = makePathAdapter(() => 0);
    const fileKind = makeFileAdapter('sample-files', 'sample-file', () => 0.5);
    const urlKind = makeUrlAdapter((input) => (/^https?:\/\//i.test(input.raw) ? 0.9 : 0));
    const registry = createRegistry({
      adapters: [pathKind.adapter, fileKind.adapter, urlKind.adapter],
    });

    const fileResult = await runTool(
      { tool: 'file_probe', target: filePath },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );
    expect(fileResult.meta.target.kind).toBe('sample-file');
    expect(fileResult.meta.target.sizeBytes).toBe(5);
    expect(fileResult.meta.target.sha256).toBeDefined();
    expect(pathKind.captured.validation).toBeUndefined();

    const url = 'https://example.com/app';
    const urlResult = await runTool(
      { tool: 'url_audit', target: url },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );
    expect(urlResult.meta.target).toEqual({
      path: url,
      kind: 'url-target',
      adapter: 'url-source',
    });
    expect('sizeBytes' in urlResult.meta.target).toBe(false);
    expect('sha256' in urlResult.meta.target).toBe(false);
    expect(urlKind.captured.validation).toEqual({ path: url, kind: 'url-target', raw: url });

    // An explicit path-source kind never switches to the URL flow: a URL-like
    // string is resolved as a local path and fails the stat with ENOENT.
    const urlLikeTarget = 'https://example.com/not-a-file';
    const pathError = await expectWardError(
      runTool(
        { tool: 'path_probe', target: urlLikeTarget, kind: 'path-target' },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(pathError.code).toBe('TARGET_NOT_FOUND');
    expect(pathError.details).toEqual({
      target: urlLikeTarget,
      path: path.resolve(urlLikeTarget),
    });
    expect(urlKind.captured.validation).toEqual({ path: url, kind: 'url-target', raw: url });
  });
});
