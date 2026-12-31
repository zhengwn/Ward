import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { redactSecretsInText } from '../src/adapters/shared/secrets.js';
import { commandUsage, renderRunResult } from '../src/cli/render.js';
import { WardError } from '../src/core/errors.js';
import { serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type {
  Finding,
  TargetAdapter,
  TargetInput,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
  ToolRunResult,
} from '../src/core/types.js';

const FIXED_TIME = '2026-01-02T03:04:05.000Z';

const websiteTool: ToolDescriptor = {
  name: 'website_audit',
  description: 'Audit a website target',
  returns: 'HTTP observations',
  readOnly: true,
  limitations: ['Static website limitation.'],
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      maxRequests: { type: 'integer', minimum: 1, default: 10 },
    },
  },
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

interface Captured {
  validation?: TargetInput;
  context?: ToolContext;
}

interface AdapterOptions {
  detect?: TargetAdapter['detect'] | null;
  validateTarget?: TargetAdapter['validateTarget'];
  execute?: (tool: string, context: ToolContext) => Promise<ToolOutput>;
}

function makeUrlAdapter(options: AdapterOptions = {}): {
  adapter: TargetAdapter;
  captured: Captured;
} {
  const captured: Captured = {};
  const adapter: TargetAdapter = {
    id: 'website',
    name: 'Website',
    description: 'URL target adapter for tests',
    targetKinds: [
      { id: 'website', label: 'Website', description: 'HTTP(S) URL target', source: 'url' },
    ],
    externalTools: [],
    tools: [websiteTool],
    detect:
      options.detect === null
        ? undefined
        : (options.detect ?? ((input) => (/^https?:\/\//i.test(input.raw.trim()) ? 0.9 : 0))),
    validateTarget: (input) => {
      captured.validation = input;
      return options.validateTarget ? options.validateTarget(input) : { ok: true };
    },
    execute: async (tool, context) => {
      captured.context = context;
      if (options.execute !== undefined) return options.execute(tool, context);
      return {
        findings: [
          {
            kind: 'http.response',
            title: 'HTTP response for the target URL',
            data: { url: context.target.path, status: 200 },
            evidence: [
              {
                kind: 'http',
                source: context.target.path,
                snippet: 'HTTP/1.1 200 OK',
                note: 'Root response headers.',
              },
            ],
          },
        ],
      };
    },
  };
  return { adapter, captured };
}

function makeFileAdapter(options: AdapterOptions = {}): {
  adapter: TargetAdapter;
  captured: Captured;
} {
  const captured: Captured = {};
  const adapter: TargetAdapter = {
    id: 'sample-files',
    name: 'Sample Files',
    description: 'File target adapter for tests',
    targetKinds: [
      { id: 'sample-file', label: 'Sample file', description: 'Regular file', source: 'file' },
    ],
    externalTools: [],
    tools: [fileTool],
    ...(options.detect === null ? {} : { detect: options.detect ?? (() => 1) }),
    validateTarget: (input) => {
      captured.validation = input;
      return options.validateTarget ? options.validateTarget(input) : { ok: true };
    },
    execute: async (tool, context) => {
      captured.context = context;
      if (options.execute !== undefined) return options.execute(tool, context);
      return {
        findings: [
          {
            kind: 'file.probe',
            title: 'Probed file',
            data: { path: context.target.path },
            evidence: [{ kind: 'file', source: context.target.path }],
          },
        ],
      };
    },
  };
  return { adapter, captured };
}

function makeDirAdapter(options: AdapterOptions = {}): {
  adapter: TargetAdapter;
  captured: Captured;
} {
  const captured: Captured = {};
  const adapter: TargetAdapter = {
    id: 'frontend',
    name: 'Frontend',
    description: 'Directory target adapter for tests',
    targetKinds: [
      {
        id: 'frontend',
        label: 'Frontend',
        description: 'Web frontend directory',
        source: 'directory',
      },
    ],
    externalTools: [],
    tools: [dirTool],
    ...(options.detect === null ? {} : { detect: options.detect ?? (() => 1) }),
    validateTarget: (input) => {
      captured.validation = input;
      return options.validateTarget ? options.validateTarget(input) : { ok: true };
    },
    execute: async (tool, context) => {
      captured.context = context;
      if (options.execute !== undefined) return options.execute(tool, context);
      return {
        findings: [
          {
            kind: 'directory.entry',
            title: 'Directory entry',
            data: { path: context.target.path },
            evidence: [{ kind: 'location', source: context.target.path }],
          },
        ],
      };
    },
  };
  return { adapter, captured };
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

describe('target sources', () => {
  let workDir = '';

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-sources-'));
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  it('runs a url-kind adapter with an explicit kind without stat or hashing', async () => {
    const { adapter, captured } = makeUrlAdapter();
    const registry = createRegistry({ adapters: [adapter] });
    const rawTarget = 'https://example.com/app?x=1';
    const result = await runTool(
      { tool: 'website_audit', target: rawTarget, kind: 'website', args: { maxRequests: 3 } },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.timestamp).toBe(FIXED_TIME);
    expect(result.meta.target).toEqual({
      path: rawTarget,
      kind: 'website',
      adapter: 'website',
    });
    expect('sizeBytes' in result.meta.target).toBe(false);
    expect('sha256' in result.meta.target).toBe(false);
    expect(result.findings[0]!.meta.target).toEqual(result.meta.target);
    expect(captured.validation).toEqual({ path: rawTarget, kind: 'website', raw: rawTarget });
    expect(captured.context?.target).toEqual(result.meta.target);
    expect(captured.context?.args).toEqual({ maxRequests: 3 });
    expect(captured.context?.timestamp).toBe(FIXED_TIME);
    expect(result.findings[0]!.evidence[0]!.kind).toBe('http');
  });

  it('redacts URL userinfo and sensitive query values in result and finding meta.target.path', async () => {
    const { adapter, captured } = makeUrlAdapter({
      execute: async () => {
        const safeUrl = redactSecretsInText(
          'https://deploy:FeedPass1234567890@updates.example.invalid/feed?api_key=QueryApiKey1234567890&page=2',
        );
        return {
          findings: [
            {
              kind: 'http.response',
              title: 'HTTP response for the target URL',
              data: { url: safeUrl, status: 200 },
              evidence: [
                {
                  kind: 'http',
                  source: safeUrl,
                  snippet: 'HTTP/1.1 200 OK',
                  note: 'Root response headers.',
                },
              ],
            },
          ],
        };
      },
    });
    const registry = createRegistry({ adapters: [adapter] });
    const rawTarget =
      'https://deploy:FeedPass1234567890@updates.example.invalid/feed?api_key=QueryApiKey1234567890&page=2';
    const expectedPath = 'https://updates.example.invalid/feed?api_key=<redacted>&page=2';
    const result = await runTool(
      { tool: 'website_audit', target: rawTarget, kind: 'website' },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target.path).toBe(expectedPath);
    expect(result.findings[0]!.meta.target.path).toBe(expectedPath);
    // The adapter still receives the raw locator for network access.
    expect(captured.validation).toEqual({
      path: rawTarget,
      kind: 'website',
      raw: rawTarget,
    });
    expect(captured.context?.target.path).toBe(rawTarget);
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('FeedPass1234567890');
    expect(serialized).not.toContain('QueryApiKey1234567890');
    expect(serialized).not.toContain('deploy:FeedPass1234567890');
  });

  it('leaves normal URL target meta.target.path unchanged', async () => {
    const { adapter } = makeUrlAdapter();
    const registry = createRegistry({ adapters: [adapter] });
    const rawTarget = 'https://example.com/app?page=2';
    const result = await runTool(
      { tool: 'website_audit', target: rawTarget, kind: 'website' },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target.path).toBe(rawTarget);
    expect(result.findings[0]!.meta.target.path).toBe(rawTarget);
  });

  it('trims the URL locator while passing the raw target to validateTarget', async () => {
    const { adapter, captured } = makeUrlAdapter();
    const registry = createRegistry({ adapters: [adapter] });
    const rawTarget = '  https://example.com/  ';
    const result = await runTool(
      { tool: 'website_audit', target: rawTarget, kind: 'website' },
      { registry, now: () => FIXED_TIME },
    );
    expect(result.meta.target.path).toBe('https://example.com/');
    expect(captured.validation).toEqual({
      path: 'https://example.com/',
      kind: 'website',
      raw: rawTarget,
    });
  });

  it('maps adapter validation failures on URL targets like file targets', async () => {
    const custom = new WardError({
      code: 'TARGET_REJECTED',
      message: 'Custom URL rejection',
      hint: 'Use a valid http(s) URL.',
      details: { reason: 'test' },
    });
    const throwing = makeUrlAdapter({
      validateTarget: () => {
        throw custom;
      },
    });
    const throwingRegistry = createRegistry({ adapters: [throwing.adapter] });
    const rethrown = await expectWardError(
      runTool(
        { tool: 'website_audit', target: 'https://example.com/', kind: 'website' },
        { registry: throwingRegistry },
      ),
    );
    expect(rethrown).toBe(custom);

    const malformed = makeUrlAdapter({
      validateTarget: () => ({ ok: false, error: 'not a ward error' as unknown as WardError }),
    });
    const malformedRegistry = createRegistry({ adapters: [malformed.adapter] });
    const wrapped = await expectWardError(
      runTool(
        { tool: 'website_audit', target: 'https://example.com/', kind: 'website' },
        { registry: malformedRegistry },
      ),
    );
    expect(wrapped.code).toBe('TARGET_REJECTED');
    expect(wrapped.details).toEqual({
      target: 'https://example.com/',
      path: 'https://example.com/',
      adapter: 'website',
    });
  });

  it('rejects a malformed URL through validateTarget', async () => {
    const { adapter } = makeUrlAdapter({
      validateTarget: (input) => {
        try {
          const parsed = new URL(input.path);
          if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            throw new Error('unsupported protocol');
          }
          return { ok: true };
        } catch (error) {
          return {
            ok: false,
            error: new WardError({
              code: 'TARGET_REJECTED',
              message: `Invalid URL "${input.path}": ${error instanceof Error ? error.message : String(error)}`,
              hint: 'Pass an http:// or https:// URL with a host.',
              details: { target: input.raw },
            }),
          };
        }
      },
    });
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'website_audit', target: 'https://', kind: 'website' },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.message).toContain('Invalid URL');
    expect(error.hint).toContain('URL');
    expect(error.details).toEqual({ target: 'https://' });
  });

  it('keeps file behavior for an explicit file kind even with a URL-like target', async () => {
    const { adapter, captured } = makeFileAdapter();
    const registry = createRegistry({ adapters: [adapter] });
    const rawTarget = 'https://example.com/file';
    const error = await expectWardError(
      runTool(
        { tool: 'file_probe', target: rawTarget, kind: 'sample-file' },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('TARGET_NOT_FOUND');
    expect(error.message).toBe(`Target "${rawTarget}" does not exist`);
    expect(error.details).toEqual({ target: rawTarget, path: path.resolve(rawTarget) });
    expect(captured.validation).toBeUndefined();
    expect(captured.context).toBeUndefined();
  });

  it('detects a url-kind adapter when kind is omitted for an HTTP(S) URL', async () => {
    const url = makeUrlAdapter();
    const file = makeFileAdapter({ detect: () => 0.1 });
    const registry = createRegistry({ adapters: [url.adapter, file.adapter] });
    const target = 'https://example.com/';
    const result = await runTool(
      { tool: 'website_audit', target },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );
    expect(result.meta.target).toEqual({ path: target, kind: 'website', adapter: 'website' });
    expect('sizeBytes' in result.meta.target).toBe(false);
    expect('sha256' in result.meta.target).toBe(false);
    expect(url.captured.validation).toEqual({ path: target, kind: 'website', raw: target });
    expect(file.captured.validation).toBeUndefined();

    const filePath = path.join(workDir, 'sample.bin');
    writeFileSync(filePath, 'hello');
    const fileResult = await runTool(
      { tool: 'file_probe', target: filePath },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );
    expect(fileResult.meta.target.kind).toBe('sample-file');
    expect(fileResult.meta.target.path).toBe(filePath);
    expect(fileResult.meta.target.sizeBytes).toBe(5);
    expect(fileResult.meta.target.sha256).toBeDefined();
    expect(url.captured.validation).toEqual({ path: target, kind: 'website', raw: target });
  });

  it('throws TARGET_UNSUPPORTED for a URL target when only file adapters exist (no stat)', async () => {
    const rawTarget = 'https://example.com/not-a-file';
    const detected = makeFileAdapter();
    const registry = createRegistry({ adapters: [detected.adapter] });
    const error = await expectWardError(
      runTool({ tool: 'file_probe', target: rawTarget }, { registry }),
    );
    expect(error.code).toBe('TARGET_UNSUPPORTED');
    expect(error.message).toBe('No adapter can analyze this URL target');
    expect(error.hint).toBe('Known target kinds: sample-file. Use --kind <kind>.');
    expect(error.details).toEqual({ target: rawTarget, knownKinds: ['sample-file'] });
    expect(detected.captured.validation).toBeUndefined();

    const noDetect = makeFileAdapter({ detect: null });
    const noDetectRegistry = createRegistry({ adapters: [noDetect.adapter] });
    const noDetectError = await expectWardError(
      runTool({ tool: 'file_probe', target: rawTarget }, { registry: noDetectRegistry }),
    );
    expect(noDetectError.code).toBe('TARGET_UNSUPPORTED');
    expect(noDetectError.message).toBe('No adapter can analyze this URL target');
    expect(noDetectError.details).toEqual({ target: rawTarget, knownKinds: ['sample-file'] });
  });

  it('accepts a directory for an explicit directory-kind adapter without size or hash', async () => {
    const dirPath = path.join(workDir, 'frontend');
    mkdirSync(dirPath);
    const { adapter, captured } = makeDirAdapter();
    const registry = createRegistry({ adapters: [adapter] });
    const result = await runTool(
      { tool: 'dir_audit', target: dirPath, kind: 'frontend' },
      { registry, now: () => FIXED_TIME, version: '0.1.0' },
    );
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target).toEqual({ path: dirPath, kind: 'frontend', adapter: 'frontend' });
    expect('sizeBytes' in result.meta.target).toBe(false);
    expect('sha256' in result.meta.target).toBe(false);
    expect(captured.validation).toEqual({ path: dirPath, kind: 'frontend', raw: dirPath });
    expect(captured.context?.target).toEqual(result.meta.target);
    expect(result.findings[0]!.evidence[0]!.kind).toBe('location');
  });

  it('rejects a file target for a directory-kind with TARGET_REJECTED', async () => {
    const filePath = path.join(workDir, 'sample.bin');
    writeFileSync(filePath, 'hello');
    const { adapter, captured } = makeDirAdapter();
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'dir_audit', target: filePath, kind: 'frontend' },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.message).toBe(`Target "${filePath}" is not a directory`);
    expect(error.hint).toBe('Pass a directory path for this target kind.');
    expect(error.details).toEqual({ target: filePath, path: filePath, kind: 'frontend' });
    expect(captured.validation).toBeUndefined();
  });

  it('reports TARGET_NOT_FOUND for a missing directory target', async () => {
    const missing = path.join(workDir, 'missing-dir');
    const { adapter, captured } = makeDirAdapter();
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool(
        { tool: 'dir_audit', target: missing, kind: 'frontend' },
        { registry, now: () => FIXED_TIME },
      ),
    );
    expect(error.code).toBe('TARGET_NOT_FOUND');
    expect(error.message).toBe(`Target "${missing}" does not exist`);
    expect(error.hint).toBe('Check the path and try again.');
    expect(error.details).toEqual({ target: missing, path: missing });
    expect(captured.validation).toBeUndefined();
  });

  it('keeps Phase 1 behavior: a directory without an explicit kind is TARGET_NOT_A_FILE', async () => {
    const dirPath = path.join(workDir, 'some-dir');
    mkdirSync(dirPath);
    const { adapter, captured } = makeDirAdapter();
    const registry = createRegistry({ adapters: [adapter] });
    const error = await expectWardError(
      runTool({ tool: 'dir_audit', target: dirPath }, { registry, now: () => FIXED_TIME }),
    );
    expect(error.code).toBe('TARGET_NOT_A_FILE');
    expect(error.message).toBe(`Target "${dirPath}" is not a regular file`);
    expect(error.hint).toBe('Pass a path to a regular file.');
    expect(error.details).toEqual({ target: dirPath, path: dirPath });
    expect(captured.validation).toBeUndefined();
  });
});

describe('Phase 2 CLI rendering', () => {
  const url = 'https://example.com/';

  function ruleResult(): ToolRunResult {
    const target = { path: url, kind: 'website', adapter: 'website' };
    const meta = {
      target,
      tool: 'website_audit',
      adapter: 'website',
      timestamp: FIXED_TIME,
    };
    const observation: Finding = {
      id: 'website_audit:obs:http-root',
      findingType: 'observation',
      kind: 'http.response',
      title: 'HTTP response',
      data: { status: 200 },
      evidence: [{ kind: 'http', source: url, snippet: 'HTTP/1.1 200 OK' }],
      limitations: ['Root response only.'],
      meta,
    };
    const conclusion: Finding = {
      id: 'website_audit:rule:web.headers.missing-hsts',
      findingType: 'conclusion',
      kind: 'web.header.missing',
      title: 'HSTS header is missing',
      data: { header: 'strict-transport-security' },
      evidence: [{ kind: 'http', source: url, snippet: 'HTTP/1.1 200 OK' }],
      limitations: ['Checked only on the fetched HTTPS root response.'],
      confidence: 0.95,
      cwe: ['CWE-319'],
      tags: ['web', 'headers'],
      verification: { status: 'verified', method: 'GET headers inspected.' },
      references: ['website_audit:obs:http-root'],
      severity: 'medium',
      remediation: {
        summary: 'Send Strict-Transport-Security on every HTTPS response.',
        steps: ['Add the Strict-Transport-Security header.'],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
        ],
      },
      rule: { id: 'web.headers.missing-hsts', pack: 'website', version: '1.0.0' },
      meta,
    };
    return {
      schemaVersion: 1,
      meta: { ...meta, wardVersion: '0.1.0', durationMs: 12 },
      findings: [observation, conclusion],
      limitations: ['Static website limitation.'],
    };
  }

  it('renders URL targets without size/hash fields and prints rule metadata and remediation', () => {
    const result = ruleResult();
    expect(validateToolRunResult(result)).toEqual(result);
    const output = renderRunResult(result);
    expect(output).toContain(`Target: ${url} (kind: website)`);
    expect(output).not.toContain('unknown bytes');
    expect(output).toContain('severity: medium');
    expect(output).toContain('rule: web.headers.missing-hsts (pack website v1.0.0)');
    expect(output).toContain(
      'remediation: Send Strict-Transport-Security on every HTTPS response.',
    );
    expect(output).toContain('step: Add the Strict-Transport-Security header.');
    expect(output).toContain(
      'link: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
    );
  });

  it('keeps the exact Phase 1 target line when sizeBytes and sha256 are present', () => {
    const target = {
      path: '/tmp/example.bin',
      kind: 'generic-file',
      adapter: 'generic-strings',
      sizeBytes: 12,
      sha256: '0'.repeat(64),
    };
    const result: ToolRunResult = {
      schemaVersion: 1,
      meta: {
        target,
        tool: 'generic_strings_extract',
        adapter: 'generic-strings',
        timestamp: FIXED_TIME,
        wardVersion: '0.1.0',
        durationMs: 1,
      },
      findings: [],
      limitations: ['Static limitation.'],
    };
    const output = renderRunResult(result);
    expect(output).toContain(`Target: /tmp/example.bin (12 bytes, sha256: ${'0'.repeat(64)})`);
  });

  it('documents file, directory and URL targets in the run help text', () => {
    const usage = commandUsage('run');
    expect(usage).toContain('file, directory, or URL depending on kind');
    expect(usage).toContain('--target <target>');
  });
});
