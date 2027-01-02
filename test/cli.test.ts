import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  WARD_VERSION,
  canonicalJson,
  deserializeResult,
  serializeResult,
} from '../src/core/index.js';
import type {
  ErrorPayload,
  JsonValue,
  TargetCatalogEntry,
  ToolCatalogEntry,
  ToolRunResult,
} from '../src/core/index.js';
import { renderError, renderTools } from '../src/cli/render.js';

const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));

interface CliOutcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(...args: string[]): CliOutcome {
  const result = spawnSync(process.execPath, [distCli, ...args], { encoding: 'utf8' });
  if (result.error !== undefined) throw result.error;
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function expectSingleLineJson(text: string): JsonValue {
  expect(text.endsWith('\n')).toBe(true);
  expect(text.slice(0, -1)).not.toContain('\n');
  const parsed = JSON.parse(text) as JsonValue;
  expect(text).toBe(canonicalJson(parsed) + '\n');
  return parsed;
}

function parseErrorPayload(stderr: string): ErrorPayload {
  const parsed = expectSingleLineJson(stderr) as unknown as ErrorPayload;
  return parsed;
}

function expectNoStackTrace(stderr: string): void {
  expect(stderr).not.toMatch(/^\s+at\s/m);
  expect(stderr).not.toContain('node:internal');
}

describe('ward CLI', () => {
  let workDir: string;
  let samplePath: string;
  let emptyPath: string;
  let dirPath: string;

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-cli-'));
    samplePath = path.join(workDir, 'sample.bin');
    writeFileSync(
      samplePath,
      Buffer.from('alpha\u0000bravoado\u0000charlie\u0000delta\u0000elevenchars', 'ascii'),
    );
    emptyPath = path.join(workDir, 'nomatch.bin');
    writeFileSync(emptyPath, Buffer.from([0x00, 0x01, 0x02, 0x03, 0x7f, 0x80]));
    dirPath = path.join(workDir, 'subdir');
    mkdirSync(dirPath);
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  it('prints global help for --help, -h and help with exit 0', () => {
    for (const args of [['--help'], ['-h'], ['help']]) {
      const outcome = runCli(...args);
      expect(outcome.status).toBe(0);
      expect(outcome.stderr).toBe('');
      expect(outcome.stdout).toContain('Usage:');
      expect(outcome.stdout).toContain('targets');
      expect(outcome.stdout).toContain('tools');
      expect(outcome.stdout).toContain('run');
    }
  });

  it('prints the version for --version and -V with exit 0', () => {
    for (const args of [['--version'], ['-V']]) {
      const outcome = runCli(...args);
      expect(outcome.status).toBe(0);
      expect(outcome.stderr).toBe('');
      expect(outcome.stdout.trim()).toBe(WARD_VERSION);
    }
  });

  it('prints command help for <command> --help with exit 0', () => {
    const targets = runCli('targets', '--help');
    expect(targets.status).toBe(0);
    expect(targets.stderr).toBe('');
    expect(targets.stdout).toContain('Usage: ward targets');
    expect(targets.stdout).toContain('--json');

    const tools = runCli('tools', '--help');
    expect(tools.status).toBe(0);
    expect(tools.stderr).toBe('');
    expect(tools.stdout).toContain('Usage: ward tools');
    expect(tools.stdout).toContain('--json');

    const run = runCli('run', '--help');
    expect(run.status).toBe(0);
    expect(run.stderr).toBe('');
    expect(run.stdout).toContain('Usage: ward run');
    expect(run.stdout).toContain('--target');
    expect(run.stdout).toContain('required for some tools');
    expect(run.stdout).toContain('--args');
  });

  it('lists targets in human and canonical JSON form', () => {
    const human = runCli('targets');
    expect(human.status).toBe(0);
    expect(human.stderr).toBe('');
    expect(human.stdout).toContain('KIND');
    expect(human.stdout).toContain('ADAPTER');
    expect(human.stdout).toContain('generic-file');
    expect(human.stdout).toContain('generic-strings');
    expect(human.stdout).toContain('generic_strings_extract');

    const json = runCli('targets', '--json');
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    const parsed = expectSingleLineJson(json.stdout) as {
      targets: TargetCatalogEntry[];
    };
    expect(Array.isArray(parsed.targets)).toBe(true);
    const entry = parsed.targets.find((target) => target.kind.id === 'generic-file');
    expect(entry).toBeDefined();
    expect(entry?.adapterId).toBe('generic-strings');
    expect(entry?.tools).toContain('generic_strings_extract');
    expect(entry?.tools).toContain('generic_secret_scan');
    expect(entry?.tools).toEqual(['generic_secret_scan', 'generic_strings_extract']);
  });

  it('lists tools with selectors and canonical JSON output', () => {
    const all = runCli('tools');
    expect(all.status).toBe(0);
    expect(all.stderr).toBe('');
    for (const expected of [
      'generic_strings_extract',
      'generic_secret_scan',
      'adapter: generic-strings',
      'targets: generic-file',
      '--kind required for: server-config',
      '--kind required for: web-frontend, javascript-bundle',
      '--kind required for: electron-app, asar-archive',
      'Extract printable ASCII runs',
      'Scan any regular local file',
      'Returns:',
      'Arguments:',
      'minLength',
      'Limitations:',
      '- ',
    ]) {
      expect(all.stdout).toContain(expected);
    }
    expect(all.stdout).not.toContain('--kind required for: generic-file');
    expect(all.stdout).not.toContain('--kind required for: website');

    for (const selector of ['generic-file', 'generic-strings']) {
      const filtered = runCli('tools', selector);
      expect(filtered.status).toBe(0);
      expect(filtered.stderr).toBe('');
      expect(filtered.stdout).toContain('generic_strings_extract');
      expect(filtered.stdout).toContain('generic_secret_scan');
    }

    const unknown = runCli('tools', 'nope');
    expect(unknown.status).toBe(2);
    expect(unknown.stdout).toBe('');
    expect(unknown.stderr).toContain('INVALID_ARGUMENT');
    expect(unknown.stderr).toContain('hint:');

    const json = runCli('tools', '--json');
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    const parsed = expectSingleLineJson(json.stdout) as { tools: ToolCatalogEntry[] };
    expect(parsed.tools.map((entry) => entry.tool.name)).toEqual([
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'go_binary_audit',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]);
    const genericEntry = parsed.tools.find(
      (entry) => entry.tool.name === 'generic_strings_extract',
    );
    expect(genericEntry?.adapterId).toBe('generic-strings');
    expect(genericEntry?.targetKinds.map((kind) => kind.id)).toContain('generic-file');
    const genericSecretEntry = parsed.tools.find(
      (entry) => entry.tool.name === 'generic_secret_scan',
    );
    expect(genericSecretEntry?.adapterId).toBe('generic-strings');
    expect(genericSecretEntry?.targetKinds.map((kind) => kind.id)).toEqual(['generic-file']);

    const filteredJson = runCli('tools', 'generic-file', '--json');
    expect(filteredJson.status).toBe(0);
    expect(filteredJson.stderr).toBe('');
    const filteredParsed = expectSingleLineJson(filteredJson.stdout) as {
      tools: ToolCatalogEntry[];
    };
    expect(filteredParsed.tools).toHaveLength(2);
    expect(filteredParsed.tools.map((entry) => entry.tool.name)).toEqual([
      'generic_secret_scan',
      'generic_strings_extract',
    ]);
    expect(filteredParsed.tools[0]).toEqual(genericSecretEntry);
    expect(filteredParsed.tools[1]).toEqual(genericEntry);

    const unknownJson = runCli('tools', 'nope', '--json');
    expect(unknownJson.status).toBe(2);
    expect(unknownJson.stdout).toBe('');
    expect(parseErrorPayload(unknownJson.stderr).error.code).toBe('INVALID_ARGUMENT');
  });

  it('renders tools without input properties as Arguments: (none)', () => {
    const output = renderTools([
      {
        tool: {
          name: 'no_args_tool',
          description: 'A tool without arguments.',
          returns: 'Nothing.',
          readOnly: true,
          limitations: ['Limited.'],
          inputSchema: { type: 'object', properties: {} },
        },
        adapterId: 'test-adapter',
        adapterName: 'Test Adapter',
        targetKinds: [{ id: 'test-kind', label: 'Test', description: 'Test kind' }],
        externalTools: [],
      },
    ]);
    expect(output).toContain('    Arguments: (none)');
    expect(output).toContain('no_args_tool  (adapter: test-adapter; targets: test-kind)');
    expect(output).toContain('    - Limited.');
  });

  it('describes oneOf/anyOf union argument types instead of any', () => {
    const genericTools = runCli('tools', 'generic-file');
    expect(genericTools.status).toBe(0);
    expect(genericTools.stdout).toContain('rules  string | string[]');
    expect(genericTools.stdout).not.toContain('rules  any');

    const output = renderTools([
      {
        tool: {
          name: 'union_tool',
          description: 'A tool with union arguments.',
          returns: 'Nothing.',
          readOnly: true,
          limitations: ['Limited.'],
          inputSchema: {
            type: 'object',
            properties: {
              filter: {
                anyOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
                description: 'Filter values.',
              },
            },
          },
        },
        adapterId: 'test-adapter',
        adapterName: 'Test Adapter',
        targetKinds: [{ id: 'test-kind', label: 'Test', description: 'Test kind' }],
        externalTools: [],
      },
    ]);
    expect(output).toContain('filter  string | string[]');
    expect(output).not.toContain('filter  any');
  });

  it('runs a tool with --json and deserializes the canonical result', () => {
    const outcome = runCli('run', 'generic_strings_extract', '--target', samplePath, '--json');
    expect(outcome.status).toBe(0);
    expect(outcome.stderr).toBe('');
    expect(outcome.stdout.endsWith('\n')).toBe(true);
    expect(outcome.stdout.slice(0, -1)).not.toContain('\n');
    const result: ToolRunResult = deserializeResult(outcome.stdout);
    expect(serializeResult(result) + '\n').toBe(outcome.stdout);

    expect(result.meta.tool).toBe('generic_strings_extract');
    expect(result.meta.adapter).toBe('generic-strings');
    expect(result.meta.target.kind).toBe('generic-file');
    expect(result.meta.target.path).toBe(samplePath);
    expect(result.data?.['minLength']).toBe(4);
    expect(result.data?.['truncated']).toBe(false);
    expect(result.findings.length).toBe(5);
    for (const finding of result.findings) {
      const evidence = finding.evidence[0];
      expect(evidence).toBeDefined();
      expect(typeof evidence?.offset).toBe('number');
      expect(typeof evidence?.length).toBe('number');
      expect(typeof evidence?.snippet).toBe('string');
      expect(evidence?.source).toBe(samplePath);
    }
  });

  it('honours --args and applies defaults when --args is omitted', () => {
    const defaultRun = runCli('run', 'generic_strings_extract', '--target', samplePath, '--json');
    expect(defaultRun.status).toBe(0);
    const defaultResult = deserializeResult(defaultRun.stdout);
    expect(defaultResult.data?.['minLength']).toBe(4);
    expect(defaultResult.findings.length).toBe(5);

    const customRun = runCli(
      'run',
      'generic_strings_extract',
      '--target',
      samplePath,
      '--args',
      '{"minLength":6,"maxResults":2}',
      '--json',
    );
    expect(customRun.status).toBe(0);
    expect(customRun.stderr).toBe('');
    const customResult = deserializeResult(customRun.stdout);
    expect(customResult.data?.['minLength']).toBe(6);
    expect(customResult.data?.['returned']).toBe(2);
    expect(customResult.data?.['truncated']).toBe(true);
    expect(customResult.findings).toHaveLength(2);
    for (const finding of customResult.findings) {
      const data = finding.data as { value: string };
      expect(data.value.length).toBeGreaterThanOrEqual(6);
    }
  });

  it('renders human-readable run output from the ToolRunResult', () => {
    const outcome = runCli('run', 'generic_strings_extract', '--target', samplePath);
    expect(outcome.status).toBe(0);
    expect(outcome.stderr).toBe('');
    expect(outcome.stdout).toContain('Tool: generic_strings_extract');
    expect(outcome.stdout).toContain('adapter: generic-strings');
    expect(outcome.stdout).toContain('target kind: generic-file');
    expect(outcome.stdout).toContain(`Target: ${samplePath}`);
    expect(outcome.stdout).toContain('sha256:');
    expect(outcome.stdout).toContain('Findings (5):');
    expect(outcome.stdout).toContain('generic_strings_extract:1');
    expect(outcome.stdout).toContain('offset=0x0 (0)');
    expect(outcome.stdout).toContain('snippet="alpha"');
    expect(outcome.stdout).toContain('Limitations:');
    expect(outcome.stdout).toContain('Data:');
  });

  it('requires --kind for explicit-kind tools before target validation on files and directories', () => {
    const nginxPath = path.join(workDir, 'nginx.conf');
    writeFileSync(nginxPath, 'server {\n  listen 80;\n  autoindex on;\n}\n');

    for (const target of [nginxPath, samplePath, dirPath]) {
      const human = runCli('run', 'server_config_audit', '--target', target);
      expect(human.status).toBe(2);
      expect(human.stdout).toBe('');
      expect(human.stderr).toContain('INVALID_ARGUMENT');
      expect(human.stderr).toContain('--kind server-config');
      expectNoStackTrace(human.stderr);

      const json = runCli('run', 'server_config_audit', '--target', target, '--json');
      expect(json.status).toBe(2);
      expect(json.stdout).toBe('');
      const payload = parseErrorPayload(json.stderr);
      expect(payload.error.code).toBe('INVALID_ARGUMENT');
      expect(payload.error.details).toMatchObject({
        field: 'kind',
        tool: 'server_config_audit',
        allowedKinds: ['server-config'],
      });
      expect(payload.error.hint).toContain('--kind server-config');
      expect(payload.error.hint).toContain('file or directory');
    }

    const frontendFile = runCli('run', 'frontend_audit', '--target', samplePath, '--json');
    expect(frontendFile.status).toBe(2);
    const frontendFilePayload = parseErrorPayload(frontendFile.stderr);
    expect(frontendFilePayload.error.details).toMatchObject({
      field: 'kind',
      tool: 'frontend_audit',
      allowedKinds: ['web-frontend', 'javascript-bundle'],
    });
    expect(frontendFilePayload.error.hint).toContain('--kind');

    const frontendDir = runCli('run', 'frontend_audit', '--target', dirPath, '--json');
    expect(frontendDir.status).toBe(2);
    expect(parseErrorPayload(frontendDir.stderr).error.code).toBe('INVALID_ARGUMENT');

    // Explicit but wrong kind still resolves the wrong adapter and reports TOOL_NOT_FOUND.
    const wrongKind = runCli(
      'run',
      'server_config_audit',
      '--target',
      nginxPath,
      '--kind',
      'generic-file',
      '--json',
    );
    expect(wrongKind.status).toBe(4);
    expect(parseErrorPayload(wrongKind.stderr).error.code).toBe('TOOL_NOT_FOUND');

    // Unknown --kind remains TARGET_UNSUPPORTED, and plain file-only tools keep TARGET_NOT_A_FILE.
    const unknownKind = runCli(
      'run',
      'server_config_audit',
      '--target',
      nginxPath,
      '--kind',
      'nope',
      '--json',
    );
    expect(unknownKind.status).toBe(3);
    expect(parseErrorPayload(unknownKind.stderr).error.code).toBe('TARGET_UNSUPPORTED');

    const genericDir = runCli('run', 'generic_strings_extract', '--target', dirPath, '--json');
    expect(genericDir.status).toBe(3);
    expect(parseErrorPayload(genericDir.stderr).error.code).toBe('TARGET_NOT_A_FILE');
  });

  it('renders argument validation issue paths and messages in human mode', () => {
    const human = runCli(
      'run',
      'generic_strings_extract',
      '--target',
      samplePath,
      '--args',
      '{"bogus":1}',
    );
    expect(human.status).toBe(2);
    expect(human.stdout).toBe('');
    expect(human.stderr).toContain('INVALID_ARGUMENT');
    expect(human.stderr).toContain('details.issues:');
    expect(human.stderr).toContain('bogus');
    expect(human.stderr).toContain('additional properties');
    expectNoStackTrace(human.stderr);

    const json = runCli(
      'run',
      'generic_strings_extract',
      '--target',
      samplePath,
      '--args',
      '{"bogus":1}',
      '--json',
    );
    expect(json.status).toBe(2);
    const payload = parseErrorPayload(json.stderr);
    expect(payload.error.code).toBe('INVALID_ARGUMENT');
    const details = payload.error.details as {
      tool?: string;
      issues?: Array<{ path?: string; message?: string }>;
    };
    expect(details.tool).toBe('generic_strings_extract');
    expect(JSON.stringify(details.issues)).toContain('bogus');

    const rendered = renderError({
      error: {
        code: 'INVALID_ARGUMENT',
        message: 'Invalid arguments for tool "x"',
        hint: 'Fix arguments.',
        details: {
          tool: 'x',
          issues: Array.from({ length: 25 }, (_, index) => ({
            path: `/field${String(index)}`,
            message: '/field0: API_TOKEN=SuperSecret12345 ' + 'x'.repeat(400),
          })),
        },
      },
    });
    expect(rendered).toContain('details.issues:');
    expect(rendered).toContain('and 5 more issue(s)');
    expect(rendered).not.toContain('SuperSecret12345');
    expect(rendered.split('\n').every((line) => line.length <= 300)).toBe(true);
  });

  it('renders per-finding limitations in human-readable results', () => {
    const nginxPath = path.join(workDir, 'nginx.conf');
    writeFileSync(nginxPath, 'server {\n  listen 80;\n  autoindex on;\n}\n');
    const outcome = runCli(
      'run',
      'server_config_audit',
      '--target',
      nginxPath,
      '--kind',
      'server-config',
      '--args',
      '{"rules":"none"}',
    );
    expect(outcome.status).toBe(0);
    expect(outcome.stderr).toBe('');
    expect(outcome.stdout).toContain('Findings (');
    expect(outcome.stdout).toContain('limitation: Local read-only offline static analysis only');

    const json = runCli(
      'run',
      'server_config_audit',
      '--target',
      nginxPath,
      '--kind',
      'server-config',
      '--args',
      '{"rules":"none"}',
      '--json',
    );
    const result = deserializeResult(json.stdout);
    expect(result.findings[0]?.limitations.length).toBeGreaterThan(0);
  });

  it('masks raw secrets in generic_strings_extract JSON and human output', () => {
    const rawSecret = 'sk_live_' + 'CliSyntheticSecretKey123456';
    const secretPath = path.join(workDir, 'secret-sample.bin');
    writeFileSync(
      secretPath,
      Buffer.from(`plain\u0000${rawSecret}\u0000API_TOKEN=HumanCliSecret12345`, 'latin1'),
    );

    const json = runCli('run', 'generic_strings_extract', '--target', secretPath, '--json');
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    expect(json.stdout).not.toContain(rawSecret);
    expect(json.stdout).not.toContain('CliSyntheticSecretKey123456');
    expect(json.stdout).not.toContain('HumanCliSecret12345');
    expect(json.stdout).toContain('sk_l\u202656');
    const result = deserializeResult(json.stdout);
    expect(result.findings[0]?.data).toEqual({
      value: 'plain',
      offset: 0,
      length: 5,
      encoding: 'ascii',
    });
    expect(result.findings[1]?.data).toEqual({
      value: 'sk_l\u202656',
      offset: 6,
      length: rawSecret.length,
      encoding: 'ascii',
      redacted: true,
      secretPatternIds: ['stripe-live-key'],
    });
    expect(result.findings[1]?.evidence[0]?.snippet).toBe('sk_l\u202656');
    expect(result.findings[1]?.title).toContain('sk_l\u202656');
    expect(result.findings[2]?.data).toMatchObject({
      value: 'API_TOKEN=Huma\u202645',
      redacted: true,
      secretPatternIds: ['generic-assignment'],
    });

    const human = runCli('run', 'generic_strings_extract', '--target', secretPath);
    expect(human.status).toBe(0);
    expect(human.stderr).toBe('');
    expect(human.stdout).not.toContain(rawSecret);
    expect(human.stdout).not.toContain('CliSyntheticSecretKey123456');
    expect(human.stdout).not.toContain('HumanCliSecret12345');
    expect(human.stdout).toContain('sk_l\u202656');
    expect(human.stdout).toContain('API_TOKEN=Huma\u202645');
  });

  it('rejects invalid --args values with INVALID_ARGUMENT and exit 2', () => {
    const cases = ['{"minLength":0}', 'not json', '[1]'];
    for (const value of cases) {
      const human = runCli(
        'run',
        'generic_strings_extract',
        '--target',
        samplePath,
        '--args',
        value,
      );
      expect(human.status).toBe(2);
      expect(human.stdout).toBe('');
      expect(human.stderr).toContain('INVALID_ARGUMENT');
      expect(human.stderr).toContain('hint:');
      expectNoStackTrace(human.stderr);

      const json = runCli(
        'run',
        'generic_strings_extract',
        '--target',
        samplePath,
        '--args',
        value,
        '--json',
      );
      expect(json.status).toBe(2);
      expect(json.stdout).toBe('');
      const payload = parseErrorPayload(json.stderr);
      expect(payload.error.code).toBe('INVALID_ARGUMENT');
      expect(payload.error.hint).toBeDefined();
    }
  });

  it('maps missing file, directory, unknown tool and unknown kind to the right exit codes', () => {
    const missing = path.join(workDir, 'missing.bin');
    const missingRun = runCli('run', 'generic_strings_extract', '--target', missing);
    expect(missingRun.status).toBe(3);
    expect(missingRun.stdout).toBe('');
    expect(missingRun.stderr).toContain('TARGET_NOT_FOUND');
    expect(missingRun.stderr).toContain('hint:');

    const missingJson = runCli('run', 'generic_strings_extract', '--target', missing, '--json');
    expect(missingJson.status).toBe(3);
    expect(missingJson.stdout).toBe('');
    const missingPayload = parseErrorPayload(missingJson.stderr);
    expect(missingPayload.error.code).toBe('TARGET_NOT_FOUND');
    expect(missingPayload.error.hint).toBeDefined();

    const dirRun = runCli('run', 'generic_strings_extract', '--target', dirPath);
    expect(dirRun.status).toBe(3);
    expect(dirRun.stdout).toBe('');
    expect(dirRun.stderr).toContain('TARGET_NOT_A_FILE');

    const dirJson = runCli('run', 'generic_strings_extract', '--target', dirPath, '--json');
    expect(dirJson.status).toBe(3);
    expect(dirJson.stdout).toBe('');
    expect(parseErrorPayload(dirJson.stderr).error.code).toBe('TARGET_NOT_A_FILE');

    const unknownTool = runCli('run', 'nope_tool', '--target', samplePath);
    expect(unknownTool.status).toBe(4);
    expect(unknownTool.stdout).toBe('');
    expect(unknownTool.stderr).toContain('TOOL_NOT_FOUND');
    expect(unknownTool.stderr).toContain('generic_strings_extract');

    const unknownToolJson = runCli('run', 'nope_tool', '--target', samplePath, '--json');
    expect(unknownToolJson.status).toBe(4);
    expect(unknownToolJson.stdout).toBe('');
    const unknownToolPayload = parseErrorPayload(unknownToolJson.stderr);
    expect(unknownToolPayload.error.code).toBe('TOOL_NOT_FOUND');
    expect(unknownToolPayload.error.hint).toContain('generic_strings_extract');

    const unknownKind = runCli(
      'run',
      'generic_strings_extract',
      '--target',
      samplePath,
      '--kind',
      'nope',
    );
    expect(unknownKind.status).toBe(3);
    expect(unknownKind.stdout).toBe('');
    expect(unknownKind.stderr).toContain('TARGET_UNSUPPORTED');

    const unknownKindJson = runCli(
      'run',
      'generic_strings_extract',
      '--target',
      samplePath,
      '--kind',
      'nope',
      '--json',
    );
    expect(unknownKindJson.status).toBe(3);
    expect(unknownKindJson.stdout).toBe('');
    expect(parseErrorPayload(unknownKindJson.stderr).error.code).toBe('TARGET_UNSUPPORTED');
  });

  it('reports usage errors as INVALID_ARGUMENT without stack traces', () => {
    const cases: string[][] = [
      ['run', '--target', samplePath],
      ['run', 'generic_strings_extract'],
      ['run', 'generic_strings_extract', '--target'],
      ['frobnicate'],
      ['--bogus'],
      ['run', 'generic_strings_extract', '--target', samplePath, '--bogus'],
      ['targets', 'extra'],
      ['tools', 'generic-file', 'extra'],
    ];
    for (const args of cases) {
      const outcome = runCli(...args);
      expect(outcome.status).toBe(2);
      expect(outcome.stdout).toBe('');
      expect(outcome.stderr).toContain('INVALID_ARGUMENT');
      expect(outcome.stderr).toContain('hint:');
      expectNoStackTrace(outcome.stderr);
    }

    const json = runCli(
      'run',
      'generic_strings_extract',
      '--target',
      samplePath,
      '--bogus',
      '--json',
    );
    expect(json.status).toBe(2);
    expect(json.stdout).toBe('');
    const payload = parseErrorPayload(json.stderr);
    expect(payload.error.code).toBe('INVALID_ARGUMENT');
  });

  it('returns a valid empty result when no strings match', () => {
    const human = runCli('run', 'generic_strings_extract', '--target', emptyPath);
    expect(human.status).toBe(0);
    expect(human.stderr).toBe('');
    expect(human.stdout).toContain('Findings: none');
    expect(human.stdout).toContain('Limitations:');

    const json = runCli('run', 'generic_strings_extract', '--target', emptyPath, '--json');
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    const result = deserializeResult(json.stdout);
    expect(result.findings).toEqual([]);
    expect(serializeResult(result) + '\n').toBe(json.stdout);
    expect(result.limitations.length).toBeGreaterThan(0);
  });
});
