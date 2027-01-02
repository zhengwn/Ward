import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import Ajv2020 from 'ajv/dist/2020.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  GO_BINARY_KIND,
  GO_BINARY_PACK_ID,
  GO_BINARY_PACK_VERSION,
  GO_BINARY_TOOL,
} from '../src/adapters/go-binary/index.js';
import { checkSchemaCompiles } from '../src/core/args.js';
import type { JsonObject, JsonValue, ToolRunResult } from '../src/core/index.js';
import {
  WARD_VERSION,
  canonicalJson,
  deserializeResult,
  listTargets,
  listTools,
  runTool,
  serializeResult,
  validateToolRunResult,
} from '../src/index.js';
import {
  ALL_FIXTURE_RAW_SECRETS,
  FIXTURE_TOOLCHAIN,
  buildElfFixture,
  cleanupGoBinaryTempDir,
  createGoBinaryTempDir,
  writeGoBinaryFixture,
} from './go-binary-fixtures.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));
const distMcp = fileURLToPath(new URL('../dist/mcp/server.js', import.meta.url));
const SCHEMA = JSON.parse(
  readFileSync(new URL('../schema/ward-result.schema.json', import.meta.url), 'utf8'),
) as object;
const ajv = new Ajv2020({ allErrors: true, strict: true });
const validateSchema = ajv.compile(SCHEMA);
const tempDirs: string[] = [];

function tempDir(): string {
  const dir = createGoBinaryTempDir();
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) cleanupGoBinaryTempDir(dir);
  }
});

interface CliOutcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(args: string[]): CliOutcome {
  const result = spawnSync(process.execPath, [distCli, ...args], {
    encoding: 'utf8',
    timeout: 30000,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function isRecord(value: unknown): value is Record<string, JsonValue> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireRecord(value: unknown, label: string): Record<string, JsonValue> {
  if (!isRecord(value)) throw new Error('Expected object for ' + label);
  return value;
}

function expectSchemaValid(value: unknown): void {
  const ok = validateSchema(value);
  if (!ok) {
    throw new Error('Schema rejected value: ' + JSON.stringify(validateSchema.errors));
  }
  expect(ok).toBe(true);
}

function expectValidResult(result: ToolRunResult): void {
  expect(validateToolRunResult(result)).toEqual(result);
  const serialized = serializeResult(result);
  const parsed = JSON.parse(serialized) as unknown;
  expectSchemaValid(parsed);
  expect(parsed).toEqual(result);
  expect(deserializeResult(serialized)).toEqual(result);
  expect(serializeResult(result)).toBe(serialized);
  expect(result.schemaVersion).toBe(1);
  expect(result.meta.tool).toBe(GO_BINARY_TOOL);
  expect(result.meta.adapter).toBe(GO_BINARY_KIND);
  expect(result.meta.target.kind).toBe(GO_BINARY_KIND);
  for (const finding of result.findings) {
    expect(finding.meta).toEqual({
      target: result.meta.target,
      tool: result.meta.tool,
      adapter: result.meta.adapter,
      timestamp: result.meta.timestamp,
    });
  }
}

function expectNoRawSecrets(value: string): void {
  for (const raw of ALL_FIXTURE_RAW_SECRETS) {
    expect(value, 'raw secret leaked: ' + raw).not.toContain(raw);
  }
}

function singleLineJson(text: string): unknown {
  const trimmed = text.trim();
  expect(trimmed.includes('\n')).toBe(false);
  return JSON.parse(trimmed) as unknown;
}

describe('go-binary acceptance: CLI and catalog', () => {
  it('lists 9 tools and 8 target kinds including go-binary and go_binary_audit', () => {
    const toolsJson = runCli(['tools', '--json']);
    expect(toolsJson.status).toBe(0);
    expect(toolsJson.stderr).toBe('');
    const tools = requireRecord(singleLineJson(toolsJson.stdout), 'tools');
    const entries = tools['tools'] as JsonValue[];
    expect(Array.isArray(entries)).toBe(true);
    expect(entries).toHaveLength(9);
    const names = (entries as Array<Record<string, JsonValue>>).map(
      (entry) => requireRecord(entry['tool'], 'tool')['name'],
    );
    expect(names).toEqual([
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
    const goEntry = (entries as Array<Record<string, JsonValue>>).find(
      (entry) => requireRecord(entry['tool'], 'tool')['name'] === GO_BINARY_TOOL,
    );
    if (goEntry === undefined) throw new Error('Missing go_binary_audit tool');
    expect(goEntry['adapterId']).toBe(GO_BINARY_KIND);
    expect(goEntry['externalTools']).toEqual([]);
    const kindEntries = goEntry['targetKinds'] as JsonValue[];
    expect(Array.isArray(kindEntries)).toBe(true);
    expect((kindEntries as Array<Record<string, JsonValue>>).map((kind) => kind['id'])).toEqual([
      GO_BINARY_KIND,
    ]);
    const descriptor = requireRecord(goEntry['tool'], 'tool');
    const schema = requireRecord(descriptor['inputSchema'], 'inputSchema');
    expect(checkSchemaCompiles(schema as JsonObject)).toBeNull();
    expect(schema['additionalProperties']).toBe(false);
    expect(Object.keys(requireRecord(schema['properties'], 'properties')).sort()).toEqual([
      'maxModules',
      'rules',
    ]);

    const filtered = runCli(['tools', GO_BINARY_KIND, '--json']);
    expect(filtered.status).toBe(0);
    expect(filtered.stderr).toBe('');
    const filteredTools = requireRecord(singleLineJson(filtered.stdout), 'filtered tools');
    expect(filteredTools['tools']).toHaveLength(1);

    const targetsJson = runCli(['targets', '--json']);
    expect(targetsJson.status).toBe(0);
    expect(targetsJson.stderr).toBe('');
    const targets = requireRecord(singleLineJson(targetsJson.stdout), 'targets');
    const targetEntries = targets['targets'] as JsonValue[];
    expect(Array.isArray(targetEntries)).toBe(true);
    expect(targetEntries).toHaveLength(8);
    const goTarget = (targetEntries as Array<Record<string, JsonValue>>).find(
      (entry) => requireRecord(entry['kind'], 'kind')['id'] === GO_BINARY_KIND,
    );
    if (goTarget === undefined) throw new Error('Missing go-binary target');
    expect(requireRecord(goTarget['kind'], 'kind')['requiresExplicitKind']).toBe(true);
    expect(goTarget['tools']).toEqual([GO_BINARY_TOOL]);
    expect(listTargets()).toHaveLength(8);
    expect(listTools()).toHaveLength(9);

    const humanTargets = runCli(['targets']);
    expect(humanTargets.status).toBe(0);
    expect(humanTargets.stdout).toContain(GO_BINARY_KIND);
    expect(humanTargets.stdout).toContain(GO_BINARY_TOOL);
  });

  it('runs go_binary_audit via CLI JSON and human output without leaking raw secrets', () => {
    const dir = tempDir();
    const filePath = writeGoBinaryFixture(dir, 'ward-demo', buildElfFixture().buffer);

    const json = runCli([
      'run',
      GO_BINARY_TOOL,
      '--target',
      filePath,
      '--kind',
      GO_BINARY_KIND,
      '--json',
    ]);
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    expectNoRawSecrets(json.stdout);
    const parsed = deserializeResult(json.stdout.trim());
    expectValidResult(parsed);
    expect(parsed.meta.timestamp).toBeTruthy();
    const data = requireRecord(parsed.data, 'result.data');
    expect(data).toMatchObject({
      targetKind: GO_BINARY_KIND,
      container: 'elf',
      toolchain: FIXTURE_TOOLCHAIN,
      rulesEvaluated: 147,
      rulesMatched: 1,
      maxModules: 1000,
    });
    expect(parsed.findings.filter((finding) => finding.findingType === 'observation')).toHaveLength(
      22,
    );
    expect(parsed.findings.filter((finding) => finding.findingType === 'conclusion')).toHaveLength(
      1,
    );

    const human = runCli(['run', GO_BINARY_TOOL, '--target', filePath, '--kind', GO_BINARY_KIND]);
    expect(human.status).toBe(0);
    expect(human.stderr).toBe('');
    expectNoRawSecrets(human.stdout);
    for (const needle of [
      'Tool: go_binary_audit',
      'adapter: go-binary',
      'target kind: go-binary',
      'go_binary_audit:obs:buildinfo',
      'go_binary_audit:obs:setting-1',
      'go_binary_audit:obs:module-7',
      'go_binary_audit:rule:go-binary.replace.local-path',
      'rule: go-binary.replace.local-path',
      'severity: medium',
    ]) {
      expect(human.stdout).toContain(needle);
    }

    const rulesNone = runCli([
      'run',
      GO_BINARY_TOOL,
      '--target',
      filePath,
      '--kind',
      GO_BINARY_KIND,
      '--args',
      '{"rules":"none"}',
      '--json',
    ]);
    expect(rulesNone.status).toBe(0);
    expect(rulesNone.stderr).toBe('');
    const noneResult = deserializeResult(rulesNone.stdout.trim());
    expectValidResult(noneResult);
    expect(requireRecord(noneResult.data, 'data')).toMatchObject({
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(noneResult.findings.every((finding) => finding.findingType === 'observation')).toBe(
      true,
    );
  });

  it('returns actionable CLI errors for missing kind, unknown rules and rejected targets', () => {
    const dir = tempDir();
    const filePath = writeGoBinaryFixture(dir, 'ward-demo', buildElfFixture().buffer);

    const missingKind = runCli(['run', GO_BINARY_TOOL, '--target', filePath, '--json']);
    expect(missingKind.status).toBe(2);
    expect(missingKind.stdout).toBe('');
    const missingPayload = JSON.parse(missingKind.stderr) as {
      error: { code: string; message: string; hint?: string; details?: JsonObject };
    };
    expect(missingPayload.error.code).toBe('INVALID_ARGUMENT');
    expect(missingPayload.error.hint).toContain(GO_BINARY_KIND);

    const unknownRules = runCli([
      'run',
      GO_BINARY_TOOL,
      '--target',
      filePath,
      '--kind',
      GO_BINARY_KIND,
      '--args',
      '{"rules":"go-binary.unknown"}',
      '--json',
    ]);
    expect(unknownRules.status).toBe(2);
    expect(unknownRules.stdout).toBe('');
    const rulesPayload = JSON.parse(unknownRules.stderr) as {
      error: { code: string; hint?: string; details?: JsonObject };
    };
    expect(rulesPayload.error.code).toBe('INVALID_ARGUMENT');
    expect(rulesPayload.error.hint).toContain(GO_BINARY_PACK_ID);
    expect(rulesPayload.error.details?.['availablePacks']).toContain(GO_BINARY_PACK_ID);

    const rawSecret = 'AKIAFAKEFIXTURE12345';
    const badPath = writeGoBinaryFixture(dir, 'token=' + rawSecret + '.txt', Buffer.from('plain'));
    const rejectedJson = runCli([
      'run',
      GO_BINARY_TOOL,
      '--target',
      badPath,
      '--kind',
      GO_BINARY_KIND,
      '--json',
    ]);
    expect(rejectedJson.status).toBe(3);
    expect(rejectedJson.stdout).toBe('');
    expect(rejectedJson.stderr).not.toContain(rawSecret);
    const payload = JSON.parse(rejectedJson.stderr) as {
      error: { code: string; hint?: string; details?: JsonObject };
    };
    expect(payload.error.code).toBe('TARGET_REJECTED');
    expect(payload.error.hint).toBeTruthy();
    expect(JSON.stringify(payload.error.details)).not.toContain(rawSecret);

    const rejectedHuman = runCli([
      'run',
      GO_BINARY_TOOL,
      '--target',
      badPath,
      '--kind',
      GO_BINARY_KIND,
    ]);
    expect(rejectedHuman.status).toBe(3);
    expect(rejectedHuman.stdout).toBe('');
    expect(rejectedHuman.stderr).toContain('TARGET_REJECTED');
    expect(rejectedHuman.stderr).not.toContain(rawSecret);
  });
});

describe('go-binary acceptance: library schema and round-trip', () => {
  it('serializes and validates the same result through runTool and deserializeResult', async () => {
    const dir = tempDir();
    const filePath = writeGoBinaryFixture(dir, 'ward-demo', buildElfFixture().buffer);
    const result = await runTool(
      { tool: GO_BINARY_TOOL, target: filePath, kind: GO_BINARY_KIND },
      { now: () => FIXED_NOW, version: WARD_VERSION },
    );
    expectValidResult(result);
    expect(result.meta.timestamp).toBe(FIXED_NOW);
    expect(result.meta.wardVersion).toBe(WARD_VERSION);
    expect(canonicalJson(result as unknown as JsonValue)).toBe(serializeResult(result));
    const conclusion = result.findings.find((finding) => finding.findingType === 'conclusion');
    expect(conclusion?.rule).toEqual({
      id: 'go-binary.replace.local-path',
      pack: GO_BINARY_PACK_ID,
      version: GO_BINARY_PACK_VERSION,
    });
    expect(conclusion?.cwe).toEqual(['CWE-1357']);
    expect(conclusion?.severity).toBe('medium');
    expect(conclusion?.confidence).toBe(0.65);
    expect(conclusion?.verification?.status).toBe('unverified');
  });
});

describe('go-binary acceptance: MCP stdio end to end', () => {
  let client: Client;

  beforeAll(async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    client = new Client({ name: 'ward-go-binary-acceptance-test', version: '0.0.0' });
    await client.connect(transport);
  });

  afterAll(async () => {
    await client?.close();
  });

  function textContent(result: CallToolResult): string {
    const block = result.content[0];
    if (block === undefined || block.type !== 'text') {
      throw new Error('Expected text CallToolResult content');
    }
    return block.text;
  }

  it('lists all 9 tools, marks go_binary_audit closed-world and requires kind', async () => {
    const listed = await client.listTools();
    const names = listed.tools.map((tool) => tool.name);
    expect(names).toHaveLength(9);
    expect(names).toContain(GO_BINARY_TOOL);
    const tool = listed.tools.find((entry) => entry.name === GO_BINARY_TOOL);
    if (tool === undefined) throw new Error('Missing go_binary_audit MCP tool');
    expect(tool.annotations).toMatchObject({
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
    expect(tool.inputSchema.additionalProperties).toBe(false);
    expect((tool.inputSchema.required ?? []) as string[]).toEqual(['target', 'kind']);
    const properties = tool.inputSchema.properties as Record<string, JsonObject>;
    expect(properties).toHaveProperty('target');
    expect(properties).toHaveProperty('kind');
    expect(properties).toHaveProperty('rules');
    expect(properties).toHaveProperty('maxModules');
  });

  it('calls go_binary_audit and returns schema-valid structured results without raw secrets', async () => {
    const dir = tempDir();
    const filePath = writeGoBinaryFixture(dir, 'ward-demo', buildElfFixture().buffer);
    const call = await client.callTool({
      name: GO_BINARY_TOOL,
      arguments: { target: filePath, kind: GO_BINARY_KIND },
    });
    expect(call.isError).not.toBe(true);
    const text = textContent(call);
    expectNoRawSecrets(text);
    expectNoRawSecrets(JSON.stringify(call.structuredContent));
    const result = deserializeResult(text);
    expect(serializeResult(result)).toBe(text);
    expect(call.structuredContent).toEqual(result);
    expectValidResult(result);
    expect(requireRecord(result.data, 'data')).toMatchObject({
      targetKind: GO_BINARY_KIND,
      rulesEvaluated: 147,
      rulesMatched: 1,
    });

    const noneCall = await client.callTool({
      name: GO_BINARY_TOOL,
      arguments: { target: filePath, kind: GO_BINARY_KIND, rules: 'none' },
    });
    expect(noneCall.isError).not.toBe(true);
    const noneResult = deserializeResult(textContent(noneCall));
    expectValidResult(noneResult);
    expect(noneResult.findings.every((finding) => finding.findingType === 'observation')).toBe(
      true,
    );
  });

  it('returns canonical error payloads for missing/wrong kind and rejected targets', async () => {
    const dir = tempDir();
    const filePath = writeGoBinaryFixture(dir, 'ward-demo', buildElfFixture().buffer);
    const missingKind = await client.callTool({
      name: GO_BINARY_TOOL,
      arguments: { target: filePath },
    });
    expect(missingKind.isError).toBe(true);
    const missingText = textContent(missingKind);
    const missingPayload = JSON.parse(missingText) as {
      error: { code: string; hint?: string; details?: JsonObject };
    };
    expect(missingPayload.error.code).toBe('INVALID_ARGUMENT');
    expect(missingPayload.error.hint).toContain(GO_BINARY_KIND);
    expect(missingText).toBe(canonicalJson(missingPayload as unknown as JsonValue));

    const wrongKind = await client.callTool({
      name: GO_BINARY_TOOL,
      arguments: { target: filePath, kind: 'website' },
    });
    expect(wrongKind.isError).toBe(true);
    const wrongPayload = JSON.parse(textContent(wrongKind)) as { error: { code: string } };
    expect(wrongPayload.error.code).toBe('INVALID_ARGUMENT');

    const rawSecret = 'AKIAFAKEFIXTURE12345';
    const badPath = writeGoBinaryFixture(
      dir,
      'token=' + rawSecret + '.txt',
      Buffer.from('not a go binary'),
    );
    const rejected = await client.callTool({
      name: GO_BINARY_TOOL,
      arguments: { target: badPath, kind: GO_BINARY_KIND },
    });
    expect(rejected.isError).toBe(true);
    const rejectedText = textContent(rejected);
    expect(rejectedText).not.toContain(rawSecret);
    const rejectedPayload = JSON.parse(rejectedText) as {
      error: { code: string; hint?: string; details?: JsonObject };
    };
    expect(rejectedPayload.error.code).toBe('TARGET_REJECTED');
    expect(rejectedPayload.error.hint).toBeTruthy();
    expect(JSON.stringify(rejectedPayload.error.details)).not.toContain(rawSecret);
  });
});
