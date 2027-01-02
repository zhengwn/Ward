import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { genericStringsAdapter } from '../src/adapters/index.js';
import {
  canonicalJson,
  createRegistry,
  deserializeResult,
  listTools,
  serializeResult,
} from '../src/core/index.js';
import type { ErrorPayload, JsonValue, ToolRunResult } from '../src/core/index.js';
import { createWardMcpServer } from '../src/mcp/server.js';
import { BUILTIN_RULE_COUNT } from './fixtures/builtin-rules.js';

const TOOL = 'generic_strings_extract';
const distMcp = fileURLToPath(new URL('../dist/mcp/server.js', import.meta.url));

const S1 = 'ALPHA_STRING';
const S2 = 'xy';
const S3 = 'BETA_MAGIC_ONE';
const S4 = 'GAMMA_MAGIC_TWO';
const S5 = 'DELTA';

const asciiBuffer = Buffer.concat([
  Buffer.from([0x00, 0x01, 0x02]),
  Buffer.from(S1),
  Buffer.from([0x0a]),
  Buffer.from(S2),
  Buffer.from([0x00]),
  Buffer.from(S3),
  Buffer.from([0x0a]),
  Buffer.from(S4),
  Buffer.from([0xff]),
  Buffer.from(S5),
]);

function offsetIn(buffer: Buffer, text: string): number {
  const offset = buffer.indexOf(Buffer.from(text));
  if (offset < 0) throw new Error(`Test fixture does not contain "${text}"`);
  return offset;
}

interface StringFindingData {
  value: string;
  offset: number;
  length: number;
  encoding: string;
}

function textContent(result: CallToolResult): string {
  const block = result.content[0];
  if (block === undefined || block.type !== 'text') {
    throw new Error('Expected the first CallToolResult content block to be text');
  }
  return block.text;
}

function parseErrorPayload(result: CallToolResult): ErrorPayload {
  return JSON.parse(textContent(result)) as ErrorPayload;
}

function stringFindings(result: ToolRunResult): StringFindingData[] {
  return result.findings.map((finding) => finding.data as unknown as StringFindingData);
}

it('uses the supplied registry for both the kind schema and the call requirement', async () => {
  const registry = createRegistry({
    adapters: [
      {
        ...genericStringsAdapter,
        targetKinds: [
          {
            id: 'example',
            label: 'Example',
            description: 'Example file',
            requiresExplicitKind: true,
          },
        ],
      },
    ],
  });
  const server = createWardMcpServer({ registry });
  const client = new Client({ name: 'ward-custom-registry', version: '0.0.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  try {
    await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
    const tool = (await client.listTools()).tools.find((entry) => entry.name === TOOL);
    expect(tool?.inputSchema.required).toContain('kind');
    expect(tool?.inputSchema.properties?.['kind']).toMatchObject({ enum: ['example'] });
    const result = await client.callTool({ name: TOOL, arguments: { target: 'unused' } });
    expect(parseErrorPayload(result).error).toMatchObject({
      code: 'INVALID_ARGUMENT',
      details: { field: 'kind', allowedKinds: ['example'] },
    });
  } finally {
    await client.close();
    await server.close();
  }
});

describe('ward MCP stdio server', () => {
  let workDir = '';
  let asciiFile = '';
  let utf16File = '';
  let client: Client;

  beforeAll(async () => {
    workDir = await mkdtemp(path.join(tmpdir(), 'ward-mcp-'));
    asciiFile = path.join(workDir, 'sample.bin');
    utf16File = path.join(workDir, 'wide.bin');
    await writeFile(asciiFile, asciiBuffer);
    await writeFile(utf16File, Buffer.from('UTF16_MARKER', 'utf16le'));

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distMcp],
      stderr: 'pipe',
    });
    client = new Client({ name: 'ward-test', version: '0.0.0' });
    await client.connect(transport);
  });

  afterAll(async () => {
    try {
      await client?.close();
    } finally {
      if (workDir !== '') await rm(workDir, { recursive: true, force: true });
    }
  });

  it('lists tools mirroring the core catalog with target/kind injected', async () => {
    const listed = await client.listTools();
    const catalog = listTools();
    expect(listed.tools.map((tool) => tool.name)).toEqual(catalog.map((entry) => entry.tool.name));
    expect(listed.tools.map((tool) => tool.name)).toContain(TOOL);

    const entry = catalog.find((candidate) => candidate.tool.name === TOOL);
    if (entry === undefined) throw new Error('generic_strings_extract missing from core catalog');
    const descriptor = entry.tool;
    const mcpTool = listed.tools.find((tool) => tool.name === TOOL);
    if (mcpTool === undefined)
      throw new Error('generic_strings_extract missing from MCP tool list');

    expect(mcpTool.description.length).toBeLessThan(2500);
    expect(mcpTool.description).toContain(descriptor.description.slice(0, 60));
    expect(mcpTool.description).not.toContain(descriptor.returns);
    expect(mcpTool.description).toContain('Returns: ');
    expect(mcpTool.description).toContain(
      `Limitations (showing 2 of ${descriptor.limitations.length};`,
    );
    expect(mcpTool.description).toContain('skills/ward/SKILL.md');
    expect(mcpTool.description).toContain('Target arguments:');

    const schema = mcpTool.inputSchema;
    expect(schema.type).toBe('object');
    expect(schema.required).toEqual([
      'target',
      ...((descriptor.inputSchema['required'] as string[] | undefined) ?? []),
    ]);
    expect(schema.required).toContain('target');
    expect(schema.additionalProperties).toBe(false);

    const exposedProperties = (schema.properties ?? {}) as Record<string, unknown>;
    const descriptorProperties = descriptor.inputSchema['properties'] as Record<string, unknown>;
    for (const [key, value] of Object.entries(descriptorProperties)) {
      expect(exposedProperties[key]).toEqual(value);
    }
    for (const key of ['minLength', 'encoding', 'offset', 'limit', 'maxResults', 'pattern']) {
      expect(exposedProperties).toHaveProperty(key);
    }
    const targetProperty = exposedProperties['target'] as { type?: string; description?: string };
    expect(targetProperty.type).toBe('string');
    expect(typeof targetProperty.description).toBe('string');
    const kindProperty = exposedProperties['kind'] as { type?: string; description?: string };
    expect(kindProperty.type).toBe('string');
    expect(typeof kindProperty.description).toBe('string');

    expect(mcpTool.annotations?.readOnlyHint).toBe(true);
    expect(mcpTool.annotations?.destructiveHint).toBe(false);
    expect(mcpTool.annotations?.idempotentHint).toBe(true);
    expect(mcpTool.annotations?.openWorldHint).toBe(false);

    const totalDescriptionChars = listed.tools.reduce(
      (total, tool) => total + (tool.description?.length ?? 0),
      0,
    );
    expect(totalDescriptionChars).toBeLessThan(16000);
    for (const tool of listed.tools) {
      expect(tool.description?.length ?? 0, tool.name).toBeLessThan(2500);
      expect(tool.description ?? '', tool.name).toContain('skills/ward/SKILL.md');
    }

    for (const networkToolName of ['website_audit', 'website_tls_audit']) {
      const networkTool = listed.tools.find((tool) => tool.name === networkToolName);
      if (networkTool === undefined)
        throw new Error(`${networkToolName} missing from MCP tool list`);
      expect(networkTool.annotations?.readOnlyHint).toBe(true);
      expect(networkTool.annotations?.destructiveHint).toBe(false);
      expect(networkTool.annotations?.idempotentHint).toBe(true);
      expect(networkTool.annotations?.openWorldHint).toBe(true);
    }
  });

  it('preserves auto-detection for generic files and websites, including required scope', async () => {
    const listed = await client.listTools();
    for (const name of [TOOL, 'generic_secret_scan', 'website_audit', 'website_tls_audit']) {
      const tool = listed.tools.find((entry) => entry.name === name);
      const website = name.startsWith('website_');
      expect(tool?.inputSchema.required).toEqual(website ? ['target', 'scope'] : ['target']);
      expect(tool?.inputSchema.properties?.['kind']).toMatchObject({
        enum: [website ? 'website' : 'generic-file'],
        description: expect.stringContaining('optional'),
      });
    }
  });

  it.each([
    { name: 'frontend_audit', kinds: ['web-frontend', 'javascript-bundle'] },
    { name: 'frontend_secret_scan', kinds: ['web-frontend', 'javascript-bundle'] },
    { name: 'electron_audit', kinds: ['electron-app', 'asar-archive'] },
    { name: 'server_config_audit', kinds: ['server-config'] },
  ])(
    'declares and enforces explicit kind for $name before reading the target',
    async ({ name, kinds }) => {
      const tool = (await client.listTools()).tools.find((entry) => entry.name === name);
      expect(tool?.inputSchema.required).toEqual(['target', 'kind']);
      expect(tool?.inputSchema.properties?.['kind']).toMatchObject({
        type: 'string',
        enum: kinds,
        description: expect.stringContaining('required'),
      });
      expect(tool?.description).toContain('"kind" is required');
      expect(tool?.description).not.toContain('"kind" (optional)');
      for (const kind of [undefined, '', 'generic-file', 'unknown', 7]) {
        const result = await client.callTool({
          name,
          arguments: { target: path.join(workDir, 'does-not-exist'), kind },
        });
        expect(result.isError).toBe(true);
        const { error } = parseErrorPayload(result);
        expect(error).toMatchObject({
          code: 'INVALID_ARGUMENT',
          details: { field: 'kind', tool: name, allowedKinds: kinds },
        });
        for (const allowed of kinds) expect(error.hint).toContain(allowed);
        expect(error.hint).not.toContain('omit');
      }
    },
  );

  it('extracts strings with byte-offset evidence and canonical shared output', async () => {
    const result = await client.callTool({
      name: TOOL,
      arguments: { target: asciiFile, minLength: 4 },
    });
    expect(result.isError).not.toBe(true);
    expect(result.content[0]?.type).toBe('text');

    const text = textContent(result);
    const parsed = deserializeResult(text);
    expect(serializeResult(parsed)).toBe(text);
    expect(result.structuredContent).toEqual(parsed);

    const findings = stringFindings(parsed);
    expect(findings.map((finding) => finding.value)).toEqual([S1, S3, S4, S5]);
    expect(findings.map((finding) => finding.offset)).toEqual([
      offsetIn(asciiBuffer, S1),
      offsetIn(asciiBuffer, S3),
      offsetIn(asciiBuffer, S4),
      offsetIn(asciiBuffer, S5),
    ]);
    expect(findings.map((finding) => finding.length)).toEqual([
      S1.length,
      S3.length,
      S4.length,
      S5.length,
    ]);
    expect(findings.every((finding) => finding.encoding === 'ascii')).toBe(true);

    expect(parsed.meta.tool).toBe(TOOL);
    expect(parsed.meta.adapter).toBe('generic-strings');
    expect(parsed.meta.target.path).toBe(path.resolve(asciiFile));
    expect(parsed.findings[0]?.evidence[0]?.offset).toBe(offsetIn(asciiBuffer, S1));
    expect(parsed.findings[0]?.findingType).toBe('observation');
    for (const finding of parsed.findings) {
      expect(finding.evidence.length).toBeGreaterThan(0);
      expect(finding.limitations.length).toBeGreaterThan(0);
    }
  });

  it('applies schema defaults when only target is passed', async () => {
    const result = await client.callTool({ name: TOOL, arguments: { target: asciiFile } });
    expect(result.isError).not.toBe(true);
    const parsed = deserializeResult(textContent(result));
    expect(stringFindings(parsed).map((finding) => finding.value)).toEqual([S1, S3, S4, S5]);
    expect(parsed.data?.['encoding']).toBe('ascii');
    expect(parsed.data?.['minLength']).toBe(4);
    expect(parsed.data?.['returned']).toBe(4);
    expect(parsed.data?.['truncated']).toBe(false);
  });

  it('supports pattern, maxResults and utf16le arguments', async () => {
    const filtered = await client.callTool({
      name: TOOL,
      arguments: { target: asciiFile, pattern: 'MAGIC', encoding: 'ascii', maxResults: 1 },
    });
    expect(filtered.isError).not.toBe(true);
    const parsedFiltered = deserializeResult(textContent(filtered));
    const findings = stringFindings(parsedFiltered);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      value: S3,
      offset: offsetIn(asciiBuffer, S3),
      encoding: 'ascii',
    });
    expect(parsedFiltered.data?.['returned']).toBe(1);
    expect(parsedFiltered.data?.['truncated']).toBe(true);

    const wide = await client.callTool({
      name: TOOL,
      arguments: { target: utf16File, encoding: 'utf16le', minLength: 4 },
    });
    expect(wide.isError).not.toBe(true);
    const parsedWide = deserializeResult(textContent(wide));
    expect(stringFindings(parsedWide)).toEqual([
      { value: 'UTF16_MARKER', offset: 0, length: 24, encoding: 'utf16le' },
    ]);
    expect(parsedWide.data?.['encoding']).toBe('utf16le');
  });

  it('returns INVALID_ARGUMENT with issue details for bad tool arguments', async () => {
    const result = await client.callTool({
      name: TOOL,
      arguments: { target: asciiFile, minLength: 0 },
    });
    expect(result.isError).toBe(true);
    const text = textContent(result);
    const payload = parseErrorPayload(result);
    expect(text).toBe(canonicalJson(payload as unknown as JsonValue));
    expect(payload.error.code).toBe('INVALID_ARGUMENT');
    expect(payload.error.hint).toBeTruthy();
    const details = payload.error.details as
      { tool?: string; issues?: Array<{ path?: string; message?: string }> } | undefined;
    expect(details?.tool).toBe(TOOL);
    const issues = details?.issues ?? [];
    expect(issues.length).toBeGreaterThan(0);
    expect(issues.some((issue) => `${issue.path} ${issue.message}`.includes('minLength'))).toBe(
      true,
    );
    expect(text).not.toContain('    at ');

    const extra = await client.callTool({
      name: TOOL,
      arguments: { target: asciiFile, bogusOption: true },
    });
    expect(extra.isError).toBe(true);
    const extraPayload = parseErrorPayload(extra);
    expect(extraPayload.error.code).toBe('INVALID_ARGUMENT');
    expect(JSON.stringify(extraPayload.error.details)).toContain('bogusOption');
  });

  it('reports target resolution failures as structured tool errors', async () => {
    const missing = await client.callTool({
      name: TOOL,
      arguments: { target: path.join(workDir, 'missing-file.bin') },
    });
    expect(missing.isError).toBe(true);
    const missingPayload = parseErrorPayload(missing);
    expect(missingPayload.error.code).toBe('TARGET_NOT_FOUND');
    expect(missingPayload.error.hint).toBeTruthy();

    const directory = await client.callTool({ name: TOOL, arguments: { target: workDir } });
    expect(directory.isError).toBe(true);
    expect(parseErrorPayload(directory).error.code).toBe('TARGET_NOT_A_FILE');

    const badKind = await client.callTool({
      name: TOOL,
      arguments: { target: asciiFile, kind: 'nope' },
    });
    expect(badKind.isError).toBe(true);
    const kindPayload = parseErrorPayload(badKind);
    expect(kindPayload.error.code).toBe('TARGET_UNSUPPORTED');
    expect(kindPayload.error.hint).toBeTruthy();
    expect(JSON.stringify(kindPayload.error.details)).toContain('generic-file');

    const nonStringKind = await client.callTool({
      name: TOOL,
      arguments: { target: asciiFile, kind: 7 },
    });
    expect(nonStringKind.isError).toBe(true);
    expect(parseErrorPayload(nonStringKind).error.code).toBe('INVALID_ARGUMENT');
  });

  it('requires a target argument and handles non-object arguments gracefully', async () => {
    for (const args of [{}, { minLength: 4 }]) {
      const result = await client.callTool({ name: TOOL, arguments: args });
      expect(result.isError).toBe(true);
      const payload = parseErrorPayload(result);
      expect(payload.error.code).toBe('INVALID_ARGUMENT');
      expect(payload.error.message.toLowerCase()).toContain('target');
    }

    const missingTargetOnly = await client.callTool({ name: TOOL, arguments: {} });
    const emptyTarget = await client.callTool({ name: TOOL, arguments: { target: '   ' } });
    expect(missingTargetOnly.isError).toBe(true);
    expect(emptyTarget.isError).toBe(true);
    expect(parseErrorPayload(emptyTarget).error.code).toBe('INVALID_ARGUMENT');

    // Non-object arguments (null): either our handler or the SDK's request
    // validation rejects it, but the connection must stay healthy.
    let rejectedAsToolError = false;
    try {
      const result = await client.callTool({
        name: TOOL,
        arguments: null as unknown as Record<string, unknown>,
      });
      expect(result.isError).toBe(true);
      expect(parseErrorPayload(result).error.code).toBe('INVALID_ARGUMENT');
      rejectedAsToolError = true;
    } catch (error) {
      expect(error).toBeInstanceOf(Error);
      // The SDK rejects non-record arguments before the handler with a JSON-RPC error.
      expect(String(error)).toMatch(
        /Invalid tools\/call request|expected record|InvalidParams|-3260[23]/i,
      );
    }
    expect(typeof rejectedAsToolError).toBe('boolean');

    const listed = await client.listTools();
    expect(listed.tools.length).toBeGreaterThan(0);
  });

  it('masks secrets in generic_strings_extract MCP output without leaking raw values', async () => {
    const rawSecret = 'sk_live_' + 'McpSyntheticSecretKey123456';
    const secretFile = path.join(workDir, 'mcp-secret.bin');
    await writeFile(secretFile, Buffer.from(`hello\u0000${rawSecret}\u0000plain`, 'latin1'));

    const result = await client.callTool({ name: TOOL, arguments: { target: secretFile } });
    expect(result.isError).not.toBe(true);
    const text = textContent(result);
    const parsed = deserializeResult(text);
    expect(serializeResult(parsed)).toBe(text);
    expect(result.structuredContent).toEqual(parsed);
    const structured = JSON.stringify(result.structuredContent);
    for (const output of [text, structured]) {
      expect(output).not.toContain(rawSecret);
      expect(output).not.toContain('McpSyntheticSecretKey123456');
      expect(output).toContain('sk_l\u202656');
    }
    expect(parsed.findings.map((finding) => finding.data)).toEqual([
      { value: 'hello', offset: 0, length: 5, encoding: 'ascii' },
      {
        value: 'sk_l\u202656',
        offset: 6,
        length: rawSecret.length,
        encoding: 'ascii',
        redacted: true,
        secretPatternIds: ['stripe-live-key'],
      },
      {
        value: 'plain',
        offset: 6 + rawSecret.length + 1,
        length: 5,
        encoding: 'ascii',
      },
    ]);
  });

  it('scans secrets through generic_secret_scan with masked canonical shared output', async () => {
    const awsKey = 'AKIAZ7Q2W8N4R6T1Y3UP';
    const genericValue = 'FAKEVALUE_1234567890';
    const secretFile = path.join(workDir, 'secrets.txt');
    await writeFile(secretFile, `aws = "${awsKey}"\napi_key: "${genericValue}"\n`);

    const listed = await client.listTools();
    const secretTool = listed.tools.find((tool) => tool.name === 'generic_secret_scan');
    expect(secretTool).toBeDefined();
    expect(secretTool?.annotations?.readOnlyHint).toBe(true);
    expect(secretTool?.annotations?.destructiveHint).toBe(false);
    expect(secretTool?.annotations?.openWorldHint).toBe(false);

    const result = await client.callTool({
      name: 'generic_secret_scan',
      arguments: { target: secretFile },
    });
    expect(result.isError).not.toBe(true);
    const text = textContent(result);
    const parsed = deserializeResult(text);
    expect(serializeResult(parsed)).toBe(text);
    expect(result.structuredContent).toEqual(parsed);
    expect(parsed.meta.tool).toBe('generic_secret_scan');
    expect(parsed.meta.adapter).toBe('generic-strings');
    expect(parsed.findings).toHaveLength(4);
    expect(parsed.findings.filter((finding) => finding.findingType === 'observation')).toHaveLength(
      2,
    );
    expect(parsed.findings.filter((finding) => finding.findingType === 'conclusion')).toHaveLength(
      2,
    );
    expect(parsed.findings[0]?.meta.tool).toBe('generic_secret_scan');
    expect(parsed.data?.['truncated']).toBe(false);
    expect(parsed.data?.['binary']).toBe(false);
    expect(parsed.data?.['rulesMatched']).toBe(2);
    expect(parsed.data?.['rulesEvaluated']).toBe(BUILTIN_RULE_COUNT);
    expect(text).not.toContain(awsKey);
    expect(text).not.toContain(genericValue);
    expect(text).toContain('AKIA\u2026UP');
    expect(text).toContain('FAKE\u202690');

    const observationOnly = await client.callTool({
      name: 'generic_secret_scan',
      arguments: { target: secretFile, rules: 'none' },
    });
    expect(observationOnly.isError).not.toBe(true);
    const parsedObservationOnly = deserializeResult(textContent(observationOnly));
    expect(parsedObservationOnly.findings).toHaveLength(2);
    expect(
      parsedObservationOnly.findings.every((finding) => finding.findingType === 'observation'),
    ).toBe(true);
    expect(parsedObservationOnly.data).toMatchObject({
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(textContent(observationOnly)).not.toContain(awsKey);
    expect(textContent(observationOnly)).not.toContain(genericValue);

    const unknownRules = await client.callTool({
      name: 'generic_secret_scan',
      arguments: { target: secretFile, rules: 'no-such-rule' },
    });
    expect(unknownRules.isError).toBe(true);
    const unknownPayload = parseErrorPayload(unknownRules);
    expect(unknownPayload.error.code).toBe('INVALID_ARGUMENT');
    expect(unknownPayload.error.hint).toContain('generic-secrets');
    expect(unknownPayload.error.hint.length).toBeLessThan(400);
    expect(unknownPayload.error.hint).not.toContain('generic-secrets.private-key');
    expect(unknownPayload.error.hint).toContain('details.availableRules');
    expect(unknownPayload.error.details?.['availablePacks']).toContain('generic-secrets');
    expect(unknownPayload.error.details?.['availableRules']).toContain(
      'generic-secrets.private-key',
    );
  });

  it('returns TOOL_NOT_FOUND for unknown tool names without breaking the connection', async () => {
    const result = await client.callTool({ name: 'nope', arguments: { target: asciiFile } });
    expect(result.isError).toBe(true);
    const payload = parseErrorPayload(result);
    expect(payload.error.code).toBe('TOOL_NOT_FOUND');
    expect(payload.error.hint).toBeTruthy();

    const listed = await client.listTools();
    expect(listed.tools.map((tool) => tool.name)).toContain(TOOL);
  });

  it('starts when the entry point is a symlink (Node realpaths the main module)', async () => {
    const linkDir = await mkdtemp(path.join(tmpdir(), 'ward-mcp-link-'));
    const linkPath = path.join(linkDir, 'ward-mcp-link.js');
    let linkedClient: Client | undefined;
    try {
      try {
        await symlink(distMcp, linkPath, 'file');
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === 'EPERM' || code === 'ENOSYS') return;
        throw error;
      }
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [linkPath],
        stderr: 'pipe',
      });
      linkedClient = new Client({ name: 'ward-symlink-test', version: '0.0.0' });
      await linkedClient.connect(transport);
      const listed = await linkedClient.listTools();
      expect(listed.tools.map((tool) => tool.name)).toContain(TOOL);
    } finally {
      try {
        await linkedClient?.close();
      } finally {
        await rm(linkDir, { recursive: true, force: true });
      }
    }
  });

  it('handles sequential calls on the same connection', async () => {
    const first = await client.callTool({
      name: TOOL,
      arguments: { target: asciiFile, minLength: 4 },
    });
    const second = await client.callTool({
      name: TOOL,
      arguments: { target: asciiFile, minLength: 12 },
    });
    expect(first.isError).not.toBe(true);
    expect(second.isError).not.toBe(true);
    const firstValues = stringFindings(deserializeResult(textContent(first))).map((f) => f.value);
    const secondValues = stringFindings(deserializeResult(textContent(second))).map((f) => f.value);
    expect(firstValues).toEqual([S1, S3, S4, S5]);
    expect(secondValues).toEqual([S1, S3, S4]);
    expect(secondValues.every((value) => value.length >= 12)).toBe(true);

    const listed = await client.listTools();
    expect(listed.tools.map((tool) => tool.name)).toContain(TOOL);
  });

  it('exposes agent guidance: every limitation verbatim and target argument docs', async () => {
    const catalog = listTools();
    const entry = catalog.find((candidate) => candidate.tool.name === TOOL);
    if (entry === undefined) throw new Error('generic_strings_extract missing from core catalog');
    const listed = await client.listTools();
    const mcpTool = listed.tools.find((tool) => tool.name === TOOL);
    if (mcpTool === undefined)
      throw new Error('generic_strings_extract missing from MCP tool list');
    const description = mcpTool.description ?? '';

    expect(description).toContain('Returns:');
    expect(description).toContain(`Limitations (showing 2 of ${entry.tool.limitations.length};`);
    expect(description).toContain('- ' + entry.tool.limitations[0]!);
    expect(description).not.toContain(entry.tool.returns);
    expect(description).toContain('skills/ward/SKILL.md');
    expect(description).toContain('"target"');
    expect(description).toContain('"kind"');
    const properties = (mcpTool.inputSchema.properties ?? {}) as Record<
      string,
      { description?: string }
    >;
    expect(properties['target']).toBeDefined();
    expect(properties['kind']?.description).toContain('generic-file');
  });
});
