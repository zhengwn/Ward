import { realpathSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import type { CallToolRequest, CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import { getDefaultRegistry } from '../adapters/index.js';
import {
  WARD_VERSION,
  WardError,
  canonicalJson,
  createToolRunner,
  listTools,
  serializeResult,
  toErrorPayload,
} from '../core/index.js';
import type {
  AdapterRegistry,
  JsonObject,
  JsonValue,
  TargetKind,
  ToolCatalogEntry,
  ToolRunResult,
} from '../core/index.js';

/** Options accepted by createWardMcpServer. */
export interface WardMcpServerOptions {
  /** Registry to expose; defaults to the built-in registry. */
  registry?: AdapterRegistry;
}

/** Text advertised to MCP clients describing Ward's purpose and workflow. */
export const WARD_MCP_INSTRUCTIONS = [
  'Ward is an evidence-first security analysis toolkit for authorized security research, teaching, interoperability work, CTF challenges and debugging software you own.',
  'Use Ward only on systems and files you are authorized to analyze; never use it to bypass DRM, license checks, anti-cheat or to gain unauthorized access.',
  'Every Ward tool analyzes one target (a file, directory or URL depending on the target kind) and returns a Ward ToolRunResult as canonical single-line JSON (also provided as structuredContent) containing meta (target, tool, adapter, timestamp), findings with evidence and limitations, run-level limitations and optional data.',
  'Standard workflow (see the Ward skill, skills/ward/SKILL.md): confirm scope and authorization, identify the target kind, select the right tool, collect evidence, cross-verify findings, keep observations separate from conclusions, cite finding id + evidence for every conclusion, and report limitations.',
  'Each tool requires a "target" path or URL. Relative paths resolve from the server working directory. Check the tool inputSchema for required arguments and allowed "kind" values. Omit "kind" only when the tool supports auto-detection.',
  'Tool failures are returned as isError results whose text is a canonical JSON error payload with code, message, hint and details so you can correct the call.',
].join('\n');

const TARGET_ARG_DESCRIPTION =
  'Path to the target file or directory to analyze (absolute, or relative to the ward server process working directory), or the URL for URL target kinds.';

interface KindArgument {
  ids: string[];
  required: boolean;
  description: string;
}

/** Use the same catalog metadata for tools/list and tools/call. */
function kindArgument(kinds: TargetKind[]): KindArgument {
  const required = kinds.every((kind) => kind.requiresExplicitKind === true);
  const choices = kinds.map(({ id, source = 'file', requiresExplicitKind }) => {
    const target = source === 'path' ? 'file or directory' : source;
    const explicit = !required && requiresExplicitKind ? ', explicit only' : '';
    return `"${id}" (${target}${explicit})`;
  });
  const guidance = required
    ? '"kind" is required.'
    : '"kind" is optional when the target can be auto-detected.';
  return {
    ids: kinds.map((kind) => kind.id),
    required,
    description: `${guidance} Set "kind" to ${choices.join(' or ')}.`,
  };
}

/**
 * Tools whose adapter makes outbound network requests against external hosts
 * (open world). Local file/directory tools remain closed world.
 */
const OPEN_WORLD_TOOL_NAMES: ReadonlySet<string> = new Set(['website_audit', 'website_tls_audit']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isJsonObject(value: unknown): value is JsonObject {
  return isRecord(value);
}

function schemaError(toolName: string, message: string, hint: string): WardError {
  return new WardError({
    code: 'INTERNAL_ERROR',
    message: `Tool "${toolName}" cannot be exposed over MCP: ${message}`,
    hint,
    details: { tool: toolName },
  });
}

/**
 * Deep-clone a tool inputSchema and inject the MCP target wrapper properties
 * ("target" and "kind"). Those names are reserved for the wrapper; an adapter
 * schema that declares them is a contract violation and is rejected loudly.
 */
function buildMcpInputSchema(entry: ToolCatalogEntry, kind: KindArgument): JsonObject {
  const { tool } = entry;
  const schema = structuredClone(tool.inputSchema);
  if (schema['type'] !== 'object') {
    throw schemaError(
      tool.name,
      'its inputSchema must declare type "object"',
      `Fix adapter "${entry.adapterId}" so the tool inputSchema is a JSON object schema.`,
    );
  }
  const rawProperties: unknown = schema['properties'];
  if (rawProperties !== undefined && !isJsonObject(rawProperties)) {
    throw schemaError(
      tool.name,
      'its inputSchema "properties" must be an object',
      `Fix adapter "${entry.adapterId}" so the tool inputSchema properties is a JSON object.`,
    );
  }
  const properties: JsonObject = rawProperties === undefined ? {} : rawProperties;
  for (const reserved of ['target', 'kind']) {
    if (Object.prototype.hasOwnProperty.call(properties, reserved)) {
      throw schemaError(
        tool.name,
        `its inputSchema declares the reserved property "${reserved}"`,
        `Rename the "${reserved}" property in adapter "${entry.adapterId}": "target" and "kind" are reserved for the MCP/CLI target wrapper.`,
      );
    }
  }
  schema['properties'] = {
    target: { type: 'string', description: TARGET_ARG_DESCRIPTION },
    kind: { type: 'string', enum: kind.ids, description: kind.description },
    ...properties,
  };

  const rawRequired: unknown = schema['required'];
  const required: JsonValue[] = kind.required ? ['target', 'kind'] : ['target'];
  if (rawRequired !== undefined) {
    if (!Array.isArray(rawRequired)) {
      throw schemaError(
        tool.name,
        'its inputSchema "required" must be an array of property names',
        `Fix adapter "${entry.adapterId}" so the tool inputSchema required is an array of strings.`,
      );
    }
    for (const item of rawRequired) {
      if (typeof item !== 'string') {
        throw schemaError(
          tool.name,
          'its inputSchema "required" must contain only property names',
          `Fix adapter "${entry.adapterId}" so the tool inputSchema required is an array of strings.`,
        );
      }
      required.push(item);
    }
  }
  schema['required'] = required;
  return schema;
}

const MCP_PURPOSE_LIMIT = 420;
const MCP_RETURNS_LIMIT = 220;
const MCP_LIMITATION_LIMIT = 180;
const MCP_SHOWN_LIMITATIONS = 2;
const MCP_TRUNCATION_SUFFIX = '...';

function compactMcpText(text: string, maxChars: number): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (normalized.length <= maxChars) return normalized;
  const budget = Math.max(1, maxChars - MCP_TRUNCATION_SUFFIX.length);
  let slice = normalized.slice(0, budget);
  const sentenceEnd = slice.lastIndexOf('. ');
  if (sentenceEnd >= Math.floor(budget / 2)) {
    slice = slice.slice(0, sentenceEnd + 1);
  } else {
    const lastSpace = slice.lastIndexOf(' ');
    if (lastSpace > 0) slice = slice.slice(0, lastSpace);
  }
  return slice.trimEnd().replace(/\.+$/, '') + MCP_TRUNCATION_SUFFIX;
}

/**
 * MCP tools/list descriptions stay compact so tool discovery fits in an agent
 * context budget. The full descriptor text remains available through the CLI
 * catalog (`ward tools`) and `skills/ward/`; the schema is unchanged.
 */
function buildMcpDescription(entry: ToolCatalogEntry, kind: KindArgument): string {
  const { tool } = entry;
  const purpose = compactMcpText(tool.description, MCP_PURPOSE_LIMIT);
  const returns = compactMcpText(tool.returns, MCP_RETURNS_LIMIT);
  const shown = tool.limitations.slice(0, MCP_SHOWN_LIMITATIONS);
  const remaining = tool.limitations.length - shown.length;
  const limitationLines = [
    `Limitations (showing ${String(shown.length)} of ${String(tool.limitations.length)}; full list and returns via CLI "ward tools" or skills/ward/SKILL.md):`,
    ...shown.map((limitation) => `- ${compactMcpText(limitation, MCP_LIMITATION_LIMIT)}`),
    ...(remaining > 0 ? [`- (+${String(remaining)} more documented limitation(s))`] : []),
  ];
  return [
    purpose,
    '',
    `Returns: ${returns}`,
    '',
    ...limitationLines,
    '',
    `Target arguments: "target" (required). ${TARGET_ARG_DESCRIPTION} ${kind.description}`,
  ].join('\n');
}

function toMcpTool(entry: ToolCatalogEntry): Tool {
  const kind = kindArgument(entry.targetKinds);
  const schema = buildMcpInputSchema(entry, kind);
  return {
    name: entry.tool.name,
    description: buildMcpDescription(entry, kind),
    // The SDK types inputSchema as a Zod object; Ward ships a plain JSON Schema.
    inputSchema: schema as unknown as Tool['inputSchema'],
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: OPEN_WORLD_TOOL_NAMES.has(entry.tool.name),
    },
  };
}

function invalidArgument(message: string, hint: string, details: JsonObject): WardError {
  return new WardError({ code: 'INVALID_ARGUMENT', message, hint, details });
}

interface ExtractedCall {
  name: string;
  target: string;
  kind?: string;
  toolArgs: JsonObject;
}

function extractCall(params: CallToolRequest['params'], registry: AdapterRegistry): ExtractedCall {
  const rawArguments: unknown = params.arguments;
  let argumentsRecord: Record<string, unknown>;
  if (rawArguments === undefined) {
    argumentsRecord = {};
  } else if (!isRecord(rawArguments)) {
    throw invalidArgument(
      'Tool arguments must be a JSON object',
      'Pass tool arguments as an object, for example {"target":"./sample.bin","minLength":4}.',
      { field: 'arguments' },
    );
  } else {
    argumentsRecord = rawArguments;
  }

  const target = argumentsRecord['target'];
  if (typeof target !== 'string' || target.trim().length === 0) {
    throw invalidArgument(
      'Missing required "target" argument: provide the path or URL of the target to analyze',
      'Pass arguments as {"target":"<path or URL>", ...tool arguments}; "target" must be a non-empty string.',
      { field: 'target', tool: params.name },
    );
  }

  const kind = argumentsRecord['kind'];
  const tool = registry.findTool(params.name);
  const spec = tool && kindArgument(tool.targetKinds);
  if (
    (kind !== undefined && typeof kind !== 'string') ||
    (spec?.required && (kind === undefined || !spec.ids.includes(kind)))
  ) {
    throw invalidArgument(
      kind === undefined
        ? `Missing required "kind" argument for tool "${params.name}"`
        : `Invalid "kind" argument for tool "${params.name}"`,
      spec?.description ?? 'Pass a string target kind from the tool inputSchema.',
      { field: 'kind', tool: params.name, ...(spec && { allowedKinds: spec.ids }) },
    );
  }

  const entries: Array<[string, JsonValue]> = [];
  for (const [key, value] of Object.entries(argumentsRecord)) {
    if (key === 'target' || key === 'kind') continue;
    entries.push([key, value as JsonValue]);
  }
  const toolArgs = Object.fromEntries(entries) as JsonObject;

  return {
    name: params.name,
    target,
    ...(kind === undefined ? {} : { kind }),
    toolArgs,
  };
}

function successResult(result: ToolRunResult): CallToolResult {
  return {
    content: [{ type: 'text', text: serializeResult(result) }],
    structuredContent: result as unknown as Record<string, unknown>,
  };
}

function errorResult(error: unknown): CallToolResult {
  const payload = toErrorPayload(error);
  return {
    isError: true,
    content: [{ type: 'text', text: canonicalJson(payload as unknown as JsonValue) }],
  };
}

async function callTool(
  params: CallToolRequest['params'],
  registry: AdapterRegistry,
  runTool: ReturnType<typeof createToolRunner>,
): Promise<CallToolResult> {
  try {
    const call = extractCall(params, registry);
    const result = await runTool(
      {
        tool: call.name,
        target: call.target,
        ...(call.kind === undefined ? {} : { kind: call.kind }),
        args: call.toolArgs,
      },
      { registry },
    );
    return successResult(result);
  } catch (error) {
    // Expected (WardError) and unexpected failures are tool-level results so
    // agents can read code + hint; never a protocol error and never a stack leak.
    return errorResult(error);
  }
}

/**
 * Build the Ward MCP server: exposes every registered tool through tools/list
 * and executes them through the shared core runner on tools/call.
 */
export function createWardMcpServer(options: WardMcpServerOptions = {}): Server {
  const registry = options.registry ?? getDefaultRegistry();
  const runTool = createToolRunner();
  const server = new Server(
    { name: 'ward', version: WARD_VERSION },
    {
      capabilities: { tools: {} },
      instructions: WARD_MCP_INSTRUCTIONS,
    },
  );

  server.setRequestHandler(ListToolsRequestSchema, () => {
    const tools = listTools(registry).map(toMcpTool);
    return { tools };
  });

  server.setRequestHandler(CallToolRequestSchema, (request) =>
    callTool(request.params, registry, runTool),
  );

  return server;
}

/**
 * Run the Ward MCP server on stdio until the transport closes. Diagnostics
 * must never be written to stdout: stdout carries the MCP protocol stream.
 */
export async function main(): Promise<void> {
  const server = createWardMcpServer();
  const transport = new StdioServerTransport();
  const closed = new Promise<void>((resolve) => {
    server.onclose = () => resolve();
  });
  await server.connect(transport);
  await closed;
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    // Node resolves the main module through realpath, so a symlinked entry
    // point only matches import.meta.url after resolving symlinks too.
    let resolved = path.resolve(entry);
    try {
      resolved = realpathSync(resolved);
    } catch {
      // Fall back to the unresolved absolute path when realpath fails.
    }
    return pathToFileURL(resolved).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? (error.stack ?? error.message) : String(error);
    console.error(`ward mcp server failed: ${message}`);
    process.exitCode = 1;
  });
}
