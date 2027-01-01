import { checkSchemaCompiles, isObjectSchema } from './args.js';
import { WardError, isWardError } from './errors.js';
import type {
  AdapterPluginLoader,
  AdapterRegistry,
  ExternalTool,
  JsonObject,
  RegistryOptions,
  ResolvedAdapter,
  TargetAdapter,
  TargetKindRecord,
  ToolDescriptor,
  ToolRecord,
} from './types.js';

const ADAPTER_ID_PATTERN = /^[a-z0-9-]+$/;
const TARGET_KIND_SOURCES = ['file', 'directory', 'url', 'path'] as const;
const TARGET_KIND_PATTERN = /^[a-z0-9-]+$/;
const TOOL_NAME_PATTERN = /^[a-z0-9_]+$/;

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function registryError(message: string, hint: string, details?: JsonObject): WardError {
  return new WardError({ code: 'INVALID_ARGUMENT', message, hint, details });
}

interface LoaderEntry {
  loader: AdapterPluginLoader;
  status: 'pending' | 'running' | 'done' | 'failed';
  run?: Promise<void>;
  error?: unknown;
}

class Registry implements AdapterRegistry {
  private readonly adapters = new Map<string, TargetAdapter>();
  private readonly tools = new Map<string, ToolRecord>();
  private readonly kinds = new Map<string, TargetKindRecord>();
  private readonly loaders = new Map<string, LoaderEntry>();

  constructor(options: RegistryOptions) {
    for (const adapter of options.adapters ?? []) this.register(adapter);
    for (const loader of options.loaders ?? []) this.registerLoader(loader);
  }

  register(adapter: TargetAdapter): void {
    if (!isRecord(adapter)) {
      throw registryError(
        'Adapter must be an object',
        'Register a TargetAdapter with id, name, description, targetKinds, externalTools and tools.',
      );
    }
    const raw = adapter as unknown as Record<string, unknown>;
    const id = raw['id'];
    if (!isNonEmptyString(id) || !ADAPTER_ID_PATTERN.test(id)) {
      throw registryError(
        `Adapter id "${String(id)}" is invalid`,
        'Adapter ids must match /^[a-z0-9-]+$/, for example "generic-strings".',
        { adapter: String(id) },
      );
    }
    const existingAdapter = this.adapters.get(id);
    if (existingAdapter !== undefined) {
      throw registryError(
        `Adapter "${id}" is already registered`,
        `Adapter ids must be unique; "${id}" is already owned by adapter "${existingAdapter.name}".`,
        { adapter: id, existingAdapter: existingAdapter.id },
      );
    }

    const name = raw['name'];
    if (!isNonEmptyString(name)) {
      throw registryError(
        `Adapter "${id}" name must be a non-empty string`,
        'Give the adapter a human readable name in TargetAdapter.name.',
        { adapter: id },
      );
    }
    const description = raw['description'];
    if (!isNonEmptyString(description)) {
      throw registryError(
        `Adapter "${id}" description must be a non-empty string`,
        'Describe what the adapter analyzes in TargetAdapter.description.',
        { adapter: id },
      );
    }

    if (raw['supportsFileRanges'] !== undefined && typeof raw['supportsFileRanges'] !== 'boolean') {
      throw registryError(
        `Adapter "${id}" has an invalid supportsFileRanges flag`,
        'Set TargetAdapter.supportsFileRanges to a boolean or omit it for fresh file hashes.',
        { adapter: id },
      );
    }
    const targetKinds = raw['targetKinds'];
    if (!Array.isArray(targetKinds) || targetKinds.length === 0) {
      throw registryError(
        `Adapter "${id}" must declare at least one target kind`,
        'Add at least one { id, label, description, source? } entry to TargetAdapter.targetKinds (source is optional: file, directory, url or path).',
        { adapter: id },
      );
    }
    const seenKinds = new Set<string>();
    const pendingKinds: TargetKindRecord[] = [];
    for (const kind of targetKinds) {
      if (!isRecord(kind)) {
        throw registryError(
          `Adapter "${id}" has a target kind that is not an object`,
          'Each target kind must be { id, label, description, source? } with id matching /^[a-z0-9-]+$/ (source is optional: file, directory, url or path).',
          { adapter: id },
        );
      }
      const kindId = kind['id'];
      if (!isNonEmptyString(kindId) || !TARGET_KIND_PATTERN.test(kindId)) {
        throw registryError(
          `Adapter "${id}" declares an invalid target kind id "${String(kindId)}"`,
          'Target kind ids must match /^[a-z0-9-]+$/, for example "generic-file".',
          { adapter: id, kind: String(kindId) },
        );
      }
      if (!isNonEmptyString(kind['label']) || !isNonEmptyString(kind['description'])) {
        throw registryError(
          `Target kind "${kindId}" must have a non-empty label and description`,
          'Provide TargetKind.label and TargetKind.description so listings are self-explanatory.',
          { adapter: id, kind: kindId },
        );
      }
      const source = kind['source'];
      if (
        source !== undefined &&
        (typeof source !== 'string' || !(TARGET_KIND_SOURCES as readonly string[]).includes(source))
      ) {
        throw registryError(
          `Target kind "${kindId}" has an invalid source "${String(source)}"`,
          'TargetKind.source must be "file", "directory", "url" or "path" when provided; omit it for regular file targets.',
          { adapter: id, kind: kindId, source: String(source) },
        );
      }
      const requiresExplicitKind = kind['requiresExplicitKind'];
      if (requiresExplicitKind !== undefined && typeof requiresExplicitKind !== 'boolean') {
        throw registryError(
          `Target kind "${kindId}" has an invalid requiresExplicitKind`,
          'Set TargetKind.requiresExplicitKind to a boolean or omit it to allow auto-detection.',
          { adapter: id, kind: kindId },
        );
      }
      if (seenKinds.has(kindId)) {
        throw registryError(
          `Adapter "${id}" declares target kind "${kindId}" more than once`,
          'Each target kind id may appear only once per adapter.',
          { adapter: id, kind: kindId },
        );
      }
      seenKinds.add(kindId);
      const owner = this.kinds.get(kindId);
      if (owner !== undefined) {
        throw registryError(
          `Target kind "${kindId}" is already owned by adapter "${owner.adapter.id}"`,
          'Target kind ids must be globally unique; pick a distinct kind id for this adapter.',
          { adapter: id, kind: kindId, existingAdapter: owner.adapter.id },
        );
      }
      pendingKinds.push({
        kind: {
          id: kindId,
          label: kind['label'],
          description: kind['description'],
          ...(requiresExplicitKind !== undefined ? { requiresExplicitKind } : {}),
          ...(source !== undefined
            ? { source: source as 'file' | 'directory' | 'url' | 'path' }
            : {}),
        },
        adapter,
        tools: [],
        externalTools: [],
      });
    }

    const tools = raw['tools'];
    if (!Array.isArray(tools) || tools.length === 0) {
      throw registryError(
        `Adapter "${id}" must expose at least one tool`,
        'Add at least one ToolDescriptor to TargetAdapter.tools.',
        { adapter: id },
      );
    }
    const pendingTools: ToolRecord[] = [];
    for (const tool of tools) {
      if (!isRecord(tool)) {
        throw registryError(
          `Adapter "${id}" has a tool that is not an object`,
          'Each tool must be a ToolDescriptor with name, description, inputSchema, limitations and readOnly.',
          { adapter: id },
        );
      }
      const toolName = tool['name'];
      if (!isNonEmptyString(toolName) || !TOOL_NAME_PATTERN.test(toolName)) {
        throw registryError(
          `Adapter "${id}" declares an invalid tool name "${String(toolName)}"`,
          'Tool names must match /^[a-z0-9_]+$/, for example "generic_strings_extract".',
          { adapter: id, tool: String(toolName) },
        );
      }
      const existingTool = this.tools.get(toolName);
      if (existingTool !== undefined) {
        throw registryError(
          `Tool "${toolName}" is already registered by adapter "${existingTool.adapter.id}"`,
          'Tool names must be globally unique across adapters and match /^[a-z0-9_]+$/.',
          { adapter: id, tool: toolName, existingAdapter: existingTool.adapter.id },
        );
      }
      if (pendingTools.some((record) => record.tool.name === toolName)) {
        throw registryError(
          `Adapter "${id}" declares tool "${toolName}" more than once`,
          'Each tool name may appear only once per adapter.',
          { adapter: id, tool: toolName },
        );
      }
      if (!isNonEmptyString(tool['description'])) {
        throw registryError(
          `Tool "${toolName}" description must be a non-empty string`,
          'Describe what the tool extracts or checks in ToolDescriptor.description.',
          { adapter: id, tool: toolName },
        );
      }
      if (!isNonEmptyString(tool['returns'])) {
        throw registryError(
          `Tool "${toolName}" returns must be a non-empty string`,
          'Describe the fields the tool returns (finding data, output data, summary) in ToolDescriptor.returns.',
          { adapter: id, tool: toolName },
        );
      }
      if (tool['readOnly'] !== true) {
        throw registryError(
          `Tool "${toolName}" must be read-only (readOnly: true)`,
          'Phase 1 tools must never modify the target or machine state; set readOnly: true.',
          { adapter: id, tool: toolName },
        );
      }
      const limitations = tool['limitations'];
      if (
        !Array.isArray(limitations) ||
        limitations.length === 0 ||
        !limitations.every((entry) => isNonEmptyString(entry))
      ) {
        throw registryError(
          `Tool "${toolName}" must declare at least one non-empty limitation`,
          'List the static limitations of the tool in ToolDescriptor.limitations (non-empty array of non-empty strings).',
          { adapter: id, tool: toolName },
        );
      }
      const inputSchema = tool['inputSchema'];
      if (!isObjectSchema(inputSchema)) {
        throw registryError(
          `Tool "${toolName}" inputSchema must be a JSON object schema with "type": "object"`,
          'Declare ToolDescriptor.inputSchema as a JSON Schema object with type "object".',
          { adapter: id, tool: toolName },
        );
      }
      const schemaProperties = (inputSchema as Record<string, unknown>)['properties'];
      if (
        schemaProperties !== null &&
        typeof schemaProperties === 'object' &&
        !Array.isArray(schemaProperties)
      ) {
        for (const reservedName of ['target', 'kind']) {
          if (Object.prototype.hasOwnProperty.call(schemaProperties, reservedName)) {
            throw registryError(
              `Tool "${toolName}" inputSchema declares reserved argument "${reservedName}"`,
              'Tool arguments must not be named "target" or "kind"; the CLI and MCP wrapper reserve them for the target path and target kind.',
              { adapter: id, tool: toolName, argument: reservedName },
            );
          }
        }
      }
      const schemaError = checkSchemaCompiles(inputSchema);
      if (schemaError !== null) {
        throw registryError(
          `Tool "${toolName}" has an invalid inputSchema: ${schemaError}`,
          'Fix the JSON Schema (JSON Schema draft 2020-12, Ajv 2020-12) declared in ToolDescriptor.inputSchema so it compiles. Omit "$schema" or set "https://json-schema.org/draft/2020-12/schema"; other dialects such as draft-07 are rejected.',
          { adapter: id, tool: toolName },
        );
      }
      pendingTools.push({
        tool: tool as unknown as ToolDescriptor,
        adapter,
        targetKinds: pendingKinds.map((record) => ({ ...record.kind })),
      });
    }

    const externalTools = raw['externalTools'];
    if (!Array.isArray(externalTools)) {
      throw registryError(
        `Adapter "${id}" externalTools must be an array`,
        'Set TargetAdapter.externalTools to [] when the adapter needs no external executables.',
        { adapter: id },
      );
    }
    const seenExternal = new Set<string>();
    for (const external of externalTools) {
      if (!isRecord(external)) {
        throw registryError(
          `Adapter "${id}" has an external tool entry that is not an object`,
          'Each external tool must be { name, purpose, installHint, required }.',
          { adapter: id },
        );
      }
      const externalName = external['name'];
      if (
        !isNonEmptyString(externalName) ||
        !isNonEmptyString(external['purpose']) ||
        !isNonEmptyString(external['installHint'])
      ) {
        throw registryError(
          `Adapter "${id}" declares an external tool without name, purpose or installHint`,
          'Every external tool needs a non-empty name, purpose and installHint.',
          { adapter: id, tool: String(externalName) },
        );
      }
      if (typeof external['required'] !== 'boolean') {
        throw registryError(
          `External tool "${externalName}" must declare required as a boolean`,
          'Set required: true when the runner must refuse to run without the tool, false otherwise.',
          { adapter: id, tool: externalName },
        );
      }
      if (seenExternal.has(externalName)) {
        throw registryError(
          `Adapter "${id}" declares external tool "${externalName}" more than once`,
          'Each external tool name may appear only once per adapter.',
          { adapter: id, tool: externalName },
        );
      }
      seenExternal.add(externalName);
    }

    // All checks passed: commit atomically.
    const toolList = pendingTools
      .map((record) => record.tool)
      .sort((a, b) => compareStrings(a.name, b.name));
    const externalList = externalTools as unknown as ExternalTool[];
    this.adapters.set(id, adapter);
    for (const record of pendingKinds) {
      record.tools = toolList;
      record.externalTools = externalList;
      this.kinds.set(record.kind.id, record);
    }
    for (const record of pendingTools) this.tools.set(record.tool.name, record);
  }

  registerLoader(loader: AdapterPluginLoader): void {
    if (!isRecord(loader) || !isNonEmptyString(loader.id)) {
      throw registryError(
        'Adapter loader must have a non-empty string id',
        'Provide AdapterPluginLoader { id, load() } with a unique loader id.',
      );
    }
    if (this.loaders.has(loader.id)) {
      throw registryError(
        `Adapter loader "${loader.id}" is already registered`,
        'Loader ids must be unique within a registry.',
        { loader: loader.id },
      );
    }
    if (typeof loader.load !== 'function') {
      throw registryError(
        `Adapter loader "${loader.id}" must provide a load() function`,
        'Implement AdapterPluginLoader.load() returning a promise of adapters.',
        { loader: loader.id },
      );
    }
    this.loaders.set(loader.id, { loader, status: 'pending' });
  }

  async loadPlugins(): Promise<void> {
    let firstError: unknown;
    let failed = false;
    for (const entry of this.loaders.values()) {
      try {
        if (entry.status === 'done') continue;
        if (entry.status === 'failed') throw entry.error;
        if (entry.status === 'running' && entry.run !== undefined) {
          await entry.run;
          continue;
        }
        entry.status = 'running';
        const run = this.runLoader(entry);
        entry.run = run;
        await run;
      } catch (error) {
        if (!failed) {
          failed = true;
          firstError = error;
        }
      }
    }
    if (failed) throw firstError;
  }

  private async runLoader(entry: LoaderEntry): Promise<void> {
    const loader = entry.loader;
    try {
      const loaded: unknown = await loader.load();
      if (!Array.isArray(loaded)) {
        throw new TypeError(`Loader "${loader.id}" did not return an array of adapters`);
      }
      for (const adapter of loaded) this.register(adapter as TargetAdapter);
      entry.status = 'done';
    } catch (error) {
      const wrapped = isWardError(error)
        ? error
        : new WardError({
            code: 'INTERNAL_ERROR',
            message: `Adapter loader "${loader.id}" failed: ${errorMessage(error)}`,
            hint: `Check that adapter loader "${loader.id}" is installed and working, or remove it from the registry.`,
            details: { loader: loader.id },
            cause: error,
          });
      entry.status = 'failed';
      entry.error = wrapped;
      throw wrapped;
    }
  }

  listAdapters(): TargetAdapter[] {
    return Array.from(this.adapters.values()).sort((a, b) => compareStrings(a.id, b.id));
  }

  getAdapter(id: string): TargetAdapter | undefined {
    return this.adapters.get(id);
  }

  listTargetKinds(): TargetKindRecord[] {
    return Array.from(this.kinds.values()).sort((a, b) => compareStrings(a.kind.id, b.kind.id));
  }

  getTargetKind(kindId: string): TargetKindRecord | undefined {
    return this.kinds.get(kindId);
  }

  /**
   * No selector: every tool sorted by tool name. A selector matching a target
   * kind id takes precedence over an adapter id, so an id shared by both
   * resolves as a target kind. Unknown selectors throw INVALID_ARGUMENT.
   */
  listTools(selector?: string): ToolRecord[] {
    if (selector === undefined) {
      return Array.from(this.tools.values()).sort((a, b) =>
        compareStrings(a.tool.name, b.tool.name),
      );
    }
    const kindRecord = this.kinds.get(selector);
    if (kindRecord !== undefined) {
      return this.toolsForAdapter(kindRecord.adapter.id);
    }
    if (this.adapters.has(selector)) {
      return this.toolsForAdapter(selector);
    }
    const kinds = this.listTargetKinds()
      .map((record) => record.kind.id)
      .join(', ');
    const adapters = this.listAdapters()
      .map((adapter) => adapter.id)
      .join(', ');
    throw registryError(
      `Unknown target kind or adapter "${selector}"`,
      `Available target kinds: ${kinds || '(none)'}. Available adapters: ${adapters || '(none)'}. Pass a target kind id or an adapter id, or omit the selector.`,
      { selector },
    );
  }

  private toolsForAdapter(adapterId: string): ToolRecord[] {
    return Array.from(this.tools.values())
      .filter((record) => record.adapter.id === adapterId)
      .sort((a, b) => compareStrings(a.tool.name, b.tool.name));
  }

  findTool(toolName: string): ToolRecord | undefined {
    return this.tools.get(toolName);
  }

  async resolveForPath(input: {
    path: string;
    raw: string;
    kind?: string;
  }): Promise<ResolvedAdapter> {
    const knownKinds = this.listTargetKinds().map((record) => record.kind.id);
    if (input.kind !== undefined) {
      const record = this.kinds.get(input.kind);
      if (record === undefined) {
        throw new WardError({
          code: 'TARGET_UNSUPPORTED',
          message: `Target kind "${input.kind}" is not registered`,
          hint: `Known target kinds: ${knownKinds.join(', ') || '(none)'}. Use --kind <kind>.`,
          details: { kind: input.kind, knownKinds },
        });
      }
      return { adapter: record.adapter, kind: record.kind };
    }

    const scored = await Promise.all(
      this.listAdapters().map(async (adapter) => {
        const kind = adapter.targetKinds.find((candidate) => !candidate.requiresExplicitKind);
        if (kind === undefined || typeof adapter.detect !== 'function')
          return { adapter, score: 0 };
        let score: number;
        try {
          score = await adapter.detect({ path: input.path, raw: input.raw });
        } catch (error) {
          if (isWardError(error)) throw error;
          throw new WardError({
            code: 'INTERNAL_ERROR',
            message: `Adapter "${adapter.id}" detect() failed: ${errorMessage(error)}`,
            hint: `Adapter "${adapter.id}" threw an unexpected error while detecting the target; fix its detect() implementation.`,
            details: { adapter: adapter.id, path: input.path },
            cause: error,
          });
        }
        const normalized = typeof score === 'number' && Number.isFinite(score) ? score : 0;
        return { adapter, kind, score: normalized };
      }),
    );

    const best = scored
      .filter((candidate) => candidate.score > 0)
      .sort((a, b) => b.score - a.score || compareStrings(a.adapter.id, b.adapter.id))[0];
    if (best === undefined) {
      throw new WardError({
        code: 'TARGET_UNSUPPORTED',
        message: 'No adapter can analyze this target',
        hint: `Known target kinds: ${knownKinds.join(', ') || '(none)'}. Pass --kind <kind> to choose one explicitly.`,
        details: { path: input.path, raw: input.raw, knownKinds },
      });
    }
    const kind = best.kind;
    if (kind === undefined) {
      throw new WardError({
        code: 'INTERNAL_ERROR',
        message: `Adapter "${best.adapter.id}" has no target kinds`,
        hint: 'Register adapters with at least one target kind.',
        details: { adapter: best.adapter.id },
      });
    }
    return { adapter: best.adapter, kind };
  }
}

export function createRegistry(options: RegistryOptions = {}): AdapterRegistry {
  return new Registry(options);
}
