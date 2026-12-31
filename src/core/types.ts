/**
 * Shared core contracts for Ward. This file is the single source of truth for
 * the data model crossing the CLI, MCP server and adapters. It has no runtime
 * dependencies and is safe to import from every layer.
 */

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };
export type JsonSchema = JsonObject;

/** A domain of artifacts an adapter can analyze, e.g. "generic-file" or "go-binary". */
export interface TargetKind {
  /** Stable identifier, [a-z0-9-]+. */
  id: string;
  /** Human readable name. */
  label: string;
  description: string;
}

/** Reference to the artifact under analysis. */
export interface TargetRef {
  /** Absolute, resolved path of the target file. */
  path: string;
  /** Target kind id, e.g. "generic-file". */
  kind: string;
  /** Adapter id that handled the target, e.g. "generic-strings". */
  adapter: string;
  /** Byte size of the target file, when known. */
  sizeBytes?: number;
  /** Lowercase hex SHA-256 of the whole target, when computed. */
  sha256?: string;
}

export type EvidenceKind = 'file' | 'string' | 'address' | 'json' | 'location';

export interface EvidenceLocation {
  /** 1-based line number. */
  line: number;
  /** 1-based column number. */
  column: number;
}

/** A single piece of verifiable evidence backing a finding. */
export interface Evidence {
  kind: EvidenceKind;
  /** Target path (or sub-source) this evidence points at. */
  source: string;
  /** Inclusive byte offset in the target, when known. */
  offset?: number;
  /** Byte length of the referenced bytes, when known. */
  length?: number;
  /** Instruction or virtual address, e.g. "0x401000". */
  address?: string;
  /** 1-based line/column for text targets. */
  location?: EvidenceLocation;
  /** Raw excerpt backing the finding (bounded for very long strings). */
  snippet?: string;
  /** Human readable explanation of what this evidence shows. */
  note?: string;
  /** Extra tool-specific structured details (JSON-serializable). */
  extra?: JsonObject;
}

/**
 * Distinguishes a verifiable fact observed by a tool ("observation") from a
 * vulnerability or risk conclusion derived by an analyst or agent from
 * observations ("conclusion"). Ward tools emit observations; conclusions must
 * cite their observation references and state a confidence.
 */
export type FindingType = 'observation' | 'conclusion';

export type VerificationStatus = 'unverified' | 'verified' | 'refuted';

/** Optional verification state of a finding, with a reproducible method when known. */
export interface Verification {
  status: VerificationStatus;
  /** Reproducible steps or method used to confirm or refute the finding. */
  method?: string;
  notes?: string;
}

export interface FindingMeta {
  target: TargetRef;
  /** Tool that produced the finding. */
  tool: string;
  /** Adapter that owns the tool. */
  adapter: string;
  /** ISO-8601 UTC timestamp, e.g. "2026-12-31T01:25:00.000Z". */
  timestamp: string;
}

export interface Finding<TData extends JsonValue = JsonValue> {
  /** Stable id, unique within the result. */
  id: string;
  /** "observation" = verifiable fact produced by a tool; "conclusion" = analyst/agent-derived security claim. */
  findingType: FindingType;
  /** Finding kind, e.g. "string.match". */
  kind: string;
  title: string;
  summary?: string;
  data: TData;
  /** At least one evidence entry is required. */
  evidence: Evidence[];
  /** What this finding did NOT inspect or verify. Must contain at least one entry. */
  limitations: string[];
  /**
   * Certainty in the claim, 0..1. Required for conclusions. When omitted on an
   * observation the claim is a deterministic raw observation (treat as 1).
   */
  confidence?: number;
  /** Related CWE identifiers, e.g. ["CWE-787"]. */
  cwe?: string[];
  /** Free-form triage labels, e.g. ["credential", "flag"]. */
  tags?: string[];
  /** Verification state and reproduction method, when applicable. */
  verification?: Verification;
  /**
   * Ids of the observation finding(s) this finding is derived from. Required
   * (non-empty) for conclusions; typically observation ids from other results.
   */
  references?: string[];
  meta: FindingMeta;
}

export interface ResultMeta extends FindingMeta {
  /** Ward package version. */
  wardVersion: string;
  /** Wall-clock duration of the tool run in milliseconds. */
  durationMs: number;
}

/** The single result model shared by the CLI (--json), MCP and the library. */
export interface ToolRunResult<TData extends JsonValue = JsonValue> {
  /** Result schema version; bump only on breaking changes. */
  schemaVersion: 1;
  meta: ResultMeta;
  findings: Finding<TData>[];
  /** Run-level limitations (including the tool's static limitations). */
  limitations: string[];
  summary?: string;
  /** Tool-specific aggregate payload. */
  data?: JsonObject;
}

/** What an adapter's tool execute() returns; meta, ids and timestamps are stamped by the runner. */
export interface FindingDraft<TData extends JsonValue = JsonValue> {
  /** Optional id; the runner generates one when omitted. */
  id?: string;
  /** Defaults to "observation" in the runner; see Finding.findingType. */
  findingType?: FindingType;
  kind: string;
  title: string;
  summary?: string;
  data: TData;
  /** Must contain at least one entry. */
  evidence: Evidence[];
  /** Finding-specific limitations; falls back to the tool's static limitations when omitted/empty. */
  limitations?: string[];
  /** See Finding.confidence; required when findingType is "conclusion". */
  confidence?: number;
  cwe?: string[];
  tags?: string[];
  verification?: Verification;
  /** See Finding.references; required (non-empty) when findingType is "conclusion". */
  references?: string[];
}

export interface ToolOutput<TData extends JsonValue = JsonValue> {
  findings: FindingDraft<TData>[];
  /** Tool-level limitations not tied to one finding; merged into result.limitations. */
  limitations?: string[];
  summary?: string;
  data?: JsonObject;
}

/** A tool exposed by an adapter. */
export interface ToolDescriptor {
  /** Globally unique, MCP-safe name: [a-z0-9_]+ */
  name: string;
  /** Purpose of the tool in agent-guiding terms: what it does and when to use it. */
  description: string;
  /** Fields the tool returns: finding.data shape, output.data fields and summary. Must be non-empty. */
  returns: string;
  /** JSON Schema (object) for the tool arguments. Validated by the runner. */
  inputSchema: JsonSchema;
  /** Static limitations of this tool; must be non-empty and is always appended to findings. */
  limitations: string[];
  /** Phase 1 tools never modify the target: must be true. */
  readOnly: boolean;
}

/** An external executable an adapter may require. */
export interface ExternalTool {
  /** Executable name looked up on PATH, e.g. "jadx". */
  name: string;
  /** What Ward uses it for. */
  purpose: string;
  /** How to install it; shown in MISSING_EXTERNAL_TOOL errors. */
  installHint: string;
  /** When true, the runner refuses to execute the adapter's tools without it. */
  required: boolean;
}

export interface TargetInput {
  /** Absolute, resolved path of the target. */
  path: string;
  /** Selected target kind id. */
  kind: string;
  /** Original user-supplied target string. */
  raw: string;
}

export interface ToolContext {
  /** Resolved target reference (path, kind, adapter, sizeBytes, sha256). */
  target: TargetRef;
  /** Validated tool arguments (schema defaults applied). */
  args: JsonObject;
  /** ISO-8601 UTC timestamp shared with the result meta. */
  timestamp: string;
  /** Aborted when the caller cancels (optional). */
  signal?: AbortSignal;
}

export type TargetValidation = { ok: true } | { ok: false; error: import('./errors.js').WardError };

/**
 * The plugin contract: everything Ward needs to know about one analysis target
 * domain. Adapters own their detection, validation, tool metadata and execution.
 */
export interface TargetAdapter {
  /** Stable adapter id, [a-z0-9-]+ (e.g. "generic-strings"). */
  id: string;
  name: string;
  description: string;
  /** Target kinds this adapter can analyze. */
  targetKinds: TargetKind[];
  /** External executables this adapter may require. */
  externalTools: ExternalTool[];
  /** Tools exposed by this adapter; names must be globally unique. */
  tools: ToolDescriptor[];
  /**
   * Optional heuristic used to pick an adapter when the caller does not pass a
   * target kind. Returns a confidence score: 0 = cannot handle, 1 = certain.
   * Adapters that accept any regular file return a low score (> 0).
   */
  detect?(input: { path: string; raw: string }): number | Promise<number>;
  /** Validate that a target is acceptable for this adapter; errors must be actionable. */
  validateTarget(input: TargetInput): TargetValidation | Promise<TargetValidation>;
  /** Execute a tool. Throw WardError for expected failures. */
  execute(tool: string, context: ToolContext): Promise<ToolOutput>;
}

/** Extension point for future dynamic adapter loading (npm packages, local plugins). */
export interface AdapterPluginLoader {
  id: string;
  /** Discover and return adapters to register. */
  load(): Promise<TargetAdapter[]>;
}

export interface TargetKindRecord {
  kind: TargetKind;
  adapter: TargetAdapter;
  tools: ToolDescriptor[];
  externalTools: ExternalTool[];
}

export interface ToolRecord {
  tool: ToolDescriptor;
  adapter: TargetAdapter;
  targetKinds: TargetKind[];
}

export interface ResolvedAdapter {
  adapter: TargetAdapter;
  kind: TargetKind;
}

export interface RegistryOptions {
  /** Adapters registered up front. */
  adapters?: TargetAdapter[];
  /** Optional dynamic loaders invoked by loadPlugins(). */
  loaders?: AdapterPluginLoader[];
}

/** Static built-in registration plus a hook for future dynamic plugins. */
export interface AdapterRegistry {
  register(adapter: TargetAdapter): void;
  registerLoader(loader: AdapterPluginLoader): void;
  /** Run every registered loader once and register the adapters it returns. */
  loadPlugins(): Promise<void>;
  /** Registered adapters, sorted by adapter id. */
  listAdapters(): TargetAdapter[];
  getAdapter(id: string): TargetAdapter | undefined;
  /** Registered target kinds with their owning adapter, sorted by kind id. */
  listTargetKinds(): TargetKindRecord[];
  getTargetKind(kindId: string): TargetKindRecord | undefined;
  /**
   * No selector: all tools sorted by tool name.
   * Selector = target kind id or adapter id: the matching tools; an unknown selector throws INVALID_ARGUMENT.
   */
  listTools(selector?: string): ToolRecord[];
  findTool(toolName: string): ToolRecord | undefined;
  /** Pick an adapter + kind for a path, using the explicit kind when given and detect() otherwise. */
  resolveForPath(input: { path: string; raw: string; kind?: string }): Promise<ResolvedAdapter>;
}

/** Request accepted by the shared runner (used by CLI and MCP). */
export interface RunRequest {
  /** Target path as supplied by the caller (relative or absolute). */
  target: string;
  /** Registered tool name, e.g. "generic_strings_extract". */
  tool: string;
  /** Optional target kind override; auto-detected when omitted. */
  kind?: string;
  /** Raw tool arguments; validated against the tool's inputSchema. Defaults to {}. */
  args?: JsonObject;
}

export interface RunOptions {
  /** Registry to use; defaults to the built-in registry. */
  registry?: AdapterRegistry;
  /** Clock override for deterministic tests; defaults to () => new Date().toISOString(). */
  now?: () => string;
  /** Ward version override for tests; defaults to WARD_VERSION. */
  version?: string;
  /** Executable probe override for tests; defaults to scanning PATH. */
  hasExternalTool?: (name: string) => boolean | Promise<boolean>;
}
