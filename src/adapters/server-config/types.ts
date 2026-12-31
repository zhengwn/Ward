import type { Evidence, FindingDraft, JsonObject } from '../../core/types.js';
import type { FactKind } from '../../rules/facts.js';
import type { RuleFact } from '../../rules/types.js';

/** Supported local server configuration formats. */
export type ServerConfigFormat =
  'nginx' | 'sshd' | 'systemd' | 'dockerfile' | 'compose' | 'kubernetes' | 'tls';

/** Ordered list of supported server-config formats (deterministic emission order). */
export const SERVER_CONFIG_FORMATS: readonly ServerConfigFormat[] = [
  'nginx',
  'sshd',
  'systemd',
  'dockerfile',
  'compose',
  'kubernetes',
  'tls',
];

/**
 * One finding produced by a format analyzer. The collector turns it into an
 * observation draft and a matching RuleFact after sanitizing every field.
 */
export interface ServerConfigFinding {
  /** One of the seven server-config fact kinds (FACT_KINDS.SERVER_CONFIG_*). */
  factKind: FactKind;
  title: string;
  summary?: string;
  /** Typed server-config fact payload (see src/rules/facts.ts). */
  data: JsonObject;
  evidence: Evidence[];
  tags?: string[];
  limitations?: string[];
}

/** Result of analyzing one classified server-config file. */
export interface ServerConfigFileAnalysis {
  findings: ServerConfigFinding[];
  limitations: string[];
  parseErrors: number;
  /** True when resolving referenced files hit a size/depth/item cap. */
  truncated?: boolean;
}

/** Why a composition `env_file`/`extends` reference could not be read. */
export type ReferenceReadFailureReason =
  | 'unsupported_path'
  | 'absolute_path'
  | 'outside_root'
  | 'missing'
  | 'not_file'
  | 'unreadable'
  | 'binary'
  | 'too_large'
  | 'file_cap'
  | 'byte_cap';

/** Successful bounded read of a file referenced from inside the target root. */
export interface ReferenceReadSuccess {
  ok: true;
  /** Normalized forward-slash path relative to the target root. */
  relativePath: string;
  content: string;
  sizeBytes: number;
}

/** Rejected reference read (never contains file content). */
export interface ReferenceReadFailure {
  ok: false;
  reason: ReferenceReadFailureReason;
  /** Human-readable (possibly raw) reference label; callers must redact. */
  label: string;
  /** True when the failure was caused by a size/count cap (sets data.truncated). */
  truncated: boolean;
}

/** Result of resolving one compose `env_file`/`extends` path. */
export type ReferenceReadResult = ReferenceReadSuccess | ReferenceReadFailure;

/**
 * Read-only resolver for files referenced from inside a server-config target
 * root (Compose `env_file`/`extends`). Implementations must reject paths that
 * escape the root, absolute paths and symlinks resolving outside the root.
 */
export interface ServerConfigReferenceLoader {
  read(fromRelativePath: string, spec: string): ReferenceReadResult;
}

/** Input passed to a format analyzer for one file. */
export interface FormatAnalysisInput {
  /** Forward-slash relative path (directory target) or basename (single file). */
  relativePath: string;
  /** Full text content read from the file. */
  content: string;
  /** Result timestamp (ISO-8601 UTC), used for TLS expiry checks. */
  now: string;
  /** Optional target-root-bounded resolver for Compose env_file/extends references. */
  referenceLoader?: ServerConfigReferenceLoader;
}

/** Per-format analyzer implementation (one object per format module). */
export interface ServerConfigFormatAnalyzer {
  format: ServerConfigFormat;
  analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis;
}

/** Analyzer map keyed by format; tests may override individual entries. */
export type ServerConfigAnalyzerMap = Record<ServerConfigFormat, ServerConfigFormatAnalyzer>;

/** One classified/candidate file handed to collectServerConfig(). */
export interface CollectServerConfigFile {
  relativePath: string;
  content: string;
  sizeBytes: number;
}

/** Input accepted by collectServerConfig(). */
export interface CollectServerConfigInput {
  files: readonly CollectServerConfigFile[];
  now: string;
  /** Walk-time skipped count that is added to the final filesSkipped total. */
  extraSkipped?: number;
  /** Walk limitations merged ahead of collector/module limitations. */
  walkerLimitations?: readonly string[];
  /** True when the caller already knows the run is truncated (walker/capped read). */
  baseTruncated?: boolean;
  /** Analyzer overrides; defaults to SERVER_CONFIG_ANALYZERS. */
  analyzers?: ServerConfigAnalyzerMap;
  /** Observation emission cap; defaults to MAX_SERVER_CONFIG_OBSERVATIONS (2000). */
  maxObservations?: number;
  /** Observation id prefix tool name; defaults to "server_config_audit". */
  toolName?: string;
  /** Optional target-root-bounded resolver forwarded to format analyzers. */
  referenceLoader?: ServerConfigReferenceLoader;
}

/** Deterministic collection result consumed by the adapter and the rule engine. */
export interface CollectServerConfigResult {
  observations: FindingDraft[];
  facts: RuleFact[];
  counts: Record<ServerConfigFormat, number>;
  filesByFormat: Record<ServerConfigFormat, number>;
  filesScanned: number;
  filesSkipped: number;
  bytesRead: number;
  parseErrors: number;
  limitations: string[];
  truncated: boolean;
}
