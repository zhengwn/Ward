import { createHash } from 'node:crypto';
import type { BigIntStats } from 'node:fs';
import {
  accessSync,
  constants as fsConstants,
  createReadStream,
  promises as fs,
  statSync,
} from 'node:fs';
import path from 'node:path';
import { getDefaultRegistry } from '../adapters/index.js';
import { redactSecretsInText } from '../adapters/shared/secrets.js';
import { validateToolArgs } from './args.js';
import { WardError, isWardError } from './errors.js';
import { validateToolRunResult } from './evidence.js';
import type {
  Evidence,
  Finding,
  FindingDraft,
  FindingMeta,
  JsonObject,
  ResolvedAdapter,
  ResultMeta,
  RunOptions,
  RunRequest,
  TargetAdapter,
  TargetKind,
  TargetRef,
  ToolDescriptor,
  ToolOutput,
  ToolRunResult,
} from './types.js';
import { WARD_VERSION } from './version.js';

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(value: unknown): value is JsonObject {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function redactTargetLabel(value: string): string {
  return redactSecretsInText(value, { extendedAssignments: true });
}

/**
 * Default external-tool probe: look for an executable file named `name` in
 * each directory of PATH. Limitations: no shell aliases, functions or
 * builtins; no Windows PATHEXT case folding beyond trying the raw name and
 * common extensions; PATH entries are not expanded (~ is left as-is). This
 * stays dependency-free and good enough for the external CLIs Ward checks.
 */
export function hasExecutableOnPath(name: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (name.length === 0) return false;
  const pathValue = env['PATH'];
  if (typeof pathValue !== 'string' || pathValue.length === 0) return false;
  const directories = pathValue.split(path.delimiter).filter((entry) => entry.length > 0);
  const extensions =
    process.platform === 'win32'
      ? (env['PATHEXT'] ?? '.EXE;.CMD;.BAT;.COM').split(';').filter((entry) => entry.length > 0)
      : [''];
  for (const directory of directories) {
    for (const extension of extensions) {
      const candidates =
        extension === ''
          ? [name]
          : [name, name + extension.toLowerCase(), name + extension.toUpperCase()];
      for (const candidateName of candidates) {
        const candidate = path.join(directory, candidateName);
        try {
          const stats = statSync(candidate);
          if (!stats.isFile()) continue;
          accessSync(candidate, fsConstants.X_OK);
          return true;
        } catch {
          // Try the next candidate.
        }
      }
    }
  }
  return false;
}

async function computeSha256(filePath: string, rawTarget: string): Promise<string> {
  const hash = createHash('sha256');
  const stream = createReadStream(filePath);
  try {
    for await (const chunk of stream) {
      hash.update(chunk as Uint8Array);
    }
  } catch (error) {
    const targetLabel = redactTargetLabel(rawTarget);
    const pathLabel = redactTargetLabel(filePath);
    const causeMessage = redactSecretsInText(errorMessage(error), { extendedAssignments: true });
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Target "${targetLabel}" could not be read: ${causeMessage}`,
      hint: 'Check the file permissions and try again.',
      details: { target: targetLabel, path: pathLabel },
      cause: error,
    });
  }
  return hash.digest('hex');
}

interface FinalizeParams {
  output: ToolOutput;
  tool: ToolDescriptor;
  adapter: TargetAdapter;
  target: TargetRef;
  timestamp: string;
  durationMs: number;
  version: string;
}

function resultInvalid(message: string, hint: string, details: JsonObject): WardError {
  return new WardError({ code: 'RESULT_INVALID', message, hint, details });
}

function statTargetError(error: unknown, rawTarget: string, absPath: string): WardError {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  const targetLabel = redactTargetLabel(rawTarget);
  const pathLabel = redactTargetLabel(absPath);
  if (code === 'ENOENT' || code === 'ENOTDIR') {
    return new WardError({
      code: 'TARGET_NOT_FOUND',
      message: `Target "${targetLabel}" does not exist`,
      hint: 'Check the path and try again.',
      details: { target: targetLabel, path: pathLabel },
    });
  }
  const causeMessage = redactSecretsInText(errorMessage(error), { extendedAssignments: true });
  return new WardError({
    code: 'TARGET_REJECTED',
    message: `Target "${targetLabel}" could not be inspected: ${causeMessage}`,
    hint: 'Check the file permissions and try again.',
    details: { target: targetLabel, path: pathLabel },
  });
}

async function statTarget(absPath: string, rawTarget: string): Promise<BigIntStats> {
  try {
    return await fs.stat(absPath, { bigint: true });
  } catch (error) {
    throw statTargetError(error, rawTarget, absPath);
  }
}

// Keep file identity at native precision. Never retain a path, file bytes or a handle.
function fileVersion(stats: BigIntStats): string {
  return [stats.dev, stats.ino, stats.size, stats.birthtimeNs, stats.mtimeNs, stats.ctimeNs].join(
    ':',
  );
}

interface RangeCache {
  last?: { version: string; sha256: string };
}

async function checkFileVersion(path: string, raw: string, version: string): Promise<void> {
  const current = await statTarget(path, raw);
  if (!current.isFile() || fileVersion(current) !== version) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'The target changed while Ward was reading it.',
      hint: 'Retry from offset 0 with a stable copy of the file.',
      details: { target: redactTargetLabel(raw), path: redactTargetLabel(path) },
    });
  }
}

function urlTargetUnsupported(rawTarget: string, knownKinds: string[]): WardError {
  return new WardError({
    code: 'TARGET_UNSUPPORTED',
    message: 'No adapter can analyze this URL target',
    hint: `Known target kinds: ${knownKinds.join(', ') || '(none)'}. Use --kind <kind>.`,
    details: { target: redactTargetLabel(rawTarget), knownKinds },
  });
}

function missingExplicitKindError(toolName: string, kinds: TargetKind[]): WardError {
  const allowedKinds = kinds.map((kind) => kind.id);
  const choices = kinds.map(({ id, source = 'file' }) => {
    const target = source === 'path' ? 'file or directory' : source;
    return `"${id}" (${target})`;
  });
  return new WardError({
    code: 'INVALID_ARGUMENT',
    message: `Missing required "kind" argument for tool "${toolName}"`,
    hint: `"kind" is required. Set "kind" to ${choices.join(' or ')} (CLI: pass --kind ${allowedKinds.join(' | ')}).`,
    details: { field: 'kind', tool: toolName, allowedKinds },
  });
}

function finalizeResult(params: FinalizeParams): ToolRunResult {
  const { output, tool, adapter, target, timestamp, durationMs, version } = params;
  if (!isPlainObject(output) || !Array.isArray(output.findings)) {
    throw resultInvalid(
      `Tool "${tool.name}" returned an invalid output: expected an object with a findings array`,
      `Fix adapter "${adapter.id}" so execute() returns a ToolOutput with a findings array.`,
      { tool: tool.name, adapter: adapter.id },
    );
  }

  const limitations: string[] = [];
  const seenLimitations = new Set<string>();
  const pushLimitation = (text: unknown): void => {
    if (typeof text === 'string' && text.trim().length > 0 && !seenLimitations.has(text)) {
      seenLimitations.add(text);
      limitations.push(text);
    }
  };
  for (const text of tool.limitations) pushLimitation(text);
  if (Array.isArray(output.limitations)) {
    for (const text of output.limitations) pushLimitation(text);
  }

  const findings: Finding[] = [];
  const usedIds = new Set<string>();
  const baseMeta: FindingMeta = { target, tool: tool.name, adapter: adapter.id, timestamp };
  const drafts: unknown[] = output.findings;
  drafts.forEach((rawDraft, index) => {
    const positional = `#${index + 1}`;
    if (!isPlainObject(rawDraft)) {
      throw resultInvalid(
        `Tool "${tool.name}" produced a malformed finding at position ${positional}`,
        `Fix adapter "${adapter.id}" so every finding draft is an object.`,
        { tool: tool.name, finding: positional },
      );
    }
    const draft = rawDraft as unknown as FindingDraft;
    const label =
      typeof draft.id === 'string' && draft.id.trim().length > 0 ? draft.id : positional;
    if (!Array.isArray(draft.evidence) || draft.evidence.length === 0) {
      throw resultInvalid(
        `Tool "${tool.name}" produced finding ${label} without evidence`,
        `Every finding must carry at least one evidence entry; fix adapter "${adapter.id}".`,
        { tool: tool.name, finding: label },
      );
    }
    if (draft.data === undefined) {
      throw resultInvalid(
        `Tool "${tool.name}" produced finding ${label} without data`,
        `Every finding must include a data payload; fix adapter "${adapter.id}".`,
        { tool: tool.name, finding: label },
      );
    }

    let id: string;
    if (draft.id !== undefined) {
      if (typeof draft.id !== 'string' || draft.id.trim().length === 0) {
        throw resultInvalid(
          `Tool "${tool.name}" produced a finding with an empty or invalid id`,
          `Finding ids must be non-empty strings; fix adapter "${adapter.id}".`,
          { tool: tool.name, finding: positional },
        );
      }
      id = draft.id;
    } else {
      id = `${tool.name}:${index + 1}`;
    }
    if (usedIds.has(id)) {
      throw resultInvalid(
        `Tool "${tool.name}" produced duplicate finding id "${id}"`,
        `Finding ids must be unique within a result; fix adapter "${adapter.id}".`,
        { tool: tool.name, finding: id },
      );
    }
    usedIds.add(id);

    const customLimitations = Array.isArray(draft.limitations)
      ? draft.limitations.filter(
          (text): text is string => typeof text === 'string' && text.trim().length > 0,
        )
      : [];
    const findingLimitations =
      customLimitations.length > 0 ? customLimitations : [...tool.limitations];

    const finding: Finding = {
      id,
      findingType: draft.findingType ?? 'observation',
      kind: draft.kind,
      title: draft.title,
      data: draft.data,
      evidence: draft.evidence as Evidence[],
      limitations: findingLimitations,
      meta: { ...baseMeta },
    };
    if (draft.summary !== undefined) finding.summary = draft.summary;
    if (draft.confidence !== undefined) finding.confidence = draft.confidence;
    if (draft.cwe !== undefined) finding.cwe = draft.cwe;
    if (draft.tags !== undefined) finding.tags = draft.tags;
    if (draft.verification !== undefined) finding.verification = draft.verification;
    if (draft.references !== undefined) finding.references = draft.references;
    if (draft.severity !== undefined) finding.severity = draft.severity;
    if (draft.remediation !== undefined) finding.remediation = draft.remediation;
    if (draft.rule !== undefined) finding.rule = draft.rule;
    findings.push(finding);
  });

  const meta: ResultMeta = {
    target,
    tool: tool.name,
    adapter: adapter.id,
    timestamp,
    wardVersion: version,
    durationMs,
  };
  const result: ToolRunResult = {
    schemaVersion: 1,
    meta,
    findings,
    limitations,
  };
  if (output.summary !== undefined) result.summary = output.summary;
  if (output.data !== undefined) result.data = output.data;
  return validateToolRunResult(result);
}

/** Create a runner with an isolated, single-entry file range cache. */
export function createToolRunner() {
  const cache: RangeCache = {};
  return (request: RunRequest, options: RunOptions = {}): Promise<ToolRunResult> =>
    executeTool(request, options, cache);
}

/** Shared default runner for library and CLI calls. Each MCP server creates its own. */
export const runTool = createToolRunner();

async function executeTool(
  request: RunRequest,
  options: RunOptions,
  cache: RangeCache,
): Promise<ToolRunResult> {
  const startTime = performance.now();

  if (typeof request !== 'object' || request === null) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Run request must be an object',
      hint: 'Call runTool with { target, tool, args? }.',
    });
  }
  const rawTarget: unknown = request.target;
  if (typeof rawTarget !== 'string' || rawTarget.trim().length === 0) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'A non-empty "target" path is required',
      hint: 'Pass a path to a regular file, for example: ward run <tool> ./sample.bin',
      details: { field: 'target' },
    });
  }
  const toolName: unknown = request.tool;
  if (typeof toolName !== 'string' || toolName.trim().length === 0) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'A non-empty "tool" name is required',
      hint: 'Pass a registered tool name such as generic_strings_extract. Run "ward tools" to list tools.',
      details: { field: 'tool' },
    });
  }
  const requestedKind: unknown = request.kind;
  if (
    requestedKind !== undefined &&
    (typeof requestedKind !== 'string' || requestedKind.trim().length === 0)
  ) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: '"kind" must be a non-empty string when provided',
      hint: 'Pass a target kind id such as "generic-file", or omit kind to auto-detect.',
      details: { field: 'kind' },
    });
  }
  const rawArgs: unknown = request.args;
  if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: '"args" must be a JSON object',
      hint: 'Pass tool arguments as a JSON object, for example {"minLength": 4}.',
      details: { field: 'args' },
    });
  }

  const registry = options.registry ?? getDefaultRegistry();
  const now = options.now ?? (() => new Date().toISOString());
  const version = options.version ?? WARD_VERSION;
  const probeExternalTool = options.hasExternalTool ?? hasExecutableOnPath;

  const requestedKindId = typeof requestedKind === 'string' ? requestedKind : undefined;
  if (requestedKindId === undefined) {
    // A tool whose adapter only declares explicit-only kinds (or whose kinds
    // all require an explicit choice) must fail with the same actionable
    // INVALID_ARGUMENT the MCP wrapper returns, before target flow selection
    // can misinterpret a directory target as a non-regular file.
    const knownTool = registry.findTool(toolName);
    if (
      knownTool !== undefined &&
      knownTool.targetKinds.length > 0 &&
      knownTool.targetKinds.every((kind) => kind.requiresExplicitKind === true)
    ) {
      throw missingExplicitKindError(toolName, knownTool.targetKinds);
    }
  }
  const explicitKindRecord =
    requestedKindId !== undefined ? registry.getTargetKind(requestedKindId) : undefined;
  const explicitSource = explicitKindRecord?.kind.source;
  let flow: 'file' | 'directory' | 'url';
  let pathStats: BigIntStats | undefined;
  let pathStatsAbs: string | undefined;
  if (explicitSource === 'url') {
    flow = 'url';
  } else if (explicitSource === 'directory') {
    flow = 'directory';
  } else if (explicitSource === 'path') {
    const absPath = path.resolve(rawTarget);
    const stats = await statTarget(absPath, rawTarget);
    if (stats.isDirectory()) {
      flow = 'directory';
    } else if (stats.isFile()) {
      flow = 'file';
    } else {
      throw new WardError({
        code: 'TARGET_REJECTED',
        message: `Target "${redactTargetLabel(rawTarget)}" is not a regular file or directory`,
        hint: 'Pass a file or directory path.',
        details: {
          target: redactTargetLabel(rawTarget),
          path: redactTargetLabel(absPath),
          kind: explicitKindRecord?.kind.id ?? requestedKindId ?? '',
        },
      });
    }
    pathStats = stats;
    pathStatsAbs = absPath;
  } else if (requestedKindId === undefined && /^https?:\/\//i.test(rawTarget.trim())) {
    flow = 'url';
  } else {
    flow = 'file';
  }

  let locator: string;
  let resolvePath: string;
  let fileInfo: { path: string; stats: BigIntStats } | undefined;
  if (flow === 'file') {
    const absPath = pathStatsAbs ?? path.resolve(rawTarget);
    const stats = pathStats ?? (await statTarget(absPath, rawTarget));
    if (!stats.isFile()) {
      throw new WardError({
        code: 'TARGET_NOT_A_FILE',
        message: `Target "${redactTargetLabel(rawTarget)}" is not a regular file`,
        hint: 'Pass a path to a regular file.',
        details: { target: redactTargetLabel(rawTarget), path: redactTargetLabel(absPath) },
      });
    }
    locator = absPath;
    resolvePath = absPath;
    fileInfo = { path: absPath, stats };
  } else if (flow === 'directory') {
    const absPath = pathStatsAbs ?? path.resolve(rawTarget);
    const stats = pathStats ?? (await statTarget(absPath, rawTarget));
    if (!stats.isDirectory()) {
      throw new WardError({
        code: 'TARGET_REJECTED',
        message: `Target "${redactTargetLabel(rawTarget)}" is not a directory`,
        hint: 'Pass a directory path for this target kind.',
        details: {
          target: redactTargetLabel(rawTarget),
          path: redactTargetLabel(absPath),
          kind: explicitKindRecord?.kind.id ?? requestedKindId ?? '',
        },
      });
    }
    locator = absPath;
    resolvePath = absPath;
  } else {
    locator = rawTarget.trim();
    resolvePath = rawTarget;
  }

  let adapter: TargetAdapter;
  let resolvedKind: TargetKind;
  if (flow === 'url') {
    let resolved: ResolvedAdapter;
    try {
      resolved = await registry.resolveForPath({
        path: resolvePath,
        raw: rawTarget,
        kind: requestedKindId,
      });
    } catch (error) {
      if (
        explicitKindRecord === undefined &&
        isWardError(error) &&
        error.code === 'TARGET_UNSUPPORTED'
      ) {
        const knownKinds = registry.listTargetKinds().map((record) => record.kind.id);
        throw urlTargetUnsupported(rawTarget, knownKinds);
      }
      throw error;
    }
    if (explicitKindRecord === undefined && resolved.kind.source !== 'url') {
      const knownKinds = registry.listTargetKinds().map((record) => record.kind.id);
      throw urlTargetUnsupported(rawTarget, knownKinds);
    }
    adapter = resolved.adapter;
    resolvedKind = resolved.kind;
  } else {
    const resolved = await registry.resolveForPath({
      path: resolvePath,
      raw: rawTarget,
      kind: requestedKindId,
    });
    adapter = resolved.adapter;
    resolvedKind = resolved.kind;
  }

  let validation: { ok: true } | { ok: false; error: unknown };
  try {
    validation = await adapter.validateTarget({
      path: locator,
      kind: resolvedKind.id,
      raw: rawTarget,
    });
  } catch (error) {
    if (isWardError(error)) throw error;
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Target "${redactTargetLabel(rawTarget)}" was rejected by adapter "${adapter.id}": ${redactSecretsInText(errorMessage(error), { extendedAssignments: true })}`,
      hint: 'Check that the target is readable and supported by this adapter.',
      details: {
        target: redactTargetLabel(rawTarget),
        path: redactTargetLabel(locator),
        adapter: adapter.id,
      },
      cause: error,
    });
  }
  if (!validation.ok) {
    if (isWardError(validation.error)) throw validation.error;
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Target "${redactTargetLabel(rawTarget)}" was rejected by adapter "${adapter.id}"`,
      hint: 'Check the target and try again.',
      details: {
        target: redactTargetLabel(rawTarget),
        path: redactTargetLabel(locator),
        adapter: adapter.id,
      },
    });
  }

  const adapterTool = adapter.tools.find((tool) => tool.name === toolName);
  if (adapterTool === undefined) {
    const availableTools = adapter.tools.map((tool) => tool.name).sort(compareStrings);
    const knownElsewhere = registry.findTool(toolName);
    const message =
      knownElsewhere !== undefined
        ? `Tool "${toolName}" is not available for target kind "${resolvedKind.id}"`
        : `Unknown tool "${toolName}"`;
    throw new WardError({
      code: 'TOOL_NOT_FOUND',
      message,
      hint: `Available tools for ${resolvedKind.id}: ${availableTools.join(', ')}. Run "ward tools ${resolvedKind.id}".`,
      details: {
        tool: toolName,
        kind: resolvedKind.id,
        adapter: adapter.id,
        availableTools,
      },
    });
  }

  for (const external of adapter.externalTools) {
    if (external.required !== true) continue;
    let present: boolean;
    try {
      present = await probeExternalTool(external.name);
    } catch (error) {
      if (isWardError(error)) throw error;
      throw new WardError({
        code: 'INTERNAL_ERROR',
        message: `Failed to probe external tool "${external.name}": ${errorMessage(error)}`,
        hint: `Check that "${external.name}" is installed and that PATH can be scanned.`,
        details: { tool: external.name, adapter: adapter.id },
        cause: error,
      });
    }
    if (!present) {
      throw new WardError({
        code: 'MISSING_EXTERNAL_TOOL',
        message: `Required external tool "${external.name}" was not found on PATH`,
        hint: external.installHint,
        details: {
          tool: external.name,
          purpose: external.purpose,
          installHint: external.installHint,
          adapter: adapter.id,
          requestedTool: toolName,
        },
      });
    }
  }

  const validatedArgs = validateToolArgs(adapterTool, rawArgs ?? {});
  let target: TargetRef;
  let fingerprint: RangeCache['last'];
  if (flow === 'file') {
    if (fileInfo === undefined) {
      throw new WardError({
        code: 'INTERNAL_ERROR',
        message: 'File target state was not initialized',
        hint: 'This is a bug in the Ward runner; please report it.',
        details: { target: redactTargetLabel(rawTarget) },
      });
    }
    const { stats } = fileInfo;
    const offset = validatedArgs['offset'];
    let sha256: string;
    if (adapter.supportsFileRanges === true && typeof offset === 'number') {
      const version = fileVersion(stats);
      // Start a fresh pass at offset zero. Skip reuse on filesystems without
      // an inode or with only whole-second change and modification timestamps.
      const reliable =
        stats.ino !== 0n &&
        (stats.mtimeNs % 1_000_000_000n !== 0n || stats.ctimeNs % 1_000_000_000n !== 0n);
      const previous = cache.last;
      cache.last = undefined;
      if (offset > 0 && reliable && previous?.version === version) {
        sha256 = previous.sha256;
      } else {
        sha256 = await computeSha256(fileInfo.path, rawTarget);
        await checkFileVersion(locator, rawTarget, version);
      }
      fingerprint = { version, sha256 };
    } else {
      sha256 = await computeSha256(fileInfo.path, rawTarget);
    }
    target = {
      path: locator,
      kind: resolvedKind.id,
      adapter: adapter.id,
      sizeBytes: Number(stats.size),
      sha256,
    };
  } else {
    target = {
      path: locator,
      kind: resolvedKind.id,
      adapter: adapter.id,
    };
  }
  const timestamp = now();

  let output: ToolOutput;
  try {
    output = await adapter.execute(adapterTool.name, { target, args: validatedArgs, timestamp });
  } catch (error) {
    if (isWardError(error)) throw error;
    const message = errorMessage(error);
    throw new WardError({
      code: 'TOOL_EXECUTION_FAILED',
      message: `Tool "${adapterTool.name}" failed: ${message}`,
      hint: `This is likely a bug in adapter "${adapter.id}". Re-run with --json for the error details.`,
      details: { tool: adapterTool.name, adapter: adapter.id, cause: message },
      cause: error,
    });
  }

  if (fingerprint) await checkFileVersion(locator, rawTarget, fingerprint.version);

  // The adapter received the raw locator for disk/network access, but the
  // reported TargetRef (result meta and every finding meta) never exposes
  // secret-like path labels or URL credentials.
  const reportedTarget: TargetRef = {
    ...target,
    path: redactTargetLabel(target.path),
  };
  const elapsed = performance.now() - startTime;
  const durationMs = Number.isFinite(elapsed) ? Math.max(0, Math.round(elapsed)) : 0;
  const result = finalizeResult({
    output,
    tool: adapterTool,
    adapter,
    target: reportedTarget,
    timestamp,
    durationMs,
    version,
  });
  if (fingerprint) cache.last = fingerprint;
  return result;
}
