import { access, constants as fsConstants, stat } from 'node:fs/promises';
import path from 'node:path';
import { WardError, isWardError } from '../../core/errors.js';
import type {
  Evidence,
  FindingDraft,
  JsonObject,
  TargetAdapter,
  TargetInput,
  TargetValidation,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
} from '../../core/types.js';
import { evaluateRules } from '../../rules/engine.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type {
  GoBinaryBuildInfoFactData,
  GoBinaryBuildSettingFactData,
  GoBinaryModuleFactData,
} from '../../rules/facts.js';
import type { RuleFact } from '../../rules/types.js';
import { readIntegerArg, readRulesSelectionArg } from '../shared/args.js';
import { maskSecret, redactSecretsInJsonValue, redactSecretsInText } from '../shared/secrets.js';
import { boundSnippetsInJsonValue, boundText } from '../shared/text.js';
import { inspectGoBinary, isGoBinaryParseError } from './parser.js';
import type {
  GoBinaryBuildInfoParse,
  GoBinaryContainerFormat,
  GoBinaryExecutableFormat,
  GoBinaryParseError,
  GoBinaryParseResult,
  GoBinarySliceResult,
} from './parser.js';
import {
  DEFAULT_MAX_BUILDINFO_BYTES,
  DEFAULT_MAX_FIELD_LENGTH,
  DEFAULT_MAX_MODULES,
} from './types.js';

/** Adapter id. */
export const GO_BINARY_ADAPTER_ID = 'go-binary';
/** Target kind id (single regular file, explicit kind). */
export const GO_BINARY_KIND = 'go-binary';
/** Tool name. */
export const GO_BINARY_TOOL = 'go_binary_audit';
/** Rule pack id. */
export const GO_BINARY_PACK_ID = 'go-binary';
/** Rule pack version. */
export const GO_BINARY_PACK_VERSION = '1.0.0';
/** Default module record limit. */
export const DEFAULT_GO_BINARY_MAX_MODULES = DEFAULT_MAX_MODULES;
/** Maximum accepted `maxModules` value (schema bound). */
export const MAX_GO_BINARY_MODULES = 5000;
/** Maximum observation findings emitted per run. */
export const MAX_GO_BINARY_OBSERVATIONS = 2000;
/** Maximum adapter-level field value length (data fields, paths, titles). */
export const MAX_GO_BINARY_FIELD_LENGTH = 200;
/** Maximum parse error summary entries retained in output.data. */
export const MAX_GO_BINARY_PARSE_ERROR_DETAILS = 50;
/** Exact run limitation when the observation cap is reached. */
export const GO_BINARY_OBSERVATION_CAP_LIMITATION =
  'Observation limit (2000) reached; remaining findings were not recorded.';

const RULES_DESCRIPTION =
  'Rule selection: omit or "default" runs all 6 built-in rule packs (147 rules; only the go-binary pack matches go-binary.* facts from this tool, so other packs evaluate with no matches); "none" returns observations only (rulesEvaluated=0, rulePacks=[]); a pack id (e.g. "go-binary"), a rule id (e.g. "go-binary.replace.local-path"), or an array of pack/rule ids selects specific rules. Unknown ids fail with INVALID_ARGUMENT and list available ids in details.availablePacks/details.availableRules.';

function rulesProperty(): JsonObject {
  return {
    description: RULES_DESCRIPTION,
    oneOf: [
      { type: 'string', minLength: 1 },
      {
        type: 'array',
        minItems: 1,
        maxItems: 50,
        items: { type: 'string', minLength: 1 },
      },
    ],
  };
}

function goBinaryInputSchema(): JsonObject {
  return {
    type: 'object',
    additionalProperties: false,
    properties: {
      rules: rulesProperty(),
      maxModules: {
        type: 'integer',
        minimum: 1,
        maximum: MAX_GO_BINARY_MODULES,
        default: DEFAULT_GO_BINARY_MAX_MODULES,
        description:
          'Maximum number of module/replace records collected from the inline buildinfo modinfo (default 1000; range 1-5000). Reaching the cap stops module collection, sets data.truncated=true and adds an explicit run limitation; buildinfo/modinfo byte caps, field length caps and the 2000-observation cap remain fixed static limits.',
      },
    },
  };
}

const AUDIT_RETURNS = [
  'findings: observation findings with deterministic ids followed by optional rule-backed conclusions. Observations (findingType "observation") use kinds go-binary.buildinfo, go-binary.build-setting and go-binary.module with ids go_binary_audit:obs:buildinfo, go_binary_audit:obs:setting-<n> and go_binary_audit:obs:module-<n> (independent 1-based counters per parseable slice; for fat Mach-O the primary slice uses these unsuffixed ids and other parseable slices use go_binary_audit:obs:slice-<sliceIndex>-buildinfo / slice-<sliceIndex>-setting-<n> / slice-<sliceIndex>-module-<n>), emitted in deterministic order: buildinfo first, then build settings in modinfo order, then module records (main, dependency and replace) in modinfo order.',
  'go-binary.buildinfo data = { container (elf | macho | macho-fat | pe), format (elf | macho | pe), bits (32 | 64), endianness (little | big), sliceIndex (number or null), arch (string or null), section (bounded safe label or null for fallback scan), sectionSource (named-section | fallback-scan), sectionOffset (containing section start, absolute file offset), fileOffset (buildinfo magic, absolute file offset), length (bytes consumed from magic through parsed buildinfo/modinfo), toolchain (bounded/redacted), modinfoPresent, packagePath (bounded/redacted or null), mainModulePath (bounded/redacted or null), moduleCount, dependencyCount, replaceCount, buildSettingCount, hasTrimpath, vcsRevisionPresent, vcsModified (boolean or null), truncated }.',
  'go-binary.build-setting data = { key, value } (both bounded <= 200 and secret-redacted/masked; raw -ldflags/-X values and sensitive assignments such as custom.password=... never appear raw).',
  'go-binary.module data = { role (main | dependency | replace), path, version, sum (string or null), replaced, replacesPath (string or null), replacesVersion (string or null), localPath, truncated }; all string fields are bounded <= 200 and secret-redacted/masked.',
  'Evidence: every observation carries at least one kind file evidence entry with source = redacted single-file basename, offset/length = absolute byte range in the target file (from the parser; record ranges for settings/modules, magic-through-consumed-data range for buildinfo), snippet bounded <= 200 characters after redaction (buildinfo uses a safe descriptive summary, never raw binary bytes; setting/module snippets are redacted record text), a bounded redacted note <= 200 characters, and extra = { container, slice? (fat Mach-O slice index), section, sectionSource, sectionStart (absolute containing section start), sectionOffset (record offset relative to sectionStart), record (buildinfo | build-setting | mod | dep | replace) } plus record-specific key/value/path offsets where applicable. Raw secrets never appear in evidence, data, titles, summaries, limitations, metadata or errors. One RuleFact { kind: observation.kind, observationId: id, data: observation.data } exists per observation.',
  'Rule conclusions (findingType "conclusion") have ids go_binary_audit:rule:<rule-id>[:<n>], rule { id, pack: "go-binary", version: "1.0.0" }, cwe, severity, confidence, remediation, verification, limitations, references to observation ids in the same result and copied evidence; conclusion data deep-equals the matched observation data (five unverified heuristic rules: toolchain.old, build.missing-trimpath, vcs.modified, vcs.missing, replace.local-path).',
  'output.data = { targetKind: "go-binary", container, sliceIndex (primary fat Mach-O slice index or null), buildInfoFound, toolchain, moduleCount, dependencyCount, replaceCount, buildSettingCount, observations: { buildinfo, settings, modules } (emitted observation counts across all parseable slices), parseErrors (count of record-level parse issues plus skipped fat slices), parseErrorDetails (bounded redacted summary list up to 50 entries: { sliceIndex, code, offset, length, sectionOffset, message }), truncated, maxModules, slices? (fat Mach-O only: per-slice { sliceIndex, arch, parseable, toolchain, moduleCount, dependencyCount, replaceCount, buildSettingCount, parseErrors, skippedReason }), rulePacks: [{ id, version }], rulesEvaluated, rulesMatched }. moduleCount/dependencyCount/replaceCount/buildSettingCount/toolchain mirror the primary slice. rules:"none" yields rulePacks [], rulesEvaluated 0 and rulesMatched 0.',
  'output.summary = deterministic counts: container, section, buildinfo offset/length, toolchain, module/dependency/replace/setting/parse-error counts, truncation, selected rule packs, rules evaluated/matched and conclusion count. Observations are capped at 2000 per run; exceeding the cap sets data.truncated=true and adds the run limitation "Observation limit (2000) reached; remaining findings were not recorded."',
  'Target errors use TARGET_REJECTED with an actionable hint for non-Go, unsupported container formats (wasm/Plan 9/XCOFF), pre-Go 1.18 pointer layouts, malformed/truncated containers or buildinfo, missing buildinfo magic and buildinfo blobs over the 4 MiB cap; runner-level checks handle missing paths (TARGET_NOT_FOUND) and directories (TARGET_NOT_A_FILE). Error messages, hints, details and target labels are secret-redacted and bound.',
].join(' ');

const GO_BINARY_LIMITATIONS = [
  'Local read-only offline static analysis only: only local file bytes are read through bounded random-access ranges; no network connections, host probing, port scanning, live checks, file writes, command execution, target modification or execution of the target binary are performed, and no external tools (go version -m, strings, objdump, readelf, otool, ...) are invoked.',
  'Supports only Go 1.18+ inline buildinfo in ELF (32/64-bit, little/big endian), Mach-O (32/64-bit, including fat/universal per-slice) and PE (PE32/PE32+) single regular-file targets; pre-Go 1.18 pointer-based layouts are rejected, and wasm, Plan 9, XCOFF, packed/packed-stripped binaries, custom wrappers and other containers are unsupported (TARGET_REJECTED with an actionable hint, never a silent empty result).',
  'Static buildinfo parsing only: no disassembly, symbol table, DWARF, pclntab/function inventory, control-flow analysis or runtime verification; no validation of module versions, sums, checksums or package contents; no CVE/vulnerability matching or SCA claim; the module list is static build metadata, not a complete SBOM and does not reflect dynamic loading, plugins, shared libraries, indirect/runtime dependencies or build-time only dependencies.',
  'Build metadata can be absent or altered by -buildvcs=false, custom toolchains (gccgo/tinygo), stripping, custom linker scripts, binary patchers or packers; named buildinfo sections are preferred and a bounded magic fallback scan is used otherwise; malformed or unknown modinfo records are skipped and counted in data.parseErrors/parseErrorDetails instead of crashing.',
  'Secret and path safety: build settings (for example -ldflags -X values or sensitive key assignments), module paths/versions/sums, URL credentials and replace paths may contain secrets or internal paths; all output fields, snippets <= 200 characters, notes, titles, summaries, limitations and error messages/hints/details are secret-redacted/masked and bounded, and raw values are never emitted. Redaction is pattern-based and not a full secret scanner; use generic_secret_scan on the same file for classified secret checks, and never treat redacted output as proof that no secrets exist.',
  'Fixed limits: buildinfo blob budget 4 MiB (maxBuildInfoBytes), fallback magic scan 64 MiB (maxFallbackScanBytes), parser field length cap 4096 (adapter output fields bounded to <= 200), module/replace collection controlled by maxModules (1..5000, default 1000), at most 2000 observations and 50 parseErrorDetails per run; reaching any cap sets data.truncated=true and adds a run limitation, and truncated output is not proof that omitted records or issues do not exist.',
  'Fat/universal Mach-O: every slice is parsed in fat table order; parseable slices emit observations (primary slice uses unsuffixed ids, other slices use slice-<index>- prefixes) and skipped slices are recorded in data.parseErrors/parseErrorDetails, data.slices and limitations; top-level output.data toolchain/counts mirror the primary (first parseable) slice.',
  'Rules are static heuristic, unverified claims derived from parsed facts (go-binary pack version 1.0.0): the old-toolchain baseline is < Go 1.22 and does not consider backports or devel/gccgo/tinygo versions; missing-trimpath requires modinfoPresent; vcs.missing reflects absent vcs.revision metadata even when VCS stamping was intentionally disabled; local replace paths may be intentional development configuration; no rule claims a vulnerability or exploitability.',
  'Only a single regular file target is supported and the go-binary target kind is explicit (--kind go-binary); directories, multiple binaries, wildcard/glob targets and automatic detection of Go binaries are not supported (generic-file tools keep working for raw strings/secret scans).',
  'Missing modinfo still yields the buildinfo observation (modinfoPresent=false) with a limitation; missing-trimpath is not evaluated without modinfo; binary buildinfo evidence uses a safe descriptive snippet instead of raw binary bytes, and binary content is not decoded or interpreted beyond the Go buildinfo structure.',
  'Rule-backed conclusions are controlled by the rules argument; observations always remain first and conclusions reference observation ids in the same result with copied evidence. Use generic_strings_extract or generic_secret_scan for raw printable strings or secret-focused analysis; go_binary_audit does not modify or execute the target.',
];

export const goBinaryAuditTool: ToolDescriptor = {
  name: GO_BINARY_TOOL,
  description:
    'Read-only, local, offline static audit of a single local Go executable passed with --kind go-binary: parses Go 1.18+ inline buildinfo inside ELF, Mach-O (including fat/universal slices) or PE binaries via bounded random-access reads, emitting deterministic observations for the buildinfo summary, build settings (CGO_ENABLED, GOOS/GOARCH, -trimpath, vcs.*, -ldflags, ...), main/dependency modules and replace records with absolute file-offset evidence and secret-redacted bounded values. Optionally appends heuristic rule conclusions from the go-binary rule pack (old toolchain, missing -trimpath, modified/missing VCS provenance, local-path replace). Use it for authorized static review of Go binaries/SBOM style metadata; it never executes or modifies targets, never calls external tools (go version -m/strings/objdump), never connects to the network and performs no disassembly or CVE matching. Pass rules:"none" for observations only.',
  returns: AUDIT_RETURNS,
  inputSchema: goBinaryInputSchema(),
  limitations: GO_BINARY_LIMITATIONS,
  readOnly: true,
};

function redact(value: string): string {
  return redactSecretsInText(value, { extendedAssignments: true });
}

function boundField(value: string, maxLength = MAX_GO_BINARY_FIELD_LENGTH): string {
  return boundText(redact(value), maxLength);
}

function boundNote(value: string, maxLength = MAX_GO_BINARY_FIELD_LENGTH): string {
  return boundText(redact(value).replace(/\s+/g, ' ').trim(), maxLength);
}

const SAFE_SECTION_LABELS: ReadonlySet<string> = new Set([
  '.go.buildinfo',
  '.go.buil',
  '.gobuild',
  '.gobuildinfo',
  '__go_buildinfo',
  '.data',
  '.text',
  '.rdata',
  '.rodata',
  '.bss',
  '.idata',
  '.rsrc',
  '.reloc',
]);

/**
 * Only expose recognized/safe section names in output; arbitrary raw 8-byte
 * PE section names (untrusted bytes) become a neutral placeholder so they can
 * never leak into data, evidence, summaries or limitations.
 */
function safeSectionLabel(value: string | null): string | null {
  if (value === null) return null;
  if (SAFE_SECTION_LABELS.has(value)) return value;
  return 'other-section';
}

function sanitizeLabel(value: string | null, maxLength = 64): string | null {
  if (value === null) return null;
  let cleaned = '';
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    cleaned += code < 0x20 || code > 0x7e ? '?' : char;
  }
  return boundField(cleaned, maxLength);
}

function errnoCode(error: unknown): string | undefined {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' ? code : undefined;
}

function sanitizeAdapterError(error: WardError): WardError {
  const message = redact(error.message);
  const hint = error.hint === undefined ? undefined : redact(error.hint);
  const details =
    error.details === undefined
      ? undefined
      : redactSecretsInJsonValue(error.details, { extendedAssignments: true });
  if (
    message === error.message &&
    hint === error.hint &&
    JSON.stringify(details) === JSON.stringify(error.details)
  ) {
    return error;
  }
  return new WardError({ code: error.code, message, hint, details, cause: error });
}

function safeTargetLabel(value: string): string {
  return boundText(redact(value), 300);
}

function unsupportedKindError(raw: string, kind: string): WardError {
  const label = safeTargetLabel(raw);
  return new WardError({
    code: 'TARGET_REJECTED',
    message: 'Unsupported go-binary target kind "' + boundText(redact(kind), 80) + '"',
    hint: 'Use target kind go-binary with a single regular ELF, Mach-O (including fat/universal) or PE Go 1.18+ binary file.',
    details: { target: label, kind: 'go-binary', requestedKind: boundText(redact(kind), 80) },
  });
}

function missingFileError(raw: string): WardError {
  const label = safeTargetLabel(raw);
  return new WardError({
    code: 'TARGET_NOT_FOUND',
    message: 'Target "' + label + '" does not exist',
    hint: 'Check the path and try again.',
    details: { target: label, kind: GO_BINARY_KIND },
  });
}

function notAFileError(raw: string): WardError {
  const label = safeTargetLabel(raw);
  return new WardError({
    code: 'TARGET_NOT_A_FILE',
    message: 'Target "' + label + '" is not a regular file',
    hint: 'Pass a path to a single regular ELF, Mach-O (including fat/universal) or PE Go 1.18+ binary file.',
    details: { target: label, kind: GO_BINARY_KIND },
  });
}

function mapParseError(error: GoBinaryParseError, raw: string, absPath: string): WardError {
  const label = safeTargetLabel(raw);
  const safePath = boundText(redact(absPath), 500);
  const message = boundText(redact(error.message), 500);
  const hint = boundText(redact(error.hint), 700);
  const details: JsonObject = {
    target: label,
    path: safePath,
    kind: GO_BINARY_KIND,
    reason: error.code,
  };
  const reasonDetail = error.details?.detail;
  if (typeof reasonDetail === 'string') details['reasonDetail'] = boundField(reasonDetail, 120);
  const format = error.details?.format;
  if (typeof format === 'string') details['format'] = boundField(format, 80);
  for (const key of ['offset', 'length', 'limit'] as const) {
    const value = error.details?.[key];
    if (typeof value === 'number' && Number.isFinite(value)) details[key] = value;
  }

  if (error.code === 'file-open-failed' && error.details?.code === 'ENOENT') {
    return new WardError({
      code: 'TARGET_NOT_FOUND',
      message: 'Target "' + label + '" does not exist',
      hint: 'Check the path and try again.',
      details,
      cause: error,
    });
  }
  if (error.code === 'not-a-file') {
    return new WardError({
      code: 'TARGET_NOT_A_FILE',
      message: 'Target "' + label + '" is not a regular file',
      hint: 'Pass a path to a single regular ELF, Mach-O (including fat/universal) or PE Go 1.18+ binary file.',
      details,
      cause: error,
    });
  }
  if (error.code === 'invalid-options') {
    return new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Invalid go_binary_audit parser option: ' + message,
      hint,
      details,
      cause: error,
    });
  }
  return new WardError({
    code: 'TARGET_REJECTED',
    message: 'Target "' + label + '" cannot be analyzed as a Go binary: ' + message,
    hint,
    details,
    cause: error,
  });
}

async function validateGoBinaryTarget(input: TargetInput): Promise<TargetValidation> {
  if (input.kind !== GO_BINARY_KIND) {
    return { ok: false, error: unsupportedKindError(input.raw, input.kind) };
  }
  let stats;
  try {
    stats = await stat(input.path);
  } catch (error) {
    const code = errnoCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return { ok: false, error: missingFileError(input.raw) };
    }
    const label = safeTargetLabel(input.raw);
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'Target "' + label + '" could not be inspected' + (code ? ' (' + code + ')' : ''),
        hint: 'Check the target permissions and try again.',
        details: {
          target: label,
          path: boundText(redact(input.path), 500),
          kind: GO_BINARY_KIND,
        },
        cause: error,
      }),
    };
  }
  if (!stats.isFile()) {
    return { ok: false, error: notAFileError(input.raw) };
  }
  try {
    await access(input.path, fsConstants.R_OK);
  } catch (error) {
    const label = safeTargetLabel(input.raw);
    const code = errnoCode(error);
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'Target "' + label + '" is not readable' + (code ? ' (' + code + ')' : ''),
        hint: 'Make the Go binary readable by the current user and retry.',
        details: {
          target: label,
          path: boundText(redact(input.path), 500),
          kind: GO_BINARY_KIND,
        },
        cause: error,
      }),
    };
  }
  try {
    await inspectGoBinary(input.path);
  } catch (error) {
    if (isGoBinaryParseError(error)) {
      return { ok: false, error: mapParseError(error, input.raw, input.path) };
    }
    throw error;
  }
  return { ok: true };
}

interface ParseUnit {
  sliceIndex: number | null;
  arch: string | null;
  bits: 32 | 64;
  endianness: 'little' | 'big';
  format: GoBinaryExecutableFormat;
  container: GoBinaryContainerFormat;
  buildInfo: GoBinaryBuildInfoParse;
  isPrimary: boolean;
}

interface EmittedSliceSummary {
  sliceIndex: number | null;
  arch: string | null;
  parseable: boolean;
  toolchain: string | null;
  moduleCount: number;
  dependencyCount: number;
  replaceCount: number;
  buildSettingCount: number;
  parseErrors: number;
  skippedReason: string | null;
}

interface ObservationSink {
  observations: FindingDraft[];
  facts: RuleFact[];
  counts: { buildinfo: number; settings: number; modules: number };
  capReached: boolean;
}

function countModules(buildInfo: GoBinaryBuildInfoParse): {
  moduleCount: number;
  dependencyCount: number;
  replaceCount: number;
} {
  let dependencyCount = 0;
  let replaceCount = 0;
  for (const record of buildInfo.modules) {
    if (record.role === 'dependency') dependencyCount += 1;
    else if (record.role === 'replace') replaceCount += 1;
  }
  return { moduleCount: buildInfo.modules.length, dependencyCount, replaceCount };
}

function buildInfoFlags(buildInfo: GoBinaryBuildInfoParse): {
  hasTrimpath: boolean;
  vcsRevisionPresent: boolean;
  vcsModified: boolean | null;
} {
  let hasTrimpath = false;
  let vcsRevisionPresent = false;
  let vcsModified: boolean | null = null;
  for (const setting of buildInfo.settings) {
    if (setting.key === '-trimpath') {
      const value = setting.value.trim().toLowerCase();
      if (value === 'true' || value === '') hasTrimpath = true;
    } else if (setting.key === 'vcs.revision') {
      if (setting.value.trim().length > 0) vcsRevisionPresent = true;
    } else if (setting.key === 'vcs.modified') {
      const value = setting.value.trim().toLowerCase();
      if (value === 'true') vcsModified = true;
      else if (value === 'false') vcsModified = false;
    }
  }
  return { hasTrimpath, vcsRevisionPresent, vcsModified };
}

function redactedSetting(setting: { key: string; value: string }): {
  key: string;
  value: string;
  line: string;
} {
  const raw = 'build\t' + setting.key + '=' + setting.value;
  const lineRedacted = redact(raw);
  const body = lineRedacted.startsWith('build\t')
    ? lineRedacted.slice('build\t'.length)
    : lineRedacted;
  const equals = body.indexOf('=');
  const keyPart = equals >= 0 ? body.slice(0, equals) : redact(setting.key);
  const valuePart = equals >= 0 ? body.slice(equals + 1) : redact(setting.value);
  return {
    key: boundField(redact(keyPart)),
    value: boundField(redact(valuePart)),
    line: boundText(lineRedacted, 200),
  };
}

function moduleVerb(role: 'main' | 'dependency' | 'replace'): string {
  if (role === 'main') return 'mod';
  if (role === 'dependency') return 'dep';
  return '=>';
}

function redactedModule(record: {
  role: 'main' | 'dependency' | 'replace';
  path: string;
  version: string;
  sum: string | null;
  localPath: boolean;
}): { path: string; version: string; sum: string | null; line: string } {
  const localPath = record.role === 'replace' && record.localPath;
  // Local filesystem replace targets are masked with the shared maskSecret
  // form (not merely pattern-redacted) so arbitrary local path components and
  // build-machine layout never appear in data or snippets.
  const effectivePath = localPath ? maskSecret(redact(record.path)) : record.path;
  const fields = [effectivePath, record.version];
  if (record.sum !== null) fields.push(record.sum);
  const rawLine = moduleVerb(record.role) + '\t' + fields.join('\t');
  const lineRedacted = redact(rawLine);
  const parts = lineRedacted.split('\t');
  const pathPart = parts[1] ?? redact(record.path);
  const versionPart = parts[2] ?? redact(record.version);
  const sumPart = record.sum === null ? null : (parts[3] ?? redact(record.sum));
  return {
    path: boundField(redact(pathPart)),
    version: boundField(redact(versionPart)),
    sum: sumPart === null ? null : boundField(redact(sumPart)),
    line: boundText(lineRedacted, 200),
  };
}

function sectionExtra(unit: ParseUnit, section: string | null): JsonObject {
  const extra: JsonObject = {
    container: unit.container,
    section,
    sectionSource: unit.buildInfo.sectionSource,
    sectionStart: unit.buildInfo.sectionOffset,
  };
  if (unit.sliceIndex !== null) extra['slice'] = unit.sliceIndex;
  return extra;
}

function buildInfoObservationData(
  unit: ParseUnit,
  toolchain: string,
  section: string | null,
): GoBinaryBuildInfoFactData {
  const bi = unit.buildInfo;
  const counts = countModules(bi);
  const flags = buildInfoFlags(bi);
  return {
    container: unit.container,
    format: unit.format,
    bits: unit.bits,
    endianness: unit.endianness,
    sliceIndex: unit.sliceIndex,
    arch: unit.arch === null ? null : (sanitizeLabel(unit.arch, 32) ?? null),
    section,
    sectionSource: bi.sectionSource,
    sectionOffset: bi.sectionOffset,
    fileOffset: bi.fileOffset,
    length: bi.length,
    toolchain,
    modinfoPresent: bi.modinfoPresent,
    packagePath: bi.packagePath === null ? null : boundField(bi.packagePath.value),
    mainModulePath: bi.mainModule === null ? null : boundField(bi.mainModule.path),
    moduleCount: counts.moduleCount,
    dependencyCount: counts.dependencyCount,
    replaceCount: counts.replaceCount,
    buildSettingCount: bi.settings.length,
    hasTrimpath: flags.hasTrimpath,
    vcsRevisionPresent: flags.vcsRevisionPresent,
    vcsModified: flags.vcsModified,
    truncated: bi.truncated,
  };
}

function emitUnitObservations(params: {
  unit: ParseUnit;
  sourceLabel: string;
  sink: ObservationSink;
}): void {
  const { unit, sourceLabel, sink } = params;
  const bi = unit.buildInfo;
  const counts = countModules(bi);
  const section = safeSectionLabel(bi.section);
  const sectionLabel = section ?? 'fallback-scan';
  const toolchain = boundField(bi.toolchain.value);
  const prefix = unit.isPrimary
    ? GO_BINARY_TOOL + ':obs:'
    : GO_BINARY_TOOL + ':obs:slice-' + String(unit.sliceIndex ?? 0) + '-';

  const canEmit = (): boolean => {
    if (sink.observations.length >= MAX_GO_BINARY_OBSERVATIONS) {
      sink.capReached = true;
      return false;
    }
    return true;
  };

  if (canEmit()) {
    const data = buildInfoObservationData(unit, toolchain, section);
    const recordOffset = bi.fileOffset - bi.sectionOffset;
    const extra = sectionExtra(unit, section);
    extra['sectionOffset'] = recordOffset;
    extra['record'] = 'buildinfo';
    extra['fileOffset'] = bi.fileOffset;
    const summary =
      'Go buildinfo in ' +
      sectionLabel +
      ' at file offset ' +
      String(bi.fileOffset) +
      ' (' +
      String(bi.length) +
      ' byte(s)); toolchain ' +
      toolchain +
      '; ' +
      String(counts.moduleCount) +
      ' module record(s), ' +
      String(bi.settings.length) +
      ' build setting(s).';
    const evidence: Evidence = {
      kind: 'file',
      source: sourceLabel,
      offset: bi.fileOffset,
      length: bi.length,
      snippet: boundText(redact('Go buildinfo ' + sectionLabel + ' toolchain ' + toolchain), 200),
      note: boundNote(
        'Go 1.18+ inline buildinfo magic, 32-byte header and inline strings in ' +
          sectionLabel +
          '; section starts at file offset ' +
          String(bi.sectionOffset) +
          '.',
      ),
      extra,
    };
    const draft: FindingDraft = {
      id: prefix + 'buildinfo',
      findingType: 'observation',
      kind: FACT_KINDS.GO_BINARY_BUILDINFO,
      title: boundField('Go buildinfo: toolchain ' + toolchain),
      summary: boundText(redact(summary), 600),
      data: data as unknown as JsonObject,
      evidence: [evidence],
      tags: ['go-binary', 'buildinfo'],
    };
    sink.observations.push(draft);
    sink.facts.push({
      kind: FACT_KINDS.GO_BINARY_BUILDINFO,
      observationId: draft.id as string,
      data: draft.data as JsonObject,
    });
    sink.counts.buildinfo += 1;
  }

  let settingNumber = 0;
  for (const setting of bi.settings) {
    settingNumber += 1;
    if (!canEmit()) continue;
    const redacted = redactedSetting(setting);
    const data: GoBinaryBuildSettingFactData = { key: redacted.key, value: redacted.value };
    const extra = sectionExtra(unit, section);
    extra['sectionOffset'] = setting.sectionOffset;
    extra['record'] = 'build-setting';
    extra['keyOffset'] = setting.keyOffset;
    extra['valueOffset'] = setting.valueOffset;
    const evidence: Evidence = {
      kind: 'file',
      source: sourceLabel,
      offset: setting.offset,
      length: setting.length,
      snippet: redacted.line,
      note: boundNote(
        'Go build setting record in ' +
          sectionLabel +
          ' (key at section offset ' +
          String(setting.keySectionOffset) +
          ', value at section offset ' +
          String(setting.valueSectionOffset) +
          ').',
      ),
      extra,
    };
    const draft: FindingDraft = {
      id: prefix + 'setting-' + String(settingNumber),
      findingType: 'observation',
      kind: FACT_KINDS.GO_BINARY_BUILD_SETTING,
      title: boundField('Go build setting: ' + redacted.key),
      summary: boundText(
        redact(
          'Build setting ' + redacted.key + '=' + redacted.value + ' (secret-redacted, bounded).',
        ),
        300,
      ),
      data: data as unknown as JsonObject,
      evidence: [evidence],
      tags: ['go-binary', 'build-setting'],
    };
    sink.observations.push(draft);
    sink.facts.push({
      kind: FACT_KINDS.GO_BINARY_BUILD_SETTING,
      observationId: draft.id as string,
      data: draft.data as JsonObject,
    });
    sink.counts.settings += 1;
  }

  let moduleNumber = 0;
  for (const record of bi.modules) {
    moduleNumber += 1;
    if (!canEmit()) continue;
    const redacted = redactedModule(record);
    const replacesPath = record.replaces === null ? null : boundField(redact(record.replaces.path));
    const replacesVersion =
      record.replaces === null ? null : boundField(redact(record.replaces.version));
    const data: GoBinaryModuleFactData = {
      role: record.role,
      path: redacted.path,
      version: redacted.version,
      sum: redacted.sum,
      replaced: record.replaced,
      replacesPath,
      replacesVersion,
      localPath: record.localPath,
      truncated: record.truncated,
    };
    const extra = sectionExtra(unit, section);
    extra['sectionOffset'] = record.sectionOffset;
    extra['record'] = moduleVerb(record.role);
    extra['pathOffset'] = record.fields.path.offset;
    extra['versionOffset'] = record.fields.version.offset;
    extra['sumOffset'] = record.fields.sum === null ? null : record.fields.sum.offset;
    const evidence: Evidence = {
      kind: 'file',
      source: sourceLabel,
      offset: record.offset,
      length: record.length,
      snippet: redacted.line,
      note: boundNote(
        'Go module record (' +
          record.role +
          ') in ' +
          sectionLabel +
          ' at section offset ' +
          String(record.sectionOffset) +
          '.',
      ),
      extra,
    };
    const draft: FindingDraft = {
      id: prefix + 'module-' + String(moduleNumber),
      findingType: 'observation',
      kind: FACT_KINDS.GO_BINARY_MODULE,
      title: boundField('Go module (' + record.role + '): ' + redacted.path),
      summary: boundText(
        redact(
          'Module ' +
            record.role +
            ': ' +
            redacted.path +
            ' ' +
            redacted.version +
            (redacted.sum === null ? '' : ' ' + redacted.sum) +
            (record.replaces === null
              ? ''
              : ' replaces ' + (replacesPath ?? '') + ' ' + (replacesVersion ?? '')) +
            (record.localPath ? ' (local path)' : '') +
            '.',
        ),
        400,
      ),
      data: data as unknown as JsonObject,
      evidence: [evidence],
      tags: ['go-binary', 'module', record.role],
    };
    sink.observations.push(draft);
    sink.facts.push({
      kind: FACT_KINDS.GO_BINARY_MODULE,
      observationId: draft.id as string,
      data: draft.data as JsonObject,
    });
    sink.counts.modules += 1;
  }
}

function sliceSummary(slice: GoBinarySliceResult): EmittedSliceSummary {
  const bi = slice.buildInfo;
  const counts =
    bi === null ? { moduleCount: 0, dependencyCount: 0, replaceCount: 0 } : countModules(bi);
  return {
    sliceIndex: slice.sliceIndex,
    arch: sanitizeLabel(slice.arch, 32),
    parseable: bi !== null,
    toolchain: bi === null ? null : boundField(bi.toolchain.value),
    moduleCount: counts.moduleCount,
    dependencyCount: counts.dependencyCount,
    replaceCount: counts.replaceCount,
    buildSettingCount: bi === null ? 0 : bi.settings.length,
    parseErrors: bi === null ? 1 : bi.parseErrors.length,
    skippedReason: slice.skippedReason,
  };
}

function pushLimitation(list: string[], text: string): void {
  const bound = boundText(redact(text).replace(/\s+/g, ' ').trim(), 500);
  if (bound.length > 0 && !list.includes(bound)) list.push(bound);
}

async function executeGoBinaryAudit(context: ToolContext): Promise<ToolOutput> {
  const selection = readRulesSelectionArg(context.args);
  const maxModules = readIntegerArg(context.args, 'maxModules', DEFAULT_GO_BINARY_MAX_MODULES);
  if (!Number.isInteger(maxModules) || maxModules < 1 || maxModules > MAX_GO_BINARY_MODULES) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message:
        'Tool argument "maxModules" must be an integer between 1 and ' +
        String(MAX_GO_BINARY_MODULES),
      hint: 'Pass maxModules as an integer in range 1..5000 (default 1000).',
      details: { field: 'maxModules', minimum: 1, maximum: MAX_GO_BINARY_MODULES },
    });
  }
  if (context.target.kind !== GO_BINARY_KIND) {
    throw unsupportedKindError(context.target.path, context.target.kind);
  }
  const absPath = context.target.path;
  let parsed: GoBinaryParseResult;
  try {
    parsed = await inspectGoBinary(absPath, { maxModules });
  } catch (error) {
    if (isGoBinaryParseError(error)) throw mapParseError(error, absPath, absPath);
    throw error;
  }

  const sourceLabel =
    boundText(redact(path.basename(absPath)), 200).trim().length > 0
      ? boundText(redact(path.basename(absPath)), 200)
      : 'go-binary';

  const sink: ObservationSink = {
    observations: [],
    facts: [],
    counts: { buildinfo: 0, settings: 0, modules: 0 },
    capReached: false,
  };
  const runLimitations: string[] = [];
  const parseErrorDetails: JsonObject[] = [];
  let parseErrorCount = 0;
  let parseErrorDetailsOmitted = false;
  let truncated = parsed.truncated;

  const recordParseIssue = (
    sliceIndex: number | null,
    code: string,
    offset: number,
    length: number,
    sectionOffset: number | null,
    rawMessage: string,
  ): void => {
    parseErrorCount += 1;
    if (parseErrorDetails.length >= MAX_GO_BINARY_PARSE_ERROR_DETAILS) {
      parseErrorDetailsOmitted = true;
      return;
    }
    parseErrorDetails.push({
      sliceIndex,
      code: boundField(code, 80),
      offset,
      length,
      sectionOffset,
      message: boundNote(rawMessage, 200),
    });
  };

  const recordParseErrors = (
    sliceIndex: number | null,
    errors: readonly {
      code: string;
      offset: number;
      length: number;
      sectionOffset: number;
      message: string;
    }[],
  ): void => {
    for (const errorRecord of errors) {
      recordParseIssue(
        sliceIndex,
        errorRecord.code,
        errorRecord.offset,
        errorRecord.length,
        errorRecord.sectionOffset,
        errorRecord.message,
      );
    }
  };

  const primarySliceIndex: number | null =
    parsed.container === 'macho-fat' ? (parsed.sliceIndex ?? null) : null;

  if (parsed.container === 'macho-fat') {
    const slices = parsed.slices ?? [];
    const primaryIndex =
      parsed.sliceIndex ?? slices.find((slice) => slice.buildInfo !== null)?.sliceIndex ?? 0;
    for (const slice of slices) {
      if (slice.buildInfo === null) {
        recordParseIssue(
          slice.sliceIndex,
          slice.skippedReason ?? 'slice-error',
          slice.offset,
          slice.size,
          null,
          slice.skippedMessage ?? 'Fat Mach-O slice has no parseable Go buildinfo.',
        );
        pushLimitation(
          runLimitations,
          'Fat Mach-O slice ' +
            String(slice.sliceIndex) +
            ' (' +
            (sanitizeLabel(slice.arch, 32) ?? 'unknown') +
            ') has no parseable Go buildinfo (' +
            (slice.skippedReason ?? 'slice-error') +
            '); its metadata is unavailable.',
        );
        continue;
      }
      const unit: ParseUnit = {
        sliceIndex: slice.sliceIndex,
        arch: slice.arch,
        bits: slice.bits,
        endianness: slice.endianness,
        format: parsed.format,
        container: parsed.container,
        buildInfo: slice.buildInfo,
        isPrimary: slice.sliceIndex === primaryIndex,
      };
      recordParseErrors(slice.sliceIndex, slice.buildInfo.parseErrors);
      if (unit.buildInfo.truncated) truncated = true;
      emitUnitObservations({ unit, sourceLabel, sink });
    }
    if (slices.length > 1) {
      pushLimitation(
        runLimitations,
        'Fat Mach-O contains ' +
          String(slices.length) +
          ' slice(s); observations are emitted for every parseable slice (primary slice ' +
          String(primaryIndex) +
          ' uses unsuffixed ids, other slices use slice-<index>- prefixes) and top-level data mirrors the primary slice.',
      );
    }
  } else {
    const unit: ParseUnit = {
      sliceIndex: null,
      arch: null,
      bits: parsed.bits,
      endianness: parsed.endianness,
      format: parsed.format,
      container: parsed.container,
      buildInfo: parsed,
      isPrimary: true,
    };
    recordParseErrors(null, parsed.parseErrors);
    if (parsed.truncated) truncated = true;
    emitUnitObservations({ unit, sourceLabel, sink });
  }

  if (parsed.truncated) truncated = true;
  if (sink.capReached) {
    truncated = true;
    pushLimitation(runLimitations, GO_BINARY_OBSERVATION_CAP_LIMITATION);
  }
  if (parseErrorDetailsOmitted) {
    truncated = true;
    pushLimitation(
      runLimitations,
      'Parse error detail summary was capped at ' +
        String(MAX_GO_BINARY_PARSE_ERROR_DETAILS) +
        ' entries; additional parse issues were counted but not listed.',
    );
  }
  if (parseErrorCount > 0) {
    pushLimitation(
      runLimitations,
      'Recorded ' +
        String(parseErrorCount) +
        ' parse issue(s) (malformed/unknown modinfo records or skipped slices); see data.parseErrorDetails for the bounded summary.',
    );
  }
  if (parsed.truncated) {
    pushLimitation(
      runLimitations,
      'Go buildinfo output was truncated by parser caps (maxModules=' +
        String(maxModules) +
        ', maxBuildInfoBytes=' +
        String(DEFAULT_MAX_BUILDINFO_BYTES) +
        ', maxFieldLength=' +
        String(DEFAULT_MAX_FIELD_LENGTH) +
        '); omitted or shortened records may still exist.',
    );
  }
  if (!parsed.modinfoPresent) {
    pushLimitation(
      runLimitations,
      'No modinfo string was present in the inline buildinfo; build settings, modules, replace records and VCS metadata are unavailable.',
    );
  }
  if (parsed.sectionSource === 'fallback-scan') {
    pushLimitation(
      runLimitations,
      'Go buildinfo was located by a bounded magic fallback scan because no recognized named buildinfo section was found; section metadata is approximate.',
    );
  }

  const evaluation = evaluateRules({
    toolName: GO_BINARY_TOOL,
    facts: sink.facts,
    observations: sink.observations,
    timestamp: context.timestamp,
    selection,
  });
  const findings = [...sink.observations, ...evaluation.conclusions];
  const rulePacks = evaluation.rulePacks.map((pack) => ({ id: pack.id, version: pack.version }));

  const primaryCounts = countModules(parsed);
  const primaryToolchain = boundField(parsed.toolchain.value);
  const primarySection = safeSectionLabel(parsed.section);

  const slicesSummary: JsonObject[] | undefined =
    parsed.container === 'macho-fat' ? (parsed.slices ?? []).map(sliceSummaryToJson) : undefined;

  const data: JsonObject = {
    targetKind: GO_BINARY_KIND,
    container: parsed.container,
    sliceIndex: primarySliceIndex,
    buildInfoFound: true,
    toolchain: primaryToolchain,
    moduleCount: primaryCounts.moduleCount,
    dependencyCount: primaryCounts.dependencyCount,
    replaceCount: primaryCounts.replaceCount,
    buildSettingCount: parsed.settings.length,
    observations: {
      buildinfo: sink.counts.buildinfo,
      settings: sink.counts.settings,
      modules: sink.counts.modules,
    },
    parseErrors: parseErrorCount,
    parseErrorDetails,
    truncated,
    maxModules,
    rulePacks,
    rulesEvaluated: evaluation.rulesEvaluated,
    rulesMatched: evaluation.rulesMatched,
  };
  if (slicesSummary !== undefined) data['slices'] = slicesSummary;

  const sectionSummary = primarySection ?? '(fallback scan)';
  const rulePackSummary =
    rulePacks.length > 0
      ? rulePacks.map((pack) => pack.id + '@' + pack.version).join(', ')
      : '(none)';
  const summary = boundText(
    redact(
      'Audited Go binary (' +
        parsed.container +
        '): buildinfo in ' +
        sectionSummary +
        ' at file offset ' +
        String(parsed.fileOffset) +
        ' (' +
        String(parsed.length) +
        ' byte(s)), toolchain ' +
        primaryToolchain +
        ', ' +
        String(primaryCounts.moduleCount) +
        ' module record(s) (' +
        String(primaryCounts.dependencyCount) +
        ' dependency, ' +
        String(primaryCounts.replaceCount) +
        ' replace), ' +
        String(parsed.settings.length) +
        ' build setting(s), ' +
        String(parseErrorCount) +
        ' parse error(s)' +
        (truncated ? ', truncated' : '') +
        '; rule packs: ' +
        rulePackSummary +
        ', rules evaluated ' +
        String(evaluation.rulesEvaluated) +
        ', rules matched ' +
        String(evaluation.rulesMatched) +
        '; ' +
        String(evaluation.conclusions.length) +
        ' conclusion(s).',
    ),
    1200,
  );

  const output: ToolOutput = {
    findings,
    limitations: runLimitations,
    summary,
    data,
  };
  return boundSnippetsInJsonValue(
    redactSecretsInJsonValue(output, { extendedAssignments: true }),
    200,
  );
}

function sliceSummaryToJson(slice: GoBinarySliceResult): JsonObject {
  const summary = sliceSummary(slice);
  const result: JsonObject = {
    sliceIndex: summary.sliceIndex,
    arch: summary.arch,
    parseable: summary.parseable,
    toolchain: summary.toolchain,
    moduleCount: summary.moduleCount,
    dependencyCount: summary.dependencyCount,
    replaceCount: summary.replaceCount,
    buildSettingCount: summary.buildSettingCount,
    parseErrors: summary.parseErrors,
    skippedReason: summary.skippedReason,
  };
  return result;
}

async function executeGoBinaryTool(tool: string, context: ToolContext): Promise<ToolOutput> {
  if (tool !== GO_BINARY_TOOL) {
    throw new WardError({
      code: 'TOOL_NOT_FOUND',
      message: 'Unknown go-binary tool "' + boundText(redact(tool), 80) + '"',
      hint: 'Available go-binary tools: ' + GO_BINARY_TOOL + '.',
      details: { tool, adapter: GO_BINARY_ADAPTER_ID },
    });
  }
  return executeGoBinaryAudit(context);
}

export const goBinaryAdapter: TargetAdapter = {
  id: GO_BINARY_ADAPTER_ID,
  name: 'Go binary buildinfo audit',
  description:
    'Read-only, local, offline static audit of a single local Go 1.18+ executable passed with --kind go-binary: locates inline Go buildinfo inside ELF, Mach-O (including fat/universal slices) or PE containers using bounded random-access reads and emits secret-redacted, deterministic observations and optional go-binary rule conclusions without disassembly, execution, external tools, network access or target modification.',
  targetKinds: [
    {
      id: GO_BINARY_KIND,
      label: 'Go binary',
      description:
        'Single local Go 1.18+ executable (ELF, Mach-O including fat/universal or PE) audited offline and read-only via its inline buildinfo; pass --kind go-binary explicitly.',
      requiresExplicitKind: true,
    },
  ],
  externalTools: [],
  tools: [goBinaryAuditTool],
  detect: () => 0,
  validateTarget: async (input) => {
    try {
      const result = await validateGoBinaryTarget(input);
      if (!result.ok) {
        return { ok: false, error: sanitizeAdapterError(result.error) };
      }
      return result;
    } catch (error) {
      if (isWardError(error)) return { ok: false, error: sanitizeAdapterError(error) };
      throw error;
    }
  },
  execute: async (tool, context) => {
    try {
      return await executeGoBinaryTool(tool, context);
    } catch (error) {
      if (isWardError(error)) throw sanitizeAdapterError(error);
      throw error;
    }
  },
};
