import { access, constants as fsConstants, open, stat } from 'node:fs/promises';
import path from 'node:path';
import { WardError, isWardError } from '../../core/errors.js';
import type {
  JsonObject,
  TargetAdapter,
  TargetInput,
  TargetValidation,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
} from '../../core/types.js';
import { evaluateRules } from '../../rules/engine.js';
import { readIntegerArg, readRulesSelectionArg } from '../shared/args.js';
import { redactSecretsInJsonValue, redactSecretsInText } from '../shared/secrets.js';
import { boundSnippetsInJsonValue } from '../shared/text.js';
import {
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  DEFAULT_MAX_TOTAL_BYTES,
  defaultTextLikeFile,
  readTextFileCapped,
  walkLimitations,
  walkTextFiles,
} from '../shared/directory.js';
import { collectFrontendArtifacts } from './collect.js';
import type { ScannedTextFile } from './collect.js';
import { MAX_SNIPPET_LENGTH } from './snippet.js';

const RULES_DESCRIPTION =
  'Rule selection: omit or "default" runs all 5 built-in rule packs (124 rules; only the frontend pack matches frontend.* facts from this tool, so other packs evaluate with no matches); "none" returns observations only (rulesEvaluated=0, rulePacks=[]); a pack id (e.g. "frontend"), a rule id (e.g. "frontend.secret.private-key"), or an array of pack/rule ids selects specific rules. Unknown ids fail with INVALID_ARGUMENT and list available ids in details.availablePacks/details.availableRules.';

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

function frontendInputSchema(): JsonObject {
  return {
    type: 'object',
    additionalProperties: false,
    properties: {
      rules: rulesProperty(),
      maxFiles: {
        type: 'integer',
        minimum: 1,
        maximum: 5000,
        default: DEFAULT_MAX_FILES,
        description:
          'Maximum number of text files read from a web-frontend directory (default 1000; range 1-5000). The javascript-bundle target reads a single file.',
      },
      maxFileSizeBytes: {
        type: 'integer',
        minimum: 1024,
        maximum: 16777216,
        default: DEFAULT_MAX_FILE_SIZE_BYTES,
        description:
          'Maximum size in bytes of any single file read (default 2097152, 2 MiB; range 1024-16777216). Directory files larger than this are skipped; a javascript-bundle larger than the effective cap is read partially and marks the run truncated.',
      },
      maxTotalBytes: {
        type: 'integer',
        minimum: 1024,
        maximum: 67108864,
        default: DEFAULT_MAX_TOTAL_BYTES,
        description:
          'Maximum total bytes read across scanned files (default 16777216, 16 MiB; range 1024-67108864). For javascript-bundle the effective read cap is the smaller of maxFileSizeBytes and maxTotalBytes.',
      },
    },
  };
}

const frontendAuditLimitations = [
  'Local read-only scan: no JavaScript execution, no network requests and no writes into the target.',
  'Directory walks skip .git, .hg, .svn, node_modules, .cache, .turbo, .parcel-cache, __pycache__ and .venv; symbolic links are never followed; binary, non-text-like and over-cap files are skipped and reported as run limitations.',
  'Heuristic secret, unsafe-pattern, debug-indicator, SRI and CSP checks are static text or regex matches; they can produce false positives and miss obfuscated, minified, transformed or runtime-generated code. Secret scanning covers curated patterns plus extended sensitive-key assignments (for example env-style token or password assignments) across all scanned text files including .env/.env.*; long benign identifier-like or same-key assignments (such as a plain authentication word) are skipped.',
  'Detected secret values are masked (first 4 + last 2 characters + ellipsis for values of length >= 10, otherwise <redacted>); raw secret values are never recorded, validated or used. Quoted literal values stored through localStorage/sessionStorage setItem(...), dot (localStorage.token = ...) and bracket (sessionStorage["token"] = ...) forms, including window./globalThis prefixes, are masked at any literal length (short values become <redacted>). Environment-file observations record key names only while .env text is scanned like any other file and detected values are reported masked.',
  'Secret findings are capped at 1000 per run and adjacent unterminated private-key headers separated only by whitespace are merged into a single finding; both mark data.truncated=true and add a run limitation.',
  'Secret scanning covers normal text files and source-map sourcesContent virtual sources only; inline data: source maps, remote maps and raw map metadata are not decoded or fetched.',
  'Source maps referenced by sourceMappingURL are parsed only when the .map file is part of the scanned target (javascript-bundle inspects only the single file passed); map JSON parse errors and package.json parse errors are reported as limitations without aborting the scan.',
  'Source-map embedded sources are reported as "<map relative path> → <sources[i]>" with line/column relative to that source content; the raw map body is never recorded.',
  'HTML-like files (.html, .htm, .jsx, .tsx) are inspected with regex tag/attribute parsing for SRI and CSP meta, not a full HTML parser; script-generated DOM tags are not seen.',
  'The javascript-bundle target requires a readable text-like file with a text-like extension (a NUL byte in the first 8192 bytes marks a binary file); binary or non-text-like targets are rejected with TARGET_REJECTED and other files alongside the bundle are never read.',
  'package.json checks record declared dependency ranges only; no registry lookup, lockfile resolution, CVE matching or version resolution is performed.',
  'File caps apply: maxFiles (default 1000), maxFileSizeBytes (default 2097152) and maxTotalBytes (default 16777216); truncated runs omit unscanned content and set data.truncated.',
  'Rule-backed conclusions are static rule-pack claims based on collected facts, not proof of exploitability or data exposure.',
];

const frontendSecretScanLimitations = [
  'Local read-only scan: only hardcoded-secret detectors run; source maps, .env files, debug config, package.json dependencies, unsafe patterns, SRI and CSP meta are not inspected by this tool (use frontend_audit).',
  'Directory walks skip .git, .hg, .svn, node_modules, .cache, .turbo, .parcel-cache, __pycache__ and .venv; symbolic links are never followed; binary, non-text-like and over-cap files are skipped and reported as run limitations.',
  'Heuristic secret detectors are static text matches; they can produce false positives and miss obfuscated, split, transformed or runtime-generated secrets. Secret scanning covers curated patterns plus extended sensitive-key assignments (for example env-style token or password assignments) across all scanned text files including .env/.env.*; long benign identifier-like or same-key assignments (such as a plain authentication word) are skipped.',
  'Detected secret values are masked (first 4 + last 2 characters + ellipsis for values of length >= 10, otherwise <redacted>); raw secret values are never recorded, validated or used. Quoted literal values stored through localStorage/sessionStorage setItem(...), dot (localStorage.token = ...) and bracket (sessionStorage["token"] = ...) forms, including window./globalThis prefixes, are masked at any literal length (short values become <redacted>).',
  'Secret findings are capped at 1000 per run and adjacent unterminated private-key headers separated only by whitespace are merged into a single finding; both mark data.truncated=true and add a run limitation.',
  'Secret scanning covers normal text files and source-map sourcesContent virtual sources only; inline data: source maps, remote maps and raw map metadata are not decoded or fetched.',
  'Source-map JSON parse errors are reported as limitations without aborting the scan.',
  'Source-map embedded sources are reported as "<map relative path> → <sources[i]>" with line/column relative to that source content; the raw map body is never recorded.',
  'File caps apply: maxFiles (default 1000), maxFileSizeBytes (default 2097152) and maxTotalBytes (default 16777216); truncated runs omit unscanned content and set data.truncated.',
  'Rule-backed conclusions are static rule-pack claims based on collected facts, not proof of data exposure.',
];

const AUDIT_RETURNS =
  'findings: observation findings with deterministic ids followed by optional rule-backed conclusions. Observations (findingType "observation"): frontend_audit:obs:secret-<n> (kind frontend.secret; data = { patternId (private-key | aws-access-key | google-api-key | stripe-live-key | github-token | slack-token | jwt | generic-assignment), category (private-key | cloud-key | token | generic), label, file (relative path or "<map relative path> → <sources[i]>"), line, column, maskedValue (maskSecret output only), keyName? (generic-assignment only) }; evidence kind location, source = file label, 1-based line/column, snippet <= 200 chars secret-redacted); frontend_audit:obs:sourcemap-<n> (kind frontend.source-map; data = { file, line, column, mappingUrl (bounded <= 256, null for a bare .map file in the tree), mapFile (relative .map path or null), mapIsPresent, mapHasSourcesContent, mapSourcesCount, mapParseError (bounded <= 200 or null) }; evidence kind location; the raw map body is never recorded); frontend_audit:obs:env-<n> (kind frontend.env-file; data = { file, keyNames (sorted unique key names only, <= 50; never values), keyCount }; evidence snippet lists key names only); frontend_audit:obs:debug-<n> (kind frontend.debug-config; data = { file, line, column, indicator (node-env-development | debug-true | dev-flag-true | mode-development), snippet <= 200 secret-redacted }; evidence kind location); frontend_audit:obs:dependencies (single consolidated observation when dependency entries exist, kind frontend.dependency; data = { files, dependencyCount, dependencies [{ file, line, column, name, versionRange <= 120, scope }] }; one evidence kind json per dependency with source = package.json relative path, 1-based location, snippet <= 200 secret-redacted, extra { keyPath, name, versionRange, scope }); frontend_audit:obs:pattern-<n> (kind frontend.pattern; data = { patternId (postmessage-wildcard | eval | innerhtml | target-blank | token-storage), file, line, column, snippet <= 200 secret-redacted }; evidence kind location); frontend_audit:obs:sri-<n> (kind frontend.sri; data = { file, line, column, tag (script | link), url (bounded <= 256, secret-redacted) }; evidence kind location); frontend_audit:obs:csp-<n> (one per HTML-like file scanned, kind frontend.html-csp; data = { file, line, column, hasMetaCsp, content (bounded <= 512 or null), hasUnsafeInline, hasWildcard }; evidence kind location, snippet bounded when content is present). Evidence and data snippet fields are bounded to <= 200 characters after all secret redaction/masking (truncated values end with "..."). data.truncated is also true when secret findings reach the per-run cap or adjacent unterminated PEM headers are merged. Rule conclusions have ids frontend_audit:rule:<rule-id>[:<n>], findingType "conclusion", rule { id, pack, version }, cwe, severity, confidence, remediation, verification, references to observation ids and copied evidence; conclusion data mirrors the matched fact payload (frontend.dependency conclusions mirror their per-entry dependency fact payload inside the consolidated observation data). output.data = { targetKind, filesScanned, filesSkipped, bytesRead, truncated, observations: { secrets, sourceMaps, envFiles, debugConfigs, dependencies, patterns, sri, csp }, rulePacks [{ id, version }], rulesEvaluated, rulesMatched }; observation counts match emitted observations (dependencies counts dependency entries). output.summary = deterministic file/byte/skip/truncation and observation/rule counts.';

const SECRET_SCAN_RETURNS =
  'findings: observation findings frontend_secret_scan:obs:secret-<n> (kind frontend.secret; data = { patternId, category, label, file (relative path or "<map relative path> → <sources[i]>"), line, column, maskedValue (maskSecret output only), keyName? (generic-assignment only) }; evidence kind location, source = file label, 1-based line/column, snippet <= 200 chars secret-redacted), followed by optional rule-backed conclusions frontend_secret_scan:rule:<rule-id>[:<n>] (findingType "conclusion") when selected rules match frontend.secret facts; conclusion data mirrors the matched frontend.secret fact payload. Only secret observations are emitted; no source-map, env, debug, dependency, pattern, SRI or CSP observations. data.truncated is also true when secret findings reach the per-run cap or adjacent unterminated PEM headers are merged; snippets are bounded to <= 200 characters after redaction. output.data = { targetKind, filesScanned, filesSkipped, bytesRead, truncated, secretsFound, rulePacks [{ id, version }], rulesEvaluated, rulesMatched }; output.summary = deterministic file/byte/skip/truncation, secret count and rule counts.';

export const frontendAuditTool: ToolDescriptor = {
  name: 'frontend_audit',
  description:
    'Read-only local security audit of a web frontend project directory (kind web-frontend) or a single JavaScript/CSS bundle file (kind javascript-bundle): collects hardcoded secret matches (masked), sourceMappingURL/source-map exposure and embedded sourcesContent, committed .env file key names, debug configuration indicators, package.json declared dependencies, unsafe code patterns (postMessage wildcard, eval, innerHTML, target=_blank without noopener/noreferrer, token storage), external script/link resources missing SRI integrity, and CSP meta presence/weakness as observation findings, then appends optional rule-backed conclusions from the frontend rule layer. Use it for offline, authorized review of local frontend sources or build output; no JavaScript is executed, no network requests are made and nothing is written. Use frontend_secret_scan when only hardcoded secrets are needed.',
  returns: AUDIT_RETURNS,
  readOnly: true,
  limitations: frontendAuditLimitations,
  inputSchema: frontendInputSchema(),
};

export const frontendSecretScanTool: ToolDescriptor = {
  name: 'frontend_secret_scan',
  description:
    'Read-only local hardcoded-secret scan of a web frontend project directory (kind web-frontend) or a single JavaScript/CSS bundle file (kind javascript-bundle): runs the curated secret detectors over normal text files and source-map sourcesContent virtual sources, emits one masked frontend.secret observation per match, and appends optional rule-backed conclusions from the frontend rule layer. Use it when you only need secret exposure (no source-map, .env, debug, dependency, unsafe-pattern, SRI or CSP checks); use frontend_audit for the full baseline. No JavaScript is executed, no network requests are made and nothing is written.',
  returns: SECRET_SCAN_RETURNS,
  readOnly: true,
  limitations: frontendSecretScanLimitations,
  inputSchema: frontendInputSchema(),
};

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function errnoCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

function sanitizeAdapterError(error: WardError): WardError {
  const message = redactSecretsInText(error.message, { extendedAssignments: true });
  const hint =
    error.hint === undefined
      ? undefined
      : redactSecretsInText(error.hint, { extendedAssignments: true });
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

const BINARY_SNIFF_BYTES = 8192;

async function readPrefix(absPath: string, maxBytes: number): Promise<Buffer> {
  const handle = await open(absPath, 'r');
  try {
    const stats = await handle.stat();
    const length = Math.min(stats.size, maxBytes);
    const buffer = Buffer.alloc(length);
    let totalRead = 0;
    while (totalRead < length) {
      const { bytesRead } = await handle.read(buffer, totalRead, length - totalRead, totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
    }
    return buffer.subarray(0, totalRead);
  } finally {
    await handle.close();
  }
}

function binaryTargetError(input: TargetInput): WardError {
  return new WardError({
    code: 'TARGET_REJECTED',
    message:
      'Target "' +
      input.raw +
      '" looks like a binary file and cannot be scanned as a JavaScript/CSS bundle',
    hint: 'Pass a text JavaScript or CSS bundle file for kind javascript-bundle, or use generic_strings_extract for binary files.',
    details: { target: input.raw, path: input.path, kind: 'javascript-bundle' },
  });
}

function nonTextBundleTargetError(input: TargetInput): WardError {
  return new WardError({
    code: 'TARGET_REJECTED',
    message: 'Target "' + input.raw + '" is not a text-like JavaScript/CSS bundle file',
    hint: 'Pass a single text JavaScript or CSS bundle file with a text-like extension (.js, .mjs, .cjs, .css, .jsx, .ts, .tsx, .map, ...) for kind javascript-bundle, or use kind web-frontend for a project directory.',
    details: { target: input.raw, path: input.path, kind: 'javascript-bundle' },
  });
}

async function validateDirectoryTarget(input: TargetInput): Promise<TargetValidation> {
  let stats;
  try {
    stats = await stat(input.path);
  } catch (error) {
    const code = errnoCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return {
        ok: false,
        error: new WardError({
          code: 'TARGET_NOT_FOUND',
          message: 'Target "' + input.raw + '" does not exist',
          hint: 'Check the directory path and try again.',
          details: { target: input.raw, path: input.path },
        }),
      };
    }
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'Target "' + input.raw + '" could not be inspected: ' + errorMessage(error),
        hint: 'Check the directory permissions and try again.',
        details: { target: input.raw, path: input.path },
        cause: error,
      }),
    };
  }
  if (!stats.isDirectory()) {
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'Target "' + input.raw + '" is not a directory',
        hint: 'Pass a directory path for target kind web-frontend (a frontend source tree or build output), or use kind javascript-bundle for a single file.',
        details: { target: input.raw, path: input.path, kind: 'web-frontend' },
      }),
    };
  }
  try {
    await access(input.path, fsConstants.R_OK);
  } catch (error) {
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'Directory "' + input.raw + '" is not readable: ' + errorMessage(error),
        hint: 'Make the target directory readable and retry.',
        details: { target: input.raw, path: input.path, kind: 'web-frontend' },
        cause: error,
      }),
    };
  }
  return { ok: true };
}

async function validateBundleTarget(input: TargetInput): Promise<TargetValidation> {
  let stats;
  try {
    stats = await stat(input.path);
  } catch (error) {
    const code = errnoCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return {
        ok: false,
        error: new WardError({
          code: 'TARGET_NOT_FOUND',
          message: 'Target "' + input.raw + '" does not exist',
          hint: 'Check the file path and try again.',
          details: { target: input.raw, path: input.path },
        }),
      };
    }
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'Target "' + input.raw + '" could not be inspected: ' + errorMessage(error),
        hint: 'Check the file permissions and try again.',
        details: { target: input.raw, path: input.path },
        cause: error,
      }),
    };
  }
  if (!stats.isFile()) {
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'Target "' + input.raw + '" is not a regular file',
        hint: 'Pass a single JavaScript or CSS bundle file for kind javascript-bundle, or use kind web-frontend for a project directory.',
        details: { target: input.raw, path: input.path, kind: 'javascript-bundle' },
      }),
    };
  }
  try {
    await access(input.path, fsConstants.R_OK);
  } catch (error) {
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'File "' + input.raw + '" is not readable: ' + errorMessage(error),
        hint: 'Make the bundle file readable and retry.',
        details: { target: input.raw, path: input.path, kind: 'javascript-bundle' },
        cause: error,
      }),
    };
  }
  let prefix: Buffer;
  try {
    prefix = await readPrefix(input.path, BINARY_SNIFF_BYTES);
  } catch (error) {
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'File "' + input.raw + '" could not be read: ' + errorMessage(error),
        hint: 'Check the file permissions and retry.',
        details: { target: input.raw, path: input.path, kind: 'javascript-bundle' },
        cause: error,
      }),
    };
  }
  if (prefix.includes(0)) {
    return { ok: false, error: binaryTargetError(input) };
  }
  if (!defaultTextLikeFile(path.basename(input.path))) {
    return { ok: false, error: nonTextBundleTargetError(input) };
  }
  return { ok: true };
}

async function validateTarget(input: TargetInput): Promise<TargetValidation> {
  if (input.kind === 'web-frontend') return validateDirectoryTarget(input);
  if (input.kind === 'javascript-bundle') return validateBundleTarget(input);
  return {
    ok: false,
    error: new WardError({
      code: 'TARGET_REJECTED',
      message: 'Unsupported frontend target kind "' + input.kind + '"',
      hint: 'Use target kind web-frontend (directory) or javascript-bundle (file).',
      details: { kind: input.kind },
    }),
  };
}

interface CollectedFiles {
  files: ScannedTextFile[];
  filesScanned: number;
  filesSkipped: number;
  bytesRead: number;
  truncated: boolean;
  limitations: string[];
}

async function collectBundleFiles(
  targetPath: string,
  maxFileSizeBytes: number,
  maxTotalBytes: number,
): Promise<CollectedFiles> {
  const effectiveLimit = Math.min(maxFileSizeBytes, maxTotalBytes);
  let capped;
  try {
    capped = await readTextFileCapped(targetPath, effectiveLimit);
  } catch (error) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Bundle "' + targetPath + '" could not be read: ' + errorMessage(error),
      hint: 'Check that the file exists and is readable, then retry.',
      details: { path: targetPath },
      cause: error,
    });
  }
  if (capped.binary) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message:
        'Target "' +
        targetPath +
        '" looks like a binary file and cannot be scanned as a JavaScript/CSS bundle',
      hint: 'Pass a text JavaScript or CSS bundle file for kind javascript-bundle, or use generic_strings_extract for binary files.',
      details: { path: targetPath, kind: 'javascript-bundle' },
    });
  }
  const baseName = path.basename(targetPath);
  if (!defaultTextLikeFile(baseName)) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + targetPath + '" is not a text-like JavaScript/CSS bundle file',
      hint: 'Pass a single text JavaScript or CSS bundle file with a text-like extension (.js, .mjs, .cjs, .css, .jsx, .ts, .tsx, .map, ...) for kind javascript-bundle, or use kind web-frontend for a project directory.',
      details: { path: targetPath, kind: 'javascript-bundle' },
    });
  }
  const bytesRead = Math.min(capped.sizeBytes, effectiveLimit);
  const limitations: string[] = [];
  if (capped.truncated) {
    const limitName = maxTotalBytes < maxFileSizeBytes ? 'maxTotalBytes' : 'maxFileSizeBytes';
    limitations.push(
      'File "' +
        baseName +
        '" is larger than the ' +
        limitName +
        ' limit (' +
        effectiveLimit +
        ' bytes); only the first ' +
        effectiveLimit +
        ' byte(s) were inspected.',
    );
  }
  return {
    files: [{ relativePath: baseName, content: capped.content }],
    filesScanned: 1,
    filesSkipped: 0,
    bytesRead,
    truncated: capped.truncated,
    limitations,
  };
}

async function collectDirectoryFiles(
  targetPath: string,
  maxFiles: number,
  maxFileSizeBytes: number,
  maxTotalBytes: number,
): Promise<CollectedFiles> {
  let walk;
  try {
    walk = await walkTextFiles(targetPath, { maxFiles, maxFileSizeBytes, maxTotalBytes });
  } catch (error) {
    if (isWardError(error)) throw error;
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Directory "' + targetPath + '" could not be read: ' + errorMessage(error),
      hint: 'Check that the directory exists and is readable, then retry.',
      details: { path: targetPath },
      cause: error,
    });
  }
  return {
    files: walk.files.map((file) => ({
      relativePath: file.relativePath,
      content: file.content,
    })),
    filesScanned: walk.filesScanned,
    filesSkipped: walk.filesSkipped,
    bytesRead: walk.bytesRead,
    truncated: walk.truncated,
    limitations: walkLimitations(walk),
  };
}

async function executeFrontendTool(tool: string, context: ToolContext): Promise<ToolOutput> {
  if (tool !== 'frontend_audit' && tool !== 'frontend_secret_scan') {
    throw new WardError({
      code: 'TOOL_NOT_FOUND',
      message: 'Unknown frontend tool "' + tool + '"',
      hint: 'Available frontend tools: frontend_audit, frontend_secret_scan.',
      details: { tool, adapter: 'frontend' },
    });
  }

  const selection = readRulesSelectionArg(context.args);
  const maxFiles = readIntegerArg(context.args, 'maxFiles', DEFAULT_MAX_FILES);
  const maxFileSizeBytes = readIntegerArg(
    context.args,
    'maxFileSizeBytes',
    DEFAULT_MAX_FILE_SIZE_BYTES,
  );
  const maxTotalBytes = readIntegerArg(context.args, 'maxTotalBytes', DEFAULT_MAX_TOTAL_BYTES);
  const targetKind = context.target.kind;

  let collected: CollectedFiles;
  if (targetKind === 'web-frontend') {
    collected = await collectDirectoryFiles(
      context.target.path,
      maxFiles,
      maxFileSizeBytes,
      maxTotalBytes,
    );
  } else if (targetKind === 'javascript-bundle') {
    collected = await collectBundleFiles(context.target.path, maxFileSizeBytes, maxTotalBytes);
  } else {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Unsupported frontend target kind "' + targetKind + '"',
      hint: 'Use target kind web-frontend (directory) or javascript-bundle (file).',
      details: { kind: targetKind },
    });
  }

  const collection = collectFrontendArtifacts(collected.files, tool);
  const truncated = collected.truncated || collection.truncated;
  const runLimitations = [...collected.limitations, ...collection.limitations];
  const engine = evaluateRules({
    toolName: tool,
    facts: collection.facts,
    observations: collection.observations,
    timestamp: context.timestamp,
    selection,
  });
  const findings = [...collection.observations, ...engine.conclusions];
  const rulePacks = engine.rulePacks.map((pack) => ({ id: pack.id, version: pack.version }));
  const baseData: JsonObject = {
    targetKind,
    filesScanned: collected.filesScanned,
    filesSkipped: collected.filesSkipped,
    bytesRead: collected.bytesRead,
    truncated,
  };

  if (tool === 'frontend_audit') {
    const counts = collection.counts;
    const data: JsonObject = {
      ...baseData,
      observations: {
        secrets: counts.secrets,
        sourceMaps: counts.sourceMaps,
        envFiles: counts.envFiles,
        debugConfigs: counts.debugConfigs,
        dependencies: counts.dependencies,
        patterns: counts.patterns,
        sri: counts.sri,
        csp: counts.csp,
      },
      rulePacks,
      rulesEvaluated: engine.rulesEvaluated,
      rulesMatched: engine.rulesMatched,
    };
    const summary =
      'Scanned ' +
      collected.filesScanned +
      ' file(s) from ' +
      targetKind +
      ' (' +
      collected.bytesRead +
      ' byte(s), ' +
      collected.filesSkipped +
      ' skipped' +
      (truncated ? ', truncated' : '') +
      '); observations: ' +
      counts.secrets +
      ' secret(s), ' +
      counts.sourceMaps +
      ' source map(s), ' +
      counts.envFiles +
      ' env file(s), ' +
      counts.debugConfigs +
      ' debug config indicator(s), ' +
      counts.dependencies +
      ' dependency entr' +
      (counts.dependencies === 1 ? 'y' : 'ies') +
      ', ' +
      counts.patterns +
      ' unsafe pattern(s), ' +
      counts.sri +
      ' SRI-missing resource(s), ' +
      counts.csp +
      ' HTML CSP check(s); ' +
      engine.conclusions.length +
      ' conclusion(s).';
    return boundSnippetsInJsonValue(
      redactSecretsInJsonValue(
        { findings, limitations: runLimitations, summary, data },
        {
          extendedAssignments: true,
          preserveKeys: ['id', 'observationId', 'references'],
        },
      ),
      MAX_SNIPPET_LENGTH,
    );
  }

  const data: JsonObject = {
    ...baseData,
    secretsFound: collection.counts.secrets,
    rulePacks,
    rulesEvaluated: engine.rulesEvaluated,
    rulesMatched: engine.rulesMatched,
  };
  const summary =
    'Scanned ' +
    collected.filesScanned +
    ' file(s) from ' +
    targetKind +
    ' (' +
    collected.bytesRead +
    ' byte(s), ' +
    collected.filesSkipped +
    ' skipped' +
    (truncated ? ', truncated' : '') +
    '); ' +
    collection.counts.secrets +
    ' potential secret(s) found; ' +
    engine.conclusions.length +
    ' conclusion(s).';
  return boundSnippetsInJsonValue(
    redactSecretsInJsonValue(
      { findings, limitations: runLimitations, summary, data },
      {
        extendedAssignments: true,
        preserveKeys: ['id', 'observationId', 'references'],
      },
    ),
    MAX_SNIPPET_LENGTH,
  );
}

export const frontendAdapter: TargetAdapter = {
  id: 'frontend',
  name: 'Web frontend audit',
  description:
    'Read-only local audit for authorized web frontend review: scans a source/build directory or a single JavaScript/CSS bundle for masked hardcoded secrets, source maps, .env files, debug config, package.json dependencies, unsafe patterns, SRI and CSP meta as observations, then runs optional frontend rule-backed conclusions. No JavaScript execution, no network requests, no writes.',
  targetKinds: [
    {
      id: 'web-frontend',
      label: 'Web frontend project (directory)',
      description:
        'Local web frontend source tree or build output directory to audit offline (read-only).',
      source: 'directory',
      requiresExplicitKind: true,
    },
    {
      id: 'javascript-bundle',
      label: 'JavaScript/CSS bundle (file)',
      description: 'Single local JavaScript or CSS bundle file to audit offline (read-only).',
      source: 'file',
      requiresExplicitKind: true,
    },
  ],
  externalTools: [],
  tools: [frontendAuditTool, frontendSecretScanTool],
  detect: () => 0,
  validateTarget: async (input) => {
    const result = await validateTarget(input);
    if (!result.ok) {
      return { ok: false, error: sanitizeAdapterError(result.error) };
    }
    return result;
  },
  execute: async (tool, context) => {
    try {
      return await executeFrontendTool(tool, context);
    } catch (error) {
      if (isWardError(error)) throw sanitizeAdapterError(error);
      throw error;
    }
  },
};
