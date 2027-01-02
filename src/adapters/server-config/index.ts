import { access, constants as fsConstants, stat } from 'node:fs/promises';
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
import {
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  DEFAULT_MAX_TOTAL_BYTES,
  readTextFileCapped,
  walkLimitations,
  walkTextFiles,
} from '../shared/directory.js';
import { redactSecretsInJsonValue, redactSecretsInText } from '../shared/secrets.js';
import { boundSnippetsInJsonValue } from '../shared/text.js';
import { classifyServerConfigFormat, isServerConfigCandidate } from './common.js';
import { collectServerConfig } from './collect.js';
import { createComposeReferenceLoader } from './references.js';
import { SERVER_CONFIG_FORMATS } from './types.js';
import type {
  CollectServerConfigFile,
  CollectServerConfigResult,
  ServerConfigFormat,
} from './types.js';

const RULES_DESCRIPTION =
  'Rule selection: omit or "default" runs all 5 built-in rule packs (124 rules; only the server-config pack matches server-config.* facts from this tool, so other packs evaluate with no matches); "none" returns observations only (rulesEvaluated=0, rulePacks=[]); a pack id (e.g. "server-config"), a rule id (e.g. "server-config.nginx.weak-ssl-protocols"), or an array of pack/rule ids selects specific rules. Unknown ids fail with INVALID_ARGUMENT and list available ids in details.availablePacks/details.availableRules.';

const SUPPORTED_FORMATS_HINT =
  'Pass a supported server-config format: nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON manifest, or PEM TLS certificate/private key.';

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

function serverConfigInputSchema(): JsonObject {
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
          'Maximum number of candidate server-config files read from a directory target (default 1000; range 1-5000). Reaching the cap stops scanning, sets data.truncated=true and adds a run limitation; a single-file target reads one file.',
      },
      maxFileSizeBytes: {
        type: 'integer',
        minimum: 1024,
        maximum: 16777216,
        default: DEFAULT_MAX_FILE_SIZE_BYTES,
        description:
          'Maximum size in bytes of any single directory file read (default 2097152, 2 MiB; range 1024-16777216). Directory files larger than this are skipped without partial reads and mark the run truncated; for a single-file target the effective partial-read cap is min(maxFileSizeBytes, maxTotalBytes).',
      },
      maxTotalBytes: {
        type: 'integer',
        minimum: 1024,
        maximum: 67108864,
        default: DEFAULT_MAX_TOTAL_BYTES,
        description:
          'Maximum total bytes read across scanned directory files (default 16777216, 16 MiB; range 1024-67108864). Reaching the cap stops scanning and marks the run truncated; for a single-file target the effective read cap is min(maxFileSizeBytes, maxTotalBytes).',
      },
    },
  };
}

const AUDIT_RETURNS = [
  'findings: observation findings with deterministic ids followed by optional rule-backed conclusions. Observations (findingType "observation") use kind server-config.<format> and ids server_config_audit:obs:<format>-<n> with an independent 1-based counter per format (nginx, sshd, systemd, dockerfile, compose, kubernetes, tls), emitted in file order then per-module check order:',
  'server-config.nginx data = { file, line, column, check (weak-ssl-protocols | ssl-protocols-missing | weak-ssl-ciphers | missing-security-headers | autoindex-enabled | server-tokens-enabled | cors-wildcard | proxy-pass-http | alias-traversal-risk), value (bounded <= 200, secret- and URL-credential-redacted, or null), missing? (sorted lower-case header names for missing-security-headers) };',
  'server-config.sshd data = { file, line, column, check (permit-root-login | permit-empty-passwords | password-authentication | weak-kex | weak-ciphers | weak-macs | max-auth-tries-high | x11-forwarding | allow-tcp-forwarding | permit-user-environment), directive (lower-case keyword), value (bounded <= 200, redacted), matched? (sorted offending tokens) };',
  'server-config.systemd data = { file, line, column, check (runs-as-root | missing-hardening | plaintext-secret | dangerous-command), unit (basename or null), value (bounded/redacted or null), missing? (sorted canonical hardening names), keyName? and maskedValue? (maskSecret output only; plaintext-secret carries value null) };',
  'server-config.dockerfile data = { file, line, column, check (root-user | missing-user | privileged | latest-tag | add-remote-url | curl-pipe-shell | plaintext-secret | docker-sock), instruction, stage (alias or "stage <n>" or null), value (bounded/redacted or null), keyName? and maskedValue? (maskSecret output only; plaintext-secret carries value null) };',
  'server-config.compose data = { file, line, column, service, check (privileged | root-user | docker-sock | dangerous-capability | host-network | plaintext-secret | latest-image | missing-healthcheck), value (bounded/redacted or null), keyName? and maskedValue? (maskSecret output only; plaintext-secret carries value null) }; compose environment entries (map or list form) and resolved env_file values are checked against sensitive key names and curated secret value patterns (for example a Stripe live key value yields keyName stripe-live-key and a masked value); compose env_file (string/list/object path form) and extends (same-file or target-root-relative compose file, bounded merge) are resolved inside the target root; for findings originating from an extended base file or a resolved env_file, data.file and the location evidence source are that referenced file relative path and line/column point into that file (service is the audited service name), and env_file secrets report only keyName + maskedValue;',
  'server-config.kubernetes data = { file, line, column, documentIndex (0-based document index in the file), kind, name (metadata.name or null), check (privileged | allow-privilege-escalation | run-as-root | missing-run-as-non-root | hostpath-mount | host-namespace | rbac-wildcard | ingress-missing-tls | secret-plaintext | secret-missing-encryption-annotation), value (bounded/redacted or null; Secret stringData reports sorted key names only, never values), keyName? and maskedValue? (maskSecret output only) }; kind: List wrappers are expanded recursively (items audited by their own apiVersion/kind, sharing the parent documentIndex, bounded nesting depth 4 and 1000 items per file) and JSON manifests (.json parsed strictly and Kubernetes JSON/YAML manifests) are supported;',
  'server-config.tls data = { file, line, column, blockIndex (0-based PEM block index), check (certificate-expired | certificate-not-yet-valid | weak-signature-algorithm | weak-public-key | certificate-key-mismatch), subject, issuer, validFrom, validTo, signatureAlgorithm, publicKeyType, publicKeyBits, value }; certificate expiry is evaluated against the run timestamp, and TLS evidence never includes certificate or private-key body material.',
  'Evidence: every observation carries at least one kind location evidence entry with source = redacted forward-slash relative path (directory target) or file basename (single-file target), location { line, column } 1-based pointing at the directive/instruction/key/block start, snippet bounded <= 200 characters after secret redaction/masking (truncated values end with "..."), and a short redacted note <= 200 characters. data.file is the same redacted source label. Raw configuration secrets never appear in any field; plaintext-secret observations carry only keyName and maskedValue (maskSecret output: first 4 characters + ellipsis + last 2 characters for values of length >= 10, otherwise <redacted>). One RuleFact { kind: observation.kind, observationId: id, data: observation.data } exists per observation.',
  'Rule conclusions (findingType "conclusion") have ids server_config_audit:rule:<rule-id>[:<n>], rule { id, pack, version }, cwe, severity, confidence, remediation, verification, references to observation ids in the same result and copied evidence; conclusion data deep-equals the matched fact payload (same fields and presence; optional keyName/maskedValue are omitted when absent). Rules are static claims derived from collected facts.',
  'Format classification priority: TLS extension (.pem/.crt/.cer/.key/.pub/.cert), sshd name/path, nginx name/path, systemd extension, Dockerfile name, YAML compose/Kubernetes filename and content (apiVersion+kind => kubernetes; root services mapping => compose), JSON Kubernetes content in .json candidates (strict JSON with string apiVersion+kind => kubernetes; Kubernetes JSON filenames keep classification on malformed JSON), then content heuristics sshd/nginx/systemd/Dockerfile/PEM marker; unsupported files are skipped (directory) or rejected with TARGET_REJECTED (single file).',
  'output.data = { targetKind: "server-config", filesScanned, filesSkipped, bytesRead, truncated, filesByFormat: { nginx, sshd, systemd, dockerfile, compose, kubernetes, tls }, observations: { nginx, sshd, systemd, dockerfile, compose, kubernetes, tls }, parseErrors, rulePacks: [{ id, version }], rulesEvaluated, rulesMatched }. filesScanned counts classified and analyzed files; filesSkipped counts walker-skipped entries plus unrecognized candidate files; bytesRead sums analyzed classified file bytes (single-file: bytes of content actually read); filesByFormat counts analyzed files per format; observations counts emitted observations per format; parseErrors counts parse/recognition failures after classification (including malformed referenced compose YAML and malformed JSON/List inputs); truncated is true for walker truncation, oversize skips, observation-cap hits, a partial single-file read or a Compose referenced-file/depth/List cap hit (referenced files are bounded by MAX_COMPOSE_REFERENCED_FILES=32, MAX_COMPOSE_REFERENCED_FILE_BYTES=262144, MAX_COMPOSE_REFERENCED_TOTAL_BYTES=1048576, MAX_COMPOSE_EXTENDS_DEPTH=8, MAX_KUBERNETES_LIST_NESTING_DEPTH=4 and MAX_KUBERNETES_LIST_ITEMS=1000). rules:"none" yields rulePacks [], rulesEvaluated 0 and rulesMatched 0.',
  'output.summary = deterministic counts: files scanned/skipped, bytes read, per-format file and observation counts, parse errors, rule packs, rules evaluated/matched and conclusion count, plus truncation. Observations are capped at 2000 per run; exceeding the cap sets data.truncated=true and adds the run limitation "Observation limit (2000) reached; remaining findings were not recorded."',
].join(' ');

const serverConfigAuditLimitations = [
  'Local read-only offline static analysis only: only local files are read; no network connections, host probing, port scanning, live checks or configuration tests, file writes, command execution or target modification are performed, and configuration content is never executed.',
  'Format classification uses deterministic name and content heuristics in priority order (TLS extension, sshd name, nginx name, systemd extension, Dockerfile name, compose/Kubernetes YAML filename/content, Kubernetes JSON content in .json candidates, then sshd/nginx/systemd/Dockerfile/PEM content heuristics); unusual or ambiguous files can be classified as a different format or left unsupported; .yaml/.yml files are parsed as YAML and .json files are parsed as strict JSON Kubernetes manifests (non-Kubernetes JSON and malformed JSON without a Kubernetes JSON filename are unsupported).',
  'Static parsing limitations: nginx include directives are not followed and context overrides/add_header inheritance are not resolved; sshd Match blocks and Include directives are not resolved; systemd drop-ins and unit overrides are not resolved; Dockerfile base image contents, multi-stage copy semantics and build-time environment are not inspected; compose env_file (string, list and object path form, basic dotenv syntax: comments, blank lines, KEY=VALUE, export prefix, quoted and simple unquoted values; object required:false missing files are skipped silently) and extends (same-file service or target-root-relative compose file with limited merge semantics: mappings deep-merged, environment keyed-merged, additive keys including env_file/volumes/ports normalized from scalar/object/sequence forms and merged base then child, other values child-overridden) are resolved only inside the target root, while compose includes, compose interpolation, external/absolute paths, unsupported env_file format/invalid options, unsupported dotenv syntax, malformed/missing/unreadable/binary/oversize referenced files and extends cycles/deep chains are skipped or recorded with limitations; Kubernetes admission controllers, defaulting, mutating webhooks, policy engines, CRDs and controller behavior are not evaluated, kind: List wrappers are expanded recursively within bounded nesting (4) and item (1000) caps with skipped/malformed items reported as limitations, and JSON manifests do not support YAML-only features such as anchors, custom tags or multi-document streams.',
  'Docker Compose and Kubernetes YAML parsing uses the local yaml package with safe defaults (no custom tags or code execution, bounded alias expansion); JSON manifests are additionally validated with strict JSON.parse before YAML-AST position analysis; parse errors increment data.parseErrors and add a run limitation instead of aborting the scan.',
  'Compose env_file/extends referenced files are read-only, strictly confined to the target root (absolute paths, ../ escapes and symbolic links whose realpath resolves outside the root are rejected before any file content is opened; missing paths and broken links are skipped, except required:false missing env_file entries which are skipped silently); referenced files and bytes are bounded per run (MAX_COMPOSE_REFERENCED_FILES=32, MAX_COMPOSE_REFERENCED_FILE_BYTES=262144, MAX_COMPOSE_REFERENCED_TOTAL_BYTES=1048576), extends depth is bounded (MAX_COMPOSE_EXTENDS_DEPTH=8) and cycle detection rejects loops; caps set data.truncated=true with a limitation. File reads re-validate realpath immediately before open, open with O_NOFOLLOW and confirm opened fstat dev/ino matches the pre-open stat; because Node.js lacks openat/dirfd-relative open, a residual TOCTOU window remains if another process concurrently swaps a parent directory with a symlink. For single-file targets the target root for referenced files is the file parent directory.',
  'TLS checks are static: no certificate-chain building, revocation (CRL/OCSP), hostname or network checks are performed; certificate expiry is evaluated at the run timestamp; certificate/private-key mismatch is checked only when a file contains exactly one certificate and one private key; standalone private-key strength is checked only when no certificate block is present; encrypted private keys are not inspected; TLS evidence never includes certificate or private key body material.',
  'Secret detection uses pattern/heuristic matching only and never validates or uses a detected secret; values can be missed or misclassified. Raw configuration secrets (passwords, tokens, API keys, private keys, environment values) are never recorded: plaintext-secret observations carry only keyName and maskedValue (maskSecret output: first 4 characters + ellipsis + last 2 characters for values of length >= 10, otherwise <redacted>), including Compose environment/env_file values detected by sensitive key names or curated value patterns (only keyName/maskedValue and masked snippets are emitted, never raw env_file content or values); multi-line YAML scalar secret values in Compose/Kubernetes snippets are masked to the masked value placeholder (never raw line/prefix fragments); Kubernetes Secret stringData facts list sorted key names only; snippets, notes, titles, summaries, labels, limitations and errors are secret-redacted, and snippet fields are bounded to <= 200 characters after final redaction.',
  'Directory targets skip .git, .hg, .svn, node_modules, .cache, .turbo, .parcel-cache, __pycache__ and .venv; symbolic links are never followed during the directory walk; binary files (NUL byte in the first 8192 bytes), non-candidate files and oversize files are skipped without partial reads; .yaml/.yml and .json are candidates (non-Kubernetes JSON is skipped as unrecognized) while .env/.env.* files are not walked as standalone candidates and are only read when referenced by Compose env_file; maxFiles (default 1000), maxFileSizeBytes (default 2097152) and maxTotalBytes (default 16777216) caps apply and skips/truncations are reported as run limitations; candidate files that do not classify as a supported format are skipped with a limitation.',
  'Observation findings are capped at 2000 per run; when the cap is reached further observations are dropped, data.truncated is set to true and a run limitation is added once.',
  'Single-file targets require a readable regular text file: binary files and unsupported formats are rejected with TARGET_REJECTED; a file larger than the effective cap min(maxFileSizeBytes, maxTotalBytes) is partially read, data.truncated is set to true and a run limitation is added.',
  'Only the supported server-config formats and checks are covered: nginx, sshd_config, systemd units, Dockerfile, Docker Compose YAML (with root-bounded env_file/extends resolution), Kubernetes YAML/JSON manifests (with kind: List expansion) and PEM TLS certificates/private keys; other configuration formats, live services and runtime state are not evaluated.',
  'Rule-backed conclusions are static rule-pack claims derived from collected facts, not proof of exploitability or live misconfiguration; confidence and verification status are set per rule and rule selection is controlled by the rules argument.',
];

export const serverConfigAuditTool: ToolDescriptor = {
  name: 'server_config_audit',
  description:
    'Read-only, local, offline static security baseline for server configurations: audit a local file or directory passed with --kind server-config containing nginx, sshd_config, systemd units, Dockerfiles, Docker Compose YAML (resolving root-confined env_file/extends references), Kubernetes YAML/JSON manifests (expanding kind: List) and PEM TLS certificates/private keys. Emits deterministic observation findings with masked secret values only, then appends optional rule-backed conclusions from the server-config rule layer. Use it for authorized static review of local configuration files; it never connects to hosts, probes ports, runs live checks, executes configuration content or writes files. Pass rules:"none" for observations only.',
  returns: AUDIT_RETURNS,
  inputSchema: serverConfigInputSchema(),
  limitations: serverConfigAuditLimitations,
  readOnly: true,
};

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function errnoCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

function sanitizeAdapterError(error: WardError): WardError {
  const message = redactSecretsInText(error.message);
  const hint = error.hint === undefined ? undefined : redactSecretsInText(error.hint);
  const details = error.details === undefined ? undefined : redactSecretsInJsonValue(error.details);
  if (
    message === error.message &&
    hint === error.hint &&
    JSON.stringify(details) === JSON.stringify(error.details)
  ) {
    return error;
  }
  return new WardError({ code: error.code, message, hint, details, cause: error });
}

function binaryTargetError(raw: string, targetPath: string): WardError {
  return new WardError({
    code: 'TARGET_REJECTED',
    message:
      'Target "' +
      raw +
      '" looks like a binary file and cannot be scanned as a server configuration file',
    hint: 'Pass a text configuration file (binary files are not supported).',
    details: { target: raw, path: targetPath, kind: 'server-config' },
  });
}

function unsupportedFormatError(raw: string, targetPath: string): WardError {
  return new WardError({
    code: 'TARGET_REJECTED',
    message: 'Target "' + raw + '" is not a supported server configuration format',
    hint: SUPPORTED_FORMATS_HINT,
    details: { target: raw, path: targetPath, kind: 'server-config' },
  });
}

function unsupportedKindError(raw: string, kind: string): WardError {
  return new WardError({
    code: 'TARGET_REJECTED',
    message: 'Unsupported server-config target kind "' + kind + '"',
    hint: 'Use target kind server-config with a regular file or directory path.',
    details: { target: raw, kind },
  });
}

async function validateServerConfigTarget(input: TargetInput): Promise<TargetValidation> {
  if (input.kind !== 'server-config') {
    return { ok: false, error: unsupportedKindError(input.raw, input.kind) };
  }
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
          hint: 'Check the path and try again.',
          details: { target: input.raw, path: input.path },
        }),
      };
    }
    return {
      ok: false,
      error: new WardError({
        code: 'TARGET_REJECTED',
        message: 'Target "' + input.raw + '" could not be inspected: ' + errorMessage(error),
        hint: 'Check the target permissions and try again.',
        details: { target: input.raw, path: input.path },
        cause: error,
      }),
    };
  }
  if (stats.isDirectory()) {
    try {
      await access(input.path, fsConstants.R_OK);
    } catch (error) {
      return {
        ok: false,
        error: new WardError({
          code: 'TARGET_REJECTED',
          message: 'Directory "' + input.raw + '" is not readable: ' + errorMessage(error),
          hint: 'Make the target directory readable and retry.',
          details: { target: input.raw, path: input.path, kind: 'server-config' },
          cause: error,
        }),
      };
    }
    return { ok: true };
  }
  if (stats.isFile()) {
    try {
      await access(input.path, fsConstants.R_OK);
    } catch (error) {
      return {
        ok: false,
        error: new WardError({
          code: 'TARGET_REJECTED',
          message: 'File "' + input.raw + '" is not readable: ' + errorMessage(error),
          hint: 'Make the configuration file readable and retry.',
          details: { target: input.raw, path: input.path, kind: 'server-config' },
          cause: error,
        }),
      };
    }
    let capped;
    try {
      capped = await readTextFileCapped(input.path, DEFAULT_MAX_FILE_SIZE_BYTES);
    } catch (error) {
      return {
        ok: false,
        error: new WardError({
          code: 'TARGET_REJECTED',
          message: 'File "' + input.raw + '" could not be read: ' + errorMessage(error),
          hint: 'Check the file permissions and retry.',
          details: { target: input.raw, path: input.path, kind: 'server-config' },
          cause: error,
        }),
      };
    }
    if (capped.binary) {
      return { ok: false, error: binaryTargetError(input.raw, input.path) };
    }
    const format = classifyServerConfigFormat(path.basename(input.path), capped.content);
    if (format === null) {
      return { ok: false, error: unsupportedFormatError(input.raw, input.path) };
    }
    return { ok: true };
  }
  return {
    ok: false,
    error: new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + input.raw + '" is not a regular file or directory',
      hint: 'Pass a file or directory path.',
      details: { target: input.raw, path: input.path, kind: 'server-config' },
    }),
  };
}

function formatCountsObject(counts: Record<ServerConfigFormat, number>): JsonObject {
  return {
    nginx: counts.nginx,
    sshd: counts.sshd,
    systemd: counts.systemd,
    dockerfile: counts.dockerfile,
    compose: counts.compose,
    kubernetes: counts.kubernetes,
    tls: counts.tls,
  };
}

function assembleOutput(
  collection: CollectServerConfigResult,
  selection: string | string[] | undefined,
  timestamp: string,
): { findings: ToolOutput['findings']; limitations: string[]; summary: string; data: JsonObject } {
  const evaluation = evaluateRules({
    toolName: 'server_config_audit',
    facts: collection.facts,
    observations: collection.observations,
    timestamp,
    selection,
  });
  const findings = [...collection.observations, ...evaluation.conclusions];
  const rulePacks = evaluation.rulePacks.map((pack) => ({ id: pack.id, version: pack.version }));
  const data: JsonObject = {
    targetKind: 'server-config',
    filesScanned: collection.filesScanned,
    filesSkipped: collection.filesSkipped,
    bytesRead: collection.bytesRead,
    truncated: collection.truncated,
    filesByFormat: formatCountsObject(collection.filesByFormat),
    observations: formatCountsObject(collection.counts),
    parseErrors: collection.parseErrors,
    rulePacks,
    rulesEvaluated: evaluation.rulesEvaluated,
    rulesMatched: evaluation.rulesMatched,
  };
  const filesSummary = SERVER_CONFIG_FORMATS.map(
    (format) => format + ' ' + String(collection.filesByFormat[format]),
  ).join(', ');
  const observationsSummary = SERVER_CONFIG_FORMATS.map(
    (format) => format + ' ' + String(collection.counts[format]),
  ).join(', ');
  const rulePackSummary =
    rulePacks.length > 0
      ? rulePacks.map((pack) => pack.id + '@' + pack.version).join(', ')
      : '(none)';
  const summary =
    'Scanned ' +
    String(collection.filesScanned) +
    ' server-config file(s) (' +
    String(collection.bytesRead) +
    ' byte(s), ' +
    String(collection.filesSkipped) +
    ' skipped' +
    (collection.truncated ? ', truncated' : '') +
    '); files by format: ' +
    filesSummary +
    '; observations: ' +
    observationsSummary +
    '; ' +
    String(collection.parseErrors) +
    ' parse error(s); rule packs: ' +
    rulePackSummary +
    ', rules evaluated ' +
    String(evaluation.rulesEvaluated) +
    ', rules matched ' +
    String(evaluation.rulesMatched) +
    '; ' +
    String(evaluation.conclusions.length) +
    ' conclusion(s).';
  return { findings, limitations: collection.limitations, summary, data };
}

async function executeServerConfigTool(tool: string, context: ToolContext): Promise<ToolOutput> {
  if (tool !== 'server_config_audit') {
    throw new WardError({
      code: 'TOOL_NOT_FOUND',
      message: 'Unknown server-config tool "' + tool + '"',
      hint: 'Available server-config tools: server_config_audit.',
      details: { tool, adapter: 'server-config' },
    });
  }
  if (context.target.kind !== 'server-config') {
    throw unsupportedKindError(context.target.path, context.target.kind);
  }

  const selection = readRulesSelectionArg(context.args);
  const maxFiles = readIntegerArg(context.args, 'maxFiles', DEFAULT_MAX_FILES);
  const maxFileSizeBytes = readIntegerArg(
    context.args,
    'maxFileSizeBytes',
    DEFAULT_MAX_FILE_SIZE_BYTES,
  );
  const maxTotalBytes = readIntegerArg(context.args, 'maxTotalBytes', DEFAULT_MAX_TOTAL_BYTES);
  const absPath = context.target.path;

  let stats;
  try {
    stats = await stat(absPath);
  } catch (error) {
    const code = errnoCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      throw new WardError({
        code: 'TARGET_NOT_FOUND',
        message: 'Target "' + absPath + '" does not exist',
        hint: 'Check the path and try again.',
        details: { path: absPath },
      });
    }
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + absPath + '" could not be inspected: ' + errorMessage(error),
      hint: 'Check the target permissions and try again.',
      details: { path: absPath },
      cause: error,
    });
  }

  let collection: CollectServerConfigResult;
  if (stats.isDirectory()) {
    let walk;
    try {
      walk = await walkTextFiles(absPath, {
        maxFiles,
        maxFileSizeBytes,
        maxTotalBytes,
        isCandidateFile: isServerConfigCandidate,
      });
    } catch (error) {
      if (isWardError(error)) throw error;
      throw new WardError({
        code: 'TARGET_REJECTED',
        message: 'Directory "' + absPath + '" could not be read: ' + errorMessage(error),
        hint: 'Check that the directory exists and is readable, then retry.',
        details: { path: absPath, kind: 'server-config' },
        cause: error,
      });
    }
    const files: CollectServerConfigFile[] = walk.files.map((file) => ({
      relativePath: file.relativePath,
      content: file.content,
      sizeBytes: file.sizeBytes,
    }));
    collection = collectServerConfig({
      files,
      now: context.timestamp,
      extraSkipped: walk.filesSkipped,
      walkerLimitations: walkLimitations(walk),
      baseTruncated: walk.truncated,
      referenceLoader: createComposeReferenceLoader(absPath),
    });
  } else if (stats.isFile()) {
    const effectiveCap = Math.min(maxFileSizeBytes, maxTotalBytes);
    let capped;
    try {
      capped = await readTextFileCapped(absPath, effectiveCap);
    } catch (error) {
      throw new WardError({
        code: 'TARGET_REJECTED',
        message: 'File "' + absPath + '" could not be read: ' + errorMessage(error),
        hint: 'Check the file permissions and retry.',
        details: { path: absPath, kind: 'server-config' },
        cause: error,
      });
    }
    if (capped.binary) throw binaryTargetError(absPath, absPath);
    const baseName = path.basename(absPath);
    const format = classifyServerConfigFormat(baseName, capped.content);
    if (format === null) throw unsupportedFormatError(absPath, absPath);
    const contentBytes = Buffer.byteLength(capped.content, 'utf8');
    const walkerLimitations: string[] = [];
    if (capped.truncated) {
      walkerLimitations.push(
        'File read was truncated at the effective cap; only the read portion was analyzed (effective cap: ' +
          String(effectiveCap) +
          ' bytes = min(maxFileSizeBytes, maxTotalBytes)).',
      );
    }
    const files: CollectServerConfigFile[] = [
      { relativePath: baseName, content: capped.content, sizeBytes: contentBytes },
    ];
    collection = collectServerConfig({
      files,
      now: context.timestamp,
      walkerLimitations,
      baseTruncated: capped.truncated,
      referenceLoader: createComposeReferenceLoader(path.dirname(absPath)),
    });
  } else {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + absPath + '" is not a regular file or directory',
      hint: 'Pass a file or directory path.',
      details: { path: absPath, kind: 'server-config' },
    });
  }

  const assembled = assembleOutput(collection, selection, context.timestamp);
  const output: ToolOutput = {
    findings: assembled.findings,
    limitations: assembled.limitations,
    summary: assembled.summary,
    data: assembled.data,
  };
  return boundSnippetsInJsonValue(redactSecretsInJsonValue(output), 200);
}

export const serverConfigAdapter: TargetAdapter = {
  id: 'server-config',
  name: 'Server config baseline',
  description:
    'Read-only, local, offline static security baseline for server configurations: audit a local file or directory passed with --kind server-config containing nginx, sshd_config, systemd units, Dockerfiles, Docker Compose YAML (root-confined env_file/extends), Kubernetes YAML/JSON manifests (kind: List expansion) and PEM TLS certificates/private keys; records deterministic observation findings with masked secret values and optional rule-backed conclusions without connecting to hosts, probing ports, running live checks, executing configuration content or writing files.',
  targetKinds: [
    {
      id: 'server-config',
      label: 'Server configuration',
      description:
        'Local server configuration file or directory (nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON, PEM TLS certificate/private key) audited offline and read-only; pass --kind server-config explicitly.',
      source: 'path',
      requiresExplicitKind: true,
    },
  ],
  externalTools: [],
  tools: [serverConfigAuditTool],
  detect: () => 0,
  validateTarget: async (input) => {
    try {
      const result = await validateServerConfigTarget(input);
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
      return await executeServerConfigTool(tool, context);
    } catch (error) {
      if (isWardError(error)) throw sanitizeAdapterError(error);
      throw error;
    }
  },
};
