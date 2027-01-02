import { readdir, stat } from 'node:fs/promises';
import { WardError, isWardError } from '../../core/errors.js';
import type {
  JsonObject,
  TargetAdapter,
  TargetInput,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
} from '../../core/types.js';
import { redactSecretsInJsonValue, redactSecretsInText } from '../shared/secrets.js';
import { ASAR_INVALID_HINT, executeElectronAudit } from './audit.js';
import { AsarFormatError, readAsarHeader } from './asar.js';

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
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

function rulesProperty(): JsonObject {
  return {
    description:
      'Rule selection: omit or "default" runs all 6 built-in rule packs (147 rules; only the electron pack matches electron.* facts from this tool, so other packs evaluate with no matches); "none" returns observations only; a pack id (e.g. "electron"), a rule id, or an array of pack/rule ids selects specific rules. Unknown pack or rule ids fail with INVALID_ARGUMENT and list available ids in details.availablePacks/details.availableRules.',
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

const electronAuditLimitations = [
  'Local read-only static analysis only: target files are never modified, the Electron application is never launched, JavaScript is never executed and no network requests are made.',
  'Electron settings are detected with deterministic text heuristics: webPreferences parsing is single-level regex based, certificate-error and setCertificateVerifyProc checks use a bounded 500-character lookahead window, contextBridge analysis inspects at most 600 characters of call text, and obfuscated, computed, minified or dynamically constructed values can be missed or misclassified.',
  'CSP checks inspect <meta http-equiv="Content-Security-Policy"> tags in .html/.htm files and in .jsx/.tsx files containing template HTML markers; HTTP headers or runtime-injected policies are not evaluated.',
  'Secret detection uses curated text patterns plus extended sensitive-key assignments (for example env-style token or password assignments; long benign identifier-like or same-key assignments such as a plain authentication word are skipped) and never validates or uses a detected secret; every reported value is masked and raw secret values are never written to results, evidence, facts or limitations. Quoted literal values stored through localStorage/sessionStorage setItem(...), dot (localStorage.token = ...) and bracket (sessionStorage["token"] = ...) forms, including window./globalThis prefixes, are masked at any literal length (short values become <redacted>). Secret findings are capped at 1000 per run and adjacent unterminated private-key headers separated only by whitespace are merged into one finding; both mark data.truncated=true and add a run limitation.',
  'Directory targets skip node_modules, VCS metadata, caches, symbolic links, binary files and non-text-like extensions; skipped entries are counted and reported in limitations and hidden content is not analyzed.',
  'ASAR archives are parsed in memory only and entries are never extracted to disk, written or executed; header size (4 MiB), directory nesting depth (256), entry count (maxAsarEntries), entry size (maxAsarEntryBytes), scanned entry count (maxFiles) and cumulative read bytes (maxTotalBytes) caps apply, and skipped or truncated content is not analyzed.',
  'ASAR entries under node_modules, link entries, unpacked entries, non-text-like entries, binary entries, over-size entries and entries outside the archive bounds are skipped with counts and limitations; over-size or out-of-bounds entries are never partially parsed and app.asar.unpacked content is not scanned.',
  'Rule-backed conclusions are static claims derived from collected facts, not proof of exploitability; confidence and verification status are set per rule and rule selection is controlled by the rules argument.',
];

export const electronAuditTool: ToolDescriptor = {
  name: 'electron_audit',
  description:
    'Read-only, local static security baseline for an Electron application: analyze an unpacked app directory (--kind electron-app) or an Electron ASAR archive file (--kind asar-archive, e.g. app.asar) and record observation findings for webPreferences flags, CSP meta tags, contextBridge exposures, BrowserWindow navigation and permission handlers, shell.openExternal arguments, certificate validation bypass indicators, auto-updater configuration and embedded secrets, then append optional rule-backed conclusions from the electron rule layer. Use it when you are authorized to inspect a local Electron app or ASAR archive and want static posture facts without launching the app, executing JavaScript, extracting the archive or making network requests. For unsupported or unknown rule selections it fails with INVALID_ARGUMENT; pass rules:"none" for observations only.',
  returns:
    'findings: observations with stable ids electron_audit:obs:web-preferences-<n> (kind electron.web-preferences; data = { file, line, column, nodeIntegration, contextIsolation, sandbox, webSecurity, allowRunningInsecureContent, enableRemoteModule (each true/false/null), preload (literal path bounded <=256 or null) }); electron_audit:obs:csp-<n> (kind electron.html-csp; data = { file, line, column, hasMetaCsp, content (bounded <=512) or null, hasUnsafeInline, hasWildcard }); electron_audit:obs:context-bridge-<n> (kind electron.context-bridge; data = { file, line, column, apiName, exposesIpcRenderer, genericIpcPassthrough, dangerousModules (sorted) }); electron_audit:obs:navigation-1 (kind electron.navigation, emitted only when a scanned source references BrowserWindow; data = { mainFiles (sorted), hasWillNavigate, hasWindowOpenHandler, hasPermissionRequestHandler, loadsHttpUrl }); electron_audit:obs:open-external-<n> (kind electron.open-external; data = { file, line, column, argument (bounded <=200, secret- and URL-credential-redacted), isLiteral, literalUrlScheme (http|https|file|other|null) }); electron_audit:obs:cert-validation-<n> (kind electron.cert-validation; data = { file, line, column, indicator (certificate-error-allow|set-certificate-verify-proc-zero|reject-unauthorized-false) }); electron_audit:obs:auto-update-1 (kind electron.auto-update, emitted only when autoUpdater/electron-updater is referenced; data = { files (sorted), feedUrl (bounded <=256, URL-credential-redacted) or null, feedScheme (http|https|null), allowDowngrade (boolean|null), hasSignatureVerification }); electron_audit:obs:secret-<n> (kind electron.secret; data = { patternId, category, label, file, line, column, maskedValue, keyName? }; maskedValue is the maskSecret output and raw secret values never appear); optional electron_audit:obs:package (kind electron.package; data = { file, valid, parseError, name, version, main, electron, electronUpdater }); plus rule-backed conclusion findings selected by rules; conclusion data mirrors the matched fact payload. Evidence: kind location for text matches with source = relative path or "<archive basename>:<entry path>", 1-based line/column inside the file or entry and snippet <=200 characters secret-redacted (snippet fields are bounded again after final redaction so replacement text cannot exceed 200 characters); kind file for app-level navigation/auto-update evidence (one entry per relevant file); kind json for the package.json observation with a bounded redacted snippet. output.data = { targetKind (electron-app|asar-archive), filesScanned, filesSkipped, bytesRead, truncated, asarEntriesScanned (number|null), asarEntriesSkipped (number|null), observations { webPreferences, csp, contextBridge, navigation, openExternal, certValidation, autoUpdate, secrets }, rulePacks [{ id, version }], rulesEvaluated, rulesMatched }; output.summary = deterministic scan, observation-category and conclusion counts. data.truncated is also true when secret findings reach the per-run cap or adjacent unterminated PEM headers are merged.',
  readOnly: true,
  limitations: electronAuditLimitations,
  inputSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      rules: rulesProperty(),
      maxFiles: {
        type: 'integer',
        minimum: 1,
        maximum: 5000,
        default: 1000,
        description:
          'Maximum number of text files scanned for an electron-app directory target or text entries read for an asar-archive target (default 1000, range 1..5000). Reaching the cap stops scanning, sets truncated=true and adds a limitation.',
      },
      maxFileSizeBytes: {
        type: 'integer',
        minimum: 1024,
        maximum: 16777216,
        default: 2097152,
        description:
          'Maximum size in bytes of a single directory file for an electron-app target; larger files are skipped without partial reads and set truncated=true (default 2097152, range 1024..16777216). For asar-archive targets the per-entry size cap is maxAsarEntryBytes.',
      },
      maxTotalBytes: {
        type: 'integer',
        minimum: 1024,
        maximum: 67108864,
        default: 16777216,
        description:
          'Maximum cumulative bytes read across an electron-app directory walk or asar-archive entries; reaching the cap stops scanning before exceeding it and sets truncated=true (default 16777216, range 1024..67108864).',
      },
      maxAsarEntries: {
        type: 'integer',
        minimum: 1,
        maximum: 10000,
        default: 2000,
        description:
          'Maximum number of ASAR entries examined for an asar-archive target; remaining entries are skipped and truncated=true (default 2000, range 1..10000).',
      },
      maxAsarEntryBytes: {
        type: 'integer',
        minimum: 1024,
        maximum: 16777216,
        default: 2097152,
        description:
          'Maximum size in bytes of a single ASAR entry; larger entries are skipped without partial parsing and set truncated=true (default 2097152, range 1024..16777216).',
      },
    },
  },
};

async function validateElectronDirectory(input: TargetInput): Promise<void> {
  const absPath = input.path;
  let stats;
  try {
    stats = await stat(absPath);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      throw new WardError({
        code: 'TARGET_NOT_FOUND',
        message: 'Target "' + input.raw + '" does not exist',
        hint: 'Check the path and try again.',
        details: { target: input.raw, path: absPath },
      });
    }
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + input.raw + '" could not be inspected: ' + errorMessage(error),
      hint: 'Check directory permissions and try again.',
      details: { target: input.raw, path: absPath },
    });
  }
  if (!stats.isDirectory()) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + input.raw + '" is not a directory',
      hint: 'Pass an application directory path with --kind electron-app (use --kind asar-archive for a single ASAR archive file).',
      details: { target: input.raw, path: absPath, kind: 'electron-app' },
    });
  }
  try {
    await readdir(absPath);
  } catch (error) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Directory "' + input.raw + '" is not readable: ' + errorMessage(error),
      hint: 'Check directory permissions and try again.',
      details: { target: input.raw, path: absPath },
    });
  }
}

async function validateAsarArchive(input: TargetInput): Promise<void> {
  const absPath = input.path;
  let stats;
  try {
    stats = await stat(absPath);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      throw new WardError({
        code: 'TARGET_NOT_FOUND',
        message: 'Target "' + input.raw + '" does not exist',
        hint: 'Check the path and try again.',
        details: { target: input.raw, path: absPath },
      });
    }
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + input.raw + '" could not be inspected: ' + errorMessage(error),
      hint: 'Check file permissions and try again.',
      details: { target: input.raw, path: absPath },
    });
  }
  if (!stats.isFile()) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + input.raw + '" is not a regular file',
      hint: 'Pass an ASAR archive file with --kind asar-archive (use --kind electron-app for an unpacked directory).',
      details: { target: input.raw, path: absPath, kind: 'asar-archive' },
    });
  }
  try {
    await readAsarHeader(absPath);
  } catch (error) {
    if (error instanceof AsarFormatError) {
      throw new WardError({
        code: 'TARGET_REJECTED',
        message:
          'Target "' + input.raw + '" is not a valid Electron ASAR archive: ' + error.message,
        hint: ASAR_INVALID_HINT,
        details: { target: input.raw, path: absPath, reason: error.reason },
        cause: error,
      });
    }
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      throw new WardError({
        code: 'TARGET_NOT_FOUND',
        message: 'Target "' + input.raw + '" does not exist',
        hint: 'Check the path and try again.',
        details: { target: input.raw, path: absPath },
      });
    }
    if (code === 'EACCES' || code === 'EPERM') {
      throw new WardError({
        code: 'TARGET_REJECTED',
        message: 'Target "' + input.raw + '" is not readable: ' + errorMessage(error),
        hint: 'Check file permissions and try again.',
        details: { target: input.raw, path: absPath },
        cause: error,
      });
    }
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: 'Target "' + input.raw + '" could not be read: ' + errorMessage(error),
      hint: 'Check file permissions and try again.',
      details: { target: input.raw, path: absPath },
      cause: error,
    });
  }
}

export const electronAdapter: TargetAdapter = {
  id: 'electron',
  name: 'Electron app audit',
  description:
    'Read-only, local static security baseline for Electron applications: scans an unpacked app directory (electron-app) or an Electron ASAR archive parsed in memory (asar-archive) for webPreferences flags, CSP meta tags, contextBridge exposures, navigation/permission handlers, shell.openExternal arguments, certificate validation bypasses, auto-updater configuration and masked embedded secrets, then runs optional electron rule-backed conclusions.',
  targetKinds: [
    {
      id: 'electron-app',
      label: 'Electron app (directory)',
      description:
        'Unpacked Electron application directory (source tree or extracted build) scanned with deterministic local read-only heuristics; node_modules, VCS metadata, caches, symbolic links, binary files and non-text files are skipped.',
      source: 'directory',
      requiresExplicitKind: true,
    },
    {
      id: 'asar-archive',
      label: 'Electron ASAR archive (file)',
      description:
        'Electron ASAR archive file (e.g. app.asar) parsed in memory for static analysis; entries are never extracted to disk or executed.',
      source: 'file',
      requiresExplicitKind: true,
    },
  ],
  externalTools: [],
  tools: [electronAuditTool],
  detect: () => 0,
  validateTarget: async (input) => {
    try {
      if (input.kind === 'electron-app') {
        await validateElectronDirectory(input);
      } else if (input.kind === 'asar-archive') {
        await validateAsarArchive(input);
      } else {
        return {
          ok: false,
          error: new WardError({
            code: 'TARGET_UNSUPPORTED',
            message: 'Unknown electron target kind "' + input.kind + '"',
            hint: 'Use --kind electron-app for an unpacked Electron app directory or --kind asar-archive for an ASAR archive file.',
            details: { kind: input.kind, target: input.raw },
          }),
        };
      }
      return { ok: true };
    } catch (error) {
      if (isWardError(error)) return { ok: false, error: sanitizeAdapterError(error) };
      throw error;
    }
  },
  execute: async (tool: string, context: ToolContext): Promise<ToolOutput> => {
    if (tool !== 'electron_audit') {
      throw new WardError({
        code: 'TOOL_NOT_FOUND',
        message: 'Unknown electron tool "' + tool + '"',
        hint: 'Available electron tools: electron_audit.',
        details: { tool, adapter: 'electron' },
      });
    }
    try {
      return await executeElectronAudit(context);
    } catch (error) {
      if (isWardError(error)) throw sanitizeAdapterError(error);
      throw error;
    }
  },
};
