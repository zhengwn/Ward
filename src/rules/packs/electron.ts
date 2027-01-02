import type { JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../facts.js';
import type {
  ElectronAutoUpdateFactData,
  ElectronCertValidationFactData,
  ElectronContextBridgeFactData,
  ElectronNavigationFactData,
  ElectronOpenExternalFactData,
  ElectronSecretFactData,
  ElectronWebPreferencesFactData,
  HtmlCspMetaFactData,
} from '../facts.js';
import type { RulePack } from '../types.js';

/**
 * Runtime shape guards for fact payloads. Rules are pure and must return null
 * instead of throwing when a fact payload is missing optional fields.
 */

type FieldBag<T> = Partial<Record<keyof T, unknown>>;

function fieldBag<T>(data: JsonObject): FieldBag<T> {
  return data as unknown as FieldBag<T>;
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function booleanOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

interface WebPreferencesView {
  file: string | null;
  line: number | null;
  column: number | null;
  nodeIntegration: boolean | null;
  contextIsolation: boolean | null;
  sandbox: boolean | null;
  webSecurity: boolean | null;
  allowRunningInsecureContent: boolean | null;
  enableRemoteModule: boolean | null;
  preload: string | null;
}

function parseWebPreferences(fact: { data: JsonObject }): WebPreferencesView {
  const raw = fieldBag<ElectronWebPreferencesFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    nodeIntegration: booleanOrNull(raw['nodeIntegration']),
    contextIsolation: booleanOrNull(raw['contextIsolation']),
    sandbox: booleanOrNull(raw['sandbox']),
    webSecurity: booleanOrNull(raw['webSecurity']),
    allowRunningInsecureContent: booleanOrNull(raw['allowRunningInsecureContent']),
    enableRemoteModule: booleanOrNull(raw['enableRemoteModule']),
    preload: stringOrNull(raw['preload']),
  };
}

type WebPreferencesOption =
  | 'nodeIntegration'
  | 'contextIsolation'
  | 'sandbox'
  | 'webSecurity'
  | 'allowRunningInsecureContent'
  | 'enableRemoteModule';

function webPreferenceData(
  data: WebPreferencesView,
  option: WebPreferencesOption,
  value: boolean,
): JsonObject {
  return {
    file: data.file,
    line: data.line,
    column: data.column,
    option,
    value,
    preload: data.preload,
  };
}

interface HtmlCspView {
  file: string | null;
  line: number | null;
  column: number | null;
  hasMetaCsp: boolean | null;
  content: string | null;
  hasUnsafeInline: boolean | null;
  hasWildcard: boolean | null;
}

function parseHtmlCsp(fact: { data: JsonObject }): HtmlCspView {
  const raw = fieldBag<HtmlCspMetaFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    hasMetaCsp: booleanOrNull(raw['hasMetaCsp']),
    content: stringOrNull(raw['content']),
    hasUnsafeInline: booleanOrNull(raw['hasUnsafeInline']),
    hasWildcard: booleanOrNull(raw['hasWildcard']),
  };
}

function htmlCspData(data: HtmlCspView): JsonObject {
  return {
    file: data.file,
    line: data.line,
    column: data.column,
    hasMetaCsp: data.hasMetaCsp,
    content: data.content,
    hasUnsafeInline: data.hasUnsafeInline,
    hasWildcard: data.hasWildcard,
  };
}

interface ContextBridgeView {
  file: string | null;
  line: number | null;
  column: number | null;
  apiName: string | null;
  exposesIpcRenderer: boolean | null;
  genericIpcPassthrough: boolean | null;
  dangerousModules: string[];
}

function parseContextBridge(fact: { data: JsonObject }): ContextBridgeView {
  const raw = fieldBag<ElectronContextBridgeFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    apiName: stringOrNull(raw['apiName']),
    exposesIpcRenderer: booleanOrNull(raw['exposesIpcRenderer']),
    genericIpcPassthrough: booleanOrNull(raw['genericIpcPassthrough']),
    dangerousModules: stringArray(raw['dangerousModules']),
  };
}

function contextBridgeData(data: ContextBridgeView): JsonObject {
  return {
    file: data.file,
    line: data.line,
    column: data.column,
    apiName: data.apiName,
    exposesIpcRenderer: data.exposesIpcRenderer,
    genericIpcPassthrough: data.genericIpcPassthrough,
    dangerousModules: [...data.dangerousModules],
  };
}

interface NavigationView {
  mainFiles: string[];
  hasWillNavigate: boolean | null;
  hasWindowOpenHandler: boolean | null;
  hasPermissionRequestHandler: boolean | null;
  loadsHttpUrl: boolean | null;
}

function parseNavigation(fact: { data: JsonObject }): NavigationView {
  const raw = fieldBag<ElectronNavigationFactData>(fact.data);
  return {
    mainFiles: stringArray(raw['mainFiles']),
    hasWillNavigate: booleanOrNull(raw['hasWillNavigate']),
    hasWindowOpenHandler: booleanOrNull(raw['hasWindowOpenHandler']),
    hasPermissionRequestHandler: booleanOrNull(raw['hasPermissionRequestHandler']),
    loadsHttpUrl: booleanOrNull(raw['loadsHttpUrl']),
  };
}

function navigationData(data: NavigationView): JsonObject {
  return {
    mainFiles: [...data.mainFiles],
    mainFileCount: data.mainFiles.length,
    hasWillNavigate: data.hasWillNavigate,
    hasWindowOpenHandler: data.hasWindowOpenHandler,
    hasPermissionRequestHandler: data.hasPermissionRequestHandler,
    loadsHttpUrl: data.loadsHttpUrl,
  };
}

interface OpenExternalView {
  file: string | null;
  line: number | null;
  column: number | null;
  argument: string | null;
  isLiteral: boolean | null;
  literalUrlScheme: string | null;
}

function parseOpenExternal(fact: { data: JsonObject }): OpenExternalView {
  const raw = fieldBag<ElectronOpenExternalFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    argument: stringOrNull(raw['argument']),
    isLiteral: booleanOrNull(raw['isLiteral']),
    literalUrlScheme: stringOrNull(raw['literalUrlScheme']),
  };
}

function openExternalData(data: OpenExternalView): JsonObject {
  return {
    file: data.file,
    line: data.line,
    column: data.column,
    argument: data.argument,
    isLiteral: data.isLiteral,
    literalUrlScheme: data.literalUrlScheme,
  };
}

interface CertValidationView {
  file: string | null;
  line: number | null;
  column: number | null;
  indicator: string | null;
}

function parseCertValidation(fact: { data: JsonObject }): CertValidationView {
  const raw = fieldBag<ElectronCertValidationFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    indicator: stringOrNull(raw['indicator']),
  };
}

function certValidationData(data: CertValidationView): JsonObject {
  return {
    file: data.file,
    line: data.line,
    column: data.column,
    indicator: data.indicator,
  };
}

interface AutoUpdateView {
  files: string[];
  feedUrl: string | null;
  feedScheme: string | null;
  allowDowngrade: boolean | null;
  hasSignatureVerification: boolean | null;
}

function parseAutoUpdate(fact: { data: JsonObject }): AutoUpdateView {
  const raw = fieldBag<ElectronAutoUpdateFactData>(fact.data);
  return {
    files: stringArray(raw['files']),
    feedUrl: stringOrNull(raw['feedUrl']),
    feedScheme: stringOrNull(raw['feedScheme']),
    allowDowngrade: booleanOrNull(raw['allowDowngrade']),
    hasSignatureVerification: booleanOrNull(raw['hasSignatureVerification']),
  };
}

function autoUpdateData(data: AutoUpdateView): JsonObject {
  return {
    files: [...data.files],
    feedUrl: data.feedUrl,
    feedScheme: data.feedScheme,
    allowDowngrade: data.allowDowngrade,
    hasSignatureVerification: data.hasSignatureVerification,
  };
}

interface SecretView {
  patternId: string | null;
  category: string | null;
  label: string | null;
  file: string | null;
  line: number | null;
  column: number | null;
  maskedValue: string | null;
  keyName: string | null;
}

function parseSecret(fact: { data: JsonObject }): SecretView {
  const raw = fieldBag<ElectronSecretFactData>(fact.data);
  return {
    patternId: stringOrNull(raw['patternId']),
    category: stringOrNull(raw['category']),
    label: stringOrNull(raw['label']),
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    maskedValue: stringOrNull(raw['maskedValue']),
    keyName: stringOrNull(raw['keyName']),
  };
}

/** Deterministic secret context; only the pre-masked value is ever copied. */
function secretData(data: SecretView): JsonObject {
  const result: JsonObject = {
    patternId: data.patternId,
    category: data.category,
    label: data.label,
    file: data.file,
    line: data.line,
    column: data.column,
    maskedValue: data.maskedValue,
  };
  if (data.keyName !== null) {
    result['keyName'] = data.keyName;
  }
  return result;
}

/** Deterministic Electron application security baseline rule pack. */
export const electronRulePack: RulePack = {
  id: 'electron',
  version: '1.0.0',
  title: 'Electron security baseline',
  description:
    'Deterministic baseline rules for Electron webPreferences, Content-Security-Policy meta tags, contextBridge and IPC exposure, navigation and permission handlers, shell.openExternal arguments, certificate validation, auto-update feed and signature checks, and embedded secrets.',
  rules: [
    {
      id: 'electron.web-preferences.node-integration',
      title: 'nodeIntegration is enabled in webPreferences',
      description:
        'Enabling nodeIntegration gives renderer content direct access to Node.js APIs; renderers should not run with full Node.js privileges.',
      kind: 'electron.web-preferences',
      severity: 'high',
      cwe: ['CWE-749'],
      tags: ['electron', 'web-preferences'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
      evaluate(fact) {
        const data = parseWebPreferences(fact);
        if (data.nodeIntegration !== true) return null;
        return { data: webPreferenceData(data, 'nodeIntegration', true) };
      },
      remediation: {
        summary:
          'Disable nodeIntegration for renderer windows and keep privileged Node.js access in the main process.',
        steps: [
          'Set nodeIntegration: false (the default) on every BrowserWindow webPreferences block.',
          'Move file system, shell and OS operations into main-process handlers reached through a narrow preload contextBridge API.',
          'Keep contextIsolation: true and sandbox: true so renderer JavaScript cannot reach Node.js internals.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#2-do-not-enable-nodejs-integration-for-remote-content',
          'https://www.electronjs.org/docs/latest/api/browser-window',
          'https://cwe.mitre.org/data/definitions/749.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the webPreferences object literal in the scanned source and checked nodeIntegration === true.',
      },
      limitations: [
        'Only inspects single-level webPreferences object literals found statically; values assigned through variables, spread objects or helper functions are not resolved.',
        'A static webPreferences flag does not prove that the window loads untrusted content; it reports the insecure configuration regardless of runtime reachability.',
      ],
    },
    {
      id: 'electron.web-preferences.context-isolation-disabled',
      title: 'contextIsolation is disabled in webPreferences',
      description:
        'Disabling contextIsolation runs preload scripts in the same JavaScript context as the page, allowing loaded content to tamper with privileged APIs.',
      kind: 'electron.web-preferences',
      severity: 'high',
      cwe: ['CWE-693'],
      tags: ['electron', 'web-preferences'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
      evaluate(fact) {
        const data = parseWebPreferences(fact);
        if (data.contextIsolation !== false) return null;
        return { data: webPreferenceData(data, 'contextIsolation', false) };
      },
      remediation: {
        summary:
          'Enable contextIsolation so preload scripts run in an isolated world separate from page scripts.',
        steps: [
          'Remove contextIsolation: false from webPreferences, or set contextIsolation: true explicitly.',
          'Expose only the minimal required APIs from the preload script through contextBridge.exposeInMainWorld.',
          'Avoid passing Electron or Node.js objects directly through the bridge; expose narrow, validated functions instead.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/context-isolation',
          'https://www.electronjs.org/docs/latest/tutorial/security#3-enable-context-isolation',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the webPreferences object literal in the scanned source and checked contextIsolation === false.',
      },
      limitations: [
        'Only inspects single-level webPreferences object literals found statically; computed option values are not evaluated.',
        'Some legacy preload scripts rely on shared globals and require an API migration before contextIsolation can be turned on.',
      ],
    },
    {
      id: 'electron.web-preferences.sandbox-disabled',
      title: 'sandbox is disabled in webPreferences',
      description:
        'Disabling the renderer sandbox gives the renderer process broader OS access; Electron enables sandboxed renderers by default.',
      kind: 'electron.web-preferences',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['electron', 'web-preferences'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
      evaluate(fact) {
        const data = parseWebPreferences(fact);
        if (data.sandbox !== false) return null;
        return { data: webPreferenceData(data, 'sandbox', false) };
      },
      remediation: {
        summary:
          'Keep renderer sandboxing enabled and remove sandbox: false unless a documented constraint requires it.',
        steps: [
          'Remove sandbox: false from webPreferences, or set sandbox: true and verify the preload script only uses the sandboxed preload API surface.',
          'Move Node.js-dependent preload logic into the main process or a dedicated utility process.',
          'If an unsandboxed window is unavoidable, restrict it to trusted local content and document the exception.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/sandbox',
          'https://www.electronjs.org/docs/latest/tutorial/security#4-enable-process-sandboxing',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the webPreferences object literal in the scanned source and checked sandbox === false.',
      },
      limitations: [
        'Only inspects single-level webPreferences object literals found statically; computed option values are not evaluated.',
        'An unsandboxed renderer may still be constrained by contextIsolation and other settings; this rule reports the explicit configuration only.',
      ],
    },
    {
      id: 'electron.web-preferences.web-security-disabled',
      title: 'webSecurity is disabled in webPreferences',
      description:
        'Setting webSecurity to false disables the same-origin policy and other browser security checks in the renderer.',
      kind: 'electron.web-preferences',
      severity: 'high',
      cwe: ['CWE-942'],
      tags: ['electron', 'web-preferences'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
      evaluate(fact) {
        const data = parseWebPreferences(fact);
        if (data.webSecurity !== false) return null;
        return { data: webPreferenceData(data, 'webSecurity', false) };
      },
      remediation: {
        summary:
          'Keep webSecurity enabled and fix cross-origin requests with a proper proxy or CSP instead of disabling it.',
        steps: [
          'Remove webSecurity: false from webPreferences.',
          'Serve local resources through a custom secure protocol or a local HTTP server with CORS headers instead of bypassing the same-origin policy.',
          'Review any content that depended on cross-origin reads to ensure it still loads with normal browser security checks.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security',
          'https://www.electronjs.org/docs/latest/api/browser-window',
          'https://cwe.mitre.org/data/definitions/942.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the webPreferences object literal in the scanned source and checked webSecurity === false.',
      },
      limitations: [
        'Only inspects single-level webPreferences object literals found statically; computed option values are not evaluated.',
        'Disabling webSecurity is sometimes used for local development; this rule does not determine whether the window is only used in development mode.',
      ],
    },
    {
      id: 'electron.web-preferences.allow-running-insecure-content',
      title: 'allowRunningInsecureContent is enabled in webPreferences',
      description:
        'Enabling allowRunningInsecureContent lets HTTPS pages load active HTTP resources, allowing content to be tampered with in transit.',
      kind: 'electron.web-preferences',
      severity: 'medium',
      cwe: ['CWE-319'],
      tags: ['electron', 'web-preferences'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
      evaluate(fact) {
        const data = parseWebPreferences(fact);
        if (data.allowRunningInsecureContent !== true) return null;
        return { data: webPreferenceData(data, 'allowRunningInsecureContent', true) };
      },
      remediation: {
        summary:
          'Serve all renderer content and subresources over HTTPS and remove allowRunningInsecureContent.',
        steps: [
          'Remove allowRunningInsecureContent: true from webPreferences.',
          'Update every script, stylesheet and API endpoint loaded by the renderer to use https:// URLs.',
          'Add a Content-Security-Policy with upgrade-insecure-requests as defense in depth.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/api/browser-window',
          'https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content',
          'https://cwe.mitre.org/data/definitions/319.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the webPreferences object literal in the scanned source and checked allowRunningInsecureContent === true.',
      },
      limitations: [
        'Only inspects single-level webPreferences object literals found statically; computed option values are not evaluated.',
        'The finding identifies the permissive flag, not whether any mixed HTTP subresource is actually loaded at runtime.',
      ],
    },
    {
      id: 'electron.web-preferences.remote-module',
      title: 'enableRemoteModule is enabled in webPreferences',
      description:
        'The legacy remote module lets renderer content call main-process modules directly; it is deprecated and broadens the attack surface.',
      kind: 'electron.web-preferences',
      severity: 'medium',
      cwe: ['CWE-749'],
      tags: ['electron', 'web-preferences'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
      evaluate(fact) {
        const data = parseWebPreferences(fact);
        if (data.enableRemoteModule !== true) return null;
        return { data: webPreferenceData(data, 'enableRemoteModule', true) };
      },
      remediation: {
        summary:
          'Remove the legacy remote module and replace it with explicit IPC handlers between renderer and main.',
        steps: [
          'Remove enableRemoteModule: true from webPreferences and stop importing @electron/remote in the renderer.',
          'Implement the needed main-process operations as ipcMain.handle/ipcMain.on handlers with argument validation.',
          'Expose narrow wrapper functions from the preload script through contextBridge instead of forwarding remote module access.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/breaking-changes#removed-remote-module',
          'https://www.electronjs.org/docs/latest/tutorial/ipc',
          'https://cwe.mitre.org/data/definitions/749.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the webPreferences object literal in the scanned source and checked enableRemoteModule === true.',
      },
      limitations: [
        'Only inspects single-level webPreferences object literals found statically; computed option values are not evaluated.',
        'The rule does not inspect whether the remote module is also enabled globally via app.enableRemoteModule elsewhere.',
      ],
    },
    {
      id: 'electron.csp.missing-meta',
      title: 'Content-Security-Policy meta tag is missing',
      description:
        'Electron renderer HTML should declare a Content-Security-Policy meta tag to restrict which scripts and resources the page may load.',
      kind: 'electron.csp-meta',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['electron', 'csp'],
      confidence: 0.8,
      appliesTo: FACT_KINDS.ELECTRON_HTML_CSP,
      evaluate(fact) {
        const data = parseHtmlCsp(fact);
        if (data.hasMetaCsp !== false) return null;
        return { data: htmlCspData(data) };
      },
      remediation: {
        summary:
          'Add a restrictive Content-Security-Policy meta tag (or response header) to every renderer HTML document.',
        steps: [
          "Add <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\"> to the renderer HTML head.",
          'Serve the policy as an HTTP response header when the renderer is loaded from a custom protocol or local server.',
          "Avoid 'unsafe-inline' and wildcard '*' sources; use nonces or hashes for any required inline script.",
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#7-define-a-content-security-policy',
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected the renderer HTML source for a <meta http-equiv="Content-Security-Policy"> tag and recorded hasMetaCsp === false.',
      },
      limitations: [
        'Only scans static HTML/JSX/TSX text in the target; CSPs injected at runtime or delivered as an HTTP header are not observed by the meta-tag check.',
        'A missing meta tag does not prove scripts can execute arbitrary content; it reports the absence of a declarative renderer CSP.',
      ],
    },
    {
      id: 'electron.csp.weak-meta',
      title: 'Content-Security-Policy meta tag is weak',
      description:
        "A Content-Security-Policy meta tag that allows 'unsafe-inline' or a wildcard '*' source leaves renderer XSS mitigations largely ineffective.",
      kind: 'electron.csp-meta',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['electron', 'csp'],
      confidence: 0.8,
      appliesTo: FACT_KINDS.ELECTRON_HTML_CSP,
      evaluate(fact) {
        const data = parseHtmlCsp(fact);
        if (data.hasMetaCsp !== true) return null;
        if (data.hasUnsafeInline !== true && data.hasWildcard !== true) return null;
        return { data: htmlCspData(data) };
      },
      remediation: {
        summary:
          "Tighten the Content-Security-Policy meta tag by removing 'unsafe-inline' and wildcard '*' source expressions.",
        steps: [
          "Replace 'unsafe-inline' with nonces or hashes for the specific inline scripts or styles the renderer requires.",
          "Replace '*' source expressions with explicit scheme/host allow-lists such as 'self' or the narrowest required origin.",
          "Start from default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self' and add only the directives the page needs.",
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#7-define-a-content-security-policy',
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          "Parsed the Content-Security-Policy meta content and checked hasMetaCsp === true with 'unsafe-inline' or a bare '*' source present.",
      },
      limitations: [
        'Source-expression detection is a lexical check; it does not fully model CSP parsing, fallback directives or browser-specific behavior.',
        'A weak policy in one HTML document does not prove another renderer document in the app shares the same policy.',
      ],
    },
    {
      id: 'electron.context-bridge.exposes-ipc-renderer',
      title: 'contextBridge exposes ipcRenderer directly',
      description:
        'Exposing ipcRenderer through contextBridge lets renderer content send arbitrary IPC messages to main-process handlers.',
      kind: 'electron.context-bridge',
      severity: 'high',
      cwe: ['CWE-749'],
      tags: ['electron', 'context-bridge', 'ipc'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.ELECTRON_CONTEXT_BRIDGE,
      evaluate(fact) {
        const data = parseContextBridge(fact);
        if (data.exposesIpcRenderer !== true) return null;
        return { data: contextBridgeData(data) };
      },
      remediation: {
        summary:
          'Never expose ipcRenderer itself; expose a small set of named wrapper functions with fixed channels instead.',
        steps: [
          'Replace contextBridge.exposeInMainWorld("api", ipcRenderer) and object members that forward ipcRenderer with explicit functions such as getAppVersion: () => ipcRenderer.invoke("app:version").',
          'Whitelist the IPC channel names in those wrappers and validate arguments in the main-process handlers.',
          'Expose only serializable data across the bridge and keep the exposed surface minimal.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/api/context-bridge',
          'https://www.electronjs.org/docs/latest/tutorial/security#17-use-a-current-version-of-electron',
          'https://www.electronjs.org/docs/latest/tutorial/ipc',
          'https://cwe.mitre.org/data/definitions/749.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the contextBridge.exposeInMainWorld call in the scanned preload source and checked whether ipcRenderer is exposed directly.',
      },
      limitations: [
        'The exposed-object analysis uses a bounded static text heuristic and may misclassify aliased or dynamically assembled objects.',
        'References to ipcRenderer inside fixed-channel wrapper functions are not treated as direct exposure; runtime behavior still depends on main-process handler validation.',
      ],
    },
    {
      id: 'electron.context-bridge.generic-ipc-passthrough',
      title: 'contextBridge exposes generic IPC passthrough',
      description:
        'A bridged helper that forwards an arbitrary channel argument to ipcRenderer send/invoke turns the bridge into a generic IPC proxy.',
      kind: 'electron.context-bridge',
      severity: 'medium',
      cwe: ['CWE-749'],
      tags: ['electron', 'context-bridge', 'ipc'],
      confidence: 0.75,
      appliesTo: FACT_KINDS.ELECTRON_CONTEXT_BRIDGE,
      evaluate(fact) {
        const data = parseContextBridge(fact);
        if (data.genericIpcPassthrough !== true) return null;
        return { data: contextBridgeData(data) };
      },
      remediation: {
        summary:
          'Replace generic channel passthrough functions with dedicated wrappers that hard-code each allowed IPC channel.',
        steps: [
          'Change wrappers like send: (channel, data) => ipcRenderer.send(channel, data) into one named function per channel with a fixed channel string.',
          'Validate and normalize arguments inside the main-process ipcMain handler for each channel.',
          'Remove any exposed helper that accepts a channel name from renderer code.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#5-do-not-expose-electron-apis-to-untrusted-web-content',
          'https://www.electronjs.org/docs/latest/tutorial/ipc',
          'https://cwe.mitre.org/data/definitions/749.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Searched the bounded contextBridge.exposeInMainWorld exposed-object text for ipcRenderer send/invoke calls that take a channel parameter.',
      },
      limitations: [
        'Heuristic text pattern check on a bounded window of the exposed object; renamed parameters, wrappers or spread helpers can evade it.',
        'If every main-process handler independently validates the sender and arguments, a passthrough bridge may be less risky than the static pattern suggests.',
      ],
    },
    {
      id: 'electron.context-bridge.dangerous-modules',
      title: 'contextBridge exposes dangerous modules',
      description:
        'Exposing modules such as shell, fs, child_process, require or exec through contextBridge gives renderer content powerful OS capabilities.',
      kind: 'electron.context-bridge',
      severity: 'high',
      cwe: ['CWE-749'],
      tags: ['electron', 'context-bridge', 'ipc'],
      confidence: 0.8,
      appliesTo: FACT_KINDS.ELECTRON_CONTEXT_BRIDGE,
      evaluate(fact) {
        const data = parseContextBridge(fact);
        if (data.dangerousModules.length === 0) return null;
        return { data: contextBridgeData(data) };
      },
      remediation: {
        summary:
          'Do not pass Node.js or Electron privileged modules through contextBridge; expose narrow, purpose-built functions instead.',
        steps: [
          'Remove shell, fs, child_process, exec and require references from the object passed to exposeInMainWorld.',
          'Move privileged operations into main-process IPC handlers that validate inputs and operate on fixed paths or allow-listed commands.',
          'Expose only the specific results or actions the renderer needs as named functions.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#5-do-not-expose-electron-apis-to-untrusted-web-content',
          'https://www.electronjs.org/docs/latest/api/context-bridge',
          'https://cwe.mitre.org/data/definitions/749.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Scanned the bounded exposed-object text for dangerous module identifiers (shell, fs, child_process, require, exec) and recorded the sorted matches.',
      },
      limitations: [
        'Identifier matching on a bounded text window is a static heuristic; aliased imports or helper modules that hide the dependency can be missed.',
        'Legitimate preload scripts that need these modules should wrap minimal operations rather than expose the module itself; context matters for review.',
      ],
    },
    {
      id: 'electron.navigation.missing-will-navigate',
      title: 'will-navigate handler is missing',
      description:
        'Without a will-navigate handler, a renderer can navigate the window to arbitrary URLs, including remote content.',
      kind: 'electron.navigation',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['electron', 'navigation'],
      confidence: 0.65,
      appliesTo: FACT_KINDS.ELECTRON_NAVIGATION,
      evaluate(fact) {
        const data = parseNavigation(fact);
        if (data.mainFiles.length === 0 || data.hasWillNavigate === true) return null;
        return { data: navigationData(data) };
      },
      remediation: {
        summary:
          'Register a will-navigate handler on every BrowserWindow webContents to block unexpected navigations.',
        steps: [
          'Add contents.on("will-navigate", (event, url) => { ... }) and call event.preventDefault() unless the URL matches an explicit allow-list.',
          'Compare parsed URLs (origin or hostname) instead of prefixes so look-alike origins cannot pass.',
          'Open external links through a controlled handler rather than allowing the window itself to navigate away.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#13-disable-or-limit-navigation',
          'https://www.electronjs.org/docs/latest/api/web-contents#event-will-navigate',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Scanned source files referencing BrowserWindow for a will-navigate handler registration and recorded hasWillNavigate.',
      },
      limitations: [
        'Absence in scanned text is a heuristic: handlers registered through shared helper modules or dynamic event names may not be detected.',
        'The rule only checks whether a handler is mentioned; it does not judge whether the handler logic actually enforces a safe allow-list.',
      ],
    },
    {
      id: 'electron.navigation.missing-window-open-handler',
      title: 'setWindowOpenHandler is missing',
      description:
        'Without setWindowOpenHandler, window.open and target=_blank links can create new Electron windows with inherited or attacker-chosen options.',
      kind: 'electron.navigation',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['electron', 'navigation'],
      confidence: 0.65,
      appliesTo: FACT_KINDS.ELECTRON_NAVIGATION,
      evaluate(fact) {
        const data = parseNavigation(fact);
        if (data.mainFiles.length === 0 || data.hasWindowOpenHandler === true) return null;
        return { data: navigationData(data) };
      },
      remediation: {
        summary:
          'Call setWindowOpenHandler on each window webContents and deny new windows unless explicitly allowed.',
        steps: [
          'Add contents.setWindowOpenHandler(() => ({ action: "deny" })) and open approved URLs in the system browser instead.',
          'When a new window is genuinely required, return { action: "allow", overrideBrowserWindowOptions: { ... } } with secure webPreferences.',
          'Verify every URL before opening it externally or in a new window.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#14-disable-or-limit-creation-of-new-windows',
          'https://www.electronjs.org/docs/latest/api/web-contents#contentssetwindowopenhandlerhandler',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Scanned source files referencing BrowserWindow for a setWindowOpenHandler call and recorded hasWindowOpenHandler.',
      },
      limitations: [
        'Absence in scanned text is a heuristic: shared helper modules, wrappers or dynamically named methods may register handlers that are not detected.',
        'The rule only checks for the presence of the call, not that the handler denies or validates new windows.',
      ],
    },
    {
      id: 'electron.navigation.missing-permission-handler',
      title: 'setPermissionRequestHandler is missing',
      description:
        'Without setPermissionRequestHandler, renderer content may receive sensitive permissions such as camera, microphone, notifications or geolocation by default.',
      kind: 'electron.navigation',
      severity: 'medium',
      cwe: ['CWE-862'],
      tags: ['electron', 'navigation'],
      confidence: 0.6,
      appliesTo: FACT_KINDS.ELECTRON_NAVIGATION,
      evaluate(fact) {
        const data = parseNavigation(fact);
        if (data.mainFiles.length === 0 || data.hasPermissionRequestHandler === true) return null;
        return { data: navigationData(data) };
      },
      remediation: {
        summary:
          'Register session.setPermissionRequestHandler (and setPermissionCheckHandler) to deny or allow-list permission requests explicitly.',
        steps: [
          'Add session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => { ... }) and deny everything not explicitly required.',
          'Check the requesting origin against a strict allow-list before granting a permission.',
          'Add setPermissionCheckHandler with the same policy so synchronous permission checks stay consistent.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#5-do-not-expose-electron-apis-to-untrusted-web-content',
          'https://www.electronjs.org/docs/latest/api/session#sessetpermissionrequesthandlerhandler',
          'https://cwe.mitre.org/data/definitions/862.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Scanned source files referencing BrowserWindow for a setPermissionRequestHandler call and recorded hasPermissionRequestHandler.',
      },
      limitations: [
        'Absence in scanned text is a heuristic: handlers registered in helper modules or via a shared session setup file may be missed.',
        'The rule only detects the handler registration and does not evaluate whether the permission policy is appropriately restrictive.',
      ],
    },
    {
      id: 'electron.navigation.insecure-http-load',
      title: 'BrowserWindow loads an http:// URL',
      description:
        'Loading a renderer URL over plain HTTP exposes the application to content tampering and man-in-the-middle attacks.',
      kind: 'electron.navigation',
      severity: 'medium',
      cwe: ['CWE-319'],
      tags: ['electron', 'navigation'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.ELECTRON_NAVIGATION,
      evaluate(fact) {
        const data = parseNavigation(fact);
        if (data.mainFiles.length === 0 || data.loadsHttpUrl !== true) return null;
        return { data: navigationData(data) };
      },
      remediation: {
        summary:
          'Load renderer content from HTTPS, a local file:// path or a custom secure protocol instead of http://.',
        steps: [
          'Change loadURL("http://...") calls to https:// URLs with valid, verified certificates.',
          'For local app content, load packaged HTML from disk or a custom protocol registered with protocol.registerSchemesAsPrivileged.',
          'Do not disable certificate validation or allow insecure content to work around HTTP loading errors.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/api/browser-window#winloadurlurl-options',
          'https://www.electronjs.org/docs/latest/tutorial/security',
          'https://cwe.mitre.org/data/definitions/319.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Scanned source files referencing BrowserWindow for loadURL calls with a literal http:// URL and recorded loadsHttpUrl.',
      },
      limitations: [
        'Only detects literal http:// URLs passed directly to loadURL; URLs built at runtime from variables or configuration files are not evaluated.',
        'An http:// URL on localhost is still reported even though its exposure depends on the network environment.',
      ],
    },
    {
      id: 'electron.open-external.dynamic-url',
      title: 'shell.openExternal receives a non-literal URL',
      description:
        'Passing a dynamically built URL to shell.openExternal can open arbitrary schemes or handlers if renderer-controlled input reaches it.',
      kind: 'electron.open-external',
      severity: 'medium',
      cwe: ['CWE-20'],
      tags: ['electron', 'open-external'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.ELECTRON_OPEN_EXTERNAL,
      evaluate(fact) {
        const data = parseOpenExternal(fact);
        if (data.isLiteral !== false) return null;
        return { data: openExternalData(data) };
      },
      remediation: {
        summary:
          'Validate and restrict URLs before passing them to shell.openExternal, and prefer allow-listed https URLs only.',
        steps: [
          'Parse the argument with the URL constructor and verify its protocol is https: (or an explicitly allowed scheme).',
          'Allow-list trusted hostnames before calling shell.openExternal, and reject file:, javascript: and OS-specific handler schemes.',
          'Never forward raw renderer-supplied strings straight into shell.openExternal.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/security#15-do-not-use-shellopenexternal-with-untrusted-content',
          'https://www.electronjs.org/docs/latest/api/shell#shellopenexternalurl-options',
          'https://cwe.mitre.org/data/definitions/20.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Scanned shell.openExternal calls and recorded whether the first argument was a plain string literal; non-literal arguments were flagged.',
      },
      limitations: [
        'The rule flags any non-literal argument without data-flow analysis; a variable that is validated just before the call may be safe.',
        'Literal detection is lexical: template strings with interpolation and constant-folded expressions are treated as dynamic.',
      ],
    },
    {
      id: 'electron.open-external.insecure-http',
      title: 'shell.openExternal opens an http:// URL',
      description:
        'Opening a literal http:// URL with shell.openExternal sends the user to an unencrypted destination that can be tampered with.',
      kind: 'electron.open-external',
      severity: 'low',
      cwe: ['CWE-319'],
      tags: ['electron', 'open-external'],
      confidence: 0.8,
      appliesTo: FACT_KINDS.ELECTRON_OPEN_EXTERNAL,
      evaluate(fact) {
        const data = parseOpenExternal(fact);
        if (data.isLiteral !== true || data.literalUrlScheme !== 'http') return null;
        return { data: openExternalData(data) };
      },
      remediation: {
        summary: 'Use https:// URLs for links opened with shell.openExternal.',
        steps: [
          'Change the literal URL argument to its https:// equivalent and confirm the site supports HTTPS.',
          'Reject or rewrite http:// links when building URLs dynamically for shell.openExternal.',
          'Keep any redirect targets on HTTPS as well.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/api/shell#shellopenexternalurl-options',
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/319.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Scanned shell.openExternal calls with a literal string argument and checked whether the URL scheme was http.',
      },
      limitations: [
        'Only literal string arguments are classified; dynamic URLs are covered by the separate non-literal rule instead.',
        'The rule reports the scheme only and does not fetch or assess the destination site.',
      ],
    },
    {
      id: 'electron.cert.validation-disabled',
      title: 'TLS certificate validation is disabled',
      description:
        'Accepting invalid certificates via certificate-error handlers, setCertificateVerifyProc returning 0 or rejectUnauthorized: false disables TLS identity verification.',
      kind: 'electron.cert-validation',
      severity: 'high',
      cwe: ['CWE-295'],
      tags: ['electron', 'tls', 'certificate'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.ELECTRON_CERT_VALIDATION,
      evaluate(fact) {
        const data = parseCertValidation(fact);
        return { data: certValidationData(data) };
      },
      remediation: {
        summary:
          'Restore default TLS certificate validation and remove certificate-error overrides.',
        steps: [
          'Remove any certificate-error handler that calls callback(true), or restrict it to a pinned certificate for a documented exception.',
          'Remove setCertificateVerifyProc callbacks that return 0; let Electron use the default verification result.',
          'Remove rejectUnauthorized: false from HTTPS/TLS request options and fix the underlying certificate chain issue instead.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/api/app#event-certificate-error',
          'https://www.electronjs.org/docs/latest/api/session#sessetcertificateverifyprocproc',
          'https://cwe.mitre.org/data/definitions/295.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Scanned source for certificate-error allow handlers, setCertificateVerifyProc callbacks returning 0 and rejectUnauthorized: false literals.',
      },
      limitations: [
        'Detection relies on static text patterns around the relevant calls; equivalent overrides in native modules or obfuscated helper code are not detected.',
        'A certificate-error handler may be limited to a specific pinned certificate; the rule still reports any handler that allows an invalid certificate.',
      ],
    },
    {
      id: 'electron.auto-update.insecure-http-feed',
      title: 'Auto-update feed uses plain HTTP',
      description:
        'An auto-update feed served over plain HTTP can be tampered with, allowing an attacker to replace update metadata or binaries.',
      kind: 'electron.auto-update',
      severity: 'high',
      cwe: ['CWE-345'],
      tags: ['electron', 'auto-update'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.ELECTRON_AUTO_UPDATE,
      evaluate(fact) {
        const data = parseAutoUpdate(fact);
        if (data.feedScheme !== 'http') return null;
        return { data: autoUpdateData(data) };
      },
      remediation: {
        summary:
          'Serve update feeds exclusively over HTTPS and verify update signatures before installation.',
        steps: [
          'Change the auto-updater feed URL from http:// to https:// and confirm the update server presents a valid certificate.',
          'Configure electron-updater with a valid publisher name or signature verification so downloaded updates are authenticated.',
          'Reject updates whose signature or hash does not match the expected publisher.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/updates',
          'https://www.electronjs.org/docs/latest/api/auto-updater',
          'https://cwe.mitre.org/data/definitions/345.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Located literal update feed URLs referenced near the auto-updater setup and checked whether the first feed URL scheme was http.',
      },
      limitations: [
        'Only classifies literal feed URLs; feed URLs assembled from configuration or environment values are not resolved.',
        'A single feed URL is recorded even when multiple feed providers are configured, so additional feed URLs are not individually assessed.',
      ],
    },
    {
      id: 'electron.auto-update.downgrade-allowed',
      title: 'Auto-updater allows downgrade',
      description:
        'Setting allowDowngrade to true lets the updater install older versions, which can be used to roll back security fixes.',
      kind: 'electron.auto-update',
      severity: 'medium',
      cwe: ['CWE-345'],
      tags: ['electron', 'auto-update'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.ELECTRON_AUTO_UPDATE,
      evaluate(fact) {
        const data = parseAutoUpdate(fact);
        if (data.allowDowngrade !== true) return null;
        return { data: autoUpdateData(data) };
      },
      remediation: {
        summary: 'Disable allowDowngrade so the auto-updater only installs newer versions.',
        steps: [
          'Remove allowDowngrade: true from the autoUpdater configuration or set allowDowngrade: false.',
          'Ensure version comparison uses semantic versions from the signed update metadata.',
          'If rollback is required operationally, ship a new higher version instead of allowing arbitrary downgrades.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/api/auto-updater#autoupdaterallowdowngrade',
          'https://www.electronjs.org/docs/latest/tutorial/updates',
          'https://cwe.mitre.org/data/definitions/345.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed literal allowDowngrade assignments in auto-updater sources and checked allowDowngrade === true.',
      },
      limitations: [
        'Only literal boolean assignments are inspected; allowDowngrade values computed from configuration are not evaluated.',
        'The rule reports the configured flag and does not verify whether the update feed could actually serve an older version.',
      ],
    },
    {
      id: 'electron.auto-update.missing-signature-verification',
      title: 'Auto-update signature verification is missing',
      description:
        'Auto-updater code should verify update signatures (or publisher names) before installing downloaded updates.',
      kind: 'electron.auto-update',
      severity: 'medium',
      cwe: ['CWE-345'],
      tags: ['electron', 'auto-update'],
      confidence: 0.65,
      appliesTo: FACT_KINDS.ELECTRON_AUTO_UPDATE,
      evaluate(fact) {
        const data = parseAutoUpdate(fact);
        if (data.files.length === 0 || data.hasSignatureVerification === true) return null;
        return { data: autoUpdateData(data) };
      },
      remediation: {
        summary:
          'Enable update signature verification or publisher name checks in the auto-updater setup.',
        steps: [
          'Configure electron-updater publisherName (or electron-builder signing) so updates are verified against the expected code-signing identity.',
          'When using Squirrel/autoUpdater directly, verify downloaded update signatures with verifyUpdateCodeSignature or equivalent before installing.',
          'Require HTTPS for the update feed and reject unsigned or mismatched artifacts.',
        ],
        links: [
          'https://www.electronjs.org/docs/latest/tutorial/code-signing',
          'https://www.electronjs.org/docs/latest/tutorial/updates',
          'https://cwe.mitre.org/data/definitions/345.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Scanned auto-updater source files for verifyUpdateCodeSignature, verifyUpdateSignature or verifySignature references and recorded hasSignatureVerification.',
      },
      limitations: [
        'Absence of signature-verification identifiers in scanned text is a heuristic; verification performed by a wrapper module or native helper may not be detected.',
        'On macOS and Windows, OS-level code signing provides part of this guarantee even when no explicit verification call appears in JavaScript sources.',
      ],
    },
    {
      id: 'electron.secret.private-key',
      title: 'Private key material is embedded in the app',
      description:
        'A private key block was detected in the application sources or archive contents; embedded private keys can be extracted by anyone with the app.',
      kind: 'electron.secret.private-key',
      severity: 'high',
      cwe: ['CWE-321'],
      tags: ['electron', 'secret', 'private-key'],
      confidence: 0.75,
      appliesTo: FACT_KINDS.ELECTRON_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'private-key') return null;
        return { data: secretData(data) };
      },
      remediation: {
        summary:
          'Remove the private key from the application and rotate it, since shipped keys must be treated as compromised.',
        steps: [
          'Revoke and rotate the exposed key pair immediately.',
          'Move private keys to a server-side secret store or OS keychain and never bundle them in renderer, preload, main or ASAR contents.',
          'Add a pre-commit or CI secret scanner and purge the key from version control history.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/321.html',
          'https://www.electronjs.org/docs/latest/tutorial/security',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched the scanned text against the private-key header detector and recorded the masked value label and location.',
      },
      limitations: [
        'Pattern matching can flag test fixtures, documentation examples or placeholder keys; confirm the match is a real secret before rotating.',
        'Adjacent unterminated PEM headers separated only by whitespace are merged into one finding to keep pathological repeated-header inputs linear; the scan is marked truncated and a limitation is added.',
        'Only text-like files and text entries inside the target/ASAR are scanned; encrypted or obfuscated blobs may hide key material.',
      ],
    },
    {
      id: 'electron.secret.cloud-key',
      title: 'Cloud provider key is embedded in the app',
      description:
        'A cloud provider credential (AWS, Google or Stripe) was detected in the application sources or archive contents.',
      kind: 'electron.secret.cloud-key',
      severity: 'high',
      cwe: ['CWE-798'],
      tags: ['electron', 'secret', 'credential'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.ELECTRON_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'cloud-key') return null;
        return { data: secretData(data) };
      },
      remediation: {
        summary:
          'Revoke the exposed cloud credential, rotate it and remove it from the shipped application.',
        steps: [
          'Revoke or restrict the leaked key in the cloud provider console and issue a replacement.',
          'Move cloud API calls behind your own backend or a short-lived token service instead of embedding static keys.',
          'Scan build artifacts and history for other copies of the credential; never ship raw secrets in ASAR contents.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://www.electronjs.org/docs/latest/tutorial/security',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched the scanned text against curated cloud-provider key patterns (AWS access key id, Google API key, Stripe live key) and recorded the masked value.',
      },
      limitations: [
        'Pattern matching can flag example or test keys; validate the credential is live via provider tooling before acting.',
        'Only the curated providers are detected; keys for other services appear under generic assignment or are not detected at all.',
      ],
    },
    {
      id: 'electron.secret.token',
      title: 'Access token is embedded in the app',
      description:
        'A token (GitHub, Slack or JWT) was detected in the application sources or archive contents and can be extracted from the shipped app.',
      kind: 'electron.secret.token',
      severity: 'high',
      cwe: ['CWE-798'],
      tags: ['electron', 'secret', 'token'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.ELECTRON_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'token') return null;
        return { data: secretData(data) };
      },
      remediation: {
        summary: 'Revoke and rotate the exposed token, then remove it from the application bundle.',
        steps: [
          'Revoke the token with its issuer (GitHub, Slack or JWT authority) and issue a replacement with minimal scope.',
          'Move token acquisition to a backend service or the OS keychain instead of embedding it in app sources or ASAR contents.',
          'Add automated secret scanning to the build and release pipeline.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://www.electronjs.org/docs/latest/tutorial/security',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched the scanned text against curated token patterns (GitHub token, Slack token, JWT) and recorded the masked value.',
      },
      limitations: [
        'Pattern matching can flag dummy or expired tokens; confirm validity before revoking.',
        'Tokens in non-text or encrypted resources are not detected by the text scanners.',
      ],
    },
    {
      id: 'electron.secret.generic-assignment',
      title: 'Hardcoded credential assignment is embedded in the app',
      description:
        'A quoted assignment to a credential-like variable (api_key, secret_key, password, token, etc.) was detected in the application sources or archive contents.',
      kind: 'electron.secret.generic-assignment',
      severity: 'medium',
      cwe: ['CWE-798'],
      tags: ['electron', 'secret', 'heuristic'],
      confidence: 0.55,
      appliesTo: FACT_KINDS.ELECTRON_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'generic') return null;
        // Short values masked as <redacted> stay observations only.
        if (data.maskedValue === '<redacted>') return null;
        return { data: secretData(data) };
      },
      remediation: {
        summary:
          'Replace the hardcoded credential with a runtime secret source and rotate any real value it contains.',
        steps: [
          'Confirm whether the assigned value is a real credential; if so, revoke and rotate it.',
          'Replace the literal with a value fetched from your backend, environment variable or OS keychain at runtime.',
          'Add secret scanning to CI and review whether the literal is needed in the shipped bundle at all.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://www.electronjs.org/docs/latest/tutorial/security',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched the scanned text against curated generic credential assignments or extended sensitive-key assignments (for example env-style API token keys), skipping common placeholders and benign identifier-like or same-key values (for example authentication, document.cookie, password), and recorded the masked value and key name.',
      },
      limitations: [
        'Placeholder and benign-identifier filters skip obvious dummy values, benign plain lowercase/enum words, dotted identifier-like values and values repeating the key name, but generic assignments still often match examples, test configuration or non-secret constants.',
        'Short values masked as <redacted> remain observations only and are not elevated to conclusions by this rule; inspect the backing observation manually.',
        'Dynamic or concatenated credential values are not detected, and only a bounded excerpt around the assignment is inspected.',
      ],
    },
  ],
};
