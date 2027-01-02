import { describe, expect, it } from 'vitest';
import type { Evidence, FindingDraft, JsonObject, Severity } from '../src/core/types.js';
import {
  FACT_KINDS,
  evaluateRules,
  type ElectronAutoUpdateFactData,
  type ElectronCertValidationFactData,
  type ElectronContextBridgeFactData,
  type ElectronNavigationFactData,
  type ElectronOpenExternalFactData,
  type ElectronSecretFactData,
  type ElectronWebPreferencesFactData,
  type EvaluateRulesOutput,
  type FactKind,
  type HtmlCspMetaFactData,
  type Rule,
  type RuleFact,
} from '../src/rules/index.js';
import { electronRulePack } from '../src/rules/packs/electron.js';

const FIXED_TIME = '2026-06-15T12:00:00.000Z';
const TOOL_NAME = 'electron_audit';

interface ExpectedRule {
  id: string;
  kind: string;
  severity: Severity;
  cwe: string[];
  tags: string[];
  confidence: number;
  status: 'verified' | 'unverified';
  appliesTo: FactKind;
}

const EXPECTED_RULES: ExpectedRule[] = [
  {
    id: 'electron.web-preferences.node-integration',
    kind: 'electron.web-preferences',
    severity: 'high',
    cwe: ['CWE-749'],
    tags: ['electron', 'web-preferences'],
    confidence: 0.95,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
  },
  {
    id: 'electron.web-preferences.context-isolation-disabled',
    kind: 'electron.web-preferences',
    severity: 'high',
    cwe: ['CWE-693'],
    tags: ['electron', 'web-preferences'],
    confidence: 0.95,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
  },
  {
    id: 'electron.web-preferences.sandbox-disabled',
    kind: 'electron.web-preferences',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['electron', 'web-preferences'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
  },
  {
    id: 'electron.web-preferences.web-security-disabled',
    kind: 'electron.web-preferences',
    severity: 'high',
    cwe: ['CWE-942'],
    tags: ['electron', 'web-preferences'],
    confidence: 0.95,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
  },
  {
    id: 'electron.web-preferences.allow-running-insecure-content',
    kind: 'electron.web-preferences',
    severity: 'medium',
    cwe: ['CWE-319'],
    tags: ['electron', 'web-preferences'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
  },
  {
    id: 'electron.web-preferences.remote-module',
    kind: 'electron.web-preferences',
    severity: 'medium',
    cwe: ['CWE-749'],
    tags: ['electron', 'web-preferences'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_WEB_PREFERENCES,
  },
  {
    id: 'electron.csp.missing-meta',
    kind: 'electron.csp-meta',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['electron', 'csp'],
    confidence: 0.8,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_HTML_CSP,
  },
  {
    id: 'electron.csp.weak-meta',
    kind: 'electron.csp-meta',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['electron', 'csp'],
    confidence: 0.8,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_HTML_CSP,
  },
  {
    id: 'electron.context-bridge.exposes-ipc-renderer',
    kind: 'electron.context-bridge',
    severity: 'high',
    cwe: ['CWE-749'],
    tags: ['electron', 'context-bridge', 'ipc'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_CONTEXT_BRIDGE,
  },
  {
    id: 'electron.context-bridge.generic-ipc-passthrough',
    kind: 'electron.context-bridge',
    severity: 'medium',
    cwe: ['CWE-749'],
    tags: ['electron', 'context-bridge', 'ipc'],
    confidence: 0.75,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_CONTEXT_BRIDGE,
  },
  {
    id: 'electron.context-bridge.dangerous-modules',
    kind: 'electron.context-bridge',
    severity: 'high',
    cwe: ['CWE-749'],
    tags: ['electron', 'context-bridge', 'ipc'],
    confidence: 0.8,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_CONTEXT_BRIDGE,
  },
  {
    id: 'electron.navigation.missing-will-navigate',
    kind: 'electron.navigation',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['electron', 'navigation'],
    confidence: 0.65,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_NAVIGATION,
  },
  {
    id: 'electron.navigation.missing-window-open-handler',
    kind: 'electron.navigation',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['electron', 'navigation'],
    confidence: 0.65,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_NAVIGATION,
  },
  {
    id: 'electron.navigation.missing-permission-handler',
    kind: 'electron.navigation',
    severity: 'medium',
    cwe: ['CWE-862'],
    tags: ['electron', 'navigation'],
    confidence: 0.6,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_NAVIGATION,
  },
  {
    id: 'electron.navigation.insecure-http-load',
    kind: 'electron.navigation',
    severity: 'medium',
    cwe: ['CWE-319'],
    tags: ['electron', 'navigation'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_NAVIGATION,
  },
  {
    id: 'electron.open-external.dynamic-url',
    kind: 'electron.open-external',
    severity: 'medium',
    cwe: ['CWE-20'],
    tags: ['electron', 'open-external'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_OPEN_EXTERNAL,
  },
  {
    id: 'electron.open-external.insecure-http',
    kind: 'electron.open-external',
    severity: 'low',
    cwe: ['CWE-319'],
    tags: ['electron', 'open-external'],
    confidence: 0.8,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_OPEN_EXTERNAL,
  },
  {
    id: 'electron.cert.validation-disabled',
    kind: 'electron.cert-validation',
    severity: 'high',
    cwe: ['CWE-295'],
    tags: ['electron', 'tls', 'certificate'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_CERT_VALIDATION,
  },
  {
    id: 'electron.auto-update.insecure-http-feed',
    kind: 'electron.auto-update',
    severity: 'high',
    cwe: ['CWE-345'],
    tags: ['electron', 'auto-update'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_AUTO_UPDATE,
  },
  {
    id: 'electron.auto-update.downgrade-allowed',
    kind: 'electron.auto-update',
    severity: 'medium',
    cwe: ['CWE-345'],
    tags: ['electron', 'auto-update'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.ELECTRON_AUTO_UPDATE,
  },
  {
    id: 'electron.auto-update.missing-signature-verification',
    kind: 'electron.auto-update',
    severity: 'medium',
    cwe: ['CWE-345'],
    tags: ['electron', 'auto-update'],
    confidence: 0.65,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_AUTO_UPDATE,
  },
  {
    id: 'electron.secret.private-key',
    kind: 'electron.secret.private-key',
    severity: 'high',
    cwe: ['CWE-321'],
    tags: ['electron', 'secret', 'private-key'],
    confidence: 0.75,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_SECRET,
  },
  {
    id: 'electron.secret.cloud-key',
    kind: 'electron.secret.cloud-key',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['electron', 'secret', 'credential'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_SECRET,
  },
  {
    id: 'electron.secret.token',
    kind: 'electron.secret.token',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['electron', 'secret', 'token'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_SECRET,
  },
  {
    id: 'electron.secret.generic-assignment',
    kind: 'electron.secret.generic-assignment',
    severity: 'medium',
    cwe: ['CWE-798'],
    tags: ['electron', 'secret', 'heuristic'],
    confidence: 0.55,
    status: 'unverified',
    appliesTo: FACT_KINDS.ELECTRON_SECRET,
  },
];

const EXPECTED_RULE_IDS = EXPECTED_RULES.map((rule) => rule.id);

const HARDENED_WEB_PREFERENCES: ElectronWebPreferencesFactData = {
  file: 'src/main.js',
  line: 4,
  column: 15,
  nodeIntegration: false,
  contextIsolation: true,
  sandbox: true,
  webSecurity: true,
  allowRunningInsecureContent: false,
  enableRemoteModule: false,
  preload: 'preload.js',
};

function webPreferencesFact(
  overrides: Partial<ElectronWebPreferencesFactData>,
): ElectronWebPreferencesFactData {
  return { ...HARDENED_WEB_PREFERENCES, ...overrides };
}

function webPreferencesData(
  overrides: Partial<ElectronWebPreferencesFactData>,
  option: string,
  value: boolean,
): JsonObject {
  const fact = webPreferencesFact(overrides);
  return {
    file: fact.file,
    line: fact.line,
    column: fact.column,
    option,
    value,
    preload: fact.preload,
  };
}

const STRICT_CSP: HtmlCspMetaFactData = {
  file: 'src/index.html',
  line: 6,
  column: 5,
  hasMetaCsp: true,
  content: "default-src 'self'; script-src 'self'; object-src 'none'",
  hasUnsafeInline: false,
  hasWildcard: false,
};

const SAFE_CONTEXT_BRIDGE: ElectronContextBridgeFactData = {
  file: 'src/preload.js',
  line: 3,
  column: 1,
  apiName: 'appApi',
  exposesIpcRenderer: false,
  genericIpcPassthrough: false,
  dangerousModules: [],
};

const SECURE_NAVIGATION: ElectronNavigationFactData = {
  mainFiles: ['src/main.js'],
  hasWillNavigate: true,
  hasWindowOpenHandler: true,
  hasPermissionRequestHandler: true,
  loadsHttpUrl: false,
};

const SAFE_OPEN_EXTERNAL: ElectronOpenExternalFactData = {
  file: 'src/main.js',
  line: 22,
  column: 3,
  argument: "'https://example.com/docs'",
  isLiteral: true,
  literalUrlScheme: 'https',
};

const SECURE_AUTO_UPDATE: ElectronAutoUpdateFactData = {
  files: ['src/updater.js'],
  feedUrl: 'https://updates.example.com/latest.yml',
  feedScheme: 'https',
  allowDowngrade: false,
  hasSignatureVerification: true,
};

const CERT_FACT: ElectronCertValidationFactData = {
  file: 'src/main.js',
  line: 40,
  column: 3,
  indicator: 'certificate-error-allow',
};

const PRIVATE_KEY_SECRET: ElectronSecretFactData = {
  patternId: 'private-key',
  category: 'private-key',
  label: 'Private key block',
  file: 'src/main.js',
  line: 12,
  column: 1,
  maskedValue: '-----BEGIN RSA PRIVATE KEY-----<redacted>',
};

const CLOUD_KEY_SECRET: ElectronSecretFactData = {
  patternId: 'aws-access-key',
  category: 'cloud-key',
  label: 'AWS access key id',
  file: 'app.asar:dist/main.js',
  line: 5,
  column: 12,
  maskedValue: 'AKIA…LE',
};

const TOKEN_SECRET: ElectronSecretFactData = {
  patternId: 'github-token',
  category: 'token',
  label: 'GitHub token',
  file: 'src/config.js',
  line: 2,
  column: 8,
  maskedValue: 'ghp_…9x',
};

const GENERIC_SECRET: ElectronSecretFactData = {
  patternId: 'generic-assignment',
  category: 'generic',
  label: 'Generic credential assignment',
  file: '.env',
  line: 1,
  column: 1,
  maskedValue: 'secr…et',
  keyName: 'API_KEY',
};

type FactPayload =
  | ElectronWebPreferencesFactData
  | HtmlCspMetaFactData
  | ElectronContextBridgeFactData
  | ElectronNavigationFactData
  | ElectronOpenExternalFactData
  | ElectronCertValidationFactData
  | ElectronAutoUpdateFactData
  | ElectronSecretFactData;

interface RuleCase {
  ruleId: string;
  fact: FactPayload;
  expectedData: JsonObject;
  nonMatching?: FactPayload;
}

const RULE_CASES: RuleCase[] = [
  {
    ruleId: 'electron.web-preferences.node-integration',
    fact: webPreferencesFact({ nodeIntegration: true }),
    expectedData: webPreferencesData({ nodeIntegration: true }, 'nodeIntegration', true),
    nonMatching: HARDENED_WEB_PREFERENCES,
  },
  {
    ruleId: 'electron.web-preferences.context-isolation-disabled',
    fact: webPreferencesFact({ contextIsolation: false }),
    expectedData: webPreferencesData({ contextIsolation: false }, 'contextIsolation', false),
    nonMatching: HARDENED_WEB_PREFERENCES,
  },
  {
    ruleId: 'electron.web-preferences.sandbox-disabled',
    fact: webPreferencesFact({ sandbox: false }),
    expectedData: webPreferencesData({ sandbox: false }, 'sandbox', false),
    nonMatching: HARDENED_WEB_PREFERENCES,
  },
  {
    ruleId: 'electron.web-preferences.web-security-disabled',
    fact: webPreferencesFact({ webSecurity: false }),
    expectedData: webPreferencesData({ webSecurity: false }, 'webSecurity', false),
    nonMatching: HARDENED_WEB_PREFERENCES,
  },
  {
    ruleId: 'electron.web-preferences.allow-running-insecure-content',
    fact: webPreferencesFact({ allowRunningInsecureContent: true }),
    expectedData: webPreferencesData(
      { allowRunningInsecureContent: true },
      'allowRunningInsecureContent',
      true,
    ),
    nonMatching: HARDENED_WEB_PREFERENCES,
  },
  {
    ruleId: 'electron.web-preferences.remote-module',
    fact: webPreferencesFact({ enableRemoteModule: true }),
    expectedData: webPreferencesData({ enableRemoteModule: true }, 'enableRemoteModule', true),
    nonMatching: HARDENED_WEB_PREFERENCES,
  },
  {
    ruleId: 'electron.csp.missing-meta',
    fact: { ...STRICT_CSP, hasMetaCsp: false, content: null },
    expectedData: {
      file: STRICT_CSP.file,
      line: STRICT_CSP.line,
      column: STRICT_CSP.column,
      hasMetaCsp: false,
      content: null,
      hasUnsafeInline: false,
      hasWildcard: false,
    },
    nonMatching: STRICT_CSP,
  },
  {
    ruleId: 'electron.csp.weak-meta',
    fact: {
      ...STRICT_CSP,
      content: "default-src 'self'; script-src 'self' 'unsafe-inline'",
      hasUnsafeInline: true,
    },
    expectedData: {
      file: STRICT_CSP.file,
      line: STRICT_CSP.line,
      column: STRICT_CSP.column,
      hasMetaCsp: true,
      content: "default-src 'self'; script-src 'self' 'unsafe-inline'",
      hasUnsafeInline: true,
      hasWildcard: false,
    },
    nonMatching: STRICT_CSP,
  },
  {
    ruleId: 'electron.context-bridge.exposes-ipc-renderer',
    fact: { ...SAFE_CONTEXT_BRIDGE, exposesIpcRenderer: true },
    expectedData: {
      file: SAFE_CONTEXT_BRIDGE.file,
      line: SAFE_CONTEXT_BRIDGE.line,
      column: SAFE_CONTEXT_BRIDGE.column,
      apiName: SAFE_CONTEXT_BRIDGE.apiName,
      exposesIpcRenderer: true,
      genericIpcPassthrough: false,
      dangerousModules: [],
    },
    nonMatching: SAFE_CONTEXT_BRIDGE,
  },
  {
    ruleId: 'electron.context-bridge.generic-ipc-passthrough',
    fact: { ...SAFE_CONTEXT_BRIDGE, genericIpcPassthrough: true },
    expectedData: {
      file: SAFE_CONTEXT_BRIDGE.file,
      line: SAFE_CONTEXT_BRIDGE.line,
      column: SAFE_CONTEXT_BRIDGE.column,
      apiName: SAFE_CONTEXT_BRIDGE.apiName,
      exposesIpcRenderer: false,
      genericIpcPassthrough: true,
      dangerousModules: [],
    },
    nonMatching: SAFE_CONTEXT_BRIDGE,
  },
  {
    ruleId: 'electron.context-bridge.dangerous-modules',
    fact: { ...SAFE_CONTEXT_BRIDGE, dangerousModules: ['fs', 'shell'] },
    expectedData: {
      file: SAFE_CONTEXT_BRIDGE.file,
      line: SAFE_CONTEXT_BRIDGE.line,
      column: SAFE_CONTEXT_BRIDGE.column,
      apiName: SAFE_CONTEXT_BRIDGE.apiName,
      exposesIpcRenderer: false,
      genericIpcPassthrough: false,
      dangerousModules: ['fs', 'shell'],
    },
    nonMatching: SAFE_CONTEXT_BRIDGE,
  },
  {
    ruleId: 'electron.navigation.missing-will-navigate',
    fact: { ...SECURE_NAVIGATION, hasWillNavigate: false },
    expectedData: {
      mainFiles: ['src/main.js'],
      mainFileCount: 1,
      hasWillNavigate: false,
      hasWindowOpenHandler: true,
      hasPermissionRequestHandler: true,
      loadsHttpUrl: false,
    },
    nonMatching: SECURE_NAVIGATION,
  },
  {
    ruleId: 'electron.navigation.missing-window-open-handler',
    fact: { ...SECURE_NAVIGATION, hasWindowOpenHandler: false },
    expectedData: {
      mainFiles: ['src/main.js'],
      mainFileCount: 1,
      hasWillNavigate: true,
      hasWindowOpenHandler: false,
      hasPermissionRequestHandler: true,
      loadsHttpUrl: false,
    },
    nonMatching: SECURE_NAVIGATION,
  },
  {
    ruleId: 'electron.navigation.missing-permission-handler',
    fact: { ...SECURE_NAVIGATION, hasPermissionRequestHandler: false },
    expectedData: {
      mainFiles: ['src/main.js'],
      mainFileCount: 1,
      hasWillNavigate: true,
      hasWindowOpenHandler: true,
      hasPermissionRequestHandler: false,
      loadsHttpUrl: false,
    },
    nonMatching: SECURE_NAVIGATION,
  },
  {
    ruleId: 'electron.navigation.insecure-http-load',
    fact: { ...SECURE_NAVIGATION, loadsHttpUrl: true },
    expectedData: {
      mainFiles: ['src/main.js'],
      mainFileCount: 1,
      hasWillNavigate: true,
      hasWindowOpenHandler: true,
      hasPermissionRequestHandler: true,
      loadsHttpUrl: true,
    },
    nonMatching: SECURE_NAVIGATION,
  },
  {
    ruleId: 'electron.open-external.dynamic-url',
    fact: {
      ...SAFE_OPEN_EXTERNAL,
      argument: 'targetUrl',
      isLiteral: false,
      literalUrlScheme: null,
    },
    expectedData: {
      file: SAFE_OPEN_EXTERNAL.file,
      line: SAFE_OPEN_EXTERNAL.line,
      column: SAFE_OPEN_EXTERNAL.column,
      argument: 'targetUrl',
      isLiteral: false,
      literalUrlScheme: null,
    },
    nonMatching: SAFE_OPEN_EXTERNAL,
  },
  {
    ruleId: 'electron.open-external.insecure-http',
    fact: {
      ...SAFE_OPEN_EXTERNAL,
      argument: "'http://example.com/docs'",
      literalUrlScheme: 'http',
    },
    expectedData: {
      file: SAFE_OPEN_EXTERNAL.file,
      line: SAFE_OPEN_EXTERNAL.line,
      column: SAFE_OPEN_EXTERNAL.column,
      argument: "'http://example.com/docs'",
      isLiteral: true,
      literalUrlScheme: 'http',
    },
    nonMatching: SAFE_OPEN_EXTERNAL,
  },
  {
    ruleId: 'electron.cert.validation-disabled',
    fact: CERT_FACT,
    expectedData: {
      file: CERT_FACT.file,
      line: CERT_FACT.line,
      column: CERT_FACT.column,
      indicator: CERT_FACT.indicator,
    },
  },
  {
    ruleId: 'electron.auto-update.insecure-http-feed',
    fact: {
      ...SECURE_AUTO_UPDATE,
      feedUrl: 'http://updates.example.com/latest.yml',
      feedScheme: 'http',
    },
    expectedData: {
      files: ['src/updater.js'],
      feedUrl: 'http://updates.example.com/latest.yml',
      feedScheme: 'http',
      allowDowngrade: false,
      hasSignatureVerification: true,
    },
    nonMatching: SECURE_AUTO_UPDATE,
  },
  {
    ruleId: 'electron.auto-update.downgrade-allowed',
    fact: { ...SECURE_AUTO_UPDATE, allowDowngrade: true },
    expectedData: {
      files: ['src/updater.js'],
      feedUrl: SECURE_AUTO_UPDATE.feedUrl,
      feedScheme: 'https',
      allowDowngrade: true,
      hasSignatureVerification: true,
    },
    nonMatching: SECURE_AUTO_UPDATE,
  },
  {
    ruleId: 'electron.auto-update.missing-signature-verification',
    fact: { ...SECURE_AUTO_UPDATE, hasSignatureVerification: false },
    expectedData: {
      files: ['src/updater.js'],
      feedUrl: SECURE_AUTO_UPDATE.feedUrl,
      feedScheme: 'https',
      allowDowngrade: false,
      hasSignatureVerification: false,
    },
    nonMatching: SECURE_AUTO_UPDATE,
  },
  {
    ruleId: 'electron.secret.private-key',
    fact: PRIVATE_KEY_SECRET,
    expectedData: {
      patternId: 'private-key',
      category: 'private-key',
      label: 'Private key block',
      file: 'src/main.js',
      line: 12,
      column: 1,
      maskedValue: '-----BEGIN RSA PRIVATE KEY-----<redacted>',
    },
    nonMatching: TOKEN_SECRET,
  },
  {
    ruleId: 'electron.secret.cloud-key',
    fact: CLOUD_KEY_SECRET,
    expectedData: {
      patternId: 'aws-access-key',
      category: 'cloud-key',
      label: 'AWS access key id',
      file: 'app.asar:dist/main.js',
      line: 5,
      column: 12,
      maskedValue: 'AKIA…LE',
    },
    nonMatching: TOKEN_SECRET,
  },
  {
    ruleId: 'electron.secret.token',
    fact: TOKEN_SECRET,
    expectedData: {
      patternId: 'github-token',
      category: 'token',
      label: 'GitHub token',
      file: 'src/config.js',
      line: 2,
      column: 8,
      maskedValue: 'ghp_…9x',
    },
    nonMatching: PRIVATE_KEY_SECRET,
  },
  {
    ruleId: 'electron.secret.generic-assignment',
    fact: GENERIC_SECRET,
    expectedData: {
      patternId: 'generic-assignment',
      category: 'generic',
      label: 'Generic credential assignment',
      file: '.env',
      line: 1,
      column: 1,
      maskedValue: 'secr…et',
      keyName: 'API_KEY',
    },
    nonMatching: CLOUD_KEY_SECRET,
  },
];

function toJson(value: unknown): JsonObject {
  return JSON.parse(JSON.stringify(value)) as JsonObject;
}

function ruleFact(kind: FactKind, observationId: string, data: unknown): RuleFact {
  return { kind, observationId, data: toJson(data) };
}

function locationEvidence(source = 'src/main.js'): Evidence {
  return {
    kind: 'location',
    source,
    location: { line: 1, column: 1 },
    snippet: 'const win = new BrowserWindow({ webPreferences: { nodeIntegration: true } });',
    note: 'Static source excerpt observed by the test fixture.',
  };
}

function jsonEvidence(source = 'src/updater.js'): Evidence {
  return {
    kind: 'json',
    source,
    location: { line: 2, column: 3 },
    snippet: 'autoUpdater.setFeedURL({ url: "https://updates.example.com/latest.yml" });',
    note: 'Auto-updater configuration observed by the test fixture.',
    extra: { keyPath: 'autoUpdater.feedUrl' },
  };
}

function fileEvidence(source = 'src/main.js'): Evidence {
  return {
    kind: 'file',
    source,
    snippet: 'src/main.js references BrowserWindow',
    note: 'Main-process source file referencing BrowserWindow.',
    extra: { referencesBrowserWindow: true },
  };
}

function observationFor(kind: FactKind, id: string): FindingDraft {
  let evidence: Evidence[];
  if (kind === FACT_KINDS.ELECTRON_NAVIGATION) {
    evidence = [fileEvidence()];
  } else if (kind === FACT_KINDS.ELECTRON_AUTO_UPDATE) {
    evidence = [jsonEvidence()];
  } else if (kind === FACT_KINDS.ELECTRON_SECRET) {
    evidence = [locationEvidence('src/config.js')];
  } else {
    evidence = [locationEvidence()];
  }
  return {
    id,
    kind: 'electron.fact',
    title: 'Electron fact observed',
    data: { observed: true },
    limitations: ['Test observation limitation.'],
    evidence,
  };
}

function makeCasePair(
  ruleCase: RuleCase,
  index: number,
): { fact: RuleFact; observation: FindingDraft } {
  const rule = EXPECTED_RULES.find((candidate) => candidate.id === ruleCase.ruleId);
  if (rule === undefined) throw new Error('missing rule metadata for ' + ruleCase.ruleId);
  const observationId = TOOL_NAME + ':obs:case-' + index;
  const observation = observationFor(rule.appliesTo, observationId);
  return {
    fact: ruleFact(rule.appliesTo, observationId, ruleCase.fact),
    observation,
  };
}

const CASE_PAIRS = RULE_CASES.map((ruleCase, index) => makeCasePair(ruleCase, index));
const ALL_FACTS = CASE_PAIRS.map((pair) => pair.fact);
const ALL_OBSERVATIONS = CASE_PAIRS.map((pair) => pair.observation);

function run(
  facts: RuleFact[],
  observations: FindingDraft[],
  options: { selection?: string | string[] } = {},
): EvaluateRulesOutput {
  return evaluateRules({
    toolName: TOOL_NAME,
    facts,
    observations,
    timestamp: FIXED_TIME,
    packs: [electronRulePack],
    ...(options.selection === undefined ? {} : { selection: options.selection }),
  });
}

function ruleById(id: string): Rule {
  const rule = electronRulePack.rules.find((candidate) => candidate.id === id);
  if (rule === undefined) throw new Error('Unknown rule ' + id);
  return rule;
}

describe('electronRulePack metadata and invariants', () => {
  it('describes the electron pack', () => {
    expect(electronRulePack.id).toBe('electron');
    expect(electronRulePack.version).toBe('1.0.0');
    expect(electronRulePack.title).toBe('Electron security baseline');
    expect(electronRulePack.description.length).toBeGreaterThan(0);
    for (const keyword of [
      'webPreferences',
      'Content-Security-Policy',
      'contextBridge',
      'IPC',
      'navigation',
      'permission',
      'shell.openExternal',
      'certificate',
      'auto-update',
      'secret',
    ]) {
      expect(electronRulePack.description).toContain(keyword);
    }
  });

  it('contains exactly 25 rules in the catalog order with unique ids', () => {
    expect(electronRulePack.rules).toHaveLength(25);
    expect(electronRulePack.rules.map((rule) => rule.id)).toEqual(EXPECTED_RULE_IDS);
    expect(new Set(EXPECTED_RULE_IDS).size).toBe(25);
  });

  it('matches the catalog metadata for every rule', () => {
    for (const expected of EXPECTED_RULES) {
      const rule = ruleById(expected.id);
      expect(rule.kind).toBe(expected.kind);
      expect(rule.severity).toBe(expected.severity);
      expect(rule.cwe).toEqual(expected.cwe);
      expect(rule.tags).toEqual(expected.tags);
      expect(rule.confidence).toBe(expected.confidence);
      expect(rule.verification.status).toBe(expected.status);
      expect(rule.appliesTo).toBe(expected.appliesTo);
    }
  });

  it('has complete, well-formed content on every rule', () => {
    const validFactKinds = new Set<string>(Object.values(FACT_KINDS));
    const validSeverities = new Set(['info', 'low', 'medium', 'high', 'critical']);
    const cwePattern = /^CWE-[1-9][0-9]*$/;
    for (const rule of electronRulePack.rules) {
      expect(rule.title.trim().length).toBeGreaterThan(0);
      expect(rule.description.trim().length).toBeGreaterThan(0);
      expect(rule.description).not.toBe(rule.title);
      expect(rule.kind).toMatch(/^electron\.[a-z0-9-]+(\.[a-z0-9-]+)*$/);
      expect(validSeverities.has(rule.severity)).toBe(true);
      expect(rule.confidence).toBeGreaterThan(0);
      expect(rule.confidence).toBeLessThanOrEqual(1);
      expect(validFactKinds.has(rule.appliesTo)).toBe(true);

      expect(Array.isArray(rule.cwe)).toBe(true);
      expect(rule.cwe.length).toBeGreaterThan(0);
      for (const cwe of rule.cwe) {
        expect(cwe).toMatch(cwePattern);
      }
      expect(new Set(rule.cwe).size).toBe(rule.cwe.length);

      expect(Array.isArray(rule.tags)).toBe(true);
      expect(rule.tags?.length).toBeGreaterThan(0);
      for (const tag of rule.tags ?? []) {
        expect(tag.trim().length).toBeGreaterThan(0);
        expect(tag).not.toMatch(/\s/);
      }
      expect(new Set(rule.tags ?? []).size).toBe(rule.tags?.length);

      expect(rule.limitations.length).toBeGreaterThanOrEqual(2);
      for (const limitation of rule.limitations) {
        expect(limitation.trim().length).toBeGreaterThan(0);
      }

      expect(rule.remediation.summary.trim().length).toBeGreaterThan(0);
      expect(Array.isArray(rule.remediation.steps)).toBe(true);
      expect(rule.remediation.steps?.length ?? 0).toBeGreaterThan(0);
      for (const step of rule.remediation.steps ?? []) {
        expect(step.trim().length).toBeGreaterThan(0);
      }
      expect(Array.isArray(rule.remediation.links)).toBe(true);
      expect(rule.remediation.links?.length ?? 0).toBeGreaterThan(0);
      for (const link of rule.remediation.links ?? []) {
        expect(link.startsWith('https://')).toBe(true);
        expect(() => new URL(link)).not.toThrow();
      }

      expect(
        rule.verification.status === 'verified' || rule.verification.status === 'unverified',
      ).toBe(true);
      expect(typeof rule.verification.method).toBe('string');
      expect(rule.verification.method?.trim().length ?? 0).toBeGreaterThan(0);
    }
  });

  it('only uses https links across the pack', () => {
    for (const rule of electronRulePack.rules) {
      for (const link of rule.remediation.links ?? []) {
        expect(link.startsWith('https://')).toBe(true);
      }
    }
  });
});

describe('electronRulePack per-rule matching', () => {
  for (const [index, ruleCase] of RULE_CASES.entries()) {
    it(ruleCase.ruleId + ' produces the expected conclusion for a matching fact', () => {
      const expected = EXPECTED_RULES[index]!;
      const rule = ruleById(ruleCase.ruleId);
      const pair = CASE_PAIRS[index]!;
      const output = run([pair.fact], [pair.observation]);

      expect(output.rulePacks).toEqual([{ id: 'electron', version: '1.0.0' }]);
      expect(output.rulesEvaluated).toBe(25);
      expect(output.rulesMatched).toBe(1);
      expect(output.conclusions).toHaveLength(1);

      const conclusion = output.conclusions[0]!;
      expect(conclusion.id).toBe(TOOL_NAME + ':rule:' + ruleCase.ruleId);
      expect(conclusion.findingType).toBe('conclusion');
      expect(conclusion.kind).toBe(expected.kind);
      expect(conclusion.title).toBe(rule.title);
      expect(conclusion.summary).toBe(rule.description);
      expect(conclusion.rule).toEqual({
        id: ruleCase.ruleId,
        pack: 'electron',
        version: '1.0.0',
      });
      expect(conclusion.references).toEqual([pair.observation.id]);
      expect(conclusion.evidence).toEqual(pair.observation.evidence);
      expect(conclusion.evidence).not.toBe(pair.observation.evidence);
      expect(conclusion.evidence[0]).toHaveProperty('source');
      expect(conclusion.limitations).toEqual(rule.limitations);
      expect(conclusion.severity).toBe(expected.severity);
      expect(conclusion.cwe).toEqual(expected.cwe);
      expect(conclusion.tags).toEqual(expected.tags);
      expect(conclusion.confidence).toBe(expected.confidence);
      expect(conclusion.verification).toEqual(rule.verification);
      expect(conclusion.remediation).toEqual(rule.remediation);
      expect(conclusion.data).toEqual(ruleCase.expectedData);
    });
  }

  for (const [index, ruleCase] of RULE_CASES.entries()) {
    if (ruleCase.nonMatching === undefined) continue;
    it(ruleCase.ruleId + ' returns no conclusion for a hardened fact', () => {
      const expected = EXPECTED_RULES[index]!;
      const observationId = TOOL_NAME + ':obs:hardened-' + index;
      const observation = observationFor(expected.appliesTo, observationId);
      const fact = ruleFact(expected.appliesTo, observationId, ruleCase.nonMatching);
      const output = run([fact], [observation]);
      expect(output.rulesEvaluated).toBe(25);
      expect(output.conclusions.filter((finding) => finding.rule?.id === expected.id)).toEqual([]);
      if (expected.appliesTo !== FACT_KINDS.ELECTRON_SECRET) {
        expect(output.rulesMatched).toBe(0);
        expect(output.conclusions).toEqual([]);
      } else {
        expect(output.rulesMatched).toBe(1);
      }
    });
  }
});

describe('electronRulePack hardened postures produce no conclusions', () => {
  it('does not fire any webPreferences rule for secure defaults', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:wp');
    const fact = ruleFact(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:wp', HARDENED_WEB_PREFERENCES);
    expect(run([fact], [observation]).conclusions).toEqual([]);
  });

  it('does not fire CSP rules for a strict policy', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_HTML_CSP, 'obs:csp');
    const fact = ruleFact(FACT_KINDS.ELECTRON_HTML_CSP, 'obs:csp', STRICT_CSP);
    expect(run([fact], [observation]).conclusions).toEqual([]);
  });

  it('fires weak-meta for a wildcard-only policy', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_HTML_CSP, 'obs:csp-wildcard');
    const fact = ruleFact(FACT_KINDS.ELECTRON_HTML_CSP, 'obs:csp-wildcard', {
      ...STRICT_CSP,
      content: 'default-src *',
      hasWildcard: true,
    });
    const output = run([fact], [observation]);
    expect(output.conclusions.map((finding) => finding.id)).toEqual([
      TOOL_NAME + ':rule:electron.csp.weak-meta',
    ]);
  });

  it('does not fire contextBridge rules for safe flags and no dangerous modules', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_CONTEXT_BRIDGE, 'obs:bridge');
    const fact = ruleFact(FACT_KINDS.ELECTRON_CONTEXT_BRIDGE, 'obs:bridge', SAFE_CONTEXT_BRIDGE);
    expect(run([fact], [observation]).conclusions).toEqual([]);
  });

  it('does not fire navigation rules when every handler is present and loadsHttpUrl is false', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_NAVIGATION, 'obs:nav');
    const fact = ruleFact(FACT_KINDS.ELECTRON_NAVIGATION, 'obs:nav', SECURE_NAVIGATION);
    expect(run([fact], [observation]).conclusions).toEqual([]);
  });

  it('does not fire absence navigation rules when mainFiles is empty', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_NAVIGATION, 'obs:nav-empty');
    const fact = ruleFact(FACT_KINDS.ELECTRON_NAVIGATION, 'obs:nav-empty', {
      ...SECURE_NAVIGATION,
      mainFiles: [],
      hasWillNavigate: false,
      hasWindowOpenHandler: false,
      hasPermissionRequestHandler: false,
      loadsHttpUrl: true,
    });
    expect(run([fact], [observation]).conclusions).toEqual([]);
  });

  it('does not fire openExternal rules for a literal https URL', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_OPEN_EXTERNAL, 'obs:open');
    const fact = ruleFact(FACT_KINDS.ELECTRON_OPEN_EXTERNAL, 'obs:open', SAFE_OPEN_EXTERNAL);
    expect(run([fact], [observation]).conclusions).toEqual([]);
  });

  it('does not fire auto-update rules for a secure https feed with signature verification', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_AUTO_UPDATE, 'obs:update');
    const fact = ruleFact(FACT_KINDS.ELECTRON_AUTO_UPDATE, 'obs:update', SECURE_AUTO_UPDATE);
    expect(run([fact], [observation]).conclusions).toEqual([]);
  });

  it('does not fire missing-signature-verification when no updater files are present', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_AUTO_UPDATE, 'obs:update-empty');
    const fact = ruleFact(FACT_KINDS.ELECTRON_AUTO_UPDATE, 'obs:update-empty', {
      ...SECURE_AUTO_UPDATE,
      files: [],
      hasSignatureVerification: false,
    });
    expect(run([fact], [observation]).conclusions).toEqual([]);
  });

  it('does not fire secret rules when the category does not match', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_SECRET, 'obs:secret-token');
    const fact = ruleFact(FACT_KINDS.ELECTRON_SECRET, 'obs:secret-token', TOKEN_SECRET);
    const output = run([fact], [observation]);
    expect(output.conclusions.map((finding) => finding.id)).toEqual([
      TOOL_NAME + ':rule:electron.secret.token',
    ]);
  });
});

describe('electronRulePack cert rule always matches', () => {
  it.each([
    'certificate-error-allow',
    'set-certificate-verify-proc-zero',
    'reject-unauthorized-false',
  ] as const)('matches the %s indicator', (indicator) => {
    const observation = observationFor(FACT_KINDS.ELECTRON_CERT_VALIDATION, 'obs:cert');
    const fact = ruleFact(FACT_KINDS.ELECTRON_CERT_VALIDATION, 'obs:cert', {
      ...CERT_FACT,
      indicator,
    });
    const output = run([fact], [observation]);
    expect(output.conclusions).toHaveLength(1);
    expect(output.conclusions[0]!.id).toBe(TOOL_NAME + ':rule:electron.cert.validation-disabled');
    expect(output.conclusions[0]!.data).toEqual({
      file: CERT_FACT.file,
      line: CERT_FACT.line,
      column: CERT_FACT.column,
      indicator,
    });
  });

  it('still matches when indicator fields are missing', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_CERT_VALIDATION, 'obs:cert-partial');
    const fact = ruleFact(FACT_KINDS.ELECTRON_CERT_VALIDATION, 'obs:cert-partial', {
      file: 'src/main.js',
    });
    const output = run([fact], [observation]);
    expect(output.conclusions).toHaveLength(1);
    expect(output.conclusions[0]!.data).toEqual({
      file: 'src/main.js',
      line: null,
      column: null,
      indicator: null,
    });
  });
});

describe('electronRulePack combined evaluation and selection', () => {
  it('produces 25 conclusions in declaration order when all rules match', () => {
    const output = run(ALL_FACTS, ALL_OBSERVATIONS);
    expect(output.rulesEvaluated).toBe(25);
    expect(output.rulesMatched).toBe(25);
    expect(output.conclusions).toHaveLength(25);
    expect(output.conclusions.map((finding) => finding.id)).toEqual(
      EXPECTED_RULE_IDS.map((id) => TOOL_NAME + ':rule:' + id),
    );
    expect(output.conclusions.map((finding) => finding.kind)).toEqual(
      EXPECTED_RULES.map((rule) => rule.kind),
    );
    expect(output.conclusions.map((finding) => finding.rule?.id)).toEqual(EXPECTED_RULE_IDS);
    output.conclusions.forEach((finding, index) => {
      expect(finding.findingType).toBe('conclusion');
      expect(finding.references).toEqual([ALL_OBSERVATIONS[index]!.id]);
      expect(finding.evidence).toEqual(ALL_OBSERVATIONS[index]!.evidence);
      expect(finding.rule).toEqual({
        id: EXPECTED_RULE_IDS[index],
        pack: 'electron',
        version: '1.0.0',
      });
    });
  });

  it('supports selection "none"', () => {
    const output = run(ALL_FACTS, ALL_OBSERVATIONS, { selection: 'none' });
    expect(output.conclusions).toEqual([]);
    expect(output.rulePacks).toEqual([]);
    expect(output.rulesEvaluated).toBe(0);
    expect(output.rulesMatched).toBe(0);
  });

  it('supports selection by pack id', () => {
    const output = run(ALL_FACTS, ALL_OBSERVATIONS, { selection: 'electron' });
    expect(output.rulePacks).toEqual([{ id: 'electron', version: '1.0.0' }]);
    expect(output.rulesEvaluated).toBe(25);
    expect(output.rulesMatched).toBe(25);
    expect(output.conclusions).toHaveLength(25);
  });

  it('supports selection by a single rule id', () => {
    const output = run(ALL_FACTS, ALL_OBSERVATIONS, {
      selection: 'electron.csp.missing-meta',
    });
    expect(output.rulePacks).toEqual([{ id: 'electron', version: '1.0.0' }]);
    expect(output.rulesEvaluated).toBe(1);
    expect(output.rulesMatched).toBe(1);
    expect(output.conclusions.map((finding) => finding.id)).toEqual([
      TOOL_NAME + ':rule:electron.csp.missing-meta',
    ]);
  });

  it('supports selection by an array of rule ids', () => {
    const output = run(ALL_FACTS, ALL_OBSERVATIONS, {
      selection: ['electron.secret.private-key', 'electron.secret.token'],
    });
    expect(output.rulesEvaluated).toBe(2);
    expect(output.conclusions.map((finding) => finding.id)).toEqual([
      TOOL_NAME + ':rule:electron.secret.private-key',
      TOOL_NAME + ':rule:electron.secret.token',
    ]);
  });

  it('adds an occurrence suffix when the same rule matches multiple facts', () => {
    const firstObs = observationFor(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:wp-1');
    const secondObs = observationFor(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:wp-2');
    const thirdObs = observationFor(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:wp-3');
    const facts = [
      ruleFact(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:wp-1', {
        ...HARDENED_WEB_PREFERENCES,
        nodeIntegration: true,
      }),
      ruleFact(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:wp-2', HARDENED_WEB_PREFERENCES),
      ruleFact(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:wp-3', {
        ...HARDENED_WEB_PREFERENCES,
        nodeIntegration: true,
      }),
    ];
    const output = run(facts, [firstObs, secondObs, thirdObs]);
    expect(output.conclusions.map((finding) => finding.id)).toEqual([
      TOOL_NAME + ':rule:electron.web-preferences.node-integration',
      TOOL_NAME + ':rule:electron.web-preferences.node-integration:2',
    ]);
    expect(output.conclusions.map((finding) => finding.references)).toEqual([
      ['obs:wp-1'],
      ['obs:wp-3'],
    ]);
  });
});

describe('electronRulePack defensive handling of malformed fact data', () => {
  it('never throws and only matches the always-match cert rule for empty payloads', () => {
    for (const rule of electronRulePack.rules) {
      const fact: RuleFact = { kind: rule.appliesTo, observationId: 'obs', data: {} };
      let match;
      expect(() => {
        match = rule.evaluate(fact, { timestamp: FIXED_TIME });
      }).not.toThrow();
      if (rule.id === 'electron.cert.validation-disabled') {
        expect(match).not.toBeNull();
        expect(match?.data).toEqual({ file: null, line: null, column: null, indicator: null });
      } else {
        expect(match).toBeNull();
      }
    }
  });

  it('treats wrong-typed values as absent instead of matching', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:bad-wp');
    const webPrefs = ruleFact(FACT_KINDS.ELECTRON_WEB_PREFERENCES, 'obs:bad-wp', {
      file: 42,
      line: '4',
      column: null,
      nodeIntegration: 'true',
      contextIsolation: 'false',
      sandbox: 0,
      webSecurity: 'no',
      allowRunningInsecureContent: 'yes',
      enableRemoteModule: 1,
      preload: { path: 'preload.js' },
    });
    const csp = ruleFact(FACT_KINDS.ELECTRON_HTML_CSP, 'obs:bad-csp', {
      file: 'src/index.html',
      hasMetaCsp: 'false',
      content: 123,
      hasUnsafeInline: 'yes',
      hasWildcard: 1,
    });
    const bridge = ruleFact(FACT_KINDS.ELECTRON_CONTEXT_BRIDGE, 'obs:bad-bridge', {
      file: 'src/preload.js',
      line: '3',
      apiName: 99,
      exposesIpcRenderer: 'true',
      genericIpcPassthrough: 'yes',
      dangerousModules: 'fs',
    });
    const navigation = ruleFact(FACT_KINDS.ELECTRON_NAVIGATION, 'obs:bad-nav', {
      mainFiles: 'src/main.js',
      hasWillNavigate: 'true',
      hasWindowOpenHandler: 1,
      hasPermissionRequestHandler: null,
      loadsHttpUrl: 'true',
    });
    const openExternal = ruleFact(FACT_KINDS.ELECTRON_OPEN_EXTERNAL, 'obs:bad-open', {
      file: 'src/main.js',
      argument: 42,
      isLiteral: 'false',
      literalUrlScheme: 'http',
    });
    const autoUpdate = ruleFact(FACT_KINDS.ELECTRON_AUTO_UPDATE, 'obs:bad-update', {
      files: [1, null],
      feedUrl: 42,
      feedScheme: 7,
      allowDowngrade: 'true',
      hasSignatureVerification: 'yes',
    });
    const secret = ruleFact(FACT_KINDS.ELECTRON_SECRET, 'obs:bad-secret', {
      patternId: 12,
      category: ['token'],
      label: null,
      file: 'src/config.js',
      line: '2',
      column: 3,
      maskedValue: 99,
    });
    const observations = [
      observationFor(FACT_KINDS.ELECTRON_HTML_CSP, 'obs:bad-csp'),
      observationFor(FACT_KINDS.ELECTRON_CONTEXT_BRIDGE, 'obs:bad-bridge'),
      observationFor(FACT_KINDS.ELECTRON_NAVIGATION, 'obs:bad-nav'),
      observationFor(FACT_KINDS.ELECTRON_OPEN_EXTERNAL, 'obs:bad-open'),
      observationFor(FACT_KINDS.ELECTRON_AUTO_UPDATE, 'obs:bad-update'),
      observationFor(FACT_KINDS.ELECTRON_SECRET, 'obs:bad-secret'),
    ];
    const output = run(
      [webPrefs, csp, bridge, navigation, openExternal, autoUpdate, secret],
      [observation, ...observations],
    );
    expect(output.conclusions).toEqual([]);
  });

  it('still filters unsafe values inside mixed arrays and string arrays', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_AUTO_UPDATE, 'obs:mixed-update');
    const fact = ruleFact(FACT_KINDS.ELECTRON_AUTO_UPDATE, 'obs:mixed-update', {
      files: [null, 'src/updater.js', 7],
      feedUrl: 'https://updates.example.com/latest.yml',
      feedScheme: 'https',
      allowDowngrade: false,
      hasSignatureVerification: false,
    });
    const output = run([fact], [observation]);
    expect(output.conclusions.map((finding) => finding.id)).toEqual([
      TOOL_NAME + ':rule:electron.auto-update.missing-signature-verification',
    ]);
    expect(output.conclusions[0]!.data).toEqual({
      files: ['src/updater.js'],
      feedUrl: 'https://updates.example.com/latest.yml',
      feedScheme: 'https',
      allowDowngrade: false,
      hasSignatureVerification: false,
    });
  });
});

describe('electronRulePack secret safety', () => {
  const RAW_SENTINEL = 'RAW_SUPER_SECRET_VALUE_123456789';

  it('does not elevate short values masked as <redacted> to generic-assignment conclusions', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_SECRET, 'obs:secret-short');
    const fact = ruleFact(FACT_KINDS.ELECTRON_SECRET, 'obs:secret-short', {
      ...GENERIC_SECRET,
      maskedValue: '<redacted>',
      keyName: 'password',
    });
    const output = run([fact], [observation]);
    expect(output.conclusions).toEqual([]);
    expect(output.rulesMatched).toBe(0);
  });

  it('only carries masked values even when a fact payload has extra raw fields', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_SECRET, 'obs:secret-generic');
    const factData = {
      ...GENERIC_SECRET,
      rawValue: RAW_SENTINEL,
      secret: RAW_SENTINEL,
    };
    const fact = ruleFact(FACT_KINDS.ELECTRON_SECRET, 'obs:secret-generic', factData);
    const output = run([fact], [observation]);
    expect(output.conclusions).toHaveLength(1);
    const conclusion = output.conclusions[0]!;
    expect(conclusion.data).toEqual({
      patternId: 'generic-assignment',
      category: 'generic',
      label: 'Generic credential assignment',
      file: '.env',
      line: 1,
      column: 1,
      maskedValue: 'secr…et',
      keyName: 'API_KEY',
    });
    expect(conclusion.data).not.toHaveProperty('rawValue');
    expect(conclusion.data).not.toHaveProperty('secret');
    const serialized = JSON.stringify(output);
    expect(serialized).not.toContain(RAW_SENTINEL);
    expect(serialized).toContain('secr…et');
  });

  it('omits keyName for non-generic secret categories', () => {
    const observation = observationFor(FACT_KINDS.ELECTRON_SECRET, 'obs:secret-cloud');
    const fact = ruleFact(FACT_KINDS.ELECTRON_SECRET, 'obs:secret-cloud', CLOUD_KEY_SECRET);
    const output = run([fact], [observation]);
    expect(output.conclusions).toHaveLength(1);
    expect(output.conclusions[0]!.data).not.toHaveProperty('keyName');
    expect(output.conclusions[0]!.data).toEqual({
      patternId: 'aws-access-key',
      category: 'cloud-key',
      label: 'AWS access key id',
      file: 'app.asar:dist/main.js',
      line: 5,
      column: 12,
      maskedValue: 'AKIA…LE',
    });
  });

  it('keeps masked values out of rule remediation and limitations', () => {
    const serializedPack = JSON.stringify(electronRulePack);
    expect(serializedPack).not.toContain(RAW_SENTINEL);
    expect(serializedPack).not.toContain('ghp_…9x');
    expect(serializedPack).not.toContain('AKIA…LE');
  });
});

describe('electronRulePack evidence handling', () => {
  it('copies location, json and file evidence from the matched observation', () => {
    const output = run(ALL_FACTS, ALL_OBSERVATIONS);
    const kinds = new Set(
      output.conclusions.flatMap((finding) => finding.evidence.map((ev) => ev.kind)),
    );
    expect(kinds.has('location')).toBe(true);
    expect(kinds.has('json')).toBe(true);
    expect(kinds.has('file')).toBe(true);
    for (const conclusion of output.conclusions) {
      expect(conclusion.evidence.length).toBeGreaterThan(0);
      expect(conclusion.references?.length).toBe(1);
    }
  });
});
