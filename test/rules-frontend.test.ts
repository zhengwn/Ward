import { describe, expect, it } from 'vitest';
import { WardError } from '../src/core/errors.js';
import type { FindingDraft, JsonObject, Severity } from '../src/core/types.js';
import {
  FACT_KINDS,
  evaluateRules,
  type EvaluateRulesOutput,
  type FactKind,
  type FrontendDebugConfigFactData,
  type FrontendDependencyFactData,
  type FrontendEnvFileFactData,
  type FrontendPatternFactData,
  type FrontendSecretFactData,
  type FrontendSourceMapFactData,
  type FrontendSriFactData,
  type HtmlCspMetaFactData,
  type Rule,
  type RuleFact,
} from '../src/rules/index.js';
import { frontendRulePack } from '../src/rules/packs/frontend.js';

const FIXED_TIME = '2026-06-15T12:00:00.000Z';
const TOOL_NAME = 'frontend_audit';

const EXPECTED_RULE_IDS = [
  'frontend.secret.private-key',
  'frontend.secret.cloud-key',
  'frontend.secret.token',
  'frontend.secret.generic-assignment',
  'frontend.sourcemap.exposed',
  'frontend.sourcemap.sources-content',
  'frontend.env.committed',
  'frontend.debug.config',
  'frontend.dependency.unpinned',
  'frontend.pattern.postmessage-wildcard',
  'frontend.pattern.eval',
  'frontend.pattern.innerhtml',
  'frontend.pattern.target-blank',
  'frontend.pattern.token-storage',
  'frontend.sri.missing',
  'frontend.csp.missing-meta',
  'frontend.csp.weak-meta',
];

function secretFact(overrides: Partial<FrontendSecretFactData> = {}): FrontendSecretFactData {
  return {
    patternId: 'aws-access-key',
    category: 'cloud-key',
    label: 'AWS access key id',
    file: 'src/api.js',
    line: 5,
    column: 22,
    maskedValue: 'AKIA…Q7',
    ...overrides,
  };
}

function sourceMapFact(
  overrides: Partial<FrontendSourceMapFactData> = {},
): FrontendSourceMapFactData {
  return {
    file: 'dist/app.js',
    line: 1,
    column: 120,
    mappingUrl: 'app.js.map',
    mapFile: 'dist/app.js.map',
    mapIsPresent: true,
    mapHasSourcesContent: true,
    mapSourcesCount: 3,
    mapParseError: null,
    ...overrides,
  };
}

function envFact(overrides: Partial<FrontendEnvFileFactData> = {}): FrontendEnvFileFactData {
  return {
    file: '.env.production',
    keyNames: ['API_BASE_URL', 'APP_NAME', 'SENTRY_DSN'],
    keyCount: 3,
    ...overrides,
  };
}

function debugFact(
  overrides: Partial<FrontendDebugConfigFactData> = {},
): FrontendDebugConfigFactData {
  return {
    file: 'src/main.ts',
    line: 7,
    column: 12,
    indicator: 'node-env-development',
    snippet: 'if (process.env.NODE_ENV === "development") debug = true;',
    ...overrides,
  };
}

function dependencyFact(
  overrides: Partial<FrontendDependencyFactData> = {},
): FrontendDependencyFactData {
  return {
    file: 'package.json',
    line: 14,
    column: 5,
    name: 'lodash',
    versionRange: 'latest',
    scope: 'dependencies',
    ...overrides,
  };
}

function patternFact(overrides: Partial<FrontendPatternFactData> = {}): FrontendPatternFactData {
  return {
    patternId: 'postmessage-wildcard',
    file: 'src/embed.ts',
    line: 22,
    column: 3,
    snippet: 'iframe.contentWindow.postMessage(payload, "*");',
    ...overrides,
  };
}

function sriFact(overrides: Partial<FrontendSriFactData> = {}): FrontendSriFactData {
  return {
    file: 'index.html',
    line: 9,
    column: 3,
    tag: 'script',
    url: 'https://cdn.example.com/lib.js',
    ...overrides,
  };
}

function cspFact(overrides: Partial<HtmlCspMetaFactData> = {}): HtmlCspMetaFactData {
  return {
    file: 'index.html',
    line: 6,
    column: 3,
    hasMetaCsp: true,
    content: "default-src 'self'; script-src 'self'",
    hasUnsafeInline: false,
    hasWildcard: false,
    ...overrides,
  };
}

function locationObservation(id: string, source: string): FindingDraft {
  return {
    id,
    kind: 'frontend.location',
    title: 'Frontend location observation',
    data: { source },
    limitations: ['Test observation limitation.'],
    evidence: [
      {
        kind: 'location',
        source,
        location: { line: 3, column: 5 },
        snippet: 'const placeholder = "observable";',
        note: 'Frontend text observation produced by the test fixture.',
        extra: { check: 'test-location' },
      },
    ],
  };
}

function jsonObservation(id: string, source: string): FindingDraft {
  return {
    id,
    kind: 'frontend.json',
    title: 'Frontend JSON observation',
    data: { source },
    limitations: ['Test observation limitation.'],
    evidence: [
      {
        kind: 'json',
        source,
        location: { line: 1, column: 1 },
        snippet: '"name": "demo-app"',
        note: 'Frontend package observation produced by the test fixture.',
        extra: { keyPath: 'name' },
      },
    ],
  };
}

function toJson(value: unknown): JsonObject {
  return JSON.parse(JSON.stringify(value)) as JsonObject;
}

function ruleFact(kind: FactKind, observationId: string, data: unknown): RuleFact {
  return { kind, observationId, data: toJson(data) };
}

function run(
  facts: RuleFact[],
  observations: FindingDraft[],
  options: { selection?: string | string[]; timestamp?: string } = {},
): EvaluateRulesOutput {
  return evaluateRules({
    toolName: TOOL_NAME,
    facts,
    observations,
    timestamp: options.timestamp ?? FIXED_TIME,
    packs: [frontendRulePack],
    ...(options.selection === undefined ? {} : { selection: options.selection }),
  });
}

type FactPayload =
  | FrontendSecretFactData
  | FrontendSourceMapFactData
  | FrontendEnvFileFactData
  | FrontendDebugConfigFactData
  | FrontendDependencyFactData
  | FrontendPatternFactData
  | FrontendSriFactData
  | HtmlCspMetaFactData;

interface RuleCase {
  ruleId: string;
  title: string;
  kind: string;
  severity: Severity;
  cwe: string[];
  tags: string[];
  confidence: number;
  status: 'verified' | 'unverified';
  appliesTo: FactKind;
  evidenceKind: 'location' | 'json';
  observationId: string;
  observationSource: string;
  fact: FactPayload;
  expectedData: JsonObject;
  /** Fact used to prove the rule does not fire on benign/hardened/other-kind input. */
  nonMatch: { kind: FactKind; data: FactPayload };
}

const RULE_CASES: RuleCase[] = [
  {
    ruleId: 'frontend.secret.private-key',
    title: 'Private key material found in frontend source',
    kind: 'frontend.secret.private-key',
    severity: 'high',
    cwe: ['CWE-321'],
    tags: ['frontend', 'secret', 'private-key'],
    confidence: 0.75,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_SECRET,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:secret-private-key',
    observationSource: 'src/signing.js',
    fact: secretFact({
      patternId: 'private-key',
      category: 'private-key',
      label: 'Private key block',
      file: 'src/signing.js',
      line: 12,
      column: 1,
      maskedValue: '-----BEGIN RSA PRIVATE KEY----- <redacted>',
    }),
    expectedData: {
      file: 'src/signing.js',
      line: 12,
      column: 1,
      patternId: 'private-key',
      category: 'private-key',
      label: 'Private key block',
      maskedValue: '-----BEGIN RSA PRIVATE KEY----- <redacted>',
    },
    nonMatch: { kind: FACT_KINDS.FRONTEND_SECRET, data: secretFact() },
  },
  {
    ruleId: 'frontend.secret.cloud-key',
    title: 'Cloud provider access key embedded in frontend code',
    kind: 'frontend.secret.cloud-key',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['frontend', 'secret', 'credential'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_SECRET,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:secret-cloud-key',
    observationSource: 'src/api.js',
    fact: secretFact(),
    expectedData: {
      file: 'src/api.js',
      line: 5,
      column: 22,
      patternId: 'aws-access-key',
      category: 'cloud-key',
      label: 'AWS access key id',
      maskedValue: 'AKIA…Q7',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_SECRET,
      data: secretFact({
        patternId: 'private-key',
        category: 'private-key',
        label: 'Private key block',
        maskedValue: '-----BEGIN RSA PRIVATE KEY----- <redacted>',
      }),
    },
  },
  {
    ruleId: 'frontend.secret.token',
    title: 'Access token embedded in frontend code',
    kind: 'frontend.secret.token',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['frontend', 'secret', 'token'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_SECRET,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:secret-token',
    observationSource: 'src/release.js',
    fact: secretFact({
      patternId: 'github-token',
      category: 'token',
      label: 'GitHub token',
      file: 'src/release.js',
      line: 8,
      column: 15,
      maskedValue: 'ghp_…9f',
    }),
    expectedData: {
      file: 'src/release.js',
      line: 8,
      column: 15,
      patternId: 'github-token',
      category: 'token',
      label: 'GitHub token',
      maskedValue: 'ghp_…9f',
    },
    nonMatch: { kind: FACT_KINDS.FRONTEND_SECRET, data: secretFact() },
  },
  {
    ruleId: 'frontend.secret.generic-assignment',
    title: 'Hardcoded credential-like assignment found in frontend code',
    kind: 'frontend.secret.generic-assignment',
    severity: 'medium',
    cwe: ['CWE-798'],
    tags: ['frontend', 'secret', 'heuristic'],
    confidence: 0.55,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_SECRET,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:secret-generic',
    observationSource: 'src/config.ts',
    fact: secretFact({
      patternId: 'generic-assignment',
      category: 'generic',
      label: 'Generic secret assignment',
      file: 'src/config.ts',
      line: 4,
      column: 10,
      maskedValue: 'sup3…et',
      keyName: 'apiKey',
    }),
    expectedData: {
      file: 'src/config.ts',
      line: 4,
      column: 10,
      patternId: 'generic-assignment',
      category: 'generic',
      label: 'Generic secret assignment',
      maskedValue: 'sup3…et',
      keyName: 'apiKey',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_SECRET,
      data: secretFact({
        patternId: 'github-token',
        category: 'token',
        label: 'GitHub token',
        maskedValue: 'ghp_…9f',
      }),
    },
  },
  {
    ruleId: 'frontend.sourcemap.exposed',
    title: 'Source map is reachable alongside the frontend bundle',
    kind: 'frontend.sourcemap.exposed',
    severity: 'medium',
    cwe: ['CWE-540'],
    tags: ['frontend', 'source-map'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.FRONTEND_SOURCE_MAP,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:sourcemap-exposed',
    observationSource: 'dist/app.js',
    fact: sourceMapFact({ mapHasSourcesContent: false }),
    expectedData: {
      file: 'dist/app.js',
      line: 1,
      column: 120,
      mappingUrl: 'app.js.map',
      mapFile: 'dist/app.js.map',
      mapIsPresent: true,
      mapHasSourcesContent: false,
      mapSourcesCount: 3,
      mapParseError: null,
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_SOURCE_MAP,
      data: sourceMapFact({
        mappingUrl: 'app.js.map',
        mapFile: null,
        mapIsPresent: false,
        mapHasSourcesContent: false,
        mapSourcesCount: 0,
      }),
    },
  },
  {
    ruleId: 'frontend.sourcemap.sources-content',
    title: 'Source map embeds original source code (sourcesContent)',
    kind: 'frontend.sourcemap.sources-content',
    severity: 'high',
    cwe: ['CWE-540'],
    tags: ['frontend', 'source-map', 'code-disclosure'],
    confidence: 0.95,
    status: 'verified',
    appliesTo: FACT_KINDS.FRONTEND_SOURCE_MAP,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:sourcemap-sources-content',
    observationSource: 'dist/app.js.map',
    fact: sourceMapFact(),
    expectedData: {
      file: 'dist/app.js',
      line: 1,
      column: 120,
      mappingUrl: 'app.js.map',
      mapFile: 'dist/app.js.map',
      mapIsPresent: true,
      mapHasSourcesContent: true,
      mapSourcesCount: 3,
      mapParseError: null,
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_SOURCE_MAP,
      data: sourceMapFact({ mapHasSourcesContent: false }),
    },
  },
  {
    ruleId: 'frontend.env.committed',
    title: 'Environment file (.env) is present in the frontend target',
    kind: 'frontend.env-file',
    severity: 'medium',
    cwe: ['CWE-538'],
    tags: ['frontend', 'config', 'env'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.FRONTEND_ENV_FILE,
    evidenceKind: 'json',
    observationId: 'frontend_audit:obs:env',
    observationSource: '.env.production',
    fact: envFact(),
    expectedData: {
      file: '.env.production',
      keyNames: ['API_BASE_URL', 'APP_NAME', 'SENTRY_DSN'],
      keyCount: 3,
    },
    nonMatch: { kind: FACT_KINDS.FRONTEND_PATTERN, data: patternFact() },
  },
  {
    ruleId: 'frontend.debug.config',
    title: 'Development or debug configuration indicator found',
    kind: 'frontend.debug-config',
    severity: 'low',
    cwe: ['CWE-489'],
    tags: ['frontend', 'debug', 'config'],
    confidence: 0.65,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_DEBUG_CONFIG,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:debug',
    observationSource: 'src/main.ts',
    fact: debugFact(),
    expectedData: {
      file: 'src/main.ts',
      line: 7,
      column: 12,
      indicator: 'node-env-development',
      snippet: 'if (process.env.NODE_ENV === "development") debug = true;',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_SOURCE_MAP,
      data: sourceMapFact({
        mappingUrl: null,
        mapFile: null,
        mapIsPresent: false,
        mapHasSourcesContent: false,
        mapSourcesCount: 0,
      }),
    },
  },
  {
    ruleId: 'frontend.dependency.unpinned',
    title: 'Dependency declared with an unpinned or remote version range',
    kind: 'frontend.dependency',
    severity: 'low',
    cwe: ['CWE-1395'],
    tags: ['frontend', 'dependency'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.FRONTEND_DEPENDENCY,
    evidenceKind: 'json',
    observationId: 'frontend_audit:obs:dependencies',
    observationSource: 'package.json',
    fact: dependencyFact(),
    expectedData: {
      file: 'package.json',
      line: 14,
      column: 5,
      name: 'lodash',
      versionRange: 'latest',
      scope: 'dependencies',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_DEPENDENCY,
      data: dependencyFact({ versionRange: '^4.17.21' }),
    },
  },
  {
    ruleId: 'frontend.pattern.postmessage-wildcard',
    title: 'postMessage called with a wildcard target origin',
    kind: 'frontend.pattern.postmessage-wildcard',
    severity: 'medium',
    cwe: ['CWE-346'],
    tags: ['frontend', 'pattern', 'postmessage'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_PATTERN,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:pattern-postmessage',
    observationSource: 'src/embed.ts',
    fact: patternFact(),
    expectedData: {
      patternId: 'postmessage-wildcard',
      file: 'src/embed.ts',
      line: 22,
      column: 3,
      snippet: 'iframe.contentWindow.postMessage(payload, "*");',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_PATTERN,
      data: patternFact({
        patternId: 'eval',
        file: 'src/render.js',
        line: 9,
        column: 14,
        snippet: 'const data = eval(input);',
      }),
    },
  },
  {
    ruleId: 'frontend.pattern.eval',
    title: 'Use of eval or dynamic code execution construct',
    kind: 'frontend.pattern.eval',
    severity: 'medium',
    cwe: ['CWE-95'],
    tags: ['frontend', 'pattern', 'code-execution'],
    confidence: 0.6,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_PATTERN,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:pattern-eval',
    observationSource: 'src/render.js',
    fact: patternFact({
      patternId: 'eval',
      file: 'src/render.js',
      line: 9,
      column: 14,
      snippet: 'const data = eval(input);',
    }),
    expectedData: {
      patternId: 'eval',
      file: 'src/render.js',
      line: 9,
      column: 14,
      snippet: 'const data = eval(input);',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_PATTERN,
      data: patternFact({
        patternId: 'innerhtml',
        file: 'src/view.js',
        line: 18,
        column: 5,
        snippet: 'container.innerHTML = location.hash;',
      }),
    },
  },
  {
    ruleId: 'frontend.pattern.innerhtml',
    title: 'Assignment to innerHTML with dynamic content',
    kind: 'frontend.pattern.innerhtml',
    severity: 'medium',
    cwe: ['CWE-79'],
    tags: ['frontend', 'pattern', 'dom-xss'],
    confidence: 0.55,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_PATTERN,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:pattern-innerhtml',
    observationSource: 'src/view.js',
    fact: patternFact({
      patternId: 'innerhtml',
      file: 'src/view.js',
      line: 18,
      column: 5,
      snippet: 'container.innerHTML = location.hash;',
    }),
    expectedData: {
      patternId: 'innerhtml',
      file: 'src/view.js',
      line: 18,
      column: 5,
      snippet: 'container.innerHTML = location.hash;',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_PATTERN,
      data: patternFact({
        patternId: 'eval',
        file: 'src/render.js',
        line: 9,
        column: 14,
        snippet: 'const data = eval(input);',
      }),
    },
  },
  {
    ruleId: 'frontend.pattern.target-blank',
    title: 'Link using target="_blank" without rel="noopener"',
    kind: 'frontend.pattern.target-blank',
    severity: 'low',
    cwe: ['CWE-1022'],
    tags: ['frontend', 'pattern', 'link'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.FRONTEND_PATTERN,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:pattern-target-blank',
    observationSource: 'index.html',
    fact: patternFact({
      patternId: 'target-blank',
      file: 'index.html',
      line: 27,
      column: 3,
      snippet: '<a href="https://docs.example.com" target="_blank">Docs</a>',
    }),
    expectedData: {
      patternId: 'target-blank',
      file: 'index.html',
      line: 27,
      column: 3,
      snippet: '<a href="https://docs.example.com" target="_blank">Docs</a>',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_PATTERN,
      data: patternFact({
        patternId: 'token-storage',
        file: 'src/auth.ts',
        line: 41,
        column: 3,
        snippet: 'localStorage.setItem("access_token", token);',
      }),
    },
  },
  {
    ruleId: 'frontend.pattern.token-storage',
    title: 'Token or credential stored in browser storage',
    kind: 'frontend.pattern.token-storage',
    severity: 'low',
    cwe: ['CWE-922'],
    tags: ['frontend', 'pattern', 'storage'],
    confidence: 0.55,
    status: 'unverified',
    appliesTo: FACT_KINDS.FRONTEND_PATTERN,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:pattern-token-storage',
    observationSource: 'src/auth.ts',
    fact: patternFact({
      patternId: 'token-storage',
      file: 'src/auth.ts',
      line: 41,
      column: 3,
      snippet: 'localStorage.setItem("access_token", token);',
    }),
    expectedData: {
      patternId: 'token-storage',
      file: 'src/auth.ts',
      line: 41,
      column: 3,
      snippet: 'localStorage.setItem("access_token", token);',
    },
    nonMatch: {
      kind: FACT_KINDS.FRONTEND_PATTERN,
      data: patternFact({
        patternId: 'target-blank',
        file: 'index.html',
        line: 27,
        column: 3,
        snippet: '<a href="https://docs.example.com" target="_blank">Docs</a>',
      }),
    },
  },
  {
    ruleId: 'frontend.sri.missing',
    title: 'External script or stylesheet loaded without Subresource Integrity',
    kind: 'frontend.sri',
    severity: 'medium',
    cwe: ['CWE-353'],
    tags: ['frontend', 'html', 'sri'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.FRONTEND_SRI,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:sri',
    observationSource: 'index.html',
    fact: sriFact(),
    expectedData: {
      file: 'index.html',
      line: 9,
      column: 3,
      tag: 'script',
      url: 'https://cdn.example.com/lib.js',
    },
    nonMatch: { kind: FACT_KINDS.FRONTEND_HTML_CSP, data: cspFact() },
  },
  {
    ruleId: 'frontend.csp.missing-meta',
    title: 'No Content-Security-Policy meta tag in HTML document',
    kind: 'frontend.csp-meta',
    severity: 'low',
    cwe: ['CWE-693'],
    tags: ['frontend', 'html', 'csp'],
    confidence: 0.8,
    status: 'verified',
    appliesTo: FACT_KINDS.FRONTEND_HTML_CSP,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:csp-missing',
    observationSource: 'index.html',
    fact: cspFact({ hasMetaCsp: false, content: null }),
    expectedData: {
      file: 'index.html',
      line: 6,
      column: 3,
      hasMetaCsp: false,
      content: null,
      hasUnsafeInline: false,
      hasWildcard: false,
    },
    nonMatch: { kind: FACT_KINDS.FRONTEND_HTML_CSP, data: cspFact() },
  },
  {
    ruleId: 'frontend.csp.weak-meta',
    title: 'Content-Security-Policy meta tag allows unsafe or wildcard sources',
    kind: 'frontend.csp-meta',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['frontend', 'html', 'csp'],
    confidence: 0.8,
    status: 'verified',
    appliesTo: FACT_KINDS.FRONTEND_HTML_CSP,
    evidenceKind: 'location',
    observationId: 'frontend_audit:obs:csp-weak',
    observationSource: 'index.html',
    fact: cspFact({
      content: "default-src 'self'; script-src 'self' 'unsafe-inline'",
      hasUnsafeInline: true,
      hasWildcard: false,
    }),
    expectedData: {
      file: 'index.html',
      line: 6,
      column: 3,
      hasMetaCsp: true,
      content: "default-src 'self'; script-src 'self' 'unsafe-inline'",
      hasUnsafeInline: true,
      hasWildcard: false,
    },
    nonMatch: { kind: FACT_KINDS.FRONTEND_HTML_CSP, data: cspFact() },
  },
];

function findRule(ruleId: string): Rule {
  const rule = frontendRulePack.rules.find((candidate) => candidate.id === ruleId);
  if (rule === undefined) throw new Error('Missing rule ' + ruleId);
  return rule;
}

function observationFor(testCase: RuleCase): FindingDraft {
  return testCase.evidenceKind === 'json'
    ? jsonObservation(testCase.observationId, testCase.observationSource)
    : locationObservation(testCase.observationId, testCase.observationSource);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '';
}

describe('frontend rule pack', () => {
  describe('pack metadata and invariants', () => {
    it('declares the pack identity', () => {
      expect(frontendRulePack.id).toBe('frontend');
      expect(frontendRulePack.version).toBe('1.0.0');
      expect(frontendRulePack.title).toBe('Web frontend security baseline');
      expect(frontendRulePack.description.length).toBeGreaterThan(40);
      expect(frontendRulePack.description).toMatch(/secret/i);
      expect(frontendRulePack.description).toMatch(/source map/i);
      expect(frontendRulePack.description).toMatch(/environment/i);
      expect(frontendRulePack.description).toMatch(/dependenc/i);
      expect(frontendRulePack.description).toMatch(/pattern/i);
      expect(frontendRulePack.description).toMatch(/Subresource Integrity/i);
      expect(frontendRulePack.description).toMatch(/Content-Security-Policy/i);
    });

    it('declares exactly 17 unique rules in the specified deterministic order', () => {
      const ids = frontendRulePack.rules.map((rule) => rule.id);
      expect(ids).toHaveLength(17);
      expect(new Set(ids).size).toBe(17);
      expect(ids).toEqual([...EXPECTED_RULE_IDS]);
      expect(RULE_CASES.map((testCase) => testCase.ruleId)).toEqual([...EXPECTED_RULE_IDS]);
    });

    it('every rule is a complete, well-formed Rule matching the catalog table', () => {
      const factKinds: string[] = Object.values(FACT_KINDS);
      const severities: string[] = ['info', 'low', 'medium', 'high', 'critical'];
      for (const rule of frontendRulePack.rules) {
        expect(rule.id).toMatch(/^[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+$/);
        expect(isNonEmptyString(rule.title)).toBe(true);
        expect(isNonEmptyString(rule.description)).toBe(true);
        expect(isNonEmptyString(rule.kind)).toBe(true);
        expect(severities).toContain(rule.severity);
        expect(Array.isArray(rule.cwe)).toBe(true);
        expect(rule.cwe.length).toBeGreaterThan(0);
        for (const cwe of rule.cwe) {
          expect(cwe).toMatch(/^CWE-[1-9][0-9]*$/);
        }
        expect(new Set(rule.cwe).size).toBe(rule.cwe.length);
        expect(Array.isArray(rule.tags)).toBe(true);
        expect(rule.tags?.length ?? 0).toBeGreaterThan(0);
        for (const tag of rule.tags ?? []) {
          expect(isNonEmptyString(tag)).toBe(true);
        }
        expect(new Set(rule.tags ?? []).size).toBe(rule.tags?.length);
        expect(typeof rule.confidence).toBe('number');
        expect(Number.isFinite(rule.confidence)).toBe(true);
        expect(rule.confidence).toBeGreaterThanOrEqual(0);
        expect(rule.confidence).toBeLessThanOrEqual(1);
        expect(factKinds).toContain(rule.appliesTo);
        expect(typeof rule.evaluate).toBe('function');
        expect(isNonEmptyString(rule.remediation.summary)).toBe(true);
        expect(Array.isArray(rule.remediation.steps)).toBe(true);
        expect(rule.remediation.steps?.length ?? 0).toBeGreaterThan(0);
        for (const step of rule.remediation.steps ?? []) {
          expect(isNonEmptyString(step)).toBe(true);
        }
        expect(Array.isArray(rule.remediation.links)).toBe(true);
        expect(rule.remediation.links?.length ?? 0).toBeGreaterThan(0);
        for (const link of rule.remediation.links ?? []) {
          expect(isNonEmptyString(link)).toBe(true);
          expect(link).toMatch(/^https:\/\//);
          expect(new URL(link).protocol).toBe('https:');
        }
        expect(
          rule.verification.status === 'verified' || rule.verification.status === 'unverified',
        ).toBe(true);
        expect(isNonEmptyString(rule.verification.method)).toBe(true);
        expect(Array.isArray(rule.limitations)).toBe(true);
        expect(rule.limitations.length).toBeGreaterThanOrEqual(2);
        for (const limitation of rule.limitations) {
          expect(isNonEmptyString(limitation)).toBe(true);
        }
        expect(new Set(rule.limitations).size).toBe(rule.limitations.length);

        const testCase = RULE_CASES.find((candidate) => candidate.ruleId === rule.id);
        expect(testCase).toBeDefined();
        if (testCase === undefined) continue;
        expect(rule.title).toBe(testCase.title);
        expect(rule.kind).toBe(testCase.kind);
        expect(rule.severity).toBe(testCase.severity);
        expect(rule.cwe).toEqual(testCase.cwe);
        expect(rule.tags).toEqual(testCase.tags);
        expect(rule.confidence).toBe(testCase.confidence);
        expect(rule.verification.status).toBe(testCase.status);
        expect(rule.appliesTo).toBe(testCase.appliesTo);
      }
    });
  });

  describe('rule evaluation through evaluateRules', () => {
    for (const testCase of RULE_CASES) {
      // frontend.sourcemap.sources-content implies frontend.sourcemap.exposed on the
      // same fact, so this rule is isolated by rule id for its single-rule checks.
      const isolated = testCase.ruleId === 'frontend.sourcemap.sources-content';

      it(`${testCase.ruleId}: matching fact produces the expected conclusion`, () => {
        const observation = observationFor(testCase);
        const fact = ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact);
        const output = run([fact], [observation], isolated ? { selection: testCase.ruleId } : {});

        expect(output.rulesEvaluated).toBe(isolated ? 1 : 17);
        expect(output.rulesMatched).toBe(1);
        expect(output.rulePacks).toEqual([{ id: 'frontend', version: '1.0.0' }]);
        expect(output.conclusions).toHaveLength(1);

        const conclusion = output.conclusions[0]!;
        const rule = findRule(testCase.ruleId);
        expect(conclusion.id).toBe(`${TOOL_NAME}:rule:${testCase.ruleId}`);
        expect(conclusion.findingType).toBe('conclusion');
        expect(conclusion.kind).toBe(testCase.kind);
        expect(conclusion.title).toBe(testCase.title);
        expect(conclusion.summary).toBe(rule.description);
        expect(conclusion.severity).toBe(testCase.severity);
        expect(conclusion.cwe).toEqual(testCase.cwe);
        expect(conclusion.tags).toEqual(testCase.tags);
        expect(conclusion.confidence).toBe(testCase.confidence);
        expect(conclusion.verification).toEqual({
          status: testCase.status,
          method: rule.verification.method,
        });
        expect(conclusion.remediation).toEqual(rule.remediation);
        expect(conclusion.rule).toEqual({
          id: testCase.ruleId,
          pack: 'frontend',
          version: '1.0.0',
        });
        expect(conclusion.references).toEqual([testCase.observationId]);
        expect(conclusion.evidence).toEqual(observation.evidence);
        expect(conclusion.evidence).not.toBe(observation.evidence);
        expect(conclusion.evidence[0]).not.toBe(observation.evidence[0]);
        expect(conclusion.evidence[0]!.kind).toBe(testCase.evidenceKind);
        expect(conclusion.limitations).toEqual(rule.limitations);
        expect(conclusion.data).toEqual(testCase.expectedData);
        expect(conclusion.data).toEqual(toJson(testCase.fact));
      });

      it(`${testCase.ruleId}: non-matching or hardened fact returns no conclusion`, () => {
        const observation = observationFor(testCase);
        const fact = ruleFact(
          testCase.nonMatch.kind,
          testCase.observationId,
          testCase.nonMatch.data,
        );
        // Isolated by rule id so sibling rules matching the same fact kind
        // (for example another secret category) do not create conclusions here.
        const output = run([fact], [observation], { selection: testCase.ruleId });

        expect(output.rulesEvaluated).toBe(1);
        expect(output.rulesMatched).toBe(0);
        expect(output.conclusions).toEqual([]);
      });
    }

    it('evaluates every rule once against a combined fact set in declaration order', () => {
      // A single source map with sourcesContent satisfies both source-map rules,
      // so one map fact is used to keep exactly one conclusion per rule.
      const combinedCases = RULE_CASES.filter(
        (testCase) => testCase.ruleId !== 'frontend.sourcemap.exposed',
      );
      const facts = combinedCases.map((testCase) =>
        ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact),
      );
      const observationById = new Map<string, FindingDraft>();
      for (const testCase of combinedCases) {
        observationById.set(testCase.observationId, observationFor(testCase));
      }
      const output = run(facts, [...observationById.values()]);

      expect(output.rulesEvaluated).toBe(17);
      expect(output.rulesMatched).toBe(17);
      expect(output.rulePacks).toEqual([{ id: 'frontend', version: '1.0.0' }]);
      expect(output.conclusions).toHaveLength(17);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual(
        EXPECTED_RULE_IDS.map((ruleId) => `${TOOL_NAME}:rule:${ruleId}`),
      );
      const expectedReferences = EXPECTED_RULE_IDS.map((ruleId) => {
        if (ruleId === 'frontend.sourcemap.exposed') {
          return 'frontend_audit:obs:sourcemap-sources-content';
        }
        return combinedCases.find((testCase) => testCase.ruleId === ruleId)?.observationId;
      });
      expect(output.conclusions.map((conclusion) => conclusion.references?.[0])).toEqual(
        expectedReferences,
      );
      expect(output.conclusions.map((conclusion) => conclusion.data)).toEqual(
        EXPECTED_RULE_IDS.map((ruleId) => {
          if (ruleId === 'frontend.sourcemap.exposed') {
            return {
              file: 'dist/app.js',
              line: 1,
              column: 120,
              mappingUrl: 'app.js.map',
              mapFile: 'dist/app.js.map',
              mapIsPresent: true,
              mapHasSourcesContent: true,
              mapSourcesCount: 3,
              mapParseError: null,
            };
          }
          return combinedCases.find((testCase) => testCase.ruleId === ruleId)?.expectedData;
        }),
      );
    });

    it('evaluates each pattern rule only for its own patternId across all pattern facts', () => {
      const patternCases = RULE_CASES.filter(
        (testCase) => testCase.appliesTo === factKind('FRONTEND_PATTERN'),
      );
      expect(patternCases).toHaveLength(5);
      const facts = patternCases.map((testCase) =>
        ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact),
      );
      const observations = patternCases.map((testCase) => observationFor(testCase));
      const output = run(facts, observations);
      expect(output.rulesMatched).toBe(5);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'frontend.pattern.postmessage-wildcard',
        'frontend.pattern.eval',
        'frontend.pattern.innerhtml',
        'frontend.pattern.target-blank',
        'frontend.pattern.token-storage',
      ]);
      for (const conclusion of output.conclusions) {
        expect(conclusion.references?.[0]).toBe(
          patternCases.find((testCase) => testCase.ruleId === conclusion.rule?.id)?.observationId,
        );
      }
    });
  });

  describe('selection behaviour', () => {
    const combinedFacts = (): { facts: RuleFact[]; observations: FindingDraft[] } => {
      const cases = RULE_CASES.filter(
        (testCase) => testCase.ruleId !== 'frontend.sourcemap.exposed',
      );
      return {
        facts: cases.map((testCase) =>
          ruleFact(testCase.appliesTo, testCase.observationId, testCase.fact),
        ),
        observations: cases.map((testCase) => observationFor(testCase)),
      };
    };

    it("returns no conclusions and evaluates nothing for selection 'none'", () => {
      const { facts, observations } = combinedFacts();
      const output = run(facts, observations, { selection: 'none' });
      expect(output).toEqual({
        conclusions: [],
        rulePacks: [],
        rulesEvaluated: 0,
        rulesMatched: 0,
      });
    });

    it("selects the whole pack for selection 'frontend'", () => {
      const { facts, observations } = combinedFacts();
      const output = run(facts, observations, { selection: 'frontend' });
      expect(output.rulesEvaluated).toBe(17);
      expect(output.rulesMatched).toBe(17);
      expect(output.rulePacks).toEqual([{ id: 'frontend', version: '1.0.0' }]);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual(
        EXPECTED_RULE_IDS,
      );
    });

    it('evaluates a single rule when selected by rule id', () => {
      const { facts, observations } = combinedFacts();
      const output = run(facts, observations, { selection: 'frontend.csp.weak-meta' });
      expect(output.rulesEvaluated).toBe(1);
      expect(output.rulesMatched).toBe(1);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'frontend_audit:rule:frontend.csp.weak-meta',
      ]);
    });

    it('evaluates an explicit list of rule ids in pack declaration order', () => {
      const { facts, observations } = combinedFacts();
      const output = run(facts, observations, {
        selection: ['frontend.csp.weak-meta', 'frontend.csp.missing-meta'],
      });
      expect(output.rulesEvaluated).toBe(2);
      expect(output.rulesMatched).toBe(2);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'frontend.csp.missing-meta',
        'frontend.csp.weak-meta',
      ]);
    });

    it('rejects an unknown pack or rule id with INVALID_ARGUMENT from the engine', () => {
      let caught: unknown;
      try {
        run([], [], { selection: 'frontend.unknown-rule' });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(WardError);
      expect((caught as WardError).code).toBe('INVALID_ARGUMENT');
    });
  });

  describe('multiple matches', () => {
    it('numbers repeated matches of the same rule and keeps per-fact references and data', () => {
      const firstObservation = locationObservation(
        'frontend_audit:obs:secret-cloud-key-1',
        'src/aws.js',
      );
      const secondObservation = locationObservation(
        'frontend_audit:obs:secret-cloud-key-2',
        'src/google.js',
      );
      const firstFact = ruleFact(
        FACT_KINDS.FRONTEND_SECRET,
        'frontend_audit:obs:secret-cloud-key-1',
        secretFact({
          patternId: 'aws-access-key',
          category: 'cloud-key',
          label: 'AWS access key id',
          file: 'src/aws.js',
          line: 2,
          column: 18,
          maskedValue: 'AKIA…Q7',
        }),
      );
      const secondFact = ruleFact(
        FACT_KINDS.FRONTEND_SECRET,
        'frontend_audit:obs:secret-cloud-key-2',
        secretFact({
          patternId: 'google-api-key',
          category: 'cloud-key',
          label: 'Google API key',
          file: 'src/google.js',
          line: 4,
          column: 21,
          maskedValue: 'AIza…K9',
        }),
      );
      const output = run([firstFact, secondFact], [firstObservation, secondObservation]);

      expect(output.rulesMatched).toBe(2);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'frontend_audit:rule:frontend.secret.cloud-key',
        'frontend_audit:rule:frontend.secret.cloud-key:2',
      ]);
      const [first, second] = output.conclusions;
      expect(first?.references).toEqual(['frontend_audit:obs:secret-cloud-key-1']);
      expect(second?.references).toEqual(['frontend_audit:obs:secret-cloud-key-2']);
      expect(first?.evidence).toEqual(firstObservation.evidence);
      expect(second?.evidence).toEqual(secondObservation.evidence);
      expect(first?.data).toEqual({
        file: 'src/aws.js',
        line: 2,
        column: 18,
        patternId: 'aws-access-key',
        category: 'cloud-key',
        label: 'AWS access key id',
        maskedValue: 'AKIA…Q7',
      });
      expect(second?.data).toEqual({
        file: 'src/google.js',
        line: 4,
        column: 21,
        patternId: 'google-api-key',
        category: 'cloud-key',
        label: 'Google API key',
        maskedValue: 'AIza…K9',
      });
    });
  });

  describe('secret safety', () => {
    const RAW_LOOKALIKES = [
      'ghp_1234567890abcdef1234567890abcdef1234',
      'AKIAIOSFODNN7EXAMPLE',
      'sk_live_51H8xExampleSecretKey',
      '-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC',
    ];

    it('does not elevate short values masked as <redacted> to generic-assignment conclusions', () => {
      const observation = locationObservation('frontend_audit:obs:secret-short', 'src/config.js');
      const fact = ruleFact(
        FACT_KINDS.FRONTEND_SECRET,
        'frontend_audit:obs:secret-short',
        secretFact({
          patternId: 'generic-assignment',
          category: 'generic',
          label: 'Generic secret assignment',
          file: 'src/config.js',
          line: 1,
          column: 7,
          maskedValue: '<redacted>',
          keyName: 'password',
        }),
      );
      const output = run([fact], [observation]);
      expect(output.conclusions).toEqual([]);
      expect(output.rulesEvaluated).toBe(frontendRulePack.rules.length);
      expect(output.rulesMatched).toBe(0);
    });

    it('keeps only masked values in conclusion data and serialized output', () => {
      const observation = locationObservation('frontend_audit:obs:secret-token', 'src/release.js');
      const fact = ruleFact(
        FACT_KINDS.FRONTEND_SECRET,
        'frontend_audit:obs:secret-token',
        secretFact({
          patternId: 'github-token',
          category: 'token',
          label: 'GitHub token',
          file: 'src/release.js',
          line: 8,
          column: 15,
          maskedValue: 'ghp_…9f',
        }),
      );
      const output = run([fact], [observation]);
      expect(output.conclusions).toHaveLength(1);
      const conclusion = output.conclusions[0]!;
      expect(conclusion.data.maskedValue).toBe('ghp_…9f');
      expect(Object.keys(conclusion.data).sort()).toEqual([
        'category',
        'column',
        'file',
        'label',
        'line',
        'maskedValue',
        'patternId',
      ]);
      const serialized = JSON.stringify(output);
      expect(serialized).toContain('ghp_…9f');
      for (const raw of RAW_LOOKALIKES) {
        expect(serialized).not.toContain(raw);
        expect(JSON.stringify(conclusion.evidence)).not.toContain(raw);
      }
    });

    it('never echoes unparsed extra payload fields into match data', () => {
      const observation = locationObservation('frontend_audit:obs:secret-extra', 'src/config.ts');
      const fact = ruleFact(FACT_KINDS.FRONTEND_SECRET, 'frontend_audit:obs:secret-extra', {
        ...secretFact({
          patternId: 'generic-assignment',
          category: 'generic',
          label: 'Generic secret assignment',
          file: 'src/config.ts',
          line: 4,
          column: 10,
          maskedValue: 'sup3…et',
          keyName: 'apiKey',
        }),
        rawSecret: RAW_LOOKALIKES[0],
        value: RAW_LOOKALIKES[1],
      });
      const output = run([fact], [observation]);
      expect(output.conclusions).toHaveLength(1);
      const conclusion = output.conclusions[0]!;
      expect(conclusion.data).toEqual({
        file: 'src/config.ts',
        line: 4,
        column: 10,
        patternId: 'generic-assignment',
        category: 'generic',
        label: 'Generic secret assignment',
        maskedValue: 'sup3…et',
        keyName: 'apiKey',
      });
      const serialized = JSON.stringify(conclusion);
      expect(serialized).not.toContain(RAW_LOOKALIKES[0]!);
      expect(serialized).not.toContain(RAW_LOOKALIKES[1]!);
    });
  });

  describe('rule-specific matching conditions', () => {
    it('matches only the secret rule whose category matches the fact', () => {
      const secretRules = frontendRulePack.rules.filter((rule) =>
        rule.id.startsWith('frontend.secret.'),
      );
      expect(secretRules.map((rule) => rule.id)).toEqual([
        'frontend.secret.private-key',
        'frontend.secret.cloud-key',
        'frontend.secret.token',
        'frontend.secret.generic-assignment',
      ]);
      const categories = ['private-key', 'cloud-key', 'token', 'generic'] as const;
      for (const [index, rule] of secretRules.entries()) {
        for (const category of categories) {
          const match = rule.evaluate(
            ruleFact(FACT_KINDS.FRONTEND_SECRET, 'obs:secret', { category, label: 'x' }),
            { timestamp: FIXED_TIME },
          );
          if (category === categories[index]) {
            expect(match).not.toBeNull();
          } else {
            expect(match).toBeNull();
          }
        }
      }
    });

    it('returns null for secret rules when the category is missing, null or unknown', () => {
      const secretRules = frontendRulePack.rules.filter((rule) =>
        rule.id.startsWith('frontend.secret.'),
      );
      for (const rule of secretRules) {
        for (const data of [{}, { category: null }, { category: 'other' }, { category: 42 }]) {
          expect(
            rule.evaluate(ruleFact(FACT_KINDS.FRONTEND_SECRET, 'obs:secret', data), {
              timestamp: FIXED_TIME,
            }),
          ).toBeNull();
        }
      }
    });

    it('flags a map with sourcesContent under both source-map rules in order', () => {
      const observation = locationObservation(
        'frontend_audit:obs:sourcemap-both',
        'dist/app.js.map',
      );
      const fact = ruleFact(
        FACT_KINDS.FRONTEND_SOURCE_MAP,
        'frontend_audit:obs:sourcemap-both',
        sourceMapFact(),
      );
      const output = run([fact], [observation]);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'frontend.sourcemap.exposed',
        'frontend.sourcemap.sources-content',
      ]);
      expect(output.conclusions.map((conclusion) => conclusion.id)).toEqual([
        'frontend_audit:rule:frontend.sourcemap.exposed',
        'frontend_audit:rule:frontend.sourcemap.sources-content',
      ]);
      for (const conclusion of output.conclusions) {
        expect(conclusion.references).toEqual(['frontend_audit:obs:sourcemap-both']);
        expect(conclusion.data).toMatchObject({
          file: 'dist/app.js',
          mappingUrl: 'app.js.map',
          mapFile: 'dist/app.js.map',
          mapIsPresent: true,
          mapHasSourcesContent: true,
        });
      }
    });

    it('flags only the exposed-sourcemap rule for a map without sourcesContent', () => {
      const observation = locationObservation(
        'frontend_audit:obs:sourcemap-plain',
        'dist/app.js.map',
      );
      const fact = ruleFact(
        FACT_KINDS.FRONTEND_SOURCE_MAP,
        'frontend_audit:obs:sourcemap-plain',
        sourceMapFact({ mapHasSourcesContent: false, mapSourcesCount: 1 }),
      );
      const output = run([fact], [observation]);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'frontend.sourcemap.exposed',
      ]);
      expect(output.conclusions[0]?.data).toEqual({
        file: 'dist/app.js',
        line: 1,
        column: 120,
        mappingUrl: 'app.js.map',
        mapFile: 'dist/app.js.map',
        mapIsPresent: true,
        mapHasSourcesContent: false,
        mapSourcesCount: 1,
        mapParseError: null,
      });
    });

    it('matches postMessage, source map and pattern rules only on strict booleans and flags', () => {
      const mapRule = findRule('frontend.sourcemap.exposed');
      for (const mapIsPresent of [undefined, null, false, 'true', 1]) {
        expect(
          mapRule.evaluate(ruleFact(FACT_KINDS.FRONTEND_SOURCE_MAP, 'obs:map', { mapIsPresent }), {
            timestamp: FIXED_TIME,
          }),
        ).toBeNull();
      }
      const sourcesContentRule = findRule('frontend.sourcemap.sources-content');
      expect(
        sourcesContentRule.evaluate(
          ruleFact(FACT_KINDS.FRONTEND_SOURCE_MAP, 'obs:map', {
            mapIsPresent: true,
            mapHasSourcesContent: 'yes',
          }),
          { timestamp: FIXED_TIME },
        ),
      ).toBeNull();
      expect(
        sourcesContentRule.evaluate(
          ruleFact(FACT_KINDS.FRONTEND_SOURCE_MAP, 'obs:map', {
            mapIsPresent: true,
            mapHasSourcesContent: true,
          }),
          { timestamp: FIXED_TIME },
        ),
      ).not.toBeNull();
    });

    it('matches the dependency rule only for unpinned or remote version ranges', () => {
      const rule = findRule('frontend.dependency.unpinned');
      const unpinned = [
        '*',
        ' latest ',
        'x',
        '>=0',
        '>=0.0.0',
        '>=0.0.0 ',
        'http://example.com/pkg.tgz',
        'https://example.com/pkg.tgz',
        'git+https://github.com/org/repo.git',
        'github:org/repo',
        'HTTPS://example.com/pkg.tgz',
      ];
      for (const versionRange of unpinned) {
        const match = rule.evaluate(
          ruleFact(FACT_KINDS.FRONTEND_DEPENDENCY, 'obs:dep', dependencyFact({ versionRange })),
          { timestamp: FIXED_TIME },
        );
        expect(match).not.toBeNull();
        expect(match?.data).toEqual({
          file: 'package.json',
          line: 14,
          column: 5,
          name: 'lodash',
          versionRange,
          scope: 'dependencies',
        });
      }
      const pinned = [
        '^4.17.21',
        '~4.17.21',
        '4.17.21',
        '>=1.0.0',
        '>=0.1',
        'workspace:*',
        'file:../local-pkg',
        'npm:other-pkg@1.0.0',
        '',
        '   ',
        'x.x',
      ];
      for (const versionRange of pinned) {
        expect(
          rule.evaluate(
            ruleFact(FACT_KINDS.FRONTEND_DEPENDENCY, 'obs:dep', dependencyFact({ versionRange })),
            { timestamp: FIXED_TIME },
          ),
        ).toBeNull();
      }
      for (const data of [{}, { versionRange: null }, { versionRange: 42 }]) {
        expect(
          rule.evaluate(ruleFact(FACT_KINDS.FRONTEND_DEPENDENCY, 'obs:dep', data), {
            timestamp: FIXED_TIME,
          }),
        ).toBeNull();
      }
    });

    it('keeps the dependency scope and package details in the match data', () => {
      const rule = findRule('frontend.dependency.unpinned');
      const match = rule.evaluate(
        ruleFact(
          FACT_KINDS.FRONTEND_DEPENDENCY,
          'obs:dep',
          dependencyFact({
            name: 'demo-ui-kit',
            versionRange: 'github:org/demo-ui-kit',
            scope: 'devDependencies',
            line: 27,
            column: 5,
          }),
        ),
        { timestamp: FIXED_TIME },
      );
      expect(match?.data).toEqual({
        file: 'package.json',
        line: 27,
        column: 5,
        name: 'demo-ui-kit',
        versionRange: 'github:org/demo-ui-kit',
        scope: 'devDependencies',
      });
    });

    it('matches each pattern rule only on its own patternId', () => {
      const cases: Array<[string, string]> = [
        ['frontend.pattern.postmessage-wildcard', 'postmessage-wildcard'],
        ['frontend.pattern.eval', 'eval'],
        ['frontend.pattern.innerhtml', 'innerhtml'],
        ['frontend.pattern.target-blank', 'target-blank'],
        ['frontend.pattern.token-storage', 'token-storage'],
      ];
      const patternIds = cases.map(([, patternId]) => patternId);
      for (const [ruleId, expectedPatternId] of cases) {
        const rule = findRule(ruleId);
        for (const patternId of patternIds) {
          const match = rule.evaluate(
            ruleFact(FACT_KINDS.FRONTEND_PATTERN, 'obs:pattern', {
              patternId,
              file: 'src/app.js',
              line: 1,
              column: 1,
              snippet: 'x',
            }),
            { timestamp: FIXED_TIME },
          );
          if (patternId === expectedPatternId) {
            expect(match).not.toBeNull();
            expect(match?.data).toEqual({
              patternId,
              file: 'src/app.js',
              line: 1,
              column: 1,
              snippet: 'x',
            });
          } else {
            expect(match).toBeNull();
          }
        }
        for (const data of [{}, { patternId: null }, { patternId: 'unknown-pattern' }]) {
          expect(
            rule.evaluate(ruleFact(FACT_KINDS.FRONTEND_PATTERN, 'obs:pattern', data), {
              timestamp: FIXED_TIME,
            }),
          ).toBeNull();
        }
      }
    });

    it('flags weak CSP meta tags for unsafe-inline or wildcard sources only', () => {
      const weakRule = findRule('frontend.csp.weak-meta');
      const missingRule = findRule('frontend.csp.missing-meta');
      const weakVariants: Array<Partial<HtmlCspMetaFactData>> = [
        { hasUnsafeInline: true, hasWildcard: false },
        { hasUnsafeInline: false, hasWildcard: true },
        { hasUnsafeInline: true, hasWildcard: true },
      ];
      for (const variant of weakVariants) {
        const data = cspFact({ ...variant, content: "default-src 'self' *" });
        const weakMatch = weakRule.evaluate(
          ruleFact(FACT_KINDS.FRONTEND_HTML_CSP, 'obs:csp', data),
          { timestamp: FIXED_TIME },
        );
        expect(weakMatch).not.toBeNull();
        expect(weakMatch?.data).toEqual({
          file: 'index.html',
          line: 6,
          column: 3,
          hasMetaCsp: true,
          content: "default-src 'self' *",
          hasUnsafeInline: variant.hasUnsafeInline,
          hasWildcard: variant.hasWildcard,
        });
        expect(
          missingRule.evaluate(ruleFact(FACT_KINDS.FRONTEND_HTML_CSP, 'obs:csp', data), {
            timestamp: FIXED_TIME,
          }),
        ).toBeNull();
      }
      // No meta tag: only the missing-meta rule matches, even if weakness flags are set.
      const noMeta = cspFact({
        hasMetaCsp: false,
        content: null,
        hasUnsafeInline: true,
        hasWildcard: true,
      });
      expect(
        weakRule.evaluate(ruleFact(FACT_KINDS.FRONTEND_HTML_CSP, 'obs:csp', noMeta), {
          timestamp: FIXED_TIME,
        }),
      ).toBeNull();
      expect(
        missingRule.evaluate(ruleFact(FACT_KINDS.FRONTEND_HTML_CSP, 'obs:csp', noMeta), {
          timestamp: FIXED_TIME,
        }),
      ).not.toBeNull();
      // Strict policy: neither rule matches.
      const strict = cspFact();
      expect(
        weakRule.evaluate(ruleFact(FACT_KINDS.FRONTEND_HTML_CSP, 'obs:csp', strict), {
          timestamp: FIXED_TIME,
        }),
      ).toBeNull();
      expect(
        missingRule.evaluate(ruleFact(FACT_KINDS.FRONTEND_HTML_CSP, 'obs:csp', strict), {
          timestamp: FIXED_TIME,
        }),
      ).toBeNull();
      // Missing or non-boolean hasMetaCsp: neither rule matches.
      for (const hasMetaCsp of [undefined, null, 'true', 1]) {
        const data = { ...cspFact(), hasMetaCsp };
        expect(
          weakRule.evaluate(ruleFact(FACT_KINDS.FRONTEND_HTML_CSP, 'obs:csp', data), {
            timestamp: FIXED_TIME,
          }),
        ).toBeNull();
        expect(
          missingRule.evaluate(ruleFact(FACT_KINDS.FRONTEND_HTML_CSP, 'obs:csp', data), {
            timestamp: FIXED_TIME,
          }),
        ).toBeNull();
      }
    });

    it('matches env, debug and SRI rules for any fact of their kind, including empty data', () => {
      const alwaysRules = new Set([
        'frontend.env.committed',
        'frontend.debug.config',
        'frontend.sri.missing',
      ]);
      for (const rule of frontendRulePack.rules) {
        const match = rule.evaluate(
          { kind: rule.appliesTo, observationId: 'obs:empty', data: {} },
          { timestamp: FIXED_TIME },
        );
        if (alwaysRules.has(rule.id)) {
          expect(match).not.toBeNull();
        } else {
          expect(match).toBeNull();
        }
      }
    });

    it('keeps the SRI tag and url in the match data', () => {
      const rule = findRule('frontend.sri.missing');
      const match = rule.evaluate(
        ruleFact(
          FACT_KINDS.FRONTEND_SRI,
          'obs:sri',
          sriFact({
            tag: 'link',
            url: '//cdn.example.com/theme.css',
            line: 11,
            column: 3,
          }),
        ),
        { timestamp: FIXED_TIME },
      );
      expect(match?.data).toEqual({
        file: 'index.html',
        line: 11,
        column: 3,
        tag: 'link',
        url: '//cdn.example.com/theme.css',
      });
    });

    it('keeps env file key names and key count in the match data without values', () => {
      const rule = findRule('frontend.env.committed');
      const match = rule.evaluate(
        ruleFact(
          FACT_KINDS.FRONTEND_ENV_FILE,
          'obs:env',
          envFact({
            file: 'config/.env.staging',
            keyNames: ['API_KEY', 'DB_URL'],
            keyCount: 2,
          }),
        ),
        { timestamp: FIXED_TIME },
      );
      expect(match?.data).toEqual({
        file: 'config/.env.staging',
        keyNames: ['API_KEY', 'DB_URL'],
        keyCount: 2,
      });
    });

    it('keeps the debug indicator and snippet in the match data', () => {
      const rule = findRule('frontend.debug.config');
      const match = rule.evaluate(
        ruleFact(
          FACT_KINDS.FRONTEND_DEBUG_CONFIG,
          'obs:debug',
          debugFact({
            indicator: 'debug-true',
            snippet: 'export const config = { debug: true };',
            file: 'vite.config.ts',
            line: 12,
            column: 22,
          }),
        ),
        { timestamp: FIXED_TIME },
      );
      expect(match?.data).toEqual({
        file: 'vite.config.ts',
        line: 12,
        column: 22,
        indicator: 'debug-true',
        snippet: 'export const config = { debug: true };',
      });
    });
  });

  describe('defensive handling of malformed fact payloads', () => {
    const NULL_FILLED: JsonObject = {
      patternId: null,
      category: null,
      label: null,
      file: null,
      line: null,
      column: null,
      maskedValue: null,
      keyName: null,
      mappingUrl: null,
      mapFile: null,
      mapIsPresent: null,
      mapHasSourcesContent: null,
      mapSourcesCount: null,
      mapParseError: null,
      keyNames: null,
      keyCount: null,
      indicator: null,
      snippet: null,
      name: null,
      versionRange: null,
      scope: null,
      tag: null,
      url: null,
      hasMetaCsp: null,
      content: null,
      hasUnsafeInline: null,
      hasWildcard: null,
    };

    const MISTYPED: JsonObject = {
      patternId: 7,
      category: [],
      label: {},
      file: 12,
      line: 'three',
      column: null,
      maskedValue: true,
      keyName: ['x'],
      mappingUrl: 5,
      mapFile: [],
      mapIsPresent: 'yes',
      mapHasSourcesContent: 1,
      mapSourcesCount: 'many',
      mapParseError: {},
      keyNames: 'API_KEY',
      keyCount: 'one',
      indicator: 1,
      snippet: null,
      name: 42,
      versionRange: 99,
      scope: [],
      tag: 8,
      url: null,
      hasMetaCsp: 'false',
      content: 4,
      hasUnsafeInline: 'yes',
      hasWildcard: 0,
    };

    it('never throws for empty, null-filled or mistyped fact payloads', () => {
      for (const rule of frontendRulePack.rules) {
        for (const data of [{}, NULL_FILLED, MISTYPED]) {
          expect(() =>
            rule.evaluate(
              { kind: rule.appliesTo, observationId: 'obs:bad', data },
              { timestamp: FIXED_TIME },
            ),
          ).not.toThrow();
        }
      }
    });

    it('treats mistyped fields as absent and keeps only always-match rules firing', () => {
      const observation = locationObservation('frontend_audit:obs:mistyped', 'src/mixed.js');
      const facts: RuleFact[] = [];
      for (const kind of [
        FACT_KINDS.FRONTEND_SECRET,
        FACT_KINDS.FRONTEND_SOURCE_MAP,
        FACT_KINDS.FRONTEND_ENV_FILE,
        FACT_KINDS.FRONTEND_DEBUG_CONFIG,
        FACT_KINDS.FRONTEND_DEPENDENCY,
        FACT_KINDS.FRONTEND_PATTERN,
        FACT_KINDS.FRONTEND_SRI,
        FACT_KINDS.FRONTEND_HTML_CSP,
      ]) {
        facts.push({ kind, observationId: 'frontend_audit:obs:mistyped', data: toJson(MISTYPED) });
      }
      const output = run(facts, [observation]);
      expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
        'frontend.env.committed',
        'frontend.debug.config',
        'frontend.sri.missing',
      ]);
      expect(output.conclusions[0]?.data).toEqual({
        file: null,
        keyNames: [],
        keyCount: null,
      });
      expect(output.conclusions[1]?.data).toEqual({
        file: null,
        line: null,
        column: null,
        indicator: null,
        snippet: null,
      });
      expect(output.conclusions[2]?.data).toEqual({
        file: null,
        line: null,
        column: null,
        tag: null,
        url: null,
      });
    });

    it('does not throw for facts of unrelated kinds passed alongside frontend facts', () => {
      const observation = locationObservation('frontend_audit:obs:unrelated', 'src/app.js');
      const facts: RuleFact[] = [
        {
          kind: FACT_KINDS.HTTP_RESPONSE,
          observationId: 'frontend_audit:obs:unrelated',
          data: { status: 200 },
        },
        {
          kind: FACT_KINDS.ELECTRON_SECRET,
          observationId: 'frontend_audit:obs:unrelated',
          data: { patternId: 'aws-access-key', category: 'cloud-key' },
        },
        ruleFact(FACT_KINDS.FRONTEND_SECRET, 'frontend_audit:obs:unrelated', { category: 'token' }),
      ];
      const output = run(facts, [observation]);
      expect(output.rulesMatched).toBe(1);
      expect(output.conclusions[0]?.rule?.id).toBe('frontend.secret.token');
      expect(output.conclusions[0]?.data).toMatchObject({ category: 'token', maskedValue: null });
    });
  });
});

function factKind(key: keyof typeof FACT_KINDS): FactKind {
  return FACT_KINDS[key];
}
