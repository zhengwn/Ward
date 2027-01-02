import { chmodSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { collectFrontendArtifacts } from '../src/adapters/frontend/collect.js';
import {
  frontendAdapter,
  frontendAuditTool,
  frontendSecretScanTool,
} from '../src/adapters/frontend/index.js';
import { genericStringsAdapter } from '../src/adapters/generic-strings/index.js';
import { checkSchemaCompiles } from '../src/core/args.js';
import { WardError } from '../src/core/errors.js';
import { deserializeResult, serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, RunRequest, ToolRunResult } from '../src/core/types.js';
import { WARD_VERSION } from '../src/core/version.js';
import { FACT_KINDS } from '../src/rules/facts.js';
import type {
  FrontendDebugConfigFactData,
  FrontendDependencyFactData,
  FrontendEnvFileFactData,
  FrontendPatternFactData,
  FrontendSecretFactData,
  FrontendSourceMapFactData,
  FrontendSriFactData,
  HtmlCspMetaFactData,
} from '../src/rules/facts.js';
import type { RuleFact } from '../src/rules/types.js';
import {
  ALL_RAW_SECRETS,
  RAW_SECRETS,
  cleanupTempDirs,
  cleanFrontendFiles,
  createSymlink,
  createTempDir,
  vulnerableFrontendFiles,
  writeFixtureTree,
} from './frontend-fixtures.js';

const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const ARROW = ' → ';

const registry = createRegistry({ adapters: [genericStringsAdapter, frontendAdapter] });

function runWith(request: RunRequest): Promise<ToolRunResult> {
  return runTool(request, { registry, now: () => FIXED_NOW, version: WARD_VERSION });
}

function runAudit(target: string, args: JsonObject = { rules: 'none' }): Promise<ToolRunResult> {
  return runWith({ target, tool: 'frontend_audit', kind: 'web-frontend', args });
}

function runSecretScan(
  target: string,
  kind = 'web-frontend',
  args: JsonObject = { rules: 'none' },
): Promise<ToolRunResult> {
  return runWith({ target, tool: 'frontend_secret_scan', kind, args });
}

function runBundle(target: string, args: JsonObject = { rules: 'none' }): Promise<ToolRunResult> {
  return runWith({ target, tool: 'frontend_audit', kind: 'javascript-bundle', args });
}

async function expectWardError(promise: Promise<unknown>, code: string): Promise<WardError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(WardError);
    const wardError = error as WardError;
    expect(wardError.code).toBe(code);
    expect(wardError.hint).toBeTruthy();
    return wardError;
  }
  throw new Error('Expected a WardError with code ' + code);
}

function expectNoRawSecrets(result: ToolRunResult, rawSecrets: readonly string[]): void {
  const serialized = serializeResult(result);
  for (const secret of rawSecrets) {
    expect(serialized).not.toContain(secret);
  }
}

function dataOf(result: ToolRunResult): JsonObject {
  expect(result.data).toBeDefined();
  return result.data as JsonObject;
}

function observationData<T>(result: ToolRunResult, id: string): T {
  const finding = result.findings.find((entry) => entry.id === id);
  expect(finding, 'missing finding ' + id).toBeDefined();
  expect(finding?.findingType).toBe('observation');
  return finding?.data as T;
}

function factsByKind(facts: readonly RuleFact[], kind: string): RuleFact[] {
  return facts.filter((fact) => fact.kind === kind);
}

afterEach(() => {
  cleanupTempDirs();
});

describe('frontend adapter catalog and metadata', () => {
  it('declares target kinds, tools, schemas and safe detection', async () => {
    expect(frontendAdapter.id).toBe('frontend');
    expect(frontendAdapter.name).toBe('Web frontend audit');
    expect(frontendAdapter.externalTools).toEqual([]);
    expect(frontendAdapter.detect).toBeDefined();
    const detectScore = await frontendAdapter.detect?.({
      path: '/tmp/app.js',
      raw: '/tmp/app.js',
    });
    expect(detectScore).toBe(0);
    expect(
      frontendAdapter.targetKinds.map((kind) => ({ id: kind.id, source: kind.source })),
    ).toEqual([
      { id: 'web-frontend', source: 'directory' },
      { id: 'javascript-bundle', source: 'file' },
    ]);
    expect(frontendAdapter.tools.map((tool) => tool.name).sort()).toEqual([
      'frontend_audit',
      'frontend_secret_scan',
    ]);

    for (const tool of [frontendAuditTool, frontendSecretScanTool]) {
      expect(tool.readOnly).toBe(true);
      expect(tool.description.length).toBeGreaterThan(20);
      expect(tool.returns.length).toBeGreaterThan(20);
      expect(tool.limitations.length).toBeGreaterThan(0);
      expect(tool.limitations.every((line) => line.trim().length > 0)).toBe(true);
      expect(checkSchemaCompiles(tool.inputSchema)).toBeNull();
      const schema = tool.inputSchema as {
        type?: unknown;
        additionalProperties?: unknown;
        required?: unknown;
        properties?: Record<
          string,
          {
            description?: unknown;
            default?: unknown;
            minimum?: unknown;
            maximum?: unknown;
            oneOf?: unknown;
          }
        >;
      };
      expect(schema.type).toBe('object');
      expect(schema.additionalProperties).toBe(false);
      expect(schema.required).toBeUndefined();
      const properties = schema.properties ?? {};
      expect(Object.keys(properties).sort()).toEqual([
        'maxFileSizeBytes',
        'maxFiles',
        'maxTotalBytes',
        'rules',
      ]);
      expect(properties['target']).toBeUndefined();
      expect(properties['kind']).toBeUndefined();
      for (const property of Object.values(properties)) {
        expect(typeof property.description).toBe('string');
        expect((property.description as string).length).toBeGreaterThan(0);
      }
      expect(properties['maxFiles']?.default).toBe(1000);
      expect(properties['maxFiles']?.minimum).toBe(1);
      expect(properties['maxFiles']?.maximum).toBe(5000);
      expect(properties['maxFileSizeBytes']?.default).toBe(2097152);
      expect(properties['maxFileSizeBytes']?.minimum).toBe(1024);
      expect(properties['maxFileSizeBytes']?.maximum).toBe(16777216);
      expect(properties['maxTotalBytes']?.default).toBe(16777216);
      expect(properties['maxTotalBytes']?.minimum).toBe(1024);
      expect(properties['maxTotalBytes']?.maximum).toBe(67108864);
      expect(properties['rules']?.oneOf).toEqual([
        { type: 'string', minLength: 1 },
        {
          type: 'array',
          minItems: 1,
          maxItems: 50,
          items: { type: 'string', minLength: 1 },
        },
      ]);
    }

    for (const marker of [
      'frontend_audit:obs:secret-<n>',
      'frontend_audit:obs:sourcemap-<n>',
      'frontend_audit:obs:env-<n>',
      'frontend_audit:obs:debug-<n>',
      'frontend_audit:obs:dependencies',
      'frontend_audit:obs:pattern-<n>',
      'frontend_audit:obs:sri-<n>',
      'frontend_audit:obs:csp-<n>',
      'observations: { secrets, sourceMaps, envFiles, debugConfigs, dependencies, patterns, sri, csp }',
    ]) {
      expect(frontendAuditTool.returns).toContain(marker);
    }
    expect(frontendSecretScanTool.returns).toContain('frontend_secret_scan:obs:secret-<n>');
    expect(frontendSecretScanTool.returns).toContain('secretsFound');

    expect(
      registry
        .listTools('frontend')
        .map((record) => record.tool.name)
        .sort(),
    ).toEqual(['frontend_audit', 'frontend_secret_scan']);
    expect(registry.getTargetKind('web-frontend')?.kind.source).toBe('directory');
    expect(registry.getTargetKind('javascript-bundle')?.kind.source).toBe('file');

    // detect() returning 0 must not hijack default .js detection.
    const root = createTempDir();
    writeFixtureTree(root, { 'bundle.js': 'const x = 1;\n' });
    const bundlePath = path.join(root, 'bundle.js');
    const resolved = await registry.resolveForPath({ path: bundlePath, raw: bundlePath });
    expect(resolved.adapter.id).toBe('generic-strings');
    expect(resolved.kind.id).toBe('generic-file');
  });
});

describe('frontend_audit vulnerable fixture', () => {
  it('reports every frontend fact category with deterministic ids, evidence and counts', async () => {
    const root = createTempDir();
    writeFixtureTree(root, vulnerableFrontendFiles());
    const result = await runAudit(root);
    validateToolRunResult(result);
    expectNoRawSecrets(result, ALL_RAW_SECRETS);

    const data = dataOf(result);
    expect(data['targetKind']).toBe('web-frontend');
    expect(data['filesScanned']).toBe(12);
    expect(data['filesSkipped']).toBe(0);
    expect(data['bytesRead']).toBeGreaterThan(0);
    expect(data['truncated']).toBe(false);
    expect(data['observations']).toEqual({
      secrets: 12,
      sourceMaps: 2,
      envFiles: 1,
      debugConfigs: 4,
      dependencies: 7,
      patterns: 6,
      sri: 3,
      csp: 2,
    });
    expect(data['rulePacks']).toEqual([]);
    expect(data['rulesEvaluated']).toBe(0);
    expect(data['rulesMatched']).toBe(0);
    expect(result.summary).toContain('Scanned 12 file(s) from web-frontend');
    expect(result.limitations).toEqual(frontendAuditTool.limitations);

    // 12 secrets + 2 source maps + 1 env + 4 debug + 1 deps + 6 patterns + 3 sri + 2 csp
    expect(result.findings.length).toBe(31);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    const ids = result.findings.map((finding) => finding.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (let n = 1; n <= 12; n += 1) {
      expect(ids).toContain('frontend_audit:obs:secret-' + n);
    }
    for (const expectedId of [
      'frontend_audit:obs:sourcemap-1',
      'frontend_audit:obs:sourcemap-2',
      'frontend_audit:obs:env-1',
      'frontend_audit:obs:debug-4',
      'frontend_audit:obs:dependencies',
      'frontend_audit:obs:pattern-6',
      'frontend_audit:obs:sri-3',
      'frontend_audit:obs:csp-2',
    ]) {
      expect(ids).toContain(expectedId);
    }

    const kindCounts = new Map<string, number>();
    for (const finding of result.findings) {
      kindCounts.set(finding.kind, (kindCounts.get(finding.kind) ?? 0) + 1);
      expect(finding.evidence.length).toBeGreaterThan(0);
      expect(finding.limitations.length).toBeGreaterThan(0);
      expect(finding.meta.adapter).toBe('frontend');
      expect(finding.meta.tool).toBe('frontend_audit');
      for (const evidence of finding.evidence) {
        if (evidence.snippet !== undefined) {
          expect(evidence.snippet.length).toBeLessThanOrEqual(200);
        }
        if (evidence.kind === 'location') {
          expect(evidence.location?.line).toBeGreaterThanOrEqual(1);
          expect(evidence.location?.column).toBeGreaterThanOrEqual(1);
        }
      }
    }
    expect(kindCounts.get('frontend.secret')).toBe(12);
    expect(kindCounts.get('frontend.source-map')).toBe(2);
    expect(kindCounts.get('frontend.env-file')).toBe(1);
    expect(kindCounts.get('frontend.debug-config')).toBe(4);
    expect(kindCounts.get('frontend.dependency')).toBe(1);
    expect(kindCounts.get('frontend.pattern')).toBe(6);
    expect(kindCounts.get('frontend.sri')).toBe(3);
    expect(kindCounts.get('frontend.html-csp')).toBe(2);

    // Secrets: all curated patterns, masked values, map sourcesContent label.
    const secretFindings = result.findings.filter((finding) => finding.kind === 'frontend.secret');
    const secretData = secretFindings.map((finding) => finding.data as FrontendSecretFactData);
    expect(secretData.map((entry) => entry.patternId).sort()).toEqual(
      [
        'aws-access-key',
        'generic-assignment',
        'generic-assignment',
        'generic-assignment',
        'generic-assignment',
        'generic-assignment',
        'github-token',
        'google-api-key',
        'jwt',
        'private-key',
        'slack-token',
        'stripe-live-key',
      ].sort(),
    );
    expect(new Set(secretData.map((entry) => entry.category))).toEqual(
      new Set(['private-key', 'cloud-key', 'token', 'generic']),
    );
    const awsSecret = secretFindings.find(
      (finding) => (finding.data as FrontendSecretFactData).patternId === 'aws-access-key',
    );
    expect(awsSecret).toBeDefined();
    const awsData = awsSecret?.data as FrontendSecretFactData;
    expect(awsData.file).toBe('src/secrets.js');
    expect(awsData.line).toBe(2);
    expect(awsData.column).toBe(17);
    expect(awsData.maskedValue).toBe('AKIA…45');
    expect(awsData.maskedValue).not.toContain(RAW_SECRETS.aws);
    expect(awsSecret?.evidence[0]?.kind).toBe('location');
    expect(awsSecret?.evidence[0]?.source).toBe('src/secrets.js');
    expect(awsSecret?.evidence[0]?.location).toEqual({ line: 2, column: 17 });
    expect(awsSecret?.evidence[0]?.snippet).not.toContain(RAW_SECRETS.aws);
    const genericSecrets = secretFindings.filter(
      (finding) => (finding.data as FrontendSecretFactData).patternId === 'generic-assignment',
    );
    const apiKeySecret = genericSecrets.find(
      (finding) => (finding.data as FrontendSecretFactData).keyName === 'apiKey',
    );
    expect(apiKeySecret).toBeDefined();
    expect((apiKeySecret?.data as FrontendSecretFactData).file).toBe('src/secrets.js');
    const mapSecret = genericSecrets.find(
      (finding) => (finding.data as FrontendSecretFactData).keyName === 'password',
    );
    expect(mapSecret).toBeDefined();
    const mapSecretData = mapSecret?.data as FrontendSecretFactData;
    expect(mapSecretData.file).toBe('dist/app.js.map' + ARROW + 'src/config.ts');
    expect(mapSecretData.line).toBe(1);
    expect(mapSecretData.column).toBe(14);
    expect(mapSecretData.maskedValue).toBe('mapS…21');
    expect(mapSecret?.evidence[0]?.source).toBe('dist/app.js.map' + ARROW + 'src/config.ts');
    expect(mapSecret?.evidence[0]?.snippet).not.toContain(RAW_SECRETS.mapSource);
    const privateKeySecret = secretFindings.find(
      (finding) => (finding.data as FrontendSecretFactData).patternId === 'private-key',
    );
    const privateKeyData = privateKeySecret?.data as FrontendSecretFactData;
    expect(privateKeyData.maskedValue).toBe('-----BEGIN RSA PRIVATE KEY----- <redacted>');
    expect(privateKeySecret?.evidence[0]?.snippet).not.toContain(RAW_SECRETS.privateKeyBody);

    // Source maps: directive referencing an existing map plus a bare .map in tree.
    const directiveMap = observationData<FrontendSourceMapFactData>(
      result,
      'frontend_audit:obs:sourcemap-1',
    );
    expect(directiveMap).toEqual({
      file: 'dist/app.js',
      line: 2,
      column: 1,
      mappingUrl: 'app.js.map',
      mapFile: 'dist/app.js.map',
      mapIsPresent: true,
      mapHasSourcesContent: true,
      mapSourcesCount: 2,
      mapParseError: null,
    });
    const directiveFinding = result.findings.find(
      (finding) => finding.id === 'frontend_audit:obs:sourcemap-1',
    );
    expect(directiveFinding?.evidence[0]?.kind).toBe('location');
    expect(directiveFinding?.evidence[0]?.source).toBe('dist/app.js');
    expect(directiveFinding?.evidence[0]?.snippet).toContain('sourceMappingURL=app.js.map');
    const bareMap = observationData<FrontendSourceMapFactData>(
      result,
      'frontend_audit:obs:sourcemap-2',
    );
    expect(bareMap).toEqual({
      file: 'public/orphan.js.map',
      line: 1,
      column: 1,
      mappingUrl: null,
      mapFile: 'public/orphan.js.map',
      mapIsPresent: true,
      mapHasSourcesContent: true,
      mapSourcesCount: 1,
      mapParseError: null,
    });
    const bareFinding = result.findings.find(
      (finding) => finding.id === 'frontend_audit:obs:sourcemap-2',
    );
    expect(bareFinding?.evidence[0]?.snippet).toBeUndefined();
    expect(JSON.stringify(bareMap)).not.toContain('orphan.ts');

    // Env: key names only; .env.example skipped.
    const envObservation = observationData<FrontendEnvFileFactData>(
      result,
      'frontend_audit:obs:env-1',
    );
    expect(envObservation).toEqual({
      file: '.env',
      keyNames: ['API_KEY', 'DB_PASSWORD', 'EMPTY_LINE', 'JWT_SECRET'],
      keyCount: 4,
    });
    const envFinding = result.findings.find((finding) => finding.id === 'frontend_audit:obs:env-1');
    expect(envFinding?.evidence[0]?.snippet).toBe(
      'keys: API_KEY, DB_PASSWORD, EMPTY_LINE, JWT_SECRET',
    );
    expect(envFinding?.evidence[0]?.snippet).not.toContain(RAW_SECRETS.envPassword);
    expect(
      result.findings.some(
        (finding) =>
          finding.kind === 'frontend.env-file' &&
          (finding.data as FrontendEnvFileFactData).file === '.env.example',
      ),
    ).toBe(false);

    // Debug indicators in fixed order and line/column positions.
    const debugData = result.findings
      .filter((finding) => finding.kind === 'frontend.debug-config')
      .map((finding) => finding.data as FrontendDebugConfigFactData);
    expect(debugData.map((entry) => entry.indicator)).toEqual([
      'node-env-development',
      'debug-true',
      'dev-flag-true',
      'mode-development',
    ]);
    expect(debugData.map((entry) => entry.line)).toEqual([1, 3, 4, 5]);
    expect(debugData.every((entry) => entry.file === 'src/debug.js')).toBe(true);
    expect(debugData.every((entry) => entry.snippet.length <= 200)).toBe(true);

    // Dependencies: consolidated observation with json evidence for every entry.
    const dependencyFinding = result.findings.find(
      (finding) => finding.id === 'frontend_audit:obs:dependencies',
    );
    expect(dependencyFinding).toBeDefined();
    const dependencyCollection = dependencyFinding?.data as {
      files: string[];
      dependencyCount: number;
      dependencies: FrontendDependencyFactData[];
    };
    expect(dependencyCollection.files).toEqual(['package.json']);
    expect(dependencyCollection.dependencyCount).toBe(7);
    expect(dependencyCollection.dependencies.map((entry) => entry.name)).toEqual([
      'left-pad',
      'react',
      'remote-lib',
      'eslint',
      'vite',
      'react-dom',
      'fsevents',
    ]);
    expect(
      dependencyCollection.dependencies.map((entry) => [
        entry.name,
        entry.scope,
        entry.versionRange,
      ]),
    ).toEqual([
      ['left-pad', 'dependencies', '*'],
      ['react', 'dependencies', '18.2.0'],
      ['remote-lib', 'dependencies', 'https://example.invalid/remote-lib.tgz'],
      ['eslint', 'devDependencies', '^9.0.0'],
      ['vite', 'devDependencies', 'latest'],
      ['react-dom', 'peerDependencies', '>=18'],
      ['fsevents', 'optionalDependencies', '2.3.3'],
    ]);
    expect(dependencyCollection.dependencies.every((entry) => entry.file === 'package.json')).toBe(
      true,
    );
    expect(
      dependencyCollection.dependencies.every((entry) => entry.line >= 1 && entry.column >= 1),
    ).toBe(true);
    expect(dependencyFinding?.evidence.length).toBe(7);
    for (const evidence of dependencyFinding?.evidence ?? []) {
      expect(evidence.kind).toBe('json');
      expect(evidence.source).toBe('package.json');
      expect(evidence.snippet?.length ?? 0).toBeLessThanOrEqual(200);
      expect(typeof evidence.extra?.['keyPath']).toBe('string');
    }
    const reactEvidence = dependencyFinding?.evidence.find(
      (evidence) => evidence.extra?.['keyPath'] === 'dependencies.react',
    );
    expect(reactEvidence).toBeDefined();
    expect(reactEvidence?.extra?.['versionRange']).toBe('18.2.0');
    expect(reactEvidence?.snippet).toContain('react');

    // Patterns: all five pattern ids; safe code not matched.
    const patternFindings = result.findings.filter(
      (finding) => finding.kind === 'frontend.pattern',
    );
    const patternData = patternFindings.map((finding) => finding.data as FrontendPatternFactData);
    expect(new Set(patternData.map((entry) => entry.patternId))).toEqual(
      new Set(['postmessage-wildcard', 'eval', 'innerhtml', 'target-blank', 'token-storage']),
    );
    expect(
      patternData.filter((entry) => entry.patternId === 'target-blank').map((entry) => entry.file),
    ).toEqual(['index.html', 'src/Legacy.jsx']);
    const evalPattern = patternData.find((entry) => entry.patternId === 'eval');
    expect(evalPattern).toMatchObject({ file: 'src/utils.js', line: 2, column: 3 });
    expect(patternData.every((entry) => entry.snippet.length <= 200)).toBe(true);
    expect(
      patternFindings.some(
        (finding) => (finding.data as FrontendPatternFactData).file === 'src/safe.js',
      ),
    ).toBe(false);
    expect(
      patternFindings.some(
        (finding) =>
          (finding.data as FrontendPatternFactData).patternId === 'target-blank' &&
          (finding.evidence[0]?.snippet ?? '').includes('noopener'),
      ),
    ).toBe(false);

    // SRI: missing integrity only; the tag with integrity is not flagged.
    const sriFindings = result.findings.filter((finding) => finding.kind === 'frontend.sri');
    const sriData = sriFindings.map((finding) => finding.data as FrontendSriFactData);
    expect(sriData.map((entry) => entry.tag)).toEqual(['script', 'link', 'script']);
    expect(sriData.map((entry) => entry.url)).toEqual([
      'https://cdn.example.invalid/lib.js',
      'https://cdn.example.invalid/app.css',
      'https://cdn.example.invalid/legacy.js',
    ]);
    expect(sriData.map((entry) => entry.file)).toEqual([
      'index.html',
      'index.html',
      'src/Legacy.jsx',
    ]);
    expect(sriData.every((entry) => entry.url.length <= 256)).toBe(true);
    expect(
      sriFindings.some(
        (finding) =>
          (finding.data as FrontendSriFactData).url === 'https://cdn.example.invalid/sri.js',
      ),
    ).toBe(false);

    // CSP: weak CSP in index.html, missing CSP in Legacy.jsx.
    const cspFindings = result.findings.filter((finding) => finding.kind === 'frontend.html-csp');
    expect(cspFindings.length).toBe(2);
    const weakCsp = observationData<HtmlCspMetaFactData>(result, 'frontend_audit:obs:csp-1');
    expect(weakCsp).toMatchObject({
      file: 'index.html',
      hasMetaCsp: true,
      hasUnsafeInline: true,
      hasWildcard: true,
    });
    expect(weakCsp.content).toContain('default-src');
    expect((weakCsp.content ?? '').length).toBeLessThanOrEqual(512);
    const missingCsp = observationData<HtmlCspMetaFactData>(result, 'frontend_audit:obs:csp-2');
    expect(missingCsp).toEqual({
      file: 'src/Legacy.jsx',
      line: 1,
      column: 1,
      hasMetaCsp: false,
      content: null,
      hasUnsafeInline: false,
      hasWildcard: false,
    });
  });

  it('emits typed facts matching the FACT_KINDS payload contracts', () => {
    const files = Object.entries(vulnerableFrontendFiles()).map(([relativePath, content]) => ({
      relativePath,
      content,
    }));
    const collection = collectFrontendArtifacts(files, 'frontend_audit');
    expect(collection.limitations).toEqual([]);
    expect(collection.counts).toEqual({
      secrets: 12,
      sourceMaps: 2,
      envFiles: 1,
      debugConfigs: 4,
      dependencies: 7,
      patterns: 6,
      sri: 3,
      csp: 2,
    });
    expect(factsByKind(collection.facts, FACT_KINDS.FRONTEND_SECRET)).toHaveLength(12);
    expect(factsByKind(collection.facts, FACT_KINDS.FRONTEND_SOURCE_MAP)).toHaveLength(2);
    expect(factsByKind(collection.facts, FACT_KINDS.FRONTEND_ENV_FILE)).toHaveLength(1);
    expect(factsByKind(collection.facts, FACT_KINDS.FRONTEND_DEBUG_CONFIG)).toHaveLength(4);
    expect(factsByKind(collection.facts, FACT_KINDS.FRONTEND_DEPENDENCY)).toHaveLength(7);
    expect(factsByKind(collection.facts, FACT_KINDS.FRONTEND_PATTERN)).toHaveLength(6);
    expect(factsByKind(collection.facts, FACT_KINDS.FRONTEND_SRI)).toHaveLength(3);
    expect(factsByKind(collection.facts, FACT_KINDS.FRONTEND_HTML_CSP)).toHaveLength(2);
    expect(collection.facts).toHaveLength(37);
    expect(collection.observations).toHaveLength(31);

    const observationIds = new Set(collection.observations.map((observation) => observation.id));
    for (const fact of collection.facts) {
      expect(observationIds.has(fact.observationId)).toBe(true);
    }
    const countByKind = new Map<string, number>();
    for (const observation of collection.observations) {
      countByKind.set(observation.kind ?? '', (countByKind.get(observation.kind ?? '') ?? 0) + 1);
    }
    expect(countByKind.get('frontend.secret')).toBe(12);
    expect(countByKind.get('frontend.source-map')).toBe(2);
    expect(countByKind.get('frontend.env-file')).toBe(1);
    expect(countByKind.get('frontend.debug-config')).toBe(4);
    expect(countByKind.get('frontend.dependency')).toBe(1);
    expect(countByKind.get('frontend.pattern')).toBe(6);
    expect(countByKind.get('frontend.sri')).toBe(3);
    expect(countByKind.get('frontend.html-csp')).toBe(2);

    const secretFacts = factsByKind(collection.facts, FACT_KINDS.FRONTEND_SECRET);
    const genericSecretFact = secretFacts.find((fact) => {
      const data = fact.data as unknown as FrontendSecretFactData;
      return data.patternId === 'generic-assignment';
    });
    expect(Object.keys(genericSecretFact?.data ?? {}).sort()).toEqual([
      'category',
      'column',
      'file',
      'keyName',
      'label',
      'line',
      'maskedValue',
      'patternId',
    ]);
    const awsFact = secretFacts.find(
      (fact) => (fact.data as unknown as FrontendSecretFactData).patternId === 'aws-access-key',
    );
    expect(Object.keys(awsFact?.data ?? {}).sort()).toEqual([
      'category',
      'column',
      'file',
      'label',
      'line',
      'maskedValue',
      'patternId',
    ]);
    expect('keyName' in (awsFact?.data ?? {})).toBe(false);

    const mapFact = factsByKind(collection.facts, FACT_KINDS.FRONTEND_SOURCE_MAP)[0]?.data ?? {};
    expect(Object.keys(mapFact).sort()).toEqual([
      'column',
      'file',
      'line',
      'mapFile',
      'mapHasSourcesContent',
      'mapIsPresent',
      'mapParseError',
      'mapSourcesCount',
      'mappingUrl',
    ]);
    expect(typeof mapFact['mapHasSourcesContent']).toBe('boolean');
    expect(typeof mapFact['mapSourcesCount']).toBe('number');

    const envFact = factsByKind(collection.facts, FACT_KINDS.FRONTEND_ENV_FILE)[0]?.data ?? {};
    expect(Object.keys(envFact).sort()).toEqual(['file', 'keyCount', 'keyNames']);
    expect(envFact['keyNames']).toEqual(['API_KEY', 'DB_PASSWORD', 'EMPTY_LINE', 'JWT_SECRET']);
    expect(JSON.stringify(envFact)).not.toContain(RAW_SECRETS.envPassword);

    const debugFact =
      factsByKind(collection.facts, FACT_KINDS.FRONTEND_DEBUG_CONFIG)[0]?.data ?? {};
    expect(Object.keys(debugFact).sort()).toEqual([
      'column',
      'file',
      'indicator',
      'line',
      'snippet',
    ]);
    expect(String(debugFact['snippet']).length).toBeLessThanOrEqual(200);

    const dependencyFact =
      factsByKind(collection.facts, FACT_KINDS.FRONTEND_DEPENDENCY)[0]?.data ?? {};
    expect(Object.keys(dependencyFact).sort()).toEqual([
      'column',
      'file',
      'line',
      'name',
      'scope',
      'versionRange',
    ]);
    expect(dependencyFact['file']).toBe('package.json');

    const patternFact = factsByKind(collection.facts, FACT_KINDS.FRONTEND_PATTERN)[0]?.data ?? {};
    expect(Object.keys(patternFact).sort()).toEqual([
      'column',
      'file',
      'line',
      'patternId',
      'snippet',
    ]);
    expect(String(patternFact['snippet']).length).toBeLessThanOrEqual(200);

    const sriFact = factsByKind(collection.facts, FACT_KINDS.FRONTEND_SRI)[0]?.data ?? {};
    expect(Object.keys(sriFact).sort()).toEqual(['column', 'file', 'line', 'tag', 'url']);
    expect(String(sriFact['url']).length).toBeLessThanOrEqual(256);

    const cspFact = factsByKind(collection.facts, FACT_KINDS.FRONTEND_HTML_CSP)[0]?.data ?? {};
    expect(Object.keys(cspFact).sort()).toEqual([
      'column',
      'content',
      'file',
      'hasMetaCsp',
      'hasUnsafeInline',
      'hasWildcard',
      'line',
    ]);
    expect(String(cspFact['content']).length).toBeLessThanOrEqual(512);
  });
});

describe('frontend_audit clean fixture', () => {
  it('produces only the dependency and strong-CSP observations with zero conclusions', async () => {
    const root = createTempDir();
    writeFixtureTree(root, cleanFrontendFiles());
    const result = await runAudit(root);
    validateToolRunResult(result);
    const data = dataOf(result);
    expect(data['targetKind']).toBe('web-frontend');
    expect(data['filesScanned']).toBe(5);
    expect(data['filesSkipped']).toBe(0);
    expect(data['truncated']).toBe(false);
    expect(data['observations']).toEqual({
      secrets: 0,
      sourceMaps: 0,
      envFiles: 0,
      debugConfigs: 0,
      dependencies: 4,
      patterns: 0,
      sri: 0,
      csp: 1,
    });
    expect(data['rulePacks']).toEqual([]);
    expect(data['rulesEvaluated']).toBe(0);
    expect(data['rulesMatched']).toBe(0);
    expect(result.findings.map((finding) => finding.id).sort()).toEqual([
      'frontend_audit:obs:csp-1',
      'frontend_audit:obs:dependencies',
    ]);
    const csp = observationData<HtmlCspMetaFactData>(result, 'frontend_audit:obs:csp-1');
    expect(csp.hasMetaCsp).toBe(true);
    expect(csp.hasUnsafeInline).toBe(false);
    expect(csp.hasWildcard).toBe(false);
    expect(csp.content).toContain("default-src 'self'");
    const dependencyFinding = result.findings.find(
      (finding) => finding.id === 'frontend_audit:obs:dependencies',
    );
    const dependencyData = dependencyFinding?.data as { dependencyCount: number };
    expect(dependencyData.dependencyCount).toBe(4);
    expect(
      result.findings.some(
        (finding) => finding.kind !== 'frontend.dependency' && finding.kind !== 'frontend.html-csp',
      ),
    ).toBe(false);
    expect(result.limitations).toEqual(frontendAuditTool.limitations);

    // Default rule selection (exact builtin pack list/counts are not asserted:
    // another worker merges the frontend rule pack into the builtin packs).
    const defaultSelection = await runAudit(root, {});
    const defaultData = dataOf(defaultSelection);
    expect(Array.isArray(defaultData['rulePacks'])).toBe(true);
    expect(typeof defaultData['rulesEvaluated']).toBe('number');
    expect(defaultData['rulesMatched']).toBe(0);
    expect(() => validateToolRunResult(defaultSelection)).not.toThrow();
  });
});

describe('javascript-bundle target', () => {
  it('scans only the single bundle file and reports sourceMappingURL, secrets and patterns', async () => {
    const root = createTempDir();
    const content = [
      '(function () {',
      '  const token = "' + RAW_SECRETS.github + '";',
      '  eval(userInput);',
      '  document.body.innerHTML = userInput;',
      "  window.postMessage(data, '*');",
      '})();',
      '//# sourceMappingURL=bundle.js.map',
      '',
    ].join('\n');
    const mapContent = JSON.stringify({
      version: 3,
      sources: ['src/bundle.ts'],
      sourcesContent: ['export const password = "' + RAW_SECRETS.mapSource + '";'],
      names: [],
      mappings: 'AAAA',
    });
    writeFixtureTree(root, { 'bundle.js': content, 'bundle.js.map': mapContent });
    const bundlePath = path.join(root, 'bundle.js');
    const result = await runBundle(bundlePath);
    validateToolRunResult(result);
    expectNoRawSecrets(result, [RAW_SECRETS.github, RAW_SECRETS.mapSource]);
    const data = dataOf(result);
    expect(data['targetKind']).toBe('javascript-bundle');
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(0);
    expect(data['bytesRead']).toBe(Buffer.byteLength(content));
    expect(data['truncated']).toBe(false);
    expect(data['observations']).toEqual({
      secrets: 1,
      sourceMaps: 1,
      envFiles: 0,
      debugConfigs: 0,
      dependencies: 0,
      patterns: 3,
      sri: 0,
      csp: 0,
    });
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(result.findings.length).toBe(5);

    const secretData = observationData<FrontendSecretFactData>(
      result,
      'frontend_audit:obs:secret-1',
    );
    expect(secretData.patternId).toBe('github-token');
    expect(secretData.file).toBe('bundle.js');
    expect(secretData.line).toBe(2);
    expect(secretData.maskedValue).toBe('ghp_…56');
    const sourceMapData = observationData<FrontendSourceMapFactData>(
      result,
      'frontend_audit:obs:sourcemap-1',
    );
    expect(sourceMapData).toEqual({
      file: 'bundle.js',
      line: 7,
      column: 1,
      mappingUrl: 'bundle.js.map',
      mapFile: null,
      mapIsPresent: false,
      mapHasSourcesContent: false,
      mapSourcesCount: 0,
      mapParseError: null,
    });
    const patternIds = result.findings
      .filter((finding) => finding.kind === 'frontend.pattern')
      .map((finding) => (finding.data as FrontendPatternFactData).patternId)
      .sort();
    expect(patternIds).toEqual(['eval', 'innerhtml', 'postmessage-wildcard']);

    const scan = await runSecretScan(bundlePath, 'javascript-bundle');
    validateToolRunResult(scan);
    expectNoRawSecrets(scan, [RAW_SECRETS.github, RAW_SECRETS.mapSource]);
    expect(scan.findings.map((finding) => finding.id)).toEqual([
      'frontend_secret_scan:obs:secret-1',
    ]);
    expect(dataOf(scan)['secretsFound']).toBe(1);
    expect(dataOf(scan)['filesScanned']).toBe(1);
  });

  it('rejects a binary javascript-bundle target with TARGET_REJECTED', async () => {
    const root = createTempDir();
    const binaryPath = path.join(root, 'binary.js');
    writeFixtureTree(root, { 'binary.js': Buffer.from([0x00, 0x01, 0x02, 0x03]) });
    const error = await expectWardError(runBundle(binaryPath), 'TARGET_REJECTED');
    expect(error.message).toContain('binary');
    expect(error.hint).toContain('text');
    const validation = await frontendAdapter.validateTarget({
      path: binaryPath,
      kind: 'javascript-bundle',
      raw: binaryPath,
    });
    expect(validation.ok).toBe(false);
    if (!validation.ok) {
      expect(validation.error.code).toBe('TARGET_REJECTED');
      expect(validation.error.hint).toBeTruthy();
    }

    const nonTextPath = path.join(root, 'image.png');
    writeFixtureTree(root, { 'image.png': 'not really an image' });
    const nonTextError = await expectWardError(runBundle(nonTextPath), 'TARGET_REJECTED');
    expect(nonTextError.message).toContain('text-like');
    expect(nonTextError.hint).toContain('javascript-bundle');
  });

  it('truncates an oversize javascript-bundle and reports a limitation', async () => {
    const root = createTempDir();
    const content = "const payload = '" + 'a'.repeat(3000) + "';\n";
    writeFixtureTree(root, { 'big.js': content });
    const bundlePath = path.join(root, 'big.js');
    const result = await runBundle(bundlePath, { rules: 'none', maxFileSizeBytes: 1024 });
    validateToolRunResult(result);
    const data = dataOf(result);
    expect(data['targetKind']).toBe('javascript-bundle');
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(0);
    expect(data['bytesRead']).toBe(1024);
    expect(data['truncated']).toBe(true);
    expect(
      result.limitations.some((line) => line.includes('maxFileSizeBytes') && line.includes('1024')),
    ).toBe(true);
    expect(result.summary).toContain('truncated');

    const totalCapped = await runBundle(bundlePath, { rules: 'none', maxTotalBytes: 1024 });
    const totalData = dataOf(totalCapped);
    expect(totalData['truncated']).toBe(true);
    expect(totalData['bytesRead']).toBe(1024);
    expect(
      totalCapped.limitations.some(
        (line) => line.includes('maxTotalBytes') && line.includes('1024'),
      ),
    ).toBe(true);
  });
});

describe('frontend_secret_scan', () => {
  it('emits only secret observations including source-map sourcesContent secrets', async () => {
    const root = createTempDir();
    writeFixtureTree(root, vulnerableFrontendFiles());
    const result = await runSecretScan(root);
    validateToolRunResult(result);
    expectNoRawSecrets(result, ALL_RAW_SECRETS);
    expect(result.findings.length).toBe(12);
    expect(
      result.findings.every(
        (finding) => finding.findingType === 'observation' && finding.kind === 'frontend.secret',
      ),
    ).toBe(true);
    expect(result.findings.map((finding) => finding.id)).toEqual(
      Array.from({ length: 12 }, (_, index) => 'frontend_secret_scan:obs:secret-' + (index + 1)),
    );
    const data = dataOf(result);
    expect(data['targetKind']).toBe('web-frontend');
    expect(data['filesScanned']).toBe(12);
    expect(data['filesSkipped']).toBe(0);
    expect(data['bytesRead']).toBeGreaterThan(0);
    expect(data['truncated']).toBe(false);
    expect(data['secretsFound']).toBe(12);
    expect(data['rulePacks']).toEqual([]);
    expect(data['rulesEvaluated']).toBe(0);
    expect(data['rulesMatched']).toBe(0);
    expect(result.summary).toContain('12 potential secret(s) found');
    expect(result.limitations).toEqual(frontendSecretScanTool.limitations);

    const mapSecret = result.findings.find(
      (finding) =>
        (finding.data as FrontendSecretFactData).file ===
        'dist/app.js.map' + ARROW + 'src/config.ts',
    );
    expect(mapSecret).toBeDefined();
    const mapSecretData = mapSecret?.data as FrontendSecretFactData;
    expect(mapSecretData.patternId).toBe('generic-assignment');
    expect(mapSecretData.keyName).toBe('password');
    expect(mapSecretData.maskedValue).toBe('mapS…21');
    expect(mapSecret?.evidence[0]?.source).toBe('dist/app.js.map' + ARROW + 'src/config.ts');
    expect(mapSecret?.evidence[0]?.kind).toBe('location');
    expect(mapSecret?.evidence[0]?.location?.line).toBe(1);
  });

  it('finds no secrets in a clean source map and does not emit other categories', async () => {
    const root = createTempDir();
    const mapContent = JSON.stringify({
      version: 3,
      file: 'app.js',
      sources: ['src/clean.ts'],
      sourcesContent: ['export const ok = true;\n'],
      names: [],
      mappings: 'AAAA',
    });
    writeFixtureTree(root, {
      'dist/app.js': 'console.log(1);\n//# sourceMappingURL=app.js.map\n',
      'dist/app.js.map': mapContent,
      '.env': 'NODE_ENV=production\n',
      'index.html': '<script src="https://cdn.example.invalid/lib.js"></script>\n',
      'package.json': JSON.stringify({ dependencies: { 'left-pad': '*' } }),
    });
    const result = await runSecretScan(root);
    validateToolRunResult(result);
    expect(result.findings).toEqual([]);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(5);
    expect(data['secretsFound']).toBe(0);
    expect(data['rulesEvaluated']).toBe(0);
  });

  it('rejects unknown rule selections with INVALID_ARGUMENT and available ids hint', async () => {
    const root = createTempDir();
    writeFixtureTree(root, cleanFrontendFiles());
    const error = await expectWardError(
      runAudit(root, { rules: 'definitely-not-a-rule' }),
      'INVALID_ARGUMENT',
    );
    expect(error.message).toContain('definitely-not-a-rule');
    expect(error.hint).toContain('Available rule packs');
    const details = error.details as JsonObject;
    expect(Array.isArray(details['availablePacks'])).toBe(true);
    expect(Array.isArray(details['availableRules'])).toBe(true);

    const scanError = await expectWardError(
      runSecretScan(root, 'web-frontend', { rules: ['definitely-not-a-rule'] }),
      'INVALID_ARGUMENT',
    );
    expect(scanError.message).toContain('definitely-not-a-rule');
  });
});

describe('directory guardrails', () => {
  it('skips guard directories and never follows symlinks or leaks outside content', async () => {
    const root = createTempDir();
    const outsideDir = createTempDir('ward-frontend-outside-');
    const outsideMap = JSON.stringify({
      version: 3,
      sources: ['outside.ts'],
      sourcesContent: ['export const password = "' + RAW_SECRETS.mapSource + '";'],
      names: [],
      mappings: 'AAAA',
    });
    writeFixtureTree(outsideDir, {
      'outside.js': "const awsKey = '" + RAW_SECRETS.aws + "';\neval(x);\n",
      'outside.js.map': outsideMap,
      'outside.html': '<a href="https://example.invalid" target="_blank">x</a>\n',
    });
    writeFixtureTree(root, {
      'src/ok.js': 'export const ok = true;\n',
      'node_modules/pkg/index.js':
        "const awsKey = '" + RAW_SECRETS.aws + "';\neval(x);\n//# sourceMappingURL=index.js.map\n",
      'node_modules/pkg/index.js.map': outsideMap,
      'node_modules/pkg/package.json': JSON.stringify({ dependencies: { 'left-pad': '*' } }),
      '.git/leak.js': 'const github = "' + RAW_SECRETS.github + '";\n',
      '.cache/cached.js': 'const google = "' + RAW_SECRETS.google + '";\n',
      '.turbo/t.js': 'eval(x);\n',
      '.parcel-cache/p.js': 'eval(x);\n',
      '__pycache__/c.js': 'eval(x);\n',
      '.venv/v.js': 'eval(x);\n',
    });
    createSymlink(path.join(outsideDir, 'outside.js'), path.join(root, 'src', 'linked.js'));
    createSymlink(outsideDir, path.join(root, 'linked-outside'));

    const result = await runAudit(root);
    validateToolRunResult(result);
    const serialized = serializeResult(result);
    for (const raw of [
      RAW_SECRETS.aws,
      RAW_SECRETS.github,
      RAW_SECRETS.google,
      RAW_SECRETS.mapSource,
    ]) {
      expect(serialized).not.toContain(raw);
    }
    expect(serialized).not.toContain('outside.js');
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(1);
    expect(data['filesSkipped']).toBe(2);
    expect(data['observations']).toEqual({
      secrets: 0,
      sourceMaps: 0,
      envFiles: 0,
      debugConfigs: 0,
      dependencies: 0,
      patterns: 0,
      sri: 0,
      csp: 0,
    });
    expect(result.findings).toEqual([]);
    expect(result.limitations.some((line) => line.includes('Skipped 2 symbolic link(s)'))).toBe(
      true,
    );
  });

  it('finds hidden .env files while skipping env template names', async () => {
    const root = createTempDir();
    writeFixtureTree(root, {
      '.env': 'A=1\nB=2\n',
      '.env.local': 'B=3\nC=4\n',
      'config/.env.production': 'C=5\n',
      '.env.example': 'A=example\n',
      '.env.sample': 'A=sample\n',
      '.env.template': 'A=template\n',
      '.env.dist': 'A=dist\n',
    });
    const result = await runAudit(root);
    validateToolRunResult(result);
    const data = dataOf(result);
    expect(data['filesScanned']).toBe(7);
    expect(data['filesSkipped']).toBe(0);
    expect((data['observations'] as JsonObject)['envFiles']).toBe(3);
    const envFiles = result.findings
      .filter((finding) => finding.kind === 'frontend.env-file')
      .map((finding) => (finding.data as FrontendEnvFileFactData).file)
      .sort();
    expect(envFiles).toEqual(['.env', '.env.local', 'config/.env.production']);
    const envFinding = result.findings.find(
      (finding) => (finding.data as FrontendEnvFileFactData).file === '.env',
    );
    expect((envFinding?.data as FrontendEnvFileFactData).keyNames).toEqual(['A', 'B']);
    expect((envFinding?.data as FrontendEnvFileFactData).keyCount).toBe(2);
  });

  it('enforces maxFiles, maxFileSizeBytes and maxTotalBytes caps and reports skips', async () => {
    // maxFiles
    const root1 = createTempDir();
    writeFixtureTree(root1, {
      'a.js': 'export const a = 1;\n',
      'b.js': 'export const b = 1;\n',
      'c.js': 'export const c = 1;\n',
    });
    const r1 = await runAudit(root1, { rules: 'none', maxFiles: 2 });
    const d1 = dataOf(r1);
    expect(d1['filesScanned']).toBe(2);
    expect(d1['truncated']).toBe(true);
    expect(r1.limitations.some((line) => line.includes('maxFiles limit'))).toBe(true);

    // maxFileSizeBytes: oversize file is skipped and truncates the walk
    const root2 = createTempDir();
    writeFixtureTree(root2, {
      'ok.js': 'export const ok = 1;\n',
      'big.js': "const big = '" + 'a'.repeat(2000) + "';\n",
    });
    const r2 = await runAudit(root2, { rules: 'none', maxFileSizeBytes: 1024 });
    const d2 = dataOf(r2);
    expect(d2['filesScanned']).toBe(1);
    expect(d2['filesSkipped']).toBe(1);
    expect(d2['truncated']).toBe(true);
    expect(
      r2.limitations.some(
        (line) => line.includes('maxFileSizeBytes=1024') && line.includes('larger than'),
      ),
    ).toBe(true);

    // maxTotalBytes: stops before crossing the total budget
    const root3 = createTempDir();
    const chunk = (value: string): string => "export const v = '" + value + "';\n";
    writeFixtureTree(root3, {
      'a.js': chunk('a'.repeat(400)),
      'b.js': chunk('b'.repeat(400)),
      'c.js': chunk('c'.repeat(400)),
    });
    const r3 = await runAudit(root3, { rules: 'none', maxTotalBytes: 1024 });
    const d3 = dataOf(r3);
    expect(d3['filesScanned']).toBe(2);
    expect(d3['truncated']).toBe(true);
    expect(r3.limitations.some((line) => line.includes('maxTotalBytes=1024'))).toBe(true);

    // Binary and non-text-like skips are counted/described without truncation.
    const root4 = createTempDir();
    writeFixtureTree(root4, {
      'ok.js': 'export const ok = 1;\n',
      'blob.js': Buffer.from([0x61, 0x00, 0x62]),
      'image.png': 'not really an image',
    });
    const r4 = await runAudit(root4, { rules: 'none' });
    const d4 = dataOf(r4);
    expect(d4['filesScanned']).toBe(1);
    expect(d4['filesSkipped']).toBe(2);
    expect(d4['truncated']).toBe(false);
    expect(r4.limitations.some((line) => line.includes('binary file'))).toBe(true);
    expect(r4.limitations.some((line) => line.includes('other file'))).toBe(true);
  });
});

describe('error paths', () => {
  it('rejects missing, non-directory, unreadable and unsupported targets', async () => {
    const root = createTempDir();
    const missing = path.join(root, 'missing');
    const missingError = await expectWardError(
      runWith({
        target: missing,
        tool: 'frontend_audit',
        kind: 'web-frontend',
        args: { rules: 'none' },
      }),
      'TARGET_NOT_FOUND',
    );
    expect(missingError.message).toContain('does not exist');
    const missingValidation = await frontendAdapter.validateTarget({
      path: missing,
      kind: 'web-frontend',
      raw: missing,
    });
    expect(missingValidation.ok).toBe(false);
    if (!missingValidation.ok) {
      expect(missingValidation.error.code).toBe('TARGET_NOT_FOUND');
    }

    writeFixtureTree(root, { 'file.js': 'export const x = 1;\n' });
    const filePath = path.join(root, 'file.js');
    const notDirectory = await expectWardError(
      runWith({
        target: filePath,
        tool: 'frontend_audit',
        kind: 'web-frontend',
        args: { rules: 'none' },
      }),
      'TARGET_REJECTED',
    );
    expect(notDirectory.message).toContain('not a directory');

    const dirValidation = await frontendAdapter.validateTarget({
      path: root,
      kind: 'javascript-bundle',
      raw: root,
    });
    expect(dirValidation.ok).toBe(false);
    if (!dirValidation.ok) {
      expect(dirValidation.error.code).toBe('TARGET_REJECTED');
      expect(dirValidation.error.hint).toBeTruthy();
    }

    const unsupportedValidation = await frontendAdapter.validateTarget({
      path: root,
      kind: 'website',
      raw: root,
    });
    expect(unsupportedValidation.ok).toBe(false);
    if (!unsupportedValidation.ok) {
      expect(unsupportedValidation.error.code).toBe('TARGET_REJECTED');
    }

    if (process.getuid?.() !== 0) {
      const lockedDir = path.join(root, 'locked-dir');
      writeFixtureTree(root, { 'locked-dir/inside.js': 'export const inside = 1;\n' });
      chmodSync(lockedDir, 0o000);
      try {
        const lockedDirValidation = await frontendAdapter.validateTarget({
          path: lockedDir,
          kind: 'web-frontend',
          raw: lockedDir,
        });
        expect(lockedDirValidation.ok).toBe(false);
        if (!lockedDirValidation.ok) {
          expect(lockedDirValidation.error.code).toBe('TARGET_REJECTED');
          expect(lockedDirValidation.error.hint).toBeTruthy();
        }
        await expectWardError(
          runWith({
            target: lockedDir,
            tool: 'frontend_audit',
            kind: 'web-frontend',
            args: { rules: 'none' },
          }),
          'TARGET_REJECTED',
        );
      } finally {
        chmodSync(lockedDir, 0o755);
      }

      const lockedFile = path.join(root, 'locked.js');
      writeFixtureTree(root, { 'locked.js': 'export const locked = 1;\n' });
      chmodSync(lockedFile, 0o000);
      try {
        const lockedFileValidation = await frontendAdapter.validateTarget({
          path: lockedFile,
          kind: 'javascript-bundle',
          raw: lockedFile,
        });
        expect(lockedFileValidation.ok).toBe(false);
        if (!lockedFileValidation.ok) {
          expect(lockedFileValidation.error.code).toBe('TARGET_REJECTED');
        }
        await expectWardError(
          runWith({
            target: lockedFile,
            tool: 'frontend_audit',
            kind: 'javascript-bundle',
            args: { rules: 'none' },
          }),
          'TARGET_REJECTED',
        );
      } finally {
        chmodSync(lockedFile, 0o644);
      }
    }
  });

  it('rejects invalid tool arguments with INVALID_ARGUMENT', async () => {
    const root = createTempDir();
    writeFixtureTree(root, cleanFrontendFiles());
    const invalidArgs: JsonObject[] = [
      { rules: 'none', maxFiles: 0 },
      { rules: 'none', maxFiles: 5001 },
      { rules: 'none', maxFileSizeBytes: 512 },
      { rules: 'none', maxFileSizeBytes: 16777217 },
      { rules: 'none', maxTotalBytes: 512 },
      { rules: 'none', maxTotalBytes: 67108865 },
      { rules: 'none', maxFiles: 1.5 },
      { rules: 'none', maxFiles: 'many' },
      { rules: 'none', unexpected: true },
      { rules: 42 },
      { rules: ['none', 7] },
      { rules: [] },
    ];
    for (const args of invalidArgs) {
      const error = await expectWardError(runAudit(root, args), 'INVALID_ARGUMENT');
      expect(error.details).toBeDefined();
    }
    const bundleError = await expectWardError(
      runWith({
        target: path.join(root, 'missing.js'),
        tool: 'frontend_audit',
        kind: 'javascript-bundle',
        args: { rules: 'none', maxFiles: 0 },
      }),
      'TARGET_NOT_FOUND',
    );
    expect(bundleError.code).toBe('TARGET_NOT_FOUND');
  });

  it('reports malformed package.json and .map JSON as limitations without crashing', async () => {
    const root = createTempDir();
    const malformedPackage = [
      '{',
      '  "name": "broken",',
      '  "api_key": "' + RAW_SECRETS.malformedPackage + '",',
      '  "dependencies": {',
      '    "react": "18.2.0",',
      '  }',
      '}',
      '',
    ].join('\n');
    const malformedMap = '{ "version": 3, "api_key": "' + RAW_SECRETS.malformedMap + '", }';
    writeFixtureTree(root, {
      'package.json': malformedPackage,
      'dist/app.js': 'console.log(1);\n//# sourceMappingURL=app.js.map\n',
      'dist/app.js.map': malformedMap,
      'src/ok.js': 'const value = 1;\n',
    });
    const result = await runAudit(root);
    validateToolRunResult(result);
    expectNoRawSecrets(result, [RAW_SECRETS.malformedPackage, RAW_SECRETS.malformedMap]);
    const data = dataOf(result);
    expect(data['observations']).toEqual({
      secrets: 1,
      sourceMaps: 1,
      envFiles: 0,
      debugConfigs: 0,
      dependencies: 0,
      patterns: 0,
      sri: 0,
      csp: 0,
    });
    const secret = observationData<FrontendSecretFactData>(result, 'frontend_audit:obs:secret-1');
    expect(secret.file).toBe('package.json');
    expect(secret.patternId).toBe('generic-assignment');
    expect(secret.keyName).toBe('api_key');
    const sourceMap = observationData<FrontendSourceMapFactData>(
      result,
      'frontend_audit:obs:sourcemap-1',
    );
    expect(sourceMap.mapFile).toBe('dist/app.js.map');
    expect(sourceMap.mapIsPresent).toBe(true);
    expect(sourceMap.mapHasSourcesContent).toBe(false);
    expect(sourceMap.mapSourcesCount).toBe(0);
    expect(sourceMap.mapParseError).not.toBeNull();
    expect((sourceMap.mapParseError ?? '').length).toBeLessThanOrEqual(200);
    expect(
      result.limitations.some(
        (line) => line.includes('package.json') && line.includes('could not be parsed'),
      ),
    ).toBe(true);
    expect(
      result.limitations.some(
        (line) =>
          line.includes('Source map "dist/app.js.map"') && line.includes('could not be parsed'),
      ),
    ).toBe(true);
    expect(
      result.findings.some((finding) => finding.id === 'frontend_audit:obs:dependencies'),
    ).toBe(false);

    const scan = await runSecretScan(root);
    validateToolRunResult(scan);
    expectNoRawSecrets(scan, [RAW_SECRETS.malformedPackage, RAW_SECRETS.malformedMap]);
    expect(dataOf(scan)['secretsFound']).toBe(1);
    expect(
      scan.limitations.some(
        (line) =>
          line.includes('Source map "dist/app.js.map"') && line.includes('could not be parsed'),
      ),
    ).toBe(true);
  });

  it('reports a non-object package.json as a limitation', async () => {
    const root = createTempDir();
    writeFixtureTree(root, { 'package.json': '[]\n' });
    const result = await runAudit(root);
    validateToolRunResult(result);
    const data = dataOf(result);
    expect((data['observations'] as JsonObject)['dependencies']).toBe(0);
    expect(
      result.limitations.some(
        (line) => line.includes('package.json') && line.includes('not a JSON object'),
      ),
    ).toBe(true);
  });
});

describe('determinism and serialization', () => {
  it('yields identical findings/data on repeat runs and round-trips canonical serialization', async () => {
    const root = createTempDir();
    writeFixtureTree(root, vulnerableFrontendFiles());
    const first = await runAudit(root);
    const second = await runAudit(root);
    expect(first.findings).toEqual(second.findings);
    expect(first.data).toEqual(second.data);
    expect(first.summary).toBe(second.summary);
    expect(first.limitations).toEqual(second.limitations);
    expect(() => validateToolRunResult(first)).not.toThrow();
    const serialized = serializeResult(first);
    const roundTrip = deserializeResult(serialized);
    expect(roundTrip).toEqual(first);
    expect(serializeResult(roundTrip)).toBe(serialized);

    const firstScan = await runSecretScan(root);
    const secondScan = await runSecretScan(root);
    expect(firstScan.findings).toEqual(secondScan.findings);
    expect(firstScan.data).toEqual(secondScan.data);
    expect(firstScan.summary).toBe(secondScan.summary);
    const scanRoundTrip = deserializeResult(serializeResult(firstScan));
    expect(scanRoundTrip).toEqual(firstScan);
  });
});
