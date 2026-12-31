import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ASAR_INVALID_HINT } from '../src/adapters/electron/audit.js';
import { AsarFormatError, readAsarHeader } from '../src/adapters/electron/asar.js';
import { electronAdapter } from '../src/adapters/electron/index.js';
import { WardError, toErrorPayload } from '../src/core/errors.js';
import { serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, JsonValue, ToolRunResult } from '../src/core/types.js';
import { cleanupFixtureDirs, createAsarFixture, createFixtureDir } from './electron-fixtures.js';
import { cleanupTempDirs, createTempDir, writeFixtureTree } from './frontend-fixtures.js';
import { buildAsarFromHeaderText } from './fixtures/asar.js';

const FIXED_NOW = '2028-02-02T00:00:00.000Z';
const VERSION = '0.1.0-qa';

afterEach(() => {
  cleanupTempDirs();
  cleanupFixtureDirs();
});

async function run(
  tool: string,
  target: string,
  kind: string,
  args: JsonObject = {},
): Promise<ToolRunResult> {
  return runTool({ tool, target, kind, args }, { now: () => FIXED_NOW, version: VERSION });
}

async function expectWardError(promise: Promise<unknown>): Promise<WardError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof WardError) return error;
    throw error;
  }
  throw new Error('Expected a WardError');
}

function dataOf(result: ToolRunResult): JsonObject {
  if (result.data === undefined) throw new Error('Missing result.data');
  return result.data as JsonObject;
}

function childRecord(value: JsonValue | undefined, label: string): JsonObject {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('Expected object for ' + label);
  }
  return value as JsonObject;
}

function childArray(value: JsonValue | undefined, label: string): JsonValue[] {
  if (!Array.isArray(value)) throw new Error('Expected array for ' + label);
  return value;
}

describe('QA B1: ASAR cumulative caps', () => {
  function overlappingAsar(entryCount: number, entrySize: number): Buffer {
    const files: Record<string, { offset: string; size: number }> = {};
    for (let index = 0; index < entryCount; index += 1) {
      files['entry' + String(index) + '.js'] = { offset: '0', size: entrySize };
    }
    const data = Buffer.from('a'.repeat(entrySize), 'utf8');
    return buildAsarFromHeaderText(JSON.stringify({ files }), data);
  }

  function writeAsar(buffer: Buffer, name: string): string {
    const dir = createTempDir('ward-qa-asar-');
    const filePath = path.join(dir, name);
    writeFileSync(filePath, buffer);
    return filePath;
  }

  it('bounds overlapping entries with tiny maxFiles/maxTotalBytes caps', async () => {
    const archivePath = writeAsar(overlappingAsar(40, 1024 * 1024), 'overlap.asar');

    const result = await run('electron_audit', archivePath, 'asar-archive', {
      rules: 'none',
      maxFiles: 1,
      maxTotalBytes: 1024,
    });

    expect(validateToolRunResult(result)).toEqual(result);
    const data = dataOf(result);
    expect(data['truncated']).toBe(true);
    expect(data['bytesRead'] as number).toBeLessThanOrEqual(1024);
    expect(data['filesScanned'] as number).toBeLessThanOrEqual(1);
    expect(data['asarEntriesScanned'] as number).toBeLessThanOrEqual(1);
    expect(data['asarEntriesSkipped']).toBe(40);
    expect(
      result.limitations.some(
        (line) => line.includes('maxTotalBytes=1024') && line.includes('not scanned'),
      ),
    ).toBe(true);
  });

  it('bounds a 1 MiB overlapping-entry archive with default caps', async () => {
    const archivePath = writeAsar(overlappingAsar(18, 1024 * 1024), 'overlap-default.asar');

    const result = await run('electron_audit', archivePath, 'asar-archive', { rules: 'none' });

    const data = dataOf(result);
    expect(data['truncated']).toBe(true);
    expect(data['bytesRead'] as number).toBeLessThanOrEqual(16_777_216);
    expect(data['bytesRead']).toBe(16_777_216);
    expect(data['filesScanned']).toBe(16);
    expect(data['asarEntriesScanned']).toBe(16);
    expect(data['asarEntriesSkipped']).toBe(2);
    expect(result.limitations.some((line) => line.includes('maxTotalBytes=16777216'))).toBe(true);
  });

  it('enforces maxFiles on ASAR entries', async () => {
    const fixture = createAsarFixture(
      {
        'a.js': 'const a = 1;\n',
        'b.js': 'const b = 2;\n',
        'c.js': 'const c = 3;\n',
      },
      'caps.asar',
    );
    const result = await run('electron_audit', fixture.path, 'asar-archive', {
      rules: 'none',
      maxFiles: 2,
    });
    const data = dataOf(result);
    expect(data['truncated']).toBe(true);
    expect(data['filesScanned']).toBe(2);
    expect(data['asarEntriesScanned']).toBe(2);
    expect(data['asarEntriesSkipped']).toBe(1);
    expect(
      result.limitations.some(
        (line) => line.includes('maxFiles=2') && line.includes('1 remaining entry(ies)'),
      ),
    ).toBe(true);
  });

  it('keeps normal non-overlapping ASAR behavior unchanged', async () => {
    const fixture = createAsarFixture({ 'a.js': 'const a = 1;\n' }, 'normal.asar');
    const result = await run('electron_audit', fixture.path, 'asar-archive', { rules: 'none' });
    const data = dataOf(result);
    expect(data['truncated']).toBe(false);
    expect(data['filesScanned']).toBe(1);
    expect(data['bytesRead']).toBe(Buffer.byteLength('const a = 1;\n', 'utf8'));
  });
});

describe('QA N1: deeply nested ASAR header JSON', () => {
  it('rejects deep nesting with the ASAR-specific hint and no stack leak', async () => {
    let headerJson = JSON.stringify({ files: { 'leaf.js': { offset: '0', size: 1 } } });
    for (let depth = 0; depth < 4000; depth += 1) {
      headerJson = '{"files":{"d' + String(depth) + '":' + headerJson + '}}';
    }
    const dir = createTempDir('ward-qa-deep-asar-');
    const asarPath = path.join(dir, 'deep.asar');
    writeFileSync(asarPath, buildAsarFromHeaderText(headerJson, Buffer.from('x')));

    await expect(readAsarHeader(asarPath)).rejects.toBeInstanceOf(AsarFormatError);
    const error = await expectWardError(run('electron_audit', asarPath, 'asar-archive'));
    expect(error.code).toBe('TARGET_REJECTED');
    expect(error.hint).toBe(ASAR_INVALID_HINT);
    expect(typeof error.details?.['reason']).toBe('string');
    expect(JSON.stringify(toErrorPayload(error))).not.toContain('"stack"');
    expect(JSON.stringify(toErrorPayload(error))).not.toContain('    at ');
    expect(error.message.toLowerCase()).not.toContain('maximum call stack');

    const validation = await electronAdapter.validateTarget({
      path: asarPath,
      kind: 'asar-archive',
      raw: asarPath,
    });
    expect(validation.ok).toBe(false);
    if (!validation.ok) {
      expect(validation.error.code).toBe('TARGET_REJECTED');
      expect(validation.error.hint).toBe(ASAR_INVALID_HINT);
    }
  });
});

const QA_PLANTED = {
  token: 'rawtokenvalue1234567890',
  urlUserinfo: 'UrlPassw0rdSecret99',
  urlQuery: 'QueryTok1234567890abcd',
  electronUserinfo: 'ElectronPass99',
  feedPass: 'FeedPass1234567890',
  queryApiKey: 'QueryApiKey1234567890',
  pemBody: 'Q'.repeat(10000),
  filenameKey: 'AKIAZ7Q2XK9MPL4RTUVW',
} as const;

function qaFrontendFiles(): Record<string, string> {
  return {
    'package.json':
      JSON.stringify(
        {
          name: 'qa-frontend',
          version: '1.0.0',
          dependencies: {
            'url-userinfo':
              'https://user:' + QA_PLANTED.urlUserinfo + '@registry.example.invalid/pkg.tgz',
            'url-query':
              'https://registry.example.invalid/pkg.tgz?access_token=' + QA_PLANTED.urlQuery,
          },
        },
        null,
        2,
      ) + '\n',
    'src/app.js': 'localStorage.setItem("token", "' + QA_PLANTED.token + '");\n',
    'src/key.js':
      'const k = "-----BEGIN PRIVATE KEY-----' +
      QA_PLANTED.pemBody +
      '-----END PRIVATE KEY-----";\n',
    ['src/' + QA_PLANTED.filenameKey + '.js']: [
      'localStorage.setItem("token", "' + QA_PLANTED.token + '");',
      'eval(userInput);',
      '',
    ].join('\n'),
  };
}

function qaElectronFiles(): Record<string, string> {
  return {
    'package.json':
      JSON.stringify(
        {
          name: 'qa-electron',
          version: '1.0.0',
          main: 'dist/main.js',
          devDependencies: {
            electron:
              'https://user:' +
              QA_PLANTED.electronUserinfo +
              '@registry.example.invalid/electron.tgz',
          },
        },
        null,
        2,
      ) + '\n',
    'dist/main.js': [
      "const { app, BrowserWindow, shell, autoUpdater } = require('electron');",
      "shell.openExternal('https://example.invalid/help?api_key=" + QA_PLANTED.queryApiKey + "');",
      "autoUpdater.setFeedURL('https://deploy:" +
        QA_PLANTED.feedPass +
        "@updates.example.invalid/feed');",
      'const win = new BrowserWindow({ webPreferences: { nodeIntegration: true } });',
      '',
    ].join('\n'),
    'src/key.js':
      'const k = "-----BEGIN PRIVATE KEY-----' +
      QA_PLANTED.pemBody +
      '-----END PRIVATE KEY-----";\n',
    ['src/' + QA_PLANTED.filenameKey + '.js']: 'shell.openExternal(target);\n',
  };
}

function expectPlantedAbsent(result: ToolRunResult, label: string): string {
  expect(validateToolRunResult(result)).toEqual(result);
  const serialized = serializeResult(result);
  const raws = [
    QA_PLANTED.token,
    QA_PLANTED.urlUserinfo,
    QA_PLANTED.urlQuery,
    QA_PLANTED.electronUserinfo,
    QA_PLANTED.feedPass,
    QA_PLANTED.queryApiKey,
    QA_PLANTED.filenameKey,
    'Q'.repeat(64),
  ];
  for (const raw of raws) {
    expect(serialized, label + ' leaked ' + raw.slice(0, 24)).not.toContain(raw);
  }
  return serialized;
}

describe('QA B2: consolidated secret redaction acceptance', () => {
  it('redacts every planted secret class across frontend_audit and frontend_secret_scan', async () => {
    const root = createTempDir('ward-qa-frontend-');
    writeFixtureTree(root, qaFrontendFiles());

    const audit = await run('frontend_audit', root, 'web-frontend');
    const auditSerialized = expectPlantedAbsent(audit, 'frontend_audit');
    expect(auditSerialized).toContain('rawt…90');
    expect(auditSerialized).toContain('AKIA…VW.js');
    expect(auditSerialized).not.toContain('user:' + QA_PLANTED.urlUserinfo);
    expect(auditSerialized).toContain(
      'https://registry.example.invalid/pkg.tgz?access_token=<redacted>',
    );

    const tokenPatterns = audit.findings.filter(
      (finding) =>
        finding.findingType === 'observation' &&
        finding.kind === 'frontend.pattern' &&
        (finding.data as { patternId?: string }).patternId === 'token-storage',
    );
    expect(tokenPatterns.length).toBeGreaterThanOrEqual(2);
    for (const finding of tokenPatterns) {
      const data = finding.data as { snippet?: string; file?: string };
      expect(data.snippet ?? '').not.toContain(QA_PLANTED.token);
      expect((finding.evidence[0]?.snippet ?? '').length).toBeGreaterThan(0);
      expect(finding.evidence[0]?.snippet ?? '').not.toContain(QA_PLANTED.token);
      expect(data.file ?? '').not.toContain(QA_PLANTED.filenameKey);
    }

    const patternConclusions = audit.findings.filter(
      (finding) =>
        finding.findingType === 'conclusion' &&
        finding.rule?.id === 'frontend.pattern.token-storage',
    );
    expect(patternConclusions.length).toBeGreaterThan(0);
    for (const conclusion of patternConclusions) {
      const data = conclusion.data as { snippet?: string };
      expect(data.snippet ?? '').not.toContain(QA_PLANTED.token);
      for (const evidence of conclusion.evidence) {
        expect(evidence.snippet ?? '').not.toContain(QA_PLANTED.token);
        expect(evidence.source).not.toContain(QA_PLANTED.filenameKey);
      }
    }

    const dependencyFinding = audit.findings.find(
      (finding) => finding.kind === 'frontend.dependency',
    );
    if (dependencyFinding === undefined) throw new Error('Missing dependency observation');
    const dependencies = childArray(
      childRecord(dependencyFinding.data, 'dependency data')['dependencies'],
      'dependencies',
    ) as JsonObject[];
    const byName = new Map(dependencies.map((entry) => [entry['name'], entry]));
    expect(byName.get('url-userinfo')?.['versionRange']).toBe(
      'https://registry.example.invalid/pkg.tgz',
    );
    expect(byName.get('url-query')?.['versionRange']).toBe(
      'https://registry.example.invalid/pkg.tgz?access_token=<redacted>',
    );
    for (const evidence of dependencyFinding.evidence) {
      expect(evidence.snippet ?? '').not.toContain(QA_PLANTED.urlUserinfo);
      expect(evidence.snippet ?? '').not.toContain(QA_PLANTED.urlQuery);
      expect(evidence.note ?? '').not.toContain(QA_PLANTED.urlUserinfo);
      expect(evidence.note ?? '').not.toContain(QA_PLANTED.urlQuery);
      expect(JSON.stringify(evidence.extra ?? {})).not.toContain(QA_PLANTED.urlUserinfo);
    }

    const scan = await run('frontend_secret_scan', root, 'web-frontend');
    const scanSerialized = expectPlantedAbsent(scan, 'frontend_secret_scan');
    expect(scanSerialized).toContain('rawt…90');
    expect(scanSerialized).toContain('-----BEGIN PRIVATE KEY----- <redacted>');
    expect(scanSerialized).toContain('AKIA…VW.js');
  });

  it('redacts every planted secret class across electron_audit (directory and ASAR)', async () => {
    const files = qaElectronFiles();
    const dir = createFixtureDir(files);
    const asar = createAsarFixture(files, 'qa.asar');

    for (const [label, target, kind] of [
      ['electron-app', dir, 'electron-app'],
      ['asar-archive', asar.path, 'asar-archive'],
    ] as Array<[string, string, string]>) {
      const result = await run('electron_audit', target, kind);
      const serialized = expectPlantedAbsent(result, 'electron_audit ' + label);
      expect(serialized).toContain('AKIA…VW.js');
      expect(serialized).toContain('-----BEGIN PRIVATE KEY----- <redacted>');

      const packageObservation = result.findings.find(
        (finding) => finding.findingType === 'observation' && finding.kind === 'electron.package',
      );
      if (packageObservation === undefined) throw new Error('Missing package observation');
      expect((packageObservation.data as { electron?: string }).electron).toBe(
        'https://registry.example.invalid/electron.tgz',
      );
      const packageSnippet = packageObservation.evidence[0]?.snippet ?? '';
      expect(packageSnippet).not.toContain(QA_PLANTED.electronUserinfo);

      const openExternal = result.findings.find(
        (finding) =>
          finding.findingType === 'observation' && finding.kind === 'electron.open-external',
      );
      if (openExternal === undefined) throw new Error('Missing open-external observation');
      const argument = String((openExternal.data as { argument?: string }).argument ?? '');
      expect(argument).not.toContain(QA_PLANTED.queryApiKey);
      expect(argument).toContain('<redacted>');

      const autoUpdate = result.findings.find(
        (finding) =>
          finding.findingType === 'observation' && finding.kind === 'electron.auto-update',
      );
      if (autoUpdate === undefined) throw new Error('Missing auto-update observation');
      expect((autoUpdate.data as { feedUrl?: string }).feedUrl).toBe(
        'https://updates.example.invalid/feed',
      );
    }
  });
});
