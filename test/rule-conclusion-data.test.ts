import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import type { Finding, JsonValue, ToolRunResult } from '../src/core/index.js';
import { runTool } from '../src/core/index.js';
import { VULNERABLE_FILES } from './electron-fixtures.js';
import { buildElfFixture } from './go-binary-fixtures.js';
import { vulnerableFrontendFiles, writeFixtureTree } from './frontend-fixtures.js';
import { vulnerableFixtureFiles } from './server-config-fixtures.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-conclusion-data-'));
  tempDirs.push(dir);
  return dir;
}

afterAll(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function observationsById(result: ToolRunResult): Map<string, Finding> {
  const map = new Map<string, Finding>();
  for (const finding of result.findings) {
    if (finding.findingType === 'observation') map.set(finding.id, finding);
  }
  return map;
}

function conclusions(result: ToolRunResult): Finding[] {
  return result.findings.filter((finding) => finding.findingType === 'conclusion');
}

/**
 * Contract: every non-website conclusion data mirrors the matched fact payload
 * (which equals the backing observation data for single-fact observations).
 * The only observation-level exception is frontend.dependency, whose fact
 * payload is one entry inside the consolidated dependencies observation data.
 */
function assertConclusionDataMirrorsObservation(result: ToolRunResult): void {
  const observationById = observationsById(result);
  const conclusionsList = conclusions(result);
  expect(conclusionsList.length).toBeGreaterThan(0);
  for (const conclusion of conclusionsList) {
    const reference = conclusion.references?.[0];
    expect(reference, conclusion.id + ' reference').toBeTruthy();
    const backing = observationById.get(reference as string);
    expect(backing, conclusion.id + ' backing observation').toBeDefined();
    if (conclusion.rule?.id === 'frontend.dependency.unpinned') {
      const consolidated = backing?.data as { dependencies?: JsonValue[] };
      expect(Array.isArray(consolidated.dependencies)).toBe(true);
      expect(consolidated.dependencies).toContainEqual(conclusion.data);
    } else {
      expect(conclusion.data, conclusion.id + ' data mirrors observation').toEqual(backing?.data);
    }
  }
}

describe('rule conclusion data contract on adapter output', () => {
  it('server_config_audit conclusions mirror backing observation data with exact field presence', async () => {
    const dir = makeTempDir();
    writeFixtureTree(dir, vulnerableFixtureFiles());
    const result = await runTool({
      tool: 'server_config_audit',
      target: dir,
      kind: 'server-config',
    });
    assertConclusionDataMirrorsObservation(result);
    const observationMap = observationsById(result);
    for (const conclusion of conclusions(result)) {
      const backing = observationMap.get(conclusion.references?.[0] as string);
      const data = conclusion.data as Record<string, JsonValue>;
      if (backing?.kind === 'server-config.compose' && data['check'] !== 'plaintext-secret') {
        expect(data).not.toHaveProperty('keyName');
        expect(data).not.toHaveProperty('maskedValue');
      }
      if (backing?.kind === 'server-config.kubernetes' && data['check'] !== 'secret-plaintext') {
        expect(data).not.toHaveProperty('keyName');
        expect(data).not.toHaveProperty('maskedValue');
      }
    }
  });

  it('frontend_audit conclusions mirror backing observation data (dependency per-entry payload)', async () => {
    const dir = makeTempDir();
    writeFixtureTree(dir, vulnerableFrontendFiles());
    const result = await runTool({
      tool: 'frontend_audit',
      target: dir,
      kind: 'web-frontend',
    });
    assertConclusionDataMirrorsObservation(result);
    const observationMap = observationsById(result);
    const sourceMapConclusions = conclusions(result).filter(
      (finding) => finding.rule?.pack === 'frontend' && finding.kind === 'frontend.sourcemap',
    );
    for (const conclusion of sourceMapConclusions) {
      const backing = observationMap.get(conclusion.references?.[0] as string);
      expect(conclusion.data).toHaveProperty('mapParseError');
      expect(conclusion.data).toEqual(backing?.data);
    }
  });

  it('electron_audit conclusions mirror backing observation data (including full webPreferences)', async () => {
    const dir = makeTempDir();
    writeFixtureTree(dir, VULNERABLE_FILES);
    const result = await runTool({
      tool: 'electron_audit',
      target: dir,
      kind: 'electron-app',
    });
    assertConclusionDataMirrorsObservation(result);
    const webPreferences = conclusions(result).find(
      (finding) => finding.rule?.id === 'electron.web-preferences.node-integration',
    );
    expect(webPreferences?.data).toMatchObject({
      nodeIntegration: true,
      contextIsolation: false,
      preload: './preload.js',
    });
    expect(webPreferences?.data).not.toHaveProperty('option');
    const navigation = conclusions(result).find((finding) =>
      (finding.rule?.id ?? '').startsWith('electron.navigation.'),
    );
    expect(navigation?.data).not.toHaveProperty('mainFileCount');
  });

  it('go_binary_audit conclusions mirror redacted observation data', async () => {
    const dir = makeTempDir();
    const file = path.join(dir, 'app');
    writeFileSync(file, buildElfFixture().buffer);
    const result = await runTool({
      tool: 'go_binary_audit',
      target: file,
      kind: 'go-binary',
    });
    assertConclusionDataMirrorsObservation(result);
    const localReplace = conclusions(result).find(
      (finding) => finding.rule?.id === 'go-binary.replace.local-path',
    );
    expect(localReplace?.data).toMatchObject({ role: 'replace', localPath: true });
    expect(localReplace?.data).not.toHaveProperty('slice');
  });

  it('generic_secret_scan conclusions mirror masked observation data for text and binary files', async () => {
    const dir = makeTempDir();
    const textFile = path.join(dir, 'secrets.txt');
    writeFileSync(textFile, 'aws = "AKIAZ7Q2W8N4R6T1Y3UP"\n');
    const textResult = await runTool({
      tool: 'generic_secret_scan',
      target: textFile,
      kind: 'generic-file',
    });
    assertConclusionDataMirrorsObservation(textResult);
    const textConclusion = conclusions(textResult)[0];
    expect(textConclusion?.data).toMatchObject({ line: 1, column: 8 });
    expect(textConclusion?.data).not.toHaveProperty('keyName');

    const binaryFile = path.join(dir, 'secret.bin');
    writeFileSync(
      binaryFile,
      Buffer.concat([
        Buffer.from([0x00, 0x01]),
        Buffer.from('AKIAZ7Q2W8N4R6T1Y3UP'),
        Buffer.from([0x00]),
      ]),
    );
    const binaryResult = await runTool({
      tool: 'generic_secret_scan',
      target: binaryFile,
      kind: 'generic-file',
    });
    assertConclusionDataMirrorsObservation(binaryResult);
    const binaryConclusion = conclusions(binaryResult)[0];
    expect(binaryConclusion?.data).toMatchObject({ binary: true });
    expect(binaryConclusion?.data).not.toHaveProperty('line');
    expect(binaryConclusion?.data).not.toHaveProperty('column');
    expect(binaryConclusion?.data).not.toHaveProperty('keyName');
  });
});
