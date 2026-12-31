import { chmodSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { electronAdapter, electronAuditTool } from '../src/adapters/electron/index.js';
import { AsarFormatError, readAsarEntry, readAsarHeader } from '../src/adapters/electron/asar.js';
import type { AsarFileEntry } from '../src/adapters/electron/asar.js';
import { genericStringsAdapter } from '../src/adapters/generic-strings/index.js';
import { checkSchemaCompiles } from '../src/core/args.js';
import { WardError, toErrorPayload } from '../src/core/errors.js';
import { deserializeResult, serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { runTool } from '../src/core/runner.js';
import type { Finding, JsonObject, ToolRunResult } from '../src/core/types.js';
import {
  CLEAN_FILES,
  FIXTURE_PEM_HEADER,
  FIXTURE_SECRETS,
  GIT_HOOK_EVIL_FILES,
  LOGO_PNG_BYTES,
  NODE_MODULES_EVIL_FILES,
  RAW_FIXTURE_SECRETS,
  VULNERABLE_FILES,
  cleanupFixtureDirs,
  cleanAsarEntries,
  createAsarFixture,
  createFixtureDir,
  vulnerableAsarEntries,
} from './electron-fixtures.js';
import {
  MALFORMED_ASAR,
  MALFORMED_ASAR_HEADER_KINDS,
  buildAsar,
  buildAsarWithLayout,
} from './fixtures/asar.js';
import type { MalformedAsarKind } from './fixtures/asar.js';
import { maskSecret } from '../src/adapters/shared/secrets.js';
import { ASAR_INVALID_HINT } from '../src/adapters/electron/audit.js';

const FIXED_NOW = (): string => '2026-06-15T12:00:00.000Z';
const VERSION = '0.1.0-test';
const registry = createRegistry({ adapters: [genericStringsAdapter, electronAdapter] });

type TargetKind = 'electron-app' | 'asar-archive';

async function audit(
  target: string,
  kind: TargetKind,
  args: JsonObject = { rules: 'none' },
): Promise<ToolRunResult> {
  return runTool(
    { target, kind, tool: 'electron_audit', args },
    { registry, now: FIXED_NOW, version: VERSION },
  );
}

function observation(result: ToolRunResult, id: string): Finding {
  const finding = result.findings.find((candidate) => candidate.id === id);
  if (finding === undefined) throw new Error('Missing finding ' + id);
  return finding;
}

function observationsByIdPrefix(result: ToolRunResult, prefix: string): Finding[] {
  return result.findings.filter(
    (finding) => finding.findingType === 'observation' && finding.id.startsWith(prefix),
  );
}

function positionOf(content: string, needle: string): { line: number; column: number } {
  const index = content.indexOf(needle);
  if (index < 0) throw new Error('Needle not found: ' + needle);
  const before = content.slice(0, index);
  const lines = before.split('\n');
  return { line: lines.length, column: (lines[lines.length - 1] ?? '').length + 1 };
}

function expectSafeResult(result: ToolRunResult): void {
  const serialized = serializeResult(result);
  for (const secret of RAW_FIXTURE_SECRETS) {
    expect(serialized).not.toContain(secret);
  }
  expect(serialized).not.toContain('"stack"');
  for (const finding of result.findings) {
    expect(finding.evidence.length).toBeGreaterThan(0);
    expect(finding.limitations.length).toBeGreaterThan(0);
    for (const evidence of finding.evidence) {
      expect(evidence.source.length).toBeGreaterThan(0);
      if (evidence.kind === 'location') {
        expect(evidence.location).toBeDefined();
        expect(evidence.location!.line).toBeGreaterThanOrEqual(1);
        expect(evidence.location!.column).toBeGreaterThanOrEqual(1);
        expect(evidence.snippet).toBeDefined();
        expect(evidence.snippet!.length).toBeLessThanOrEqual(200);
      }
      if (evidence.snippet !== undefined) expect(evidence.snippet.length).toBeLessThanOrEqual(200);
    }
  }
}

function expectValidRoundTrip(result: ToolRunResult): void {
  expect(validateToolRunResult(result)).toEqual(result);
  expect(deserializeResult(serializeResult(result))).toEqual(result);
}

const VULNERABLE_OBSERVATION_IDS = [
  'electron_audit:obs:web-preferences-1',
  'electron_audit:obs:csp-1',
  'electron_audit:obs:csp-2',
  'electron_audit:obs:context-bridge-1',
  'electron_audit:obs:navigation-1',
  'electron_audit:obs:open-external-1',
  'electron_audit:obs:open-external-2',
  'electron_audit:obs:cert-validation-1',
  'electron_audit:obs:cert-validation-2',
  'electron_audit:obs:cert-validation-3',
  'electron_audit:obs:auto-update-1',
  'electron_audit:obs:secret-1',
  'electron_audit:obs:secret-2',
  'electron_audit:obs:secret-3',
  'electron_audit:obs:secret-4',
  'electron_audit:obs:secret-5',
  'electron_audit:obs:secret-6',
  'electron_audit:obs:secret-7',
  'electron_audit:obs:secret-8',
  'electron_audit:obs:package',
];

const VULNERABLE_OBSERVATION_COUNTS = {
  webPreferences: 1,
  csp: 2,
  contextBridge: 1,
  navigation: 1,
  openExternal: 2,
  certValidation: 3,
  autoUpdate: 1,
  secrets: 8,
};

const CLEAN_OBSERVATION_IDS = [
  'electron_audit:obs:web-preferences-1',
  'electron_audit:obs:csp-1',
  'electron_audit:obs:context-bridge-1',
  'electron_audit:obs:navigation-1',
  'electron_audit:obs:open-external-1',
  'electron_audit:obs:auto-update-1',
  'electron_audit:obs:package',
];

const CLEAN_OBSERVATION_COUNTS = {
  webPreferences: 1,
  csp: 1,
  contextBridge: 1,
  navigation: 1,
  openExternal: 1,
  certValidation: 0,
  autoUpdate: 1,
  secrets: 0,
};

function totalByteLength(files: Record<string, string | Buffer>): number {
  let total = 0;
  for (const content of Object.values(files)) {
    total += typeof content === 'string' ? Buffer.byteLength(content, 'utf8') : content.length;
  }
  return total;
}

afterEach(() => {
  cleanupFixtureDirs();
});

describe('electron ASAR reader and fixture builder', () => {
  const expectedContents: Record<string, string> = {
    'dist/main.js': 'console.log("main");',
    'dist/preload.js': 'console.log("preload");',
    'package.json': '{"name":"demo"}',
    'node_modules/pkg/index.js': 'module.exports = 1;',
  };
  const logoBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]);

  it('builds a valid archive and parses header, offsets, sizes and nested paths', async () => {
    const built = buildAsarWithLayout({
      'dist/main.js': expectedContents['dist/main.js']!,
      'dist/preload.js': expectedContents['dist/preload.js']!,
      'package.json': expectedContents['package.json']!,
      'assets/logo.png': logoBytes,
      'node_modules/pkg/index.js': expectedContents['node_modules/pkg/index.js']!,
      'alias.js': { link: 'dist/main.js' },
    });
    expect(built.dataOffset).toBe(8 + built.headerBufLength);
    expect(built.headerBufLength % 4).toBe(0);
    const dataBytes = built.entries.reduce((sum, entry) => sum + entry.size, 0);
    expect(built.buffer.length).toBe(built.dataOffset + dataBytes);
    expect(built.buffer.readUInt32LE(0)).toBe(4);
    expect(built.buffer.readUInt32LE(4)).toBe(built.headerBufLength);
    expect(built.buffer.readUInt32LE(8)).toBe(built.headerBufLength - 4);
    const jsonByteLength = built.buffer.readInt32LE(12);
    expect(jsonByteLength).toBe(Buffer.byteLength(JSON.stringify(built.header), 'utf8'));
    const headerFromBytes = JSON.parse(
      built.buffer.subarray(16, 16 + jsonByteLength).toString('utf8'),
    ) as { files: Record<string, unknown> };
    expect(headerFromBytes).toEqual(built.header);
    for (const entry of built.entries) {
      const slice = built.buffer.subarray(
        built.dataOffset + entry.offset,
        built.dataOffset + entry.offset + entry.size,
      );
      if (entry.path === 'assets/logo.png') {
        expect(slice).toEqual(logoBytes);
      } else {
        expect(slice.toString('utf8')).toBe(expectedContents[entry.path]);
      }
    }

    const dir = createFixtureDir({});
    const archivePath = path.join(dir, 'app.asar');
    writeFileSync(archivePath, built.buffer);
    const beforeEntries = readdirSync(dir).sort();
    const beforeBytes = readFileSync(archivePath);

    const header = await readAsarHeader(archivePath);
    expect(header.archiveSize).toBe(built.buffer.length);
    expect(header.headerBufLength).toBe(built.headerBufLength);
    expect(header.dataOffset).toBe(built.dataOffset);
    expect(header.jsonByteLength).toBe(jsonByteLength);
    expect(header.fileCount).toBe(5);
    expect(header.linkCount).toBe(1);
    expect(header.directoryCount).toBe(4);
    expect(header.entries.map((entry) => entry.path)).toEqual([
      'alias.js',
      'assets/logo.png',
      'dist/main.js',
      'dist/preload.js',
      'node_modules/pkg/index.js',
      'package.json',
    ]);
    expect(header.entries.map((entry) => entry.type)).toEqual([
      'link',
      'file',
      'file',
      'file',
      'file',
      'file',
    ]);
    const linkEntry = header.entries[0];
    expect(linkEntry).toMatchObject({ type: 'link', path: 'alias.js', link: 'dist/main.js' });

    for (const entry of header.entries) {
      if (entry.type !== 'file') continue;
      const layoutEntry = built.entries.find((candidate) => candidate.path === entry.path);
      expect(layoutEntry).toBeDefined();
      expect(entry.offset).toBe(layoutEntry!.offset);
      expect(entry.size).toBe(layoutEntry!.size);
      const buffer = await readAsarEntry(archivePath, header, entry, 1024);
      if (entry.path === 'assets/logo.png') {
        expect(buffer).toEqual(logoBytes);
      } else {
        expect(buffer.toString('utf8')).toBe(expectedContents[entry.path]);
      }
    }

    // Reader never writes to disk or mutates the archive or its directory.
    expect(readdirSync(dir).sort()).toEqual(beforeEntries);
    expect(readFileSync(archivePath)).toEqual(beforeBytes);
  });

  it('preserves executable and unpacked flags and reads empty entries', async () => {
    const built = buildAsarWithLayout({
      'bin/cli.js': { content: '#!/usr/bin/env node\n', executable: true },
      'opt/file.txt': { content: 'plain', unpacked: true },
      'empty.js': '',
    });
    const dir = createFixtureDir({ 'flags.asar': built.buffer });
    const archivePath = path.join(dir, 'flags.asar');
    const header = await readAsarHeader(archivePath);
    const cli = header.entries.find((entry) => entry.path === 'bin/cli.js') as AsarFileEntry;
    const opt = header.entries.find((entry) => entry.path === 'opt/file.txt') as AsarFileEntry;
    const empty = header.entries.find((entry) => entry.path === 'empty.js') as AsarFileEntry;
    expect(cli.executable).toBe(true);
    expect(cli.unpacked).toBe(false);
    expect(opt.executable).toBe(false);
    expect(opt.unpacked).toBe(true);
    expect(empty.size).toBe(0);
    expect((await readAsarEntry(archivePath, header, empty, 1024)).length).toBe(0);
    expect((await readAsarEntry(archivePath, header, opt, 1024)).toString('utf8')).toBe('plain');
  });

  it('enforces entry size caps and archive bounds in readAsarEntry', async () => {
    const built = buildAsar({ 'dist/main.js': 'console.log("main");' });
    const dir = createFixtureDir({ 'app.asar': built });
    const archivePath = path.join(dir, 'app.asar');
    const header = await readAsarHeader(archivePath);
    const main = header.entries[0] as AsarFileEntry;
    await expect(readAsarEntry(archivePath, header, main, 4)).rejects.toMatchObject({
      name: 'AsarFormatError',
      reason: 'entry-too-large',
    });

    const oobDir = createFixtureDir({ 'oob.asar': MALFORMED_ASAR.outOfBoundsEntry() });
    const oobPath = path.join(oobDir, 'oob.asar');
    const oobHeader = await readAsarHeader(oobPath);
    const oobEntry = oobHeader.entries[0] as AsarFileEntry;
    await expect(readAsarEntry(oobPath, oobHeader, oobEntry, 1024)).rejects.toMatchObject({
      name: 'AsarFormatError',
      reason: 'out-of-bounds',
    });
  });

  it('rejects every malformed header case with AsarFormatError', async () => {
    const reasonMap: Record<MalformedAsarKind, string> = {
      empty: 'too-short',
      tooShort: 'too-short',
      headerLengthExceedsArchive: 'header-length',
      invalidJson: 'invalid-json',
      nonObjectRoot: 'invalid-structure',
      missingFiles: 'invalid-structure',
      unsupportedEntryShape: 'entry-shape',
      negativeSizeEntry: 'entry-shape',
      nonDecimalOffsetEntry: 'entry-shape',
      outOfBoundsEntry: 'out-of-bounds',
    };
    for (const kind of MALFORMED_ASAR_HEADER_KINDS) {
      const dir = createFixtureDir({ 'bad.asar': MALFORMED_ASAR[kind]() });
      const archivePath = path.join(dir, 'bad.asar');
      let caught: unknown;
      try {
        await readAsarHeader(archivePath);
      } catch (error) {
        caught = error;
      }
      expect(caught, kind).toBeInstanceOf(AsarFormatError);
      expect((caught as AsarFormatError).reason, kind).toBe(reasonMap[kind]);
    }
    // out-of-bounds entry offset is a valid header; the entry is rejected at read time.
    const oobDir = createFixtureDir({ 'oob.asar': MALFORMED_ASAR.outOfBoundsEntry() });
    const header = await readAsarHeader(path.join(oobDir, 'oob.asar'));
    expect(header.entries).toHaveLength(1);
    expect(header.entries[0]).toMatchObject({
      type: 'file',
      path: 'escape.js',
      offset: 4096,
      size: 32,
    });
    expect(reasonMap.outOfBoundsEntry).toBe('out-of-bounds');
  });

  it('buildAsar helper accepts nested directories and produces deterministic bytes', () => {
    const entries = {
      'dist/main.js': 'main',
      'dist/nested/preload.js': 'preload',
      'index.html': '<html></html>',
    };
    const first = buildAsar(entries);
    const second = buildAsar(entries);
    expect(first.equals(second)).toBe(true);
    expect(buildAsarWithLayout(entries).entries.map((entry) => entry.path)).toEqual([
      'dist/main.js',
      'dist/nested/preload.js',
      'index.html',
    ]);
  });
});

describe('electron adapter descriptor and registry metadata', () => {
  it('declares kinds, tool metadata, compiled schema and detect() = 0', () => {
    expect(electronAdapter.id).toBe('electron');
    expect(electronAdapter.name).toBe('Electron app audit');
    expect(electronAdapter.description.length).toBeGreaterThan(20);
    expect(electronAdapter.externalTools).toEqual([]);
    expect(
      electronAdapter.targetKinds.map((kind) => ({ id: kind.id, source: kind.source })),
    ).toEqual([
      { id: 'electron-app', source: 'directory' },
      { id: 'asar-archive', source: 'file' },
    ]);
    for (const kind of electronAdapter.targetKinds) {
      expect(kind.label.length).toBeGreaterThan(0);
      expect(kind.description.length).toBeGreaterThan(0);
    }
    expect(electronAdapter.tools.map((tool) => tool.name)).toEqual(['electron_audit']);
    expect(electronAuditTool.readOnly).toBe(true);
    expect(electronAuditTool.description.length).toBeGreaterThan(100);
    expect(electronAuditTool.returns.length).toBeGreaterThan(200);
    expect(electronAuditTool.limitations.length).toBeGreaterThanOrEqual(5);
    for (const limitation of electronAuditTool.limitations) {
      expect(limitation.trim().length).toBeGreaterThan(0);
    }
    expect(checkSchemaCompiles(electronAuditTool.inputSchema)).toBeNull();
    expect(electronAuditTool.inputSchema['type']).toBe('object');
    expect(electronAuditTool.inputSchema['additionalProperties']).toBe(false);
    const properties = electronAuditTool.inputSchema['properties'] as Record<
      string,
      Record<string, unknown>
    >;
    expect(Object.keys(properties).sort()).toEqual([
      'maxAsarEntries',
      'maxAsarEntryBytes',
      'maxFileSizeBytes',
      'maxFiles',
      'maxTotalBytes',
      'rules',
    ]);
    expect(properties['target']).toBeUndefined();
    expect(properties['kind']).toBeUndefined();
    expect(properties['maxFiles']).toMatchObject({
      type: 'integer',
      minimum: 1,
      maximum: 5000,
      default: 1000,
    });
    expect(properties['maxFileSizeBytes']).toMatchObject({
      type: 'integer',
      minimum: 1024,
      maximum: 16777216,
      default: 2097152,
    });
    expect(properties['maxTotalBytes']).toMatchObject({
      type: 'integer',
      minimum: 1024,
      maximum: 67108864,
      default: 16777216,
    });
    expect(properties['maxAsarEntries']).toMatchObject({
      type: 'integer',
      minimum: 1,
      maximum: 10000,
      default: 2000,
    });
    expect(properties['maxAsarEntryBytes']).toMatchObject({
      type: 'integer',
      minimum: 1024,
      maximum: 16777216,
      default: 2097152,
    });
    for (const property of Object.values(properties)) {
      expect(typeof property['description']).toBe('string');
      expect(String(property['description']).length).toBeGreaterThan(0);
    }
    const rules = properties['rules'] as { oneOf: Array<Record<string, unknown>> };
    expect(rules.oneOf).toHaveLength(2);
    expect(rules.oneOf[0]).toMatchObject({ type: 'string', minLength: 1 });
    expect(rules.oneOf[1]).toMatchObject({
      type: 'array',
      minItems: 1,
      maxItems: 50,
      items: { type: 'string', minLength: 1 },
    });
    expect(electronAdapter.detect?.({ path: '/tmp/app.asar', raw: '/tmp/app.asar' })).toBe(0);
    expect(electronAdapter.detect?.({ path: '/tmp/app', raw: '/tmp/app' })).toBe(0);
    expect(registry.getAdapter('electron')).toBe(electronAdapter);
    const electronTools = registry.listTools('electron').map((record) => record.tool.name);
    expect(electronTools).toEqual(['electron_audit']);
  });

  it('does not hijack generic-file auto-detection when kind is omitted', async () => {
    const fixture = createAsarFixture(cleanAsarEntries(), 'clean.asar');
    const resolved = await registry.resolveForPath({ path: fixture.path, raw: fixture.path });
    expect(resolved.adapter.id).toBe('generic-strings');
    expect(resolved.kind.id).toBe('generic-file');
  });

  it('returns actionable errors for unknown tools and unsupported kinds', async () => {
    const dir = createFixtureDir(CLEAN_FILES);
    const context = {
      target: { path: dir, kind: 'electron-app', adapter: 'electron' },
      args: {},
      timestamp: '2026-06-15T12:00:00.000Z',
    };
    let caught: unknown;
    try {
      await electronAdapter.execute('electron_bogus', context);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    expect((caught as WardError).code).toBe('TOOL_NOT_FOUND');
    expect((caught as WardError).hint ?? '').toContain('electron_audit');

    const badContext = {
      ...context,
      target: { path: dir, kind: 'generic-file', adapter: 'electron' },
    };
    await expect(electronAdapter.execute('electron_audit', badContext)).rejects.toMatchObject({
      code: 'TARGET_UNSUPPORTED',
    });

    await expect(
      runTool(
        { target: dir, kind: 'electron-app', tool: 'website_audit', args: { rules: 'none' } },
        { registry, now: FIXED_NOW, version: VERSION },
      ),
    ).rejects.toMatchObject({ code: 'TOOL_NOT_FOUND' });
  });
});

describe('electron_audit on an unpacked electron-app directory', () => {
  it('detects every electron observation category on the vulnerable fixture', async () => {
    const dir = createFixtureDir(VULNERABLE_FILES);
    const result = await audit(dir, 'electron-app');
    expect(result.meta.adapter).toBe('electron');
    expect(result.meta.tool).toBe('electron_audit');
    expect(result.meta.target.kind).toBe('electron-app');
    expect(result.meta.timestamp).toBe('2026-06-15T12:00:00.000Z');
    expect(result.meta.wardVersion).toBe(VERSION);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(result.findings.map((finding) => finding.id)).toEqual(VULNERABLE_OBSERVATION_IDS);
    expect(result.data).toEqual({
      targetKind: 'electron-app',
      filesScanned: 6,
      filesSkipped: 0,
      bytesRead: totalByteLength(VULNERABLE_FILES),
      truncated: false,
      asarEntriesScanned: null,
      asarEntriesSkipped: null,
      observations: VULNERABLE_OBSERVATION_COUNTS,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });

    const main = VULNERABLE_FILES['dist/main.js']!;
    const preload = VULNERABLE_FILES['dist/preload.js']!;
    const renderer = VULNERABLE_FILES['dist/renderer.js']!;

    const webPreferencesPos = positionOf(main, 'webPreferences');
    const webPreferences = observation(result, 'electron_audit:obs:web-preferences-1');
    expect(webPreferences.kind).toBe('electron.web-preferences');
    expect(webPreferences.data).toEqual({
      file: 'dist/main.js',
      line: webPreferencesPos.line,
      column: webPreferencesPos.column,
      nodeIntegration: true,
      contextIsolation: false,
      sandbox: false,
      webSecurity: false,
      allowRunningInsecureContent: true,
      enableRemoteModule: true,
      preload: './preload.js',
    });
    expect(webPreferences.evidence).toHaveLength(1);
    expect(webPreferences.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'dist/main.js',
      location: webPreferencesPos,
    });
    expect(webPreferences.evidence[0]!.snippet).toContain('webPreferences');

    const cspMissing = observation(result, 'electron_audit:obs:csp-1');
    expect(cspMissing.kind).toBe('electron.html-csp');
    expect(cspMissing.data).toEqual({
      file: 'index.html',
      line: 1,
      column: 1,
      hasMetaCsp: false,
      content: null,
      hasUnsafeInline: false,
      hasWildcard: false,
    });
    const cspWeakPos = positionOf(VULNERABLE_FILES['weak.html']!, '<meta http-equiv');
    const cspWeak = observation(result, 'electron_audit:obs:csp-2');
    expect(cspWeak.data).toEqual({
      file: 'weak.html',
      line: cspWeakPos.line,
      column: cspWeakPos.column,
      hasMetaCsp: true,
      content: "default-src *; script-src 'self' 'unsafe-inline'",
      hasUnsafeInline: true,
      hasWildcard: true,
    });

    const bridgePos = positionOf(preload, 'contextBridge.exposeInMainWorld');
    const bridge = observation(result, 'electron_audit:obs:context-bridge-1');
    expect(bridge.kind).toBe('electron.context-bridge');
    expect(bridge.data).toEqual({
      file: 'dist/preload.js',
      line: bridgePos.line,
      column: bridgePos.column,
      apiName: 'api',
      exposesIpcRenderer: true,
      genericIpcPassthrough: true,
      dangerousModules: ['child_process', 'fs', 'shell'],
    });

    const navigation = observation(result, 'electron_audit:obs:navigation-1');
    expect(navigation.kind).toBe('electron.navigation');
    expect(navigation.data).toEqual({
      mainFiles: ['dist/main.js'],
      hasWillNavigate: false,
      hasWindowOpenHandler: false,
      hasPermissionRequestHandler: false,
      loadsHttpUrl: true,
    });
    expect(navigation.evidence).toHaveLength(1);
    expect(navigation.evidence[0]).toMatchObject({ kind: 'file', source: 'dist/main.js' });

    const openDynamicPos = positionOf(main, 'shell.openExternal(target)');
    const openDynamic = observation(result, 'electron_audit:obs:open-external-1');
    expect(openDynamic.kind).toBe('electron.open-external');
    expect(openDynamic.data).toEqual({
      file: 'dist/main.js',
      line: openDynamicPos.line,
      column: openDynamicPos.column,
      argument: 'target',
      isLiteral: false,
      literalUrlScheme: null,
    });
    const openLiteralPos = positionOf(main, "shell.openExternal('http://example.com/help')");
    const openLiteral = observation(result, 'electron_audit:obs:open-external-2');
    expect(openLiteral.data).toEqual({
      file: 'dist/main.js',
      line: openLiteralPos.line,
      column: openLiteralPos.column,
      argument: "'http://example.com/help'",
      isLiteral: true,
      literalUrlScheme: 'http',
    });

    const certFindings = observationsByIdPrefix(result, 'electron_audit:obs:cert-validation-');
    expect(
      certFindings.map((finding) => (finding.data as { indicator: string }).indicator),
    ).toEqual([
      'certificate-error-allow',
      'set-certificate-verify-proc-zero',
      'reject-unauthorized-false',
    ]);
    expect(certFindings.map((finding) => finding.data)).toEqual([
      {
        file: 'dist/main.js',
        line: positionOf(main, ".on('certificate-error'").line,
        column: positionOf(main, ".on('certificate-error'").column,
        indicator: 'certificate-error-allow',
      },
      {
        file: 'dist/main.js',
        line: positionOf(main, 'setCertificateVerifyProc').line,
        column: positionOf(main, 'setCertificateVerifyProc').column,
        indicator: 'set-certificate-verify-proc-zero',
      },
      {
        file: 'dist/main.js',
        line: positionOf(main, 'rejectUnauthorized: false').line,
        column: positionOf(main, 'rejectUnauthorized: false').column,
        indicator: 'reject-unauthorized-false',
      },
    ]);

    const autoUpdate = observation(result, 'electron_audit:obs:auto-update-1');
    expect(autoUpdate.kind).toBe('electron.auto-update');
    expect(autoUpdate.data).toEqual({
      files: ['dist/main.js', 'package.json'],
      feedUrl: 'http://updates.example.com/feed',
      feedScheme: 'http',
      allowDowngrade: true,
      hasSignatureVerification: false,
    });
    expect(autoUpdate.evidence.map((evidence) => evidence.kind)).toEqual(['file', 'file']);
    expect(autoUpdate.evidence.map((evidence) => evidence.source)).toEqual([
      'dist/main.js',
      'package.json',
    ]);

    const secretFindings = observationsByIdPrefix(result, 'electron_audit:obs:secret-');
    expect(
      secretFindings.map((finding) => (finding.data as { patternId: string }).patternId),
    ).toEqual([
      'aws-access-key',
      'google-api-key',
      'stripe-live-key',
      'github-token',
      'slack-token',
      'jwt',
      'generic-assignment',
      'private-key',
    ]);
    expect(
      secretFindings.map((finding) => (finding.data as { category: string }).category),
    ).toEqual([
      'cloud-key',
      'cloud-key',
      'cloud-key',
      'token',
      'token',
      'token',
      'generic',
      'private-key',
    ]);
    const secretExpectations: Array<{
      needle: string;
      raw: string;
      maskedValue: string;
      keyName?: string;
    }> = [
      {
        needle: FIXTURE_SECRETS.aws,
        raw: FIXTURE_SECRETS.aws,
        maskedValue: maskSecret(FIXTURE_SECRETS.aws),
      },
      {
        needle: FIXTURE_SECRETS.google,
        raw: FIXTURE_SECRETS.google,
        maskedValue: maskSecret(FIXTURE_SECRETS.google),
      },
      {
        needle: FIXTURE_SECRETS.stripe,
        raw: FIXTURE_SECRETS.stripe,
        maskedValue: maskSecret(FIXTURE_SECRETS.stripe),
      },
      {
        needle: FIXTURE_SECRETS.github,
        raw: FIXTURE_SECRETS.github,
        maskedValue: maskSecret(FIXTURE_SECRETS.github),
      },
      {
        needle: FIXTURE_SECRETS.slack,
        raw: FIXTURE_SECRETS.slack,
        maskedValue: maskSecret(FIXTURE_SECRETS.slack),
      },
      {
        needle: FIXTURE_SECRETS.jwt,
        raw: FIXTURE_SECRETS.jwt,
        maskedValue: maskSecret(FIXTURE_SECRETS.jwt),
      },
      {
        needle: 'apiKey =',
        raw: FIXTURE_SECRETS.genericValue,
        maskedValue: maskSecret(FIXTURE_SECRETS.genericValue),
        keyName: 'apiKey',
      },
      {
        needle: FIXTURE_PEM_HEADER,
        raw: FIXTURE_SECRETS.pemBody,
        maskedValue: FIXTURE_PEM_HEADER + ' <redacted>',
      },
    ];
    secretFindings.forEach((finding, index) => {
      const expected = secretExpectations[index]!;
      const data = finding.data as {
        file: string;
        line: number;
        column: number;
        maskedValue: string;
        label: string;
        keyName?: string;
      };
      const expectedPosition = positionOf(renderer, expected.needle);
      expect(data.file).toBe('dist/renderer.js');
      expect(data.line).toBe(expectedPosition.line);
      expect(data.column).toBe(expectedPosition.column);
      expect(data.maskedValue).toBe(expected.maskedValue);
      expect(data.maskedValue).not.toContain(expected.raw);
      expect(data.keyName).toBe(expected.keyName);
      expect(data.label.length).toBeGreaterThan(0);
      expect(finding.evidence[0]).toMatchObject({
        kind: 'location',
        source: 'dist/renderer.js',
        location: expectedPosition,
      });
      expect(finding.evidence[0]!.snippet ?? '').not.toContain(expected.raw);
      expect(finding.evidence[0]!.note ?? '').not.toContain(expected.raw);
    });

    const packageObservation = observation(result, 'electron_audit:obs:package');
    expect(packageObservation.kind).toBe('electron.package');
    expect(packageObservation.data).toEqual({
      file: 'package.json',
      valid: true,
      parseError: null,
      name: 'vuln-electron-app',
      version: '1.0.0',
      main: 'dist/main.js',
      electron: '^31.0.0',
      electronUpdater: '^6.1.0',
    });
    expect(packageObservation.evidence[0]).toMatchObject({ kind: 'json', source: 'package.json' });
    expect(packageObservation.evidence[0]!.snippet!.length).toBeLessThanOrEqual(200);

    expectSafeResult(result);
    expectValidRoundTrip(result);

    const second = await audit(dir, 'electron-app');
    expect(second.summary).toBe(result.summary);
    expect(second.findings).toEqual(result.findings);
    expect(second.data).toEqual(result.data);
    expect(second.limitations).toEqual(result.limitations);
    expect(result.summary).toContain('Electron audit (electron-app) finished: 6 file(s) scanned');
    expect(result.summary).toContain('secrets 8');
    expect(result.summary).toContain('20 observation(s) and 0 conclusion(s)');
  });

  it('reports only safe observations on the clean fixture and zero conclusions', async () => {
    const dir = createFixtureDir(CLEAN_FILES);
    const result = await audit(dir, 'electron-app');
    expect(result.findings.map((finding) => finding.id)).toEqual(CLEAN_OBSERVATION_IDS);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(result.data).toEqual({
      targetKind: 'electron-app',
      filesScanned: 4,
      filesSkipped: 0,
      bytesRead: totalByteLength(CLEAN_FILES),
      truncated: false,
      asarEntriesScanned: null,
      asarEntriesSkipped: null,
      observations: CLEAN_OBSERVATION_COUNTS,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });

    const main = CLEAN_FILES['dist/main.js']!;
    const preload = CLEAN_FILES['dist/preload.js']!;
    expect(observation(result, 'electron_audit:obs:web-preferences-1').data).toEqual({
      file: 'dist/main.js',
      line: positionOf(main, 'webPreferences').line,
      column: positionOf(main, 'webPreferences').column,
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      enableRemoteModule: false,
      preload: './preload.js',
    });
    expect(observation(result, 'electron_audit:obs:csp-1').data).toEqual({
      file: 'index.html',
      line: positionOf(CLEAN_FILES['index.html']!, '<meta http-equiv').line,
      column: positionOf(CLEAN_FILES['index.html']!, '<meta http-equiv').column,
      hasMetaCsp: true,
      content: "default-src 'self'; script-src 'self'",
      hasUnsafeInline: false,
      hasWildcard: false,
    });
    expect(observation(result, 'electron_audit:obs:context-bridge-1').data).toEqual({
      file: 'dist/preload.js',
      line: positionOf(preload, 'contextBridge.exposeInMainWorld').line,
      column: positionOf(preload, 'contextBridge.exposeInMainWorld').column,
      apiName: 'api',
      exposesIpcRenderer: false,
      genericIpcPassthrough: false,
      dangerousModules: [],
    });
    expect(observation(result, 'electron_audit:obs:navigation-1').data).toEqual({
      mainFiles: ['dist/main.js'],
      hasWillNavigate: true,
      hasWindowOpenHandler: true,
      hasPermissionRequestHandler: true,
      loadsHttpUrl: false,
    });
    expect(observation(result, 'electron_audit:obs:open-external-1').data).toEqual({
      file: 'dist/main.js',
      line: positionOf(main, "shell.openExternal('https://example.com/docs')").line,
      column: positionOf(main, "shell.openExternal('https://example.com/docs')").column,
      argument: "'https://example.com/docs'",
      isLiteral: true,
      literalUrlScheme: 'https',
    });
    expect(observation(result, 'electron_audit:obs:auto-update-1').data).toEqual({
      files: ['dist/main.js', 'package.json'],
      feedUrl: 'https://updates.example.com/feed',
      feedScheme: 'https',
      allowDowngrade: false,
      hasSignatureVerification: true,
    });
    expect(observationsByIdPrefix(result, 'electron_audit:obs:cert-validation-')).toEqual([]);
    expect(observationsByIdPrefix(result, 'electron_audit:obs:secret-')).toEqual([]);
    expect(observation(result, 'electron_audit:obs:package').data).toMatchObject({
      file: 'package.json',
      valid: true,
      name: 'clean-electron-app',
    });

    expectSafeResult(result);
    expectValidRoundTrip(result);

    // Default rule selection and explicit website pack produce zero conclusions.
    const withDefaultRules = await runTool(
      { target: dir, kind: 'electron-app', tool: 'electron_audit' },
      { registry, now: FIXED_NOW, version: VERSION },
    );
    expect(
      withDefaultRules.findings.every((finding) => finding.findingType === 'observation'),
    ).toBe(true);
    expect(withDefaultRules.data?.['rulesMatched']).toBe(0);
    const withWebsitePack = await audit(dir, 'electron-app', { rules: 'website' });
    expect(withWebsitePack.findings.every((finding) => finding.findingType === 'observation')).toBe(
      true,
    );
    expect(withWebsitePack.data?.['rulesMatched']).toBe(0);
    const rulePacks = withWebsitePack.data?.['rulePacks'] as Array<{ id: string }>;
    expect(rulePacks.map((pack) => pack.id)).toEqual(['website']);
    expect(Number(withWebsitePack.data?.['rulesEvaluated'])).toBeGreaterThan(0);
  });

  it('reports invalid args and unknown rule selections with INVALID_ARGUMENT', async () => {
    const dir = createFixtureDir(CLEAN_FILES);
    const invalidCases: Array<Record<string, unknown>> = [
      { rules: 'none', maxFiles: 0 },
      { rules: 'none', maxFiles: 5001 },
      { rules: 'none', maxFileSizeBytes: 1023 },
      { rules: 'none', maxFileSizeBytes: 16777217 },
      { rules: 'none', maxTotalBytes: 1023 },
      { rules: 'none', maxTotalBytes: 67108865 },
      { rules: 'none', maxAsarEntries: 0 },
      { rules: 'none', maxAsarEntries: 10001 },
      { rules: 'none', maxAsarEntryBytes: 1023 },
      { rules: 'none', maxAsarEntryBytes: 16777217 },
      { rules: 'none', maxFiles: 1.5 },
      { rules: 'none', maxFiles: '100' },
      { rules: 'none', extra: true },
      { rules: 'none', target: 'x' },
      { rules: 'none', kind: 'x' },
      { rules: 42 },
      { rules: '' },
      { rules: [] },
      { rules: ['none', 42] },
    ];
    for (const args of invalidCases) {
      await expect(audit(dir, 'electron-app', args as JsonObject)).rejects.toMatchObject({
        code: 'INVALID_ARGUMENT',
      });
    }

    let caught: unknown;
    try {
      await audit(dir, 'electron-app', { rules: 'electron.does-not-exist' });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(WardError);
    const error = caught as WardError;
    expect(error.code).toBe('INVALID_ARGUMENT');
    expect(error.hint ?? '').toContain('Available rule packs');
    expect(error.details).toMatchObject({ selection: 'electron.does-not-exist' });
  });
});

describe('electron_audit on an asar-archive file', () => {
  it('finds the same vulnerable observations with archive entry labels and line/column inside entries', async () => {
    const fixture = createAsarFixture(vulnerableAsarEntries(), 'app.asar');
    const result = await audit(fixture.path, 'asar-archive');
    const scannedTextEntries = Object.values(VULNERABLE_FILES);
    const expectedBytes = scannedTextEntries.reduce(
      (sum, content) => sum + Buffer.byteLength(content, 'utf8'),
      0,
    );
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(result.findings.map((finding) => finding.id)).toEqual(VULNERABLE_OBSERVATION_IDS);
    expect(result.data).toEqual({
      targetKind: 'asar-archive',
      filesScanned: 6,
      filesSkipped: 2,
      bytesRead: expectedBytes,
      truncated: false,
      asarEntriesScanned: 6,
      asarEntriesSkipped: 2,
      observations: VULNERABLE_OBSERVATION_COUNTS,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });

    const main = VULNERABLE_FILES['dist/main.js']!;
    const renderer = VULNERABLE_FILES['dist/renderer.js']!;
    const webPreferences = observation(result, 'electron_audit:obs:web-preferences-1');
    expect(webPreferences.data).toMatchObject({
      file: 'app.asar:dist/main.js',
      line: positionOf(main, 'webPreferences').line,
      column: positionOf(main, 'webPreferences').column,
    });
    expect(webPreferences.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'app.asar:dist/main.js',
    });
    const cspMissing = observation(result, 'electron_audit:obs:csp-1');
    expect(cspMissing.data).toMatchObject({ file: 'app.asar:index.html', hasMetaCsp: false });
    expect(cspMissing.evidence[0]).toMatchObject({
      kind: 'location',
      source: 'app.asar:index.html',
    });
    const cspWeak = observation(result, 'electron_audit:obs:csp-2');
    expect(cspWeak.data).toMatchObject({
      file: 'app.asar:weak.html',
      hasMetaCsp: true,
      hasUnsafeInline: true,
      hasWildcard: true,
    });
    const bridge = observation(result, 'electron_audit:obs:context-bridge-1');
    expect(bridge.data).toMatchObject({
      file: 'app.asar:dist/preload.js',
      apiName: 'api',
      exposesIpcRenderer: true,
      genericIpcPassthrough: true,
      dangerousModules: ['child_process', 'fs', 'shell'],
    });
    const navigation = observation(result, 'electron_audit:obs:navigation-1');
    expect(navigation.data).toEqual({
      mainFiles: ['app.asar:dist/main.js'],
      hasWillNavigate: false,
      hasWindowOpenHandler: false,
      hasPermissionRequestHandler: false,
      loadsHttpUrl: true,
    });
    expect(navigation.evidence.map((evidence) => evidence.source)).toEqual([
      'app.asar:dist/main.js',
    ]);
    const openDynamic = observation(result, 'electron_audit:obs:open-external-1');
    expect(openDynamic.data).toMatchObject({
      file: 'app.asar:dist/main.js',
      argument: 'target',
      isLiteral: false,
      literalUrlScheme: null,
    });
    const openLiteral = observation(result, 'electron_audit:obs:open-external-2');
    expect(openLiteral.data).toMatchObject({
      file: 'app.asar:dist/main.js',
      argument: "'http://example.com/help'",
      isLiteral: true,
      literalUrlScheme: 'http',
    });
    const certFindings = observationsByIdPrefix(result, 'electron_audit:obs:cert-validation-');
    expect(certFindings.map((finding) => (finding.data as { file: string }).file)).toEqual([
      'app.asar:dist/main.js',
      'app.asar:dist/main.js',
      'app.asar:dist/main.js',
    ]);
    expect(
      certFindings.map((finding) => (finding.data as { indicator: string }).indicator),
    ).toEqual([
      'certificate-error-allow',
      'set-certificate-verify-proc-zero',
      'reject-unauthorized-false',
    ]);
    const autoUpdate = observation(result, 'electron_audit:obs:auto-update-1');
    expect(autoUpdate.data).toEqual({
      files: ['app.asar:dist/main.js', 'app.asar:package.json'],
      feedUrl: 'http://updates.example.com/feed',
      feedScheme: 'http',
      allowDowngrade: true,
      hasSignatureVerification: false,
    });
    expect(autoUpdate.evidence.map((evidence) => evidence.source)).toEqual([
      'app.asar:dist/main.js',
      'app.asar:package.json',
    ]);
    const secretFindings = observationsByIdPrefix(result, 'electron_audit:obs:secret-');
    expect(secretFindings).toHaveLength(8);
    expect(secretFindings[0]!.data).toMatchObject({
      file: 'app.asar:dist/renderer.js',
      line: positionOf(renderer, FIXTURE_SECRETS.aws).line,
      column: positionOf(renderer, FIXTURE_SECRETS.aws).column,
      patternId: 'aws-access-key',
      maskedValue: maskSecret(FIXTURE_SECRETS.aws),
    });
    expect(secretFindings[7]!.data).toMatchObject({
      file: 'app.asar:dist/renderer.js',
      line: positionOf(renderer, FIXTURE_PEM_HEADER).line,
      column: positionOf(renderer, FIXTURE_PEM_HEADER).column,
      patternId: 'private-key',
      maskedValue: FIXTURE_PEM_HEADER + ' <redacted>',
    });
    for (const finding of secretFindings) {
      expect(finding.evidence[0]).toMatchObject({
        kind: 'location',
        source: 'app.asar:dist/renderer.js',
      });
    }
    const packageObservation = observation(result, 'electron_audit:obs:package');
    expect(packageObservation.data).toMatchObject({
      file: 'app.asar:package.json',
      valid: true,
      name: 'vuln-electron-app',
    });
    expect(packageObservation.evidence[0]).toMatchObject({
      kind: 'json',
      source: 'app.asar:package.json',
    });

    expect(result.limitations.some((line) => line.includes('under node_modules'))).toBe(true);
    expect(result.limitations.some((line) => line.includes('text-like file allowlist'))).toBe(true);
    expect(result.limitations.some((line) => line.includes('Stopped scanning ASAR entries'))).toBe(
      false,
    );
    expect(result.limitations.some((line) => line.includes('ASAR link entry(ies)'))).toBe(false);

    expectSafeResult(result);
    expect(serializeResult(result)).not.toContain(FIXTURE_SECRETS.nodeModules);
    expectValidRoundTrip(result);

    // No writes to the archive directory.
    expect(readdirSync(fixture.dir)).toEqual(['app.asar']);
    expect(readFileSync(fixture.path)).toEqual(fixture.buffer);

    const second = await audit(fixture.path, 'asar-archive');
    expect(second.summary).toBe(result.summary);
    expect(second.findings).toEqual(result.findings);
    expect(second.data).toEqual(result.data);
    expect(second.limitations).toEqual(result.limitations);
    expect(result.summary).toContain(
      'Electron audit (asar-archive) finished: 6 ASAR entry(ies) scanned and 2 skipped',
    );
  });

  it('reports zero conclusions on a clean ASAR archive', async () => {
    const fixture = createAsarFixture(cleanAsarEntries(), 'clean.asar');
    const result = await audit(fixture.path, 'asar-archive');
    expect(result.findings.map((finding) => finding.id)).toEqual(CLEAN_OBSERVATION_IDS);
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(result.data).toEqual({
      targetKind: 'asar-archive',
      filesScanned: 4,
      filesSkipped: 0,
      bytesRead: totalByteLength(CLEAN_FILES),
      truncated: false,
      asarEntriesScanned: 4,
      asarEntriesSkipped: 0,
      observations: CLEAN_OBSERVATION_COUNTS,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(observation(result, 'electron_audit:obs:web-preferences-1').data).toMatchObject({
      file: 'clean.asar:dist/main.js',
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      enableRemoteModule: false,
      preload: './preload.js',
    });
    expect(observation(result, 'electron_audit:obs:navigation-1').data).toEqual({
      mainFiles: ['clean.asar:dist/main.js'],
      hasWillNavigate: true,
      hasWindowOpenHandler: true,
      hasPermissionRequestHandler: true,
      loadsHttpUrl: false,
    });
    expect(observation(result, 'electron_audit:obs:auto-update-1').data).toEqual({
      files: ['clean.asar:dist/main.js', 'clean.asar:package.json'],
      feedUrl: 'https://updates.example.com/feed',
      feedScheme: 'https',
      allowDowngrade: false,
      hasSignatureVerification: true,
    });
    expect(observation(result, 'electron_audit:obs:package').data).toMatchObject({
      file: 'clean.asar:package.json',
      valid: true,
      name: 'clean-electron-app',
    });
    expectSafeResult(result);
    expectValidRoundTrip(result);

    const withDefaultRules = await runTool(
      { target: fixture.path, kind: 'asar-archive', tool: 'electron_audit' },
      { registry, now: FIXED_NOW, version: VERSION },
    );
    expect(
      withDefaultRules.findings.every((finding) => finding.findingType === 'observation'),
    ).toBe(true);
    expect(withDefaultRules.data?.['rulesMatched']).toBe(0);
  });

  it('skips link entries and binary text-like entries with limitation notes', async () => {
    const fixture = createAsarFixture(
      {
        'dist/app.js': 'const ok = true;\n',
        'dist/alias.js': { link: 'app.js' },
        'weird.js': Buffer.from([
          0x63, 0x6f, 0x6e, 0x73, 0x00, 0x74, 0x20, 0x78, 0x20, 0x3d, 0x20, 0x31, 0x3b,
        ]),
      },
      'mixed.asar',
    );
    const result = await audit(fixture.path, 'asar-archive');
    expect(result.data).toMatchObject({
      asarEntriesScanned: 1,
      asarEntriesSkipped: 2,
      filesScanned: 1,
      filesSkipped: 2,
      truncated: false,
      bytesRead: Buffer.byteLength('const ok = true;\n', 'utf8'),
    });
    expect(result.limitations.some((line) => line.includes('link entry(ies)'))).toBe(true);
    expect(result.limitations.some((line) => line.includes('binary ASAR entry(ies)'))).toBe(true);
    expectSafeResult(result);
  });

  it('skips unpacked ASAR entries without reading their archive data', async () => {
    const fixture = createAsarFixture(
      {
        'dist/app.js': 'const ok = true;\n',
        'native/module.js': {
          content: "const apiKey = '" + FIXTURE_SECRETS.aws + "';\n",
          unpacked: true,
        },
      },
      'unpacked.asar',
    );
    const result = await audit(fixture.path, 'asar-archive');
    expect(result.data).toMatchObject({
      asarEntriesScanned: 1,
      asarEntriesSkipped: 1,
      filesScanned: 1,
      filesSkipped: 1,
      truncated: false,
      bytesRead: Buffer.byteLength('const ok = true;\n', 'utf8'),
    });
    expect(result.findings).toEqual([]);
    expect(result.limitations.some((line) => line.includes('unpacked ASAR entry(ies)'))).toBe(true);
    expect(serializeResult(result)).not.toContain(FIXTURE_SECRETS.aws);
    expectSafeResult(result);
  });

  it('caps ASAR entries with maxAsarEntries and marks the run truncated', async () => {
    const fixture = createAsarFixture(
      {
        'a.js': 'const a = 1;\n',
        'b.js': 'const b = 2;\n',
        'c.js': 'const c = 3;\n',
      },
      'cap.asar',
    );
    const result = await audit(fixture.path, 'asar-archive', {
      rules: 'none',
      maxAsarEntries: 1,
    });
    expect(result.data).toMatchObject({
      asarEntriesScanned: 1,
      asarEntriesSkipped: 2,
      filesScanned: 1,
      filesSkipped: 2,
      truncated: true,
      bytesRead: Buffer.byteLength('const a = 1;\n', 'utf8'),
    });
    expect(result.limitations.some((line) => line.includes('maxAsarEntries=1 examined'))).toBe(
      true,
    );
    expect(result.findings).toEqual([]);
    expectSafeResult(result);
  });

  it('skips over-size ASAR entries without partial parsing', async () => {
    const bigContent =
      "const token = '" + FIXTURE_SECRETS.aws + "';\n// " + 'x'.repeat(2048) + '\n';
    const smallContent = 'const ok = true;\n';
    const fixture = createAsarFixture(
      {
        'big.js': bigContent,
        'small.js': smallContent,
      },
      'oversize.asar',
    );
    const result = await audit(fixture.path, 'asar-archive', {
      rules: 'none',
      maxAsarEntryBytes: 1024,
    });
    expect(result.data).toMatchObject({
      asarEntriesScanned: 1,
      asarEntriesSkipped: 1,
      filesScanned: 1,
      filesSkipped: 1,
      truncated: true,
      bytesRead: Buffer.byteLength(smallContent, 'utf8'),
      observations: {
        webPreferences: 0,
        csp: 0,
        contextBridge: 0,
        navigation: 0,
        openExternal: 0,
        certValidation: 0,
        autoUpdate: 0,
        secrets: 0,
      },
    });
    expect(
      result.limitations.some((line) => line.includes('larger than maxAsarEntryBytes=1024')),
    ).toBe(true);
    expect(result.limitations.some((line) => line.includes('not partially read'))).toBe(true);
    expect(result.findings).toEqual([]);
    expect(serializeResult(result)).not.toContain(FIXTURE_SECRETS.aws);
    expectSafeResult(result);
  });

  it('skips an out-of-bounds ASAR entry with truncated and a limitation', async () => {
    const dir = createFixtureDir({ 'oob.asar': MALFORMED_ASAR.outOfBoundsEntry() });
    const asarPath = path.join(dir, 'oob.asar');
    const result = await audit(asarPath, 'asar-archive');
    expect(result.data).toMatchObject({
      targetKind: 'asar-archive',
      filesScanned: 0,
      filesSkipped: 1,
      asarEntriesScanned: 0,
      asarEntriesSkipped: 1,
      bytesRead: 0,
      truncated: true,
    });
    expect(result.findings).toEqual([]);
    expect(result.limitations.some((line) => line.includes('outside the archive bounds'))).toBe(
      true,
    );
    expect(serializeResult(result)).not.toContain('"stack"');
    expectSafeResult(result);
  });

  it('rejects every malformed header with TARGET_REJECTED, hint and a safe error payload', async () => {
    for (const kind of MALFORMED_ASAR_HEADER_KINDS) {
      const dir = createFixtureDir({ 'bad.asar': MALFORMED_ASAR[kind]() });
      const asarPath = path.join(dir, 'bad.asar');
      let caught: unknown;
      try {
        await audit(asarPath, 'asar-archive');
      } catch (error) {
        caught = error;
      }
      expect(caught, kind).toBeInstanceOf(WardError);
      const error = caught as WardError;
      expect(error.code, kind).toBe('TARGET_REJECTED');
      expect(error.hint, kind).toBe(ASAR_INVALID_HINT);
      expect(error.details?.['reason'], kind).toEqual(expect.any(String));
      const payload = toErrorPayload(error);
      const serialized = JSON.stringify(payload);
      expect(serialized).not.toContain('stack');
      expect(serialized).not.toContain('    at ');
      expect(payload.error.code).toBe('TARGET_REJECTED');
      expect(payload.error.hint).toBe(ASAR_INVALID_HINT);
      const validation = await electronAdapter.validateTarget({
        path: asarPath,
        kind: 'asar-archive',
        raw: asarPath,
      });
      expect(validation.ok, kind).toBe(false);
      if (!validation.ok) {
        expect(validation.error.code).toBe('TARGET_REJECTED');
        expect(validation.error.hint).toBe(ASAR_INVALID_HINT);
      }
    }
  });
});

describe('electron_audit directory guardrails', () => {
  it('skips node_modules, VCS metadata and non-text/binary assets in electron-app', async () => {
    const dir = createFixtureDir({
      ...VULNERABLE_FILES,
      ...NODE_MODULES_EVIL_FILES,
      ...GIT_HOOK_EVIL_FILES,
      'assets/logo.png': LOGO_PNG_BYTES,
    });
    const result = await audit(dir, 'electron-app');
    expect(result.data).toMatchObject({
      filesScanned: 6,
      filesSkipped: 1,
      truncated: false,
      observations: VULNERABLE_OBSERVATION_COUNTS,
    });
    expect(serializeResult(result)).not.toContain(FIXTURE_SECRETS.nodeModules);
    expect(result.limitations.some((line) => line.includes('other file(s)'))).toBe(true);
    expect(result.limitations.some((line) => line.includes('node_modules'))).toBe(true);
    expectSafeResult(result);
  });

  it('does not follow symbolic links and reports them in limitations', async () => {
    const outside = createFixtureDir({
      'secret.js': "const apiKey = '" + FIXTURE_SECRETS.genericValue + "';\n",
    });
    const dir = createFixtureDir({ 'dist/main.js': 'const ok = true;\n' });
    symlinkSync(path.join(outside, 'secret.js'), path.join(dir, 'linked-secret.js'));
    symlinkSync(outside, path.join(dir, 'linked-dir'));
    const result = await audit(dir, 'electron-app');
    expect(result.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 2,
      truncated: false,
    });
    expect(observationsByIdPrefix(result, 'electron_audit:obs:secret-')).toEqual([]);
    expect(result.limitations.some((line) => line.includes('Skipped 2 symbolic link(s)'))).toBe(
      true,
    );
    expect(serializeResult(result)).not.toContain(FIXTURE_SECRETS.genericValue);
    expectSafeResult(result);
  });

  it('skips binary text-like files and over-size files without partial parsing', async () => {
    const binaryDir = createFixtureDir({
      'dist/main.js': 'const ok = true;\n',
      'binary.js': Buffer.from([0x63, 0x00, 0x6f, 0x64, 0x65]),
    });
    const binaryResult = await audit(binaryDir, 'electron-app');
    expect(binaryResult.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 1,
      truncated: false,
      bytesRead: Buffer.byteLength('const ok = true;\n', 'utf8'),
    });
    expect(binaryResult.limitations.some((line) => line.includes('Skipped 1 binary file(s)'))).toBe(
      true,
    );

    const bigFile = "const token = '" + FIXTURE_SECRETS.aws + "';\n// " + 'x'.repeat(2048) + '\n';
    const largeDir = createFixtureDir({
      'dist/main.js': 'const ok = true;\n',
      'big.js': bigFile,
    });
    const largeResult = await audit(largeDir, 'electron-app', {
      rules: 'none',
      maxFileSizeBytes: 1024,
    });
    expect(largeResult.data).toMatchObject({
      filesScanned: 1,
      filesSkipped: 1,
      truncated: true,
      observations: {
        webPreferences: 0,
        csp: 0,
        contextBridge: 0,
        navigation: 0,
        openExternal: 0,
        certValidation: 0,
        autoUpdate: 0,
        secrets: 0,
      },
    });
    expect(largeResult.limitations.some((line) => line.includes('maxFileSizeBytes=1024'))).toBe(
      true,
    );
    expect(serializeResult(largeResult)).not.toContain(FIXTURE_SECRETS.aws);
    expectSafeResult(largeResult);
  });

  it('enforces maxFiles and maxTotalBytes caps', async () => {
    const maxFilesDir = createFixtureDir({
      'a.js': 'const a = 1;\n',
      'b.js': 'const b = 2;\n',
      'c.ts': 'const c = 3;\n',
    });
    const maxFilesResult = await audit(maxFilesDir, 'electron-app', {
      rules: 'none',
      maxFiles: 1,
    });
    expect(maxFilesResult.data).toMatchObject({
      filesScanned: 1,
      truncated: true,
      bytesRead: Buffer.byteLength('const a = 1;\n', 'utf8'),
    });
    expect(maxFilesResult.limitations.some((line) => line.includes('maxFiles limit'))).toBe(true);

    const fileA = 'const a = "' + 'a'.repeat(590) + '";\n';
    const fileB = 'const b = "' + 'b'.repeat(590) + '";\n';
    expect(Buffer.byteLength(fileA, 'utf8')).toBeLessThanOrEqual(1024);
    expect(Buffer.byteLength(fileA, 'utf8') + Buffer.byteLength(fileB, 'utf8')).toBeGreaterThan(
      1024,
    );
    const maxTotalDir = createFixtureDir({ 'a.js': fileA, 'b.js': fileB });
    const maxTotalResult = await audit(maxTotalDir, 'electron-app', {
      rules: 'none',
      maxTotalBytes: 1024,
    });
    expect(maxTotalResult.data).toMatchObject({
      filesScanned: 1,
      truncated: true,
      bytesRead: Buffer.byteLength(fileA, 'utf8'),
    });
    expect(maxTotalResult.limitations.some((line) => line.includes('maxTotalBytes=1024'))).toBe(
      true,
    );
  });

  it('handles malformed package.json with a parse-error observation and limitation', async () => {
    const brokenDir = createFixtureDir({
      'package.json': '{ "name": "broken", ',
      'dist/main.js': 'const ok = true;\n',
    });
    const brokenResult = await audit(brokenDir, 'electron-app');
    const brokenPackage = observation(brokenResult, 'electron_audit:obs:package');
    expect(brokenPackage.data).toMatchObject({
      file: 'package.json',
      valid: false,
      name: null,
      version: null,
      main: null,
      electron: null,
      electronUpdater: null,
    });
    expect(typeof (brokenPackage.data as { parseError?: unknown }).parseError).toBe('string');
    expect(
      brokenResult.limitations.some((line) => line.startsWith('package.json could not be parsed')),
    ).toBe(true);
    expectSafeResult(brokenResult);

    const arrayDir = createFixtureDir({
      'package.json': '[]',
      'dist/main.js': 'const ok = true;\n',
    });
    const arrayResult = await audit(arrayDir, 'electron-app');
    expect(observation(arrayResult, 'electron_audit:obs:package').data).toMatchObject({
      valid: false,
      parseError: 'package.json root is not a JSON object',
    });

    const noPackageDir = createFixtureDir({ 'dist/main.js': 'const ok = true;\n' });
    const noPackageResult = await audit(noPackageDir, 'electron-app');
    expect(
      noPackageResult.findings.some((finding) => finding.id === 'electron_audit:obs:package'),
    ).toBe(false);
  });

  it('rejects missing, wrong-type and unreadable targets in validateTarget and runTool', async () => {
    const dir = createFixtureDir({ ...CLEAN_FILES, 'bad.asar': MALFORMED_ASAR.invalidJson() });
    const badAsar = path.join(dir, 'bad.asar');
    const missing = path.join(dir, 'does-not-exist');

    const missingDir = await electronAdapter.validateTarget({
      path: missing,
      kind: 'electron-app',
      raw: missing,
    });
    expect(missingDir.ok).toBe(false);
    if (!missingDir.ok) expect(missingDir.error.code).toBe('TARGET_NOT_FOUND');

    const missingAsar = await electronAdapter.validateTarget({
      path: missing,
      kind: 'asar-archive',
      raw: missing,
    });
    expect(missingAsar.ok).toBe(false);
    if (!missingAsar.ok) expect(missingAsar.error.code).toBe('TARGET_NOT_FOUND');

    const fileAsDir = await electronAdapter.validateTarget({
      path: badAsar,
      kind: 'electron-app',
      raw: badAsar,
    });
    expect(fileAsDir.ok).toBe(false);
    if (!fileAsDir.ok) expect(fileAsDir.error.code).toBe('TARGET_REJECTED');

    const dirAsAsar = await electronAdapter.validateTarget({
      path: dir,
      kind: 'asar-archive',
      raw: dir,
    });
    expect(dirAsAsar.ok).toBe(false);
    if (!dirAsAsar.ok) expect(dirAsAsar.error.code).toBe('TARGET_REJECTED');

    const unknownKind = await electronAdapter.validateTarget({
      path: dir,
      kind: 'nope',
      raw: dir,
    });
    expect(unknownKind.ok).toBe(false);
    if (!unknownKind.ok) expect(unknownKind.error.code).toBe('TARGET_UNSUPPORTED');

    await expect(audit(missing, 'electron-app')).rejects.toMatchObject({
      code: 'TARGET_NOT_FOUND',
    });
    await expect(audit(missing, 'asar-archive')).rejects.toMatchObject({
      code: 'TARGET_NOT_FOUND',
    });
    await expect(audit(path.join(dir, 'index.html'), 'electron-app')).rejects.toMatchObject({
      code: 'TARGET_REJECTED',
    });
    await expect(audit(dir, 'asar-archive')).rejects.toMatchObject({ code: 'TARGET_NOT_A_FILE' });
  });

  it('rejects unreadable directories and archive files in validateTarget', async () => {
    if (typeof process.getuid === 'function' && process.getuid() === 0) return;
    const dir = createFixtureDir({ 'dist/main.js': 'const ok = true;\n' });
    const archive = createAsarFixture(cleanAsarEntries(), 'clean.asar');
    chmodSync(dir, 0o000);
    chmodSync(archive.path, 0o000);
    try {
      const dirValidation = await electronAdapter.validateTarget({
        path: dir,
        kind: 'electron-app',
        raw: dir,
      });
      expect(dirValidation.ok).toBe(false);
      if (!dirValidation.ok) {
        expect(dirValidation.error.code).toBe('TARGET_REJECTED');
        expect(dirValidation.error.hint ?? '').toContain('permissions');
      }
      const asarValidation = await electronAdapter.validateTarget({
        path: archive.path,
        kind: 'asar-archive',
        raw: archive.path,
      });
      expect(asarValidation.ok).toBe(false);
      if (!asarValidation.ok) {
        expect(asarValidation.error.code).toBe('TARGET_REJECTED');
        expect(asarValidation.error.hint ?? '').toContain('permissions');
      }
    } finally {
      chmodSync(dir, 0o700);
      chmodSync(archive.path, 0o600);
    }
  });
});
