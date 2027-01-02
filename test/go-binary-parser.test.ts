import { mkdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  DEFAULT_MAX_MODULES,
  GO_BUILDINFO_MAGIC,
  GoBinaryParseError,
  inspectGoBinary,
  isGoBinaryParseError,
  parseGoBinaryBuffer,
  parseGoBinarySource,
  peRvaToFileOffset,
  resolveGoBinaryOptions,
} from '../src/adapters/go-binary/parser.js';
import type {
  GoBinaryByteSource,
  GoBinaryParseOptions,
  GoBinaryParseResult,
} from '../src/adapters/go-binary/parser.js';
import { isLocalReplacePath, parseModInfo } from '../src/adapters/go-binary/modinfo.js';
import {
  ALL_FIXTURE_RAW_SECRETS,
  DEFAULT_MODINFO,
  FIXTURE_RAW_SECRETS,
  FIXTURE_TOOLCHAIN,
  buildElfFixture,
  buildFatMachOFixture,
  buildMachOFixture,
  buildPeFixture,
  cleanupGoBinaryTempDir,
  createGoBinaryTempDir,
  encodeBuildInfo,
  encodeBuildInfoHeader,
  encodeLegacyBuildInfo,
  encodeUvarint,
  writeGoBinaryFixture,
} from './go-binary-fixtures.js';

const utf8 = (buffer: Buffer, offset: number, length: number): string =>
  buffer.subarray(offset, offset + length).toString('utf8');

function expectFieldMatchesBuffer(
  buffer: Buffer,
  sectionOffset: number,
  field: { offset: number; length: number; sectionOffset: number; value: string },
): void {
  expect(utf8(buffer, field.offset, field.length)).toBe(field.value);
  expect(field.sectionOffset).toBe(field.offset - sectionOffset);
}

function expectDefaultParsed(
  buffer: Buffer,
  result: GoBinaryParseResult,
  expectations: {
    toolchain?: string;
    ptrSize: 4 | 8;
    flags: number;
    endianness: 'little' | 'big';
  },
): void {
  const toolchain = expectations.toolchain ?? FIXTURE_TOOLCHAIN;
  expect(result.toolchain.value).toBe(toolchain);
  expect(result.toolchain.truncated).toBe(false);
  expectFieldMatchesBuffer(buffer, result.sectionOffset, result.toolchain);

  // Header bytes and offsets.
  expect(result.header.offset).toBe(result.fileOffset);
  expect(result.header.length).toBe(32);
  expect(result.header.ptrSize).toBe(expectations.ptrSize);
  expect(result.header.flags).toBe(expectations.flags);
  expect(result.header.endianness).toBe(expectations.endianness);
  expect(result.header.inline).toBe(true);
  expect(result.header.ptrSizeOffset).toBe(result.fileOffset + 14);
  expect(result.header.flagsOffset).toBe(result.fileOffset + 15);
  expect(result.header.reservedOffset).toBe(result.fileOffset + 16);
  expect(result.header.reservedLength).toBe(16);
  expect(buffer.subarray(result.fileOffset, result.fileOffset + 14)).toEqual(GO_BUILDINFO_MAGIC);
  expect(buffer[result.header.ptrSizeOffset]).toBe(expectations.ptrSize);
  expect(buffer[result.header.flagsOffset]).toBe(expectations.flags);
  expect(buffer.subarray(result.header.reservedOffset, result.header.reservedOffset + 16)).toEqual(
    Buffer.alloc(16),
  );

  // Modinfo range and consumed length.
  expect(result.modinfoPresent).toBe(true);
  expect(result.modinfo.present).toBe(true);
  const declaredModinfoBytes = Buffer.byteLength(DEFAULT_MODINFO, 'utf8');
  expect(result.modinfo.declaredLength).toBe(declaredModinfoBytes);
  expect(result.modinfo.length).toBe(declaredModinfoBytes);
  expect(result.modinfo.truncated).toBe(false);
  expect(result.modinfo.offset).not.toBeNull();
  expect(result.modinfo.sectionOffset).not.toBeNull();
  if (result.modinfo.offset !== null && result.modinfo.sectionOffset !== null) {
    expectFieldMatchesBuffer(buffer, result.sectionOffset, {
      offset: result.modinfo.offset,
      length: result.modinfo.length,
      sectionOffset: result.modinfo.sectionOffset,
      value: DEFAULT_MODINFO,
    });
  }
  const expectedLength =
    32 +
    encodeUvarint(Buffer.byteLength(toolchain, 'utf8')).length +
    Buffer.byteLength(toolchain, 'utf8') +
    encodeUvarint(declaredModinfoBytes).length +
    declaredModinfoBytes;
  expect(result.length).toBe(expectedLength);
  expect(result.length).toBeLessThanOrEqual(result.sectionSize);

  // Package path and modules.
  expect(result.packagePath).not.toBeNull();
  expectFieldMatchesBuffer(buffer, result.sectionOffset, result.packagePath!);
  expect(result.packagePath!.value).toBe('github.com/example/ward-demo/cmd/demo');

  expect(result.modules.map((entry) => entry.role)).toEqual([
    'main',
    'dependency',
    'dependency',
    'dependency',
    'replace',
    'dependency',
    'replace',
  ]);
  expect(result.mainModule).toBe(result.modules[0]);
  expect(result.mainModule?.path).toBe('github.com/example/ward-demo');
  expect(result.mainModule?.version).toBe('(devel)');
  expect(result.mainModule?.sum).toBeNull();
  expect(result.mainModule?.replaced).toBe(false);
  expect(result.mainModule?.localPath).toBe(false);
  const localDep = result.modules[3];
  expect(localDep?.role).toBe('dependency');
  expect(localDep?.path).toBe('github.com/example/local-dep');
  expect(localDep?.version).toBe('v0.0.0');
  expect(localDep?.sum).toBe('h1:MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A=');
  expect(localDep?.replaced).toBe(true);
  const upstream = result.modules[5];
  expect(upstream?.path).toBe('github.com/example/upstream');
  expect(upstream?.replaced).toBe(true);
  const localReplace = result.modules[4];
  expect(localReplace?.role).toBe('replace');
  expect(localReplace?.path).toBe('../local-dep');
  expect(localReplace?.version).toBe('');
  expect(localReplace?.sum).toBeNull();
  expect(localReplace?.localPath).toBe(true);
  expect(localReplace?.replaces?.path).toBe('github.com/example/local-dep');
  const forkReplace = result.modules[6];
  expect(forkReplace?.path).toBe('github.com/example/fork');
  expect(forkReplace?.version).toBe('v1.0.1');
  expect(forkReplace?.sum).toBe('h1:c2Vjb25kLXJlcGxhY2Utc3VtMTIzNDU2Nzg5YWJjZGVm');
  expect(forkReplace?.localPath).toBe(false);
  expect(forkReplace?.replaces?.path).toBe('github.com/example/upstream');

  for (const moduleRecord of result.modules) {
    expect(moduleRecord.truncated).toBe(false);
    expect(moduleRecord.sectionOffset).toBe(moduleRecord.offset - result.sectionOffset);
    expectFieldMatchesBuffer(buffer, result.sectionOffset, {
      offset: moduleRecord.fields.path.offset,
      length: moduleRecord.fields.path.length,
      sectionOffset: moduleRecord.fields.path.sectionOffset,
      value: moduleRecord.path,
    });
    expectFieldMatchesBuffer(buffer, result.sectionOffset, {
      offset: moduleRecord.fields.version.offset,
      length: moduleRecord.fields.version.length,
      sectionOffset: moduleRecord.fields.version.sectionOffset,
      value: moduleRecord.version,
    });
    const line = utf8(buffer, moduleRecord.offset, moduleRecord.length);
    expect(line.length).toBe(moduleRecord.length);
    const expectedPrefix =
      moduleRecord.role === 'main'
        ? 'mod\t'
        : moduleRecord.role === 'dependency'
          ? 'dep\t'
          : '=>\t';
    expect(line.startsWith(expectedPrefix)).toBe(true);
    expect(
      line.includes(
        moduleRecord.role === 'replace'
          ? `\t${moduleRecord.version}`
          : `${moduleRecord.path}\t${moduleRecord.version}`,
      ),
    ).toBe(true);
    if (moduleRecord.fields.sum !== null) {
      expectFieldMatchesBuffer(buffer, result.sectionOffset, moduleRecord.fields.sum);
    }
  }

  // Replace list.
  expect(result.replaces).toHaveLength(2);
  expect(result.replaces[0]).toMatchObject({
    originalRole: 'dependency',
    originalPath: 'github.com/example/local-dep',
    originalVersion: 'v0.0.0',
    targetPath: '../local-dep',
    targetVersion: '',
    targetSum: null,
    localPath: true,
    truncated: false,
  });
  expect(result.replaces[1]).toMatchObject({
    originalPath: 'github.com/example/upstream',
    originalVersion: 'v1.0.0',
    targetPath: 'github.com/example/fork',
    targetVersion: 'v1.0.1',
    targetSum: 'h1:c2Vjb25kLXJlcGxhY2Utc3VtMTIzNDU2Nzg5YWJjZGVm',
    localPath: false,
    truncated: false,
  });
  for (const replace of result.replaces) {
    expect(replace.sectionOffset).toBe(replace.offset - result.sectionOffset);
    expect(utf8(buffer, replace.offset, replace.length).startsWith('=>\t')).toBe(true);
    expectFieldMatchesBuffer(buffer, result.sectionOffset, replace.targetPathRange);
    expectFieldMatchesBuffer(buffer, result.sectionOffset, replace.targetVersionRange);
    if (replace.targetSumRange !== null) {
      expectFieldMatchesBuffer(buffer, result.sectionOffset, replace.targetSumRange);
    }
  }

  // Build settings, including retained unknown keys and raw secret-like values.
  expect(result.settings).toHaveLength(14);
  const settingsByKey = new Map(result.settings.map((setting) => [setting.key, setting]));
  expect(settingsByKey.get('-trimpath')?.value).toBe('true');
  expect(settingsByKey.get('-buildmode')?.value).toBe('exe');
  expect(settingsByKey.get('-compiler')?.value).toBe('gc');
  expect(settingsByKey.get('CGO_ENABLED')?.value).toBe('0');
  expect(settingsByKey.get('GOOS')?.value).toBe('linux');
  expect(settingsByKey.get('GOARCH')?.value).toBe('amd64');
  expect(settingsByKey.get('GOAMD64')?.value).toBe('v1');
  expect(settingsByKey.get('GOARM')?.value).toBe('7');
  expect(settingsByKey.get('vcs.revision')?.value).toBe('0123456789abcdef0123456789abcdef01234567');
  expect(settingsByKey.get('vcs.time')?.value).toBe('2026-01-02T03:04:05Z');
  expect(settingsByKey.get('vcs.modified')?.value).toBe('false');
  expect(settingsByKey.get('custom.unknown.setting')?.value).toBe('kept-value');
  expect(settingsByKey.get('-ldflags')?.value).toBe(
    `-s -w -X main.token=${FIXTURE_RAW_SECRETS.ldflagsAws}`,
  );
  expect(settingsByKey.get('custom.password')?.value).toBe(FIXTURE_RAW_SECRETS.settingPassword);
  for (const setting of result.settings) {
    expect(setting.truncated).toBe(false);
    expect(setting.sectionOffset).toBe(setting.offset - result.sectionOffset);
    expect(setting.keySectionOffset).toBe(setting.keyOffset - result.sectionOffset);
    expect(setting.valueSectionOffset).toBe(setting.valueOffset - result.sectionOffset);
    expect(utf8(buffer, setting.offset, setting.length)).toBe(
      `build\t${setting.key}=${setting.value}`,
    );
    expect(utf8(buffer, setting.keyOffset, setting.keyLength)).toBe(setting.key);
    expect(utf8(buffer, setting.valueOffset, setting.valueLength)).toBe(setting.value);
  }
  expect(result.parseErrors).toEqual([]);
  expect(result.truncated).toBe(false);
  // Parser core preserves raw values; PR 7-2 performs redaction/masking.
  expect(JSON.stringify(result)).toContain(FIXTURE_RAW_SECRETS.ldflagsAws);
}

describe('go-binary parser: ELF', () => {
  it.each([
    { label: 'ELF64 LE', bits: 64 as const, endianness: 'little' as const },
    { label: 'ELF64 BE', bits: 64 as const, endianness: 'big' as const },
    { label: 'ELF32 LE', bits: 32 as const, endianness: 'little' as const },
    { label: 'ELF32 BE', bits: 32 as const, endianness: 'big' as const },
  ])('parses $label with accurate offsets', async ({ bits, endianness }) => {
    const fixture = buildElfFixture({ bits, endianness });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.container).toBe('elf');
    expect(result.format).toBe('elf');
    expect(result.bits).toBe(bits);
    expect(result.endianness).toBe(endianness);
    expect(result.section).toBe('.go.buildinfo');
    expect(result.sectionSource).toBe('named-section');
    expect(result.sectionOffset).toBe(fixture.buildInfoOffset);
    expect(result.sectionSize).toBe(
      encodeBuildInfo({ ptrSize: bits === 64 ? 8 : 4, endianness }).length,
    );
    expect(result.fileOffset).toBe(fixture.buildInfoOffset);
    expect(result.sliceIndex).toBeUndefined();
    expect(result.slices).toBeUndefined();
    expect(result.parseErrors).toEqual([]);
    expect(result.truncated).toBe(false);
    expectDefaultParsed(fixture.buffer, result, {
      ptrSize: bits === 64 ? 8 : 4,
      flags: endianness === 'big' ? 3 : 2,
      endianness,
    });
  });

  it('accepts a section name mismatch via bounded magic fallback', async () => {
    const fixture = buildElfFixture({ sectionName: '.not.buildinfo' });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.section).toBeNull();
    expect(result.sectionSource).toBe('fallback-scan');
    expect(result.sectionOffset).toBe(fixture.buildInfoOffset);
    expect(result.fileOffset).toBe(fixture.buildInfoOffset);
    expect(result.sectionSize).toBe(fixture.buffer.length - fixture.buildInfoOffset);
    expectDefaultParsed(fixture.buffer, result, {
      ptrSize: 8,
      flags: 2,
      endianness: 'little',
    });
  });

  it('finds buildinfo without section headers using fallback scan', async () => {
    const fixture = buildElfFixture({ includeSectionHeaders: false });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.section).toBeNull();
    expect(result.sectionSource).toBe('fallback-scan');
    expect(result.sectionOffset).toBe(fixture.buildInfoOffset);
    expect(result.fileOffset).toBe(fixture.buildInfoOffset);
    expectDefaultParsed(fixture.buffer, result, {
      ptrSize: 8,
      flags: 2,
      endianness: 'little',
    });
  });

  it('reports empty modinfo and omitted modinfo varint without failing', async () => {
    const emptyModinfo = buildElfFixture({
      buildInfo: encodeBuildInfo({ modinfo: '', ptrSize: 8, endianness: 'little' }),
    });
    const emptyResult = await parseGoBinaryBuffer(emptyModinfo.buffer);
    expect(emptyResult.toolchain.value).toBe(FIXTURE_TOOLCHAIN);
    expect(emptyResult.modinfoPresent).toBe(false);
    expect(emptyResult.modinfo.present).toBe(false);
    expect(emptyResult.modinfo.offset).toBeNull();
    expect(emptyResult.modinfo.sectionOffset).toBeNull();
    expect(emptyResult.modinfo.declaredLength).toBe(0);
    expect(emptyResult.modinfo.length).toBe(0);
    expect(emptyResult.modules).toEqual([]);
    expect(emptyResult.replaces).toEqual([]);
    expect(emptyResult.settings).toEqual([]);
    expect(emptyResult.packagePath).toBeNull();
    expect(emptyResult.mainModule).toBeNull();
    expect(emptyResult.parseErrors).toEqual([]);
    expect(emptyResult.truncated).toBe(false);

    const omittedModinfo = buildElfFixture({
      buildInfo: encodeBuildInfo({ omitModinfo: true, ptrSize: 8 }),
    });
    const omittedResult = await parseGoBinaryBuffer(omittedModinfo.buffer);
    expect(omittedResult.modinfoPresent).toBe(false);
    expect(omittedResult.modinfo.declaredLength).toBeNull();
    expect(omittedResult.modinfo.length).toBe(0);
    expect(omittedResult.parseErrors).toEqual([]);
    expect(omittedResult.truncated).toBe(false);
  });

  it('parses a modinfo string without a trailing newline', async () => {
    const fixture = buildElfFixture({
      buildInfo: encodeBuildInfo({
        modinfo: 'path\tgithub.com/example/oneline\nbuild\t-trimpath=true',
      }),
    });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.packagePath?.value).toBe('github.com/example/oneline');
    expect(result.settings).toHaveLength(1);
    expect(result.settings[0]).toMatchObject({ key: '-trimpath', value: 'true' });
    expect(result.parseErrors).toEqual([]);
  });

  it('tolerates newer Go modinfo 16-byte framing', async () => {
    const prefix = Buffer.from('3077af0c9274080241e1c107e6d618e6', 'hex');
    const suffix = Buffer.from('f932433186182072008242104116d8f2', 'hex');
    const framed = Buffer.concat([prefix, Buffer.from(DEFAULT_MODINFO, 'utf8'), suffix]);
    const version = Buffer.from(FIXTURE_TOOLCHAIN, 'utf8');
    const raw = Buffer.concat([
      encodeBuildInfoHeader({ ptrSize: 8, endianness: 'little' }),
      encodeUvarint(version.length),
      version,
      encodeUvarint(framed.length),
      framed,
    ]);
    const rawFixture = buildElfFixture({ buildInfo: raw });
    const result = await parseGoBinaryBuffer(rawFixture.buffer);
    expect(result.toolchain.value).toBe(FIXTURE_TOOLCHAIN);
    expect(result.packagePath?.value).toBe('github.com/example/ward-demo/cmd/demo');
    expect(result.mainModule?.path).toBe('github.com/example/ward-demo');
    expect(result.settings).toHaveLength(14);
    expect(result.parseErrors).toEqual([]);
  });

  it('supports ELF extended section numbering (SHN_XINDEX)', async () => {
    const fixture = buildElfFixture();
    const buffer = Buffer.from(fixture.buffer);
    buffer.writeBigUInt64LE(3n, fixture.shoff + 32); // sh0.sh_size = section count
    buffer.writeUInt32LE(1, fixture.shoff + 40); // sh0.sh_link = shstrndx
    buffer.writeUInt16LE(0, 60); // e_shnum = 0 (extended)
    buffer.writeUInt16LE(0xffff, 62); // e_shstrndx = SHN_XINDEX
    const result = await parseGoBinaryBuffer(buffer);
    expect(result.section).toBe('.go.buildinfo');
    expect(result.sectionSource).toBe('named-section');
    expect(result.sectionOffset).toBe(fixture.buildInfoOffset);
    expectDefaultParsed(buffer, result, {
      ptrSize: 8,
      flags: 2,
      endianness: 'little',
    });
  });

  it('is deterministic for identical input', async () => {
    const fixture = buildElfFixture();
    const first = await parseGoBinaryBuffer(fixture.buffer);
    const second = await parseGoBinaryBuffer(fixture.buffer);
    expect(JSON.stringify(second)).toBe(JSON.stringify(first));
  });
});

describe('go-binary parser: Mach-O and fat Mach-O', () => {
  it.each([
    { label: 'Mach-O64 LE', bits: 64 as const, endianness: 'little' as const },
    { label: 'Mach-O64 BE', bits: 64 as const, endianness: 'big' as const },
    { label: 'Mach-O32 LE', bits: 32 as const, endianness: 'little' as const },
    { label: 'Mach-O32 BE', bits: 32 as const, endianness: 'big' as const },
  ])('parses $label with __go_buildinfo', async ({ bits, endianness }) => {
    const fixture = buildMachOFixture({ bits, endianness });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.container).toBe('macho');
    expect(result.format).toBe('macho');
    expect(result.bits).toBe(bits);
    expect(result.endianness).toBe(endianness);
    expect(result.section).toBe('__go_buildinfo');
    expect(result.sectionSource).toBe('named-section');
    expect(result.sectionOffset).toBe(fixture.buildInfoOffset);
    expect(result.fileOffset).toBe(fixture.buildInfoOffset);
    expect(result.sectionSize).toBe(fixture.buffer.length - fixture.buildInfoOffset);
    expect(result.sliceIndex).toBeUndefined();
    expect(result.slices).toBeUndefined();
    expectDefaultParsed(fixture.buffer, result, {
      ptrSize: bits === 64 ? 8 : 4,
      flags: endianness === 'big' ? 3 : 2,
      endianness,
    });
  });

  it('falls back to magic scan when load commands or section names are absent', async () => {
    const noCommands = buildMachOFixture({ includeLoadCommands: false });
    const noCommandsResult = await parseGoBinaryBuffer(noCommands.buffer);
    expect(noCommandsResult.section).toBeNull();
    expect(noCommandsResult.sectionSource).toBe('fallback-scan');
    expect(noCommandsResult.sectionOffset).toBe(noCommands.buildInfoOffset);
    expect(noCommandsResult.fileOffset).toBe(noCommands.buildInfoOffset);
    expectDefaultParsed(noCommands.buffer, noCommandsResult, {
      ptrSize: 8,
      flags: 2,
      endianness: 'little',
    });

    const wrongSection = buildMachOFixture({ sectionName: '.text' });
    const wrongSectionResult = await parseGoBinaryBuffer(wrongSection.buffer);
    expect(wrongSectionResult.section).toBeNull();
    expect(wrongSectionResult.sectionSource).toBe('fallback-scan');
    expect(wrongSectionResult.fileOffset).toBe(wrongSection.buildInfoOffset);
  });

  it.each([
    { label: 'big-endian 32-bit arch table', endianness: 'big' as const, arch64: false },
    { label: 'little-endian 32-bit arch table', endianness: 'little' as const, arch64: false },
    { label: 'big-endian 64-bit arch table', endianness: 'big' as const, arch64: true },
    { label: 'little-endian 64-bit arch table', endianness: 'little' as const, arch64: true },
  ])('parses fat Mach-O slices ($label)', async ({ endianness, arch64 }) => {
    const sliceOneModinfo = 'path\tgithub.com/example/slice-arm64\nbuild\tGOARCH=arm64\n';
    const fixture = buildFatMachOFixture({
      endianness,
      arch64,
      slices: [
        {
          bits: 64,
          cputype: 0x01000007,
          cpusubtype: 3,
          buildInfoOptions: { toolchain: FIXTURE_TOOLCHAIN },
        },
        {
          bits: 64,
          cputype: 0x0100000c,
          cpusubtype: 0,
          buildInfoOptions: { toolchain: 'go1.23.4', modinfo: sliceOneModinfo },
        },
      ],
    });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.container).toBe('macho-fat');
    expect(result.format).toBe('macho');
    expect(result.sliceIndex).toBe(0);
    expect(result.arch).toBe('x86_64');
    expect(result.cputype).toBe(0x01000007);
    expect(result.cpusubtype).toBe(3);
    expect(result.bits).toBe(64);
    expect(result.endianness).toBe('little');
    expect(result.fileOffset).toBe(fixture.buildInfoOffsets[0]);
    expect(result.section).toBe('__go_buildinfo');
    expectDefaultParsed(fixture.buffer, result, {
      ptrSize: 8,
      flags: 2,
      endianness: 'little',
    });
    expect(result.slices).toHaveLength(2);
    const first = result.slices![0];
    const second = result.slices![1];
    expect(first).toMatchObject({
      sliceIndex: 0,
      arch: 'x86_64',
      offset: fixture.sliceOffsets[0],
      size: expect.any(Number),
      bits: 64,
      endianness: 'little',
      section: '__go_buildinfo',
      sectionSource: 'named-section',
      fileOffset: fixture.buildInfoOffsets[0],
      skippedReason: null,
      moduleCount: 7,
      settingCount: 14,
      replaceCount: 2,
      parseErrorCount: 0,
      truncated: false,
    });
    expect(first?.toolchain?.value).toBe(FIXTURE_TOOLCHAIN);
    expect(second).toMatchObject({
      sliceIndex: 1,
      arch: 'arm64',
      offset: fixture.sliceOffsets[1],
      bits: 64,
      endianness: 'little',
      section: '__go_buildinfo',
      sectionSource: 'named-section',
      fileOffset: fixture.buildInfoOffsets[1],
      skippedReason: null,
      moduleCount: 0,
      settingCount: 1,
      replaceCount: 0,
      parseErrorCount: 0,
      truncated: false,
    });
    expect(second?.toolchain?.value).toBe('go1.23.4');
    expect(second?.buildInfo?.packagePath?.value).toBe('github.com/example/slice-arm64');
    expect(second?.buildInfo?.settings[0]).toMatchObject({ key: 'GOARCH', value: 'arm64' });
    // Every second-slice offset must be absolute in the fat file.
    const secondToolchain = second!.toolchain!;
    expect(secondToolchain.offset).toBe(fixture.buildInfoOffsets[1]! + 32 + 1);
    expect(utf8(fixture.buffer, secondToolchain.offset, secondToolchain.length)).toBe('go1.23.4');
    const secondSetting = second!.buildInfo!.settings[0]!;
    expect(utf8(fixture.buffer, secondSetting.offset, secondSetting.length)).toBe(
      'build\tGOARCH=arm64',
    );
    expect(secondSetting.sectionOffset).toBe(
      secondSetting.offset - second!.buildInfo!.sectionOffset,
    );
  });

  it('selects the first fat slice with buildinfo when an earlier slice has none', async () => {
    const fixture = buildFatMachOFixture({
      slices: [
        {
          bits: 64,
          cputype: 0x01000007,
          buildInfo: null,
          includeBuildInfoSection: false,
        },
        {
          bits: 64,
          cputype: 0x0100000c,
          cpusubtype: 0,
          buildInfoOptions: { toolchain: 'go1.24.0' },
        },
      ],
    });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.container).toBe('macho-fat');
    expect(result.sliceIndex).toBe(1);
    expect(result.arch).toBe('arm64');
    expect(result.toolchain.value).toBe('go1.24.0');
    expect(result.fileOffset).toBe(fixture.buildInfoOffsets[1]);
    expect(result.slices).toHaveLength(2);
    expect(result.slices![0]).toMatchObject({
      sliceIndex: 0,
      arch: 'x86_64',
      skippedReason: 'no-buildinfo',
      buildInfo: null,
      section: null,
    });
    expect(result.slices![0]?.skippedMessage).toContain('No Go build information');
    expect(result.slices![1]?.skippedReason).toBeNull();
    expect(result.slices![1]?.buildInfo?.modules).toHaveLength(7);
    expectDefaultParsed(fixture.buffer, result, {
      toolchain: 'go1.24.0',
      ptrSize: 8,
      flags: 2,
      endianness: 'little',
    });
  });

  it('skips a malformed fat slice and parses the valid slice', async () => {
    const fixture = buildFatMachOFixture({
      slices: [
        { bits: 64, cputype: 0x01000007 },
        {
          bits: 64,
          cputype: 0x0100000c,
          buildInfoOptions: { toolchain: 'go1.25.1' },
        },
      ],
    });
    // Corrupt the first slice's Mach-O magic.
    fixture.buffer.fill(0, fixture.sliceOffsets[0]!, fixture.sliceOffsets[0]! + 4);
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.sliceIndex).toBe(1);
    expect(result.arch).toBe('arm64');
    expect(result.toolchain.value).toBe('go1.25.1');
    expect(result.slices![0]).toMatchObject({
      sliceIndex: 0,
      skippedReason: 'malformed-container',
      buildInfo: null,
    });
    expect(result.slices![0]?.skippedMessage).toContain('magic');
    expect(result.slices![1]?.skippedReason).toBeNull();
  });

  it('reports no-buildinfo for fat Mach-O when no slice has buildinfo', async () => {
    const fixture = buildFatMachOFixture({
      slices: [
        { bits: 64, buildInfo: null, includeBuildInfoSection: false },
        { bits: 64, buildInfo: null, includeBuildInfoSection: false },
      ],
    });
    await expect(parseGoBinaryBuffer(fixture.buffer)).rejects.toMatchObject({
      name: 'GoBinaryParseError',
      code: 'no-buildinfo',
      reason: 'no-buildinfo',
      details: {
        detail: 'no-slice-buildinfo',
        format: 'macho-fat',
        slices: [
          { sliceIndex: 0, code: 'no-buildinfo', detail: 'magic-not-found' },
          { sliceIndex: 1, code: 'no-buildinfo', detail: 'magic-not-found' },
        ],
      },
    });
  });

  it('reports malformed fat headers and slice bounds', async () => {
    await expect(
      parseGoBinaryBuffer(
        buildFatMachOFixture({
          slices: [{ bits: 64 }],
          nfatOverride: 0,
        }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'empty-fat-container' },
    });
    await expect(
      parseGoBinaryBuffer(
        buildFatMachOFixture({
          slices: [{ bits: 64 }],
          nfatOverride: 5000,
        }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'too-many-slices' },
    });
    await expect(
      parseGoBinaryBuffer(
        buildFatMachOFixture({
          slices: [{ bits: 64 }],
          sliceOffsetsOverride: [0x7fffffff],
        }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'slice-out-of-bounds' },
    });
    await expect(
      parseGoBinaryBuffer(buildFatMachOFixture({ slices: [{ bits: 64 }], truncateTo: 4 }).buffer),
    ).rejects.toMatchObject({ code: 'truncated-container', details: { detail: 'fat-header' } });
    await expect(
      parseGoBinaryBuffer(
        buildFatMachOFixture({ slices: [{ bits: 64 }, { bits: 64 }], truncateTo: 12 }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'truncated-container',
      details: { detail: 'fat-arch-table-truncated' },
    });
  });

  it('reports malformed Mach-O load command and section bounds', async () => {
    await expect(
      parseGoBinaryBuffer(buildMachOFixture({ truncateTo: 16 }).buffer),
    ).rejects.toMatchObject({ code: 'truncated-container', details: { detail: 'macho-header' } });
    await expect(
      parseGoBinaryBuffer(buildMachOFixture({ sizeofcmdsOverride: 1000 }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'load-command-size-mismatch' },
    });
    await expect(
      parseGoBinaryBuffer(buildMachOFixture({ ncmdsOverride: 5000 }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'too-many-load-commands' },
    });
    await expect(
      parseGoBinaryBuffer(buildMachOFixture({ sectionOffsetOverride: 0x7fffffff }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'section-out-of-bounds' },
    });
    await expect(
      parseGoBinaryBuffer(buildMachOFixture({ sectionSizeOverride: 0 }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'empty-section' },
    });
    // Declared sizeofcmds extending past the file end.
    const truncatedCommands = buildMachOFixture({ sizeofcmdsOverride: 0x10000 });
    await expect(parseGoBinaryBuffer(truncatedCommands.buffer)).rejects.toMatchObject({
      code: 'truncated-container',
      details: { detail: 'load-commands-truncated' },
    });
    expect(buildMachOFixture().buffer.length).toBeGreaterThan(0);
  });

  it('reports no-buildinfo for a Mach-O without the magic', async () => {
    const fixture = buildMachOFixture({
      buildInfo: null,
      includeLoadCommands: false,
      includeBuildInfoSection: false,
    });
    await expect(parseGoBinaryBuffer(fixture.buffer)).rejects.toMatchObject({
      code: 'no-buildinfo',
      details: { format: 'macho' },
    });
  });
});

describe('go-binary parser: PE', () => {
  it.each([
    { label: 'PE32+ (64-bit)', bits: 64 as const, leadingPad: 24 },
    { label: 'PE32 (32-bit)', bits: 32 as const, leadingPad: 0 },
  ])('parses $label buildinfo inside a section', async ({ bits, leadingPad }) => {
    const fixture = buildPeFixture({ bits, leadingPad });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.container).toBe('pe');
    expect(result.format).toBe('pe');
    expect(result.bits).toBe(bits);
    expect(result.endianness).toBe('little');
    expect(result.section).toBe('.data');
    expect(result.sectionSource).toBe('fallback-scan');
    expect(result.sectionOffset).toBe(fixture.buildInfoSectionRawOffset);
    expect(result.sectionSize).toBe(fixture.buildInfoSectionRawSize);
    expect(result.fileOffset).toBe(fixture.buildInfoOffset);
    expect(result.fileOffset).toBe(fixture.buildInfoSectionRawOffset + leadingPad);
    expectDefaultParsed(fixture.buffer, result, {
      ptrSize: bits === 64 ? 8 : 4,
      flags: 2,
      endianness: 'little',
    });
    expect(result.toolchain.sectionOffset).toBe(leadingPad + 33);
  });

  it('uses dedicated section-name matching when present', async () => {
    const fixture = buildPeFixture({ bits: 64, sectionName: '.go.buil' });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.section).toBe('.go.buil');
    expect(result.sectionSource).toBe('named-section');
    expect(result.sectionOffset).toBe(fixture.buildInfoSectionRawOffset);
    expect(result.fileOffset).toBe(fixture.buildInfoSectionRawOffset);
    expect(result.sectionSize).toBe(fixture.buildInfoSectionRawSize);
    expectDefaultParsed(fixture.buffer, result, {
      ptrSize: 8,
      flags: 2,
      endianness: 'little',
    });
  });

  it('falls back to raw file scan when no section table exists', async () => {
    const fixture = buildPeFixture({
      bits: 64,
      includeText: false,
      includeBuildInfoSection: false,
    });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.section).toBeNull();
    expect(result.sectionSource).toBe('fallback-scan');
    expect(result.sectionOffset).toBe(fixture.buildInfoOffset);
    expect(result.fileOffset).toBe(fixture.buildInfoOffset);
    expectDefaultParsed(fixture.buffer, result, {
      ptrSize: 8,
      flags: 2,
      endianness: 'little',
    });
  });

  it('maps PE RVAs to file offsets', () => {
    const sections = [
      { name: '.text', virtualSize: 0x40, virtualAddress: 0x1000, rawSize: 0x40, rawOffset: 0x200 },
      {
        name: '.data',
        virtualSize: 0x200,
        virtualAddress: 0x2000,
        rawSize: 0x180,
        rawOffset: 0x400,
      },
    ];
    expect(peRvaToFileOffset(sections, 0x200, 0x1000, 0x10)).toBe(0x10);
    expect(peRvaToFileOffset(sections, 0x200, 0x1000, 0x1010)).toBe(0x210);
    expect(peRvaToFileOffset(sections, 0x200, 0x1000, 0x2020)).toBe(0x420);
    // Virtual-only tail of a section is not backed by file bytes.
    expect(peRvaToFileOffset(sections, 0x200, 0x1000, 0x2190)).toBeNull();
    expect(peRvaToFileOffset(sections, 0x200, 0x1000, 0x3000)).toBeNull();
    expect(peRvaToFileOffset(sections, 0x200, 0x1000, -1)).toBeNull();
  });

  it('reports PE malformed headers and no-buildinfo', async () => {
    await expect(
      parseGoBinaryBuffer(buildPeFixture({ truncateTo: 32 }).buffer),
    ).rejects.toMatchObject({ code: 'truncated-container', details: { detail: 'pe-dos-header' } });
    await expect(
      parseGoBinaryBuffer(buildPeFixture({ signatureOverride: Buffer.from('XXXX') }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'invalid-pe-signature' },
    });
    await expect(
      parseGoBinaryBuffer(buildPeFixture({ optionalMagicOverride: 0x999 }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'invalid-optional-magic' },
    });
    await expect(
      parseGoBinaryBuffer(buildPeFixture({ numberOfSectionsOverride: 5000 }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'too-many-sections' },
    });
    await expect(
      parseGoBinaryBuffer(buildPeFixture({ sectionRawOffsetOverride: 0x7fffffff }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'section-out-of-bounds' },
    });
    await expect(
      parseGoBinaryBuffer(buildPeFixture({ truncateTo: 70 }).buffer),
    ).rejects.toMatchObject({ code: 'truncated-container', details: { detail: 'pe-header' } });
    const noBuildInfo = buildPeFixture({ buildInfo: null });
    await expect(parseGoBinaryBuffer(noBuildInfo.buffer)).rejects.toMatchObject({
      code: 'no-buildinfo',
      details: { format: 'pe' },
    });
  });
});

describe('go-binary parser: buildinfo and modinfo edge cases', () => {
  it('parses non-trimmed secret-like settings and keys/values containing =', async () => {
    const modinfo = [
      'path\tgithub.com/example/edge',
      'build\t-ldflags=-s -X main.a=b=c -X main.token=TOPSECRETVALUE123',
      'build\tcustom.empty=',
      'build\tcustom.unknown.flag=value',
    ].join('\n');
    const fixture = buildElfFixture({ buildInfo: encodeBuildInfo({ modinfo }) });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.settings.map((entry) => [entry.key, entry.value])).toEqual([
      ['-ldflags', '-s -X main.a=b=c -X main.token=TOPSECRETVALUE123'],
      ['custom.empty', ''],
      ['custom.unknown.flag', 'value'],
    ]);
    for (const setting of result.settings) {
      expect(utf8(fixture.buffer, setting.offset, setting.length)).toBe(
        `build\t${setting.key}=${setting.value}`,
      );
      expectFieldMatchesBuffer(fixture.buffer, result.sectionOffset, {
        offset: setting.keyOffset,
        length: setting.keyLength,
        sectionOffset: setting.keySectionOffset,
        value: setting.key,
      });
      expectFieldMatchesBuffer(fixture.buffer, result.sectionOffset, {
        offset: setting.valueOffset,
        length: setting.valueLength,
        sectionOffset: setting.valueSectionOffset,
        value: setting.value,
      });
    }
    expect(result.parseErrors).toEqual([]);
  });

  it('records malformed, duplicate, unknown and orphan modinfo lines', async () => {
    const lines = [
      'path\tgithub.com/example/dup',
      'path\tgithub.com/example/ignored',
      'mod\tgithub.com/example/main\t(devel)\t',
      'mod\tgithub.com/example/other\t(devel)\t',
      'dep\tonly-path',
      'dep\ta\tb\th1:x\textra',
      'dep\tgithub.com/example/good\tv1.0.0\th1:good',
      'build\tmissing-equals',
      'build\t=empty-key',
      'unknown\topaque-value',
      'no-tab-line',
      '=>\t../orphan\t\t',
    ];
    const modinfo = `${lines.join('\n')}\n`;
    const fixture = buildElfFixture({ buildInfo: encodeBuildInfo({ modinfo }) });
    const result = await parseGoBinaryBuffer(fixture.buffer);
    expect(result.packagePath?.value).toBe('github.com/example/dup');
    expect(result.mainModule?.path).toBe('github.com/example/main');
    expect(result.modules.map((entry) => [entry.role, entry.path])).toEqual([
      ['main', 'github.com/example/main'],
      ['dependency', 'github.com/example/good'],
    ]);
    expect(result.replaces).toEqual([]);
    expect(result.settings).toEqual([]);
    expect(result.parseErrors.map((entry) => entry.code)).toEqual([
      'duplicate-record', // duplicate path
      'duplicate-record', // duplicate mod
      'malformed-record', // dep only-path
      'malformed-record', // dep too many fields
      'malformed-record', // build missing =
      'malformed-record', // build empty key
      'unknown-record',
      'malformed-record', // no tab
      'orphan-replace',
    ]);
    for (const errorRecord of result.parseErrors) {
      expect(errorRecord.length).toBeGreaterThan(0);
      expect(errorRecord.sectionOffset).toBe(errorRecord.offset - result.sectionOffset);
      expect(lines).toContain(utf8(fixture.buffer, errorRecord.offset, errorRecord.length));
      expect(errorRecord.message.length).toBeLessThanOrEqual(240);
    }
    expect(result.truncated).toBe(false);
  });

  it('classifies local replacement paths', () => {
    for (const value of [
      '.',
      '..',
      './local',
      '../local',
      '.\\local',
      '..\\local',
      '/abs/local',
      '\\\\server\\share',
      'C:\\local',
      'C:/local',
    ]) {
      expect(isLocalReplacePath(value), value).toBe(true);
    }
    for (const value of ['github.com/example/fork', 'example.com/mod@v1', 'foo/bar']) {
      expect(isLocalReplacePath(value), value).toBe(false);
    }
  });

  it('reports pre-Go 1.18 pointer layout as unsupported', async () => {
    const fixture = buildElfFixture({ buildInfo: encodeLegacyBuildInfo({ ptrSize: 8 }) });
    const error = await parseGoBinaryBuffer(fixture.buffer).catch((caught: unknown) => caught);
    expect(isGoBinaryParseError(error)).toBe(true);
    const parseError = error as GoBinaryParseError;
    expect(parseError.code).toBe('pre-go-1.18-layout');
    expect(parseError.reason).toBe('pre-go-1.18-layout');
    expect(parseError.hint).toContain('Go 1.18');
    expect(parseError.details).toMatchObject({
      detail: 'inline-flag-unset',
      offset: fixture.buildInfoOffset + 15,
      length: 1,
    });
    expect(parseError.message).toContain('pre-Go 1.18');
  });

  it('reports malformed buildinfo headers, strings and uvarints', async () => {
    const badMagic = Buffer.from([0xff, 0x20, ...Buffer.from('Go buildinf?', 'latin1')]);
    expect(badMagic.length).toBe(14);
    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({ buildInfo: encodeBuildInfo({ magic: badMagic }) }).buffer,
      ),
    ).rejects.toMatchObject({ code: 'malformed-buildinfo', details: { detail: 'bad-magic' } });

    const invalidPtr = encodeBuildInfo();
    invalidPtr[14] = 6;
    await expect(
      parseGoBinaryBuffer(buildElfFixture({ buildInfo: invalidPtr }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'invalid-ptr-size' },
    });

    await expect(
      parseGoBinaryBuffer(buildElfFixture({ buildInfo: encodeBuildInfo({ flags: 0x0a }) }).buffer),
    ).rejects.toMatchObject({ code: 'malformed-buildinfo', details: { detail: 'invalid-flags' } });

    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({ buildInfo: encodeBuildInfo({ toolchain: '' }) }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'empty-toolchain' },
    });

    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({ buildInfo: encodeBuildInfo({ truncateTo: 10 }) }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'truncated-header' },
    });
    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({ buildInfo: encodeBuildInfo({ truncateTo: 20 }) }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'truncated-header' },
    });
    const versionCut = encodeBuildInfo();
    const versionLength = Buffer.byteLength(FIXTURE_TOOLCHAIN, 'utf8');
    const versionDataStart = 32 + encodeUvarint(versionLength).length;
    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({ buildInfo: versionCut.subarray(0, versionDataStart + 3) }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'truncated-string' },
    });
    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({
          buildInfo: Buffer.concat([
            encodeBuildInfoHeader(),
            Buffer.from([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80]),
          ]),
        }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'uvarint-overflow' },
    });
    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({
          buildInfo: Buffer.concat([encodeBuildInfoHeader(), Buffer.from([0x80])]),
        }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'truncated-uvarint' },
    });
    const versionBytes = Buffer.from(FIXTURE_TOOLCHAIN, 'utf8');
    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({
          buildInfo: Buffer.concat([
            encodeBuildInfoHeader(),
            encodeUvarint(versionBytes.length),
            versionBytes,
            encodeUvarint(1000),
            Buffer.from('short'),
          ]),
        }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'truncated-modinfo' },
    });
    await expect(
      parseGoBinaryBuffer(
        buildElfFixture({
          buildInfo: Buffer.concat([
            encodeBuildInfoHeader(),
            encodeUvarint(versionBytes.length),
            versionBytes,
            Buffer.from([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]),
          ]),
        }).buffer,
      ),
    ).rejects.toMatchObject({
      code: 'malformed-buildinfo',
      details: { detail: 'uvarint-overflow' },
    });
  });

  it('honors maxBuildInfoBytes without reading past the budget', async () => {
    const modinfoStart =
      32 +
      encodeUvarint(Buffer.byteLength(FIXTURE_TOOLCHAIN, 'utf8')).length +
      Buffer.byteLength(FIXTURE_TOOLCHAIN, 'utf8') +
      encodeUvarint(Buffer.byteLength(DEFAULT_MODINFO, 'utf8')).length;
    const firstLines = DEFAULT_MODINFO.split('\n');
    const prefixText = `${firstLines.slice(0, 3).join('\n')}\n`; // path + mod + dep alpha
    const budget = modinfoStart + Buffer.byteLength(prefixText, 'utf8') + 5;
    const fixture = buildElfFixture();
    const source = fixture.buffer;
    const reads: Array<{ offset: number; length: number }> = [];
    const spy: GoBinaryByteSource = {
      size: source.length,
      async read(offset, length) {
        reads.push({ offset, length });
        return source.subarray(offset, offset + length);
      },
    };
    const result = await parseGoBinaryBuffer(source, { maxBuildInfoBytes: budget });
    expect(reads).toEqual([]);
    expect(result.truncated).toBe(true);
    expect(result.modinfoPresent).toBe(true);
    expect(result.modinfo.truncated).toBe(true);
    expect(result.modinfo.declaredLength).toBe(Buffer.byteLength(DEFAULT_MODINFO, 'utf8'));
    expect(result.modinfo.length).toBe(Buffer.byteLength(prefixText, 'utf8') + 5);
    expect(result.packagePath?.value).toBe('github.com/example/ward-demo/cmd/demo');
    expect(result.mainModule?.path).toBe('github.com/example/ward-demo');
    expect(result.modules.map((entry) => entry.role)).toEqual(['main', 'dependency']);
    expect(result.settings).toEqual([]);
    expect(result.parseErrors.map((entry) => entry.code)).toEqual([
      'truncated-modinfo',
      'unterminated-record',
    ]);
    expect(result.parseErrors[0]?.offset).toBe(
      fixture.buildInfoOffset + modinfoStart + Buffer.byteLength(prefixText, 'utf8') + 5,
    );

    const spyResult = await parseGoBinarySource(spy, { maxBuildInfoBytes: budget });
    expect(spyResult.truncated).toBe(true);
    // Buildinfo content reads stop at the declared byte budget (other reads
    // such as the section header table start after the buildinfo section).
    expect(
      reads.some(
        (entry) =>
          entry.offset >= fixture.buildInfoOffset &&
          entry.offset < fixture.buildInfoOffset + budget,
      ),
    ).toBe(true);
    for (const entry of reads) {
      if (
        entry.offset >= fixture.buildInfoOffset &&
        entry.offset < fixture.buildInfoOffset + budget
      ) {
        expect(entry.offset + entry.length).toBeLessThanOrEqual(fixture.buildInfoOffset + budget);
      }
    }

    await expect(
      parseGoBinaryBuffer(fixture.buffer, { maxBuildInfoBytes: 36 }),
    ).rejects.toMatchObject({
      code: 'buildinfo-too-large',
      details: { limit: 36 },
    });
  });

  it('honors maxModules and maxFieldLength caps', async () => {
    const fixture = buildElfFixture();
    const capped = await parseGoBinaryBuffer(fixture.buffer, { maxModules: 2 });
    expect(capped.modules.map((entry) => entry.role)).toEqual(['main', 'dependency']);
    expect(capped.modules[1]?.path).toBe('github.com/example/alpha');
    expect(capped.settings).toHaveLength(14);
    expect(capped.parseErrors).toEqual([]);
    expect(capped.truncated).toBe(true);

    const longPath = `github.com/example/${'p'.repeat(80)}`;
    const longValue = `v${'a'.repeat(120)}`;
    const modinfo = `path\t${longPath}\nmod\tgithub.com/example/main\t(devel)\t\ndep\t${longPath}\t${longValue}\th1:x\nbuild\tcustom.long=${'b'.repeat(100)}\n`;
    const longFixture = buildElfFixture({ buildInfo: encodeBuildInfo({ modinfo }) });
    const truncated = await parseGoBinaryBuffer(longFixture.buffer, { maxFieldLength: 20 });
    expect(truncated.truncated).toBe(true);
    expect(truncated.packagePath?.truncated).toBe(true);
    expect(truncated.packagePath?.value).toBe(longPath.slice(0, 20));
    expect(truncated.packagePath?.length).toBe(Buffer.byteLength(longPath, 'utf8'));
    const dep = truncated.modules.find((entry) => entry.role === 'dependency');
    expect(dep?.truncated).toBe(true);
    expect(dep?.path).toBe(longPath.slice(0, 20));
    expect(dep?.version).toBe(longValue.slice(0, 20));
    expect(utf8(longFixture.buffer, dep!.fields.path.offset, dep!.fields.path.length)).toBe(
      longPath,
    );
    expect(utf8(longFixture.buffer, dep!.fields.version.offset, dep!.fields.version.length)).toBe(
      longValue,
    );
    const setting = truncated.settings[0];
    expect(setting?.truncated).toBe(true);
    expect(setting?.value).toBe('b'.repeat(20));
    expect(utf8(longFixture.buffer, setting!.valueOffset, setting!.valueLength)).toBe(
      'b'.repeat(100),
    );
    expect(truncated.parseErrors).toEqual([]);
  });

  it('validates parser options', () => {
    expect(resolveGoBinaryOptions()).toEqual({
      maxModules: DEFAULT_MAX_MODULES,
      maxBuildInfoBytes: 4 * 1024 * 1024,
      maxFieldLength: 4096,
      maxFallbackScanBytes: 64 * 1024 * 1024,
    });
    expect(() => resolveGoBinaryOptions({ maxModules: 0 })).toThrow(GoBinaryParseError);
    expect(() => resolveGoBinaryOptions({ maxModules: 1.5 })).toThrowError(
      /Invalid maxModules option/,
    );
    expect(() => resolveGoBinaryOptions({ maxBuildInfoBytes: 31 })).toThrowError(
      /maxBuildInfoBytes/,
    );
    expect(() =>
      resolveGoBinaryOptions({ maxBuildInfoBytes: Number.MAX_SAFE_INTEGER }),
    ).toThrowError(/maxBuildInfoBytes/);
    expect(() => resolveGoBinaryOptions({ maxFieldLength: 0 })).toThrowError(/maxFieldLength/);
    expect(() => resolveGoBinaryOptions(null as unknown as GoBinaryParseOptions)).toThrowError(
      /plain object/,
    );
  });

  it('parses modinfo directly with accurate offsets', () => {
    const modinfo = 'path\tfoo\nbuild\tk=v\n';
    const data = Buffer.from(modinfo, 'utf8');
    const result = parseModInfo(
      data,
      { modinfoFileOffset: 100, sectionFileOffset: 40, truncated: false },
      resolveGoBinaryOptions({ maxModules: 10, maxFieldLength: 100 }),
    );
    expect(result.packagePath).toMatchObject({
      value: 'foo',
      offset: 105,
      length: 3,
      sectionOffset: 65,
      truncated: false,
    });
    expect(result.settings[0]).toMatchObject({
      key: 'k',
      value: 'v',
      offset: 109,
      length: 9,
      sectionOffset: 69,
      keyOffset: 115,
      keyLength: 1,
      keySectionOffset: 75,
      valueOffset: 117,
      valueLength: 1,
      valueSectionOffset: 77,
    });
    expect(result.parseErrors).toEqual([]);
    expect(result.truncated).toBe(false);
  });
});

describe('go-binary parser: malformed containers and errors', () => {
  it('rejects empty, tiny and unsupported containers with typed errors', async () => {
    await expect(parseGoBinaryBuffer(Buffer.alloc(0))).rejects.toMatchObject({
      code: 'empty-file',
      hint: expect.any(String),
    });
    await expect(parseGoBinaryBuffer(Buffer.from([1, 2, 3]))).rejects.toMatchObject({
      code: 'unknown-container',
    });
    await expect(parseGoBinaryBuffer(Buffer.from([0x7f, 0x45, 0x4c]))).rejects.toMatchObject({
      code: 'truncated-container',
    });
    await expect(
      parseGoBinaryBuffer(Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0])),
    ).rejects.toMatchObject({
      code: 'unsupported-container',
      details: { detail: 'wasm', format: 'wasm' },
    });
    await expect(
      parseGoBinaryBuffer(Buffer.from([0x00, 0x00, 0x01, 0xeb, 0, 0, 0, 0])),
    ).rejects.toMatchObject({
      code: 'unsupported-container',
      details: { detail: 'plan9', format: 'plan9' },
    });
    await expect(
      parseGoBinaryBuffer(Buffer.from([0x01, 0xdf, 0, 0, 0, 0, 0, 0])),
    ).rejects.toMatchObject({
      code: 'unsupported-container',
      details: { detail: 'xcoff', format: 'xcoff' },
    });
    await expect(parseGoBinaryBuffer(Buffer.from('#!/bin/sh\necho hi\n'))).rejects.toMatchObject({
      code: 'unknown-container',
    });
  });

  it('reports truncated and malformed ELF headers, sections and integer overflow', async () => {
    await expect(
      parseGoBinaryBuffer(buildElfFixture({ truncateTo: 40 }).buffer),
    ).rejects.toMatchObject({ code: 'truncated-container', details: { detail: 'elf-header' } });

    const invalidClass = buildElfFixture().buffer;
    invalidClass[4] = 3;
    await expect(parseGoBinaryBuffer(invalidClass)).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'invalid-elf-class' },
    });
    const invalidData = buildElfFixture().buffer;
    invalidData[5] = 3;
    await expect(parseGoBinaryBuffer(invalidData)).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'invalid-elf-endianness' },
    });
    await expect(
      parseGoBinaryBuffer(buildElfFixture({ sectionFileOffsetOverride: 0x7fffffff }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'section-out-of-bounds' },
    });
    await expect(
      parseGoBinaryBuffer(buildElfFixture({ sectionSizeOverride: 0x7fffffff }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'section-out-of-bounds' },
    });
    await expect(
      parseGoBinaryBuffer(buildElfFixture({ shoffOverride: 0x7fffffff }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'section-table-out-of-bounds' },
    });
    await expect(
      parseGoBinaryBuffer(buildElfFixture({ shnumOverride: 5000 }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'too-many-sections' },
    });
    await expect(
      parseGoBinaryBuffer(buildElfFixture({ shstrndxOverride: 9 }).buffer),
    ).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'invalid-shstrndx' },
    });
    const missingTable = buildElfFixture({ includeSectionHeaders: false }).buffer;
    missingTable.writeUInt16LE(3, 60); // e_shnum non-zero while e_shoff is zero
    await expect(parseGoBinaryBuffer(missingTable)).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'missing-section-table' },
    });
    const overflow = buildElfFixture();
    // ELF64: section 2 sh_offset at shoff + 2*64 + 24.
    overflow.buffer.writeBigUInt64LE(0xffffffffffffffffn, overflow.shoff + 2 * 64 + 24);
    await expect(parseGoBinaryBuffer(overflow.buffer)).rejects.toMatchObject({
      code: 'malformed-container',
      details: { detail: 'integer-overflow' },
    });
  });

  it('reports no-buildinfo for an ordinary ELF and respects scan caps', async () => {
    const ordinary = buildElfFixture({
      buildInfo: null,
      includeBuildInfoSection: false,
    });
    const error = await parseGoBinaryBuffer(ordinary.buffer).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(GoBinaryParseError);
    expect((error as GoBinaryParseError).code).toBe('no-buildinfo');
    expect((error as GoBinaryParseError).hint).toContain('generic_strings_extract');
    expect((error as GoBinaryParseError).details).toMatchObject({
      format: 'elf',
      scannedBytes: ordinary.buffer.length,
      truncated: false,
    });

    const cappedFixture = buildElfFixture({ includeSectionHeaders: false });
    const capped = await parseGoBinaryBuffer(cappedFixture.buffer, {
      maxFallbackScanBytes: 64,
    }).catch((caught: unknown) => caught);
    const cappedError = capped as GoBinaryParseError;
    expect(cappedError.code).toBe('no-buildinfo');
    expect(cappedError.details).toMatchObject({
      format: 'elf',
      scannedBytes: 64,
      limit: 64,
      truncated: true,
    });
  });

  it('does not read the entire fixture file when buildinfo is far into a large file', async () => {
    const buildInfoOffset = 256 * 1024;
    const fixture = buildElfFixture({ buildInfoOffset });
    expect(fixture.buffer.length).toBeGreaterThan(buildInfoOffset);
    let totalBytesRead = 0;
    const spy: GoBinaryByteSource = {
      size: fixture.buffer.length,
      async read(offset, length) {
        totalBytesRead += length;
        return fixture.buffer.subarray(offset, offset + length);
      },
    };
    const result = await inspectSource(spy);
    expect(result.fileOffset).toBe(buildInfoOffset);
    expect(result.packagePath?.value).toBe('github.com/example/ward-demo/cmd/demo');
    expect(totalBytesRead).toBeLessThan(32 * 1024);
    expect(totalBytesRead).toBeLessThan(fixture.buffer.length / 4);
  });

  it('handles inspectGoBinary filesystem errors without leaking paths', async () => {
    const tempDir = createGoBinaryTempDir();
    try {
      const missing = path.join(tempDir, 'AKIAFAKEFIXTURE12345-secret-token.bin');
      const missingError = await inspectGoBinary(missing).catch((caught: unknown) => caught);
      expect(missingError).toBeInstanceOf(GoBinaryParseError);
      const error = missingError as GoBinaryParseError;
      expect(error.code).toBe('file-open-failed');
      expect(error.hint.length).toBeGreaterThan(10);
      expect(
        JSON.stringify({ message: error.message, hint: error.hint, details: error.details }),
      ).not.toContain('AKIAFAKEFIXTURE12345');
      expect(JSON.stringify(error)).not.toContain('AKIAFAKEFIXTURE12345');
      expect(error.details).toMatchObject({ detail: 'open-failed', code: 'ENOENT' });

      const directoryError = await inspectGoBinary(tempDir).catch((caught: unknown) => caught);
      expect(directoryError).toBeInstanceOf(GoBinaryParseError);
      expect(['not-a-file', 'file-open-failed']).toContain(
        (directoryError as GoBinaryParseError).code,
      );
    } finally {
      cleanupGoBinaryTempDir(tempDir);
    }
  });

  it('rejects a directory passed to the low-level file opener', async () => {
    const { openGoBinaryFile } = await import('../src/adapters/go-binary/reader.js');
    const tempDir = createGoBinaryTempDir();
    try {
      const error = await openGoBinaryFile(tempDir).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(GoBinaryParseError);
      expect(['not-a-file', 'file-open-failed']).toContain((error as GoBinaryParseError).code);
    } finally {
      cleanupGoBinaryTempDir(tempDir);
    }
  });
});

async function inspectSource(source: GoBinaryByteSource): Promise<GoBinaryParseResult> {
  return parseGoBinarySource(source);
}

describe('go-binary parser: temporary fixture files', () => {
  let tempDir: string;
  beforeAll(() => {
    tempDir = createGoBinaryTempDir();
  });
  afterAll(() => {
    // Ensure no fixtures are left behind.
    cleanupGoBinaryTempDir(tempDir);
  });

  it('inspectGoBinary matches buffer parsing and never modifies the file', async () => {
    mkdirSync(tempDir, { recursive: true });
    const fixtures: Array<{ name: string; buffer: Buffer }> = [
      { name: 'elf64', buffer: buildElfFixture({ bits: 64 }).buffer },
      { name: 'elf32be', buffer: buildElfFixture({ bits: 32, endianness: 'big' }).buffer },
      { name: 'macho64', buffer: buildMachOFixture({ bits: 64 }).buffer },
      {
        name: 'fat',
        buffer: buildFatMachOFixture({
          slices: [
            { bits: 64, cputype: 0x01000007 },
            { bits: 64, cputype: 0x0100000c, buildInfoOptions: { toolchain: 'go1.23.0' } },
          ],
        }).buffer,
      },
      { name: 'pe64', buffer: buildPeFixture({ bits: 64, leadingPad: 16 }).buffer },
      { name: 'pe32', buffer: buildPeFixture({ bits: 32 }).buffer },
    ];
    for (const fixture of fixtures) {
      const filePath = writeGoBinaryFixture(tempDir, fixture.name, fixture.buffer);
      const before = readFileSync(filePath);
      const beforeStat = statSync(filePath);
      const fileResult = await inspectGoBinary(filePath);
      const bufferResult = await parseGoBinaryBuffer(fixture.buffer);
      expect(fileResult).toEqual(bufferResult);
      expect(readFileSync(filePath)).toEqual(fixture.buffer);
      expect(readFileSync(filePath)).toEqual(before);
      expect(statSync(filePath).size).toBe(beforeStat.size);
      expect(statSync(filePath).mtimeMs).toBe(beforeStat.mtimeMs);
    }
  });

  it('temp fixture offsets match bytes written to disk including secret-like settings', async () => {
    mkdirSync(tempDir, { recursive: true });
    const fixture = buildElfFixture();
    const filePath = writeGoBinaryFixture(tempDir, 'secret-settings', fixture.buffer);
    const result = await inspectGoBinary(filePath);
    const onDisk = readFileSync(filePath);
    for (const secret of ALL_FIXTURE_RAW_SECRETS) {
      expect(onDisk.toString('utf8')).toContain(secret);
    }
    const ldflags = result.settings.find((entry) => entry.key === '-ldflags');
    expect(ldflags).toBeDefined();
    expect(utf8(onDisk, ldflags!.offset, ldflags!.length)).toContain(
      FIXTURE_RAW_SECRETS.ldflagsAws,
    );
    expect(utf8(onDisk, ldflags!.valueOffset, ldflags!.valueLength)).toContain(
      FIXTURE_RAW_SECRETS.ldflagsAws,
    );
  });
});

describe('go-binary parser: PR 7-2 hardening regressions', () => {
  it('does not echo unknown modinfo verb content in parseErrors messages', () => {
    const data = Buffer.from('path\tfoo\nTOPSECRETSECRET1234567890\tbar\n', 'utf8');
    const result = parseModInfo(
      data,
      { modinfoFileOffset: 100, sectionFileOffset: 0, truncated: false },
      resolveGoBinaryOptions(),
    );
    expect(result.parseErrors).toHaveLength(1);
    const record = result.parseErrors[0]!;
    expect(record.code).toBe('unknown-record');
    expect(record.offset).toBe(109);
    expect(record.length).toBe('TOPSECRETSECRET1234567890\tbar'.length);
    expect(record.message).not.toContain('TOPSECRETSECRET1234567890');
    expect(JSON.stringify(result)).not.toContain('TOPSECRETSECRET1234567890');
  });

  it('does not echo raw PE section names in container errors', async () => {
    const fixture = buildPeFixture({
      sectionName: 'TOPSECRET',
      sectionRawOffsetOverride: 0x7fffffff,
    });
    const error = await parseGoBinaryBuffer(fixture.buffer).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(GoBinaryParseError);
    const parseError = error as GoBinaryParseError;
    expect(parseError.code).toBe('malformed-container');
    expect(parseError.details).toMatchObject({ detail: 'section-out-of-bounds' });
    const serialized = JSON.stringify({
      message: parseError.message,
      hint: parseError.hint,
      details: parseError.details,
    });
    expect(serialized).not.toContain('TOPSECRET');
    expect(serialized).not.toContain('.text');
  });

  it('rejects oversized ELF section header entry/table values without reading them', async () => {
    const hugeEntry = Buffer.from(buildElfFixture().buffer);
    hugeEntry.writeUInt16LE(0xffff, 58); // e_shentsize
    hugeEntry.writeUInt16LE(4096, 60); // e_shnum (within MAX_SECTIONS)
    let totalRead = 0;
    let largestRead = 0;
    const entryError = await parseGoBinarySource({
      size: hugeEntry.length,
      async read(offset, length) {
        totalRead += length;
        largestRead = Math.max(largestRead, length);
        return hugeEntry.subarray(offset, offset + length);
      },
    }).catch((caught: unknown) => caught);
    expect(entryError).toBeInstanceOf(GoBinaryParseError);
    expect((entryError as GoBinaryParseError).details).toMatchObject({
      detail: 'section-header-entry-too-large',
    });
    expect(totalRead).toBeLessThan(1024);
    expect(largestRead).toBeLessThan(1024);

    const hugeTable = Buffer.from(buildElfFixture().buffer);
    hugeTable.writeUInt16LE(1024, 58); // allowed entry size, but 4096*1024 > 1 MiB cap
    hugeTable.writeUInt16LE(4096, 60);
    totalRead = 0;
    largestRead = 0;
    const tableError = await parseGoBinarySource({
      size: hugeTable.length,
      async read(offset, length) {
        totalRead += length;
        largestRead = Math.max(largestRead, length);
        return hugeTable.subarray(offset, offset + length);
      },
    }).catch((caught: unknown) => caught);
    expect(tableError).toBeInstanceOf(GoBinaryParseError);
    expect((tableError as GoBinaryParseError).details).toMatchObject({
      detail: 'section-table-too-large',
    });
    expect(totalRead).toBeLessThan(1024);
    expect(largestRead).toBeLessThan(1024);
  });

  it('bounds Mach-O segment command reads for a large padded commandSize', async () => {
    const fixture = buildMachOFixture({ bits: 64 });
    const paddedSize = 0x80000;
    const buffer = Buffer.alloc(32 + paddedSize);
    fixture.buffer.copy(buffer, 0);
    buffer.writeUInt32LE(paddedSize, 20); // sizeofcmds
    buffer.writeUInt32LE(paddedSize, 32 + 4); // LC_SEGMENT_64 commandSize
    let totalRead = 0;
    let largestRead = 0;
    const result = await parseGoBinarySource({
      size: buffer.length,
      async read(offset, length) {
        totalRead += length;
        largestRead = Math.max(largestRead, length);
        return buffer.subarray(offset, offset + length);
      },
    });
    expect(result.section).toBe('__go_buildinfo');
    expect(result.fileOffset).toBe(fixture.buildInfoOffset);
    expect(totalRead).toBeLessThan(16 * 1024);
    expect(largestRead).toBeLessThan(4096);
  });

  it('rejects oversized Mach-O LC_SEGMENT commandSize before reading it', async () => {
    const fixture = buildMachOFixture({ bits: 64 });
    const paddedSize = 0x200000;
    const buffer = Buffer.alloc(32 + paddedSize);
    fixture.buffer.copy(buffer, 0);
    buffer.writeUInt32LE(paddedSize, 20); // sizeofcmds
    buffer.writeUInt32LE(paddedSize, 32 + 4); // LC_SEGMENT_64 commandSize
    let totalRead = 0;
    const error = await parseGoBinarySource({
      size: buffer.length,
      async read(offset, length) {
        totalRead += length;
        return buffer.subarray(offset, offset + length);
      },
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(GoBinaryParseError);
    expect((error as GoBinaryParseError).details).toMatchObject({
      detail: 'segment-command-too-large',
    });
    expect(totalRead).toBeLessThan(1024);
  });

  it('rejects huge Mach-O section counts without reading the section table', async () => {
    const fixture = buildMachOFixture({ bits: 64 });
    const buffer = Buffer.from(fixture.buffer);
    buffer.writeUInt32LE(100000, 32 + 64); // segment nsects
    let totalRead = 0;
    const largestReadStart = { value: 0 };
    const error = await parseGoBinarySource({
      size: buffer.length,
      async read(offset, length) {
        totalRead += length;
        largestReadStart.value = Math.max(largestReadStart.value, length);
        return buffer.subarray(offset, offset + length);
      },
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(GoBinaryParseError);
    expect((error as GoBinaryParseError).details).toMatchObject({
      detail: 'too-many-sections',
    });
    expect(totalRead).toBeLessThan(1024);
    expect(largestReadStart.value).toBeLessThan(1024);
  });
});
