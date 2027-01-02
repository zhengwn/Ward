import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { GO_BUILDINFO_MAGIC } from '../src/adapters/go-binary/containers.js';

/** Default synthetic toolchain version used by fixture builders. */
export const FIXTURE_TOOLCHAIN = 'go1.22.1';

/**
 * Synthetic secret-like values planted inside build settings. The parser core
 * preserves raw values (redaction belongs to the adapter layer in PR 7-2), so
 * tests can assert exact offsets/values and adapter tests can assert masking.
 */
export const FIXTURE_RAW_SECRETS = {
  ldflagsAws: 'AKIAFAKEFIXTURE12345',
  settingPassword: 'FixturePassword123!',
} as const;

export const ALL_FIXTURE_RAW_SECRETS: readonly string[] = Object.values(FIXTURE_RAW_SECRETS);

/** Synthetic modinfo lines covering every record type. */
export const FIXTURE_MODINFO_LINES = [
  'path\tgithub.com/example/ward-demo/cmd/demo',
  'mod\tgithub.com/example/ward-demo\t(devel)\t',
  'dep\tgithub.com/example/alpha\tv1.2.3\th1:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=',
  'dep\tgithub.com/example/beta\tv0.4.0\th1:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=',
  'dep\tgithub.com/example/local-dep\tv0.0.0\th1:MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A=',
  '=>\t../local-dep\t\t',
  'dep\tgithub.com/example/upstream\tv1.0.0\th1:ZmVkY2JhOTg3NjU0MzIxMGFiY2RlZmdoaWprbG0=',
  '=>\tgithub.com/example/fork\tv1.0.1\th1:c2Vjb25kLXJlcGxhY2Utc3VtMTIzNDU2Nzg5YWJjZGVm',
  'build\t-trimpath=true',
  'build\t-buildmode=exe',
  'build\t-compiler=gc',
  'build\tCGO_ENABLED=0',
  'build\tGOOS=linux',
  'build\tGOARCH=amd64',
  'build\tGOAMD64=v1',
  'build\tGOARM=7',
  'build\tvcs.revision=0123456789abcdef0123456789abcdef01234567',
  'build\tvcs.time=2026-01-02T03:04:05Z',
  'build\tvcs.modified=false',
  `build\t-ldflags=-s -w -X main.token=${FIXTURE_RAW_SECRETS.ldflagsAws}`,
  'build\tcustom.unknown.setting=kept-value',
  `build\tcustom.password=${FIXTURE_RAW_SECRETS.settingPassword}`,
] as const;

/** Default synthetic modinfo string (newline terminated). */
export const DEFAULT_MODINFO = `${FIXTURE_MODINFO_LINES.join('\n')}\n`;

function alignUp(value: number, alignment: number): number {
  const remainder = value % alignment;
  return remainder === 0 ? value : value + (alignment - remainder);
}

function writeU16(buffer: Buffer, offset: number, value: number, endianness: 'little' | 'big') {
  if (endianness === 'little') buffer.writeUInt16LE(value, offset);
  else buffer.writeUInt16BE(value, offset);
}

function writeU32(buffer: Buffer, offset: number, value: number, endianness: 'little' | 'big') {
  if (endianness === 'little') buffer.writeUInt32LE(value >>> 0, offset);
  else buffer.writeUInt32BE(value >>> 0, offset);
}

function writeU64(buffer: Buffer, offset: number, value: number, endianness: 'little' | 'big') {
  const big = BigInt(value);
  if (endianness === 'little') buffer.writeBigUInt64LE(big, offset);
  else buffer.writeBigUInt64BE(big, offset);
}

/** Encode a Go-style unsigned base-128 varint. */
export function encodeUvarint(value: number): Buffer {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`encodeUvarint requires a non-negative safe integer, got ${value}`);
  }
  let remaining = BigInt(value);
  const bytes: number[] = [];
  do {
    let byte = Number(remaining & 0x7fn);
    remaining >>= 7n;
    if (remaining > 0n) byte |= 0x80;
    bytes.push(byte);
  } while (remaining > 0n);
  return Buffer.from(bytes);
}

/** Options for encoding a synthetic 32-byte buildinfo header. */
export interface BuildInfoHeaderOptions {
  ptrSize?: 4 | 8;
  flags?: number;
  endianness?: 'little' | 'big';
  /** Override the 14-byte magic (defaults to the real Go magic). */
  magic?: Buffer;
  /** Override the 16 reserved bytes (defaults to zeros). */
  reserved?: Buffer;
}

/** Encode a synthetic 32-byte Go 1.18+ buildinfo header. */
export function encodeBuildInfoHeader(options: BuildInfoHeaderOptions = {}): Buffer {
  const header = Buffer.alloc(32);
  const magic = options.magic ?? GO_BUILDINFO_MAGIC;
  magic.copy(header, 0, 0, 14);
  const endianFlag = (options.endianness ?? 'little') === 'big' ? 0x01 : 0x00;
  header[14] = (options.ptrSize ?? 8) & 0xff;
  header[15] = options.flags ?? 0x02 | endianFlag;
  if (options.reserved !== undefined) {
    options.reserved.copy(header, 16, 0, 16);
  }
  return header;
}

/** Options for encoding a complete synthetic inline buildinfo blob. */
export interface BuildInfoEncodingOptions {
  toolchain?: string;
  modinfo?: string;
  omitModinfo?: boolean;
  ptrSize?: 4 | 8;
  flags?: number;
  endianness?: 'little' | 'big';
  magic?: Buffer;
  reserved?: Buffer;
  versionLengthOverride?: number;
  modinfoLengthOverride?: number;
  truncateTo?: number;
}

/** Encode a synthetic Go 1.18+ inline buildinfo blob. */
export function encodeBuildInfo(options: BuildInfoEncodingOptions = {}): Buffer {
  const version = Buffer.from(options.toolchain ?? FIXTURE_TOOLCHAIN, 'utf8');
  const modinfo = Buffer.from(options.modinfo ?? DEFAULT_MODINFO, 'utf8');
  const header = encodeBuildInfoHeader({
    ptrSize: options.ptrSize ?? 8,
    flags: options.flags,
    endianness: options.endianness,
    magic: options.magic,
    reserved: options.reserved,
  });
  const parts: Buffer[] = [
    header,
    encodeUvarint(options.versionLengthOverride ?? version.length),
    version,
  ];
  if (!options.omitModinfo) {
    parts.push(encodeUvarint(options.modinfoLengthOverride ?? modinfo.length), modinfo);
  }
  let encoded = Buffer.concat(parts);
  if (options.truncateTo !== undefined) {
    encoded = Buffer.from(encoded.subarray(0, Math.max(0, options.truncateTo)));
  }
  return encoded;
}

/** Encode a pre-Go 1.18 pointer-style buildinfo header (unsupported layout). */
export function encodeLegacyBuildInfo(
  options: { ptrSize?: 4 | 8; bigEndian?: boolean } = {},
): Buffer {
  const buffer = Buffer.alloc(64);
  const header = encodeBuildInfoHeader({
    ptrSize: options.ptrSize ?? 8,
    flags: options.bigEndian ? 0x01 : 0x00,
  });
  header.copy(buffer, 0);
  for (let index = 16; index < 32; index += 1) buffer[index] = 0x11;
  return buffer;
}

/** Options for a synthetic ELF fixture. */
export interface ElfFixtureOptions {
  bits?: 32 | 64;
  endianness?: 'little' | 'big';
  /** Explicit blob (null omits the blob); default encoded from buildInfoOptions. */
  buildInfo?: Buffer | null;
  buildInfoOptions?: BuildInfoEncodingOptions;
  sectionName?: string;
  includeSectionHeaders?: boolean;
  includeBuildInfoSection?: boolean;
  buildInfoOffset?: number;
  sectionFileOffsetOverride?: number;
  sectionSizeOverride?: number;
  shoffOverride?: number;
  shnumOverride?: number;
  shstrndxOverride?: number;
  truncateTo?: number;
}

export interface ElfFixture {
  buffer: Buffer;
  buildInfoOffset: number;
  shoff: number;
  shstrtabOffset: number;
}

/** Build a minimal ELF32/ELF64 (LE/BE) fixture containing buildinfo. */
export function buildElfFixture(options: ElfFixtureOptions = {}): ElfFixture {
  const bits = options.bits ?? 64;
  const endianness = options.endianness ?? 'little';
  const headerSize = bits === 64 ? 64 : 52;
  const sectionEntrySize = bits === 64 ? 64 : 40;
  const ptrSize = bits === 64 ? 8 : 4;
  const buildInfo =
    options.buildInfo !== undefined
      ? options.buildInfo
      : encodeBuildInfo({ ptrSize, endianness, ...options.buildInfoOptions });
  const buildInfoBytes = buildInfo ?? Buffer.alloc(0);
  const buildInfoOffset = options.buildInfoOffset ?? 0x200;
  const includeSectionHeaders = options.includeSectionHeaders ?? true;
  const includeBuildInfoSection = options.includeBuildInfoSection ?? buildInfo !== null;
  const sectionName = options.sectionName ?? '.go.buildinfo';
  const shstrtab = Buffer.from(`\0.shstrtab\0${sectionName}\0`, 'latin1');
  const shstrtabOffset = alignUp(buildInfoOffset + buildInfoBytes.length + 16, 16);
  const sectionCount = includeSectionHeaders ? 2 + (includeBuildInfoSection ? 1 : 0) : 0;
  const shoff = includeSectionHeaders ? alignUp(shstrtabOffset + shstrtab.length + 16, 16) : 0;
  const totalSize = Math.max(
    headerSize,
    buildInfoOffset + buildInfoBytes.length,
    includeSectionHeaders ? shoff + sectionCount * sectionEntrySize : 0,
    includeSectionHeaders ? shstrtabOffset + shstrtab.length : 0,
  );
  const buffer = Buffer.alloc(totalSize);
  const classByte = bits === 64 ? 2 : 1;
  const dataByte = endianness === 'little' ? 1 : 2;
  buffer.set([0x7f, 0x45, 0x4c, 0x46, classByte, dataByte, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0);
  writeU16(buffer, 16, 2, endianness);
  writeU16(buffer, 18, bits === 64 ? 62 : 3, endianness);
  writeU32(buffer, 20, 1, endianness);
  if (bits === 64) {
    writeU64(buffer, 24, 0, endianness);
    writeU64(buffer, 32, 0, endianness);
    writeU64(buffer, 40, includeSectionHeaders ? (options.shoffOverride ?? shoff) : 0, endianness);
    writeU32(buffer, 48, 0, endianness);
    writeU16(buffer, 52, headerSize, endianness);
    writeU16(buffer, 54, 0, endianness);
    writeU16(buffer, 56, 0, endianness);
    writeU16(buffer, 58, sectionEntrySize, endianness);
    writeU16(
      buffer,
      60,
      includeSectionHeaders ? (options.shnumOverride ?? sectionCount) : 0,
      endianness,
    );
    writeU16(buffer, 62, includeSectionHeaders ? (options.shstrndxOverride ?? 1) : 0, endianness);
  } else {
    writeU32(buffer, 24, 0, endianness);
    writeU32(buffer, 28, 0, endianness);
    writeU32(buffer, 32, includeSectionHeaders ? (options.shoffOverride ?? shoff) : 0, endianness);
    writeU32(buffer, 36, 0, endianness);
    writeU16(buffer, 40, headerSize, endianness);
    writeU16(buffer, 42, 0, endianness);
    writeU16(buffer, 44, 0, endianness);
    writeU16(buffer, 46, sectionEntrySize, endianness);
    writeU16(
      buffer,
      48,
      includeSectionHeaders ? (options.shnumOverride ?? sectionCount) : 0,
      endianness,
    );
    writeU16(buffer, 50, includeSectionHeaders ? (options.shstrndxOverride ?? 1) : 0, endianness);
  }
  if (buildInfo !== null) buildInfo.copy(buffer, buildInfoOffset);
  if (includeSectionHeaders) {
    shstrtab.copy(buffer, shstrtabOffset);
    const writeSection = (
      index: number,
      nameOffset: number,
      type: number,
      flags: number,
      offset: number,
      size: number,
      link: number,
      align: number,
    ) => {
      const base = shoff + index * sectionEntrySize;
      writeU32(buffer, base, nameOffset, endianness);
      writeU32(buffer, base + 4, type, endianness);
      if (bits === 64) {
        writeU64(buffer, base + 8, flags, endianness);
        writeU64(buffer, base + 16, 0, endianness);
        writeU64(buffer, base + 24, offset, endianness);
        writeU64(buffer, base + 32, size, endianness);
        writeU32(buffer, base + 40, link, endianness);
        writeU32(buffer, base + 44, 0, endianness);
        writeU64(buffer, base + 48, align, endianness);
        writeU64(buffer, base + 56, 0, endianness);
      } else {
        writeU32(buffer, base + 8, flags, endianness);
        writeU32(buffer, base + 12, 0, endianness);
        writeU32(buffer, base + 16, offset, endianness);
        writeU32(buffer, base + 20, size, endianness);
        writeU32(buffer, base + 24, link, endianness);
        writeU32(buffer, base + 28, 0, endianness);
        writeU32(buffer, base + 32, align, endianness);
        writeU32(buffer, base + 36, 0, endianness);
      }
    };
    writeSection(0, 0, 0, 0, 0, 0, 0, 0);
    writeSection(1, 1, 3, 0, shstrtabOffset, shstrtab.length, 0, 1);
    if (includeBuildInfoSection) {
      const nameOffset = 1 + '.shstrtab'.length + 1;
      writeSection(
        2,
        nameOffset,
        1,
        3,
        options.sectionFileOffsetOverride ?? buildInfoOffset,
        options.sectionSizeOverride ?? buildInfoBytes.length,
        0,
        16,
      );
    }
  }
  const finalBuffer =
    options.truncateTo !== undefined
      ? Buffer.from(buffer.subarray(0, Math.max(0, options.truncateTo)))
      : buffer;
  return { buffer: finalBuffer, buildInfoOffset, shoff, shstrtabOffset };
}

/** Options for a synthetic Mach-O fixture. */
export interface MachOFixtureOptions {
  bits?: 32 | 64;
  endianness?: 'little' | 'big';
  cputype?: number;
  cpusubtype?: number;
  buildInfo?: Buffer | null;
  buildInfoOptions?: BuildInfoEncodingOptions;
  sectionName?: string;
  includeBuildInfoSection?: boolean;
  includeLoadCommands?: boolean;
  buildInfoOffset?: number;
  sectionOffsetOverride?: number;
  sectionSizeOverride?: number;
  ncmdsOverride?: number;
  sizeofcmdsOverride?: number;
  truncateTo?: number;
}

export interface MachOFixture {
  buffer: Buffer;
  buildInfoOffset: number;
}

/** Build a minimal Mach-O 32/64 (LE/BE) fixture containing buildinfo. */
export function buildMachOFixture(options: MachOFixtureOptions = {}): MachOFixture {
  const bits = options.bits ?? 64;
  const endianness = options.endianness ?? 'little';
  const headerSize = bits === 64 ? 32 : 28;
  const ptrSize = bits === 64 ? 8 : 4;
  const buildInfo =
    options.buildInfo !== undefined
      ? options.buildInfo
      : encodeBuildInfo({ ptrSize, endianness, ...options.buildInfoOptions });
  const buildInfoBytes = buildInfo ?? Buffer.alloc(0);
  const buildInfoOffset = options.buildInfoOffset ?? 0x100;
  const includeLoadCommands = options.includeLoadCommands ?? true;
  const includeBuildInfoSection = options.includeBuildInfoSection ?? buildInfo !== null;
  const cputype = options.cputype ?? (bits === 64 ? 0x01000007 : 7);
  const cpusubtype = options.cpusubtype ?? 3;
  const segmentHeaderSize = bits === 64 ? 72 : 56;
  const sectionEntrySize = bits === 64 ? 80 : 68;
  const commandSize = includeLoadCommands
    ? segmentHeaderSize + (includeBuildInfoSection ? sectionEntrySize : 0)
    : 0;
  const headerAndCommands = headerSize + commandSize;
  const totalSize = Math.max(headerAndCommands, buildInfoOffset + buildInfoBytes.length);
  const buffer = Buffer.alloc(totalSize);
  writeU32(buffer, 0, bits === 64 ? 0xfeedfacf : 0xfeedface, endianness);
  writeU32(buffer, 4, cputype, endianness);
  writeU32(buffer, 8, cpusubtype, endianness);
  writeU32(buffer, 12, 2, endianness); // MH_EXECUTE
  writeU32(buffer, 16, includeLoadCommands ? (options.ncmdsOverride ?? 1) : 0, endianness);
  writeU32(
    buffer,
    20,
    includeLoadCommands ? (options.sizeofcmdsOverride ?? commandSize) : 0,
    endianness,
  );
  writeU32(buffer, 24, 0, endianness); // flags
  if (bits === 64) writeU32(buffer, 28, 0, endianness); // reserved
  if (includeLoadCommands) {
    const commandBase = headerSize;
    const sectionName = options.sectionName ?? '__go_buildinfo';
    if (bits === 64) {
      writeU32(buffer, commandBase, 0x19, endianness); // LC_SEGMENT_64
      writeU32(buffer, commandBase + 4, commandSize, endianness);
      Buffer.from('__DATA', 'latin1').copy(buffer, commandBase + 8);
      writeU64(buffer, commandBase + 24, 0x1000, endianness); // vmaddr
      writeU64(buffer, commandBase + 32, buildInfoBytes.length, endianness); // vmsize
      writeU64(buffer, commandBase + 40, 0, endianness); // fileoff
      writeU64(buffer, commandBase + 48, totalSize, endianness); // filesize
      writeU32(buffer, commandBase + 56, 7, endianness); // maxprot
      writeU32(buffer, commandBase + 60, 7, endianness); // initprot
      writeU32(buffer, commandBase + 64, includeBuildInfoSection ? 1 : 0, endianness);
      writeU32(buffer, commandBase + 68, 0, endianness); // flags
      if (includeBuildInfoSection) {
        const sectionBase = commandBase + segmentHeaderSize;
        Buffer.from(sectionName, 'latin1').copy(buffer, sectionBase, 0, 16);
        Buffer.from('__DATA', 'latin1').copy(buffer, sectionBase + 16);
        writeU64(buffer, sectionBase + 32, 0x1000, endianness);
        writeU64(
          buffer,
          sectionBase + 40,
          options.sectionSizeOverride ?? buildInfoBytes.length,
          endianness,
        );
        writeU32(
          buffer,
          sectionBase + 48,
          options.sectionOffsetOverride ?? buildInfoOffset,
          endianness,
        );
        writeU32(buffer, sectionBase + 52, 4, endianness); // align
      }
    } else {
      writeU32(buffer, commandBase, 0x1, endianness); // LC_SEGMENT
      writeU32(buffer, commandBase + 4, commandSize, endianness);
      Buffer.from('__DATA', 'latin1').copy(buffer, commandBase + 8);
      writeU32(buffer, commandBase + 24, 0x1000, endianness);
      writeU32(buffer, commandBase + 28, buildInfoBytes.length, endianness);
      writeU32(buffer, commandBase + 32, 0, endianness);
      writeU32(buffer, commandBase + 36, totalSize, endianness);
      writeU32(buffer, commandBase + 40, 7, endianness);
      writeU32(buffer, commandBase + 44, 7, endianness);
      writeU32(buffer, commandBase + 48, includeBuildInfoSection ? 1 : 0, endianness);
      writeU32(buffer, commandBase + 52, 0, endianness);
      if (includeBuildInfoSection) {
        const sectionBase = commandBase + segmentHeaderSize;
        Buffer.from(sectionName, 'latin1').copy(buffer, sectionBase, 0, 16);
        Buffer.from('__DATA', 'latin1').copy(buffer, sectionBase + 16);
        writeU32(buffer, sectionBase + 32, 0x1000, endianness);
        writeU32(
          buffer,
          sectionBase + 36,
          options.sectionSizeOverride ?? buildInfoBytes.length,
          endianness,
        );
        writeU32(
          buffer,
          sectionBase + 40,
          options.sectionOffsetOverride ?? buildInfoOffset,
          endianness,
        );
        writeU32(buffer, sectionBase + 44, 4, endianness);
      }
    }
  }
  if (buildInfo !== null) buildInfo.copy(buffer, buildInfoOffset);
  const finalBuffer =
    options.truncateTo !== undefined
      ? Buffer.from(buffer.subarray(0, Math.max(0, options.truncateTo)))
      : buffer;
  return { buffer: finalBuffer, buildInfoOffset };
}

/** Options for a synthetic fat/universal Mach-O fixture. */
export interface FatMachOFixtureOptions {
  endianness?: 'little' | 'big';
  arch64?: boolean;
  slices: MachOFixtureOptions[];
  nfatOverride?: number;
  sliceOffsetsOverride?: number[];
  sliceSizesOverride?: number[];
  truncateTo?: number;
}

export interface FatMachOFixture {
  buffer: Buffer;
  sliceOffsets: number[];
  buildInfoOffsets: number[];
}

/** Build a synthetic fat/universal Mach-O fixture with multiple slices. */
export function buildFatMachOFixture(options: FatMachOFixtureOptions): FatMachOFixture {
  const endianness = options.endianness ?? 'big';
  const arch64 = options.arch64 ?? false;
  const entrySize = arch64 ? 32 : 20;
  const builtSlices = options.slices.map((sliceOptions) => buildMachOFixture(sliceOptions));
  const headerSize = 8 + builtSlices.length * entrySize;
  const sliceOffsets: number[] = [];
  let cursor = alignUp(headerSize, 16);
  for (const slice of builtSlices) {
    cursor = alignUp(cursor, 16);
    sliceOffsets.push(cursor);
    cursor += slice.buffer.length;
  }
  const buffer = Buffer.alloc(cursor);
  writeU32(buffer, 0, arch64 ? 0xcafebabf : 0xcafebabe, endianness);
  writeU32(buffer, 4, options.nfatOverride ?? builtSlices.length, endianness);
  const buildInfoOffsets: number[] = [];
  for (let index = 0; index < builtSlices.length; index += 1) {
    const slice = builtSlices[index]!;
    const sliceOptions = options.slices[index] ?? {};
    const offsetOverride = options.sliceOffsetsOverride?.[index];
    const sizeOverride = options.sliceSizesOverride?.[index];
    const entryBase = 8 + index * entrySize;
    const bits = sliceOptions.bits ?? 64;
    writeU32(buffer, entryBase, sliceOptions.cputype ?? (bits === 64 ? 0x01000007 : 7), endianness);
    writeU32(buffer, entryBase + 4, sliceOptions.cpusubtype ?? 3, endianness);
    if (arch64) {
      writeU64(buffer, entryBase + 8, offsetOverride ?? sliceOffsets[index]!, endianness);
      writeU64(buffer, entryBase + 16, sizeOverride ?? slice.buffer.length, endianness);
      writeU32(buffer, entryBase + 24, 4, endianness);
      writeU32(buffer, entryBase + 28, 0, endianness);
    } else {
      writeU32(buffer, entryBase + 8, offsetOverride ?? sliceOffsets[index]!, endianness);
      writeU32(buffer, entryBase + 12, sizeOverride ?? slice.buffer.length, endianness);
      writeU32(buffer, entryBase + 16, 4, endianness);
    }
    slice.buffer.copy(buffer, sliceOffsets[index]!);
    buildInfoOffsets.push(sliceOffsets[index]! + slice.buildInfoOffset);
  }
  const finalBuffer =
    options.truncateTo !== undefined
      ? Buffer.from(buffer.subarray(0, Math.max(0, options.truncateTo)))
      : buffer;
  return { buffer: finalBuffer, sliceOffsets, buildInfoOffsets };
}

/** Options for a synthetic PE32/PE32+ fixture. */
export interface PeFixtureOptions {
  bits?: 32 | 64;
  buildInfo?: Buffer | null;
  buildInfoOptions?: BuildInfoEncodingOptions;
  sectionName?: string;
  includeBuildInfoSection?: boolean;
  textSection?: boolean;
  leadingPad?: number;
  sectionRawOffsetOverride?: number;
  sectionRawSizeOverride?: number;
  sectionVirtualAddress?: number;
  optionalMagicOverride?: number;
  numberOfSectionsOverride?: number;
  signatureOverride?: Buffer;
  truncateTo?: number;
}

export interface PeFixture {
  buffer: Buffer;
  peOffset: number;
  sectionTableOffset: number;
  buildInfoSectionRawOffset: number;
  buildInfoSectionVirtualAddress: number;
  buildInfoSectionRawSize: number;
  buildInfoOffset: number;
}

/** Build a minimal PE32/PE32+ fixture containing buildinfo in a section. */
export function buildPeFixture(options: PeFixtureOptions = {}): PeFixture {
  const bits = options.bits ?? 64;
  const ptrSize = bits === 64 ? 8 : 4;
  const buildInfo =
    options.buildInfo !== undefined
      ? options.buildInfo
      : encodeBuildInfo({ ptrSize, endianness: 'little', ...options.buildInfoOptions });
  const leadingPad = options.leadingPad ?? 0;
  const sectionPayload = buildInfo ?? Buffer.alloc(16);
  const rawSize = leadingPad + sectionPayload.length;
  const peOffset = 0x80;
  const optionalSize = bits === 64 ? 240 : 224;
  const sectionTableOffset = peOffset + 24 + optionalSize;
  const includeText = options.textSection ?? true;
  const includeBuildInfoSection = options.includeBuildInfoSection ?? true;
  const actualSectionCount = (includeText ? 1 : 0) + (includeBuildInfoSection ? 1 : 0);
  const defaultSizeOfHeaders = Math.max(
    0x200,
    alignUp(sectionTableOffset + Math.max(actualSectionCount, 1) * 40, 0x200),
  );
  const textRawOffset = defaultSizeOfHeaders;
  const dataRawOffset = Math.max(0x400, alignUp(textRawOffset + 0x40, 0x200));
  const totalSize = Math.max(
    dataRawOffset + rawSize,
    sectionTableOffset + Math.max(actualSectionCount, 1) * 40,
    defaultSizeOfHeaders + 0x40,
  );
  const dataVirtualAddress = options.sectionVirtualAddress ?? 0x2000;
  const sizeOfImage = alignUp(dataVirtualAddress + rawSize, 0x1000);
  const buffer = Buffer.alloc(totalSize);
  buffer[0] = 0x4d;
  buffer[1] = 0x5a;
  buffer.writeUInt32LE(peOffset, 0x3c);
  const signature = options.signatureOverride ?? Buffer.from([0x50, 0x45, 0x00, 0x00]);
  signature.copy(buffer, peOffset, 0, 4);
  const coff = peOffset + 4;
  buffer.writeUInt16LE(bits === 64 ? 0x8664 : 0x014c, coff);
  buffer.writeUInt16LE(options.numberOfSectionsOverride ?? actualSectionCount, coff + 2);
  buffer.writeUInt32LE(0, coff + 4);
  buffer.writeUInt32LE(0, coff + 8);
  buffer.writeUInt32LE(0, coff + 12);
  buffer.writeUInt16LE(optionalSize, coff + 16);
  buffer.writeUInt16LE(0x0022, coff + 18);
  const optional = peOffset + 24;
  buffer.writeUInt16LE(options.optionalMagicOverride ?? (bits === 64 ? 0x20b : 0x10b), optional);
  buffer.writeUInt32LE(0x40, optional + 4); // SizeOfCode
  buffer.writeUInt32LE(rawSize, optional + 8); // SizeOfInitializedData
  buffer.writeUInt32LE(0x1000, optional + 16); // AddressOfEntryPoint
  buffer.writeUInt32LE(0x1000, optional + 20); // BaseOfCode
  if (bits === 64) {
    buffer.writeBigUInt64LE(0x140000000n, optional + 24); // ImageBase
  } else {
    buffer.writeUInt32LE(0x2000, optional + 24); // BaseOfData
    buffer.writeUInt32LE(0x400000, optional + 28); // ImageBase
  }
  buffer.writeUInt32LE(0x1000, optional + 32); // SectionAlignment
  buffer.writeUInt32LE(0x200, optional + 36); // FileAlignment
  buffer.writeUInt16LE(6, optional + 40);
  buffer.writeUInt16LE(6, optional + 48);
  buffer.writeUInt32LE(sizeOfImage, optional + 56);
  buffer.writeUInt32LE(defaultSizeOfHeaders, optional + 60);
  buffer.writeUInt32LE(0, optional + 64); // CheckSum
  buffer.writeUInt16LE(3, optional + 68); // Subsystem
  buffer.writeUInt16LE(0, optional + 70);
  if (bits === 64) {
    buffer.writeBigUInt64LE(0x100000n, optional + 72);
    buffer.writeBigUInt64LE(0x1000n, optional + 80);
    buffer.writeBigUInt64LE(0x100000n, optional + 88);
    buffer.writeBigUInt64LE(0x1000n, optional + 96);
    buffer.writeUInt32LE(0, optional + 104);
    buffer.writeUInt32LE(16, optional + 108);
  } else {
    buffer.writeUInt32LE(0x100000, optional + 72);
    buffer.writeUInt32LE(0x1000, optional + 76);
    buffer.writeUInt32LE(0x100000, optional + 80);
    buffer.writeUInt32LE(0x1000, optional + 84);
    buffer.writeUInt32LE(0, optional + 88);
    buffer.writeUInt32LE(16, optional + 92);
  }
  const writeSection = (
    tableIndex: number,
    name: string,
    virtualSize: number,
    virtualAddress: number,
    rawSizeValue: number,
    rawOffsetValue: number,
    characteristics: number,
  ) => {
    const base = sectionTableOffset + tableIndex * 40;
    Buffer.from(name, 'latin1').copy(buffer, base, 0, 8);
    buffer.writeUInt32LE(virtualSize, base + 8);
    buffer.writeUInt32LE(virtualAddress, base + 12);
    buffer.writeUInt32LE(rawSizeValue, base + 16);
    buffer.writeUInt32LE(rawOffsetValue, base + 20);
    buffer.writeUInt32LE(characteristics, base + 36);
  };
  let tableIndex = 0;
  if (includeText) {
    writeSection(tableIndex, '.text', 0x40, 0x1000, 0x40, textRawOffset, 0x60000020);
    tableIndex += 1;
  }
  const buildInfoSectionRawOffset = dataRawOffset;
  const buildInfoOffset = dataRawOffset + leadingPad;
  if (includeBuildInfoSection) {
    writeSection(
      tableIndex,
      options.sectionName ?? '.data',
      rawSize,
      dataVirtualAddress,
      options.sectionRawSizeOverride ?? rawSize,
      options.sectionRawOffsetOverride ?? dataRawOffset,
      0xc0000040,
    );
  }
  if (buildInfo !== null) {
    buildInfo.copy(buffer, buildInfoOffset);
  }
  const finalBuffer =
    options.truncateTo !== undefined
      ? Buffer.from(buffer.subarray(0, Math.max(0, options.truncateTo)))
      : buffer;
  return {
    buffer: finalBuffer,
    peOffset,
    sectionTableOffset,
    buildInfoSectionRawOffset,
    buildInfoSectionVirtualAddress: dataVirtualAddress,
    buildInfoSectionRawSize: rawSize,
    buildInfoOffset,
  };
}

/** Create a temporary directory for fixture files. Caller must clean it up. */
export function createGoBinaryTempDir(): string {
  return mkdtempSync(path.join(tmpdir(), 'ward-go-binary-'));
}

/** Write a fixture buffer into a temporary directory under the given name. */
export function writeGoBinaryFixture(dir: string, name: string, buffer: Buffer): string {
  const target = path.join(dir, name);
  writeFileSync(target, buffer);
  return target;
}

/** Remove a temporary fixture directory recursively. */
export function cleanupGoBinaryTempDir(dir: string): void {
  rmSync(dir, { recursive: true, force: true });
}
