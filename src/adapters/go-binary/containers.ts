import {
  createRangeSource,
  isNonNegativeSafeInteger,
  readChecked,
  safeAdd,
  safeMultiply,
} from './reader.js';
import { GoBinaryParseError } from './types.js';
import type {
  GoBinaryBuildInfoLocation,
  GoBinaryByteSource,
  GoBinaryContainerAnalysis,
  GoBinaryEndianness,
  GoBinaryErrorDetails,
  GoBinarySliceLocation,
  ResolvedGoBinaryOptions,
} from './types.js';

/** The 14-byte magic prefix of every Go buildinfo blob. */
export const GO_BUILDINFO_MAGIC = Buffer.from([
  0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66, 0x3a,
]);

/** Maximum section headers accepted from any container. */
const MAX_SECTIONS = 4096;

/** Maximum load commands accepted from a Mach-O slice. */
const MAX_LOAD_COMMANDS = 4096;

/** Maximum fat Mach-O slices accepted. */
const MAX_FAT_SLICES = 64;

/** Maximum bytes accepted for an ELF section-name string table read. */
const MAX_ELF_NAME_TABLE_BYTES = 4 * 1024 * 1024;

/** Maximum accepted ELF e_shentsize; real ELF32/ELF64 entries are 40/64 bytes. */
const MAX_ELF_SECTION_ENTRY_SIZE = 1024;

/** Maximum bytes read for a whole ELF section header table (4096 * 64 = 256 KiB real max). */
const MAX_ELF_SECTION_TABLE_BYTES = 1024 * 1024;

/** Maximum bytes read for a single Mach-O segment load command (header + bounded section table). */
const MAX_MACHO_SEGMENT_COMMAND_BYTES = 1024 * 1024;

/** Chunk size used by the bounded buildinfo magic scanner. */
const SCAN_CHUNK_BYTES = 64 * 1024;

/** Mach-O load command identifiers relevant to section lookup. */
const LC_SEGMENT = 0x1;
const LC_SEGMENT_64 = 0x19;

/** PE section names that unambiguously identify a Go buildinfo section. */
const PE_BUILDINFO_SECTION_NAMES = new Set([
  '.go.buildinfo',
  '.go.buil',
  '.gobuild',
  '.gobuildinfo',
  '__go_buildinfo',
]);

function containerError(
  code: 'malformed-container' | 'truncated-container',
  detail: string,
  message: string,
  hint: string,
  details: GoBinaryErrorDetails = {},
): GoBinaryParseError {
  return new GoBinaryParseError(code, message, hint, { ...details, detail });
}

function malformed(
  detail: string,
  message: string,
  details: GoBinaryErrorDetails = {},
): GoBinaryParseError {
  return containerError(
    'malformed-container',
    detail,
    message,
    'The file has a malformed or out-of-bounds executable container header. Verify the binary is not corrupted and retry on a trusted local copy.',
    details,
  );
}

function truncated(
  detail: string,
  message: string,
  details: GoBinaryErrorDetails = {},
): GoBinaryParseError {
  return containerError(
    'truncated-container',
    detail,
    message,
    'The file appears truncated or is not a complete executable container. Obtain a complete local copy and retry.',
    details,
  );
}

function noBuildInfo(details: GoBinaryErrorDetails): GoBinaryParseError {
  return new GoBinaryParseError(
    'no-buildinfo',
    'No Go build information blob was found in the executable container.',
    'Go buildinfo parsing supports Go 1.18+ inline buildinfo in ELF (.go.buildinfo), Mach-O (__go_buildinfo) and PE binaries. If this is a stripped, packed or non-Go binary, use generic_strings_extract or generic_secret_scan instead; if the bounded fallback scan hit its cap, raise maxFallbackScanBytes.',
    { detail: 'magic-not-found', ...details },
  );
}

function requireSpan(
  offset: number,
  length: number,
  limit: number,
  detail: string,
  message: string,
  details: GoBinaryErrorDetails = {},
): void {
  const end = safeAdd(offset, length);
  if (end === null) {
    throw malformed('integer-overflow', `${message}: offset/length exceeds safe integer range.`, {
      ...details,
      offset,
      length,
    });
  }
  if (end > limit) {
    throw malformed(
      detail,
      `${message}: range ${offset}+${length} exceeds available size ${limit}.`,
      { ...details, offset, length },
    );
  }
}

function readU16(buffer: Buffer, offset: number, endianness: GoBinaryEndianness): number {
  return endianness === 'little' ? buffer.readUInt16LE(offset) : buffer.readUInt16BE(offset);
}

function readU32(buffer: Buffer, offset: number, endianness: GoBinaryEndianness): number {
  return endianness === 'little' ? buffer.readUInt32LE(offset) : buffer.readUInt32BE(offset);
}

function readU64(
  buffer: Buffer,
  offset: number,
  endianness: GoBinaryEndianness,
  detail: string,
): number {
  const value =
    endianness === 'little' ? buffer.readBigUInt64LE(offset) : buffer.readBigUInt64BE(offset);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw malformed('integer-overflow', `${detail}: 64-bit value exceeds safe integer range.`);
  }
  return Number(value);
}

function cString(buffer: Buffer): string {
  const end = buffer.indexOf(0);
  const slice = end === -1 ? buffer : buffer.subarray(0, end);
  return slice.toString('latin1');
}

interface MagicScanResult {
  offset: number | null;
  scannedBytes: number;
  truncated: boolean;
}

/**
 * Scan a bounded byte range for the buildinfo magic. Reads at most `maxBytes`
 * bytes from the source and never reads outside [start, end).
 */
async function scanForMagic(
  source: GoBinaryByteSource,
  start: number,
  end: number,
  maxBytes: number,
): Promise<MagicScanResult> {
  if (!isNonNegativeSafeInteger(start) || !isNonNegativeSafeInteger(end) || start > end) {
    throw malformed('invalid-scan-range', 'Invalid magic scan range.');
  }
  if (end > source.size) {
    throw malformed('invalid-scan-range', 'Magic scan range exceeds source size.');
  }
  const available = end - start;
  const limit = Math.min(available, Math.max(0, maxBytes));
  const scanEnd = start + limit;
  if (limit < GO_BUILDINFO_MAGIC.length) {
    return { offset: null, scannedBytes: 0, truncated: available > 0 };
  }
  const overlap = GO_BUILDINFO_MAGIC.length - 1;
  let carry = Buffer.alloc(0);
  let position = start;
  while (position < scanEnd) {
    const length = Math.min(SCAN_CHUNK_BYTES, scanEnd - position);
    const chunk = await readChecked(source, position, length);
    const window = carry.length > 0 ? Buffer.concat([carry, chunk]) : chunk;
    const windowStart = position - carry.length;
    const found = window.indexOf(GO_BUILDINFO_MAGIC);
    const scannedBytes = position + length - start;
    if (found !== -1) {
      return { offset: windowStart + found, scannedBytes, truncated: limit < available };
    }
    const keep = Math.min(overlap, window.length);
    carry = Buffer.from(window.subarray(window.length - keep));
    position += length;
  }
  return { offset: null, scannedBytes: limit, truncated: limit < available };
}

function fallbackLocation(
  sourceSize: number,
  baseOffset: number,
  relativeMagicOffset: number,
): GoBinaryBuildInfoLocation {
  const fileOffset = baseOffset + relativeMagicOffset;
  return {
    section: null,
    sectionSource: 'fallback-scan',
    sectionOffset: fileOffset,
    sectionSize: sourceSize - relativeMagicOffset,
    fileOffset,
  };
}

interface ElfSectionHeader {
  nameOffset: number;
  offset: number;
  size: number;
  link: number;
}

function parseElfSectionHeader(
  table: Buffer,
  index: number,
  entrySize: number,
  bits: 32 | 64,
  endianness: GoBinaryEndianness,
): ElfSectionHeader {
  const base = index * entrySize;
  const nameOffset = readU32(table, base, endianness);
  if (bits === 64) {
    return {
      nameOffset,
      offset: readU64(table, base + 24, endianness, 'ELF section offset'),
      size: readU64(table, base + 32, endianness, 'ELF section size'),
      link: readU32(table, base + 40, endianness),
    };
  }
  return {
    nameOffset,
    offset: readU32(table, base + 16, endianness),
    size: readU32(table, base + 20, endianness),
    link: readU32(table, base + 24, endianness),
  };
}

function elfSectionName(strtab: Buffer | null, nameOffset: number): string | null {
  if (strtab === null || nameOffset >= strtab.length) return null;
  const end = strtab.indexOf(0, nameOffset);
  const slice = end === -1 ? strtab.subarray(nameOffset) : strtab.subarray(nameOffset, end);
  return slice.toString('latin1');
}

interface ElfLocateResult {
  bits: 32 | 64;
  endianness: GoBinaryEndianness;
  location: GoBinaryBuildInfoLocation;
}

async function locateInElf(
  source: GoBinaryByteSource,
  options: ResolvedGoBinaryOptions,
): Promise<ElfLocateResult> {
  if (source.size < 16) {
    throw truncated('elf-ident', 'ELF identification header is truncated.');
  }
  const ident = await readChecked(source, 0, 16);
  if (!ident.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) {
    throw malformed('invalid-elf-magic', 'Missing ELF magic bytes.');
  }
  const elfClass = ident[4];
  const elfData = ident[5];
  if (elfClass !== 1 && elfClass !== 2) {
    throw malformed('invalid-elf-class', `Unsupported ELF class byte ${String(elfClass)}.`);
  }
  if (elfData !== 1 && elfData !== 2) {
    throw malformed(
      'invalid-elf-endianness',
      `Unsupported ELF data encoding byte ${String(elfData)}.`,
    );
  }
  const bits: 32 | 64 = elfClass === 2 ? 64 : 32;
  const endianness: GoBinaryEndianness = elfData === 2 ? 'big' : 'little';
  const headerSize = bits === 64 ? 64 : 52;
  if (source.size < headerSize) {
    throw truncated('elf-header', `ELF${bits} header requires ${headerSize} bytes.`);
  }
  const header = await readChecked(source, 0, headerSize);
  let sectionOffset: number;
  let sectionCountRaw: number;
  let sectionEntrySize: number;
  let stringTableIndexRaw: number;
  if (bits === 64) {
    sectionOffset = readU64(header, 40, endianness, 'ELF section header offset');
    sectionEntrySize = readU16(header, 58, endianness);
    sectionCountRaw = readU16(header, 60, endianness);
    stringTableIndexRaw = readU16(header, 62, endianness);
  } else {
    sectionOffset = readU32(header, 32, endianness);
    sectionEntrySize = readU16(header, 46, endianness);
    sectionCountRaw = readU16(header, 48, endianness);
    stringTableIndexRaw = readU16(header, 50, endianness);
  }
  const expectedEntrySize = bits === 64 ? 64 : 40;
  if (sectionOffset === 0) {
    if (sectionCountRaw !== 0 || (stringTableIndexRaw !== 0 && stringTableIndexRaw !== 0xffff)) {
      throw malformed(
        'missing-section-table',
        'ELF header declares sections but has no section header table offset.',
      );
    }
    return {
      bits,
      endianness,
      location: await scanElfFallback(source, options),
    };
  }
  if (sectionEntrySize < expectedEntrySize) {
    throw malformed(
      'invalid-section-header-size',
      `ELF section header entry size ${sectionEntrySize} is smaller than ${expectedEntrySize}.`,
    );
  }
  if (sectionEntrySize > MAX_ELF_SECTION_ENTRY_SIZE) {
    throw malformed(
      'section-header-entry-too-large',
      `ELF section header entry size ${sectionEntrySize} exceeds the maximum supported ${MAX_ELF_SECTION_ENTRY_SIZE}.`,
    );
  }
  let sectionCount = sectionCountRaw;
  if (sectionCount === 0) {
    requireSpan(
      sectionOffset,
      expectedEntrySize,
      source.size,
      'section-table-out-of-bounds',
      'ELF extended section count header is out of bounds',
    );
    const first = await readChecked(source, sectionOffset, expectedEntrySize);
    sectionCount =
      bits === 64
        ? readU64(first, 32, endianness, 'ELF extended section count')
        : readU32(first, 20, endianness);
    if (sectionCount > MAX_SECTIONS) {
      throw malformed(
        'too-many-sections',
        `ELF section count ${sectionCount} exceeds the maximum supported ${MAX_SECTIONS}.`,
      );
    }
  }
  if (sectionCount > MAX_SECTIONS) {
    throw malformed(
      'too-many-sections',
      `ELF section count ${sectionCount} exceeds the maximum supported ${MAX_SECTIONS}.`,
    );
  }
  if (sectionCount === 0) {
    return {
      bits,
      endianness,
      location: await scanElfFallback(source, options),
    };
  }
  const tableSize = safeMultiply(sectionCount, sectionEntrySize);
  if (tableSize === null) {
    throw malformed('integer-overflow', 'ELF section header table size overflows.');
  }
  if (tableSize > MAX_ELF_SECTION_TABLE_BYTES) {
    throw malformed(
      'section-table-too-large',
      `ELF section header table size ${tableSize} exceeds the maximum supported ${MAX_ELF_SECTION_TABLE_BYTES} bytes.`,
    );
  }
  requireSpan(
    sectionOffset,
    tableSize,
    source.size,
    'section-table-out-of-bounds',
    'ELF section header table is out of bounds',
  );
  const table = await readChecked(source, sectionOffset, tableSize);
  const sections: ElfSectionHeader[] = [];
  for (let index = 0; index < sectionCount; index += 1) {
    sections.push(parseElfSectionHeader(table, index, sectionEntrySize, bits, endianness));
  }
  const firstSection = sections[0];
  const stringTableIndex =
    stringTableIndexRaw === 0xffff ? (firstSection ? firstSection.link : 0) : stringTableIndexRaw;
  let nameTable: Buffer | null = null;
  if (stringTableIndex !== 0) {
    if (stringTableIndex >= sectionCount) {
      throw malformed(
        'invalid-shstrndx',
        `ELF section name table index ${stringTableIndex} is out of range (${sectionCount} sections).`,
      );
    }
    const nameSection = sections[stringTableIndex];
    if (nameSection === undefined) {
      throw malformed('invalid-shstrndx', 'ELF section name table header is missing.');
    }
    requireSpan(
      nameSection.offset,
      nameSection.size,
      source.size,
      'section-out-of-bounds',
      'ELF section name string table is out of bounds',
      { section: 'shstrtab' },
    );
    const readable = Math.min(nameSection.size, MAX_ELF_NAME_TABLE_BYTES);
    nameTable =
      readable > 0 ? await readChecked(source, nameSection.offset, readable) : Buffer.alloc(0);
  }
  for (const section of sections) {
    const name = elfSectionName(nameTable, section.nameOffset);
    if (name !== '.go.buildinfo') continue;
    requireSpan(
      section.offset,
      section.size,
      source.size,
      'section-out-of-bounds',
      'ELF .go.buildinfo section is out of bounds',
      { section: '.go.buildinfo' },
    );
    if (section.size === 0) {
      throw malformed('empty-section', 'ELF .go.buildinfo section is empty.', {
        section: '.go.buildinfo',
        offset: section.offset,
      });
    }
    return {
      bits,
      endianness,
      location: {
        section: '.go.buildinfo',
        sectionSource: 'named-section',
        sectionOffset: section.offset,
        sectionSize: section.size,
        fileOffset: section.offset,
      },
    };
  }
  return {
    bits,
    endianness,
    location: await scanElfFallback(source, options),
  };
}

async function scanElfFallback(
  source: GoBinaryByteSource,
  options: ResolvedGoBinaryOptions,
): Promise<GoBinaryBuildInfoLocation> {
  const scan = await scanForMagic(source, 0, source.size, options.maxFallbackScanBytes);
  if (scan.offset !== null) {
    return fallbackLocation(source.size, 0, scan.offset);
  }
  throw noBuildInfo({
    format: 'elf',
    scannedBytes: scan.scannedBytes,
    limit: options.maxFallbackScanBytes,
    truncated: scan.truncated,
  });
}

interface MachOMagic {
  bits: 32 | 64;
  endianness: GoBinaryEndianness;
}

function parseMachOMagic(buffer: Buffer): MachOMagic | null {
  if (buffer.length < 4) return null;
  const big = buffer.readUInt32BE(0);
  const little = buffer.readUInt32LE(0);
  if (big === 0xfeedface) return { bits: 32, endianness: 'big' };
  if (little === 0xfeedface) return { bits: 32, endianness: 'little' };
  if (big === 0xfeedfacf) return { bits: 64, endianness: 'big' };
  if (little === 0xfeedfacf) return { bits: 64, endianness: 'little' };
  return null;
}

interface FatMagic {
  arch64: boolean;
  endianness: GoBinaryEndianness;
}

function parseFatMagic(buffer: Buffer): FatMagic | null {
  if (buffer.length < 4) return null;
  const big = buffer.readUInt32BE(0);
  const little = buffer.readUInt32LE(0);
  if (big === 0xcafebabe) return { arch64: false, endianness: 'big' };
  if (little === 0xcafebabe) return { arch64: false, endianness: 'little' };
  if (big === 0xcafebabf) return { arch64: true, endianness: 'big' };
  if (little === 0xcafebabf) return { arch64: true, endianness: 'little' };
  return null;
}

const CPU_ARCH_NAMES = new Map<number, string>([
  [7, 'x86'],
  [0x01000007, 'x86_64'],
  [12, 'arm'],
  [0x0100000c, 'arm64'],
  [0x0200000c, 'arm64_32'],
  [18, 'ppc'],
  [0x01000012, 'ppc64'],
  [6, 'm68k'],
  [11, 'hppa'],
  [13, 'm88k'],
  [14, 'sparc'],
  [16, 'i860'],
]);

/** Convert a Mach-O CPU type to a stable architecture label. */
export function machoArchName(cputype: number): string {
  const key = cputype >>> 0;
  return CPU_ARCH_NAMES.get(key) ?? `cpu_${key}`;
}

interface MachOSliceAnalysis {
  bits: 32 | 64;
  endianness: GoBinaryEndianness;
  cputype: number;
  cpusubtype: number;
  location: GoBinaryBuildInfoLocation;
}

async function locateInMachOSlice(
  source: GoBinaryByteSource,
  options: ResolvedGoBinaryOptions,
  baseOffset: number,
): Promise<MachOSliceAnalysis> {
  if (source.size < 4) {
    throw truncated('macho-header', 'Mach-O header is truncated.');
  }
  const magicBuffer = await readChecked(source, 0, 4);
  const magic = parseMachOMagic(magicBuffer);
  if (magic === null) {
    throw malformed('invalid-macho-magic', 'Unrecognized Mach-O header magic.');
  }
  const headerSize = magic.bits === 64 ? 32 : 28;
  if (source.size < headerSize) {
    throw truncated('macho-header', `Mach-O${magic.bits} header requires ${headerSize} bytes.`);
  }
  const header = await readChecked(source, 0, headerSize);
  const cputype = readU32(header, 4, magic.endianness);
  const cpusubtype = readU32(header, 8, magic.endianness);
  const ncmds = readU32(header, 16, magic.endianness);
  const sizeofcmds = readU32(header, 20, magic.endianness);
  if (ncmds > MAX_LOAD_COMMANDS) {
    throw malformed(
      'too-many-load-commands',
      `Mach-O load command count ${ncmds} exceeds the maximum supported ${MAX_LOAD_COMMANDS}.`,
    );
  }
  const commandsEnd = safeAdd(headerSize, sizeofcmds);
  if (commandsEnd === null) {
    throw malformed('integer-overflow', 'Mach-O load command region size overflows.');
  }
  if (commandsEnd > source.size) {
    throw truncated(
      'load-commands-truncated',
      `Mach-O load commands (${headerSize}+${sizeofcmds}) extend beyond the slice size ${source.size}.`,
    );
  }
  let cursor = headerSize;
  let consumed = 0;
  let totalSections = 0;
  let found: GoBinaryBuildInfoLocation | null = null;
  for (let commandIndex = 0; commandIndex < ncmds; commandIndex += 1) {
    if (cursor + 8 > commandsEnd) {
      throw malformed(
        'load-command-out-of-bounds',
        `Mach-O load command ${commandIndex} header exceeds the load command region.`,
      );
    }
    const commandHeader = await readChecked(source, cursor, 8);
    const command = readU32(commandHeader, 0, magic.endianness);
    const commandSize = readU32(commandHeader, 4, magic.endianness);
    if (commandSize < 8 || commandSize % 4 !== 0 || commandSize > commandsEnd - cursor) {
      throw malformed(
        'invalid-load-command-size',
        `Mach-O load command ${commandIndex} has invalid size ${commandSize} at offset ${cursor}.`,
      );
    }
    if (command === LC_SEGMENT || command === LC_SEGMENT_64) {
      const is64 = command === LC_SEGMENT_64;
      const segmentHeaderSize = is64 ? 72 : 56;
      const sectionEntrySize = is64 ? 80 : 68;
      if (commandSize < segmentHeaderSize) {
        throw malformed(
          'invalid-segment-command',
          `Mach-O segment command ${commandIndex} is shorter than its header.`,
        );
      }
      if (commandSize > MAX_MACHO_SEGMENT_COMMAND_BYTES) {
        throw malformed(
          'segment-command-too-large',
          `Mach-O segment command ${commandIndex} declares ${commandSize} bytes, exceeding the maximum supported ${MAX_MACHO_SEGMENT_COMMAND_BYTES}.`,
        );
      }
      // Read only the fixed segment header first; a malformed commandSize may
      // cover nearly the whole slice, so the section table size is derived
      // from the bounded section count and read separately.
      const segmentHeader = await readChecked(source, cursor, segmentHeaderSize);
      const sectionCount = readU32(segmentHeader, is64 ? 64 : 48, magic.endianness);
      if (totalSections + sectionCount > MAX_SECTIONS) {
        throw malformed(
          'too-many-sections',
          `Mach-O section count exceeds the maximum supported ${MAX_SECTIONS}.`,
        );
      }
      const sectionTableBytes = safeMultiply(sectionCount, sectionEntrySize);
      if (sectionTableBytes === null) {
        throw malformed('integer-overflow', 'Mach-O segment section table size overflows.');
      }
      const expectedSize = safeAdd(segmentHeaderSize, sectionTableBytes);
      if (expectedSize === null) {
        throw malformed('integer-overflow', 'Mach-O segment command size overflows.');
      }
      if (expectedSize > commandSize) {
        throw malformed(
          'section-table-overflow',
          `Mach-O segment command ${commandIndex} section table exceeds its command size.`,
        );
      }
      if (expectedSize > MAX_MACHO_SEGMENT_COMMAND_BYTES) {
        throw malformed(
          'segment-command-too-large',
          `Mach-O segment command ${commandIndex} requires ${expectedSize} bytes, exceeding the maximum supported ${MAX_MACHO_SEGMENT_COMMAND_BYTES}.`,
        );
      }
      const segment =
        expectedSize === segmentHeaderSize
          ? segmentHeader
          : await readChecked(source, cursor, expectedSize);
      totalSections += sectionCount;
      for (let sectionIndex = 0; sectionIndex < sectionCount; sectionIndex += 1) {
        const base = segmentHeaderSize + sectionIndex * sectionEntrySize;
        const sectionName = cString(segment.subarray(base, base + 16));
        if (sectionName !== '__go_buildinfo' || found !== null) continue;
        const sectionOffset = is64
          ? readU32(segment, base + 48, magic.endianness)
          : readU32(segment, base + 40, magic.endianness);
        const sectionSize = is64
          ? readU64(segment, base + 40, magic.endianness, 'Mach-O section size')
          : readU32(segment, base + 36, magic.endianness);
        requireSpan(
          sectionOffset,
          sectionSize,
          source.size,
          'section-out-of-bounds',
          'Mach-O __go_buildinfo section is out of bounds',
          { section: '__go_buildinfo' },
        );
        if (sectionSize === 0) {
          throw malformed('empty-section', 'Mach-O __go_buildinfo section is empty.', {
            section: '__go_buildinfo',
            offset: sectionOffset,
          });
        }
        found = {
          section: '__go_buildinfo',
          sectionSource: 'named-section',
          sectionOffset: baseOffset + sectionOffset,
          sectionSize,
          fileOffset: baseOffset + sectionOffset,
        };
      }
    }
    cursor += commandSize;
    consumed += commandSize;
  }
  if (consumed !== sizeofcmds) {
    throw malformed(
      'load-command-size-mismatch',
      `Mach-O load command bytes consumed (${consumed}) do not match sizeofcmds (${sizeofcmds}).`,
    );
  }
  if (found !== null) {
    return {
      bits: magic.bits,
      endianness: magic.endianness,
      cputype,
      cpusubtype,
      location: found,
    };
  }
  const scan = await scanForMagic(source, 0, source.size, options.maxFallbackScanBytes);
  if (scan.offset !== null) {
    return {
      bits: magic.bits,
      endianness: magic.endianness,
      cputype,
      cpusubtype,
      location: fallbackLocation(source.size, baseOffset, scan.offset),
    };
  }
  throw noBuildInfo({
    format: 'macho',
    scannedBytes: scan.scannedBytes,
    limit: options.maxFallbackScanBytes,
    truncated: scan.truncated,
  });
}

async function locateInMachOFat(
  source: GoBinaryByteSource,
  options: ResolvedGoBinaryOptions,
): Promise<GoBinaryContainerAnalysis> {
  if (source.size < 8) {
    throw truncated('fat-header', 'Fat Mach-O header is truncated.');
  }
  const header = await readChecked(source, 0, 8);
  const magic = parseFatMagic(header);
  if (magic === null) {
    throw malformed('invalid-fat-magic', 'Unrecognized fat Mach-O header magic.');
  }
  const sliceCount = readU32(header, 4, magic.endianness);
  if (sliceCount === 0) {
    throw malformed('empty-fat-container', 'Fat Mach-O container has zero slices.');
  }
  if (sliceCount > MAX_FAT_SLICES) {
    throw malformed(
      'too-many-slices',
      `Fat Mach-O slice count ${sliceCount} exceeds the maximum supported ${MAX_FAT_SLICES}.`,
    );
  }
  const entrySize = magic.arch64 ? 32 : 20;
  const tableSize = safeMultiply(sliceCount, entrySize);
  if (tableSize === null) {
    throw malformed('integer-overflow', 'Fat Mach-O arch table size overflows.');
  }
  const tableEnd = safeAdd(8, tableSize);
  if (tableEnd === null) {
    throw malformed('integer-overflow', 'Fat Mach-O arch table end overflows.');
  }
  if (tableEnd > source.size) {
    throw truncated(
      'fat-arch-table-truncated',
      `Fat Mach-O arch table requires ${tableEnd} bytes but the file has ${source.size}.`,
    );
  }
  const table = await readChecked(source, 8, tableSize);
  const slices: GoBinarySliceLocation[] = [];
  for (let sliceIndex = 0; sliceIndex < sliceCount; sliceIndex += 1) {
    const base = sliceIndex * entrySize;
    const cputype = readU32(table, base, magic.endianness);
    const cpusubtype = readU32(table, base + 4, magic.endianness);
    const offset = magic.arch64
      ? readU64(table, base + 8, magic.endianness, 'Fat Mach-O slice offset')
      : readU32(table, base + 8, magic.endianness);
    const size = magic.arch64
      ? readU64(table, base + 16, magic.endianness, 'Fat Mach-O slice size')
      : readU32(table, base + 12, magic.endianness);
    requireSpan(
      offset,
      size,
      source.size,
      'slice-out-of-bounds',
      `Fat Mach-O slice ${sliceIndex} is out of bounds`,
      {
        sliceIndex,
      },
    );
    if (size === 0) {
      throw malformed('empty-slice', `Fat Mach-O slice ${sliceIndex} is empty.`, { sliceIndex });
    }
    const sliceSource = createRangeSource(source, offset, size);
    let detected: MachOMagic | null = null;
    try {
      const magicBytes = await readChecked(sliceSource, 0, Math.min(4, size));
      detected = parseMachOMagic(magicBytes);
    } catch {
      // Leave detected null; the slice error below records the failure.
    }
    try {
      const parsed = await locateInMachOSlice(sliceSource, options, offset);
      slices.push({
        sliceIndex,
        arch: machoArchName(parsed.cputype),
        cputype: parsed.cputype,
        cpusubtype: parsed.cpusubtype,
        offset,
        size,
        bits: parsed.bits,
        endianness: parsed.endianness,
        location: parsed.location,
        error: null,
      });
    } catch (error) {
      if (!(error instanceof GoBinaryParseError)) throw error;
      slices.push({
        sliceIndex,
        arch: machoArchName(cputype),
        cputype,
        cpusubtype,
        offset,
        size,
        bits: detected?.bits ?? 64,
        endianness: detected?.endianness ?? 'little',
        location: null,
        error,
      });
    }
  }
  const first = slices[0];
  return {
    container: 'macho-fat',
    format: 'macho',
    bits: first?.bits ?? 64,
    endianness: first?.endianness ?? 'little',
    slices,
  };
}

/** Parsed PE section table entry used by RVA mapping. */
export interface PeSectionInfo {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  rawOffset: number;
}

/**
 * Translate a PE RVA to a file offset using the PE headers and section table.
 * Returns null when the RVA is not backed by file bytes.
 */
export function peRvaToFileOffset(
  sections: readonly PeSectionInfo[],
  sizeOfHeaders: number,
  fileSize: number,
  rva: number,
): number | null {
  if (!isNonNegativeSafeInteger(rva) || !isNonNegativeSafeInteger(fileSize)) return null;
  if (rva < sizeOfHeaders) return rva < fileSize ? rva : null;
  for (const section of sections) {
    const span = Math.max(section.virtualSize, section.rawSize);
    if (rva < section.virtualAddress) continue;
    const delta = rva - section.virtualAddress;
    if (delta >= span) continue;
    if (delta >= section.rawSize) return null;
    const offset = section.rawOffset + delta;
    if (!isNonNegativeSafeInteger(offset) || offset >= fileSize) return null;
    return offset;
  }
  return null;
}

interface PeLocateResult {
  bits: 32 | 64;
  location: GoBinaryBuildInfoLocation;
}

async function locateInPe(
  source: GoBinaryByteSource,
  options: ResolvedGoBinaryOptions,
): Promise<PeLocateResult> {
  if (source.size < 64) {
    throw truncated('pe-dos-header', 'PE DOS header requires at least 64 bytes.');
  }
  const dos = await readChecked(source, 0, 64);
  if (dos[0] !== 0x4d || dos[1] !== 0x5a) {
    throw malformed('invalid-pe-magic', 'Missing MZ signature.');
  }
  const peOffset = dos.readUInt32LE(0x3c);
  if (peOffset < 64) {
    throw malformed('invalid-pe-offset', `PE header offset ${peOffset} overlaps the DOS header.`);
  }
  const peHeaderEnd = safeAdd(peOffset, 24);
  if (peHeaderEnd === null) {
    throw malformed('integer-overflow', 'PE header offset overflows.');
  }
  if (peHeaderEnd > source.size) {
    throw truncated(
      'pe-header',
      `PE header at ${peOffset} extends beyond the file size ${source.size}.`,
    );
  }
  const peHeader = await readChecked(source, peOffset, 24);
  if (!peHeader.subarray(0, 4).equals(Buffer.from([0x50, 0x45, 0x00, 0x00]))) {
    throw malformed('invalid-pe-signature', 'Missing PE\\0\\0 signature.');
  }
  const sectionCount = peHeader.readUInt16LE(6);
  const optionalSize = peHeader.readUInt16LE(20);
  if (sectionCount > MAX_SECTIONS) {
    throw malformed(
      'too-many-sections',
      `PE section count ${sectionCount} exceeds the maximum supported ${MAX_SECTIONS}.`,
    );
  }
  if (optionalSize < 2) {
    throw malformed(
      'invalid-optional-header',
      `PE optional header size ${optionalSize} is too small.`,
    );
  }
  const optionalStart = peHeaderEnd;
  const optionalEnd = safeAdd(optionalStart, optionalSize);
  if (optionalEnd === null) {
    throw malformed('integer-overflow', 'PE optional header size overflows.');
  }
  if (optionalEnd > source.size) {
    throw truncated(
      'optional-header-truncated',
      `PE optional header (${optionalStart}+${optionalSize}) extends beyond file size ${source.size}.`,
    );
  }
  const optionalHeader = await readChecked(source, optionalStart, optionalSize);
  const optionalMagic = optionalHeader.readUInt16LE(0);
  let bits: 32 | 64;
  if (optionalMagic === 0x10b) bits = 32;
  else if (optionalMagic === 0x20b) bits = 64;
  else {
    throw malformed(
      'invalid-optional-magic',
      `Unsupported PE optional header magic 0x${optionalMagic.toString(16)}.`,
    );
  }
  const minimumOptionalSize = bits === 32 ? 96 : 112;
  if (optionalSize < minimumOptionalSize) {
    throw malformed(
      'optional-header-too-short',
      `PE32${bits === 64 ? '+' : ''} optional header requires at least ${minimumOptionalSize} bytes.`,
    );
  }
  const sizeOfHeaders = optionalHeader.readUInt32LE(60);
  const sectionTableSize = safeMultiply(sectionCount, 40);
  if (sectionTableSize === null) {
    throw malformed('integer-overflow', 'PE section table size overflows.');
  }
  requireSpan(
    optionalEnd,
    sectionTableSize,
    source.size,
    'section-table-out-of-bounds',
    'PE section table is out of bounds',
  );
  const sectionTable =
    sectionTableSize > 0
      ? await readChecked(source, optionalEnd, sectionTableSize)
      : Buffer.alloc(0);
  const sections: PeSectionInfo[] = [];
  for (let index = 0; index < sectionCount; index += 1) {
    const base = index * 40;
    const name = cString(sectionTable.subarray(base, base + 8));
    const virtualSize = sectionTable.readUInt32LE(base + 8);
    const virtualAddress = sectionTable.readUInt32LE(base + 12);
    const rawSize = sectionTable.readUInt32LE(base + 16);
    const rawOffset = sectionTable.readUInt32LE(base + 20);
    if (rawSize > 0) {
      // Section names are arbitrary 8-byte fields from an untrusted file;
      // never echo them in error messages or details. Refer to the section by
      // its table index instead.
      requireSpan(
        rawOffset,
        rawSize,
        source.size,
        'section-out-of-bounds',
        `PE section #${index} (raw offset ${rawOffset}, size ${rawSize}) is out of bounds`,
        {
          sectionIndex: index,
        },
      );
    }
    sections.push({ name, virtualSize, virtualAddress, rawSize, rawOffset });
  }
  for (let index = 0; index < sections.length; index += 1) {
    const section = sections[index];
    if (section === undefined) continue;
    if (!PE_BUILDINFO_SECTION_NAMES.has(section.name)) continue;
    // section.name is one of the fixed safe names in PE_BUILDINFO_SECTION_NAMES.
    const safeName = section.name;
    if (section.rawSize === 0) {
      throw malformed('empty-section', `PE section "${safeName}" is empty.`, {
        section: safeName,
      });
    }
    const mapped = peRvaToFileOffset(sections, sizeOfHeaders, source.size, section.virtualAddress);
    if (mapped === null) {
      throw malformed(
        'rva-mapping-failed',
        `Cannot map PE section "${safeName}" RVA to a file offset.`,
        {
          section: safeName,
        },
      );
    }
    return {
      bits,
      location: {
        section: safeName,
        sectionSource: 'named-section',
        sectionOffset: mapped,
        sectionSize: section.rawSize,
        fileOffset: mapped,
      },
    };
  }
  let remaining = options.maxFallbackScanBytes;
  let scannedBytes = 0;
  let truncatedScan = false;
  for (let index = 0; index < sections.length; index += 1) {
    const section = sections[index];
    if (section === undefined) continue;
    if (section.rawSize === 0) continue;
    const limit = Math.min(section.rawSize, remaining);
    if (limit <= 0) {
      truncatedScan = true;
      break;
    }
    const scan = await scanForMagic(source, section.rawOffset, section.rawOffset + limit, limit);
    scannedBytes += scan.scannedBytes;
    remaining -= scan.scannedBytes;
    if (scan.offset !== null) {
      const rva = section.virtualAddress + (scan.offset - section.rawOffset);
      const mapped = peRvaToFileOffset(sections, sizeOfHeaders, source.size, rva);
      if (mapped !== scan.offset) {
        throw malformed(
          'rva-mapping-mismatch',
          `PE RVA mapping for a buildinfo candidate in section #${index} did not round-trip.`,
          { sectionIndex: index, offset: scan.offset },
        );
      }
      return {
        bits,
        location: {
          section: section.name,
          sectionSource: 'fallback-scan',
          sectionOffset: section.rawOffset,
          sectionSize: section.rawSize,
          fileOffset: scan.offset,
        },
      };
    }
    if (limit < section.rawSize || scan.truncated) {
      truncatedScan = true;
      break;
    }
  }
  if (remaining > 0) {
    const limit = Math.min(source.size, remaining);
    const scan = await scanForMagic(source, 0, limit, limit);
    scannedBytes += scan.scannedBytes;
    if (scan.offset !== null) {
      return {
        bits,
        location: {
          section: null,
          sectionSource: 'fallback-scan',
          sectionOffset: scan.offset,
          sectionSize: source.size - scan.offset,
          fileOffset: scan.offset,
        },
      };
    }
    if (limit < source.size || scan.truncated) truncatedScan = true;
  } else if (source.size > 0) {
    truncatedScan = true;
  }
  throw noBuildInfo({
    format: 'pe',
    scannedBytes,
    limit: options.maxFallbackScanBytes,
    truncated: truncatedScan,
  });
}

function unsupported(detail: string, format: string, message: string): GoBinaryParseError {
  return new GoBinaryParseError(
    'unsupported-container',
    message,
    'Go buildinfo parsing currently supports ELF, Mach-O (including fat/universal) and PE executables with Go 1.18+ inline buildinfo. Other container formats (wasm, Plan 9, XCOFF, packed binaries) are not supported; use generic_strings_extract or generic_secret_scan instead.',
    { detail, format },
  );
}

/**
 * Detect the executable container format and locate the Go buildinfo blob
 * (named section or bounded magic fallback). Returns per-slice locations for
 * fat Mach-O containers.
 */
export async function locateGoBinaryContainer(
  source: GoBinaryByteSource,
  options: ResolvedGoBinaryOptions,
): Promise<GoBinaryContainerAnalysis> {
  if (source.size === 0) {
    throw new GoBinaryParseError(
      'empty-file',
      'The target file is empty.',
      'Pass a non-empty Go executable (ELF, Mach-O or PE) to the Go binary parser.',
      { detail: 'empty-file' },
    );
  }
  if (source.size < 4) {
    const small = await readChecked(source, 0, source.size);
    if (source.size >= 2 && small[0] === 0x4d && small[1] === 0x5a) {
      throw truncated('pe-dos-header', 'PE DOS header requires at least 64 bytes.');
    }
    if (small[0] === 0x7f) {
      throw truncated('elf-ident', 'ELF identification header is truncated.');
    }
    throw new GoBinaryParseError(
      'unknown-container',
      'The file is too small to be a supported executable container.',
      'Pass an ELF, Mach-O (including fat/universal) or PE executable built by Go 1.18 or later.',
      { detail: 'too-short', offset: 0, length: source.size },
    );
  }
  const magic = await readChecked(source, 0, 4);
  if (magic.equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) {
    const located = await locateInElf(source, options);
    return {
      container: 'elf',
      format: 'elf',
      bits: located.bits,
      endianness: located.endianness,
      slices: [
        {
          sliceIndex: 0,
          arch: null,
          cputype: null,
          cpusubtype: null,
          offset: 0,
          size: source.size,
          bits: located.bits,
          endianness: located.endianness,
          location: located.location,
          error: null,
        },
      ],
    };
  }
  const macho = parseMachOMagic(magic);
  if (macho !== null) {
    const parsed = await locateInMachOSlice(source, options, 0);
    return {
      container: 'macho',
      format: 'macho',
      bits: parsed.bits,
      endianness: parsed.endianness,
      slices: [
        {
          sliceIndex: 0,
          arch: machoArchName(parsed.cputype),
          cputype: parsed.cputype,
          cpusubtype: parsed.cpusubtype,
          offset: 0,
          size: source.size,
          bits: parsed.bits,
          endianness: parsed.endianness,
          location: parsed.location,
          error: null,
        },
      ],
    };
  }
  const fat = parseFatMagic(magic);
  if (fat !== null) {
    return locateInMachOFat(source, options);
  }
  if (magic[0] === 0x4d && magic[1] === 0x5a) {
    const located = await locateInPe(source, options);
    return {
      container: 'pe',
      format: 'pe',
      bits: located.bits,
      endianness: 'little',
      slices: [
        {
          sliceIndex: 0,
          arch: null,
          cputype: null,
          cpusubtype: null,
          offset: 0,
          size: source.size,
          bits: located.bits,
          endianness: 'little',
          location: located.location,
          error: null,
        },
      ],
    };
  }
  if (magic.equals(Buffer.from([0x00, 0x61, 0x73, 0x6d]))) {
    throw unsupported('wasm', 'wasm', 'WebAssembly binaries are not supported.');
  }
  if (magic[0] === 0x00 && magic[1] === 0x00 && magic[2] !== 0x00 && magic[3] === 0xeb) {
    throw unsupported('plan9', 'plan9', 'Plan 9 executables are not supported.');
  }
  if (magic[0] === 0x01 && (magic[1] === 0xdf || magic[1] === 0xf7)) {
    throw unsupported('xcoff', 'xcoff', 'XCOFF executables are not supported.');
  }
  throw new GoBinaryParseError(
    'unknown-container',
    'The file is not an ELF, Mach-O or PE executable container.',
    'Pass an ELF, Mach-O (including fat/universal) or PE executable built by Go 1.18 or later.',
    { detail: 'unknown-magic', offset: 0, length: 4 },
  );
}
