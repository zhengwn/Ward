import { createRangeSource, readChecked, safeAdd } from './reader.js';
import { GO_BUILDINFO_MAGIC } from './containers.js';
import { GoBinaryParseError } from './types.js';
import type {
  GoBinaryBuildInfoHeader,
  GoBinaryByteSource,
  GoBinaryEndianness,
  GoBinaryErrorDetails,
  GoBinaryModInfoInfo,
  GoBinaryParseErrorRecord,
  GoBinaryTextRange,
  GoBinaryToolchainInfo,
  ResolvedGoBinaryOptions,
  GoBinaryBuildInfoLocation,
} from './types.js';

/** Fixed inline header size for Go 1.18+ buildinfo blobs. */
export const GO_BUILDINFO_HEADER_SIZE = 32;

/** Flag bit 0: target is big-endian. */
const BUILDINFO_FLAG_BIG_ENDIAN = 0x01;

/** Flag bit 1: version/modinfo strings are stored inline (Go 1.18+). */
const BUILDINFO_FLAG_INLINE = 0x02;

function malformedBuildInfo(
  detail: string,
  message: string,
  details: GoBinaryErrorDetails = {},
): GoBinaryParseError {
  return new GoBinaryParseError(
    'malformed-buildinfo',
    message,
    'The Go buildinfo blob is malformed or truncated. Verify the binary is intact, or use generic_strings_extract / generic_secret_scan for raw inspection.',
    { ...details, detail },
  );
}

function boundFieldValue(
  value: string,
  maxFieldLength: number,
): { value: string; truncated: boolean } {
  if (value.length <= maxFieldLength) return { value, truncated: false };
  return { value: value.slice(0, maxFieldLength), truncated: true };
}

type UvarintResult =
  | { status: 'ok'; value: number; bytes: number }
  | { status: 'budget' }
  | { status: 'truncated' }
  | { status: 'overflow' };

/**
 * Read a Go-style unsigned varint (base-128, little-endian groups) without
 * reading past `budget` bytes or the source bounds. Values above
 * Number.MAX_SAFE_INTEGER are reported as overflow.
 */
async function readBoundedUvarint(
  source: GoBinaryByteSource,
  position: number,
  budget: number,
): Promise<UvarintResult> {
  let result = 0n;
  let shift = 0n;
  for (let index = 0; index < 10; index += 1) {
    const offset = position + index;
    if (offset >= source.size) return { status: 'truncated' };
    if (offset >= budget) return { status: 'budget' };
    const buffer = await readChecked(source, offset, 1);
    const byte = buffer.readUInt8(0);
    if (index === 9 && byte > 0x01) return { status: 'overflow' };
    result |= BigInt(byte & 0x7f) << shift;
    if (byte < 0x80) {
      if (result > BigInt(Number.MAX_SAFE_INTEGER)) return { status: 'overflow' };
      return { status: 'ok', value: Number(result), bytes: index + 1 };
    }
    shift += 7n;
  }
  return { status: 'overflow' };
}

/** One verified buildinfo header. */
function makeHeader(
  location: GoBinaryBuildInfoLocation,
  ptrSize: number,
  flags: number,
): GoBinaryBuildInfoHeader {
  const endianness: GoBinaryEndianness =
    (flags & BUILDINFO_FLAG_BIG_ENDIAN) !== 0 ? 'big' : 'little';
  return {
    offset: location.fileOffset,
    length: GO_BUILDINFO_HEADER_SIZE,
    ptrSize: ptrSize as 4 | 8,
    flags,
    endianness,
    inline: (flags & BUILDINFO_FLAG_INLINE) !== 0,
    ptrSizeOffset: location.fileOffset + 14,
    flagsOffset: location.fileOffset + 15,
    reservedOffset: location.fileOffset + 16,
    reservedLength: 16,
  };
}

function sectionRange(
  location: GoBinaryBuildInfoLocation,
  relativeOffset: number,
  length: number,
): GoBinaryTextRange {
  const absolute = location.fileOffset + relativeOffset;
  return {
    offset: absolute,
    length,
    sectionOffset: absolute - location.sectionOffset,
  };
}

/** Raw decoded buildinfo blob, before modinfo record parsing. */
export interface BuildInfoBlob {
  header: GoBinaryBuildInfoHeader;
  toolchain: GoBinaryToolchainInfo;
  modinfoPresent: boolean;
  modinfo: GoBinaryModInfoInfo;
  /** Modinfo bytes actually read (may be shorter than declared on truncation). */
  modinfoBytes: Buffer;
  /** Absolute file offset of the modinfo string data (null when absent). */
  modinfoFileOffset: number | null;
  /** Bytes consumed from the buildinfo magic through modinfo data read. */
  length: number;
  parseErrors: GoBinaryParseErrorRecord[];
  truncated: boolean;
}

/**
 * Parse the Go 1.18+ inline buildinfo header and its uvarint-prefixed
 * toolchain/modinfo strings. Reads only bounded ranges inside the section.
 */
export async function parseBuildInfoBlob(
  source: GoBinaryByteSource,
  location: GoBinaryBuildInfoLocation,
  container: { bits: 32 | 64; endianness: GoBinaryEndianness },
  options: ResolvedGoBinaryOptions,
): Promise<BuildInfoBlob> {
  const sectionEnd = safeAdd(location.sectionOffset, location.sectionSize);
  if (sectionEnd === null) {
    throw malformedBuildInfo('integer-overflow', 'Buildinfo section offset/size overflows.');
  }
  if (location.fileOffset < location.sectionOffset || location.fileOffset >= sectionEnd) {
    throw malformedBuildInfo(
      'section-bounds',
      'Buildinfo blob start lies outside its containing section.',
    );
  }
  const available = sectionEnd - location.fileOffset;
  const blob = createRangeSource(source, location.fileOffset, available);
  const budget = options.maxBuildInfoBytes;
  if (available < GO_BUILDINFO_MAGIC.length) {
    const head = available > 0 ? await readChecked(blob, 0, available) : Buffer.alloc(0);
    if (!head.equals(GO_BUILDINFO_MAGIC.subarray(0, available))) {
      throw malformedBuildInfo(
        'bad-magic',
        'Buildinfo blob does not start with the Go buildinfo magic.',
        { offset: location.fileOffset, length: available },
      );
    }
    throw malformedBuildInfo(
      'truncated-header',
      `Buildinfo blob is truncated before the full 32-byte header (only ${available} bytes).`,
      { offset: location.fileOffset, length: available },
    );
  }
  const magicBytes = await readChecked(blob, 0, GO_BUILDINFO_MAGIC.length);
  if (!magicBytes.equals(GO_BUILDINFO_MAGIC)) {
    throw malformedBuildInfo(
      'bad-magic',
      'Buildinfo blob does not start with the Go buildinfo magic.',
      { offset: location.fileOffset, length: GO_BUILDINFO_MAGIC.length },
    );
  }
  if (available < 16) {
    throw malformedBuildInfo(
      'truncated-header',
      `Buildinfo blob is truncated before ptrSize/flags bytes (only ${available} bytes).`,
      { offset: location.fileOffset, length: available },
    );
  }
  const fixed = await readChecked(blob, 0, 16);
  const ptrSize = fixed.readUInt8(14);
  const flags = fixed.readUInt8(15);
  if (ptrSize !== 4 && ptrSize !== 8) {
    throw malformedBuildInfo(
      'invalid-ptr-size',
      `Buildinfo header declares invalid pointer size ${ptrSize}; expected 4 or 8.`,
      { offset: location.fileOffset + 14, length: 1 },
    );
  }
  const inline = (flags & BUILDINFO_FLAG_INLINE) !== 0;
  if (!inline) {
    throw new GoBinaryParseError(
      'pre-go-1.18-layout',
      'This binary uses the pre-Go 1.18 pointer-based buildinfo layout, which is not supported.',
      'Rebuild with Go 1.18 or later for inline buildinfo, or inspect the legacy binary manually with `go version -m <file>` (Ward does not invoke external tools).',
      {
        detail: 'inline-flag-unset',
        offset: location.fileOffset + 15,
        length: 1,
      },
    );
  }
  if ((flags & ~0x03) !== 0) {
    throw malformedBuildInfo(
      'invalid-flags',
      `Buildinfo header has unsupported flag bits set (flags=0x${flags.toString(16)}).`,
      { offset: location.fileOffset + 15, length: 1 },
    );
  }
  if (available < GO_BUILDINFO_HEADER_SIZE) {
    throw malformedBuildInfo(
      'truncated-header',
      `Buildinfo blob is truncated before the full 32-byte header (only ${available} bytes).`,
      { offset: location.fileOffset, length: available },
    );
  }
  const header = makeHeader(location, ptrSize, flags);
  const parseErrors: GoBinaryParseErrorRecord[] = [];
  if (header.endianness !== container.endianness) {
    parseErrors.push({
      code: 'endianness-mismatch',
      ...sectionRange(location, 15, 1),
      message: `Buildinfo flags declare ${header.endianness} endianness but the container is ${container.endianness}.`,
    });
  }
  const expectedPtrSize = container.bits === 64 ? 8 : 4;
  if (ptrSize !== expectedPtrSize) {
    parseErrors.push({
      code: 'ptr-size-mismatch',
      ...sectionRange(location, 14, 1),
      message: `Buildinfo flags declare pointer size ${ptrSize} but the container is ${container.bits}-bit.`,
    });
  }
  let truncated = false;

  // Toolchain version string.
  let cursor = GO_BUILDINFO_HEADER_SIZE;
  if (cursor >= blob.size) {
    throw malformedBuildInfo(
      'truncated-header',
      'Buildinfo blob ends after the 32-byte header without a toolchain length prefix.',
      { offset: location.fileOffset + cursor, length: 0 },
    );
  }
  const versionVarint = await readBoundedUvarint(blob, cursor, budget);
  if (versionVarint.status === 'budget') {
    throw new GoBinaryParseError(
      'buildinfo-too-large',
      'The buildinfo byte limit was reached before the toolchain version could be read.',
      'Raise maxBuildInfoBytes or inspect the binary with generic_strings_extract.',
      { detail: 'toolchain-prefix-budget', limit: budget, offset: location.fileOffset + cursor },
    );
  }
  if (versionVarint.status === 'truncated') {
    throw malformedBuildInfo('truncated-uvarint', 'Toolchain length prefix is truncated.', {
      offset: location.fileOffset + cursor,
      length: blob.size - cursor,
    });
  }
  if (versionVarint.status === 'overflow') {
    throw malformedBuildInfo(
      'uvarint-overflow',
      'Toolchain length prefix overflows a 64-bit varint.',
      { offset: location.fileOffset + cursor, length: 1 },
    );
  }
  const versionLength = versionVarint.value;
  const versionDataStart = cursor + versionVarint.bytes;
  const versionEnd = safeAdd(versionDataStart, versionLength);
  if (versionEnd === null) {
    throw malformedBuildInfo('integer-overflow', 'Toolchain version length overflows.', {
      offset: location.fileOffset + cursor,
      length: 1,
    });
  }
  if (versionEnd > blob.size) {
    throw malformedBuildInfo(
      'truncated-string',
      `Toolchain version declares ${versionLength} byte(s) but only ${blob.size - versionDataStart} remain.`,
      { offset: location.fileOffset + versionDataStart, length: versionLength },
    );
  }
  if (versionEnd > budget) {
    throw new GoBinaryParseError(
      'buildinfo-too-large',
      `Toolchain version requires ${versionEnd} bytes, exceeding the buildinfo byte limit ${budget}.`,
      'Raise maxBuildInfoBytes or inspect the binary with generic_strings_extract.',
      { detail: 'toolchain-budget', limit: budget, offset: location.fileOffset + cursor },
    );
  }
  if (versionLength === 0) {
    throw malformedBuildInfo('empty-toolchain', 'Buildinfo toolchain version string is empty.', {
      offset: location.fileOffset + versionDataStart,
      length: 0,
    });
  }
  const versionBuffer = await readChecked(blob, versionDataStart, versionLength);
  const versionDecoded = versionBuffer.toString('utf8');
  const boundedVersion = boundFieldValue(versionDecoded, options.maxFieldLength);
  if (boundedVersion.truncated) truncated = true;
  const toolchain: GoBinaryToolchainInfo = {
    ...sectionRange(location, versionDataStart, versionLength),
    value: boundedVersion.value,
    truncated: boundedVersion.truncated,
  };
  cursor = versionEnd;

  // Modinfo string (optional/the Go toolchain may encode an empty string).
  let modinfoPresent = false;
  let modinfo: GoBinaryModInfoInfo = {
    present: false,
    offset: null,
    length: 0,
    sectionOffset: null,
    declaredLength: null,
    truncated: false,
  };
  let modinfoBytes: Buffer = Buffer.alloc(0);
  let modinfoFileOffset: number | null = null;
  let consumedLength = cursor;
  if (cursor < blob.size) {
    const modinfoVarint = await readBoundedUvarint(blob, cursor, budget);
    if (modinfoVarint.status === 'budget') {
      truncated = true;
      modinfo = { ...modinfo, truncated: true };
      parseErrors.push({
        code: 'truncated-modinfo',
        ...sectionRange(location, cursor, 0),
        message: 'Buildinfo byte limit reached before the modinfo length prefix.',
      });
      consumedLength = cursor;
    } else if (modinfoVarint.status === 'truncated') {
      throw malformedBuildInfo('truncated-uvarint', 'Modinfo length prefix is truncated.', {
        offset: location.fileOffset + cursor,
        length: blob.size - cursor,
      });
    } else if (modinfoVarint.status === 'overflow') {
      throw malformedBuildInfo(
        'uvarint-overflow',
        'Modinfo length prefix overflows a 64-bit varint.',
        { offset: location.fileOffset + cursor, length: 1 },
      );
    } else {
      const declaredLength = modinfoVarint.value;
      const dataStart = cursor + modinfoVarint.bytes;
      const dataEnd = safeAdd(dataStart, declaredLength);
      if (dataEnd === null) {
        throw malformedBuildInfo('integer-overflow', 'Modinfo length overflows.', {
          offset: location.fileOffset + cursor,
          length: 1,
        });
      }
      if (dataEnd > blob.size) {
        throw malformedBuildInfo(
          'truncated-modinfo',
          `Modinfo declares ${declaredLength} byte(s) but only ${blob.size - dataStart} remain in the buildinfo section.`,
          { offset: location.fileOffset + dataStart, length: declaredLength },
        );
      }
      const readableEnd = Math.min(dataEnd, budget);
      const actualLength = readableEnd > dataStart ? readableEnd - dataStart : 0;
      modinfoPresent = declaredLength > 0;
      modinfoFileOffset = declaredLength > 0 ? location.fileOffset + dataStart : null;
      modinfo = {
        present: declaredLength > 0,
        offset: declaredLength > 0 ? location.fileOffset + dataStart : null,
        length: actualLength,
        sectionOffset:
          declaredLength > 0 ? location.fileOffset + dataStart - location.sectionOffset : null,
        declaredLength,
        truncated: actualLength < declaredLength,
      };
      if (actualLength > 0) {
        modinfoBytes = await readChecked(blob, dataStart, actualLength);
      }
      consumedLength = dataStart + actualLength;
      if (actualLength < declaredLength) {
        truncated = true;
        parseErrors.push({
          code: 'truncated-modinfo',
          ...sectionRange(location, dataStart + actualLength, declaredLength - actualLength),
          message: `Modinfo was truncated by the buildinfo byte limit (${actualLength} of ${declaredLength} bytes read).`,
        });
      }
    }
  }

  return {
    header,
    toolchain,
    modinfoPresent,
    modinfo,
    modinfoBytes,
    modinfoFileOffset,
    length: consumedLength,
    parseErrors,
    truncated,
  };
}
