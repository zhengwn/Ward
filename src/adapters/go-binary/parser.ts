import { parseBuildInfoBlob } from './buildinfo.js';
import { locateGoBinaryContainer, machoArchName } from './containers.js';
import { parseModInfo } from './modinfo.js';
import type { ModInfoParseResult } from './modinfo.js';
import { createBufferSource, openGoBinaryFile } from './reader.js';
import {
  DEFAULT_MAX_BUILDINFO_BYTES,
  DEFAULT_MAX_FALLBACK_SCAN_BYTES,
  DEFAULT_MAX_FIELD_LENGTH,
  DEFAULT_MAX_MODULES,
  GoBinaryParseError,
  MAX_MAX_BUILDINFO_BYTES,
  MAX_MAX_FALLBACK_SCAN_BYTES,
  MAX_MAX_FIELD_LENGTH,
  MAX_MAX_MODULES,
  MIN_MAX_BUILDINFO_BYTES,
} from './types.js';
import type {
  GoBinaryBuildInfoParse,
  GoBinaryByteSource,
  GoBinaryParseOptions,
  GoBinaryParseResult,
  GoBinarySliceLocation,
  GoBinarySliceResult,
  ResolvedGoBinaryOptions,
} from './types.js';

export type {
  GoBinaryBuildInfoHeader,
  GoBinaryBuildInfoParse,
  GoBinaryByteSource,
  GoBinaryContainerFormat,
  GoBinaryEndianness,
  GoBinaryErrorDetails,
  GoBinaryErrorReason,
  GoBinaryExecutableFormat,
  GoBinaryModInfoInfo,
  GoBinaryModuleFields,
  GoBinaryModuleRecord,
  GoBinaryModuleRole,
  GoBinaryParseErrorCode,
  GoBinaryParseErrorRecord,
  GoBinaryParseOptions,
  GoBinaryParseResult,
  GoBinaryReplaceRecord,
  GoBinaryReplacedModuleRef,
  GoBinarySettingRecord,
  GoBinarySliceResult,
  GoBinaryTextField,
  GoBinaryTextRange,
  GoBinaryToolchainInfo,
  ResolvedGoBinaryOptions,
} from './types.js';
export { GoBinaryParseError, isGoBinaryParseError } from './types.js';
export {
  DEFAULT_MAX_BUILDINFO_BYTES,
  DEFAULT_MAX_FALLBACK_SCAN_BYTES,
  DEFAULT_MAX_FIELD_LENGTH,
  DEFAULT_MAX_MODULES,
} from './types.js';
export { GO_BUILDINFO_HEADER_SIZE } from './buildinfo.js';
export { GO_BUILDINFO_MAGIC, peRvaToFileOffset } from './containers.js';

function invalidOption(name: string, message: string): GoBinaryParseError {
  return new GoBinaryParseError(
    'invalid-options',
    `Invalid ${name} option: ${message}`,
    `Pass ${name} as a positive safe integer within the documented bounds.`,
    { detail: 'invalid-options' },
  );
}

function pickIntegerOption(
  value: unknown,
  fallback: number,
  name: string,
  minimum: number,
  maximum: number,
): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) {
    throw invalidOption(name, 'expected a safe integer.');
  }
  if (value < minimum || value > maximum) {
    throw invalidOption(name, `expected a value between ${minimum} and ${maximum}, got ${value}.`);
  }
  return value;
}

/** Validate options and apply documented defaults. */
export function resolveGoBinaryOptions(options?: GoBinaryParseOptions): ResolvedGoBinaryOptions {
  if (
    options !== undefined &&
    (typeof options !== 'object' || options === null || Array.isArray(options))
  ) {
    throw new GoBinaryParseError(
      'invalid-options',
      'Parser options must be a plain object.',
      'Pass an object such as { maxModules: 1000 } or omit the options argument.',
      { detail: 'invalid-options' },
    );
  }
  const input = options ?? {};
  return {
    maxModules: pickIntegerOption(
      input.maxModules,
      DEFAULT_MAX_MODULES,
      'maxModules',
      1,
      MAX_MAX_MODULES,
    ),
    maxBuildInfoBytes: pickIntegerOption(
      input.maxBuildInfoBytes,
      DEFAULT_MAX_BUILDINFO_BYTES,
      'maxBuildInfoBytes',
      MIN_MAX_BUILDINFO_BYTES,
      MAX_MAX_BUILDINFO_BYTES,
    ),
    maxFieldLength: pickIntegerOption(
      input.maxFieldLength,
      DEFAULT_MAX_FIELD_LENGTH,
      'maxFieldLength',
      1,
      MAX_MAX_FIELD_LENGTH,
    ),
    maxFallbackScanBytes: pickIntegerOption(
      input.maxFallbackScanBytes,
      DEFAULT_MAX_FALLBACK_SCAN_BYTES,
      'maxFallbackScanBytes',
      1,
      MAX_MAX_FALLBACK_SCAN_BYTES,
    ),
  };
}

const EMPTY_MODINFO: ModInfoParseResult = {
  packagePath: null,
  mainModule: null,
  modules: [],
  replaces: [],
  settings: [],
  parseErrors: [],
  truncated: false,
};

async function parseSliceBuildInfo(
  source: GoBinaryByteSource,
  slice: GoBinarySliceLocation,
  options: ResolvedGoBinaryOptions,
): Promise<GoBinaryBuildInfoParse> {
  const location = slice.location;
  if (location === null) {
    throw new GoBinaryParseError(
      'no-buildinfo',
      `No Go build information was found in slice ${slice.sliceIndex}.`,
      'Go buildinfo parsing supports Go 1.18+ inline buildinfo in ELF, Mach-O and PE binaries; raise maxFallbackScanBytes if the bounded fallback scan hit its cap.',
      { detail: 'missing-slice-location', sliceIndex: slice.sliceIndex },
    );
  }
  const blob = await parseBuildInfoBlob(
    source,
    location,
    { bits: slice.bits, endianness: slice.endianness },
    options,
  );
  let modinfo = EMPTY_MODINFO;
  if (blob.modinfoBytes.length > 0 && blob.modinfoFileOffset !== null) {
    modinfo = parseModInfo(
      blob.modinfoBytes,
      {
        modinfoFileOffset: blob.modinfoFileOffset,
        sectionFileOffset: location.sectionOffset,
        truncated: blob.modinfo.truncated,
      },
      options,
    );
  }
  return {
    section: location.section,
    sectionSource: location.sectionSource,
    sectionOffset: location.sectionOffset,
    sectionSize: location.sectionSize,
    fileOffset: location.fileOffset,
    length: blob.length,
    header: blob.header,
    toolchain: blob.toolchain,
    modinfoPresent: blob.modinfoPresent,
    modinfo: blob.modinfo,
    packagePath: modinfo.packagePath,
    mainModule: modinfo.mainModule,
    modules: modinfo.modules,
    replaces: modinfo.replaces,
    settings: modinfo.settings,
    parseErrors: [...blob.parseErrors, ...modinfo.parseErrors],
    truncated: blob.truncated || modinfo.truncated,
  };
}

function errorSummary(error: GoBinaryParseError): string {
  return error.details?.detail ? `${error.message} (${error.details.detail})` : error.message;
}

async function parseWithResolvedOptions(
  source: GoBinaryByteSource,
  options: ResolvedGoBinaryOptions,
): Promise<GoBinaryParseResult> {
  const analysis = await locateGoBinaryContainer(source, options);
  if (analysis.container !== 'macho-fat') {
    const slice = analysis.slices[0];
    if (slice === undefined) {
      throw new GoBinaryParseError(
        'malformed-container',
        'Container analysis produced no slices.',
        'Verify the executable is a well-formed ELF, Mach-O or PE file.',
        { detail: 'no-slices', format: analysis.format },
      );
    }
    const buildInfo = await parseSliceBuildInfo(source, slice, options);
    return {
      ...buildInfo,
      container: analysis.container,
      format: analysis.format,
      bits: analysis.bits,
      endianness: analysis.endianness,
    };
  }

  const sliceResults: GoBinarySliceResult[] = [];
  const sliceErrors: Array<GoBinaryParseError | null> = [];
  const sliceBuildInfos: Array<GoBinaryBuildInfoParse | null> = [];
  for (const slice of analysis.slices) {
    if (slice.location === null) {
      const error =
        slice.error ??
        new GoBinaryParseError(
          'no-buildinfo',
          `No Go build information was found in slice ${slice.sliceIndex}.`,
          'Go buildinfo parsing supports Go 1.18+ inline buildinfo.',
          { detail: 'missing-slice-location', sliceIndex: slice.sliceIndex },
        );
      sliceErrors.push(error);
      sliceBuildInfos.push(null);
      sliceResults.push({
        sliceIndex: slice.sliceIndex,
        arch: slice.arch ?? machoArchName(slice.cputype ?? 0),
        cputype: slice.cputype ?? 0,
        cpusubtype: slice.cpusubtype ?? 0,
        offset: slice.offset,
        size: slice.size,
        bits: slice.bits,
        endianness: slice.endianness,
        section: null,
        sectionSource: null,
        sectionOffset: null,
        sectionSize: null,
        fileOffset: null,
        length: null,
        toolchain: null,
        modinfoPresent: false,
        buildInfo: null,
        skippedReason: error.code,
        skippedMessage: errorSummary(error),
        moduleCount: 0,
        settingCount: 0,
        replaceCount: 0,
        parseErrorCount: 0,
        truncated: false,
      });
      continue;
    }
    try {
      const buildInfo = await parseSliceBuildInfo(source, slice, options);
      sliceErrors.push(null);
      sliceBuildInfos.push(buildInfo);
      sliceResults.push({
        sliceIndex: slice.sliceIndex,
        arch: slice.arch ?? machoArchName(slice.cputype ?? 0),
        cputype: slice.cputype ?? 0,
        cpusubtype: slice.cpusubtype ?? 0,
        offset: slice.offset,
        size: slice.size,
        bits: slice.bits,
        endianness: slice.endianness,
        section: buildInfo.section,
        sectionSource: buildInfo.sectionSource,
        sectionOffset: buildInfo.sectionOffset,
        sectionSize: buildInfo.sectionSize,
        fileOffset: buildInfo.fileOffset,
        length: buildInfo.length,
        toolchain: buildInfo.toolchain,
        modinfoPresent: buildInfo.modinfoPresent,
        buildInfo,
        skippedReason: null,
        skippedMessage: null,
        moduleCount: buildInfo.modules.length,
        settingCount: buildInfo.settings.length,
        replaceCount: buildInfo.replaces.length,
        parseErrorCount: buildInfo.parseErrors.length,
        truncated: buildInfo.truncated,
      });
    } catch (error) {
      if (!(error instanceof GoBinaryParseError)) throw error;
      sliceErrors.push(error);
      sliceBuildInfos.push(null);
      sliceResults.push({
        sliceIndex: slice.sliceIndex,
        arch: slice.arch ?? machoArchName(slice.cputype ?? 0),
        cputype: slice.cputype ?? 0,
        cpusubtype: slice.cpusubtype ?? 0,
        offset: slice.offset,
        size: slice.size,
        bits: slice.bits,
        endianness: slice.endianness,
        section: slice.location.section,
        sectionSource: slice.location.sectionSource,
        sectionOffset: slice.location.sectionOffset,
        sectionSize: slice.location.sectionSize,
        fileOffset: slice.location.fileOffset,
        length: null,
        toolchain: null,
        modinfoPresent: false,
        buildInfo: null,
        skippedReason: error.code,
        skippedMessage: errorSummary(error),
        moduleCount: 0,
        settingCount: 0,
        replaceCount: 0,
        parseErrorCount: 0,
        truncated: false,
      });
    }
  }

  const primaryIndex = sliceBuildInfos.findIndex((entry) => entry !== null);
  if (primaryIndex === -1) {
    const nonMissing = sliceErrors.find(
      (entry): entry is GoBinaryParseError => entry !== null && entry.code !== 'no-buildinfo',
    );
    if (nonMissing !== undefined) throw nonMissing;
    const details = sliceErrors.map((entry, index) => ({
      sliceIndex: analysis.slices[index]?.sliceIndex ?? index,
      code: entry?.code ?? 'no-buildinfo',
      detail: entry?.details?.detail,
    }));
    throw new GoBinaryParseError(
      'no-buildinfo',
      'No fat Mach-O slice contains Go build information.',
      'Go buildinfo parsing supports Go 1.18+ inline buildinfo; verify the universal binary contains Go slices or raise maxFallbackScanBytes.',
      { detail: 'no-slice-buildinfo', format: 'macho-fat', slices: details },
    );
  }
  const primarySlice = analysis.slices[primaryIndex];
  const primaryBuildInfo = sliceBuildInfos[primaryIndex];
  if (primarySlice === undefined || primaryBuildInfo === null || primaryBuildInfo === undefined) {
    // Defensive: findIndex guarantees a non-null entry, so this is unreachable.
    throw new GoBinaryParseError(
      'malformed-container',
      'Fat Mach-O primary slice selection failed.',
      'Verify the universal binary is well-formed.',
      { detail: 'primary-slice-missing', format: 'macho-fat' },
    );
  }
  const primaryResult = sliceResults[primaryIndex];
  const arch = primaryResult?.arch ?? primarySlice.arch ?? machoArchName(primarySlice.cputype ?? 0);
  const cputype = primarySlice.cputype ?? 0;
  const cpusubtype = primarySlice.cpusubtype ?? 0;
  return {
    ...primaryBuildInfo,
    container: 'macho-fat',
    format: 'macho',
    bits: primarySlice.bits,
    endianness: primarySlice.endianness,
    sliceIndex: primarySlice.sliceIndex,
    arch,
    cputype,
    cpusubtype,
    slices: sliceResults,
  };
}

/** Parse a Go binary from a bounded byte source. The source is not read whole. */
export async function parseGoBinarySource(
  source: GoBinaryByteSource,
  options?: GoBinaryParseOptions,
): Promise<GoBinaryParseResult> {
  const resolved = resolveGoBinaryOptions(options);
  return parseWithResolvedOptions(source, resolved);
}

/** Parse a Go binary from an in-memory buffer (useful for tests and pure callers). */
export async function parseGoBinaryBuffer(
  buffer: Buffer,
  options?: GoBinaryParseOptions,
): Promise<GoBinaryParseResult> {
  return parseGoBinarySource(createBufferSource(buffer), options);
}

/**
 * Inspect a local file containing an ELF, Mach-O (including fat/universal) or
 * PE Go binary. The file is opened read-only and read through bounded,
 * random-access ranges; it is never loaded wholly into memory or modified.
 *
 * Unrecoverable failures throw {@link GoBinaryParseError} with a machine
 * readable `code`/`reason` and an actionable `hint`. Record-level modinfo
 * defects are reported in `result.parseErrors`; caps set `result.truncated`.
 */
export async function inspectGoBinary(
  filePath: string,
  options?: GoBinaryParseOptions,
): Promise<GoBinaryParseResult> {
  const resolved = resolveGoBinaryOptions(options);
  const opened = await openGoBinaryFile(filePath);
  try {
    return await parseWithResolvedOptions(opened.source, resolved);
  } finally {
    await opened.close();
  }
}
