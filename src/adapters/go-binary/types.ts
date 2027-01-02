/**
 * Types and constants for the pure, offline Go binary build-info parser.
 *
 * The parser layer is intentionally independent from the Ward adapter layer:
 * it only reads bounded byte ranges and returns plain data (values plus
 * absolute file offsets). Adapter integration (PR 7-2) is responsible for
 * redacting values, turning parsed fields into observations/evidence and
 * mapping errors to `WardError`.
 */

/** Maximum number of module/replace records parsed from modinfo by default. */
export const DEFAULT_MAX_MODULES = 1000;

/** Upper bound accepted for the `maxModules` option. */
export const MAX_MAX_MODULES = 100000;

/** Maximum bytes read from a Go buildinfo blob (header plus strings) by default. */
export const DEFAULT_MAX_BUILDINFO_BYTES = 4 * 1024 * 1024;

/** Minimum accepted value of `maxBuildInfoBytes` (the 32-byte header must fit). */
export const MIN_MAX_BUILDINFO_BYTES = 32;

/** Upper bound accepted for the `maxBuildInfoBytes` option. */
export const MAX_MAX_BUILDINFO_BYTES = 64 * 1024 * 1024;

/** Maximum characters retained per parsed string field by default. */
export const DEFAULT_MAX_FIELD_LENGTH = 4096;

/** Upper bound accepted for the `maxFieldLength` option. */
export const MAX_MAX_FIELD_LENGTH = 65536;

/** Maximum bytes scanned by the bounded magic fallback by default (64 MiB). */
export const DEFAULT_MAX_FALLBACK_SCAN_BYTES = 64 * 1024 * 1024;

/** Upper bound accepted for the `maxFallbackScanBytes` option. */
export const MAX_MAX_FALLBACK_SCAN_BYTES = 512 * 1024 * 1024;

/** Options accepted by the Go binary parser. All values are optional. */
export interface GoBinaryParseOptions {
  /**
   * Maximum number of module/replace records collected from modinfo.
   * Default 1000. Reaching the limit stops collecting modules and sets
   * `truncated: true` without failing the parse.
   */
  maxModules?: number;
  /**
   * Maximum number of bytes read from the inline buildinfo blob (32-byte
   * header plus version/modinfo length prefixes and string data). Default
   * 4 MiB. Exceeding it while reading modinfo returns a partial result with
   * `truncated: true`; exceeding it while reading the toolchain version throws
   * `buildinfo-too-large`.
   */
  maxBuildInfoBytes?: number;
  /**
   * Maximum characters retained for each decoded field value. Longer field
   * values are cut and marked `truncated: true`; their offsets/lengths still
   * describe the original raw field range. Default 4096.
   */
  maxFieldLength?: number;
  /**
   * Maximum bytes scanned by the bounded magic fallback when a container has
   * no named buildinfo section. Default 64 MiB.
   */
  maxFallbackScanBytes?: number;
}

/** Options after defaults and bounds have been validated. */
export interface ResolvedGoBinaryOptions {
  maxModules: number;
  maxBuildInfoBytes: number;
  maxFieldLength: number;
  maxFallbackScanBytes: number;
}

/** Reason codes attached to {@link GoBinaryParseError}. */
export type GoBinaryErrorReason =
  | 'invalid-options'
  | 'file-open-failed'
  | 'file-read-failed'
  | 'not-a-file'
  | 'empty-file'
  | 'invalid-range'
  | 'unsupported-container'
  | 'unknown-container'
  | 'malformed-container'
  | 'truncated-container'
  | 'no-buildinfo'
  | 'malformed-buildinfo'
  | 'pre-go-1.18-layout'
  | 'buildinfo-too-large';

/** Extra structured context attached to a parse error. */
export interface GoBinaryErrorDetails {
  /** Sub-reason within the broad error code (for example `section-out-of-bounds`). */
  detail?: string;
  format?: string;
  section?: string;
  offset?: number;
  length?: number;
  limit?: number;
  scannedBytes?: number;
  sliceIndex?: number;
  slices?: Array<{ sliceIndex: number; code: GoBinaryErrorReason; detail?: string }>;
  [key: string]: unknown;
}

/**
 * Typed error thrown for unrecoverable container/buildinfo failures. Line
 * level modinfo defects are reported through `parseErrors` instead.
 */
export class GoBinaryParseError extends Error {
  /** Broad machine-readable error code (same as `reason`). */
  readonly code: GoBinaryErrorReason;
  /** Alias of `code`, for callers that prefer "reason" terminology. */
  readonly reason: GoBinaryErrorReason;
  /** Actionable next step for a human or agent. */
  readonly hint: string;
  /** Structured context; never contains raw file contents. */
  readonly details?: GoBinaryErrorDetails;

  constructor(
    code: GoBinaryErrorReason,
    message: string,
    hint: string,
    details?: GoBinaryErrorDetails,
  ) {
    super(message);
    this.name = 'GoBinaryParseError';
    this.code = code;
    this.reason = code;
    this.hint = hint;
    this.details = details;
  }
}

/** Type guard for {@link GoBinaryParseError}. */
export function isGoBinaryParseError(value: unknown): value is GoBinaryParseError {
  return value instanceof GoBinaryParseError;
}

/** A bounded byte source. Offsets are relative to the start of the source. */
export interface GoBinaryByteSource {
  /** Total number of bytes addressable through `read`. */
  readonly size: number;
  /**
   * Read exactly `length` bytes starting at `offset`. Callers and
   * implementations validate safe-integer ranges and bounds.
   */
  read(offset: number, length: number): Promise<Buffer>;
}

/** Absolute and section-relative byte range of a parsed field or record. */
export interface GoBinaryTextRange {
  /** Absolute byte offset in the target file. */
  offset: number;
  /** Byte length in the target file (raw bytes, before any output capping). */
  length: number;
  /** Byte offset relative to the containing section start (see result `sectionOffset`). */
  sectionOffset: number;
}

/** A decoded text field with its raw byte range and capped string value. */
export interface GoBinaryTextField extends GoBinaryTextRange {
  /** Decoded UTF-8 value, capped to `maxFieldLength` characters. */
  value: string;
  /** True when `value` was capped because the raw field exceeded `maxFieldLength`. */
  truncated: boolean;
}

/** Container formats recognized by the parser. */
export type GoBinaryContainerFormat = 'elf' | 'macho' | 'macho-fat' | 'pe';

/** Executable formats underlying a container. */
export type GoBinaryExecutableFormat = 'elf' | 'macho' | 'pe';

/** Endianness of a container/slice/buildinfo header. */
export type GoBinaryEndianness = 'little' | 'big';

/** Parsed inline buildinfo header bytes. */
export interface GoBinaryBuildInfoHeader {
  /** Absolute file offset of the 14-byte magic. */
  offset: number;
  /** Header length in bytes (32 for the Go 1.18+ inline layout). */
  length: number;
  /** Pointer size byte (4 or 8). */
  ptrSize: 4 | 8;
  /** Raw flags byte (bit 0 = big endian, bit 1 = inline strings). */
  flags: number;
  /** Endianness indicated by the flags byte. */
  endianness: GoBinaryEndianness;
  /** Always true for a successfully parsed inline header. */
  inline: boolean;
  ptrSizeOffset: number;
  flagsOffset: number;
  reservedOffset: number;
  reservedLength: number;
}

/** Parsed toolchain version field (the first inline string). */
export type GoBinaryToolchainInfo = GoBinaryTextField;

/** Parsed modinfo container range metadata. */
export interface GoBinaryModInfoInfo {
  /** True when a non-empty modinfo string is declared and present. */
  present: boolean;
  /** Absolute file offset of the modinfo string data (null when absent). */
  offset: number | null;
  /** Bytes of modinfo actually read and made available for parsing. */
  length: number;
  /** Offset relative to the containing section start (null when absent). */
  sectionOffset: number | null;
  /** Declared byte length from the uvarint prefix (null when no prefix was read). */
  declaredLength: number | null;
  /** True when the declared modinfo was cut by `maxBuildInfoBytes`. */
  truncated: boolean;
}

/** Record-level issue collected while parsing buildinfo/modinfo. */
export type GoBinaryParseErrorCode =
  | 'unknown-record'
  | 'malformed-record'
  | 'duplicate-record'
  | 'orphan-replace'
  | 'unterminated-record'
  | 'truncated-modinfo'
  | 'endianness-mismatch'
  | 'ptr-size-mismatch'
  | 'slice-error';

/** A non-fatal record-level parse issue. */
export interface GoBinaryParseErrorRecord {
  code: GoBinaryParseErrorCode;
  /** Absolute byte offset where the issue was detected. */
  offset: number;
  /** Byte length of the offending record/range (0 when unknown). */
  length: number;
  /** Offset relative to the containing section start. */
  sectionOffset: number;
  /** Bounded human-readable description. */
  message: string;
}

/** Module record roles emitted by modinfo parsing. */
export type GoBinaryModuleRole = 'main' | 'dependency' | 'replace';

/** Field ranges of a module record (`path`, `version`, optional `sum`). */
export interface GoBinaryModuleFields {
  path: GoBinaryTextField;
  version: GoBinaryTextField;
  sum: GoBinaryTextField | null;
}

/** Reference to the original module of a `=>` replacement line. */
export interface GoBinaryReplacedModuleRef {
  role: 'main' | 'dependency';
  path: string;
  version: string;
  offset: number;
  length: number;
  sectionOffset: number;
}

/** A parsed `mod`, `dep` or `=>` record. */
export interface GoBinaryModuleRecord extends GoBinaryTextRange {
  role: GoBinaryModuleRole;
  path: string;
  version: string;
  sum: string | null;
  fields: GoBinaryModuleFields;
  /** True for main/dependency records replaced by a following `=>` line. */
  replaced: boolean;
  /** For `role: 'replace'`: the original module this target replaces. */
  replaces: GoBinaryReplacedModuleRef | null;
  /** For `role: 'replace'`: target path is a local filesystem path. */
  localPath: boolean;
  /** True when any field value was capped to `maxFieldLength`. */
  truncated: boolean;
}

/** A parsed `=>` replacement line linked to its original module. */
export interface GoBinaryReplaceRecord extends GoBinaryTextRange {
  originalRole: 'main' | 'dependency';
  originalPath: string;
  originalVersion: string;
  originalOffset: number;
  originalLength: number;
  originalSectionOffset: number;
  targetPath: string;
  targetVersion: string;
  targetSum: string | null;
  targetPathRange: GoBinaryTextField;
  targetVersionRange: GoBinaryTextField;
  targetSumRange: GoBinaryTextField | null;
  localPath: boolean;
  truncated: boolean;
}

/** A parsed `build` setting line (`key=value`). */
export interface GoBinarySettingRecord extends GoBinaryTextRange {
  key: string;
  value: string;
  keyOffset: number;
  keyLength: number;
  keySectionOffset: number;
  valueOffset: number;
  valueLength: number;
  valueSectionOffset: number;
  truncated: boolean;
}

/** Result of parsing buildinfo/modinfo inside a single executable slice. */
export interface GoBinaryBuildInfoParse {
  /** Matching section name, or null when the blob was found by fallback scan. */
  section: string | null;
  /** How the buildinfo blob was located. */
  sectionSource: 'named-section' | 'fallback-scan';
  /** Absolute file offset of the containing section (or of the magic for raw fallback). */
  sectionOffset: number;
  /** Size in bytes of the containing section (or remaining bytes for raw fallback). */
  sectionSize: number;
  /** Absolute file offset of the buildinfo magic (`\xff Go buildinf:`). */
  fileOffset: number;
  /** Bytes consumed from the magic through the parsed buildinfo/modinfo data. */
  length: number;
  header: GoBinaryBuildInfoHeader;
  toolchain: GoBinaryToolchainInfo;
  modinfoPresent: boolean;
  modinfo: GoBinaryModInfoInfo;
  /** Main package path from the `path` record, when present. */
  packagePath: GoBinaryTextField | null;
  /** Main module from the `mod` record, when present. */
  mainModule: GoBinaryModuleRecord | null;
  /** All `mod`, `dep` and `=>` records in stable file order. */
  modules: GoBinaryModuleRecord[];
  /** Replacement records linked to their original module. */
  replaces: GoBinaryReplaceRecord[];
  /** All `build` settings in stable file order (unknown keys retained). */
  settings: GoBinarySettingRecord[];
  /** Non-fatal record-level issues, in file order. */
  parseErrors: GoBinaryParseErrorRecord[];
  /** True when a module/field/byte cap changed the output. */
  truncated: boolean;
}

/** Per-slice parse summary for a fat/universal Mach-O container. */
export interface GoBinarySliceResult {
  sliceIndex: number;
  arch: string;
  cputype: number;
  cpusubtype: number;
  /** Absolute file offset of the slice inside the fat container. */
  offset: number;
  /** Byte size of the slice. */
  size: number;
  bits: 32 | 64;
  endianness: GoBinaryEndianness;
  section: string | null;
  sectionSource: 'named-section' | 'fallback-scan' | null;
  sectionOffset: number | null;
  sectionSize: number | null;
  fileOffset: number | null;
  length: number | null;
  toolchain: GoBinaryToolchainInfo | null;
  modinfoPresent: boolean;
  /** Full parse result when this slice contains a parseable Go buildinfo. */
  buildInfo: GoBinaryBuildInfoParse | null;
  /** Error reason when this slice could not be parsed (null otherwise). */
  skippedReason: GoBinaryErrorReason | null;
  /** Bounded explanation when this slice was skipped. */
  skippedMessage: string | null;
  moduleCount: number;
  settingCount: number;
  replaceCount: number;
  parseErrorCount: number;
  truncated: boolean;
}

/**
 * Result of inspecting a single executable file. For non-fat containers all
 * buildinfo fields are top-level. For fat Mach-O containers the top-level
 * buildinfo fields mirror the primary slice (the first slice with a parseable
 * buildinfo) and `slices` carries per-slice parse results with absolute
 * fat-file offsets.
 */
export interface GoBinaryParseResult extends GoBinaryBuildInfoParse {
  /** Container family: `elf`, `macho`, `macho-fat` or `pe`. */
  container: GoBinaryContainerFormat;
  /** Underlying executable format (`elf`, `macho`, `pe`). */
  format: GoBinaryExecutableFormat;
  bits: 32 | 64;
  endianness: GoBinaryEndianness;
  /** Fat Mach-O only: index of the primary slice. */
  sliceIndex?: number;
  /** Fat Mach-O only: architecture name of the primary slice. */
  arch?: string;
  /** Fat Mach-O only: raw CPU type/subtype of the primary slice. */
  cputype?: number;
  cpusubtype?: number;
  /** Fat Mach-O only: all slices in fat table order. */
  slices?: GoBinarySliceResult[];
}

/** Location of a buildinfo blob inside a container slice. */
export interface GoBinaryBuildInfoLocation {
  section: string | null;
  sectionSource: 'named-section' | 'fallback-scan';
  /** Absolute file offset of the containing section (or raw fallback start). */
  sectionOffset: number;
  sectionSize: number;
  /** Absolute file offset of the buildinfo magic. */
  fileOffset: number;
}

/** Container-level analysis before buildinfo decoding. */
export interface GoBinarySliceLocation {
  sliceIndex: number;
  arch: string | null;
  cputype: number | null;
  cpusubtype: number | null;
  /** Absolute file offset of the slice in the target file. */
  offset: number;
  size: number;
  bits: 32 | 64;
  endianness: GoBinaryEndianness;
  location: GoBinaryBuildInfoLocation | null;
  error: GoBinaryParseError | null;
}

/** Result of container parsing: one slice for non-fat, all slices for fat. */
export interface GoBinaryContainerAnalysis {
  container: GoBinaryContainerFormat;
  format: GoBinaryExecutableFormat;
  bits: 32 | 64;
  endianness: GoBinaryEndianness;
  slices: GoBinarySliceLocation[];
}
