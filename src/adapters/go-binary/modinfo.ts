import type {
  GoBinaryModuleRecord,
  GoBinaryParseErrorRecord,
  GoBinaryReplaceRecord,
  GoBinaryReplacedModuleRef,
  GoBinarySettingRecord,
  GoBinaryTextField,
  ResolvedGoBinaryOptions,
} from './types.js';

/** Context needed to turn modinfo byte offsets into absolute file offsets. */
export interface ModInfoParseContext {
  /** Absolute file offset where the modinfo string bytes start. */
  modinfoFileOffset: number;
  /** Absolute file offset of the containing section start. */
  sectionFileOffset: number;
  /** True when the modinfo bytes were cut short by the buildinfo byte limit. */
  truncated: boolean;
}

/** Parsed modinfo records and record-level issues. */
export interface ModInfoParseResult {
  packagePath: GoBinaryTextField | null;
  mainModule: GoBinaryModuleRecord | null;
  modules: GoBinaryModuleRecord[];
  replaces: GoBinaryReplaceRecord[];
  settings: GoBinarySettingRecord[];
  parseErrors: GoBinaryParseErrorRecord[];
  truncated: boolean;
}

interface ByteSpan {
  start: number;
  end: number;
}

const TAB = 0x09;
const LF = 0x0a;
const EQUALS = 0x3d;

function boundFieldValue(
  value: string,
  maxFieldLength: number,
): { value: string; truncated: boolean } {
  if (value.length <= maxFieldLength) return { value, truncated: false };
  return { value: value.slice(0, maxFieldLength), truncated: true };
}

/**
 * Detect local filesystem paths used as `=>` replacement targets: absolute
 * paths (POSIX, Windows drive, UNC) and explicit relative paths (`./`, `../`).
 */
export function isLocalReplacePath(value: string): boolean {
  if (value === '.' || value === '..') return true;
  if (value.startsWith('/') || value.startsWith('\\')) return true;
  if (/^[A-Za-z]:[\\/]/.test(value)) return true;
  if (
    value.startsWith('./') ||
    value.startsWith('../') ||
    value.startsWith('.\\') ||
    value.startsWith('..\\')
  ) {
    return true;
  }
  return false;
}

function decodeSpan(
  data: Buffer,
  span: ByteSpan,
  context: ModInfoParseContext,
  maxFieldLength: number,
): { field: GoBinaryTextField; truncated: boolean } {
  const raw = data.subarray(span.start, span.end);
  const decoded = raw.toString('utf8');
  const bounded = boundFieldValue(decoded, maxFieldLength);
  const offset = context.modinfoFileOffset + span.start;
  return {
    field: {
      offset,
      length: span.end - span.start,
      sectionOffset: offset - context.sectionFileOffset,
      value: bounded.value,
      truncated: bounded.truncated,
    },
    truncated: bounded.truncated,
  };
}

function splitTabFields(data: Buffer, start: number, end: number): ByteSpan[] {
  const fields: ByteSpan[] = [];
  let fieldStart = start;
  for (let index = start; index < end; index += 1) {
    if (data[index] === TAB) {
      fields.push({ start: fieldStart, end: index });
      fieldStart = index + 1;
    }
  }
  fields.push({ start: fieldStart, end });
  return fields;
}

const KNOWN_VERB_PREFIXES = ['path', 'mod', 'dep', 'build', '=>'];

function hasNonPrintableByte(buffer: Buffer): boolean {
  for (const byte of buffer) {
    if (byte < 0x20 || byte > 0x7e) return true;
  }
  return false;
}

/**
 * Newer Go toolchains (observed in Go 1.26/1.27 binaries) wrap the modinfo
 * text with a 16-byte binary prefix and a 16-byte binary suffix inside the
 * length-prefixed modinfo string. Detect that framing only when it is
 * unambiguous: binary head/tail, a known record verb at offset 16, and a
 * newline immediately before the trailing 16 bytes.
 */
function detectModInfoFrame(data: Buffer, truncated: boolean): ByteSpan | null {
  if (truncated || data.length < 32) return null;
  const prefix = data.subarray(0, 16);
  const suffix = data.subarray(data.length - 16);
  if (prefix.includes(LF) || prefix.includes(TAB) || suffix.includes(LF) || suffix.includes(TAB)) {
    return null;
  }
  if (!hasNonPrintableByte(prefix) || !hasNonPrintableByte(suffix)) return null;
  if (data[data.length - 17] !== LF) return null;
  const startsWithKnownVerb = KNOWN_VERB_PREFIXES.some((verb) => {
    const marker = Buffer.from(`${verb}\t`, 'latin1');
    return data.subarray(16, 16 + marker.length).equals(marker);
  });
  if (!startsWithKnownVerb) return null;
  return { start: 16, end: data.length - 16 };
}

/**
 * Parse the newline-delimited modinfo string. Known records are `path`,
 * `mod`, `dep`, `=>` and `build`; unknown or malformed lines are skipped and
 * reported in `parseErrors` (never fatal). All offsets are absolute file
 * offsets; `sectionOffset` is relative to the containing section start.
 */
export function parseModInfo(
  data: Buffer,
  context: ModInfoParseContext,
  options: ResolvedGoBinaryOptions,
): ModInfoParseResult {
  const parseErrors: GoBinaryParseErrorRecord[] = [];
  const modules: GoBinaryModuleRecord[] = [];
  const replaces: GoBinaryReplaceRecord[] = [];
  const settings: GoBinarySettingRecord[] = [];
  let packagePath: GoBinaryTextField | null = null;
  let mainModule: GoBinaryModuleRecord | null = null;
  let lastModule: GoBinaryModuleRecord | null = null;
  let truncated = context.truncated;
  let moduleLimitReached = false;

  const frame = detectModInfoFrame(data, context.truncated);
  const rangeStart = frame?.start ?? 0;
  const rangeEnd = frame?.end ?? data.length;

  const pushError = (
    code: GoBinaryParseErrorRecord['code'],
    lineOffsetInData: number,
    lineLength: number,
    message: string,
  ): void => {
    const offset = context.modinfoFileOffset + lineOffsetInData;
    parseErrors.push({
      code,
      offset,
      length: lineLength,
      sectionOffset: offset - context.sectionFileOffset,
      message,
    });
  };

  const makeField = (span: ByteSpan): GoBinaryTextField => {
    const { field, truncated: wasTruncated } = decodeSpan(
      data,
      span,
      context,
      options.maxFieldLength,
    );
    if (wasTruncated) truncated = true;
    return field;
  };

  let lineStart = rangeStart;
  while (lineStart < rangeEnd) {
    let lineEnd = data.indexOf(LF, lineStart);
    let hasNewline = true;
    if (lineEnd === -1 || lineEnd > rangeEnd) {
      hasNewline = false;
      lineEnd = rangeEnd;
    }
    const lineLength = lineEnd - lineStart;
    if (lineLength > 0) {
      if (context.truncated && !hasNewline && lineEnd === data.length) {
        // The modinfo string was cut mid-line by maxBuildInfoBytes.
        pushError(
          'unterminated-record',
          lineStart,
          lineLength,
          'Trailing modinfo record was cut off by the buildinfo byte limit and was skipped.',
        );
        truncated = true;
      } else {
        const lineOffsetAbs = context.modinfoFileOffset + lineStart;
        const lineSectionOffset = lineOffsetAbs - context.sectionFileOffset;
        const tabRel = data.indexOf(TAB, lineStart);
        const hasTab = tabRel !== -1 && tabRel < lineEnd;
        const verbEnd = hasTab ? tabRel : lineEnd;
        const verb = data.subarray(lineStart, verbEnd).toString('utf8');
        if (!hasTab || verb.length === 0) {
          lastModule = null;
          pushError(
            'malformed-record',
            lineStart,
            lineLength,
            'Modinfo record line has no verb/tab separator.',
          );
        } else {
          const argsStart = tabRel + 1;
          if (verb !== '=>') lastModule = null;
          switch (verb) {
            case 'path': {
              const span: ByteSpan = { start: argsStart, end: lineEnd };
              if (span.end <= span.start || data.subarray(argsStart, lineEnd).includes(TAB)) {
                pushError(
                  'malformed-record',
                  lineStart,
                  lineLength,
                  'path record must contain a single non-empty value without tabs.',
                );
                break;
              }
              if (packagePath !== null) {
                pushError(
                  'duplicate-record',
                  lineStart,
                  lineLength,
                  'Duplicate path record was skipped.',
                );
                break;
              }
              packagePath = makeField(span);
              break;
            }
            case 'mod':
            case 'dep': {
              if (moduleLimitReached || modules.length >= options.maxModules) {
                moduleLimitReached = true;
                truncated = true;
                break;
              }
              const fields = splitTabFields(data, argsStart, lineEnd);
              if (fields.length < 2 || fields.length > 3) {
                pushError(
                  'malformed-record',
                  lineStart,
                  lineLength,
                  `${verb} record requires path and version fields (plus optional sum).`,
                );
                break;
              }
              const pathSpan = fields[0];
              const versionSpan = fields[1];
              if (
                pathSpan === undefined ||
                versionSpan === undefined ||
                pathSpan.end <= pathSpan.start ||
                versionSpan.end <= versionSpan.start
              ) {
                pushError(
                  'malformed-record',
                  lineStart,
                  lineLength,
                  `${verb} record has an empty path or version field.`,
                );
                break;
              }
              if (verb === 'mod' && mainModule !== null) {
                pushError(
                  'duplicate-record',
                  lineStart,
                  lineLength,
                  'Duplicate mod record was skipped.',
                );
                break;
              }
              const pathField = makeField(pathSpan);
              const versionField = makeField(versionSpan);
              const sumSpan = fields[2];
              const sumField =
                sumSpan !== undefined && sumSpan.end > sumSpan.start ? makeField(sumSpan) : null;
              const record: GoBinaryModuleRecord = {
                role: verb === 'mod' ? 'main' : 'dependency',
                path: pathField.value,
                version: versionField.value,
                sum: sumField?.value ?? null,
                offset: lineOffsetAbs,
                length: lineLength,
                sectionOffset: lineSectionOffset,
                fields: {
                  path: pathField,
                  version: versionField,
                  sum: sumField,
                },
                replaced: false,
                replaces: null,
                localPath: false,
                truncated:
                  pathField.truncated || versionField.truncated || (sumField?.truncated ?? false),
              };
              modules.push(record);
              if (verb === 'mod') mainModule = record;
              lastModule = record;
              break;
            }
            case '=>': {
              if (moduleLimitReached || modules.length >= options.maxModules) {
                moduleLimitReached = true;
                truncated = true;
                lastModule = null;
                break;
              }
              if (lastModule === null) {
                pushError(
                  'orphan-replace',
                  lineStart,
                  lineLength,
                  'Replacement record has no preceding mod/dep record and was skipped.',
                );
                break;
              }
              const fields = splitTabFields(data, argsStart, lineEnd);
              if (fields.length > 3) {
                pushError(
                  'malformed-record',
                  lineStart,
                  lineLength,
                  'Replacement record has too many tab-separated fields.',
                );
                lastModule = null;
                break;
              }
              const pathSpan = fields[0];
              if (pathSpan === undefined || pathSpan.end <= pathSpan.start) {
                pushError(
                  'malformed-record',
                  lineStart,
                  lineLength,
                  'Replacement record has an empty target path.',
                );
                lastModule = null;
                break;
              }
              const pathField = makeField(pathSpan);
              const versionSpan = fields[1] ?? { start: lineEnd, end: lineEnd };
              const versionField = makeField(versionSpan);
              const sumSpan = fields[2];
              const sumField =
                sumSpan !== undefined && sumSpan.end > sumSpan.start ? makeField(sumSpan) : null;
              const original = lastModule;
              const originalRef: GoBinaryReplacedModuleRef = {
                role: original.role === 'main' ? 'main' : 'dependency',
                path: original.path,
                version: original.version,
                offset: original.offset,
                length: original.length,
                sectionOffset: original.sectionOffset,
              };
              original.replaced = true;
              const localPath = isLocalReplacePath(pathField.value);
              const target: GoBinaryModuleRecord = {
                role: 'replace',
                path: pathField.value,
                version: versionField.value,
                sum: sumField?.value ?? null,
                offset: lineOffsetAbs,
                length: lineLength,
                sectionOffset: lineSectionOffset,
                fields: {
                  path: pathField,
                  version: versionField,
                  sum: sumField,
                },
                replaced: false,
                replaces: originalRef,
                localPath,
                truncated:
                  pathField.truncated || versionField.truncated || (sumField?.truncated ?? false),
              };
              modules.push(target);
              replaces.push({
                originalRole: originalRef.role,
                originalPath: originalRef.path,
                originalVersion: originalRef.version,
                originalOffset: originalRef.offset,
                originalLength: originalRef.length,
                originalSectionOffset: originalRef.sectionOffset,
                targetPath: target.path,
                targetVersion: target.version,
                targetSum: target.sum,
                targetPathRange: pathField,
                targetVersionRange: versionField,
                targetSumRange: sumField,
                offset: lineOffsetAbs,
                length: lineLength,
                sectionOffset: lineSectionOffset,
                localPath,
                truncated: target.truncated,
              });
              lastModule = null;
              break;
            }
            case 'build': {
              const equalsRel = data.indexOf(EQUALS, argsStart);
              if (equalsRel === -1 || equalsRel >= lineEnd) {
                pushError(
                  'malformed-record',
                  lineStart,
                  lineLength,
                  'build record is missing a key=value separator.',
                );
                break;
              }
              const keySpan: ByteSpan = { start: argsStart, end: equalsRel };
              const valueSpan: ByteSpan = { start: equalsRel + 1, end: lineEnd };
              if (
                keySpan.end <= keySpan.start ||
                data.subarray(keySpan.start, keySpan.end).includes(TAB)
              ) {
                pushError(
                  'malformed-record',
                  lineStart,
                  lineLength,
                  'build record has an empty or tab-containing key.',
                );
                break;
              }
              const keyField = makeField(keySpan);
              const valueField = makeField(valueSpan);
              settings.push({
                key: keyField.value,
                value: valueField.value,
                keyOffset: keyField.offset,
                keyLength: keyField.length,
                keySectionOffset: keyField.sectionOffset,
                valueOffset: valueField.offset,
                valueLength: valueField.length,
                valueSectionOffset: valueField.sectionOffset,
                offset: lineOffsetAbs,
                length: lineLength,
                sectionOffset: lineSectionOffset,
                truncated: keyField.truncated || valueField.truncated,
              });
              break;
            }
            default: {
              // Never echo the raw verb (or line content) into parseErrors:
              // malformed/untrusted binaries can place arbitrary secret-like
              // bytes in the verb slot. Report only its UTF-8 byte length.
              pushError(
                'unknown-record',
                lineStart,
                lineLength,
                `Unknown modinfo record verb was skipped (${verbEnd - lineStart} byte(s)).`,
              );
              break;
            }
          }
        }
      }
    }
    if (!hasNewline) break;
    lineStart = lineEnd + 1;
  }

  if (frame !== null && context.truncated) truncated = true;
  return {
    packagePath,
    mainModule,
    modules,
    replaces,
    settings,
    parseErrors,
    truncated,
  };
}
