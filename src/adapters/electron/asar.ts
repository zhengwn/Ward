import { open } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { redactSecretsInText } from '../shared/secrets.js';
import { boundText } from '../shared/text.js';

/** Maximum accepted ASAR header buffer length (4 MiB). */
export const MAX_ASAR_HEADER_BYTES = 4 * 1024 * 1024;

/** Reason codes attached to AsarFormatError for actionable error details. */
export type AsarFormatErrorReason =
  | 'too-short'
  | 'header-length'
  | 'header-pickle'
  | 'invalid-json'
  | 'invalid-structure'
  | 'entry-shape'
  | 'out-of-bounds'
  | 'entry-too-large'
  | 'entry-read-failed';

/** Raised when an ASAR archive header or entry is malformed or out of bounds. */
export class AsarFormatError extends Error {
  readonly reason: AsarFormatErrorReason;

  constructor(message: string, reason: AsarFormatErrorReason) {
    super(message);
    this.name = 'AsarFormatError';
    this.reason = reason;
  }
}

/** A regular file entry inside an ASAR archive. */
export interface AsarFileEntry {
  type: 'file';
  /** Entry path inside the archive, forward slashes, no leading slash. */
  path: string;
  /** Byte offset relative to the start of the archive data section (8 + headerBufLength). */
  offset: number;
  /** Byte size of the entry data. */
  size: number;
  /** Original decimal offset string from the header. */
  rawOffset: string;
  executable: boolean;
  unpacked: boolean;
}

/** A symbolic link entry inside an ASAR archive (never followed). */
export interface AsarLinkEntry {
  type: 'link';
  path: string;
  link: string;
}

export type AsarEntry = AsarFileEntry | AsarLinkEntry;

/** Parsed, validated ASAR header and flat entry listing. */
export interface AsarHeader {
  archiveSize: number;
  headerBufLength: number;
  /** Absolute byte offset where file entry data begins (8 + headerBufLength). */
  dataOffset: number;
  jsonByteLength: number;
  /** File and link entries in deterministic depth-first lexicographic order. */
  entries: AsarEntry[];
  directoryCount: number;
  fileCount: number;
  linkCount: number;
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Bound and secret-redact an entry name/path before including it in errors. */
function safeLabel(value: string, maxLength: number): string {
  return boundText(redactSecretsInText(value, { extendedAssignments: true }), maxLength);
}

async function readExact(handle: FileHandle, buffer: Buffer, position: number): Promise<number> {
  let total = 0;
  while (total < buffer.length) {
    const { bytesRead } = await handle.read(buffer, total, buffer.length - total, position + total);
    if (bytesRead === 0) break;
    total += bytesRead;
  }
  return total;
}

function validateEntryName(name: string, parentPath: string): void {
  const where = parentPath === '' ? 'archive root' : `"${safeLabel(parentPath, 120)}"`;
  if (name.length === 0 || name === '.' || name === '..') {
    throw new AsarFormatError(
      `ASAR entry name "${safeLabel(name, 60)}" under ${where} is invalid.`,
      'entry-shape',
    );
  }
  if (name.includes('/') || name.includes('\\') || name.includes('\u0000')) {
    throw new AsarFormatError(
      `ASAR entry name "${safeLabel(name, 100)}" under ${where} contains a path separator or NUL byte.`,
      'entry-shape',
    );
  }
}

function optionalBoolean(node: Record<string, unknown>, key: string, entryPath: string): boolean {
  const value = node[key];
  if (value === undefined) return false;
  if (typeof value !== 'boolean') {
    throw new AsarFormatError(
      `ASAR entry "${safeLabel(entryPath, 120)}" has a non-boolean "${key}" field.`,
      'entry-shape',
    );
  }
  return value;
}

function parseHeaderBuffer(
  headerBuf: Buffer,
  headerBufLength: number,
): { jsonText: string; jsonByteLength: number } {
  if (headerBufLength < 8) {
    throw new AsarFormatError(
      `ASAR header buffer is too short (${headerBufLength} byte(s)); at least 8 bytes are required.`,
      'header-pickle',
    );
  }
  const payloadSize = headerBuf.readUInt32LE(0);
  if (payloadSize === 0 || payloadSize > headerBufLength - 4) {
    throw new AsarFormatError(
      `Invalid ASAR header pickle payload size ${payloadSize} for header buffer length ${headerBufLength}.`,
      'header-pickle',
    );
  }
  const headerSize = headerBufLength - payloadSize;
  if (headerSize < 4 || headerSize + 4 > headerBufLength) {
    throw new AsarFormatError(
      `Invalid ASAR header pickle layout (header size ${headerSize}, header buffer length ${headerBufLength}).`,
      'header-pickle',
    );
  }
  const jsonByteLength = headerBuf.readInt32LE(headerSize);
  if (jsonByteLength <= 0 || headerSize + 4 + jsonByteLength > headerBufLength) {
    throw new AsarFormatError(
      `Invalid ASAR header JSON length ${jsonByteLength} (header buffer length ${headerBufLength}).`,
      'header-pickle',
    );
  }
  const jsonText = headerBuf
    .subarray(headerSize + 4, headerSize + 4 + jsonByteLength)
    .toString('utf8');
  return { jsonText, jsonByteLength };
}

/** Maximum directory nesting accepted in an ASAR header before rejecting it. */
const MAX_ASAR_NESTING_DEPTH = 256;

interface EntryVisitFrame {
  nodes: Record<string, unknown>;
  parentPath: string;
  depth: number;
  names: string[];
  index: number;
}

function parseEntries(rootFiles: Record<string, unknown>): {
  entries: AsarEntry[];
  directoryCount: number;
  fileCount: number;
  linkCount: number;
} {
  const entries: AsarEntry[] = [];
  let directoryCount = 0;
  let fileCount = 0;
  let linkCount = 0;

  const stack: EntryVisitFrame[] = [
    {
      nodes: rootFiles,
      parentPath: '',
      depth: 0,
      names: Object.keys(rootFiles).sort(compareStrings),
      index: 0,
    },
  ];
  while (stack.length > 0) {
    const frame = stack[stack.length - 1];
    if (frame === undefined) break;
    if (frame.index >= frame.names.length) {
      stack.pop();
      continue;
    }
    const name = frame.names[frame.index] ?? '';
    frame.index += 1;
    const parentPath = frame.parentPath;
    validateEntryName(name, parentPath);
    const entryPath = parentPath === '' ? name : `${parentPath}/${name}`;
    const node = frame.nodes[name];
    if (!isRecord(node)) {
      throw new AsarFormatError(
        `ASAR entry "${safeLabel(entryPath, 120)}" is not an object.`,
        'entry-shape',
      );
    }
    if (Object.prototype.hasOwnProperty.call(node, 'files')) {
      const children = node['files'];
      if (!isRecord(children)) {
        throw new AsarFormatError(
          `ASAR directory entry "${safeLabel(entryPath, 120)}" has an invalid "files" map.`,
          'entry-shape',
        );
      }
      if (frame.depth + 1 > MAX_ASAR_NESTING_DEPTH) {
        throw new AsarFormatError(
          `ASAR directory nesting exceeds the maximum supported depth of ${MAX_ASAR_NESTING_DEPTH} at "${safeLabel(entryPath, 120)}".`,
          'invalid-structure',
        );
      }
      directoryCount += 1;
      stack.push({
        nodes: children,
        parentPath: entryPath,
        depth: frame.depth + 1,
        names: Object.keys(children).sort(compareStrings),
        index: 0,
      });
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(node, 'link')) {
      if (
        Object.prototype.hasOwnProperty.call(node, 'offset') ||
        Object.prototype.hasOwnProperty.call(node, 'size')
      ) {
        throw new AsarFormatError(
          `ASAR entry "${safeLabel(entryPath, 120)}" mixes link and file fields.`,
          'entry-shape',
        );
      }
      const link = node['link'];
      if (typeof link !== 'string' || link.length === 0) {
        throw new AsarFormatError(
          `ASAR link entry "${safeLabel(entryPath, 120)}" has an invalid "link" target.`,
          'entry-shape',
        );
      }
      linkCount += 1;
      entries.push({ type: 'link', path: entryPath, link });
      continue;
    }
    const rawOffset = node['offset'];
    const rawSize = node['size'];
    if (rawOffset === undefined || rawSize === undefined) {
      throw new AsarFormatError(
        `ASAR entry "${safeLabel(entryPath, 120)}" has an unsupported shape (expected a directory with "files", a "link" entry, or a file with "offset" and "size").`,
        'entry-shape',
      );
    }
    if (typeof rawOffset !== 'string' || !/^\d+$/.test(rawOffset)) {
      throw new AsarFormatError(
        `ASAR file entry "${safeLabel(entryPath, 120)}" has an invalid offset (expected a non-negative decimal string).`,
        'entry-shape',
      );
    }
    const offset = Number(rawOffset);
    if (!Number.isSafeInteger(offset) || offset < 0) {
      throw new AsarFormatError(
        `ASAR file entry "${safeLabel(entryPath, 120)}" has an out-of-range offset "${boundText(rawOffset, 40)}".`,
        'entry-shape',
      );
    }
    if (
      typeof rawSize !== 'number' ||
      !Number.isFinite(rawSize) ||
      !Number.isSafeInteger(rawSize) ||
      rawSize < 0
    ) {
      throw new AsarFormatError(
        `ASAR file entry "${safeLabel(entryPath, 120)}" has an invalid size (expected a finite non-negative integer).`,
        'entry-shape',
      );
    }
    const executable = optionalBoolean(node, 'executable', entryPath);
    const unpacked = optionalBoolean(node, 'unpacked', entryPath);
    fileCount += 1;
    entries.push({
      type: 'file',
      path: entryPath,
      offset,
      size: rawSize,
      rawOffset,
      executable,
      unpacked,
    });
  }

  return { entries, directoryCount, fileCount, linkCount };
}

async function parseAsarHandle(handle: FileHandle, archiveSize: number): Promise<AsarHeader> {
  if (archiveSize < 8) {
    throw new AsarFormatError(
      `ASAR archive is too short (${archiveSize} byte(s)); at least an 8-byte size header is required.`,
      'too-short',
    );
  }
  const sizeBuf = Buffer.alloc(8);
  const sizeRead = await readExact(handle, sizeBuf, 0);
  if (sizeRead < 8) {
    throw new AsarFormatError(
      'ASAR archive is too short to contain the 8-byte size header.',
      'too-short',
    );
  }
  const sizePicklePayload = sizeBuf.readUInt32LE(0);
  if (sizePicklePayload !== 4) {
    throw new AsarFormatError(
      `Unsupported ASAR size header (expected pickle payload size 4, got ${sizePicklePayload}).`,
      'header-length',
    );
  }
  const headerBufLength = sizeBuf.readUInt32LE(4);
  if (headerBufLength === 0) {
    throw new AsarFormatError('ASAR header buffer length is zero.', 'header-length');
  }
  const maxAllowed = Math.min(archiveSize - 8, MAX_ASAR_HEADER_BYTES);
  if (headerBufLength > maxAllowed) {
    throw new AsarFormatError(
      `ASAR header buffer length ${headerBufLength} exceeds the allowed maximum ${maxAllowed} (archive size ${archiveSize} byte(s), header cap ${MAX_ASAR_HEADER_BYTES} byte(s)).`,
      'header-length',
    );
  }
  const headerBuf = Buffer.alloc(headerBufLength);
  const headerRead = await readExact(handle, headerBuf, 8);
  if (headerRead < headerBufLength) {
    throw new AsarFormatError(
      `ASAR header buffer is truncated: expected ${headerBufLength} byte(s), read ${headerRead}.`,
      'header-pickle',
    );
  }
  const { jsonText, jsonByteLength } = parseHeaderBuffer(headerBuf, headerBufLength);
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch (error) {
    if (error instanceof RangeError) {
      throw new AsarFormatError(
        'ASAR header JSON is too deeply nested to parse safely.',
        'invalid-structure',
      );
    }
    throw new AsarFormatError(
      `ASAR header is not valid JSON: ${redactSecretsInText(boundText(errorMessage(error), 160), { extendedAssignments: true })}`,
      'invalid-json',
    );
  }
  if (!isRecord(parsed)) {
    throw new AsarFormatError('ASAR header root must be a JSON object.', 'invalid-structure');
  }
  const rootFiles = parsed['files'];
  if (!isRecord(rootFiles)) {
    throw new AsarFormatError(
      'ASAR header is missing the top-level "files" object.',
      'invalid-structure',
    );
  }
  let parsedEntries: ReturnType<typeof parseEntries>;
  try {
    parsedEntries = parseEntries(rootFiles);
  } catch (error) {
    if (error instanceof AsarFormatError) throw error;
    if (error instanceof RangeError) {
      throw new AsarFormatError(
        'ASAR header directory nesting is too deep to parse safely.',
        'invalid-structure',
      );
    }
    throw error;
  }
  const { entries, directoryCount, fileCount, linkCount } = parsedEntries;
  return {
    archiveSize,
    headerBufLength,
    dataOffset: 8 + headerBufLength,
    jsonByteLength,
    entries,
    directoryCount,
    fileCount,
    linkCount,
  };
}

/**
 * Read and validate the ASAR header of an archive file. Opens the file
 * read-only, reads at most 8 + 4 MiB header bytes and never writes to disk.
 * Throws AsarFormatError for any malformed header; filesystem errors propagate.
 */
export async function readAsarHeader(absPath: string): Promise<AsarHeader> {
  const handle = await open(absPath, 'r');
  try {
    const stats = await handle.stat();
    return await parseAsarHandle(handle, stats.size);
  } finally {
    await handle.close();
  }
}

/**
 * Read one file entry's bytes from an ASAR archive, bounded by maxBytes.
 * Bounds-checks offset + size against the archive data section and enforces
 * the size cap before allocating or reading; never writes to disk.
 */
export async function readAsarEntry(
  absPath: string,
  header: AsarHeader,
  entry: AsarFileEntry,
  maxBytes: number,
): Promise<Buffer> {
  if (
    !Number.isFinite(entry.offset) ||
    !Number.isFinite(entry.size) ||
    entry.offset < 0 ||
    entry.size < 0
  ) {
    throw new AsarFormatError(
      `ASAR entry "${safeLabel(entry.path, 120)}" has an invalid data range.`,
      'out-of-bounds',
    );
  }
  if (entry.size > maxBytes) {
    throw new AsarFormatError(
      `ASAR entry "${safeLabel(entry.path, 120)}" size ${entry.size} exceeds maxAsarEntryBytes=${maxBytes}.`,
      'entry-too-large',
    );
  }
  const available = header.archiveSize - header.dataOffset;
  if (entry.offset > available || entry.size > available - entry.offset) {
    throw new AsarFormatError(
      `ASAR entry "${safeLabel(entry.path, 120)}" data range (offset ${entry.offset}, size ${entry.size}) is outside the archive bounds (${available} data byte(s) available).`,
      'out-of-bounds',
    );
  }
  if (entry.size === 0) return Buffer.alloc(0);
  const handle = await open(absPath, 'r');
  try {
    const buffer = Buffer.alloc(entry.size);
    const read = await readExact(handle, buffer, header.dataOffset + entry.offset);
    if (read < entry.size) {
      throw new AsarFormatError(
        `ASAR entry "${safeLabel(entry.path, 120)}" is truncated: expected ${entry.size} byte(s), read ${read}.`,
        'entry-read-failed',
      );
    }
    return buffer;
  } finally {
    await handle.close();
  }
}
