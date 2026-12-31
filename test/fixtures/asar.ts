/**
 * Test-only ASAR archive builder that writes real Electron ASAR pickle layout:
 *   [uint32LE payloadSize=4][uint32LE headerBufLength]
 *   [uint32LE headerPayloadSize][int32LE jsonByteLength][UTF-8 JSON header][zero padding]
 *   [file data...]
 * File entry offsets are relative to 8 + headerBufLength. No static fixture
 * binaries are committed; tests generate archives at runtime from this helper.
 */

export type AsarEntryInput =
  | string
  | Buffer
  | { content: string | Buffer; executable?: boolean; unpacked?: boolean }
  | { link: string };

export type AsarEntries = Record<string, AsarEntryInput>;

export interface AsarBuiltLayoutEntry {
  path: string;
  /** Offset relative to dataOffset (8 + headerBufLength). */
  offset: number;
  size: number;
  executable: boolean;
  unpacked: boolean;
}

export interface BuiltAsar {
  buffer: Buffer;
  header: { files: Record<string, unknown> };
  headerBufLength: number;
  dataOffset: number;
  entries: AsarBuiltLayoutEntry[];
  links: Array<{ path: string; link: string }>;
}

interface NormalizedFileEntry {
  kind: 'file';
  content: Buffer;
  executable: boolean;
  unpacked: boolean;
}

interface NormalizedLinkEntry {
  kind: 'link';
  link: string;
}

type NormalizedEntry = NormalizedFileEntry | NormalizedLinkEntry;

function normalizeEntry(input: AsarEntryInput): NormalizedEntry {
  if (typeof input === 'string') {
    return {
      kind: 'file',
      content: Buffer.from(input, 'utf8'),
      executable: false,
      unpacked: false,
    };
  }
  if (Buffer.isBuffer(input)) {
    return { kind: 'file', content: input, executable: false, unpacked: false };
  }
  if ('link' in input) {
    if (typeof input.link !== 'string' || input.link.length === 0) {
      throw new Error('ASAR fixture link entry requires a non-empty link string');
    }
    return { kind: 'link', link: input.link };
  }
  const content =
    typeof input.content === 'string' ? Buffer.from(input.content, 'utf8') : input.content;
  return {
    kind: 'file',
    content,
    executable: input.executable === true,
    unpacked: input.unpacked === true,
  };
}

function validateEntryPath(entryPath: string): string[] {
  if (entryPath.length === 0 || entryPath.includes('\\') || entryPath.includes('\u0000')) {
    throw new Error('Invalid ASAR fixture entry path "' + entryPath + '"');
  }
  const segments = entryPath.split('/');
  for (const segment of segments) {
    if (segment.length === 0 || segment === '.' || segment === '..') {
      throw new Error('Invalid ASAR fixture entry path "' + entryPath + '"');
    }
  }
  return segments;
}

/** Compute the header buffer length for a JSON header of jsonByteLength bytes. */
export function asarHeaderBufLength(jsonByteLength: number): number {
  const unpadded = 4 + jsonByteLength;
  const padding = (4 - (unpadded % 4)) % 4;
  const payloadSize = unpadded + padding;
  return 4 + payloadSize;
}

/**
 * Assemble an ASAR buffer from raw header JSON text plus raw data bytes.
 * Useful for malformed-header cases that buildAsar() cannot produce.
 */
export function buildAsarFromHeaderText(
  headerJsonText: string,
  data: Buffer = Buffer.alloc(0),
): Buffer {
  const jsonBuf = Buffer.from(headerJsonText, 'utf8');
  const headerBufLength = asarHeaderBufLength(jsonBuf.length);
  const payloadSize = headerBufLength - 4;
  const headerBuf = Buffer.alloc(headerBufLength);
  headerBuf.writeUInt32LE(payloadSize, 0);
  headerBuf.writeInt32LE(jsonBuf.length, 4);
  jsonBuf.copy(headerBuf, 8);
  const sizeHeader = Buffer.alloc(8);
  sizeHeader.writeUInt32LE(4, 0);
  sizeHeader.writeUInt32LE(headerBufLength, 4);
  return Buffer.concat([sizeHeader, headerBuf, data]);
}

/**
 * Build a valid ASAR archive plus its layout metadata (header object,
 * headerBufLength, dataOffset, entry offsets/sizes in deterministic sorted
 * path order).
 */
export function buildAsarWithLayout(entries: AsarEntries): BuiltAsar {
  const paths = Object.keys(entries).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const root: { files: Record<string, unknown> } = { files: {} };
  const layout: AsarBuiltLayoutEntry[] = [];
  const links: Array<{ path: string; link: string }> = [];
  const chunks: Buffer[] = [];
  let offset = 0;

  for (const entryPath of paths) {
    const segments = validateEntryPath(entryPath);
    const normalized = normalizeEntry(entries[entryPath]!);
    let directory = root;
    for (let index = 0; index < segments.length - 1; index += 1) {
      const segment = segments[index]!;
      const existing = directory.files[segment];
      if (existing === undefined) {
        const next: { files: Record<string, unknown> } = { files: {} };
        directory.files[segment] = next;
        directory = next;
      } else if (
        typeof existing === 'object' &&
        existing !== null &&
        'files' in existing &&
        typeof (existing as { files?: unknown }).files === 'object'
      ) {
        directory = existing as { files: Record<string, unknown> };
      } else {
        throw new Error('ASAR fixture path conflict at "' + entryPath + '"');
      }
    }
    const leafName = segments[segments.length - 1]!;
    if (directory.files[leafName] !== undefined) {
      throw new Error('ASAR fixture duplicate entry "' + entryPath + '"');
    }
    if (normalized.kind === 'link') {
      directory.files[leafName] = { link: normalized.link };
      links.push({ path: entryPath, link: normalized.link });
      continue;
    }
    const node: Record<string, unknown> = {
      offset: String(offset),
      size: normalized.content.length,
    };
    if (normalized.executable) node['executable'] = true;
    if (normalized.unpacked) node['unpacked'] = true;
    directory.files[leafName] = node;
    layout.push({
      path: entryPath,
      offset,
      size: normalized.content.length,
      executable: normalized.executable,
      unpacked: normalized.unpacked,
    });
    chunks.push(normalized.content);
    offset += normalized.content.length;
  }

  const header = { files: root.files };
  const headerJsonText = JSON.stringify(header);
  const headerBufLength = asarHeaderBufLength(Buffer.byteLength(headerJsonText, 'utf8'));
  const buffer = buildAsarFromHeaderText(headerJsonText, Buffer.concat(chunks));
  return {
    buffer,
    header,
    headerBufLength,
    dataOffset: 8 + headerBufLength,
    entries: layout,
    links,
  };
}

/** Build a valid in-memory ASAR archive buffer from entries. */
export function buildAsar(entries: AsarEntries): Buffer {
  return buildAsarWithLayout(entries).buffer;
}

/**
 * Named malformed ASAR cases for validation/guardrail tests. Each factory
 * returns a fresh Buffer so tests cannot mutate shared state.
 */
export const MALFORMED_ASAR = {
  empty: (): Buffer => Buffer.alloc(0),
  tooShort: (): Buffer => Buffer.from([0x04, 0x00, 0x00, 0x00]),
  headerLengthExceedsArchive: (): Buffer => {
    const valid = buildAsar({ 'index.js': 'console.log(1);' });
    const corrupted = Buffer.from(valid);
    corrupted.writeUInt32LE(corrupted.length + 64, 4);
    return corrupted;
  },
  invalidJson: (): Buffer => buildAsarFromHeaderText('{ "files": { "a.js": '),
  nonObjectRoot: (): Buffer => buildAsarFromHeaderText(JSON.stringify(['not', 'an', 'object'])),
  missingFiles: (): Buffer => buildAsarFromHeaderText(JSON.stringify({ root: {} })),
  unsupportedEntryShape: (): Buffer =>
    buildAsarFromHeaderText(JSON.stringify({ files: { 'weird.bin': { something: true } } })),
  negativeSizeEntry: (): Buffer =>
    buildAsarFromHeaderText(JSON.stringify({ files: { 'bad.js': { offset: '0', size: -1 } } })),
  nonDecimalOffsetEntry: (): Buffer =>
    buildAsarFromHeaderText(
      JSON.stringify({ files: { 'bad.js': { offset: 'not-a-number', size: 1 } } }),
    ),
  outOfBoundsEntry: (): Buffer =>
    buildAsarFromHeaderText(
      JSON.stringify({ files: { 'escape.js': { offset: '4096', size: 32 } } }),
      Buffer.from('short'),
    ),
} as const;

export type MalformedAsarKind = keyof typeof MALFORMED_ASAR;

/** Malformed cases whose header itself is invalid (validateTarget rejects them). */
export const MALFORMED_ASAR_HEADER_KINDS: readonly MalformedAsarKind[] = [
  'empty',
  'tooShort',
  'headerLengthExceedsArchive',
  'invalidJson',
  'nonObjectRoot',
  'missingFiles',
  'unsupportedEntryShape',
  'negativeSizeEntry',
  'nonDecimalOffsetEntry',
];
