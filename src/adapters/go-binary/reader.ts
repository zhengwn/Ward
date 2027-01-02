import { open } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { GoBinaryParseError } from './types.js';
import type { GoBinaryByteSource } from './types.js';

/** True for finite non-negative safe integers. */
export function isNonNegativeSafeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}

/** Safe integer addition; returns null on overflow or non-safe operands. */
export function safeAdd(a: number, b: number): number | null {
  if (!isNonNegativeSafeInteger(a) || !isNonNegativeSafeInteger(b)) return null;
  const sum = a + b;
  return Number.isSafeInteger(sum) ? sum : null;
}

/** Safe integer multiplication; returns null on overflow or non-safe operands. */
export function safeMultiply(a: number, b: number): number | null {
  if (!isNonNegativeSafeInteger(a) || !isNonNegativeSafeInteger(b)) return null;
  if (a === 0 || b === 0) return 0;
  if (a > Math.floor(Number.MAX_SAFE_INTEGER / b)) return null;
  return a * b;
}

function invalidRange(message: string, offset?: number, length?: number): GoBinaryParseError {
  return new GoBinaryParseError(
    'invalid-range',
    message,
    'The parser requested an invalid or out-of-bounds byte range; the input is malformed or a parser limit was violated.',
    {
      detail: 'invalid-range',
      ...(offset !== undefined ? { offset } : {}),
      ...(length !== undefined ? { length } : {}),
    },
  );
}

/** Validate a range against a source size without integer overflow. */
export function validateRange(size: number, offset: number, length: number): void {
  if (!isNonNegativeSafeInteger(size)) {
    throw invalidRange('Byte source size is not a non-negative safe integer.');
  }
  if (!isNonNegativeSafeInteger(offset) || !isNonNegativeSafeInteger(length)) {
    throw invalidRange('Requested byte range is not a non-negative safe integer.', offset, length);
  }
  if (offset > size || length > size - offset) {
    throw invalidRange(
      `Requested byte range ${offset}+${length} is outside the source size ${size}.`,
      offset,
      length,
    );
  }
}

/**
 * Read an exact byte range from a source after validating safe bounds. The
 * returned buffer always has length `length`; short reads are errors.
 */
export async function readChecked(
  source: GoBinaryByteSource,
  offset: number,
  length: number,
): Promise<Buffer> {
  validateRange(source.size, offset, length);
  let data: Buffer;
  try {
    data = await source.read(offset, length);
  } catch (error) {
    if (error instanceof GoBinaryParseError) throw error;
    throw new GoBinaryParseError(
      'file-read-failed',
      'Reading the target file failed.',
      'Check that the file is readable and was not truncated while it was being parsed.',
      { detail: 'read-failed', offset, length },
    );
  }
  if (!Buffer.isBuffer(data) || data.length !== length) {
    throw invalidRange(
      `Byte source returned ${Buffer.isBuffer(data) ? data.length : 0} byte(s) for a ${length}-byte read at offset ${offset}.`,
      offset,
      length,
    );
  }
  return data;
}

class BufferByteSource implements GoBinaryByteSource {
  readonly size: number;

  constructor(private readonly buffer: Buffer) {
    this.size = buffer.length;
  }

  async read(offset: number, length: number): Promise<Buffer> {
    validateRange(this.size, offset, length);
    return this.buffer.subarray(offset, offset + length);
  }
}

class RangeByteSource implements GoBinaryByteSource {
  readonly size: number;

  constructor(
    private readonly source: GoBinaryByteSource,
    private readonly baseOffset: number,
    length: number,
  ) {
    if (!isNonNegativeSafeInteger(baseOffset) || !isNonNegativeSafeInteger(length)) {
      throw invalidRange('Range source base/length is not a non-negative safe integer.');
    }
    if (baseOffset > source.size || length > source.size - baseOffset) {
      throw invalidRange(
        `Range source ${baseOffset}+${length} is outside the source size ${source.size}.`,
        baseOffset,
        length,
      );
    }
    this.size = length;
  }

  async read(offset: number, length: number): Promise<Buffer> {
    validateRange(this.size, offset, length);
    return readChecked(this.source, this.baseOffset + offset, length);
  }
}

/** Wrap an in-memory buffer as a bounded byte source (used by pure tests). */
export function createBufferSource(buffer: Buffer): GoBinaryByteSource {
  return new BufferByteSource(buffer);
}

/** Create a bounded view over a byte sub-range of another source. */
export function createRangeSource(
  source: GoBinaryByteSource,
  offset: number,
  length: number,
): GoBinaryByteSource {
  return new RangeByteSource(source, offset, length);
}

class FileByteSource implements GoBinaryByteSource {
  constructor(
    private readonly handle: FileHandle,
    readonly size: number,
  ) {}

  async read(offset: number, length: number): Promise<Buffer> {
    validateRange(this.size, offset, length);
    if (length === 0) return Buffer.alloc(0);
    const buffer = Buffer.allocUnsafe(length);
    let total = 0;
    while (total < length) {
      let bytesRead: number;
      try {
        const result = await this.handle.read(buffer, total, length - total, offset + total);
        bytesRead = result.bytesRead;
      } catch {
        throw new GoBinaryParseError(
          'file-read-failed',
          'Reading the target file failed.',
          'Check that the file is readable and was not truncated while it was being parsed.',
          { detail: 'read-failed', offset, length },
        );
      }
      if (bytesRead === 0) {
        throw new GoBinaryParseError(
          'file-read-failed',
          'Unexpected end of file while reading the target file.',
          'The target changed or was truncated while it was being parsed; retry on a stable local copy.',
          { detail: 'unexpected-eof', offset: offset + total, length: length - total },
        );
      }
      total += bytesRead;
    }
    return buffer;
  }
}

/** An opened file-backed byte source plus its closer. */
export interface OpenedGoBinaryFile {
  source: GoBinaryByteSource;
  close(): Promise<void>;
}

function fsErrorCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string') return code;
  }
  return undefined;
}

/**
 * Open a regular file read-only and expose it as a bounded random-access byte
 * source. The file is never read into memory as a whole.
 */
export async function openGoBinaryFile(filePath: string): Promise<OpenedGoBinaryFile> {
  let handle: FileHandle;
  try {
    handle = await open(filePath, 'r');
  } catch (error) {
    const code = fsErrorCode(error);
    throw new GoBinaryParseError(
      'file-open-failed',
      'Cannot open the target file for reading.',
      'Check that the path exists, is a regular local file and is readable by the current user.',
      { detail: 'open-failed', ...(code !== undefined ? { code } : {}) },
    );
  }
  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    try {
      await handle.close();
    } catch {
      // Closing a read-only handle failing does not change the parse outcome.
    }
  };
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      await close();
      throw new GoBinaryParseError(
        'not-a-file',
        'The target path is not a regular file.',
        'Pass a single regular file path (not a directory, device or socket) to the Go binary parser.',
        { detail: 'not-a-file' },
      );
    }
    if (!isNonNegativeSafeInteger(stats.size)) {
      await close();
      throw new GoBinaryParseError(
        'invalid-range',
        'The target file size is outside the safe integer range.',
        'Use a local regular file whose size is at most 2^53-1 bytes.',
        { detail: 'file-size-overflow' },
      );
    }
    return { source: new FileByteSource(handle, stats.size), close };
  } catch (error) {
    await close();
    if (error instanceof GoBinaryParseError) throw error;
    throw new GoBinaryParseError(
      'file-open-failed',
      'Cannot stat the target file.',
      'Check that the path exists, is a regular local file and is readable by the current user.',
      { detail: 'stat-failed' },
    );
  }
}
