import { lstat, open, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

/** Default cap on the number of files read from a directory target. */
export const DEFAULT_MAX_FILES = 1000;
/** Default cap on the size of a single text file read from a directory target. */
export const DEFAULT_MAX_FILE_SIZE_BYTES = 2_097_152;
/** Default cap on the total bytes read from a directory target. */
export const DEFAULT_MAX_TOTAL_BYTES = 16_777_216;

const BINARY_SNIFF_BYTES = 8192;

/** Default allow-list of text-like extensions (lowercase, with leading dot). */
export const DEFAULT_TEXT_LIKE_EXTENSIONS: readonly string[] = [
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.tsx',
  '.json',
  '.html',
  '.htm',
  '.css',
  '.map',
  '.vue',
  '.svelte',
  '.txt',
];

/** Default directory names that are never descended into. */
export const DEFAULT_SKIP_DIRS: readonly string[] = [
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  '.cache',
  '.turbo',
  '.parcel-cache',
  '__pycache__',
  '.venv',
];

export interface DirectoryWalkOptions {
  /** Maximum number of files returned; default 1000. */
  maxFiles?: number;
  /** Maximum size of a single file read; larger files are skipped; default 2_097_152. */
  maxFileSizeBytes?: number;
  /** Maximum total bytes read across the walk; default 16_777_216. */
  maxTotalBytes?: number;
  /** Text-like extension allow-list; defaults to DEFAULT_TEXT_LIKE_EXTENSIONS. */
  extensions?: readonly string[];
  /** Directory names never descended into; defaults to DEFAULT_SKIP_DIRS. */
  skipDirs?: readonly string[];
  /**
   * Optional candidate predicate replacing the text-like extension allow-list.
   * Receives the forward-slash relative path; return true to read the file.
   */
  isCandidateFile?: (relativePath: string) => boolean;
}

export interface DirectoryWalkFile {
  absolutePath: string;
  /** Path relative to the walk root, forward slashes. */
  relativePath: string;
  sizeBytes: number;
  content: string;
}

export interface DirectoryWalkResult {
  /** Deterministic, sorted by relativePath. */
  files: DirectoryWalkFile[];
  /** Candidate files examined (filesScanned + filesSkipped). */
  filesDiscovered: number;
  /** files.length. */
  filesScanned: number;
  /** Total skipped (large + binary + symlink + other + unreadable). */
  filesSkipped: number;
  skippedLarge: number;
  skippedBinary: number;
  skippedSymlink: number;
  skippedOther: number;
  skippedUnreadable: number;
  bytesRead: number;
  truncated: boolean;
  /** Human-readable deterministic truncation reasons (maxFiles, maxTotalBytes, oversize file skipped). */
  truncationReasons: string[];
}

export interface CappedFile {
  content: string;
  sizeBytes: number;
  truncated: boolean;
  binary: boolean;
}

const DEFAULT_EXTENSION_SET = normalizeExtensions(DEFAULT_TEXT_LIKE_EXTENSIONS);

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function normalizeExtensions(extensions: readonly string[]): Set<string> {
  const normalized = new Set<string>();
  for (const extension of extensions) {
    const lower = extension.toLowerCase();
    normalized.add(lower.startsWith('.') ? lower : '.' + lower);
  }
  return normalized;
}

function isTextLikeName(relativePath: string, extensions: ReadonlySet<string>): boolean {
  const segments = relativePath.split(/[\\/]/);
  const baseName = (segments[segments.length - 1] ?? '').toLowerCase();
  if (baseName === '.env' || baseName.startsWith('.env.')) return true;
  const extension = path.extname(baseName).toLowerCase();
  return extension.length > 0 && extensions.has(extension);
}

/** True when the path has a text-like extension or is a .env / .env.* file. */
export function defaultTextLikeFile(relativePath: string): boolean {
  return isTextLikeName(relativePath, DEFAULT_EXTENSION_SET);
}

function isBinaryBuffer(buffer: Buffer): boolean {
  return buffer.subarray(0, BINARY_SNIFF_BYTES).includes(0);
}

interface CandidateFile {
  absolutePath: string;
  relativePath: string;
}

/**
 * Walk a directory tree and read text-like files with deterministic ordering
 * and guardrails. Symbolic links are never followed; skipDirs are never
 * entered; over-size files are skipped without partial reads; total file,
 * file-size and byte caps stop the walk and set result.truncated.
 *
 * Throws a plain Error when the root directory itself cannot be read (adapters
 * validate the root target first and translate this into a WardError).
 */
export async function walkTextFiles(
  rootAbs: string,
  options: DirectoryWalkOptions = {},
): Promise<DirectoryWalkResult> {
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileSizeBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const extensions = normalizeExtensions(options.extensions ?? DEFAULT_TEXT_LIKE_EXTENSIONS);
  const skipDirs = new Set(options.skipDirs ?? DEFAULT_SKIP_DIRS);
  const isCandidate = (relativePath: string): boolean =>
    options.isCandidateFile !== undefined
      ? options.isCandidateFile(relativePath)
      : isTextLikeName(relativePath, extensions);

  let skippedSymlink = 0;
  let skippedOther = 0;
  let skippedUnreadable = 0;
  const candidates: CandidateFile[] = [];

  const visit = async (absDir: string, relDir: string, isRoot: boolean): Promise<void> => {
    let entries;
    try {
      entries = await readdir(absDir, { withFileTypes: true });
    } catch (error) {
      if (isRoot) {
        const message = error instanceof Error ? error.message : String(error);
        throw new Error(`Unable to read directory "${rootAbs}": ${message}`, { cause: error });
      }
      skippedUnreadable += 1;
      return;
    }
    const sorted = [...entries].sort((a, b) => compareStrings(a.name, b.name));
    for (const entry of sorted) {
      const relativePath = relDir === '' ? entry.name : `${relDir}/${entry.name}`;
      const absolutePath = path.join(absDir, entry.name);
      if (entry.isSymbolicLink()) {
        skippedSymlink += 1;
        continue;
      }
      if (entry.isDirectory()) {
        if (skipDirs.has(entry.name)) continue;
        await visit(absolutePath, relativePath, false);
        continue;
      }
      if (entry.isFile()) {
        if (!isCandidate(relativePath)) {
          skippedOther += 1;
          continue;
        }
        candidates.push({ absolutePath, relativePath });
        continue;
      }
      skippedOther += 1;
    }
  };

  await visit(rootAbs, '', true);

  candidates.sort((a, b) => compareStrings(a.relativePath, b.relativePath));

  const files: DirectoryWalkFile[] = [];
  let skippedLarge = 0;
  let skippedBinary = 0;
  let bytesRead = 0;
  let truncated = false;
  let maxFilesReached = false;
  let maxTotalReached = false;

  for (const candidate of candidates) {
    if (files.length >= maxFiles) {
      maxFilesReached = true;
      truncated = true;
      break;
    }
    let stats;
    try {
      stats = await lstat(candidate.absolutePath);
    } catch {
      skippedUnreadable += 1;
      continue;
    }
    if (stats.isSymbolicLink()) {
      skippedSymlink += 1;
      continue;
    }
    if (!stats.isFile()) {
      skippedOther += 1;
      continue;
    }
    const size = stats.size;
    if (size > maxFileSizeBytes) {
      skippedLarge += 1;
      truncated = true;
      continue;
    }
    if (bytesRead + size > maxTotalBytes) {
      maxTotalReached = true;
      truncated = true;
      break;
    }
    let buffer: Buffer;
    try {
      buffer = await readFile(candidate.absolutePath);
    } catch {
      skippedUnreadable += 1;
      continue;
    }
    if (isBinaryBuffer(buffer)) {
      skippedBinary += 1;
      continue;
    }
    bytesRead += size;
    files.push({
      absolutePath: candidate.absolutePath,
      relativePath: candidate.relativePath,
      sizeBytes: size,
      content: buffer.toString('utf8'),
    });
  }

  const truncationReasons: string[] = [];
  if (skippedLarge > 0) {
    truncationReasons.push(
      `Skipped ${skippedLarge} file(s) larger than maxFileSizeBytes=${maxFileSizeBytes}.`,
    );
  }
  if (maxFilesReached) {
    truncationReasons.push(
      `Stopped scanning after ${maxFiles} file(s) (maxFiles limit); remaining files were not scanned.`,
    );
  }
  if (maxTotalReached) {
    truncationReasons.push(
      `Stopped scanning after ${bytesRead} byte(s) (maxTotalBytes=${maxTotalBytes} limit); remaining files were not scanned.`,
    );
  }
  const filesScanned = files.length;
  const filesSkipped =
    skippedLarge + skippedBinary + skippedSymlink + skippedOther + skippedUnreadable;

  return {
    files,
    filesDiscovered: filesScanned + filesSkipped,
    filesScanned,
    filesSkipped,
    skippedLarge,
    skippedBinary,
    skippedSymlink,
    skippedOther,
    skippedUnreadable,
    bytesRead,
    truncated,
    truncationReasons,
  };
}

/**
 * Deterministic run-limitation lines describing every skip and truncation
 * recorded by walkTextFiles. Returns an empty array for a clean walk.
 */
export function walkLimitations(result: DirectoryWalkResult): string[] {
  const lines: string[] = [];
  if (result.skippedSymlink > 0) {
    lines.push(
      `Skipped ${result.skippedSymlink} symbolic link(s); symbolic links are not followed.`,
    );
  }
  if (result.skippedBinary > 0) {
    lines.push(
      `Skipped ${result.skippedBinary} binary file(s) (NUL byte in the first ${BINARY_SNIFF_BYTES} bytes).`,
    );
  }
  if (result.skippedOther > 0) {
    lines.push(
      `Skipped ${result.skippedOther} other file(s) or entry(ies) excluded by the text-like allowlist or unsupported entry type.`,
    );
  }
  if (result.skippedUnreadable > 0) {
    lines.push(`Skipped ${result.skippedUnreadable} unreadable file(s) or director(ies).`);
  }
  for (const reason of result.truncationReasons) lines.push(reason);
  return lines;
}

/**
 * Read a single text file, reading at most maxBytes bytes. sizeBytes is the
 * full file size from stat; truncated is true when the file is larger than
 * maxBytes. Binary files (NUL byte in the first 8192 bytes of content read)
 * return binary=true with empty content.
 */
export async function readTextFileCapped(absPath: string, maxBytes: number): Promise<CappedFile> {
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : 0;
  const handle = await open(absPath, 'r');
  try {
    const stats = await handle.stat();
    const sizeBytes = stats.size;
    const toRead = Math.min(sizeBytes, limit);
    const buffer = Buffer.alloc(toRead);
    let totalRead = 0;
    while (totalRead < toRead) {
      const { bytesRead } = await handle.read(buffer, totalRead, toRead - totalRead, totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
    }
    const readBytes = buffer.subarray(0, totalRead);
    const binary = isBinaryBuffer(readBytes);
    return {
      content: binary ? '' : readBytes.toString('utf8'),
      sizeBytes,
      truncated: sizeBytes > limit,
      binary,
    };
  } finally {
    await handle.close();
  }
}
