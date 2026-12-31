import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  openSync,
  readSync,
  realpathSync,
  statSync,
} from 'node:fs';
import path from 'node:path';
import type {
  ReferenceReadFailureReason,
  ReferenceReadResult,
  ServerConfigReferenceLoader,
} from './types.js';

/**
 * Bounded, read-only resolver for files referenced from inside a server-config
 * target root (Docker Compose `env_file` and `extends`). Paths are resolved
 * relative to the referencing file's directory, rejected if absolute or
 * lexically escaping the root, and checked again with realpath against the
 * root realpath so symlinks pointing outside the root are rejected before any
 * content is opened. Missing paths, broken symlinks, non-regular files, binary
 * files and size/count caps are reported as structured failures; no file
 * outside the target root is ever opened or read.
 */

/** Maximum number of distinct referenced files read per run. */
export const MAX_COMPOSE_REFERENCED_FILES = 32;
/** Maximum bytes read from one referenced file (256 KiB). */
export const MAX_COMPOSE_REFERENCED_FILE_BYTES = 262_144;
/** Maximum total bytes read from referenced files per run (1 MiB). */
export const MAX_COMPOSE_REFERENCED_TOTAL_BYTES = 1_048_576;
/** Maximum `extends` inheritance depth per service. */
export const MAX_COMPOSE_EXTENDS_DEPTH = 8;
/** Maximum nesting depth of Kubernetes `kind: List` wrappers. */
export const MAX_KUBERNETES_LIST_NESTING_DEPTH = 4;
/** Maximum number of items expanded across `kind: List` wrappers per file. */
export const MAX_KUBERNETES_LIST_ITEMS = 1000;

const BINARY_SNIFF_BYTES = 8192;
const WINDOWS_DRIVE_REGEX = /^[A-Za-z]:\//;
const URL_SCHEME_REGEX = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;

function normalizeSlashes(value: string): string {
  return value.replace(/\\/g, '/');
}

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

function isInsideRoot(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  return (
    relative.length > 0 &&
    relative !== '..' &&
    !relative.startsWith('..' + path.sep) &&
    !path.isAbsolute(relative)
  );
}

function failure(
  reason: ReferenceReadFailureReason,
  label: string,
  truncated = false,
): ReferenceReadResult {
  return { ok: false, reason, label, truncated };
}

/**
 * Create a per-run bounded reference loader rooted at `rootAbs`. The root
 * realpath is resolved up front; every reference is validated lexically and
 * with realpath before any open/read. Successful reads are cached by real path
 * so repeated references do not consume additional file/byte budget.
 */
export function createComposeReferenceLoader(rootAbs: string): ServerConfigReferenceLoader {
  const rootResolved = path.resolve(rootAbs);
  let rootReal = rootResolved;
  try {
    rootReal = realpathSync(rootResolved);
  } catch {
    rootReal = rootResolved;
  }
  const cache = new Map<string, { content: string; sizeBytes: number }>();
  let filesRead = 0;
  let bytesRead = 0;

  return {
    read(fromRelativePath: string, spec: string): ReferenceReadResult {
      const label = spec.trim();
      if (
        label.length === 0 ||
        label.includes('\0') ||
        label.includes('$') ||
        label.startsWith('~') ||
        URL_SCHEME_REGEX.test(label)
      ) {
        return failure('unsupported_path', label);
      }
      const normalizedSpec = normalizeSlashes(label);
      if (normalizedSpec.startsWith('/') || WINDOWS_DRIVE_REGEX.test(normalizedSpec)) {
        return failure('absolute_path', label);
      }
      const normalizedFrom = normalizeSlashes(fromRelativePath);
      const fromDir = path.posix.dirname(normalizedFrom);
      const joined = fromDir === '.' ? normalizedSpec : path.posix.join(fromDir, normalizedSpec);
      const relativePath = path.posix.normalize(joined);
      if (
        relativePath.length === 0 ||
        relativePath === '..' ||
        relativePath.startsWith('../') ||
        path.posix.isAbsolute(relativePath)
      ) {
        return failure('outside_root', label);
      }
      if (relativePath === '.' || relativePath.endsWith('/')) {
        return failure('not_file', label);
      }
      const candidateAbs = path.resolve(rootResolved, ...relativePath.split('/'));
      if (candidateAbs === rootResolved || !isInsideRoot(rootResolved, candidateAbs)) {
        return failure('outside_root', label);
      }

      let realPath: string;
      try {
        realPath = realpathSync(candidateAbs);
      } catch (error) {
        const code = errorCode(error);
        if (code === 'ENOENT' || code === 'ENOTDIR') {
          return failure('missing', label);
        }
        return failure('unreadable', label);
      }
      if (!isInsideRoot(rootReal, realPath)) {
        return failure('outside_root', label);
      }

      let stats;
      try {
        stats = statSync(realPath);
      } catch {
        return failure('unreadable', label);
      }
      if (!stats.isFile()) {
        return failure('not_file', label);
      }

      const cached = cache.get(realPath);
      if (cached !== undefined) {
        return {
          ok: true,
          relativePath,
          content: cached.content,
          sizeBytes: cached.sizeBytes,
        };
      }

      if (stats.size > MAX_COMPOSE_REFERENCED_FILE_BYTES) {
        return failure('too_large', label, true);
      }
      if (filesRead >= MAX_COMPOSE_REFERENCED_FILES) {
        return failure('file_cap', label, true);
      }
      if (bytesRead + stats.size > MAX_COMPOSE_REFERENCED_TOTAL_BYTES) {
        return failure('byte_cap', label, true);
      }

      // Re-check the canonical path immediately before open to catch parent
      // directory symlink swaps; Node.js does not expose openat/dirfd-relative
      // open, so this plus O_NOFOLLOW and dev/ino confirmation below narrows
      // (but cannot fully eliminate) the remaining TOCTOU window.
      try {
        const rechecked = realpathSync(realPath);
        if (rechecked !== realPath || !isInsideRoot(rootReal, rechecked)) {
          return failure('outside_root', label);
        }
      } catch {
        return failure('unreadable', label);
      }

      let fd: number;
      try {
        fd = openSync(realPath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
      } catch {
        return failure('unreadable', label);
      }
      let buffer: Buffer;
      let bytesActuallyRead = 0;
      try {
        const opened = fstatSync(fd);
        if (!opened.isFile()) return failure('not_file', label);
        if (opened.dev !== stats.dev || opened.ino !== stats.ino) {
          return failure('unreadable', label);
        }
        if (opened.size > MAX_COMPOSE_REFERENCED_FILE_BYTES) {
          return failure('too_large', label, true);
        }
        if (bytesRead + opened.size > MAX_COMPOSE_REFERENCED_TOTAL_BYTES) {
          return failure('byte_cap', label, true);
        }
        buffer = Buffer.alloc(opened.size);
        while (bytesActuallyRead < opened.size) {
          const count = readSync(
            fd,
            buffer,
            bytesActuallyRead,
            opened.size - bytesActuallyRead,
            bytesActuallyRead,
          );
          if (count <= 0) break;
          bytesActuallyRead += count;
        }
      } catch {
        return failure('unreadable', label);
      } finally {
        try {
          closeSync(fd);
        } catch {
          // ignore close failures on a read-only descriptor
        }
      }
      const data = buffer.subarray(0, bytesActuallyRead);
      filesRead += 1;
      bytesRead += bytesActuallyRead;
      if (data.subarray(0, BINARY_SNIFF_BYTES).includes(0)) {
        return failure('binary', label);
      }
      const content = data.toString('utf8');
      cache.set(realPath, { content, sizeBytes: bytesActuallyRead });
      return {
        ok: true,
        relativePath,
        content,
        sizeBytes: bytesActuallyRead,
      };
    },
  };
}
