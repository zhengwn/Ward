import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  readTextFileCapped,
  walkLimitations,
  walkTextFiles,
  defaultTextLikeFile,
} from '../src/adapters/shared/directory.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-directory-test-'));
  tempDirs.push(dir);
  return dir;
}

function writeTree(root: string, files: Record<string, string | Buffer>): void {
  for (const [relativePath, content] of Object.entries(files)) {
    const absolutePath = path.join(root, relativePath);
    mkdirSync(path.dirname(absolutePath), { recursive: true });
    writeFileSync(absolutePath, content);
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

describe('walkTextFiles', () => {
  it('returns deterministically sorted text files with consistent counts', async () => {
    const root = makeTempDir();
    writeTree(root, {
      'b.js': 'console.log("b");',
      'a.js': 'console.log("a");',
      'nested/c.ts': 'export const c = 1;',
      'sub/d.json': '{"d":true}',
    });

    const result = await walkTextFiles(root);

    expect(result.files.map((file) => file.relativePath)).toEqual([
      'a.js',
      'b.js',
      'nested/c.ts',
      'sub/d.json',
    ]);
    expect(result.files[0]?.absolutePath).toBe(path.join(root, 'a.js'));
    expect(result.files[0]?.content).toBe('console.log("a");');
    expect(result.files[0]?.sizeBytes).toBe(Buffer.byteLength('console.log("a");'));
    expect(result.filesScanned).toBe(4);
    expect(result.filesSkipped).toBe(0);
    expect(result.filesDiscovered).toBe(4);
    expect(result.bytesRead).toBe(
      Buffer.byteLength('console.log("a");') +
        Buffer.byteLength('console.log("b");') +
        Buffer.byteLength('export const c = 1;') +
        Buffer.byteLength('{"d":true}'),
    );
    expect(result.truncated).toBe(false);
    expect(result.truncationReasons).toEqual([]);
    expect(walkLimitations(result)).toEqual([]);
  });

  it('does not descend into skipDirs', async () => {
    const root = makeTempDir();
    writeTree(root, {
      'src/app.js': 'export const ok = true;',
      'node_modules/pkg/index.js': 'module.exports = 1;',
      '.git/config': '[core]',
      '.cache/cached.js': 'cached',
      '.turbo/turbo.js': 'turbo',
      '.parcel-cache/x.js': 'parcel',
      '__pycache__/x.js': 'py',
      '.venv/lib.js': 'venv',
      '.hg/store.js': 'hg',
      '.svn/entries.js': 'svn',
    });

    const result = await walkTextFiles(root);

    expect(result.files.map((file) => file.relativePath)).toEqual(['src/app.js']);
    expect(result.filesScanned).toBe(1);
    expect(result.filesSkipped).toBe(0);
    expect(result.skippedOther).toBe(0);
    expect(result.truncated).toBe(false);
    expect(walkLimitations(result)).toEqual([]);
  });

  it('finds hidden .env files but skips non-text-like files', async () => {
    const root = makeTempDir();
    writeTree(root, {
      '.env': 'API_KEY=value',
      '.env.production': 'API_KEY=value',
      '.env.example': 'API_KEY=value',
      'package.json': '{}',
      'image.png': 'not image bytes',
      'archive.zip': 'zip',
      notes: 'no extension',
    });

    const result = await walkTextFiles(root);

    expect(result.files.map((file) => file.relativePath)).toEqual([
      '.env',
      '.env.example',
      '.env.production',
      'package.json',
    ]);
    expect(result.skippedOther).toBe(3);
    expect(result.filesSkipped).toBe(3);
    expect(result.filesDiscovered).toBe(7);
    expect(result.truncated).toBe(false);
    const limitations = walkLimitations(result);
    expect(limitations.length).toBe(1);
    expect(limitations[0]).toContain('3 other');
  });

  it('skips binary files (NUL byte) without failing', async () => {
    const root = makeTempDir();
    writeTree(root, {
      'bin.js': Buffer.from([0x61, 0x62, 0x00, 0x63]),
      'clean.js': 'const ok = 1;',
      'late-nul.txt': Buffer.concat([Buffer.alloc(9000, 0x61), Buffer.from([0x00])]),
    });

    const result = await walkTextFiles(root);

    expect(result.files.map((file) => file.relativePath)).toEqual(['clean.js', 'late-nul.txt']);
    expect(result.skippedBinary).toBe(1);
    expect(result.filesSkipped).toBe(1);
    expect(result.truncated).toBe(false);
    // NUL after the first 8192 bytes is not considered binary.
    expect(result.truncationReasons).toEqual([]);
    const limitations = walkLimitations(result);
    expect(limitations.some((line) => line.includes('binary'))).toBe(true);
  });

  it('never follows symlinked files or directories outside the root', async () => {
    const root = makeTempDir();
    const outside = makeTempDir();
    writeTree(outside, { 'secret.js': 'const secret = "outside";' });
    writeTree(root, { 'ok.js': 'const ok = 1;' });
    symlinkSync(path.join(outside, 'secret.js'), path.join(root, 'linked-file.js'));
    symlinkSync(outside, path.join(root, 'linked-dir'));

    const result = await walkTextFiles(root);

    expect(result.files.map((file) => file.relativePath)).toEqual(['ok.js']);
    expect(result.skippedSymlink).toBe(2);
    expect(result.filesSkipped).toBe(2);
    expect(result.filesDiscovered).toBe(3);
    expect(result.files.some((file) => file.content.includes('outside'))).toBe(false);
    expect(result.truncated).toBe(false);
    const limitations = walkLimitations(result);
    expect(limitations.some((line) => line.includes('2 symbolic link'))).toBe(true);
  });

  it('applies the maxFiles cap deterministically and marks truncation', async () => {
    const root = makeTempDir();
    writeTree(root, { 'a.js': 'a', 'b.js': 'b', 'c.js': 'c' });

    const result = await walkTextFiles(root, { maxFiles: 2 });

    expect(result.files.map((file) => file.relativePath)).toEqual(['a.js', 'b.js']);
    expect(result.truncated).toBe(true);
    expect(result.filesScanned).toBe(2);
    expect(result.truncationReasons).toHaveLength(1);
    expect(result.truncationReasons[0]).toContain('maxFiles');
    expect(walkLimitations(result)).toEqual(result.truncationReasons);
  });

  it('does not mark truncation when the file count equals maxFiles', async () => {
    const root = makeTempDir();
    writeTree(root, { 'a.js': 'a', 'b.js': 'b' });

    const result = await walkTextFiles(root, { maxFiles: 2 });

    expect(result.files).toHaveLength(2);
    expect(result.truncated).toBe(false);
    expect(result.truncationReasons).toEqual([]);
  });

  it('skips oversized files without reading them and marks truncation', async () => {
    const root = makeTempDir();
    writeTree(root, { 'small.js': 'x'.repeat(10), 'big.js': 'y'.repeat(100) });

    const result = await walkTextFiles(root, { maxFileSizeBytes: 50 });

    expect(result.files.map((file) => file.relativePath)).toEqual(['small.js']);
    expect(result.skippedLarge).toBe(1);
    expect(result.filesSkipped).toBe(1);
    expect(result.filesDiscovered).toBe(2);
    expect(result.bytesRead).toBe(10);
    expect(result.truncated).toBe(true);
    expect(result.truncationReasons).toEqual([
      'Skipped 1 file(s) larger than maxFileSizeBytes=50.',
    ]);
    expect(walkLimitations(result)).toContain('Skipped 1 file(s) larger than maxFileSizeBytes=50.');
  });

  it('stops when maxTotalBytes would be exceeded and marks truncation', async () => {
    const root = makeTempDir();
    writeTree(root, { 'a.js': 'a'.repeat(30), 'b.js': 'b'.repeat(30), 'c.js': 'c'.repeat(30) });

    const result = await walkTextFiles(root, { maxTotalBytes: 40 });

    expect(result.files.map((file) => file.relativePath)).toEqual(['a.js']);
    expect(result.bytesRead).toBe(30);
    expect(result.truncated).toBe(true);
    expect(result.truncationReasons[0]).toContain('maxTotalBytes=40');
    expect(walkLimitations(result)).toEqual(result.truncationReasons);
  });

  it('supports custom extensions and skipDirs', async () => {
    const root = makeTempDir();
    writeTree(root, {
      'src/app.custom': 'custom',
      'src/app.js': 'js',
      'vendor/lib.custom': 'vendor',
    });

    const result = await walkTextFiles(root, {
      extensions: ['custom'],
      skipDirs: ['vendor'],
    });

    expect(result.files.map((file) => file.relativePath)).toEqual(['src/app.custom']);
    expect(result.files[0]?.content).toBe('custom');
    expect(result.skippedOther).toBe(1);
  });

  it('uses a custom isCandidateFile predicate instead of the text-like allow-list', async () => {
    const root = makeTempDir();
    writeTree(root, {
      'nginx.conf': 'server {}',
      sshd_config: 'PermitRootLogin no',
      Dockerfile: 'FROM nginx',
      'sub/site.conf': 'server {}',
      'notes.js': 'console.log(1);',
      'README.txt': 'readme',
      'node_modules/pkg/nginx.conf': 'ignored',
      '.git/config': 'ignored',
    });
    const allowed = new Set(['Dockerfile', 'nginx.conf', 'sshd_config', 'sub/site.conf']);
    const seen: string[] = [];
    const result = await walkTextFiles(root, {
      isCandidateFile: (relativePath) => {
        seen.push(relativePath);
        return allowed.has(relativePath);
      },
    });

    expect(result.files.map((file) => file.relativePath)).toEqual([
      'Dockerfile',
      'nginx.conf',
      'sshd_config',
      'sub/site.conf',
    ]);
    expect(result.filesScanned).toBe(4);
    expect(result.skippedOther).toBe(2);
    expect(result.filesSkipped).toBe(2);
    expect(result.skippedBinary).toBe(0);
    expect(result.skippedLarge).toBe(0);
    expect(result.truncated).toBe(false);
    expect(seen).toContain('notes.js');
    expect(seen).toContain('README.txt');
    expect(seen).not.toContain('node_modules/pkg/nginx.conf');
    expect(seen).not.toContain('.git/config');
  });

  it('keeps skipDirs, symlink and cap guardrails with a custom isCandidateFile', async () => {
    const root = makeTempDir();
    writeTree(root, {
      'a.conf': 'a',
      'b.conf': 'b',
      'vendor/c.conf': 'vendor',
      'real/target.conf': 'real',
    });
    symlinkSync(path.join(root, 'real', 'target.conf'), path.join(root, 'link.conf'));

    const result = await walkTextFiles(root, {
      isCandidateFile: (relativePath) => relativePath.endsWith('.conf'),
      maxFiles: 2,
    });

    expect(result.files.map((file) => file.relativePath)).toEqual(['a.conf', 'b.conf']);
    expect(result.skippedSymlink).toBe(1);
    expect(result.skippedOther).toBe(0);
    expect(result.filesSkipped).toBe(1);
    expect(result.truncated).toBe(true);
    expect(result.truncationReasons).toEqual([
      'Stopped scanning after 2 file(s) (maxFiles limit); remaining files were not scanned.',
    ]);
    expect(walkLimitations(result)).toEqual([
      'Skipped 1 symbolic link(s); symbolic links are not followed.',
      'Stopped scanning after 2 file(s) (maxFiles limit); remaining files were not scanned.',
    ]);
  });

  it('reports unreadable files and subdirectories as one limitation without marking truncation', async () => {
    if (typeof process.getuid === 'function' && process.getuid() === 0) return;
    const root = makeTempDir();
    writeTree(root, {
      'ok.js': 'const ok = 1;',
      'locked.js': 'const locked = 1;',
      'locked-dir/x.js': 'export const x = 1;',
    });
    const lockedFile = path.join(root, 'locked.js');
    const lockedDir = path.join(root, 'locked-dir');
    chmodSync(lockedFile, 0o000);
    chmodSync(lockedDir, 0o000);
    try {
      const result = await walkTextFiles(root);

      expect(result.files.map((file) => file.relativePath)).toEqual(['ok.js']);
      expect(result.filesSkipped).toBe(2);
      expect(result.skippedUnreadable).toBe(2);
      expect(result.skippedOther).toBe(0);
      expect(result.truncated).toBe(false);
      const limitations = walkLimitations(result);
      expect(limitations).toEqual(['Skipped 2 unreadable file(s) or director(ies).']);
    } finally {
      chmodSync(lockedDir, 0o755);
      chmodSync(lockedFile, 0o644);
    }
  });

  it('throws on an unreadable root directory', async () => {
    const root = path.join(tmpdir(), 'ward-missing-root-' + process.pid + '-' + Date.now());
    await expect(walkTextFiles(root)).rejects.toThrow('Unable to read directory');
  });
});

describe('readTextFileCapped', () => {
  it('reads a small file completely', async () => {
    const root = makeTempDir();
    const file = path.join(root, 'small.js');
    writeFileSync(file, 'hello');

    const result = await readTextFileCapped(file, 10);

    expect(result).toEqual({
      content: 'hello',
      sizeBytes: 5,
      truncated: false,
      binary: false,
    });
  });

  it('reads at most maxBytes and sets truncated for oversized files', async () => {
    const root = makeTempDir();
    const file = path.join(root, 'big.js');
    writeFileSync(file, '0123456789');

    const result = await readTextFileCapped(file, 4);

    expect(result.content).toBe('0123');
    expect(result.sizeBytes).toBe(10);
    expect(result.truncated).toBe(true);
    expect(result.binary).toBe(false);
  });

  it('detects binary content in the first 8192 bytes', async () => {
    const root = makeTempDir();
    const file = path.join(root, 'bin.js');
    writeFileSync(file, Buffer.from([0x41, 0x00, 0x42]));

    const result = await readTextFileCapped(file, 10);

    expect(result.binary).toBe(true);
    expect(result.content).toBe('');
    expect(result.sizeBytes).toBe(3);
    expect(result.truncated).toBe(false);
  });
});

describe('defaultTextLikeFile', () => {
  it('accepts text-like extensions and .env names', () => {
    for (const candidate of [
      '.env',
      '.env.production',
      '.env.example',
      'config/.env.local',
      'package.json',
      'app.js',
      'APP.JS',
      'src/App.TSX',
      'bundle.js.map',
      'index.html',
      'styles.css',
      'Component.vue',
      'Component.svelte',
      'notes.txt',
    ]) {
      expect(defaultTextLikeFile(candidate), candidate).toBe(true);
    }
  });

  it('rejects non-text-like files', () => {
    for (const candidate of [
      'image.png',
      'archive.zip',
      'app.wasm',
      'binary',
      '.gitignore',
      'env',
      'env.txt.bak',
    ]) {
      expect(defaultTextLikeFile(candidate), candidate).toBe(false);
    }
  });
});
