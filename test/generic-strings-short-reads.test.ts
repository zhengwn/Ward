import { mkdtempSync, promises as fsPromises, rmSync, writeFileSync } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, ToolRunResult } from '../src/core/types.js';

describe('generic-strings short reads', () => {
  let workDir = '';

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-short-read-'));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(workDir, { recursive: true, force: true });
  });

  function writeTarget(name: string, content: Buffer): string {
    const filePath = path.join(workDir, name);
    writeFileSync(filePath, content);
    return filePath;
  }

  /** Cap every FileHandle.read() to maxBytes, simulating short reads (FUSE/NFS). */
  function capHandleReads(maxBytes: number): void {
    const realOpen = fsPromises.open;
    vi.spyOn(fsPromises, 'open').mockImplementation((async (...args: unknown[]) => {
      const handle = await (realOpen as (...a: unknown[]) => Promise<FileHandle>)(...args);
      return {
        stat: () => handle.stat(),
        close: () => handle.close(),
        read: (buffer: Buffer, offset: number, length: number, position: number | null) =>
          handle.read(buffer, offset, Math.min(length, maxBytes), position),
      } as unknown as FileHandle;
    }) as unknown as typeof fsPromises.open);
  }

  function runExtract(filePath: string, args: JsonObject): Promise<ToolRunResult> {
    return runTool({ tool: 'generic_strings_extract', target: filePath, args });
  }

  it('keeps scanning across short ascii reads until the range end', async () => {
    const content = Buffer.concat([
      Buffer.from('ABCDEFGH'),
      Buffer.from([0x00]),
      Buffer.from('IJKLMNOP'),
    ]);
    const targetPath = writeTarget('short-ascii.bin', content);
    capHandleReads(3);

    const result = await runExtract(targetPath, {});
    expect(result.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      'ABCDEFGH',
      'IJKLMNOP',
    ]);
    expect(result.findings.map((finding) => (finding.data as { offset: number }).offset)).toEqual([
      0, 9,
    ]);
    expect(result.data).toMatchObject({
      scannedBytes: 17,
      returned: 2,
      truncated: false,
      encoding: 'ascii',
    });
  });

  it('keeps UTF-16LE pairs file-aligned across odd short reads', async () => {
    const content = Buffer.concat([
      Buffer.from('WIDE_ONE', 'utf16le'),
      Buffer.from([0x00, 0x00, 0x00, 0x00]),
      Buffer.from('WIDE_TWO', 'utf16le'),
      Buffer.from([0x00, 0x00]),
    ]);
    expect(content.length).toBe(38);
    const targetPath = writeTarget('short-utf16.bin', content);
    capHandleReads(3);

    const result = await runExtract(targetPath, { encoding: 'utf16le' });
    expect(result.findings.map((finding) => finding.data)).toEqual([
      { value: 'WIDE_ONE', offset: 0, length: 16, encoding: 'utf16le' },
      { value: 'WIDE_TWO', offset: 20, length: 16, encoding: 'utf16le' },
    ]);
    expect(result.data).toMatchObject({
      scannedBytes: 38,
      returned: 2,
      truncated: false,
      encoding: 'utf16le',
    });
  });

  it('counts an unpaired trailing byte in an odd-length utf16le range as scanned', async () => {
    const content = Buffer.concat([
      Buffer.from('ODD_ONE', 'utf16le'),
      Buffer.from([0x00, 0x00]),
      Buffer.from([0x7f]),
    ]);
    expect(content.length).toBe(17);
    const targetPath = writeTarget('odd-utf16.bin', content);
    capHandleReads(3);

    const result = await runExtract(targetPath, { encoding: 'utf16le' });
    expect(result.findings.map((finding) => finding.data)).toEqual([
      { value: 'ODD_ONE', offset: 0, length: 14, encoding: 'utf16le' },
    ]);
    expect(result.data).toMatchObject({
      scannedBytes: 17,
      returned: 1,
      truncated: false,
      encoding: 'utf16le',
    });
  });
});
