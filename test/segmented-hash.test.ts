import { createHash } from 'node:crypto';
import {
  createReadStream,
  mkdtempSync,
  renameSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { genericStringsAdapter } from '../src/adapters/index.js';
import { serializeResult } from '../src/core/evidence.js';
import { createRegistry } from '../src/core/registry.js';
import { createToolRunner, runTool } from '../src/core/runner.js';
import { createWardMcpServer } from '../src/mcp/server.js';

// Hashing streams the whole file. The adapters read their ranges through FileHandle.read.
vi.mock('node:fs', async (importOriginal) => {
  const fs = await importOriginal<typeof import('node:fs')>();
  return { ...fs, createReadStream: vi.fn(fs.createReadStream) };
});

const fs = await vi.importActual<typeof import('node:fs')>('node:fs');
const sample = 'AAAABBBBCCCC';
const changed = 'AAAADDDDCCCC';
const digest = (text: string) => createHash('sha256').update(text).digest('hex');

function range(target: string, offset: number, tool = 'generic_strings_extract') {
  return { target, tool, args: { offset, limit: 4 } };
}

describe('whole-file digest for segmented reads', () => {
  let dir: string;
  let file: string;

  beforeEach(() => {
    vi.mocked(createReadStream).mockClear();
    dir = mkdtempSync(path.join(tmpdir(), 'ward-segments-'));
    file = path.join(dir, 'sample.txt');
    writeFileSync(file, sample);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
  });

  it.each(['generic_strings_extract', 'generic_secret_scan'])(
    '%s hashes once across ranges and hashes again at offset zero',
    async (tool) => {
      const run = createToolRunner();
      for (const offset of [0, 4, 8]) {
        const result = await run(range(file, offset, tool));
        expect(result.meta.target).toMatchObject({
          sizeBytes: sample.length,
          sha256: digest(sample),
        });
        expect(result.data).toMatchObject({ scannedBytes: 4 });
        if (tool === 'generic_strings_extract') {
          expect(result.findings[0]?.data).toMatchObject({
            offset,
            value: sample.slice(offset, offset + 4),
          });
          expect(result.findings[0]?.meta.target).toEqual(result.meta.target);
        }
      }
      expect(createReadStream).toHaveBeenCalledTimes(1);
      await run(range(file, 0, tool));
      expect(createReadStream).toHaveBeenCalledTimes(2);
    },
  );

  it('isolates runners and retains only the last file', async () => {
    const run = createToolRunner();
    const other = path.join(dir, 'other.txt');
    writeFileSync(other, changed);
    await run(range(file, 0));
    await createToolRunner()(range(file, 4));
    expect(createReadStream).toHaveBeenCalledTimes(2);
    expect((await run(range(other, 4))).meta.target.sha256).toBe(digest(changed));
    expect((await run(range(file, 8))).meta.target.sha256).toBe(digest(sample));
    expect(createReadStream).toHaveBeenCalledTimes(4);
  });

  it('keeps the default runner and a new runner independent in both directions', async () => {
    const isolated = createToolRunner();
    const other = path.join(dir, 'other.txt');
    writeFileSync(other, changed);

    await runTool(range(file, 0));
    await isolated(range(file, 4));
    expect(createReadStream).toHaveBeenCalledTimes(2);

    await isolated(range(other, 0));
    expect((await runTool(range(file, 8))).meta.target.sha256).toBe(digest(sample));
    expect((await isolated(range(other, 4))).meta.target.sha256).toBe(digest(changed));
    expect(createReadStream).toHaveBeenCalledTimes(3);
  });

  it('preserves canonical output and never caches findings or arguments', async () => {
    const run = createToolRunner();
    const options = { now: () => '2026-01-01T00:00:00.000Z' };
    await run(range(file, 0), options);
    const request = { ...range(file, 4), args: { offset: 4, limit: 8, pattern: 'CCCC' } };
    const reused = await run(request, options);
    expect(createReadStream).toHaveBeenCalledTimes(1);
    const fresh = await createToolRunner()(request, options);
    expect(createReadStream).toHaveBeenCalledTimes(2);
    expect(reused.findings[0]?.data).toMatchObject({ value: 'BBBBCCCC', offset: 4 });
    reused.meta.durationMs = fresh.meta.durationMs;
    expect(serializeResult(reused)).toBe(serializeResult(fresh));
  });

  it('discards the digest after a failed range read', async () => {
    const run = createToolRunner();
    await run(range(file, 0));
    const bad = { ...range(file, 4), args: { offset: 4, pattern: '[' } };
    await expect(run(bad)).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });
    expect(createReadStream).toHaveBeenCalledTimes(1);
    await run(range(file, 4));
    expect(createReadStream).toHaveBeenCalledTimes(2);
  });

  it.each([0, 4])('discards the digest on RESULT_INVALID at offset %i', async (offset) => {
    const run = createToolRunner();
    if (offset > 0) await run(range(file, 0));
    // An empty version reaches the result validator after a successful range read.
    await expect(run(range(file, offset), { version: '' })).rejects.toMatchObject({
      code: 'RESULT_INVALID',
      details: { issues: [expect.stringContaining('meta.wardVersion')] },
    });
    expect(createReadStream).toHaveBeenCalledTimes(1);
    expect((await run(range(file, 8))).meta.target.sha256).toBe(digest(sample));
    expect(createReadStream).toHaveBeenCalledTimes(2);
  });

  it.each(['rewrite', 'replace'])(
    'rehashes after a same-size %s with restored mtime',
    async (mode) => {
      const run = createToolRunner();
      const time = new Date('2020-01-01T00:00:00Z');
      utimesSync(file, time, time);
      await run(range(file, 0));
      // Keep the original mtime and simulate distinct ctime ticks even on a coarse test FS.
      const original = fs.statSync(file, { bigint: true });
      const destination = mode === 'replace' ? path.join(dir, 'new.txt') : file;
      writeFileSync(destination, changed);
      utimesSync(destination, time, time);
      if (mode === 'replace') renameSync(destination, file);
      if (mode === 'rewrite') {
        const current = fs.statSync(file, { bigint: true });
        current.ctimeNs = original.ctimeNs + 1n;
        vi.spyOn(fs.promises, 'stat').mockResolvedValue(current);
      }

      const result = await run(range(file, 4));
      expect(result.meta.target.sha256).toBe(digest(changed));
      expect(result.findings[0]?.data).toMatchObject({ value: 'DDDD' });
      expect(createReadStream).toHaveBeenCalledTimes(2);
    },
  );

  it('rehashes when the inode is zero even with subsecond timestamps', async () => {
    const run = createToolRunner();
    const stats = fs.statSync(file, { bigint: true });
    stats.ino = 0n;
    stats.mtimeNs = 1_600_000_000_000_000_001n;
    vi.spyOn(fs.promises, 'stat').mockResolvedValue(stats);

    await run(range(file, 0));
    writeFileSync(file, changed);
    expect((await run(range(file, 4))).meta.target.sha256).toBe(digest(changed));
    expect(createReadStream).toHaveBeenCalledTimes(2);
  });

  it('does not reuse an ambiguous version or opt an adapter in based on offset alone', async () => {
    const run = createToolRunner();
    const registry = createRegistry({
      adapters: [{ ...genericStringsAdapter, supportsFileRanges: false }],
    });
    await run(range(file, 0), { registry });
    await run(range(file, 4), { registry });
    expect(createReadStream).toHaveBeenCalledTimes(2);
    const coarse = fs.statSync(file, { bigint: true });
    coarse.mtimeNs = coarse.ctimeNs = 1_600_000_000_000_000_000n;
    vi.spyOn(fs.promises, 'stat').mockResolvedValue(coarse);
    await run(range(file, 0));
    await run(range(file, 4));
    expect(createReadStream).toHaveBeenCalledTimes(4);
  });

  it('keeps digest reuse local to one MCP server and returns the full digest on every page', async () => {
    for (const offsets of [[0, 4], [8]]) {
      const server = createWardMcpServer();
      const client = new Client({ name: 'ward-segments', version: '1' });
      const [a, b] = InMemoryTransport.createLinkedPair();
      try {
        await Promise.all([client.connect(a), server.connect(b)]);
        for (const offset of offsets) {
          const result = await client.callTool({
            name: 'generic_strings_extract',
            arguments: { target: file, offset, limit: 4 },
          });
          expect(result.structuredContent).toMatchObject({
            meta: { target: { sha256: digest(sample) } },
            data: { scannedBytes: 4 },
          });
        }
      } finally {
        await client.close();
        await server.close();
      }
    }
    expect(createReadStream).toHaveBeenCalledTimes(2);
  });

  it('rejects a change as the hash stream ends before starting the adapter', async () => {
    const run = createToolRunner();
    const now = vi.fn(() => new Date().toISOString());
    vi.mocked(createReadStream).mockImplementationOnce(() =>
      fs.createReadStream(file).once('end', () => writeFileSync(file, changed + 'EEEE')),
    );
    await expect(run(range(file, 0), { now })).rejects.toMatchObject({ code: 'TARGET_REJECTED' });
    expect(now).not.toHaveBeenCalled();
  });

  it('rejects a file changed between a cache hit and the adapter read', async () => {
    const run = createToolRunner();
    await run(range(file, 0));
    const pending = run(range(file, 4), {
      now: () => {
        writeFileSync(file, changed + 'EEEE');
        return new Date().toISOString();
      },
    });
    await expect(pending).rejects.toMatchObject({ code: 'TARGET_REJECTED' });
    expect(createReadStream).toHaveBeenCalledTimes(1);
    expect((await run(range(file, 4))).meta.target.sha256).toBe(digest(changed + 'EEEE'));
    expect(createReadStream).toHaveBeenCalledTimes(2);
  });

  it('rejects missing targets and failed hash reads, then retries from disk', async () => {
    const run = createToolRunner();
    await run(range(file, 0));
    rmSync(file);
    await expect(run(range(file, 4))).rejects.toMatchObject({ code: 'TARGET_NOT_FOUND' });
    writeFileSync(file, changed);
    vi.mocked(createReadStream).mockImplementationOnce(() =>
      fs.createReadStream(path.join(dir, 'absent')),
    );
    await expect(run(range(file, 4))).rejects.toMatchObject({ code: 'TARGET_REJECTED' });
    expect((await run(range(file, 4))).meta.target.sha256).toBe(digest(changed));
    expect(createReadStream).toHaveBeenCalledTimes(3);
  });
});
