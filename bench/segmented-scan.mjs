// Run after npm run build. All timings are local to this process.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { mkdtemp, open, rm } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import process from 'node:process';
import { createToolRunner, runTool } from '../dist/index.js';

const MiB = 1024 * 1024;
const repeats = Number(process.argv[2] ?? 3);
assert(
  Number.isSafeInteger(repeats) && repeats > 0 && repeats % 2 === 1,
  'Expected a positive odd repeat count',
);
const block = Buffer.alloc(
  MiB,
  '2026-12-01 00:00:00 INFO read 0042 rows elapsed 33 ms sample completed\n',
);

async function writeFixture(target, sizeMiB) {
  const expected = createHash('sha256');
  const file = await open(target, 'wx');
  try {
    for (let i = 0; i < sizeMiB; i++) {
      await file.writeFile(block);
      expected.update(block);
    }
  } finally {
    await file.close();
  }
  return expected.digest('hex');
}

// Only the runner's whole-file fingerprint uses createReadStream here.
// Instrument that stream in the benchmark process, leaving its data flow intact.
const createReadStream = fs.createReadStream;
const streams = [];
fs.createReadStream = function (...args) {
  const start = performance.now();
  const stream = createReadStream(...args);
  stream.once('end', () => {
    streams.push({ ms: performance.now() - start, bytes: stream.bytesRead });
  });
  return stream;
};
syncBuiltinESMExports();

async function scan(target, size, range, expected, mode) {
  streams.length = 0;
  let totalMs = 0;
  for (let offset = 0; offset < size; offset += range) {
    const request = { tool: 'generic_secret_scan', target, args: { offset, maxBytes: range } };
    // A fresh runner per segment isolates the cost of repeated hashing in this build.
    const run = mode === 'fresh' ? createToolRunner() : runTool;
    const start = performance.now();
    const result = await run(request);
    totalMs += performance.now() - start;
    assert.equal(result.meta.target.sizeBytes, size);
    assert.equal(result.meta.target.sha256, expected);
    assert.equal(result.data.offset, offset);
    assert.equal(result.data.scannedBytes, Math.min(range, size - offset));
    assert.equal(result.data.truncated, offset + range < size);
    assert.equal(result.findings.length, 0);
  }
  assert.equal(
    streams.length,
    mode === 'fresh' ? Math.ceil(size / range) : 1,
    'Unexpected whole-file pass count. Check filesystem identity and timestamp precision.',
  );
  for (const stream of streams) assert.equal(stream.bytes, size);
  const hashMs = streams.reduce((sum, stream) => sum + stream.ms, 0);
  return {
    totalMs,
    hashMs,
    repeatHashMs: hashMs - streams[0].ms,
    hashMiB: streams.reduce((sum, stream) => sum + stream.bytes, 0) / MiB,
    passes: streams.length,
  };
}

const directory = await mkdtemp(join(tmpdir(), 'ward-bench-'));
try {
  process.stdout.write(
    JSON.stringify({
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      repeats,
    }) + '\n',
  );
  const warm = join(directory, 'warm.log');
  await scan(warm, 4 * MiB, 2 * MiB, await writeFixture(warm, 4), 'reuse');
  for (const [sizeMiB, ranges] of [
    [64, [64, 16, 4]],
    [256, [64, 16]],
  ]) {
    const target = join(directory, sizeMiB + '.log');
    const expected = await writeFixture(target, sizeMiB);
    for (const rangeMiB of ranges) {
      const results = { fresh: [], reuse: [] };
      for (let i = 0; i < repeats; i++) {
        for (const mode of i % 2 ? ['reuse', 'fresh'] : ['fresh', 'reuse']) {
          results[mode].push(await scan(target, sizeMiB * MiB, rangeMiB * MiB, expected, mode));
        }
      }
      for (const [mode, samples] of Object.entries(results)) {
        samples.sort((a, b) => a.totalMs - b.totalMs);
        const median = samples[Math.floor(samples.length / 2)];
        process.stdout.write(
          JSON.stringify({
            sizeMiB,
            rangeMiB,
            mode,
            ...median,
            minMs: samples[0].totalMs,
            maxMs: samples.at(-1).totalMs,
          }) + '\n',
        );
      }
    }
  }
} finally {
  fs.createReadStream = createReadStream;
  syncBuiltinESMExports();
  await rm(directory, { recursive: true, force: true });
}
