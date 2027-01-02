import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { genericStringsAdapter } from '../src/adapters/generic-strings/index.js';
import { WardError } from '../src/core/errors.js';
import { deserializeResult, serializeResult, validateToolRunResult } from '../src/core/evidence.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, RunOptions, ToolRunResult } from '../src/core/types.js';

async function expectWardError(promise: Promise<unknown>): Promise<WardError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(WardError);
    return error as WardError;
  }
  throw new Error('Expected runTool to reject with WardError');
}

const toolLimitations = genericStringsAdapter.tools[0]!.limitations;

function truncationOffset(result: ToolRunResult): number {
  const line = result.limitations.find((candidate) => candidate.includes('maxResults='));
  if (line === undefined) throw new Error('Expected a truncation limitation');
  const match = /after byte offset 0x([0-9a-f]+)\./.exec(line);
  if (match === null) throw new Error(`Unexpected truncation limitation: ${line}`);
  return parseInt(match[1]!, 16);
}

describe('generic-strings adapter', () => {
  let workDir: string;

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-strings-'));
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  function writeTarget(name: string, content: Buffer | string): string {
    const filePath = path.join(workDir, name);
    writeFileSync(filePath, content);
    return filePath;
  }

  function runExtract(
    filePath: string,
    args?: JsonObject,
    options?: RunOptions,
  ): Promise<ToolRunResult> {
    return runTool(
      { tool: 'generic_strings_extract', target: filePath, ...(args ? { args } : {}) },
      options,
    );
  }

  it('extracts printable ASCII strings with exact offsets and evidence', async () => {
    const content = Buffer.concat([
      Buffer.from([0x00, 0x01]),
      Buffer.from('hello'),
      Buffer.from([0x09]),
      Buffer.from('world!'),
      Buffer.from([0x7f]),
      Buffer.from('ab'),
    ]);
    expect(content.length).toBe(17);
    const targetPath = writeTarget('sample.bin', content);
    const result = await runExtract(targetPath);

    expect(result.meta.target).toEqual({
      path: targetPath,
      kind: 'generic-file',
      adapter: 'generic-strings',
      sizeBytes: 17,
      sha256: createHash('sha256').update(content).digest('hex'),
    });
    expect(result.meta.tool).toBe('generic_strings_extract');
    expect(result.meta.adapter).toBe('generic-strings');
    expect(result.meta.wardVersion).toBe('0.1.0');
    expect(result.meta.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(result.meta.durationMs).toBeGreaterThanOrEqual(0);

    expect(result.data).toEqual({
      scannedBytes: 17,
      returned: 2,
      truncated: false,
      encoding: 'ascii',
      minLength: 4,
    });
    expect(result.summary).toBe('2 string(s) extracted from 17 scanned byte(s) (encoding: ascii).');
    expect(result.limitations).toEqual(toolLimitations);

    expect(result.findings).toHaveLength(2);
    const first = result.findings[0]!;
    expect(first.id).toBe('generic_strings_extract:1');
    expect(first.kind).toBe('string.match');
    expect(first.title).toBe('String "hello" at offset 0x2');
    expect(first.data).toEqual({ value: 'hello', offset: 2, length: 5, encoding: 'ascii' });
    expect(first.evidence).toEqual([
      {
        kind: 'string',
        source: targetPath,
        offset: 2,
        length: 5,
        snippet: 'hello',
        note: 'Printable ascii string at byte offset 0x2 (length 5 bytes).',
      },
    ]);
    expect(first.limitations).toEqual(toolLimitations);
    expect(first.meta).toEqual({
      target: result.meta.target,
      tool: 'generic_strings_extract',
      adapter: 'generic-strings',
      timestamp: result.meta.timestamp,
    });

    const second = result.findings[1]!;
    expect(second.id).toBe('generic_strings_extract:2');
    expect(second.title).toBe('String "world!" at offset 0x8');
    expect(second.data).toEqual({ value: 'world!', offset: 8, length: 6, encoding: 'ascii' });
    expect(second.evidence[0]).toEqual({
      kind: 'string',
      source: targetPath,
      offset: 8,
      length: 6,
      snippet: 'world!',
      note: 'Printable ascii string at byte offset 0x8 (length 6 bytes).',
    });

    const serialized = serializeResult(result);
    expect(deserializeResult(serialized)).toEqual(result);
  });

  it('treats printable space as printable and control bytes as separators', async () => {
    const content = Buffer.concat([
      Buffer.from('aaa bbb'),
      Buffer.from([0x0a]),
      Buffer.from('ccc'),
      Buffer.from([0x0d]),
      Buffer.from('ddd'),
      Buffer.from([0x09]),
      Buffer.from('eee'),
      Buffer.from([0x7f]),
      Buffer.from('fff'),
    ]);
    const targetPath = writeTarget('controls.bin', content);
    const result = await runExtract(targetPath, { minLength: 3 });
    expect(result.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      'aaa bbb',
      'ccc',
      'ddd',
      'eee',
      'fff',
    ]);
    expect(result.findings.map((finding) => (finding.data as { offset: number }).offset)).toEqual([
      0, 8, 12, 16, 20,
    ]);
  });

  it('honours minLength', async () => {
    const targetPath = writeTarget(
      'lengths.bin',
      Buffer.concat([Buffer.from('abc'), Buffer.from([0x00]), Buffer.from('defgh')]),
    );

    const defaultRun = await runExtract(targetPath);
    expect(defaultRun.findings.map((finding) => (finding.data as { value: string }).value)).toEqual(
      ['defgh'],
    );

    const len3 = await runExtract(targetPath, { minLength: 3 });
    expect(len3.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      'abc',
      'defgh',
    ]);
    expect(len3.data?.['minLength']).toBe(3);

    const len6 = await runExtract(targetPath, { minLength: 6 });
    expect(len6.findings).toEqual([]);
    expect(len6.data?.['returned']).toBe(0);
  });

  it('extracts UTF-16LE ASCII strings aligned to even offsets', async () => {
    const content = Buffer.concat([
      Buffer.from([0x00, 0x00]),
      Buffer.from('flag', 'utf16le'),
      Buffer.from([0x00, 0x00]),
      Buffer.from('hello', 'utf16le'),
      Buffer.from([0x41, 0x01]),
    ]);
    // 2 + 8 + 2 + 10 + 2 = 24 bytes
    expect(content.length).toBe(24);
    const targetPath = writeTarget('wide.bin', content);

    const result = await runExtract(targetPath, { encoding: 'utf16le' });
    expect(result.data).toEqual({
      scannedBytes: 24,
      returned: 2,
      truncated: false,
      encoding: 'utf16le',
      minLength: 4,
    });
    expect(result.summary).toBe(
      '2 string(s) extracted from 24 scanned byte(s) (encoding: utf16le).',
    );

    expect(result.findings).toHaveLength(2);
    const first = result.findings[0]!;
    expect(first.title).toBe('String "flag" at offset 0x2');
    expect(first.data).toEqual({ value: 'flag', offset: 2, length: 8, encoding: 'utf16le' });
    expect(first.evidence[0]).toEqual({
      kind: 'string',
      source: targetPath,
      offset: 2,
      length: 8,
      snippet: 'flag',
      note: 'Printable utf16le string at byte offset 0x2 (length 8 bytes).',
    });

    const second = result.findings[1]!;
    expect(second.data).toEqual({ value: 'hello', offset: 12, length: 10, encoding: 'utf16le' });
    expect(second.evidence[0]?.offset).toBe(12);
    expect(second.evidence[0]?.length).toBe(10);

    const unitsMin2 = await runExtract(targetPath, { encoding: 'utf16le', minLength: 5 });
    expect(unitsMin2.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      'hello',
    ]);
    expect(unitsMin2.findings.every((finding) => finding.limitations.length > 0)).toBe(true);
  });

  it('filters candidate strings with pattern', async () => {
    const targetPath = writeTarget(
      'flags.bin',
      Buffer.concat([
        Buffer.from('noise here'),
        Buffer.from([0x00]),
        Buffer.from('flag{abc}'),
        Buffer.from([0x00]),
        Buffer.from('flag{x}'),
      ]),
    );

    const matched = await runExtract(targetPath, { pattern: 'flag\\{[^}]+\\}' });
    expect(matched.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      'flag{abc}',
      'flag{x}',
    ]);

    const none = await runExtract(targetPath, { pattern: '^nomatch$' });
    expect(none.findings).toEqual([]);
    expect(none.data?.['returned']).toBe(0);

    const invalid = await expectWardError(runExtract(targetPath, { pattern: '[' }));
    expect(invalid.code).toBe('INVALID_ARGUMENT');
    expect(invalid.message).toContain('Invalid "pattern" argument:');
    expect(invalid.hint).toContain('regular expression');
    expect(invalid.details).toEqual({ pattern: '[' });
  });

  it('rejects an odd offset for utf16le', async () => {
    const targetPath = writeTarget('odd.bin', Buffer.from('hello', 'utf16le'));
    const error = await expectWardError(runExtract(targetPath, { encoding: 'utf16le', offset: 1 }));
    expect(error.code).toBe('INVALID_ARGUMENT');
    expect(error.message).toBe('"offset" must be even when encoding is "utf16le"');
    expect(error.hint).toBeTruthy();
    expect(error.details).toEqual({ offset: 1 });
  });

  it('slices the scan range with offset and limit', async () => {
    const content = Buffer.concat([
      Buffer.from('AAAA'),
      Buffer.from([0x00]),
      Buffer.from('BBBB'),
      Buffer.from([0x00]),
      Buffer.from('CCCC'),
    ]);
    const targetPath = writeTarget('slice.bin', content);

    const sliced = await runExtract(targetPath, { offset: 5, limit: 5 });
    expect(sliced.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      'BBBB',
    ]);
    expect(sliced.findings[0]?.evidence[0]?.offset).toBe(5);
    expect(sliced.data?.['scannedBytes']).toBe(5);
    expect(sliced.summary).toBe('1 string(s) extracted from 5 scanned byte(s) (encoding: ascii).');

    const tooShort = await runExtract(targetPath, { offset: 2, limit: 3 });
    expect(tooShort.findings).toEqual([]);
    expect(tooShort.data?.['scannedBytes']).toBe(3);

    const toEnd = await runExtract(targetPath, { offset: 5 });
    expect(toEnd.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      'BBBB',
      'CCCC',
    ]);
    expect(toEnd.data?.['scannedBytes']).toBe(9);

    const beyond = await runExtract(targetPath, { offset: 100 });
    expect(beyond.findings).toEqual([]);
    expect(beyond.data?.['scannedBytes']).toBe(0);
  });

  it('truncates at maxResults and reports the limitation', async () => {
    const content = Buffer.concat([
      Buffer.from('aaaa'),
      Buffer.from([0x00]),
      Buffer.from('bbbb'),
      Buffer.from([0x00]),
      Buffer.from('cccc'),
      Buffer.from([0x00]),
      Buffer.from('dddd'),
    ]);
    const targetPath = writeTarget('many.bin', content);

    const result = await runExtract(targetPath, { maxResults: 2 });
    expect(result.findings).toHaveLength(2);
    expect(result.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      'aaaa',
      'bbbb',
    ]);
    expect(result.data).toMatchObject({
      scannedBytes: 9,
      returned: 2,
      truncated: true,
      encoding: 'ascii',
      minLength: 4,
    });
    expect(result.summary).toContain('Output truncated.');
    const truncation = result.limitations.find((line) => line.includes('maxResults=2'));
    expect(truncation).toBe(
      'Output truncated at maxResults=2; additional matching strings may exist after byte offset 0x8.',
    );
    // Results still pass the shared validator with the extra limitation.
    expect(deserializeResult(serializeResult(result))).toEqual(result);
  });

  it('does not mark exactly maxResults matches at EOF as truncated', async () => {
    const targetPath = writeTarget('exact.bin', 'aaaa');
    const result = await runExtract(targetPath, { maxResults: 1 });
    expect(result.findings).toHaveLength(1);
    expect(result.data).toMatchObject({ scannedBytes: 4, returned: 1, truncated: false });
    expect(result.limitations).toEqual(toolLimitations);
    expect(result.summary).not.toContain('Output truncated.');
  });

  it('returns a valid empty result when nothing matches', async () => {
    const emptyPath = writeTarget('empty.bin', Buffer.alloc(0));
    const empty = await runExtract(emptyPath);
    expect(empty.findings).toEqual([]);
    expect(empty.data).toEqual({
      scannedBytes: 0,
      returned: 0,
      truncated: false,
      encoding: 'ascii',
      minLength: 4,
    });
    expect(empty.summary).toBe('0 string(s) extracted from 0 scanned byte(s) (encoding: ascii).');
    expect(empty.limitations).toEqual(toolLimitations);
    expect(deserializeResult(serializeResult(empty))).toEqual(empty);

    const binaryPath = writeTarget('binary.bin', Buffer.from([0x00, 0x01, 0x02, 0x03, 0x7f, 0x80]));
    const binary = await runExtract(binaryPath);
    expect(binary.findings).toEqual([]);
    expect(binary.data?.['scannedBytes']).toBe(6);
  });

  it('carries runs across the 64 KiB chunk boundary and truncates long values', async () => {
    const longValue = 'A'.repeat(65536);
    const content = Buffer.concat([
      Buffer.from(longValue),
      Buffer.from([0x00]),
      Buffer.from('BBBBBBBBBB'),
    ]);
    const targetPath = writeTarget('boundary.bin', content);
    const result = await runExtract(targetPath);

    expect(result.findings).toHaveLength(2);
    const first = result.findings[0]!;
    expect((first.data as { value: string }).value).toHaveLength(65536);
    expect(first.data).toMatchObject({ offset: 0, length: 65536, encoding: 'ascii' });
    expect(first.title).toBe(`String "${'A'.repeat(60)}..." at offset 0x0`);
    expect(first.evidence[0]?.snippet).toBe(`${'A'.repeat(197)}...`);
    expect(first.evidence[0]?.snippet?.length).toBe(200);
    expect(first.evidence[0]?.note).toContain('Snippet truncated');

    const second = result.findings[1]!;
    expect(second.data).toMatchObject({ value: 'BBBBBBBBBB', offset: 65537, length: 10 });
    expect(second.evidence[0]?.snippet).toBe('BBBBBBBBBB');
    expect(second.evidence[0]?.note).not.toContain('Snippet truncated');
  });

  it('serializes and round-trips every finding through the shared result contract', async () => {
    const targetPath = writeTarget('roundtrip.bin', Buffer.from('alpha\u0000beta\u0000'));
    const result = await runExtract(targetPath);
    for (const finding of result.findings) {
      expect(finding.evidence.length).toBeGreaterThan(0);
      expect(finding.limitations.length).toBeGreaterThan(0);
      expect(finding.meta.tool).toBe('generic_strings_extract');
      expect(finding.meta.adapter).toBe('generic-strings');
      expect(finding.meta.timestamp).toBe(result.meta.timestamp);
    }
    const text = serializeResult(result);
    expect(deserializeResult(text)).toEqual(result);
    expect(serializeResult(deserializeResult(text))).toBe(text);
  });

  it('reports the absolute file byte offset in the truncation hint when offset > 0 (ascii)', async () => {
    const content = Buffer.alloc(1200, 0);
    Buffer.from('STR_ONE_AAAAA\0STR_TWO_BBBBB\0STR_THREE_CCC\0', 'latin1').copy(content, 1000);
    const targetPath = writeTarget('offset-ascii.bin', content);

    const result = await runExtract(targetPath, { offset: 1000, maxResults: 1 });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.data).toMatchObject({ value: 'STR_ONE_AAAAA', offset: 1000 });
    expect(result.data).toMatchObject({ truncated: true, scannedBytes: 13 });

    const scanned = result.data?.['scannedBytes'] as number;
    const expectedHint = 1000 + scanned - 1;
    expect(expectedHint).toBe(0x3f4);
    expect(truncationOffset(result)).toBe(expectedHint);
    expect(result.limitations).toContain(
      `Output truncated at maxResults=1; additional matching strings may exist after byte offset 0x${expectedHint.toString(16)}.`,
    );
    const truncationLine = result.limitations.find((line) => line.includes('maxResults=1'));
    expect(truncationLine).toContain('0x3f4.');
    expect(truncationLine).not.toContain('0xc.');

    // Follow-up from the absolute hint + 1 yields the next string, not the first again.
    const followUp = await runExtract(targetPath, {
      offset: truncationOffset(result) + 1,
      maxResults: 1,
    });
    expect(followUp.findings).toHaveLength(1);
    expect(followUp.findings[0]!.data).toMatchObject({ value: 'STR_TWO_BBBBB', offset: 1014 });
    expect((followUp.findings[0]!.data as { offset: number }).offset).toBeGreaterThan(1000);

    // Starting at the reported last scanned byte (0x3f4 = 1012) also advances.
    const fromHint = await runExtract(targetPath, {
      offset: truncationOffset(result),
      maxResults: 1,
    });
    expect(fromHint.findings[0]!.data).toMatchObject({ value: 'STR_TWO_BBBBB', offset: 1014 });

    // Control: a full-range scan from offset 0 reports the same absolute hint.
    const control = await runExtract(targetPath, { maxResults: 1 });
    expect(control.findings[0]!.data).toMatchObject({ value: 'STR_ONE_AAAAA', offset: 1000 });
    expect(control.limitations).toContain(
      'Output truncated at maxResults=1; additional matching strings may exist after byte offset 0x3f4.',
    );
    expect(truncationOffset(control)).toBe(1012);
  });

  it('reports the absolute file byte offset in the truncation hint when offset > 0 (utf16le)', async () => {
    const content = Buffer.alloc(1200, 0);
    Buffer.from('UONE_AAAA', 'utf16le').copy(content, 1000);
    Buffer.from('UTWO_BBBB', 'utf16le').copy(content, 1020);
    const targetPath = writeTarget('offset-utf16.bin', content);

    const result = await runExtract(targetPath, {
      offset: 1000,
      encoding: 'utf16le',
      maxResults: 1,
    });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.data).toEqual({
      value: 'UONE_AAAA',
      offset: 1000,
      length: 18,
      encoding: 'utf16le',
    });
    const scanned = result.data?.['scannedBytes'] as number;
    expect(scanned).toBe(18);
    const expectedHint = 1000 + scanned - 1;
    expect(expectedHint).toBe(0x3f9);
    expect(truncationOffset(result)).toBe(expectedHint);
    expect(truncationOffset(result)).toBeGreaterThanOrEqual(1000);
    expect(result.limitations).toContain(
      `Output truncated at maxResults=1; additional matching strings may exist after byte offset 0x${expectedHint.toString(16)}.`,
    );

    const followOffset = truncationOffset(result) + 1;
    expect(followOffset % 2).toBe(0);
    const followUp = await runExtract(targetPath, {
      offset: followOffset,
      encoding: 'utf16le',
      maxResults: 1,
    });
    expect(followUp.findings).toHaveLength(1);
    expect(followUp.findings[0]!.data).toMatchObject({ value: 'UTWO_BBBB', offset: 1020 });
    expect((followUp.findings[0]!.data as { offset: number }).offset).toBeGreaterThan(1000);
  });

  it('masks secret strings while preserving raw offsets, lengths and non-secret strings', async () => {
    const stripeSecret = 'sk_live_' + 'SyntheticTestKey1234567890';
    const githubToken = 'ghp_' + '1234567890abcdefghijABCDEFGHIJ';
    const tokenAssignment = 'API_TOKEN=SuperSecretToken12345';
    const jsonAssignment = '{"api_key": "SuperSecretValue67890"}';
    const urlCredential =
      'https://user:SuperSecretPass123@example.com/path?token=SuperSecretQuery123';
    const plain = 'hello world';
    const rawStrings = [
      plain,
      stripeSecret,
      githubToken,
      tokenAssignment,
      jsonAssignment,
      urlCredential,
    ];
    const content = Buffer.from(rawStrings.join('\0'), 'latin1');
    const targetPath = writeTarget('secrets.bin', content);
    const result = await runExtract(targetPath);
    expect(validateToolRunResult(result)).toEqual(result);

    expect(result.findings).toHaveLength(rawStrings.length);
    const first = result.findings[0]!;
    expect(first.data).toEqual({
      value: plain,
      offset: 0,
      length: plain.length,
      encoding: 'ascii',
    });

    const expectations: Array<{
      raw: string;
      masked: string;
      patternIds: string[];
      hiddenBodies: string[];
    }> = [
      {
        raw: stripeSecret,
        masked: 'sk_l\u202690',
        patternIds: ['stripe-live-key'],
        hiddenBodies: [stripeSecret],
      },
      {
        raw: githubToken,
        masked: 'ghp_\u2026IJ',
        patternIds: ['github-token'],
        hiddenBodies: [githubToken],
      },
      {
        raw: tokenAssignment,
        masked: 'API_TOKEN=Supe\u202645',
        patternIds: ['generic-assignment'],
        hiddenBodies: [tokenAssignment, 'SuperSecretToken12345'],
      },
      {
        raw: jsonAssignment,
        masked: '{"api_key": "Supe\u202690"}',
        patternIds: ['generic-assignment'],
        hiddenBodies: [jsonAssignment, 'SuperSecretValue67890'],
      },
      {
        raw: urlCredential,
        masked: 'https://example.com/path?token=<redacted>',
        patternIds: [],
        hiddenBodies: [urlCredential, 'SuperSecretPass123', 'SuperSecretQuery123'],
      },
    ];

    expectations.forEach((expectation, index) => {
      const finding = result.findings[index + 1]!;
      const offset = content.indexOf(Buffer.from(expectation.raw, 'latin1'));
      expect(finding.data).toEqual({
        value: expectation.masked,
        offset,
        length: expectation.raw.length,
        encoding: 'ascii',
        redacted: true,
        secretPatternIds: expectation.patternIds,
      });
      expect(finding.title).toBe(
        `String "${expectation.masked}" at offset 0x${offset.toString(16)}`,
      );
      expect(finding.evidence[0]).toMatchObject({
        kind: 'string',
        source: targetPath,
        offset,
        length: expectation.raw.length,
        snippet: expectation.masked,
      });
    });

    const serialized = serializeResult(result);
    const allOutput = serialized + JSON.stringify(result);
    for (const expectation of expectations) {
      for (const body of expectation.hiddenBodies) {
        expect(allOutput).not.toContain(body);
      }
      expect(allOutput).toContain(JSON.stringify(expectation.masked).slice(1, -1));
    }
    expect(serialized).toContain('"redacted":true');
    expect(serialized).toContain('"secretPatternIds":["stripe-live-key"]');
    expect(deserializeResult(serialized)).toEqual(result);
  });

  it('masks nested and escaped-quote sensitive assignments', async () => {
    const nestedAssignment = 'Environment=API_TOKEN=NestedAssignmentSecret12345';
    const escapedAssignment = String.raw`export const secret = \"EscapedJsonSecret12345\";`;
    const quotedNested = 'data: "API_TOKEN=QuotedNestedSecret12345"';
    const content = Buffer.from(
      [nestedAssignment, escapedAssignment, quotedNested, 'plain-string'].join('\u0000'),
      'latin1',
    );
    const targetPath = writeTarget('nested-secrets.bin', content);
    const result = await runExtract(targetPath);

    expect(result.findings.map((finding) => finding.data)).toEqual([
      {
        value: 'Environment=API_TOKEN=Nest\u202645',
        offset: 0,
        length: nestedAssignment.length,
        encoding: 'ascii',
        redacted: true,
        secretPatternIds: ['generic-assignment'],
      },
      {
        value: 'export const secret = \\"Esca\u202645\\";',
        offset: nestedAssignment.length + 1,
        length: escapedAssignment.length,
        encoding: 'ascii',
        redacted: true,
        secretPatternIds: ['generic-assignment'],
      },
      {
        value: 'data: "API_TOKEN=Quot\u202645"',
        offset: nestedAssignment.length + escapedAssignment.length + 2,
        length: quotedNested.length,
        encoding: 'ascii',
        redacted: true,
        secretPatternIds: ['generic-assignment'],
      },
      {
        value: 'plain-string',
        offset: nestedAssignment.length + escapedAssignment.length + quotedNested.length + 3,
        length: 'plain-string'.length,
        encoding: 'ascii',
      },
    ]);
    const serialized = serializeResult(result);
    for (const raw of [
      'NestedAssignmentSecret12345',
      'EscapedJsonSecret12345',
      'QuotedNestedSecret12345',
    ]) {
      expect(serialized).not.toContain(raw);
    }
  });

  it('masks escaped-key JSON assignments and unterminated escaped-quote values', async () => {
    const escapedKeyJson = String.raw`{\"password\":\"SuperSecret12345\"}`;
    const nestedJson = String.raw`data: "{\"password\":\"NestedJsonSecret12345\"}"`;
    const unterminated = String.raw`password = \"UnterminatedSecret12345`;
    const unterminatedJson = String.raw`{\"api_key\":\"MissingCloseSecret12345`;
    const rawStrings = [escapedKeyJson, nestedJson, unterminated, unterminatedJson, 'plain'];
    const content = Buffer.from(rawStrings.join('\u0000'), 'latin1');
    const targetPath = writeTarget('escaped-json-secrets.bin', content);
    const result = await runExtract(targetPath, { minLength: 1 });

    const expectedValues = [
      '{\\"password\\":\\"Supe\u202645\\"}',
      'data: "{\\"password\\":\\"Nest\u202645\\"}"',
      'password = \\"Unte\u202645',
      '{\\"api_key\\":\\"Miss\u202645',
      'plain',
    ];
    expect(result.findings.map((finding) => (finding.data as { value: string }).value)).toEqual(
      expectedValues,
    );
    for (let index = 0; index < expectedValues.length; index += 1) {
      const raw = rawStrings[index]!;
      const finding = result.findings[index]!;
      const offset = content.indexOf(Buffer.from(raw, 'latin1'));
      if (index === expectedValues.length - 1) {
        expect(finding.data).toEqual({
          value: 'plain',
          offset,
          length: 5,
          encoding: 'ascii',
        });
      } else {
        expect(finding.data).toMatchObject({
          offset,
          length: raw.length,
          redacted: true,
          secretPatternIds: ['generic-assignment'],
        });
      }
    }
    const serialized = serializeResult(result);
    for (const raw of [
      'SuperSecret12345',
      'NestedJsonSecret12345',
      'UnterminatedSecret12345',
      'MissingCloseSecret12345',
    ]) {
      expect(serialized).not.toContain(raw);
    }
  });

  it('masks arbitrary backslash-escaped JSON assignments and embedded escaped quotes', async () => {
    const doubleEscaped = String.raw`{\\"password\\":\\"DoubleEscapedSecret12345\\"}`;
    const tripleEscaped = String.raw`{\\\"password\\\":\\\"TripleEscapedSecret12345\\\"}`;
    const embeddedQuote = String.raw`{\"password\":\"Super\\\"QuotedSecret12345\"}`;
    const doubleEmbeddedQuote = String.raw`{\\"password\\":\\"Super\\\\\\\"DoubleQuotedSecret12345\\"}`;
    const unterminatedDouble = String.raw`{\\"password\\":\\"UnterminatedDoubleSecret12345`;
    const doubleStringify = JSON.stringify(
      JSON.stringify({ password: 'RuntimeDoubleStringifySecret12345' }),
    );
    const tripleStringify = JSON.stringify(
      JSON.stringify(JSON.stringify({ password: 'RuntimeTripleStringifySecret12345' })),
    );
    const rawStrings = [
      doubleEscaped,
      tripleEscaped,
      embeddedQuote,
      doubleEmbeddedQuote,
      unterminatedDouble,
      doubleStringify,
      tripleStringify,
    ];
    const secrets = [
      'DoubleEscapedSecret12345',
      'TripleEscapedSecret12345',
      'QuotedSecret12345',
      'DoubleQuotedSecret12345',
      'UnterminatedDoubleSecret12345',
      'RuntimeDoubleStringifySecret12345',
      'RuntimeTripleStringifySecret12345',
    ];
    const content = Buffer.from(rawStrings.join('\u0000'), 'latin1');
    const targetPath = writeTarget('layered-escaped-json.bin', content);
    const result = await runExtract(targetPath, { minLength: 1 });

    expect(result.findings).toHaveLength(rawStrings.length);
    expect((result.findings[0]!.data as { value: string }).value).toBe(
      '{\\\\"password\\\\":\\\\"Doub\u202645\\\\"}',
    );
    expect((result.findings[2]!.data as { value: string }).value).toBe(
      '{\\"password\\":\\"Supe\u202645\\"}',
    );
    for (let index = 0; index < rawStrings.length; index += 1) {
      const raw = rawStrings[index]!;
      const finding = result.findings[index]!;
      const offset = content.indexOf(Buffer.from(raw, 'latin1'));
      expect(finding.data, `case ${String(index)}`).toMatchObject({
        offset,
        length: raw.length,
        redacted: true,
        secretPatternIds: ['generic-assignment'],
      });
      expect(finding.evidence[0]?.snippet).not.toContain(secrets[index]!);
      expect(finding.title).not.toContain(secrets[index]!);
    }
    const serialized = serializeResult(result);
    const allOutput = serialized + JSON.stringify(result);
    for (const secret of secrets) expect(allOutput).not.toContain(secret);

    // Property-style sweep across arbitrary delimiter backslash depths and
    // embedded quotes (escaped with N + 2 backslashes) must never leak.
    const generated: string[] = [];
    for (let depth = 1; depth <= 5; depth += 1) {
      const slashes = '\\'.repeat(depth);
      const embeddedSlashes = '\\'.repeat(depth + 2);
      const plainSecret = `LayeredDepth${String(depth)}Secret12345`;
      const quoteSecret = `LayeredQuoteDepth${String(depth)}Secret12345`;
      generated.push(
        `{${slashes}"password${slashes}":${slashes}"${plainSecret}"${slashes}}`,
        `{${slashes}"password${slashes}":${slashes}"Super${embeddedSlashes}"${quoteSecret}"${slashes}}`,
      );
    }
    const generatedPath = writeTarget('layered-property.bin', generated.join('\u0000'));
    const generatedResult = await runExtract(generatedPath, { minLength: 1 });
    expect(generatedResult.findings).toHaveLength(generated.length);
    for (const finding of generatedResult.findings) {
      expect(finding.data).toMatchObject({
        redacted: true,
        secretPatternIds: ['generic-assignment'],
      });
      expect(JSON.stringify(finding)).not.toMatch(/Layered(?:Quote)?Depth\d+Secret12345/);
    }
    expect(serializeResult(generatedResult)).not.toMatch(/Layered(?:Quote)?Depth\d+Secret12345/);
  });

  it('masks single-quoted escaped assignments across depths and nested forms', async () => {
    const escapedSingleOne = String.raw`{\'password\':\'EscSingleSecret12345\'}`;
    const escapedSingleTwo = String.raw`{\\'password\\':\\'EscDoubleSingleSecret12345\\'}`;
    const escapedSingleThree = String.raw`{\\\'password\\\':\\\'EscTripleSingleSecret12345\\\'}`;
    const nestedSingle = String.raw`data: "{\'password\':\'NestedEscSingleSecret12345\'}"`;
    const rawStrings = [escapedSingleOne, escapedSingleTwo, escapedSingleThree, nestedSingle];
    const secrets = [
      'EscSingleSecret12345',
      'EscDoubleSingleSecret12345',
      'EscTripleSingleSecret12345',
      'NestedEscSingleSecret12345',
    ];
    const content = Buffer.from(rawStrings.join('\u0000'), 'latin1');
    const targetPath = writeTarget('single-quoted-escaped.bin', content);
    const result = await runExtract(targetPath, { minLength: 1 });
    expect(result.findings).toHaveLength(rawStrings.length);
    for (let index = 0; index < rawStrings.length; index += 1) {
      const raw = rawStrings[index]!;
      const finding = result.findings[index]!;
      const data = finding.data as { value: string; offset: number; length: number };
      expect(data).toMatchObject({
        offset: content.indexOf(Buffer.from(raw, 'latin1')),
        length: raw.length,
        redacted: true,
        secretPatternIds: ['generic-assignment'],
      });
      expect(data.value).not.toContain(secrets[index]!);
      expect(finding.title).not.toContain(secrets[index]!);
      expect(finding.evidence[0]?.snippet).not.toContain(secrets[index]!);
    }
    const allOutput = serializeResult(result) + JSON.stringify(result);
    for (const secret of secrets) expect(allOutput).not.toContain(secret);
  });

  it('masks the quote-type × escape-depth × nesting combination matrix without leaks', async () => {
    const rawStrings: string[] = [];
    const secrets: string[] = [];
    for (const [quoteName, quote] of [
      ['double', '"'],
      ['single', "'"],
    ] as Array<[string, string]>) {
      for (let depth = 1; depth <= 4; depth += 1) {
        const slashes = '\\'.repeat(depth);
        const tokenOpen = `${slashes}${quote}`;
        const forms: Array<[string, string]> = [
          [
            'top',
            `{${tokenOpen}password${slashes}${quote}:${tokenOpen}COMBO_${quoteName}_${String(depth)}_TOP${slashes}${quote}}`,
          ],
          [
            'nested-double',
            `data: "{${tokenOpen}password${slashes}${quote}:${tokenOpen}COMBO_${quoteName}_${String(depth)}_ND${slashes}${quote}}"`,
          ],
          [
            'nested-single',
            `data: '{${tokenOpen}password${slashes}${quote}:${tokenOpen}COMBO_${quoteName}_${String(depth)}_NS${slashes}${quote}}'`,
          ],
        ];
        for (const [, raw] of forms) {
          rawStrings.push(raw);
          const match = /COMBO_[a-z]+_\d+_[A-Z]+/.exec(raw);
          if (match === null) throw new Error(`missing combo secret in ${raw}`);
          secrets.push(match[0] + '12345');
        }
      }
    }
    // Use actual secret token names that include the regex-friendly path above.
    const mappedRaw = rawStrings.map((raw, index) =>
      raw.replace(/COMBO_[a-z]+_\d+_[A-Z]+/, secrets[index]!),
    );
    const content = Buffer.from(mappedRaw.join('\u0000'), 'latin1');
    const targetPath = writeTarget('escaped-quote-matrix.bin', content);
    const result = await runExtract(targetPath, { minLength: 1 });
    expect(result.findings).toHaveLength(mappedRaw.length);
    for (const finding of result.findings) {
      expect(finding.data).toMatchObject({
        redacted: true,
        secretPatternIds: ['generic-assignment'],
      });
      expect(finding.title).not.toMatch(/COMBO_[a-z]+_\d+_[A-Z]+\d+/);
    }
    const allOutput = serializeResult(result) + JSON.stringify(result);
    for (const secret of secrets) {
      expect(allOutput).not.toContain(secret);
    }
  });

  it('masks long single-line multi-assignment input in bounded linear time', async () => {
    const assignments: string[] = [];
    for (let index = 0; index < 20000; index += 1) {
      assignments.push(`{\\"token\\":\\"PerfSecret${String(index)}12345\\"}`);
    }
    const raw = assignments.join(' ');
    const targetPath = writeTarget('many-escaped-assignments.bin', Buffer.from(raw, 'latin1'));
    const startedAt = performance.now();
    const result = await runExtract(targetPath, { minLength: 1 });
    const elapsedMs = performance.now() - startedAt;

    expect(result.findings).toHaveLength(1);
    const data = result.findings[0]!.data as { value: string; redacted: boolean };
    expect(data.redacted).toBe(true);
    expect(data.value).not.toContain('PerfSecret');
    expect(result.findings[0]!.evidence[0]?.snippet).not.toContain('PerfSecret');
    expect(serializeResult(result)).not.toContain('PerfSecret');
    expect(elapsedMs).toBeLessThan(3000);
  });

  it('conservatively masks benign-looking sensitive-key assignments in extract output', async () => {
    const benign = 'auth: "authentication"';
    const targetPath = writeTarget('benign-assignment.bin', Buffer.from(benign));
    const result = await runExtract(targetPath);
    expect(result.findings[0]?.data).toEqual({
      value: 'auth: "auth\u2026on"',
      offset: 0,
      length: benign.length,
      encoding: 'ascii',
      redacted: true,
      secretPatternIds: [],
    });
    const serialized = serializeResult(result);
    expect(serialized).toContain('auth: \\"auth\u2026on\\"');
    expect(serialized).not.toContain('auth: "authentication"');
  });

  it('masks secrets across chunk boundaries, UTF-16LE encodings and segmented reads', async () => {
    const stripeSecret = 'sk_live_' + 'ChunkBoundaryKey1234567890';
    const githubToken = 'ghp_' + 'ChunkBoundaryToken1234567890AB';
    const prefix = `${'A'.repeat(65519)} `;
    const content = Buffer.concat([
      Buffer.from(prefix + stripeSecret, 'latin1'),
      Buffer.from([0x00]),
      Buffer.from(githubToken, 'latin1'),
      Buffer.from([0x00]),
      Buffer.from('tail-plain', 'latin1'),
    ]);
    const targetPath = writeTarget('boundary-secret.bin', content);
    const result = await runExtract(targetPath, { minLength: 4 });

    expect(result.findings).toHaveLength(3);
    const first = result.findings[0]!;
    expect(first.data).toMatchObject({
      value: `${prefix}sk_l\u202690`,
      offset: 0,
      length: prefix.length + stripeSecret.length,
      encoding: 'ascii',
      redacted: true,
      secretPatternIds: ['stripe-live-key'],
    });
    expect(first.evidence[0]?.snippet).toBe(`${'A'.repeat(197)}...`);
    expect(first.evidence[0]?.snippet?.length).toBe(200);
    const second = result.findings[1]!;
    expect(second.data).toEqual({
      value: 'ghp_\u2026AB',
      offset: prefix.length + stripeSecret.length + 1,
      length: githubToken.length,
      encoding: 'ascii',
      redacted: true,
      secretPatternIds: ['github-token'],
    });
    expect(result.findings[2]!.data).toEqual({
      value: 'tail-plain',
      offset: prefix.length + stripeSecret.length + 1 + githubToken.length + 1,
      length: 'tail-plain'.length,
      encoding: 'ascii',
    });
    const serialized = serializeResult(result);
    expect(serialized).not.toContain(stripeSecret);
    expect(serialized).not.toContain(githubToken);
    expect(serialized).not.toContain('ChunkBoundaryKey1234567890');
    expect(serialized).not.toContain('ChunkBoundaryToken1234567890AB');

    // Segmented reads starting at the token offset mask the same value.
    const tokenOffset = prefix.length + stripeSecret.length + 1;
    const segment = await runExtract(targetPath, {
      offset: tokenOffset,
      limit: githubToken.length,
    });
    expect(segment.findings).toHaveLength(1);
    expect(segment.findings[0]!.data).toEqual({
      value: 'ghp_\u2026AB',
      offset: tokenOffset,
      length: githubToken.length,
      encoding: 'ascii',
      redacted: true,
      secretPatternIds: ['github-token'],
    });

    const utf16Secret = 'sk_live_' + 'WideCharSecret1234567890';
    const utf16Path = writeTarget(
      'wide-secret.bin',
      Buffer.concat([
        Buffer.from('plain-wide\0', 'utf16le'),
        Buffer.from(utf16Secret, 'utf16le'),
        Buffer.from([0x00, 0x00]),
      ]),
    );
    const wide = await runExtract(utf16Path, { encoding: 'utf16le' });
    expect(wide.findings.map((finding) => finding.data)).toEqual([
      { value: 'plain-wide', offset: 0, length: 20, encoding: 'utf16le' },
      {
        value: 'sk_l\u202690',
        offset: 22,
        length: utf16Secret.length * 2,
        encoding: 'utf16le',
        redacted: true,
        secretPatternIds: ['stripe-live-key'],
      },
    ]);
    expect(serializeResult(wide)).not.toContain(utf16Secret);
  });

  it('masks private-key block lines even when BEGIN/END runs are filtered out by pattern', async () => {
    const header = '-----BEGIN RSA PRIVATE KEY-----';
    const bodyOne = 'MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyzABCDEF';
    const bodyTwo = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=';
    const footer = '-----END RSA PRIVATE KEY-----';
    const targetPath = writeTarget(
      'key.pem',
      Buffer.from([header, bodyOne, bodyTwo, footer].join('\n')),
    );

    const full = await runExtract(targetPath, { minLength: 4 });
    expect(full.findings).toHaveLength(4);
    expect(full.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      `${header} <redacted>`,
      '<redacted>',
      '<redacted>',
      '<redacted>',
    ]);
    for (const finding of full.findings) {
      expect(finding.data).toMatchObject({
        redacted: true,
        secretPatternIds: ['private-key'],
      });
    }
    const serialized = serializeResult(full);
    for (const secretPart of [bodyOne, bodyTwo]) expect(serialized).not.toContain(secretPart);

    const filtered = await runExtract(targetPath, {
      minLength: 4,
      pattern: '^[A-Za-z0-9+/=]{20,}$',
    });
    expect(filtered.findings).toHaveLength(2);
    expect(filtered.findings.map((finding) => finding.data)).toEqual([
      expect.objectContaining({
        value: '<redacted>',
        redacted: true,
        secretPatternIds: ['private-key'],
      }),
      expect.objectContaining({
        value: '<redacted>',
        redacted: true,
        secretPatternIds: ['private-key'],
      }),
    ]);
    expect(serializeResult(filtered)).not.toContain(bodyOne);
    expect(serializeResult(filtered)).not.toContain(bodyTwo);
  });

  it('masks private-key bodies from every positive-offset PEM segment', async () => {
    const header = '-----BEGIN RSA PRIVATE KEY-----';
    const bodyOne = 'MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyzABCDEF';
    const bodyTwo = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=';
    const footer = '-----END RSA PRIVATE KEY-----';
    const plain = 'plain-tail-after';
    const content = Buffer.from([header, bodyOne, bodyTwo, footer, plain].join('\n'), 'latin1');
    const targetPath = writeTarget('segmented-key.pem', content);
    const bodyStart = header.length + 1;
    const bodyTwoStart = bodyStart + bodyOne.length + 1;
    const footerStart = bodyTwoStart + bodyTwo.length + 1;
    const plainStart = footerStart + footer.length + 1;

    const full = await runExtract(targetPath);
    expect(full.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      `${header} <redacted>`,
      '<redacted>',
      '<redacted>',
      '<redacted>',
      plain,
    ]);
    const fullSerialized = serializeResult(full);
    for (const secretPart of [bodyOne, bodyTwo, footer]) {
      expect(fullSerialized).not.toContain(secretPart);
    }

    for (const [offset, expectedCount, expectFooterMasked] of [
      [bodyStart, 4, true],
      [bodyTwoStart, 3, true],
      [bodyStart + 5, 4, true],
      [footerStart, 2, true],
      [plainStart, 1, false],
    ] as Array<[number, number, boolean]>) {
      const segment = await runExtract(targetPath, { offset, minLength: 1 });
      expect(segment.findings, `offset ${String(offset)}`).toHaveLength(expectedCount);
      const values = segment.findings.map((finding) => (finding.data as { value: string }).value);
      const serialized = serializeResult(segment);
      expect(serialized).not.toContain(bodyOne);
      expect(serialized).not.toContain(bodyTwo);
      if (expectFooterMasked) {
        expect(serialized).not.toContain(footer);
        expect(values.at(-1)).toBe(plain);
        expect(values.slice(0, -1).every((value) => value === '<redacted>')).toBe(true);
        for (const finding of segment.findings.slice(0, -1)) {
          expect(finding.data).toMatchObject({
            redacted: true,
            secretPatternIds: ['private-key'],
          });
          expect(finding.evidence[0]?.snippet).toBe('<redacted>');
        }
      } else {
        expect(values).toEqual([plain]);
        expect(segment.findings[0]?.data).toEqual({
          value: plain,
          offset: plainStart,
          length: plain.length,
          encoding: 'ascii',
        });
      }
    }

    // Following the maxResults continuation hint from the header lands inside
    // the body and must still mask the body, footer and keep the plain tail.
    const first = await runExtract(targetPath, { maxResults: 1, minLength: 1 });
    expect(first.findings[0]?.data).toMatchObject({
      value: `${header} <redacted>`,
      redacted: true,
      secretPatternIds: ['private-key'],
    });
    const continued = await runExtract(targetPath, {
      offset: truncationOffset(first) + 1,
      minLength: 1,
    });
    const continuedValues = continued.findings.map(
      (finding) => (finding.data as { value: string }).value,
    );
    expect(continuedValues).toEqual(['<redacted>', '<redacted>', '<redacted>', plain]);
    expect(serializeResult(continued)).not.toContain(bodyOne);
    expect(serializeResult(continued)).not.toContain(bodyTwo);
    expect(serializeResult(continued)).not.toContain(footer);

    // UTF-16LE PEM segments use the bounded byte lookback too.
    const wideContent = Buffer.from(
      [header, bodyOne, bodyTwo, footer, plain].join('\n'),
      'utf16le',
    );
    const widePath = writeTarget('segmented-key-wide.pem', wideContent);
    const wideBodyStart = (header.length + 1) * 2;
    const wide = await runExtract(widePath, {
      offset: wideBodyStart,
      encoding: 'utf16le',
      minLength: 1,
    });
    expect(wide.findings.map((finding) => (finding.data as { value: string }).value)).toEqual([
      '<redacted>',
      '<redacted>',
      '<redacted>',
      plain,
    ]);
    expect(wide.findings[0]?.data).toMatchObject({
      offset: wideBodyStart,
      redacted: true,
      secretPatternIds: ['private-key'],
    });
    expect(serializeResult(wide)).not.toContain(bodyOne);
    expect(serializeResult(wide)).not.toContain(bodyTwo);
  });

  it('redacts secret-like target path labels in evidence source', async () => {
    const rawName = 'sk_' + 'live_PathSecret1234567890123456.bin';
    const targetPath = writeTarget(rawName, Buffer.from('plain string'));
    const result = await runExtract(targetPath);
    expect(result.findings[0]?.data).toEqual({
      value: 'plain string',
      offset: 0,
      length: 12,
      encoding: 'ascii',
    });
    expect(result.findings[0]?.evidence[0]?.source).toContain('sk_l\u202656.bin');
    const serialized = serializeResult(result);
    expect(serialized).not.toContain(rawName);
    expect(serialized).not.toContain('PathSecret1234567890123456');
    expect(result.meta.target.path).not.toContain(rawName);
  });

  it('reports TARGET_NOT_FOUND for a missing target', async () => {
    const missing = path.join(workDir, 'missing.bin');
    const error = await expectWardError(runExtract(missing));
    expect(error.code).toBe('TARGET_NOT_FOUND');
    expect(error.hint).toBe('Check the path and try again.');
    expect(error.details).toEqual({ target: missing, path: missing });
  });
});
