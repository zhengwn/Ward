import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { genericStringsAdapter } from '../src/adapters/generic-strings/index.js';
import { WardError } from '../src/core/errors.js';
import {
  canonicalJson,
  deserializeResult,
  serializeResult,
  validateToolRunResult,
} from '../src/core/evidence.js';
import { listTargets, listTools } from '../src/core/catalog.js';
import { runTool } from '../src/core/runner.js';
import type { JsonObject, JsonValue, ToolRunResult } from '../src/core/types.js';
import { FACT_KINDS, getBuiltinRulePacks } from '../src/rules/index.js';
import { BUILTIN_RULE_COUNT, BUILTIN_RULE_IDS, ITEM_27_CATALOG } from './fixtures/builtin-rules.js';

const distCli = fileURLToPath(new URL('../dist/cli/main.js', import.meta.url));
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXED_NOW = '2028-01-01T00:00:00.000Z';

function readDoc(relativePath: string): string {
  return readFileSync(path.join(repoRoot, relativePath), 'utf8');
}

const AWS_KEY = 'AKIAZ7Q2W8N4R6T1Y3UP';
const GITHUB_TOKEN = 'ghp_FAKEFIXTURE0123456789abcdefgh';
const GENERIC_VALUE = 'FAKEVALUE_1234567890';
const PEM_HEADER = '-----BEGIN RSA PRIVATE KEY-----';
const PEM_BODY_LINE = 'MIIEowIBAAKCAQEAfakefakefakefakefakefakefakefake';
const PEM_BLOCK = PEM_HEADER + '\n' + PEM_BODY_LINE + '\n' + '-----END RSA PRIVATE KEY-----';
const PEM_222_BODY = 'MIIE' + 'A'.repeat(156);
const PEM_222 = PEM_HEADER + '\n' + PEM_222_BODY + '\n' + '-----END RSA PRIVATE KEY-----';
const RAW_SECRETS = [AWS_KEY, GITHUB_TOKEN, GENERIC_VALUE, PEM_BODY_LINE];

async function expectWardError(promise: Promise<unknown>): Promise<WardError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(WardError);
    return error as WardError;
  }
  throw new Error('Expected runTool to reject with WardError');
}

function expectNoRawSecrets(result: ToolRunResult, raws: readonly string[] = RAW_SECRETS): void {
  const serialized = serializeResult(result);
  for (const raw of raws) {
    expect(serialized, raw).not.toContain(raw);
  }
}

describe('generic_secret_scan', () => {
  let workDir = '';

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-generic-secrets-'));
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  function writeTarget(name: string, content: Buffer | string): string {
    const filePath = path.join(workDir, name);
    writeFileSync(filePath, content);
    return filePath;
  }

  function runScan(
    filePath: string,
    args?: JsonObject,
    options?: Parameters<typeof runTool>[1],
  ): Promise<ToolRunResult> {
    // Existing observation-focused tests keep output observation-only; rule
    // selection and default conclusion behavior are covered separately.
    const mergedArgs: JsonObject = { rules: 'none', ...(args ?? {}) };
    return runTool({ tool: 'generic_secret_scan', target: filePath, args: mergedArgs }, options);
  }

  it('registers both generic-file tools without changing generic_strings_extract', () => {
    expect(genericStringsAdapter.tools.map((tool) => tool.name)).toEqual([
      'generic_strings_extract',
      'generic_secret_scan',
    ]);
    const extract = genericStringsAdapter.tools[0]!;
    expect(extract.name).toBe('generic_strings_extract');
    expect(extract.readOnly).toBe(true);
    const secretScan = genericStringsAdapter.tools[1]!;
    expect(secretScan.name).toBe('generic_secret_scan');
    expect(secretScan.readOnly).toBe(true);
    expect(secretScan.inputSchema['additionalProperties']).toBe(false);
    expect(
      Object.keys(secretScan.inputSchema['properties'] as Record<string, unknown>).sort(),
    ).toEqual(['limit', 'maxBytes', 'maxResults', 'minLength', 'offset', 'rules']);
  });

  it('scans text/JSON-like files and emits masked location evidence with line and byte offsets', async () => {
    const content = [
      'aws = "' + AWS_KEY + '"',
      'const credentials = {',
      '  api_key: "' + GENERIC_VALUE + '",',
      '};',
      'github token ' + GITHUB_TOKEN,
      PEM_BLOCK,
      '',
    ].join('\n');
    const targetPath = writeTarget('config.json', content);
    const result = await runScan(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta).toMatchObject({
      tool: 'generic_secret_scan',
      adapter: 'generic-strings',
      target: {
        path: targetPath,
        kind: 'generic-file',
        adapter: 'generic-strings',
        sizeBytes: Buffer.byteLength(content),
        sha256: createHash('sha256').update(content).digest('hex'),
      },
    });
    expect(result.data).toEqual({
      scannedBytes: Buffer.byteLength(content),
      returned: 4,
      truncated: false,
      offset: 0,
      maxResults: 1000,
      maxBytes: 16777216,
      minLength: 4,
      binary: false,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(result.summary).toBe(
      '4 masked secret match(es) found in ' +
        String(Buffer.byteLength(content)) +
        ' scanned byte(s); 0 conclusion(s).',
    );
    expect(result.findings).toHaveLength(4);

    const awsOffset = content.indexOf(AWS_KEY);
    const genericOffset = content.indexOf('api_key');
    const githubOffset = content.indexOf(GITHUB_TOKEN);
    const pemOffset = content.indexOf(PEM_HEADER);

    const expected = [
      {
        patternId: 'aws-access-key',
        category: 'cloud-key',
        keyName: undefined,
        maskedValue: 'AKIA\u2026UP',
        offset: awsOffset,
        length: AWS_KEY.length,
        line: 1,
        column: awsOffset - content.lastIndexOf('\n', awsOffset - 1),
      },
      {
        patternId: 'generic-assignment',
        category: 'generic',
        keyName: 'api_key',
        maskedValue: 'FAKE\u202690',
        offset: genericOffset,
        length: content.indexOf('",', genericOffset) + 1 - genericOffset,
        line: 3,
        column: 3,
      },
      {
        patternId: 'github-token',
        category: 'token',
        keyName: undefined,
        maskedValue: 'ghp_\u2026gh',
        offset: githubOffset,
        length: GITHUB_TOKEN.length,
        line: 5,
        column: 'github token '.length + 1,
      },
      {
        patternId: 'private-key',
        category: 'private-key',
        keyName: undefined,
        maskedValue: PEM_HEADER + ' <redacted>',
        offset: pemOffset,
        length: PEM_BLOCK.length,
        line: 6,
        column: 1,
      },
    ];

    result.findings.forEach((finding, index) => {
      const spec = expected[index]!;
      expect(finding.id).toBe('generic_secret_scan:' + String(index + 1));
      expect(finding.findingType).toBe('observation');
      expect(finding.kind).toBe('secret.match');
      expect(finding.verification?.status).toBe('unverified');
      expect(finding.limitations.length).toBeGreaterThan(0);
      expect(finding.meta.tool).toBe('generic_secret_scan');
      expect(finding.meta.target.path).toBe(targetPath);
      expect(finding.data).toMatchObject({
        patternId: spec.patternId,
        category: spec.category,
        maskedValue: spec.maskedValue,
        offset: spec.offset,
        length: spec.length,
        line: spec.line,
        column: spec.column,
        binary: false,
      });
      if (spec.keyName !== undefined) {
        expect((finding.data as JsonObject)['keyName']).toBe(spec.keyName);
      } else {
        expect('keyName' in (finding.data as JsonObject)).toBe(false);
      }
      const evidence = finding.evidence[0]!;
      expect(evidence.kind).toBe('location');
      expect(evidence.source).toBe(targetPath);
      expect(evidence.offset).toBe(spec.offset);
      expect(evidence.length).toBe(spec.length);
      expect(evidence.location).toEqual({ line: spec.line, column: spec.column });
      expect((evidence.snippet ?? '').length).toBeLessThanOrEqual(200);
      expect(evidence.snippet).not.toContain(AWS_KEY);
      expect(evidence.snippet).not.toContain(GITHUB_TOKEN);
      expect(evidence.snippet).not.toContain(GENERIC_VALUE);
      expect(evidence.snippet).not.toContain(PEM_BODY_LINE);
    });

    expectNoRawSecrets(result);
    expect(serializeResult(result)).not.toContain('-----END RSA PRIVATE KEY-----');
    const serialized = serializeResult(result);
    expect(deserializeResult(serialized)).toEqual(result);
    expect(serializeResult(deserializeResult(serialized))).toBe(serialized);
  });

  it('scans binary files and emits printable string evidence with byte offsets', async () => {
    const content = Buffer.concat([
      Buffer.from([0x00, 0x01, 0x02]),
      Buffer.from('bin ' + AWS_KEY + ' '),
      Buffer.from([0x00, 0xff]),
      Buffer.from('token ' + GITHUB_TOKEN),
      Buffer.from([0x00]),
    ]);
    const targetPath = writeTarget('dump.bin', content);
    const result = await runScan(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toEqual({
      scannedBytes: content.length,
      returned: 2,
      truncated: false,
      offset: 0,
      maxResults: 1000,
      maxBytes: 16777216,
      minLength: 4,
      binary: true,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(result.findings).toHaveLength(2);
    const awsOffset = content.indexOf(Buffer.from(AWS_KEY));
    const githubOffset = content.indexOf(Buffer.from(GITHUB_TOKEN));
    const expected = [
      {
        patternId: 'aws-access-key',
        offset: awsOffset,
        length: AWS_KEY.length,
        mask: 'AKIA\u2026UP',
      },
      {
        patternId: 'github-token',
        offset: githubOffset,
        length: GITHUB_TOKEN.length,
        mask: 'ghp_\u2026gh',
      },
    ];
    result.findings.forEach((finding, index) => {
      const spec = expected[index]!;
      expect(finding.findingType).toBe('observation');
      expect(finding.kind).toBe('secret.match');
      expect(finding.verification?.status).toBe('unverified');
      expect(finding.data).toEqual({
        patternId: spec.patternId,
        category: spec.patternId === 'aws-access-key' ? 'cloud-key' : 'token',
        label: spec.patternId === 'aws-access-key' ? 'AWS access key id' : 'GitHub token',
        maskedValue: spec.mask,
        offset: spec.offset,
        length: spec.length,
        binary: true,
      });
      const evidence = finding.evidence[0]!;
      expect(evidence.kind).toBe('string');
      expect(evidence.offset).toBe(spec.offset);
      expect(evidence.length).toBe(spec.length);
      expect(evidence.location).toBeUndefined();
      expect((evidence.snippet ?? '').length).toBeLessThanOrEqual(200);
      expect(evidence.snippet ?? '').toMatch(/^[\x20-\x7e.…]+$/);
      expect(evidence.extra).toMatchObject({ patternId: spec.patternId, binary: true });
    });
    expectNoRawSecrets(result);
    expect(deserializeResult(serializeResult(result))).toEqual(result);
  });

  it('detects secrets and PEM blocks straddling the 64 KiB chunk boundary without false truncation', async () => {
    const padding = 'x'.repeat(65536 - 10) + '\n';
    const content =
      padding + AWS_KEY + '\n' + 'api_key: "' + GENERIC_VALUE + '"\n' + PEM_BLOCK + '\n';
    const targetPath = writeTarget('boundary.txt', content);
    const result = await runScan(targetPath);

    expect(AWS_KEY.length).toBe(20);
    expect(content.indexOf(AWS_KEY)).toBeLessThan(65536);
    expect(content.indexOf(AWS_KEY) + AWS_KEY.length).toBeGreaterThan(65536);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toMatchObject({
      scannedBytes: Buffer.byteLength(content),
      returned: 3,
      truncated: false,
      binary: false,
    });
    expect(result.findings.map((finding) => (finding.data as JsonObject)['patternId'])).toEqual([
      'aws-access-key',
      'generic-assignment',
      'private-key',
    ]);
    expect(result.findings[0]!.data).toMatchObject({
      offset: content.indexOf(AWS_KEY),
      length: AWS_KEY.length,
      maskedValue: 'AKIA\u2026UP',
      line: 2,
      column: 1,
    });
    expect(result.findings[1]!.data).toMatchObject({
      offset: content.indexOf('api_key'),
      keyName: 'api_key',
      maskedValue: 'FAKE\u202690',
      line: 3,
      column: 1,
    });
    const pemFinding = result.findings[2]!;
    expect(pemFinding.data).toMatchObject({
      offset: content.indexOf(PEM_HEADER),
      length: PEM_BLOCK.length,
      maskedValue: PEM_HEADER + ' <redacted>',
      line: 4,
      column: 1,
    });
    expect((pemFinding.evidence[0]!.snippet ?? '').length).toBeLessThanOrEqual(200);
    expectNoRawSecrets(result);
    expect(serializeResult(result)).not.toContain('-----END RSA PRIVATE KEY-----');
  });

  it('detects a PEM header split across the chunk boundary', async () => {
    const offsetBeforeBoundary = 16;
    const padding = 'y'.repeat(65536 - offsetBeforeBoundary) + '\n';
    const content = padding + PEM_BLOCK + '\n';
    const targetPath = writeTarget('boundary-pem.txt', content);
    const result = await runScan(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toMatchObject({ returned: 1, truncated: false, binary: false });
    const finding = result.findings[0]!;
    expect(finding.data).toMatchObject({
      patternId: 'private-key',
      offset: content.indexOf(PEM_HEADER),
      length: PEM_BLOCK.length,
      maskedValue: PEM_HEADER + ' <redacted>',
      line: 2,
      column: 1,
    });
    expectNoRawSecrets(result);
  });

  it('reports multiple PEM blocks and merges adjacent unterminated headers with truncation', async () => {
    const ecBlock =
      '-----BEGIN EC PRIVATE KEY-----\nZZZZfakebodyline\n-----END EC PRIVATE KEY-----';
    const targetPath = writeTarget('keys.txt', PEM_BLOCK + '\n' + ecBlock + '\n');
    const result = await runScan(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.findings).toHaveLength(2);
    expect(result.findings[0]!.data).toMatchObject({
      patternId: 'private-key',
      offset: 0,
      length: PEM_BLOCK.length,
      maskedValue: PEM_HEADER + ' <redacted>',
    });
    expect(result.findings[1]!.data).toMatchObject({
      patternId: 'private-key',
      offset: PEM_BLOCK.length + 1,
      length: ecBlock.length,
      maskedValue: '-----BEGIN EC PRIVATE KEY----- <redacted>',
    });
    expectNoRawSecrets(result, [...RAW_SECRETS, 'ZZZZfakebodyline']);

    const unterminated = [
      '-----BEGIN PRIVATE KEY-----',
      '-----BEGIN RSA PRIVATE KEY-----',
      'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=',
      '',
    ].join('\n');
    const mergedPath = writeTarget('merged.pem', unterminated);
    const merged = await runScan(mergedPath);
    expect(validateToolRunResult(merged)).toEqual(merged);
    expect(merged.findings).toHaveLength(1);
    expect(merged.data?.['truncated']).toBe(true);
    expect(merged.limitations.join('\n')).toContain(
      'Adjacent unterminated private-key headers were merged',
    );
    expect(serializeResult(merged)).not.toContain('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=');
  });

  it('finds a secret crossing a limit or maxBytes cut on continuation without missing or duplicating matches', async () => {
    const crossingKey = 'AKIAZ7Q2W8N4R6T1Y3UP';
    const content = 'x'.repeat(1000) + ' ' + crossingKey;
    expect(content.indexOf(crossingKey)).toBe(1001);
    const targetPath = writeTarget('continuation-limit.txt', content);
    const cut = 1011;

    const byLimit = await runScan(targetPath, { limit: cut });
    expect(byLimit.findings).toEqual([]);
    expect(byLimit.data).toMatchObject({ truncated: true, returned: 0 });
    const limitLimitation = byLimit.limitations.join('\n');
    expect(limitLimitation).toContain('limit=' + String(cut));
    const limitOffset = /Use offset=(\d+)/.exec(limitLimitation);
    expect(limitOffset?.[1]).toBe(String(cut));
    expect(limitLimitation).toContain('look back up to 65536 bytes before offset');
    const limitFollowUp = await runScan(targetPath, { offset: Number(limitOffset![1]) });
    expect(limitFollowUp.data).toMatchObject({ truncated: false, returned: 1, offset: cut });
    expect(limitFollowUp.findings).toHaveLength(1);
    expect(limitFollowUp.findings[0]!.data).toMatchObject({
      patternId: 'aws-access-key',
      maskedValue: 'AKIA\u2026UP',
      offset: 1001,
      length: crossingKey.length,
      line: 1,
      column: 1002,
    });
    expectNoRawSecrets(limitFollowUp);

    const byMaxBytes = await runScan(targetPath, { maxBytes: cut });
    expect(byMaxBytes.findings).toEqual([]);
    expect(byMaxBytes.data).toMatchObject({ truncated: true, returned: 0 });
    const maxBytesLimitation = byMaxBytes.limitations.join('\n');
    expect(maxBytesLimitation).toContain('maxBytes=' + String(cut));
    const maxBytesOffset = /Use offset=(\d+)/.exec(maxBytesLimitation);
    expect(maxBytesOffset?.[1]).toBe(String(cut));
    const maxBytesFollowUp = await runScan(targetPath, { offset: Number(maxBytesOffset![1]) });
    expect(maxBytesFollowUp.findings).toHaveLength(1);
    expect(maxBytesFollowUp.findings[0]!.data).toMatchObject({
      patternId: 'aws-access-key',
      maskedValue: 'AKIA\u2026UP',
      offset: 1001,
      length: crossingKey.length,
    });
    expectNoRawSecrets(maxBytesFollowUp);
  });

  it('does not repeat earlier matches when continuing past a cut', async () => {
    const earlyKey = 'AKIAZ7Q2W8N4R6T1Y3UQ';
    const crossingKey = 'AKIAZ7Q2W8N4R6T1Y3UP';
    const content = earlyKey + ' ' + 'x'.repeat(1000) + ' ' + crossingKey;
    const crossingOffset = content.indexOf(crossingKey);
    const cut = crossingOffset + 10;
    const targetPath = writeTarget('continuation-no-duplicate.txt', content);

    const first = await runScan(targetPath, { limit: cut });
    expect(first.findings).toHaveLength(1);
    expect(first.findings[0]!.data).toMatchObject({
      patternId: 'aws-access-key',
      maskedValue: 'AKIA\u2026UQ',
      offset: 0,
    });
    expect(first.data?.['truncated']).toBe(true);
    const offsetMatch = /Use offset=(\d+)/.exec(first.limitations.join('\n'));
    expect(offsetMatch?.[1]).toBe(String(cut));

    const continuation = await runScan(targetPath, { offset: Number(offsetMatch![1]) });
    expect(continuation.findings).toHaveLength(1);
    expect(continuation.findings[0]!.data).toMatchObject({
      patternId: 'aws-access-key',
      maskedValue: 'AKIA\u2026UP',
      offset: crossingOffset,
    });
    expect(continuation.data?.['offset']).toBe(cut);
    expectNoRawSecrets(continuation, [earlyKey, crossingKey]);

    const maxBytesFirst = await runScan(targetPath, { maxBytes: cut });
    expect(maxBytesFirst.findings).toHaveLength(1);
    expect(maxBytesFirst.findings[0]!.data).toMatchObject({ maskedValue: 'AKIA\u2026UQ' });
    const maxBytesOffset = /Use offset=(\d+)/.exec(maxBytesFirst.limitations.join('\n'));
    const maxBytesContinuation = await runScan(targetPath, {
      offset: Number(maxBytesOffset![1]),
    });
    expect(maxBytesContinuation.findings).toHaveLength(1);
    expect(maxBytesContinuation.findings[0]!.data).toMatchObject({
      maskedValue: 'AKIA\u2026UP',
      offset: crossingOffset,
    });
  });

  it('masks all sensitive-key assignments in snippets/output while preserving placeholders', async () => {
    const content = [
      'API_TOKEN=SuperSecret12345; DB_PASSWORD=abcdefghijkl',
      'API_KEY=AnotherSecret67890 DB_PASSWORD="supersecretpassword"',
      'AUTH_TOKEN=ShortSecret999 DB_PASSWORD=abc',
      'ACCESS_TOKEN=SessionCheck12345 DB_PASSWORD=${DB_PASSWORD} API_KEY=$(cat)',
      '',
    ].join('\n');
    const targetPath = writeTarget('snippet-redaction.txt', content);
    const result = await runScan(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.findings).toHaveLength(7);
    expect(result.findings.map((finding) => (finding.data as JsonObject)['keyName'])).toEqual([
      'API_TOKEN',
      'DB_PASSWORD',
      'API_KEY',
      'DB_PASSWORD',
      'AUTH_TOKEN',
      'DB_PASSWORD',
      'ACCESS_TOKEN',
    ]);
    const serialized = serializeResult(result);
    for (const raw of [
      'SuperSecret12345',
      'abcdefghijkl',
      'AnotherSecret67890',
      'supersecretpassword',
      'ShortSecret999',
      'SessionCheck12345',
    ]) {
      expect(serialized, raw).not.toContain(raw);
    }
    expect(serialized).not.toMatch(/DB_PASSWORD=abc\b/);
    expect(serialized).toContain('DB_PASSWORD=abcd\u2026kl');
    expect(serialized).toContain('DB_PASSWORD=\\"supe\u2026rd\\"');
    expect(serialized).toContain('DB_PASSWORD=<redacted>');
    expect(serialized).toContain('DB_PASSWORD=${DB_PASSWORD}');
    expect(serialized).toContain('API_KEY=$(cat)');
    for (const finding of result.findings) {
      const snippet = finding.evidence[0]!.snippet ?? '';
      expect(snippet.length).toBeLessThanOrEqual(200);
      expect(snippet).not.toContain('abcdefghijkl');
      expect(snippet).not.toContain('supersecretpassword');
      expect(snippet).not.toMatch(/DB_PASSWORD=abc\b/);
    }
    expect(deserializeResult(serialized)).toEqual(result);
  });

  it('uses extended sensitive-assignment redaction for meta and validation/execute errors', async () => {
    const secretName = 'API_TOKEN=SuperSecret12345';
    const readablePath = writeTarget(secretName, 'api_key: "' + GENERIC_VALUE + '"\n');
    const expectedPath = path.join(workDir, 'API_TOKEN=Supe\u202645');
    const result = await runScan(readablePath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target.path).toBe(expectedPath);
    expect(result.findings.length).toBeGreaterThan(0);
    for (const finding of result.findings) {
      expect(finding.meta.target.path).toBe(expectedPath);
      expect(finding.evidence[0]!.source).toBe(expectedPath);
    }
    expectNoRawSecrets(result, ['SuperSecret12345', secretName]);
    expect(serializeResult(result)).not.toContain('SuperSecret12345');

    const missingSecretPath = path.join(workDir, 'missing', secretName);
    const missingError = await expectWardError(runScan(missingSecretPath));
    expect(missingError.code).toBe('TARGET_NOT_FOUND');
    expect(JSON.stringify(errorPayload(missingError))).not.toContain('SuperSecret12345');
    expect(JSON.stringify(errorPayload(missingError))).toContain('API_TOKEN=Supe\u202645');

    const validation = await genericStringsAdapter.validateTarget({
      path: missingSecretPath,
      kind: 'generic-file',
      raw: missingSecretPath,
    });
    expect(validation.ok).toBe(false);
    if (!validation.ok) {
      const validationError = validation.error;
      expect(validationError.code).toBe('TARGET_REJECTED');
      expect(JSON.stringify(errorPayload(validationError))).not.toContain('SuperSecret12345');
      expect(JSON.stringify(errorPayload(validationError))).toContain('API_TOKEN=Supe\u202645');
    }

    let executeError: unknown;
    try {
      await genericStringsAdapter.execute('generic_secret_scan', {
        target: {
          path: missingSecretPath,
          kind: 'generic-file',
          adapter: 'generic-strings',
        },
        args: {},
        timestamp: FIXED_NOW,
      });
    } catch (error) {
      executeError = error;
    }
    expect(executeError).toBeInstanceOf(WardError);
    const execWardError = executeError as WardError;
    expect(execWardError.code).toBe('TARGET_REJECTED');
    expect(execWardError.hint).toBeTruthy();
    expect(JSON.stringify(errorPayload(execWardError))).not.toContain('SuperSecret12345');
    expect(JSON.stringify(errorPayload(execWardError))).toContain('API_TOKEN=Supe\u202645');

    const lockedPath = writeTarget(secretName, 'api_key: "' + GENERIC_VALUE + '"\n');
    chmodSync(lockedPath, 0o000);
    try {
      const lockedError = await expectWardError(runScan(lockedPath));
      expect(lockedError.code).toBe('TARGET_REJECTED');
      expect(JSON.stringify(errorPayload(lockedError))).not.toContain('SuperSecret12345');
      expect(JSON.stringify(errorPayload(lockedError))).toContain('API_TOKEN=Supe\u202645');
    } finally {
      chmodSync(lockedPath, 0o644);
    }
  });

  it('keeps left context at window starts so boundary word matches do not false-positive', async () => {
    const content = Buffer.alloc(200 * 1024, 0x61);
    // 'api_key' starts exactly at 131072 (a 64 KiB window start) preceded by x.
    Buffer.from('xapi_key: "' + GENERIC_VALUE + '"', 'latin1').copy(content, 131071);
    const realKey = 'AKIAZ7Q2W8N4R6T1Y3UP';
    Buffer.from(' ' + realKey + ' ', 'latin1').copy(content, 196699);
    const targetPath = writeTarget('window-context.bin', content);
    const result = await runScan(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.data).toMatchObject({ truncated: false, returned: 1, binary: false });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.data).toMatchObject({
      patternId: 'aws-access-key',
      maskedValue: 'AKIA\u2026UP',
      offset: 196700,
      length: realKey.length,
    });
    expect(
      result.findings.some((finding) => (finding.data as JsonObject)['offset'] === 131072),
    ).toBe(false);
  });

  it('detects and masks quoted/JSON sensitive-key assignments including short values', async () => {
    const raw = [
      '{"aws_key":"AKIAZ7Q2W8N4R6T1Y3UP","api_token":"SuperSecret12345",',
      '"password":"short","aws_secret_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEFIXTURE",',
      '"nested":{"api_key":"short2"}}',
    ].join('');
    const targetPath = writeTarget('secrets.json', raw);
    const result = await runScan(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.findings).toHaveLength(5);
    const dataList = result.findings.map((finding) => finding.data as JsonObject);
    expect(dataList).toMatchObject([
      { patternId: 'aws-access-key', maskedValue: 'AKIA\u2026UP' },
      {
        patternId: 'generic-assignment',
        keyName: 'api_token',
        maskedValue: 'Supe\u202645',
      },
      { patternId: 'generic-assignment', keyName: 'password', maskedValue: '<redacted>' },
      {
        patternId: 'generic-assignment',
        keyName: 'aws_secret_key',
        maskedValue: 'wJal\u2026RE',
      },
      { patternId: 'generic-assignment', keyName: 'api_key', maskedValue: '<redacted>' },
    ]);
    for (const finding of result.findings) {
      const snippet = finding.evidence[0]!.snippet ?? '';
      expect(snippet.length).toBeLessThanOrEqual(200);
      expect(snippet).not.toContain('SuperSecret12345');
      expect(snippet).not.toContain('wJalrXUtnFEMI');
      expect(snippet).not.toContain('short2');
      expect(snippet).not.toContain('"short"');
    }
    const serialized = serializeResult(result);
    for (const rawValue of [
      'SuperSecret12345',
      'wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEFIXTURE',
      'short2',
    ]) {
      expect(serialized, rawValue).not.toContain(rawValue);
    }
    expect(serialized).not.toContain('"short"');
    expect(serialized).not.toContain('\\"short\\"');
    expect(serialized).not.toContain('short');
    expect(deserializeResult(serialized)).toEqual(result);
  });

  it('does not emit partial variable-length assignments at a limit/maxBytes cut and continues once', async () => {
    const assignment = 'API_TOKEN=SuperSecret12345';
    expect(assignment.length).toBe(26);
    const content = assignment + '\n';
    const targetPath = writeTarget('truncated-assignment.txt', content);
    for (const args of [{ limit: 18 }, { maxBytes: 18 }]) {
      const first = await runScan(targetPath, args);
      expect(first.findings).toEqual([]);
      expect(first.data).toMatchObject({ truncated: true, returned: 0 });
      const limitation = first.limitations.join('\n');
      expect(limitation).toContain('matches continuing past the cut are deferred');
      const offsetMatch = /Use offset=(\d+)/.exec(limitation);
      expect(offsetMatch?.[1]).toBe('18');
      const continuation = await runScan(targetPath, { offset: Number(offsetMatch![1]) });
      expect(continuation.data).toMatchObject({ truncated: false, returned: 1 });
      expect(continuation.findings).toHaveLength(1);
      expect(continuation.findings[0]!.data).toMatchObject({
        patternId: 'generic-assignment',
        keyName: 'API_TOKEN',
        offset: 0,
        length: assignment.length,
        maskedValue: 'Supe\u202645',
      });
      expect(continuation.findings[0]!.evidence[0]!.length).toBe(assignment.length);
      const combinedKeys = [...first.findings, ...continuation.findings].map((finding) => {
        const data = finding.data as JsonObject;
        return `${String(data['patternId'])}:${String(data['offset'])}`;
      });
      expect(new Set(combinedKeys).size).toBe(combinedKeys.length);
      expectNoRawSecrets(continuation, ['SuperSecret12345']);
    }
  });

  it('reports a PEM block crossing a limit/maxBytes cut once with full length on continuation', async () => {
    const bodyOffset = PEM_BLOCK.indexOf(PEM_BODY_LINE);
    const cut = bodyOffset + Math.floor(PEM_BODY_LINE.length / 2);
    const content = PEM_BLOCK + '\n';
    const targetPath = writeTarget('truncated-pem.pem', content);
    for (const args of [{ limit: cut }, { maxBytes: cut }]) {
      const first = await runScan(targetPath, args);
      expect(first.findings).toEqual([]);
      expect(first.data).toMatchObject({ truncated: true, returned: 0 });
      const offsetMatch = /Use offset=(\d+)/.exec(first.limitations.join('\n'));
      expect(offsetMatch?.[1]).toBe(String(cut));
      const continuation = await runScan(targetPath, { offset: Number(offsetMatch![1]) });
      expect(continuation.data).toMatchObject({ truncated: false, returned: 1 });
      expect(continuation.findings).toHaveLength(1);
      expect(continuation.findings[0]!.data).toMatchObject({
        patternId: 'private-key',
        offset: 0,
        length: PEM_BLOCK.length,
        maskedValue: PEM_HEADER + ' <redacted>',
      });
      expect(continuation.findings[0]!.evidence[0]!.offset).toBe(0);
      expect(continuation.findings[0]!.evidence[0]!.length).toBe(PEM_BLOCK.length);
      const combinedKeys = [...first.findings, ...continuation.findings].map((finding) => {
        const data = finding.data as JsonObject;
        return `${String(data['patternId'])}:${String(data['offset'])}`;
      });
      expect(new Set(combinedKeys).size).toBe(combinedKeys.length);
      expect(serializeResult(continuation)).not.toContain(PEM_BODY_LINE);
      expect(serializeResult(continuation)).not.toContain('-----END RSA PRIVATE KEY-----');
    }
  });

  it('reports complete matches ending exactly at a limit/maxBytes cut and does not repeat them on continuation', async () => {
    expect(PEM_222.length).toBe(222);
    const cases = [
      {
        name: 'aws-at-cut.bin',
        content: ' ' + AWS_KEY + '\n',
        cut: 21,
        offset: 1,
        length: AWS_KEY.length,
        patternId: 'aws-access-key',
        keyName: undefined,
        maskedValue: 'AKIA\u2026UP',
      },
      {
        name: 'assignment-at-cut.txt',
        content: 'API_TOKEN=SuperSecret12345\n',
        cut: 26,
        offset: 0,
        length: 26,
        patternId: 'generic-assignment',
        keyName: 'API_TOKEN',
        maskedValue: 'Supe\u202645',
      },
      {
        name: 'pem-at-cut.pem',
        content: PEM_222 + '\n',
        cut: 222,
        offset: 0,
        length: PEM_222.length,
        patternId: 'private-key',
        keyName: undefined,
        maskedValue: PEM_HEADER + ' <redacted>',
      },
    ];
    for (const testCase of cases) {
      const targetPath = writeTarget(testCase.name, testCase.content);
      for (const args of [{ limit: testCase.cut }, { maxBytes: testCase.cut }]) {
        const first = await runScan(targetPath, args);
        expect(first.findings, JSON.stringify(args)).toHaveLength(1);
        expect(first.data, JSON.stringify(args)).toMatchObject({ truncated: true, returned: 1 });
        expect(first.findings[0]!.data).toMatchObject({
          patternId: testCase.patternId,
          offset: testCase.offset,
          length: testCase.length,
          maskedValue: testCase.maskedValue,
        });
        if (testCase.keyName !== undefined) {
          expect((first.findings[0]!.data as JsonObject)['keyName']).toBe(testCase.keyName);
        }
        const firstLimitation = first.limitations.join('\n');
        const offsetMatch = /Use offset=(\d+)/.exec(firstLimitation);
        expect(offsetMatch?.[1]).toBe(String(testCase.cut));
        expect(firstLimitation).toContain('Complete matches ending at the cut are reported here');

        const continuation = await runScan(targetPath, { offset: Number(offsetMatch![1]) });
        expect(continuation.findings, JSON.stringify(args)).toEqual([]);
        expect(continuation.data).toMatchObject({ truncated: false, returned: 0 });
        const combinedKeys = [...first.findings, ...continuation.findings].map((finding) => {
          const data = finding.data as JsonObject;
          return `${String(data['patternId'])}:${String(data['offset'])}`;
        });
        expect(new Set(combinedKeys).size).toBe(1);
        expect(combinedKeys).toHaveLength(1);
        expect(serializeResult(first)).not.toContain(testCase.content.trim());
      }
    }
  });

  it('defers PEM blocks cut anywhere at 193..221 to one full continuation finding for limit and maxBytes', async () => {
    expect(PEM_222.length).toBe(222);
    const content = PEM_222 + '\n';
    const targetPath = writeTarget('pem-222.pem', content);
    const cuts: number[] = [];
    for (let cut = 193; cut <= 221; cut += 1) cuts.push(cut);

    for (const mode of ['limit', 'maxBytes'] as const) {
      for (const cut of cuts) {
        const args: JsonObject = mode === 'limit' ? { limit: cut } : { maxBytes: cut };
        const first = await runScan(targetPath, args);
        expect(first.findings, `${mode}=${cut}`).toEqual([]);
        expect(first.data, `${mode}=${cut}`).toMatchObject({ truncated: true, returned: 0 });
        const offsetMatch = /Use offset=(\d+)/.exec(first.limitations.join('\n'));
        expect(offsetMatch?.[1], `${mode}=${cut}`).toBe(String(cut));

        const continuation = await runScan(targetPath, { offset: Number(offsetMatch![1]) });
        expect(continuation.findings, `${mode}=${cut}`).toHaveLength(1);
        expect(continuation.findings[0]!.data, `${mode}=${cut}`).toMatchObject({
          patternId: 'private-key',
          offset: 0,
          length: PEM_222.length,
          maskedValue: PEM_HEADER + ' <redacted>',
        });
        const combinedKeys = [...first.findings, ...continuation.findings].map((finding) => {
          const data = finding.data as JsonObject;
          return `${String(data['patternId'])}:${String(data['offset'])}`;
        });
        expect(new Set(combinedKeys).size, `${mode}=${cut}`).toBe(1);
        expect(combinedKeys, `${mode}=${cut}`).toHaveLength(1);
        expect(serializeResult(continuation), `${mode}=${cut}`).not.toContain(PEM_222_BODY);
      }
    }
  });

  it('honours offset, limit and maxBytes with truncation limitations and continuation offsets', async () => {
    const content =
      'first ' + AWS_KEY + '\n' + 'z'.repeat(200) + '\n' + 'second ' + GITHUB_TOKEN + '\n';
    const firstOffset = content.indexOf(AWS_KEY);
    const secondOffset = content.indexOf(GITHUB_TOKEN);

    const full = await runScan(writeTarget('caps.txt', content));
    expect(full.data).toMatchObject({ truncated: false, returned: 2 });
    expect(full.findings[0]!.data).toMatchObject({
      offset: firstOffset,
      length: AWS_KEY.length,
      line: 1,
      column: 7,
    });
    expect(full.findings[1]!.data).toMatchObject({
      offset: secondOffset,
      length: GITHUB_TOKEN.length,
      line: 3,
      column: 8,
    });

    const slicedPath = writeTarget('slice.txt', content);
    const sliced = await runScan(slicedPath, { offset: firstOffset, limit: 25 });
    expect(sliced.data).toMatchObject({ truncated: true, returned: 1, offset: firstOffset });
    expect(sliced.findings[0]!.data).toMatchObject({ offset: firstOffset, line: 1, column: 7 });
    expect(sliced.limitations.join('\n')).toContain('limit=25');
    expect(sliced.limitations.join('\n')).toContain('Use offset=' + String(firstOffset + 25));
    expectNoRawSecrets(sliced);

    const completeSlice = await runScan(slicedPath, { offset: firstOffset, limit: 500 });
    expect(completeSlice.data?.['truncated']).toBe(false);
    expect(completeSlice.data?.['returned']).toBe(2);

    const maxBytesValue = firstOffset + AWS_KEY.length + 10;
    expect(maxBytesValue).toBeLessThan(secondOffset);
    const capped = await runScan(slicedPath, { maxBytes: maxBytesValue });
    expect(capped.data).toMatchObject({ truncated: true, returned: 1 });
    expect(capped.limitations.join('\n')).toContain('maxBytes=' + String(maxBytesValue));
    const maxBytesMatch = /Use offset=(\d+)/.exec(capped.limitations.join('\n'));
    expect(maxBytesMatch).not.toBeNull();
    const nextOffset = Number(maxBytesMatch![1]);
    expect(nextOffset).toBe(maxBytesValue);
    const followUp = await runScan(slicedPath, { offset: nextOffset });
    expect(followUp.findings.map((finding) => (finding.data as JsonObject)['patternId'])).toEqual([
      'github-token',
    ]);
    expect((followUp.findings[0]!.data as JsonObject)['line']).toBe(3);
  });

  it('caps results at maxResults and continues from the reported offset', async () => {
    const content = [AWS_KEY, GITHUB_TOKEN, 'AKIAZ7Q2W8N4R6T1Y3UQ', ''].join('\n');
    const targetPath = writeTarget('many.txt', content);
    const capped = await runScan(targetPath, { maxResults: 2 });

    expect(validateToolRunResult(capped)).toEqual(capped);
    expect(capped.data).toMatchObject({ truncated: true, returned: 2, maxResults: 2 });
    expect(capped.findings).toHaveLength(2);
    expect(capped.findings[0]!.data).toMatchObject({ maskedValue: 'AKIA\u2026UP' });
    expect(capped.findings[1]!.data).toMatchObject({ maskedValue: 'ghp_\u2026gh' });
    const limitation = capped.limitations.join('\n');
    expect(limitation).toContain('maxResults=2');
    const offsetMatch = /Use offset=(\d+)/.exec(limitation);
    expect(offsetMatch).not.toBeNull();
    const followUp = await runScan(targetPath, { offset: Number(offsetMatch![1]) });
    expect(followUp.findings).toHaveLength(1);
    expect(followUp.findings[0]!.data).toMatchObject({ maskedValue: 'AKIA\u2026UQ' });
    expectNoRawSecrets(capped, [AWS_KEY, GITHUB_TOKEN, 'AKIAZ7Q2W8N4R6T1Y3UQ']);

    const exact = await runScan(targetPath, { maxResults: 3 });
    expect(exact.data).toMatchObject({ truncated: false, returned: 3 });
    expect(exact.limitations.join('\n')).not.toContain('Secret findings were capped at maxResults');
  });

  it('emits one effective continuation offset when maxResults and range caps both fire', async () => {
    const keys = Array.from({ length: 50 }, (_, index) => 'AKIA' + String(index).padStart(16, '0'));
    const content = keys.join('\n') + '\n';
    const targetPath = writeTarget('cap-range-50.txt', content);

    for (const capArgs of [{ limit: 200 }, { maxBytes: 200 }] as const) {
      let offset = 0;
      let first = true;
      let rounds = 0;
      const collected = new Map<string, number>();
      for (;;) {
        const args: JsonObject = { maxResults: 3, ...capArgs };
        if (offset > 0) args['offset'] = offset;
        const result = await runScan(targetPath, args);
        const hints = [...result.limitations.join('\n').matchAll(/Use offset=(\d+)/g)].map(
          (match) => Number(match[1]),
        );
        if (first) {
          first = false;
          expect(result.findings).toHaveLength(3);
          expect(result.findings.map((finding) => (finding.data as JsonObject)['offset'])).toEqual([
            0, 21, 42,
          ]);
          expect(result.data?.['truncated']).toBe(true);
          expect(hints).toEqual([62]);
          const limitationsText = result.limitations.join('\n');
          expect(limitationsText).toContain('limit' in capArgs ? 'limit=200' : 'maxBytes=200');
          expect(limitationsText).toContain('do not jump directly to the range end');
          expect(limitationsText).not.toContain('Use offset=200');
        }
        for (const finding of result.findings) {
          const data = finding.data as JsonObject;
          const matchOffset = Number(data['offset']);
          const keyId = `${String(data['patternId'])}:${String(matchOffset)}`;
          expect(collected.has(keyId), keyId).toBe(false);
          collected.set(keyId, Number(data['length']));
          const keyIndex = matchOffset / 21;
          expect(Number.isInteger(keyIndex)).toBe(true);
          expect(data['maskedValue']).toBe('AKIA\u2026' + keys[keyIndex]!.slice(-2));
        }
        if (!result.data?.['truncated']) {
          expect(hints).toEqual([]);
          break;
        }
        expect(hints, result.limitations.join('\n')).toHaveLength(1);
        const next = hints[0]!;
        expect(next).toBeGreaterThan(offset);
        offset = next;
        rounds += 1;
        expect(rounds).toBeLessThan(100);
      }
      expect(collected.size).toBe(50);
      for (let index = 0; index < 50; index += 1) {
        expect(collected.has(`aws-access-key:${String(index * 21)}`)).toBe(true);
      }
    }

    // Without maxResults capping the range-only continuation semantics are unchanged.
    const rangeOnly = await runScan(targetPath, { limit: 200 });
    expect(rangeOnly.findings).toHaveLength(9);
    expect(rangeOnly.findings.map((finding) => (finding.data as JsonObject)['offset'])).toEqual([
      0, 21, 42, 63, 84, 105, 126, 147, 168,
    ]);
    expect(rangeOnly.data?.['truncated']).toBe(true);
    const rangeHints = [...rangeOnly.limitations.join('\n').matchAll(/Use offset=(\d+)/g)].map(
      (match) => Number(match[1]),
    );
    expect(rangeHints).toEqual([200]);
    const rangeContinuation = await runScan(targetPath, { offset: 200 });
    expect(rangeContinuation.findings).toHaveLength(41);
    expect(rangeContinuation.data?.['truncated']).toBe(false);
    const combinedKeys = new Set(
      [...rangeOnly.findings, ...rangeContinuation.findings].map((finding) => {
        const data = finding.data as JsonObject;
        return `${String(data['patternId'])}:${String(data['offset'])}`;
      }),
    );
    expect(combinedKeys.size).toBe(50);
  });

  it('filters matches shorter than minLength', async () => {
    const content = AWS_KEY + '\napi_key: "' + GENERIC_VALUE + '"\n';
    const targetPath = writeTarget('minlength.txt', content);
    const result = await runScan(targetPath, { minLength: 25 });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.data).toMatchObject({
      patternId: 'generic-assignment',
      keyName: 'api_key',
    });
    expect(result.data?.['minLength']).toBe(25);
  });

  it('detects extended sensitive-key assignments including unquoted API_TOKEN values', async () => {
    const content = [
      'API_TOKEN=super-secret-token-1',
      'password: "hunter2secret"',
      "aws_secret_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEFIXTURE'",
      'MAX_TOKENS=4096',
      'author: "audit-author-value"',
      'token = "changeme"',
      '',
    ].join('\n');
    const targetPath = writeTarget('assignments.ini', content);
    const result = await runScan(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.findings).toHaveLength(3);
    expect(
      result.findings.map((finding) => {
        const data = finding.data as JsonObject;
        return [data['keyName'], data['patternId'], data['maskedValue']];
      }),
    ).toEqual([
      ['API_TOKEN', 'generic-assignment', 'supe\u2026-1'],
      ['password', 'generic-assignment', 'hunt\u2026et'],
      ['aws_secret_key', 'generic-assignment', 'wJal\u2026RE'],
    ]);
    expect(result.findings[0]!.data).toMatchObject({
      offset: 0,
      length: 'API_TOKEN=super-secret-token-1'.length,
      line: 1,
      column: 1,
    });
    expect(result.findings[1]!.data).toMatchObject({
      offset: content.indexOf('password'),
      line: 2,
      column: 1,
    });
    expect(result.findings[2]!.data).toMatchObject({
      offset: content.indexOf('aws_secret_key'),
      line: 3,
      column: 1,
    });
    for (const finding of result.findings) {
      const snippet = finding.evidence[0]!.snippet ?? '';
      expect(snippet).not.toContain('super-secret-token-1');
      expect(snippet).not.toContain('hunter2secret');
      expect(snippet).not.toContain('wJalrXUtnFEMI');
    }
    expectNoRawSecrets(result, [
      'super-secret-token-1',
      'hunter2secret',
      'wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEFIXTURE',
    ]);
  });

  it('returns a valid empty result for empty files and offsets beyond EOF', async () => {
    const emptyPath = writeTarget('empty.txt', '');
    const empty = await runScan(emptyPath);
    expect(validateToolRunResult(empty)).toEqual(empty);
    expect(empty.findings).toEqual([]);
    expect(empty.data).toEqual({
      scannedBytes: 0,
      returned: 0,
      truncated: false,
      offset: 0,
      maxResults: 1000,
      maxBytes: 16777216,
      minLength: 4,
      binary: false,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(empty.summary).toBe(
      '0 masked secret match(es) found in 0 scanned byte(s); 0 conclusion(s).',
    );
    expect(empty.limitations).toEqual(genericStringsAdapter.tools[1]!.limitations);
    expect(deserializeResult(serializeResult(empty))).toEqual(empty);

    const beyond = await runScan(writeTarget('beyond.txt', 'nothing here'), { offset: 100 });
    expect(beyond.findings).toEqual([]);
    expect(beyond.data).toMatchObject({ scannedBytes: 0, returned: 0, truncated: false });
  });

  it('redacts secret-like target path labels in meta and evidence', async () => {
    const dir = path.join(workDir, 'secret-name');
    mkdirSync(dir);
    const targetPath = path.join(dir, AWS_KEY + '.log');
    writeFileSync(targetPath, 'api_key: "' + GENERIC_VALUE + '"\n');
    const result = await runScan(targetPath);
    const expectedPath = path.join(dir, 'AKIA\u2026UP.log');

    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.meta.target.path).toBe(expectedPath);
    expect(result.findings[0]!.meta.target.path).toBe(expectedPath);
    expect(result.findings[0]!.evidence[0]!.source).toBe(expectedPath);
    expectNoRawSecrets(result);
  });

  it('rejects invalid arguments with INVALID_ARGUMENT and actionable details', async () => {
    const targetPath = writeTarget('args.txt', 'nothing');
    for (const args of [
      { unknownOption: true },
      { maxResults: 0 },
      { maxResults: 1001 },
      { maxBytes: 0 },
      { offset: -1 },
      { limit: 0 },
      { minLength: 0 },
    ]) {
      const error = await expectWardError(runScan(targetPath, args));
      expect(error.code).toBe('INVALID_ARGUMENT');
      expect(error.hint).toBeTruthy();
      expect(error.details?.['tool']).toBe('generic_secret_scan');
    }
  });

  it('reports missing, non-file and unreadable targets with the shared WardError codes', async () => {
    const missing = path.join(workDir, 'missing.txt');
    const missingError = await expectWardError(runScan(missing));
    expect(missingError.code).toBe('TARGET_NOT_FOUND');
    expect(missingError.hint).toBe('Check the path and try again.');

    const dirPath = path.join(workDir, 'a-directory');
    mkdirSync(dirPath);
    const dirError = await expectWardError(runScan(dirPath));
    expect(dirError.code).toBe('TARGET_NOT_A_FILE');
    expect(dirError.hint).toBe('Pass a path to a regular file.');

    const lockedPath = writeTarget('locked.txt', 'api_key: "' + GENERIC_VALUE + '"');
    chmodSync(lockedPath, 0o000);
    try {
      const lockedError = await expectWardError(runScan(lockedPath));
      expect(lockedError.code).toBe('TARGET_REJECTED');
      expect(lockedError.hint).toBeTruthy();
      expect(serializeError(lockedError)).not.toContain(GENERIC_VALUE);
    } finally {
      chmodSync(lockedPath, 0o644);
    }
  });

  it('runs through the CLI with canonical JSON, human output and tool listing', async () => {
    const content = 'aws = "' + AWS_KEY + '"\napi_key: "' + GENERIC_VALUE + '"\n';
    const targetPath = writeTarget('cli-secret.txt', content);

    const json = spawnSync(
      process.execPath,
      [distCli, 'run', 'generic_secret_scan', '--target', targetPath, '--json'],
      { encoding: 'utf8' },
    );
    expect(json.status).toBe(0);
    expect(json.stderr).toBe('');
    expect(json.stdout.endsWith('\n')).toBe(true);
    expect(json.stdout.slice(0, -1)).not.toContain('\n');
    const parsed = deserializeResult(json.stdout.trim());
    expect(json.stdout.trim()).toBe(canonicalJson(parsed as unknown as JsonValue));
    expect(parsed.meta.tool).toBe('generic_secret_scan');
    expect(parsed.findings).toHaveLength(4);
    expect(parsed.findings.filter((finding) => finding.findingType === 'observation')).toHaveLength(
      2,
    );
    expect(parsed.findings.filter((finding) => finding.findingType === 'conclusion')).toHaveLength(
      2,
    );
    expect(parsed.data).toMatchObject({
      returned: 2,
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 2,
    });
    expect(json.stdout).not.toContain(AWS_KEY);
    expect(json.stdout).not.toContain(GENERIC_VALUE);

    const human = spawnSync(
      process.execPath,
      [distCli, 'run', 'generic_secret_scan', '--target', targetPath],
      { encoding: 'utf8' },
    );
    expect(human.status).toBe(0);
    expect(human.stderr).toBe('');
    expect(human.stdout).toContain('Tool: generic_secret_scan');
    expect(human.stdout).toContain('secret.match');
    expect(human.stdout).toContain('generic-secrets.cloud-key');
    expect(human.stdout).toContain('AKIA\u2026UP');
    expect(human.stdout).not.toContain(AWS_KEY);
    expect(human.stdout).not.toContain(GENERIC_VALUE);

    const targets = spawnSync(process.execPath, [distCli, 'targets', '--json'], {
      encoding: 'utf8',
    });
    expect(targets.status).toBe(0);
    const targetCatalog = JSON.parse(targets.stdout) as {
      targets: Array<{ kind: { id: string }; tools: string[] }>;
    };
    const genericFile = targetCatalog.targets.find((entry) => entry.kind.id === 'generic-file');
    expect(genericFile?.tools).toEqual(['generic_secret_scan', 'generic_strings_extract']);

    const tools = spawnSync(process.execPath, [distCli, 'tools', 'generic-file', '--json'], {
      encoding: 'utf8',
    });
    expect(tools.status).toBe(0);
    const toolCatalog = JSON.parse(tools.stdout) as {
      tools: Array<{ tool: { name: string } }>;
    };
    expect(toolCatalog.tools.map((entry) => entry.tool.name)).toEqual([
      'generic_secret_scan',
      'generic_strings_extract',
    ]);
    const humanTools = spawnSync(process.execPath, [distCli, 'tools'], { encoding: 'utf8' });
    expect(humanTools.status).toBe(0);
    expect(humanTools.stdout).toContain('generic_secret_scan');
  });
});

function errorPayload(error: WardError): Record<string, unknown> {
  return {
    code: error.code,
    message: error.message,
    hint: error.hint,
    details: error.details,
  };
}

function serializeError(error: WardError): string {
  return JSON.stringify(errorPayload(error));
}

describe('generic_secret_scan rule selection and generic-secrets conclusions (Phase 5 item #27)', () => {
  let workDir = '';

  beforeEach(() => {
    workDir = mkdtempSync(path.join(tmpdir(), 'ward-generic-secrets-rules-'));
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  function writeFile(name: string, content: string): string {
    const filePath = path.join(workDir, name);
    writeFileSync(filePath, content);
    return filePath;
  }

  function runRaw(filePath: string, args?: JsonObject): Promise<ToolRunResult> {
    return runTool(
      { tool: 'generic_secret_scan', target: filePath, ...(args ? { args } : {}) },
      { now: () => FIXED_NOW },
    );
  }

  const RAW_CONTENT = [
    'aws = "' + AWS_KEY + '"',
    'github token ' + GITHUB_TOKEN,
    PEM_BLOCK,
    'API_TOKEN=SuperSecret12345',
    '',
  ].join('\n');

  it('appends masked rule-backed conclusions after observations by default', async () => {
    const targetPath = writeFile('mixed.txt', RAW_CONTENT);
    const result = await runRaw(targetPath);
    expect(validateToolRunResult(result)).toEqual(result);
    const observations = result.findings.filter((finding) => finding.findingType === 'observation');
    const conclusions = result.findings.filter((finding) => finding.findingType === 'conclusion');
    expect(observations).toHaveLength(4);
    expect(conclusions).toHaveLength(4);
    expect(result.findings.slice(0, 4)).toEqual(observations);
    expect(result.findings.slice(4)).toEqual(conclusions);
    expect(observations.map((finding) => finding.id)).toEqual([
      'generic_secret_scan:1',
      'generic_secret_scan:2',
      'generic_secret_scan:3',
      'generic_secret_scan:4',
    ]);
    expect(conclusions.map((finding) => finding.id)).toEqual([
      'generic_secret_scan:rule:generic-secrets.private-key',
      'generic_secret_scan:rule:generic-secrets.cloud-key',
      'generic_secret_scan:rule:generic-secrets.token',
      'generic_secret_scan:rule:generic-secrets.generic-assignment',
    ]);
    expect(result.data).toMatchObject({
      returned: 4,
      rulePacks: [
        { id: 'website', version: '1.1.0' },
        { id: 'frontend', version: '1.0.0' },
        { id: 'electron', version: '1.0.0' },
        { id: 'server-config', version: '1.0.0' },
        { id: 'generic-secrets', version: '1.0.0' },
        { id: 'go-binary', version: '1.0.0' },
      ],
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 4,
    });
    expect(result.summary).toContain('4 masked secret match(es) found');
    expect(result.summary).toContain('4 conclusion(s).');
    expect(result.schemaVersion).toBe(1);

    const expectedByRule: Record<
      string,
      {
        severity: string;
        cwe: string[];
        confidence: number;
        observationId: string;
        ruleId: string;
        category: string;
      }
    > = {
      'generic-secrets.private-key': {
        severity: 'high',
        cwe: ['CWE-321'],
        confidence: 0.75,
        observationId: 'generic_secret_scan:3',
        ruleId: 'generic-secrets.private-key',
        category: 'private-key',
      },
      'generic-secrets.cloud-key': {
        severity: 'high',
        cwe: ['CWE-798'],
        confidence: 0.7,
        observationId: 'generic_secret_scan:1',
        ruleId: 'generic-secrets.cloud-key',
        category: 'cloud-key',
      },
      'generic-secrets.token': {
        severity: 'high',
        cwe: ['CWE-798'],
        confidence: 0.7,
        observationId: 'generic_secret_scan:2',
        ruleId: 'generic-secrets.token',
        category: 'token',
      },
      'generic-secrets.generic-assignment': {
        severity: 'medium',
        cwe: ['CWE-798'],
        confidence: 0.5,
        observationId: 'generic_secret_scan:4',
        ruleId: 'generic-secrets.generic-assignment',
        category: 'generic',
      },
    };
    for (const conclusion of conclusions) {
      const spec = expectedByRule[conclusion.rule?.id ?? ''];
      if (spec === undefined) throw new Error('Unexpected rule ' + String(conclusion.rule?.id));
      expect(conclusion.rule).toEqual({
        id: spec.ruleId,
        pack: 'generic-secrets',
        version: '1.0.0',
      });
      expect(conclusion.severity).toBe(spec.severity);
      expect(conclusion.cwe).toEqual(spec.cwe);
      expect(conclusion.confidence).toBe(spec.confidence);
      expect(conclusion.verification?.status).toBe('unverified');
      expect(conclusion.references).toEqual([spec.observationId]);
      expect(conclusion.limitations?.length ?? 0).toBeGreaterThan(0);
      expect(conclusion.remediation?.summary.trim().length).toBeGreaterThan(0);
      expect((conclusion.remediation?.links ?? []).length).toBeGreaterThan(0);
      const observation = observations.find((entry) => entry.id === spec.observationId)!;
      expect(conclusion.evidence).toEqual(observation.evidence);
      expect(conclusion.evidence).not.toBe(observation.evidence);
      expect(conclusion.data).toMatchObject({
        category: spec.category,
        maskedValue: (observation.data as JsonObject)['maskedValue'],
        offset: (observation.data as JsonObject)['offset'],
        length: (observation.data as JsonObject)['length'],
        binary: false,
      });
      expect(conclusion.title.trim().length).toBeGreaterThan(0);
      expect(conclusion.summary?.trim().length ?? 0).toBeGreaterThan(0);
    }
    const serialized = serializeResult(result);
    for (const raw of [AWS_KEY, GITHUB_TOKEN, PEM_BODY_LINE, 'SuperSecret12345']) {
      expect(serialized).not.toContain(raw);
    }
    expect(serialized).not.toContain('-----END RSA PRIVATE KEY-----');
    expect(deserializeResult(serialized)).toEqual(result);
  });

  it('supports rules:none, pack/rule/array selection and rejects unknown rules', async () => {
    const targetPath = writeFile('selection.txt', RAW_CONTENT);

    const none = await runRaw(targetPath, { rules: 'none' });
    expect(validateToolRunResult(none)).toEqual(none);
    expect(none.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(none.findings).toHaveLength(4);
    expect(none.data).toMatchObject({
      returned: 4,
      rulePacks: [],
      rulesEvaluated: 0,
      rulesMatched: 0,
    });
    expect(none.summary).toContain('0 conclusion(s).');

    const explicitDefault = await runRaw(targetPath, { rules: 'default' });
    const defaultResult = await runRaw(targetPath);
    expect(explicitDefault.findings).toEqual(defaultResult.findings);
    expect(explicitDefault.data).toEqual(defaultResult.data);

    const packOnly = await runRaw(targetPath, { rules: 'generic-secrets' });
    expect(packOnly.data).toMatchObject({
      rulePacks: [{ id: 'generic-secrets', version: '1.0.0' }],
      rulesEvaluated: 4,
      rulesMatched: 4,
    });
    expect(
      packOnly.findings.filter((finding) => finding.findingType === 'conclusion'),
    ).toHaveLength(4);

    const singleRule = await runRaw(targetPath, { rules: 'generic-secrets.token' });
    expect(singleRule.data).toMatchObject({
      rulePacks: [{ id: 'generic-secrets', version: '1.0.0' }],
      rulesEvaluated: 1,
      rulesMatched: 1,
    });
    expect(
      singleRule.findings
        .filter((finding) => finding.findingType === 'conclusion')
        .map((finding) => finding.id),
    ).toEqual(['generic_secret_scan:rule:generic-secrets.token']);

    const arrayRules = await runRaw(targetPath, {
      rules: ['generic-secrets.cloud-key', 'generic-secrets.private-key', 'generic-secrets'],
    });
    expect(arrayRules.data).toMatchObject({
      rulePacks: [{ id: 'generic-secrets', version: '1.0.0' }],
      rulesEvaluated: 4,
      rulesMatched: 4,
    });

    for (const args of [{ rules: 'no-such-rule' }, { rules: ['generic-secrets', 'nope'] }]) {
      const error = await expectWardError(runRaw(targetPath, args));
      expect(error.code).toBe('INVALID_ARGUMENT');
      expect(error.hint).toContain('generic-secrets');
      expect(error.hint).toContain('Available rule packs:');
      expect(error.details?.['availablePacks']).toEqual([
        'website',
        'frontend',
        'electron',
        'server-config',
        'generic-secrets',
        'go-binary',
      ]);
      expect(error.details?.['availableRules']).toEqual(BUILTIN_RULE_IDS);
    }
    for (const args of [{ rules: [] }, { rules: 42 }, { rules: '' }, { rules: [''] }]) {
      const error = await expectWardError(runRaw(targetPath, args));
      expect(error.code).toBe('INVALID_ARGUMENT');
      expect(error.hint).toBeTruthy();
    }
  });

  it('does not elevate short, placeholder, environment-reference or benign assignments to conclusions', async () => {
    const content = [
      '"auth": "true"',
      '"password": "short"',
      'token = "changeme"',
      'API_KEY = "${API_KEY}"',
      '"api_key": "example-placeholder"',
      '',
    ].join('\n');
    const targetPath = writeFile('benign.json', content);
    const result = await runRaw(targetPath);

    expect(validateToolRunResult(result)).toEqual(result);
    const observations = result.findings.filter((finding) => finding.findingType === 'observation');
    const conclusions = result.findings.filter((finding) => finding.findingType === 'conclusion');
    // Only the two quoted short sensitive assignments are observations; placeholders
    // and environment references are skipped by the detector.
    expect(observations).toHaveLength(2);
    expect(observations.map((finding) => finding.data)).toMatchObject([
      { patternId: 'generic-assignment', keyName: 'auth', maskedValue: '<redacted>' },
      { patternId: 'generic-assignment', keyName: 'password', maskedValue: '<redacted>' },
    ]);
    expect(conclusions).toEqual([]);
    expect(result.data).toMatchObject({
      returned: 2,
      rulesEvaluated: BUILTIN_RULE_COUNT,
      rulesMatched: 0,
    });
    expect(result.findings.every((finding) => finding.findingType === 'observation')).toBe(true);
    expect(result.findings.some((finding) => finding.severity === 'high')).toBe(false);
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('"auth": "true"');
    expect(serialized).not.toContain('"password": "short"');
    expect(serialized).not.toContain('changeme');
  });

  it('emits a medium heuristic conclusion for a long generic assignment without leaking it', async () => {
    const content = 'db_password: "ActualSecretValue123"\n';
    const targetPath = writeFile('assignment.txt', content);
    const result = await runRaw(targetPath);
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.findings).toHaveLength(2);
    expect(result.findings[0]?.findingType).toBe('observation');
    const conclusion = result.findings[1]!;
    expect(conclusion.id).toBe('generic_secret_scan:rule:generic-secrets.generic-assignment');
    expect(conclusion.rule).toEqual({
      id: 'generic-secrets.generic-assignment',
      pack: 'generic-secrets',
      version: '1.0.0',
    });
    expect(conclusion.severity).toBe('medium');
    expect(conclusion.confidence).toBe(0.5);
    expect(conclusion.cwe).toEqual(['CWE-798']);
    expect(conclusion.references).toEqual(['generic_secret_scan:1']);
    expect(conclusion.data).toMatchObject({
      patternId: 'generic-assignment',
      category: 'generic',
      keyName: 'db_password',
      maskedValue: 'Actu\u202623',
      binary: false,
    });
    const serialized = serializeResult(result);
    expect(serialized).not.toContain('ActualSecretValue123');
    expect(serialized).toContain('Actu\u202623');
  });

  it('supports binary matches with masked conclusions and rules selection through the CLI', async () => {
    const binaryContent = Buffer.concat([
      Buffer.from([0x00, 0x01]),
      Buffer.from('bin ' + AWS_KEY + ' '),
      Buffer.from([0x00]),
    ]);
    const binaryPath = path.join(workDir, 'dump.bin');
    writeFileSync(binaryPath, binaryContent);
    const binaryResult = await runRaw(binaryPath);
    expect(validateToolRunResult(binaryResult)).toEqual(binaryResult);
    expect(binaryResult.data).toMatchObject({ binary: true, returned: 1, rulesMatched: 1 });
    expect(binaryResult.findings).toHaveLength(2);
    const binaryConclusion = binaryResult.findings[1]!;
    expect(binaryConclusion.id).toBe('generic_secret_scan:rule:generic-secrets.cloud-key');
    expect(binaryConclusion.evidence[0]?.kind).toBe('string');
    expect(binaryConclusion.data).toMatchObject({ binary: true, maskedValue: 'AKIA\u2026UP' });
    expect(serializeResult(binaryResult)).not.toContain(AWS_KEY);

    const textPath = writeFile('cli-rules.txt', RAW_CONTENT);
    const noneCli = spawnSync(
      process.execPath,
      [
        distCli,
        'run',
        'generic_secret_scan',
        '--target',
        textPath,
        '--args',
        '{"rules":"none"}',
        '--json',
      ],
      { encoding: 'utf8' },
    );
    expect(noneCli.status).toBe(0);
    expect(noneCli.stderr).toBe('');
    const parsedNone = deserializeResult(noneCli.stdout.trim());
    expect(parsedNone.findings).toHaveLength(4);
    expect(parsedNone.findings.every((finding) => finding.findingType === 'observation')).toBe(
      true,
    );
    expect(parsedNone.data).toMatchObject({ rulesEvaluated: 0, rulePacks: [], rulesMatched: 0 });
    expect(noneCli.stdout).not.toContain(AWS_KEY);
    expect(noneCli.stdout).not.toContain('SuperSecret12345');

    const badCli = spawnSync(
      process.execPath,
      [
        distCli,
        'run',
        'generic_secret_scan',
        '--target',
        textPath,
        '--args',
        '{"rules":"no-such-rule"}',
        '--json',
      ],
      { encoding: 'utf8' },
    );
    expect(badCli.status).toBe(2);
    expect(badCli.stdout).toBe('');
    const errorPayload = JSON.parse(badCli.stderr) as {
      error: { code: string; hint: string; details?: { availablePacks?: string[] } };
    };
    expect(errorPayload.error.code).toBe('INVALID_ARGUMENT');
    expect(errorPayload.error.hint).toContain('generic-secrets');
    expect(errorPayload.error.details?.availablePacks).toContain('generic-secrets');
  });
});

describe('Phase 5 item #26 docs and catalog consistency', () => {
  it('registers the generic-secrets pack and generic_secret_scan on generic-file', () => {
    const packs = getBuiltinRulePacks();
    expect(packs.map((pack) => pack.id)).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
      'go-binary',
    ]);
    expect(Object.values(FACT_KINDS)).toHaveLength(32);

    const tools = listTools();
    expect(tools).toHaveLength(9);
    expect(tools.map((entry) => entry.tool.name)).toContain('generic_secret_scan');
    const secretScan = tools.find((entry) => entry.tool.name === 'generic_secret_scan');
    expect(secretScan?.adapterId).toBe('generic-strings');
    expect(secretScan?.targetKinds.map((kind) => kind.id)).toEqual(['generic-file']);

    const targets = listTargets();
    expect(targets).toHaveLength(8);
    const genericFile = targets.find((entry) => entry.kind.id === 'generic-file');
    expect(genericFile?.tools).toEqual(['generic_secret_scan', 'generic_strings_extract']);
  });

  it('documents Phase 5 item #26, QA-1 punctuation rules and the generic secret scan workflow', () => {
    const readme = readDoc('README.md');
    const agents = readDoc('AGENTS.md');
    const design = readDoc('docs/design.md');
    const contract = readDoc('docs/evidence-contract.md');
    const skill = readDoc('skills/ward/SKILL.md');
    const workflows = readDoc('skills/ward/references/workflows.md');
    const skillContract = readDoc('skills/ward/references/evidence-contract.md');

    for (const [name, doc] of [
      ['README.md', readme],
      ['AGENTS.md', agents],
      ['docs/design.md', design],
      ['docs/evidence-contract.md', contract],
      ['skills/ward/SKILL.md', skill],
      ['skills/ward/references/workflows.md', workflows],
      ['skills/ward/references/evidence-contract.md', skillContract],
    ] as Array<[string, string]>) {
      expect(doc.includes('generic_secret_scan'), name).toBe(true);
    }
    for (const needle of [
      'Phase 5 item #26',
      'extendedAssignments',
      'preserves trailing commas',
      '9 built-in tools',
      '### Phase 5 item #26',
      '## 16. Generic file secret scan conventions (Phase 5 item #26)',
      '15. **Generic secret scan',
      '## I. Generic file secret scan',
      '### 4.3 Phase 5 本地 generic secret scan evidence 约定',
    ]) {
      const haystack = [readme, agents, design, contract, skill, workflows, skillContract].join(
        '\n',
      );
      expect(haystack.includes(needle), needle).toBe(true);
    }
    expect(contract).toContain('preserves trailing commas');
    expect(contract).toContain('extendedAssignments');
    expect(contract).toContain('look back up to 64 KiB before `offset`');
    expect(contract).toContain('512 bytes of left context');
    expect(contract).toContain('every non-placeholder sensitive-key assignment');
    expect(contract).toContain('exactly once per `patternId` + `offset`');
    expect(contract).toContain('64 KiB of lookahead past `rangeEnd`');
    expect(contract).toContain(
      'a complete match ending exactly at the cut is reported in the first scan and suppressed on continuation',
    );
    expect(design).toContain('512 bytes of left context');
    expect(design).toContain('lookahead past `rangeEnd`');
    expect(workflows).toContain('## I. Generic file secret scan');
    expect(workflows).toContain('续扫 lookbehind');
    expect(skillContract).toContain('### 4.3 Phase 5 本地 generic secret scan evidence 约定');
    expect(skillContract).toContain('续扫 lookbehind');
    expect(skillContract).toContain('redaction 模式对敏感键赋值一律掩码');
  });

  it('documents Phase 5 item #27, the generic-secrets pack and its rule table', () => {
    const readme = readDoc('README.md');
    const agents = readDoc('AGENTS.md');
    const design = readDoc('docs/design.md');
    const contract = readDoc('docs/evidence-contract.md');
    const skill = readDoc('skills/ward/SKILL.md');
    const workflows = readDoc('skills/ward/references/workflows.md');
    const skillContract = readDoc('skills/ward/references/evidence-contract.md');
    for (const [name, doc] of [
      ['README.md', readme],
      ['AGENTS.md', agents],
      ['docs/design.md', design],
      ['docs/evidence-contract.md', contract],
      ['skills/ward/SKILL.md', skill],
      ['skills/ward/references/workflows.md', workflows],
      ['skills/ward/references/evidence-contract.md', skillContract],
    ] as Array<[string, string]>) {
      expect(doc.includes('generic-secrets'), name).toBe(true);
      expect(doc.includes('Phase 5 item #27'), name).toBe(true);
      for (const ruleId of [
        'generic-secrets.private-key',
        'generic-secrets.cloud-key',
        'generic-secrets.token',
        'generic-secrets.generic-assignment',
      ]) {
        expect(doc.includes(ruleId), name + ' should document ' + ruleId).toBe(true);
      }
    }
    for (const needle of [
      '## 17. Generic secrets rule pack conventions (Phase 5 item #27)',
      '### 4.4 Phase 5 `generic-secrets` rule pack 约定',
      `${ITEM_27_CATALOG.packs} packs / ${ITEM_27_CATALOG.rules} rules`,
      '29 `FACT_KINDS`',
      'generic.secret',
      'GenericSecretFactData',
      'short values masked as `<redacted>`',
    ]) {
      const haystack = [readme, agents, design, contract, skill, workflows, skillContract].join(
        '\n',
      );
      expect(haystack.includes(needle), needle).toBe(true);
    }
  });
});
