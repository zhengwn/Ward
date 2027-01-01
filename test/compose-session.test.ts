import { describe, expect, it, vi } from 'vitest';
import { analyzeFile } from '../src/adapters/server-config/compose.js';
import * as envFile from '../src/adapters/server-config/env-file.js';
import { MAX_COMPOSE_EXTENDS_DEPTH } from '../src/adapters/server-config/references.js';
import type { ServerConfigReferenceLoader } from '../src/adapters/server-config/types.js';

const input = { relativePath: 'compose.yml', now: '2028-01-01T00:00:00.000Z' };

function baseLoader(content: string): ServerConfigReferenceLoader {
  return {
    read(_from, relativePath) {
      expect(relativePath).toBe('base.yml');
      return { ok: true, relativePath, content, sizeBytes: Buffer.byteLength(content) };
    },
  };
}

describe('Compose analysis session', () => {
  it('reports a missing loader once across extends and env_file references', () => {
    const content = [
      'services:',
      '  first:',
      '    extends: { file: base.yml, service: base }',
      '    env_file: first.env',
      '    healthcheck: {}',
      '  second:',
      '    env_file: second.env',
      '    healthcheck: {}',
    ].join('\n');
    expect(analyzeFile({ ...input, content })).toStrictEqual({
      findings: [],
      limitations: [
        'Compose env_file/extends references could not be resolved because no target-root reference loader was provided; those references were skipped.',
      ],
      parseErrors: 0,
    });
  });

  it('parses a shared env_file and reports its limitation once', ({ onTestFinished }) => {
    const parse = vi.spyOn(envFile, 'parseEnvFile');
    onTestFinished(() => parse.mockRestore());
    const content = [
      'services:',
      '  first: { env_file: shared.env, healthcheck: {} }',
      '  second: { env_file: shared.env, healthcheck: {} }',
    ].join('\n');
    const env = 'LOG_LEVEL=info\nINVALID_LINE\n';
    const result = analyzeFile({
      ...input,
      content,
      referenceLoader: {
        read(_from, relativePath) {
          expect(relativePath).toBe('shared.env');
          return { ok: true, relativePath, content: env, sizeBytes: Buffer.byteLength(env) };
        },
      },
    });

    expect(parse).toHaveBeenCalledExactlyOnceWith(env);
    expect(result).toStrictEqual({
      findings: [],
      limitations: [
        'In .env file shared.env: Unsupported .env syntax at line 2: expected KEY=VALUE assignment; the line was skipped.',
      ],
      parseErrors: 0,
    });
  });

  it('counts a broken source once in diagnostic order and retries it on the next analysis', () => {
    const content = [
      'services:',
      '  first:',
      '    extends: { file: base.yml, service: base }',
      '  middle:',
      '    extends: {}',
      '    healthcheck: {}',
      '  last:',
      '    extends: { file: base.yml, service: base }',
    ].join('\n');
    const invalidEntry =
      'Invalid extends entry in service "middle" in compose.yml; inheritance was skipped.';
    const broken = analyzeFile({
      ...input,
      content,
      referenceLoader: baseLoader('services: [unclosed'),
    });
    expect(broken.parseErrors).toBe(1);
    expect(broken.limitations).toEqual([
      expect.stringMatching(/^Failed to parse YAML in base\.yml: /),
      invalidEntry,
    ]);
    expect(broken.findings.map(({ data }) => data['service'])).toEqual(['first', 'last']);

    const repaired = analyzeFile({
      ...input,
      content,
      referenceLoader: baseLoader('services:\n  base:\n    healthcheck: {}\n'),
    });
    expect(repaired).toStrictEqual({ findings: [], limitations: [invalidEntry], parseErrors: 0 });
  });

  it('allows the exact extends depth and retains nearer fields beyond the limit', () => {
    const limit = MAX_COMPOSE_EXTENDS_DEPTH;
    const services = [
      'services:',
      '  s0: { healthcheck: {} }',
      '  s1: { extends: s0, image: demo }',
    ];
    for (let index = 2; index <= limit; index++) {
      services.push(`  s${index}: { extends: s${index - 1} }`);
    }
    const referenceLoader = baseLoader(services.join('\n'));
    function analyzeDepth(depth: number) {
      return analyzeFile({
        ...input,
        content: `services:\n  app:\n    extends: { file: base.yml, service: s${depth - 1} }\n`,
        referenceLoader,
      });
    }

    const exact = analyzeDepth(limit);
    expect(exact).not.toHaveProperty('truncated');
    expect(exact.limitations).toEqual([]);
    expect(exact.parseErrors).toBe(0);
    expect(exact.findings.map(({ data }) => data['check'])).toEqual(['latest-image']);

    const over = analyzeDepth(limit + 1);
    expect(over.truncated).toBe(true);
    expect(over.parseErrors).toBe(0);
    expect(over.limitations).toEqual([
      `Compose extends depth limit (${limit}) exceeded at "s0" in base.yml; deeper inheritance was skipped.`,
    ]);
    expect(over.findings.map(({ data }) => [data['check'], data['file']])).toEqual([
      ['latest-image', 'base.yml'],
      ['missing-healthcheck', 'compose.yml'],
    ]);
  });

  it('selects the first meaningful document but reports a later syntax error in either source', () => {
    const main = 'services:\n  app:\n    extends: { file: base.yml, service: base }\n';
    const base = '---\nnull\n---\nservices:\n  base:\n    healthcheck: {}\n---\nservices: {}\n';
    const invalid = '---\nservices: [unfinished\n';
    const run = (content: string, reference: string) =>
      analyzeFile({ ...input, content, referenceLoader: baseLoader(reference) });

    expect(run(main, base)).toStrictEqual({ findings: [], limitations: [], parseErrors: 0 });
    const brokenBase = run(main, base + invalid);
    expect(brokenBase.parseErrors).toBe(1);
    expect(brokenBase.limitations).toEqual([
      expect.stringMatching(/^Failed to parse YAML in base\.yml: /),
    ]);
    expect(brokenBase.findings.map(({ data }) => data['check'])).toEqual(['missing-healthcheck']);
    expect(run(main + invalid, base)).toStrictEqual({
      findings: [],
      limitations: [expect.stringMatching(/^Failed to parse YAML in compose\.yml: /)],
      parseErrors: 1,
    });
  });
});
