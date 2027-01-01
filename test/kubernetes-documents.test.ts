import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeFile } from '../src/adapters/server-config/kubernetes.js';
import { MAX_KUBERNETES_LIST_ITEMS } from '../src/adapters/server-config/references.js';
import { deserializeResult, runTool, serializeResult } from '../src/core/index.js';

const now = '2028-01-01T00:00:00.000Z';
const analyze = (...documents: string[]) =>
  analyzeFile({ relativePath: 'k8s.yaml', content: documents.join('\n---\n'), now });

function withAliases(count: number): string {
  return [
    'apiVersion: &v v1',
    'kind: Ingress',
    ...Array.from({ length: count }, (_, index) => `field${index}: *v`),
  ].join('\n');
}

describe('Kubernetes multi-document analysis', () => {
  it('starts each document with a fresh alias budget and keeps file-wide line numbers', () => {
    const result = analyze(withAliases(100), withAliases(100));
    expect(result.parseErrors).toBe(0);
    expect(result.findings.map(({ data }) => [data['documentIndex'], data['line']])).toEqual([
      [0, 2],
      [1, 105],
    ]);
  });

  it('discards earlier findings and diagnostics on a later document budget failure', () => {
    const result = analyze(withAliases(1), 'apiVersion: v1\nkind: List', withAliases(101));
    expect(result).toStrictEqual({
      findings: [],
      parseErrors: 1,
      limitations: [
        'YAML alias expansion limit exceeded in k8s.yaml; the document was not analyzed.',
      ],
    });
  });

  it('shares the List cap across documents, leaving standalone resources unaffected', () => {
    const list = 'apiVersion: v1\nkind: List\nitems:\n';
    const first =
      list + '  - {apiVersion: v1, kind: ConfigMap}\n'.repeat(MAX_KUBERNETES_LIST_ITEMS - 1);
    const last = list + '  - {apiVersion: v1, kind: Ingress, metadata: {name: last}}';
    const extra = '\n  - {apiVersion: v1, kind: Ingress, metadata: {name: skipped}}';
    const standalone = 'apiVersion: v1\nkind: Ingress\nmetadata: {name: standalone}';
    const exact = analyze(first, last, standalone);
    expect(exact).not.toHaveProperty('truncated');
    expect(exact.limitations).toEqual([]);
    expect(exact.findings.map(({ data }) => [data['documentIndex'], data['name']])).toEqual([
      [1, 'last'],
      [2, 'standalone'],
    ]);
    const over = analyze(first, last + extra, standalone);
    expect(over.truncated).toBe(true);
    expect(over.parseErrors).toBe(0);
    expect(over.limitations).toEqual([
      `Kubernetes kind: List item limit (${MAX_KUBERNETES_LIST_ITEMS}) reached; remaining items were skipped.`,
    ]);
    expect(over.findings.map(({ data }) => data['name'])).toEqual(['last', 'standalone']);
  });

  it('keeps source positions, observation IDs and rule references across nested lists', async ({
    onTestFinished,
  }) => {
    const root = mkdtempSync(path.join(tmpdir(), 'ward-k8s-docs-'));
    onTestFinished(() => rmSync(root, { recursive: true, force: true }));
    const target = path.join(root, 'k8s.yaml');
    const content = [
      'apiVersion: v1',
      'kind: ConfigMap',
      '---',
      'apiVersion: v1',
      'kind: List',
      'items:',
      '  - apiVersion: v1',
      '    kind: Ingress',
      '    metadata: {name: first}',
      '  - apiVersion: v1',
      '    kind: List',
      '    items:',
      '      - apiVersion: v1',
      '        kind: Ingress',
      '        metadata: {name: second}',
      '---',
      'apiVersion: v1',
      'kind: Ingress',
      'metadata: {name: third}',
    ].join('\n');
    writeFileSync(target, content);
    const result = await runTool(
      {
        tool: 'server_config_audit',
        kind: 'server-config',
        target,
        args: { rules: 'server-config' },
      },
      { now: () => now },
    );
    expect(deserializeResult(serializeResult(result))).toEqual(result);
    expect(result.data).toMatchObject({
      filesScanned: 1,
      bytesRead: Buffer.byteLength(content),
      observations: { kubernetes: 3 },
      parseErrors: 0,
      truncated: false,
      rulesMatched: 3,
    });
    const expected = [
      ['first', 1, 8, 5],
      ['second', 1, 14, 9],
      ['third', 2, 18, 1],
    ] as const;
    expect(result.findings).toHaveLength(expected.length * 2);
    expected.forEach(([name, documentIndex, line, column], index) => {
      const observation = result.findings[index]!;
      expect(observation).toMatchObject({
        id: `server_config_audit:obs:kubernetes-${index + 1}`,
        findingType: 'observation',
        data: { kind: 'Ingress', file: 'k8s.yaml', name, documentIndex, line, column },
        evidence: [{ kind: 'location', source: 'k8s.yaml', location: { line, column } }],
      });
      const conclusion = result.findings[expected.length + index]!;
      expect(conclusion).toMatchObject({
        id:
          'server_config_audit:rule:server-config.k8s.ingress-missing-tls' +
          (index === 0 ? '' : `:${index + 1}`),
        findingType: 'conclusion',
        references: [observation.id],
      });
      expect(conclusion.evidence).toEqual(observation.evidence);
    });
  });
});
