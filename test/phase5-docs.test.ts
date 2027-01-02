import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  MAX_COMPOSE_EXTENDS_DEPTH,
  MAX_KUBERNETES_LIST_ITEMS,
  MAX_KUBERNETES_LIST_NESTING_DEPTH,
} from '../src/adapters/server-config/references.js';
import { listTools } from '../src/core/catalog.js';
import { deserializeResult } from '../src/core/evidence.js';

function readSkill(path: string): string {
  return readFileSync(new URL('../skills/ward/' + path, import.meta.url), 'utf8');
}

const skill = readSkill('SKILL.md');
const workflows = readSkill('references/workflows.md');
const evidence = readSkill('references/evidence-contract.md');

describe('Ward skill guidance', () => {
  it.each(Object.entries({ skill, workflows, evidence }))(
    '%s describes bounded Compose references and Kubernetes JSON/List support without obsolete exclusions',
    (_, text) => {
      const plain = text.replaceAll('`', '');
      expect(plain).toContain('env_file');
      expect(plain).toContain('extends');
      expect(plain).toContain('kind: List');
      expect(plain).toContain('JSON.parse');
      // Check the whole document. Correct prerequisites can coexist with stale report guidance.
      expect(plain.match(/JSON 清单不支持|不支持 (?:Kubernetes )?JSON 清单/)).toBeNull();
      expect(plain.match(/不展开 kind: List|kind: List [不未]展开/)).toBeNull();
      expect(
        plain.match(/不解析 compose (?:env_file|extends)|env_file\/extends(?:\/includes)? 未解析/i),
      ).toBeNull();
    },
  );

  it('keeps the published reference and List limits aligned with the parser', () => {
    for (const text of [skill, workflows]) {
      for (const [key, value] of Object.entries({
        MAX_COMPOSE_EXTENDS_DEPTH,
        MAX_KUBERNETES_LIST_NESTING_DEPTH,
        MAX_KUBERNETES_LIST_ITEMS,
      })) {
        expect(text.includes(key + '=' + value), key).toBe(true);
      }
    }
  });

  it('groups MCP tools by the kind requirement declared by the catalog', () => {
    const lines = skill.split('\n');
    const required = lines.find((line) => line.startsWith('- `kind` 必填'));
    const optional = lines.find((line) => line.startsWith('- `kind` 可省略'));
    for (const { tool, targetKinds } of listTools()) {
      const explicit = targetKinds.every((kind) => kind.requiresExplicitKind);
      const guidance = explicit ? required : optional;
      expect(guidance, tool.name).toContain('`' + tool.name + '`');
      for (const kind of targetKinds) expect(guidance, tool.name).toContain('`' + kind.id + '`');
    }
  });

  it('reserves references for observations and permits cross-result analyst citations', () => {
    for (const text of [skill, evidence]) {
      expect(text.match(/引用.{0,15}observation(?:\/rule|（或 rule）)/)).toBeNull();
      expect(text).toContain('同一 result');
      expect(text).toContain('可跨 result 引用 observation');
    }
  });

  it('validates the published examples and their backing observations', () => {
    const tools = new Set<string>();
    for (const block of evidence.matchAll(/```json\n([\s\S]*?)\n```/g)) {
      const result = deserializeResult(block[1]!);
      for (const finding of result.findings) {
        if (!finding.rule) continue;
        tools.add(result.meta.tool);
        const observation = result.findings.find((item) => item.id === finding.references?.[0]);
        expect(observation?.findingType).toBe('observation');
        expect(finding.evidence).toEqual(observation?.evidence);
      }
    }
    expect(tools).toEqual(
      new Set(['website_audit', 'frontend_audit', 'electron_audit', 'go_binary_audit']),
    );
  });
});
