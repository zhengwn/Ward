import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { ASAR_INVALID_HINT } from '../src/adapters/electron/audit.js';
import { checkSchemaCompiles } from '../src/core/args.js';
import {
  ERROR_EXIT_CODES,
  WARD_VERSION,
  listTargets,
  listTools,
  runTool,
  validateToolRunResult,
} from '../src/core/index.js';
import type { ToolDescriptor, ToolRunResult } from '../src/core/types.js';
import { FACT_KINDS, getBuiltinRulePacks } from '../src/rules/index.js';
import type { RulePack } from '../src/rules/index.js';
import { BUILTIN_RULE_COUNT } from './fixtures/builtin-rules.js';
import {
  VULNERABLE_FILES,
  cleanupFixtureDirs,
  createAsarFixture,
  createFixtureDir,
  vulnerableAsarEntries,
} from './electron-fixtures.js';
import {
  cleanupTempDirs,
  createTempDir,
  vulnerableFrontendFiles,
  writeFixtureTree,
} from './frontend-fixtures.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXED_NOW = '2028-01-01T00:00:00.000Z';
const BACKSLASH = String.fromCharCode(92);

type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
type MarkdownTable = { header: string[]; rows: Array<Record<string, string>> };

function readDoc(relativePath: string): string {
  return readFileSync(path.join(repoRoot, relativePath), 'utf8');
}

function isRecord(value: unknown): value is Record<string, JsonValue> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requireRecord(value: unknown, label: string): Record<string, JsonValue> {
  if (!isRecord(value)) throw new Error('Expected JSON object for ' + label);
  return value;
}

function numeric(value: unknown, label: string): number {
  if (typeof value !== 'number') throw new Error('Expected number for ' + label);
  return value;
}

function stripTicks(cell: string | undefined): string {
  let value = (cell ?? '').trim();
  while (value.startsWith('`')) value = value.slice(1);
  while (value.endsWith('`')) value = value.slice(0, -1);
  return value.trim();
}

function splitTableRow(line: string): string[] {
  const cells: string[] = [];
  let current = '';
  const text = line.trim();
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index] ?? '';
    if (char === BACKSLASH) {
      const next = text[index + 1];
      if (next === '|') {
        current += '|';
        index += 1;
        continue;
      }
    }
    if (char === '|') {
      cells.push(current.trim());
      current = '';
      continue;
    }
    current += char;
  }
  cells.push(current.trim());
  if (cells.length > 0 && (cells[0] ?? '') === '') cells.shift();
  if (cells.length > 0 && (cells[cells.length - 1] ?? '') === '') cells.pop();
  return cells;
}

function isSeparatorRow(cells: readonly string[]): boolean {
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell));
}

function parseMarkdownTables(doc: string): MarkdownTable[] {
  const lines = doc.split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
  const tables: MarkdownTable[] = [];
  let inFence = false;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    if (line.trimStart().startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (inFence || !line.includes('|')) continue;
    const separatorLine = lines[i + 1];
    if (separatorLine === undefined || !separatorLine.includes('|')) continue;
    const headerCells = splitTableRow(line);
    if (!isSeparatorRow(splitTableRow(separatorLine))) continue;
    const rows: Array<Record<string, string>> = [];
    let j = i + 2;
    for (; j < lines.length; j += 1) {
      const rowLine = lines[j] ?? '';
      if (!rowLine.includes('|')) break;
      const cells = splitTableRow(rowLine);
      if (isSeparatorRow(cells)) continue;
      if (cells.length < headerCells.length) break;
      const row: Record<string, string> = {};
      headerCells.forEach((header, index) => {
        row[header] = cells[index] ?? '';
      });
      rows.push(row);
    }
    tables.push({ header: headerCells, rows });
    i = j - 1;
  }
  return tables;
}

function sliceBetween(doc: string, startMarker: string, endMarker: string): string {
  const start = doc.indexOf(startMarker);
  if (start === -1) throw new Error('Missing start marker: ' + startMarker);
  const end = doc.indexOf(endMarker, start + startMarker.length);
  if (end === -1) throw new Error('Missing end marker: ' + endMarker);
  return doc.slice(start, end);
}

function expectIncludes(label: string, text: string, required: readonly string[]): void {
  for (const needle of required) {
    expect(text.includes(needle), label + ' should include ' + JSON.stringify(needle)).toBe(true);
  }
}

function expectSchemaShape(tool: ToolDescriptor): void {
  expect(checkSchemaCompiles(tool.inputSchema)).toBeNull();
  expect(tool.inputSchema['type']).toBe('object');
  expect(tool.inputSchema['additionalProperties']).toBe(false);
  const dialect = tool.inputSchema['$schema'];
  if (dialect !== undefined) {
    expect(dialect).toBe('https://json-schema.org/draft/2020-12/schema');
  }
}

function schemaProperty(tool: ToolDescriptor, name: string): Record<string, JsonValue> {
  const properties = requireRecord(tool.inputSchema['properties'], tool.name + '.properties');
  return requireRecord(properties[name], tool.name + '.properties.' + name);
}

function integerRange(
  tool: ToolDescriptor,
  name: string,
): { name: string; default: number; min: number; max: number } {
  const property = schemaProperty(tool, name);
  expect(property['type'], tool.name + '.' + name).toBe('integer');
  return {
    name,
    default: numeric(property['default'], tool.name + '.' + name + '.default'),
    min: numeric(property['minimum'], tool.name + '.' + name + '.minimum'),
    max: numeric(property['maximum'], tool.name + '.' + name + '.maximum'),
  };
}

function assertPackRuleTables(docName: string, doc: string, pack: RulePack): void {
  const ruleTables = parseMarkdownTables(doc).filter((table) => table.header.includes('Rule id'));
  const rows = ruleTables
    .flatMap((table) => table.rows)
    .filter((row) => stripTicks(row['Rule id']).startsWith(pack.id + '.'));
  expect(rows.length, docName + ' ' + pack.id + ' rule rows').toBe(pack.rules.length);
  expect(
    rows.map((row) => stripTicks(row['Rule id'])),
    docName + ' ' + pack.id + ' rule id order',
  ).toEqual(pack.rules.map((rule) => rule.id));
  rows.forEach((row, index) => {
    const rule = pack.rules[index];
    if (rule === undefined) throw new Error('Missing rule at index ' + String(index));
    const label = docName + ' ' + rule.id;
    expect(stripTicks(row['Kind']), label + ' kind').toBe(rule.kind);
    expect((row['Severity'] ?? '').trim(), label + ' severity').toBe(rule.severity);
    expect(
      stripTicks(row['CWE'])
        .split('/')
        .map((part) => part.trim()),
      label + ' cwe',
    ).toEqual(rule.cwe);
    expect(Number((row['Confidence'] ?? '').trim()), label + ' confidence').toBe(rule.confidence);
    expect((row['Verification'] ?? '').trim(), label + ' verification').toBe(
      rule.verification.status,
    );
  });
}

function expectNoUnknownRuleRows(docName: string, doc: string, packs: readonly RulePack[]): void {
  const known = new Set(packs.flatMap((pack) => pack.rules.map((rule) => rule.id)));
  const ruleRows = parseMarkdownTables(doc)
    .filter((table) => table.header.includes('Rule id'))
    .flatMap((table) => table.rows)
    .map((row) => stripTicks(row['Rule id']))
    .filter(
      (id) =>
        id.startsWith('frontend.') || id.startsWith('electron.') || id.startsWith('server-config.'),
    );
  for (const id of ruleRows) {
    expect(known.has(id), docName + ' unknown rule row ' + id).toBe(true);
  }
}

async function runDocTool(tool: string, target: string, kind: string): Promise<ToolRunResult> {
  return runTool({ tool, target, kind }, { now: () => FIXED_NOW, version: WARD_VERSION });
}

function expectObservationPatterns(
  result: ToolRunResult,
  tool: string,
  expected: readonly string[],
): void {
  const patterns = new Set<string>();
  const prefix = tool + ':obs:';
  for (const finding of result.findings) {
    if (finding.findingType !== 'observation') continue;
    expect(finding.id.startsWith(prefix), finding.id).toBe(true);
    const rest = finding.id.slice(prefix.length);
    const match = /^(.*?)(-\d+)?$/.exec(rest);
    if (match === null) throw new Error('Unexpected observation id ' + finding.id);
    const group = match[1] ?? '';
    const suffix = match[2] === undefined ? '' : '-<n>';
    expect(group.length).toBeGreaterThan(0);
    patterns.add(prefix + group + suffix);
  }
  expect([...patterns].sort()).toEqual([...expected].sort());
}

afterEach(() => {
  cleanupTempDirs();
  cleanupFixtureDirs();
});

describe('phase 3 acceptance: docs and skill consistency', () => {
  const packs = getBuiltinRulePacks();
  const packById = new Map(packs.map((pack) => [pack.id, pack]));
  const tools = listTools();
  const toolByName = new Map(tools.map((entry) => [entry.tool.name, entry.tool]));
  const targets = listTargets();
  const readme = readDoc('README.md');
  const design = readDoc('docs/design.md');
  const evidenceContract = readDoc('docs/evidence-contract.md');
  const skill = readDoc('skills/ward/SKILL.md');
  const workflows = readDoc('skills/ward/references/workflows.md');
  const skillEvidence = readDoc('skills/ward/references/evidence-contract.md');

  function tool(name: string): ToolDescriptor {
    const descriptor = toolByName.get(name);
    if (descriptor === undefined) throw new Error('Missing tool descriptor ' + name);
    return descriptor;
  }

  it('documents all 9 tools and 8 target kinds and marks Phase 3, Phase 4, Phase 5 and Phase 7 as shipped', () => {
    const toolNames = tools.map((entry) => entry.tool.name);
    expect(toolNames).toEqual([
      'electron_audit',
      'frontend_audit',
      'frontend_secret_scan',
      'generic_secret_scan',
      'generic_strings_extract',
      'go_binary_audit',
      'server_config_audit',
      'website_audit',
      'website_tls_audit',
    ]);
    const kindIds = targets.map((entry) => entry.kind.id);
    expect(kindIds).toEqual([
      'asar-archive',
      'electron-app',
      'generic-file',
      'go-binary',
      'javascript-bundle',
      'server-config',
      'web-frontend',
      'website',
    ]);
    expect(kindIds.every((id) => /^[a-z0-9-]+$/.test(id))).toBe(true);
    expect(toolNames.every((name) => /^[a-z0-9_]+$/.test(name))).toBe(true);

    const docs: Array<[string, string]> = [
      ['README.md', readme],
      ['docs/design.md', design],
      ['skills/ward/SKILL.md', skill],
      ['skills/ward/references/workflows.md', workflows],
    ];
    for (const [docName, doc] of docs) {
      for (const name of toolNames) {
        expect(doc.includes(name), docName + ' should document tool ' + name).toBe(true);
      }
      for (const kind of kindIds) {
        expect(doc.includes(kind), docName + ' should document target kind ' + kind).toBe(true);
      }
      for (const packId of [
        'website',
        'frontend',
        'electron',
        'server-config',
        'generic-secrets',
        'go-binary',
      ]) {
        expect(doc.includes(packId), docName + ' should document rule pack ' + packId).toBe(true);
      }
    }

    expectIncludes('README', readme, [
      'Phase 3 (Option B, shipped)',
      'Shipped (Phase 3 Option B)',
      `Built-in rule packs total ${BUILTIN_RULE_COUNT} rules`,
    ]);
    expectIncludes('docs/design.md', design, [
      'Phase 3 Option B (shipped)',
      `Built-in rule packs total ${BUILTIN_RULE_COUNT} rules`,
    ]);
    expectIncludes('skills/ward/SKILL.md', skill, [
      'Phase 3 Option B',
      '均已实现',
      `内置共 ${BUILTIN_RULE_COUNT} 条规则`,
    ]);
    expectIncludes('workflows', workflows, [
      '### D.2 Web frontend / Electron（Phase 3 Option B，已实现）',
      'Phase 3 Option B** 已实现本地 Web frontend 与 Electron 审计',
    ]);

    for (const [docName, doc] of docs) {
      expect(doc.toLowerCase(), docName).not.toContain('not yet registered');
      expect(doc.toLowerCase(), docName).not.toContain('not registered yet');
    }
  });

  it('keeps documented rule rows in sync with the builtin rule packs', () => {
    const packIds = packs.map((pack) => pack.id);
    expect(packIds).toEqual([
      'website',
      'frontend',
      'electron',
      'server-config',
      'generic-secrets',
      'go-binary',
    ]);
    for (const pack of packs) {
      expect(pack.version).toBe(pack.id === 'website' ? '1.1.0' : '1.0.0');
      for (const rule of pack.rules) {
        expect(
          rule.verification.status === 'verified' || rule.verification.status === 'unverified',
        ).toBe(true);
      }
    }

    const frontend = packById.get('frontend');
    const electron = packById.get('electron');
    const serverConfig = packById.get('server-config');
    const genericSecrets = packById.get('generic-secrets');
    const goBinary = packById.get('go-binary');
    if (
      frontend === undefined ||
      electron === undefined ||
      serverConfig === undefined ||
      genericSecrets === undefined ||
      goBinary === undefined
    ) {
      throw new Error('Missing packs');
    }

    for (const [docName, doc] of [
      ['docs/design.md', design],
      ['skills/ward/references/evidence-contract.md', skillEvidence],
      ['skills/ward/references/workflows.md', workflows],
    ] as Array<[string, string]>) {
      assertPackRuleTables(docName, doc, frontend);
      assertPackRuleTables(docName, doc, electron);
      assertPackRuleTables(docName, doc, serverConfig);
      assertPackRuleTables(docName, doc, genericSecrets);
      assertPackRuleTables(docName, doc, goBinary);
      expectNoUnknownRuleRows(docName, doc, packs);
    }

    for (const pack of packs) {
      for (const rule of pack.rules) {
        expect(workflows.includes(rule.id), 'workflows should include rule ' + rule.id).toBe(true);
      }
    }
    for (const rule of [
      ...frontend.rules,
      ...electron.rules,
      ...serverConfig.rules,
      ...genericSecrets.rules,
      ...goBinary.rules,
    ]) {
      expect(design.includes(rule.id), 'design should include rule ' + rule.id).toBe(true);
    }
  });

  it('documents the builtin pack summary table, fact kinds and rule counts accurately', () => {
    const factValues = Object.values(FACT_KINDS);
    expect(factValues).toHaveLength(32);
    expect(new Set(factValues).size).toBe(32);
    expect(factValues.filter((kind) => kind.startsWith('frontend.')).length).toBe(8);
    expect(factValues.filter((kind) => kind.startsWith('electron.')).length).toBe(8);
    expect(factValues.filter((kind) => kind.startsWith('server-config.')).length).toBe(7);
    expect(factValues.filter((kind) => kind.startsWith('generic.')).length).toBe(1);
    expect(factValues.filter((kind) => kind.startsWith('go-binary.')).length).toBe(3);
    expect(factValues.length - 24).toBe(8);
    expect(design).toContain(
      '32 constants (5 website + 8 frontend + 8 electron + 7 server-config + 1 generic-secrets + 3 go-binary)',
    );
    for (const pack of packs) {
      for (const rule of pack.rules) {
        expect(factValues, 'rule appliesTo should be a known fact kind').toContain(rule.appliesTo);
      }
    }

    const summaryTable = parseMarkdownTables(skillEvidence).find(
      (table) =>
        table.header.includes('Pack') &&
        table.header.includes('Version') &&
        table.header.includes('Title') &&
        table.header.includes('Rules') &&
        table.header.includes('Fact kinds') &&
        table.header.includes('Workflow'),
    );
    if (summaryTable === undefined) throw new Error('Missing pack summary table');
    expect(summaryTable.rows.map((row) => stripTicks(row['Pack']))).toEqual(
      packs.map((pack) => pack.id),
    );
    const workflowSections: Record<string, string> = {
      website: '§E',
      frontend: '§F',
      electron: '§G',
      'server-config': '§H',
      'generic-secrets': '§I',
      'go-binary': '§J',
    };
    packs.forEach((pack, index) => {
      const row = summaryTable.rows[index];
      if (row === undefined) throw new Error('Missing pack summary row ' + pack.id);
      expect(stripTicks(row['Version']), pack.id + ' version').toBe(pack.version);
      expect((row['Title'] ?? '').trim(), pack.id + ' title').toBe(pack.title);
      expect(Number((row['Rules'] ?? '').trim()), pack.id + ' rule count').toBe(pack.rules.length);
      const docFacts = (row['Fact kinds'] ?? '')
        .split(/[、,]/)
        .map((part) => stripTicks(part))
        .filter((part) => part.length > 0)
        .sort();
      const actualFacts = [...new Set(pack.rules.map((rule) => rule.appliesTo))].sort();
      expect(docFacts, pack.id + ' fact kinds').toEqual(actualFacts);
      expect((row['Workflow'] ?? '').trim(), pack.id + ' workflow').toBe(workflowSections[pack.id]);
    });
  });

  it('documents descriptor argument defaults, bounds, rules schema and dialect consistently', () => {
    const frontendAudit = tool('frontend_audit');
    const frontendScan = tool('frontend_secret_scan');
    const electronAudit = tool('electron_audit');

    for (const descriptor of [frontendAudit, frontendScan, electronAudit]) {
      expectSchemaShape(descriptor);
      expect(descriptor.readOnly).toBe(true);
      expect(descriptor.limitations.length).toBeGreaterThan(0);
      expect(descriptor.returns.length).toBeGreaterThan(0);
      const rules = schemaProperty(descriptor, 'rules');
      expect(rules['oneOf']).toEqual([
        { type: 'string', minLength: 1 },
        {
          type: 'array',
          minItems: 1,
          maxItems: 50,
          items: { type: 'string', minLength: 1 },
        },
      ]);
    }

    const frontendTools = [frontendAudit, frontendScan];
    for (const descriptor of frontendTools) {
      const propertyNames = Object.keys(
        requireRecord(descriptor.inputSchema['properties'], descriptor.name + '.properties'),
      ).sort();
      expect(propertyNames).toEqual(['maxFileSizeBytes', 'maxFiles', 'maxTotalBytes', 'rules']);
    }
    const electronPropertyNames = Object.keys(
      requireRecord(electronAudit.inputSchema['properties'], 'electron_audit.properties'),
    ).sort();
    expect(electronPropertyNames).toEqual([
      'maxAsarEntries',
      'maxAsarEntryBytes',
      'maxFileSizeBytes',
      'maxFiles',
      'maxTotalBytes',
      'rules',
    ]);

    const frontendRanges = ['maxFiles', 'maxFileSizeBytes', 'maxTotalBytes'].map((name) =>
      integerRange(frontendAudit, name),
    );
    const electronRanges = [
      'maxFiles',
      'maxFileSizeBytes',
      'maxTotalBytes',
      'maxAsarEntries',
      'maxAsarEntryBytes',
    ].map((name) => integerRange(electronAudit, name));
    for (const range of frontendRanges) {
      expect(integerRange(frontendScan, range.name)).toEqual(range);
    }

    const designFrontend = sliceBetween(
      design,
      '### Phase 3 Option B — `frontend` adapter',
      '### Phase 3 Option B — `electron` adapter',
    );
    const designElectron = sliceBetween(
      design,
      '### Phase 3 Option B — `electron` adapter',
      '## 7. Extension guide and testing strategy',
    );
    const workflowFrontend = sliceBetween(
      workflows,
      '## F. Web frontend 审计',
      '## G. Electron 审计',
    );
    const workflowElectron = workflows.slice(workflows.indexOf('## G. Electron 审计'));

    for (const range of frontendRanges) {
      expectIncludes('README frontend args', readme, [
        '`' +
          range.name +
          '` (' +
          String(range.default) +
          ', ' +
          String(range.min) +
          '..' +
          String(range.max) +
          ')',
      ]);
      expectIncludes('design frontend args', designFrontend, [
        '`' +
          range.name +
          '` integer default `' +
          String(range.default) +
          '` (range ' +
          String(range.min) +
          '..' +
          String(range.max) +
          ')',
      ]);
      expectIncludes('SKILL frontend args', skill, [
        '`' +
          range.name +
          '` 可选整数 ' +
          String(range.min) +
          '..' +
          String(range.max) +
          '（默认 ' +
          String(range.default) +
          '）',
      ]);
      expectIncludes('workflows frontend args', workflowFrontend, [
        '`' +
          range.name +
          '`：整数 ' +
          String(range.min) +
          '..' +
          String(range.max) +
          '，默认 **' +
          String(range.default) +
          '**',
      ]);
      expectIncludes('workflows error table frontend args', workflows, [
        '`' + range.name + '` ' + String(range.min) + '..' + String(range.max),
      ]);
    }
    for (const range of electronRanges) {
      expectIncludes('README electron args', readme, [
        '`' +
          range.name +
          '` (' +
          String(range.default) +
          ', ' +
          String(range.min) +
          '..' +
          String(range.max) +
          ')',
      ]);
      expectIncludes('design electron args', designElectron, [
        '`' +
          range.name +
          '` default `' +
          String(range.default) +
          '` (' +
          String(range.min) +
          '..' +
          String(range.max) +
          ')',
      ]);
      expectIncludes('SKILL electron args', skill, [
        '`' +
          range.name +
          '`（' +
          String(range.default) +
          '，' +
          String(range.min) +
          '..' +
          String(range.max) +
          '）',
      ]);
      expectIncludes('workflows electron args', workflowElectron, [
        '`' +
          range.name +
          '` 整数 ' +
          String(range.min) +
          '..' +
          String(range.max) +
          ' 默认 **' +
          String(range.default) +
          '**',
      ]);
      expectIncludes('workflows error table electron args', workflows, [
        '`' + range.name + '` ' + String(range.min) + '..' + String(range.max),
      ]);
    }

    expectIncludes('design rules schema', design, [
      'optional string or array of 1..50 non-empty strings',
      '= built-in packs',
    ]);
    expectIncludes('SKILL rules schema', skill, ['string 或 1..50 项 string 数组']);
    expectIncludes('README rules selection', readme, [
      'Shared `rules` selection for rule-scan tools',
      'runs the built-in rule packs',
      'returns observations only',
    ]);
  });

  it('keeps output.data fields and observation id prefixes aligned with design and workflow docs', async () => {
    const frontendRoot = createTempDir();
    writeFixtureTree(frontendRoot, vulnerableFrontendFiles());
    const electronDir = createFixtureDir(VULNERABLE_FILES);
    const asarFixture = createAsarFixture(vulnerableAsarEntries(), 'app.asar');

    const designFrontend = sliceBetween(
      design,
      '### Phase 3 Option B — `frontend` adapter',
      '### Phase 3 Option B — `electron` adapter',
    );
    const designElectron = sliceBetween(
      design,
      '### Phase 3 Option B — `electron` adapter',
      '## 7. Extension guide and testing strategy',
    );
    const workflowFrontend = sliceBetween(
      workflows,
      '## F. Web frontend 审计',
      '## G. Electron 审计',
    );
    const workflowElectron = workflows.slice(workflows.indexOf('## G. Electron 审计'));

    const frontendAudit = await runDocTool('frontend_audit', frontendRoot, 'web-frontend');
    const frontendScan = await runDocTool('frontend_secret_scan', frontendRoot, 'web-frontend');
    const electronApp = await runDocTool('electron_audit', electronDir, 'electron-app');
    const electronAsar = await runDocTool('electron_audit', asarFixture.path, 'asar-archive');
    for (const result of [frontendAudit, frontendScan, electronApp, electronAsar]) {
      expect(validateToolRunResult(result)).toEqual(result);
      expect(result.summary?.length ?? 0).toBeGreaterThan(0);
    }

    const frontendAuditKeys = [
      'bytesRead',
      'filesScanned',
      'filesSkipped',
      'observations',
      'rulePacks',
      'rulesEvaluated',
      'rulesMatched',
      'targetKind',
      'truncated',
    ];
    const frontendScanKeys = [
      'bytesRead',
      'filesScanned',
      'filesSkipped',
      'rulePacks',
      'rulesEvaluated',
      'rulesMatched',
      'secretsFound',
      'targetKind',
      'truncated',
    ];
    const electronKeys = [
      'asarEntriesScanned',
      'asarEntriesSkipped',
      'bytesRead',
      'filesScanned',
      'filesSkipped',
      'observations',
      'rulePacks',
      'rulesEvaluated',
      'rulesMatched',
      'targetKind',
      'truncated',
    ];
    const frontendObservationKeys = [
      'csp',
      'debugConfigs',
      'dependencies',
      'envFiles',
      'patterns',
      'secrets',
      'sourceMaps',
      'sri',
    ];
    const electronObservationKeys = [
      'autoUpdate',
      'certValidation',
      'contextBridge',
      'csp',
      'navigation',
      'openExternal',
      'secrets',
      'webPreferences',
    ];

    const actualData = (result: ToolRunResult): Record<string, JsonValue> => {
      if (!isRecord(result.data)) throw new Error('Missing result.data');
      return result.data;
    };
    const frontendAuditData = actualData(frontendAudit);
    expect(Object.keys(frontendAuditData).sort()).toEqual(frontendAuditKeys);
    expect(
      Object.keys(requireRecord(frontendAuditData['observations'], 'observations')).sort(),
    ).toEqual(frontendObservationKeys);
    expect(Object.keys(actualData(frontendScan)).sort()).toEqual(frontendScanKeys);
    const electronAppData = actualData(electronApp);
    expect(Object.keys(electronAppData).sort()).toEqual(electronKeys);
    expect(
      Object.keys(requireRecord(electronAppData['observations'], 'observations')).sort(),
    ).toEqual(electronObservationKeys);
    expect(Object.keys(actualData(electronAsar)).sort()).toEqual(electronKeys);

    for (const key of frontendAuditKeys) {
      expect(designFrontend.includes(key), 'design frontend data field ' + key).toBe(true);
      expect(workflowFrontend.includes(key), 'workflows F data field ' + key).toBe(true);
      expect(tool('frontend_audit').returns.includes(key), 'returns field ' + key).toBe(true);
    }
    for (const key of frontendScanKeys) {
      expect(workflowFrontend.includes(key), 'workflows F secret scan data field ' + key).toBe(
        true,
      );
      expect(tool('frontend_secret_scan').returns.includes(key), 'returns field ' + key).toBe(true);
    }
    for (const key of frontendObservationKeys) {
      expect(designFrontend.includes(key), 'design frontend observation field ' + key).toBe(true);
      expect(workflowFrontend.includes(key), 'workflows F observation field ' + key).toBe(true);
    }
    for (const key of electronKeys) {
      expect(designElectron.includes(key), 'design electron data field ' + key).toBe(true);
      expect(workflowElectron.includes(key), 'workflows G data field ' + key).toBe(true);
      expect(tool('electron_audit').returns.includes(key), 'returns field ' + key).toBe(true);
    }
    for (const key of electronObservationKeys) {
      expect(designElectron.includes(key), 'design electron observation field ' + key).toBe(true);
      expect(workflowElectron.includes(key), 'workflows G observation field ' + key).toBe(true);
    }

    const frontendPatterns = [
      'frontend_audit:obs:secret-<n>',
      'frontend_audit:obs:sourcemap-<n>',
      'frontend_audit:obs:env-<n>',
      'frontend_audit:obs:debug-<n>',
      'frontend_audit:obs:dependencies',
      'frontend_audit:obs:pattern-<n>',
      'frontend_audit:obs:sri-<n>',
      'frontend_audit:obs:csp-<n>',
    ];
    expectObservationPatterns(frontendAudit, 'frontend_audit', frontendPatterns);
    expectObservationPatterns(frontendScan, 'frontend_secret_scan', [
      'frontend_secret_scan:obs:secret-<n>',
    ]);
    const electronPatterns = [
      'electron_audit:obs:web-preferences-<n>',
      'electron_audit:obs:csp-<n>',
      'electron_audit:obs:context-bridge-<n>',
      'electron_audit:obs:navigation-<n>',
      'electron_audit:obs:open-external-<n>',
      'electron_audit:obs:cert-validation-<n>',
      'electron_audit:obs:auto-update-<n>',
      'electron_audit:obs:secret-<n>',
      'electron_audit:obs:package',
    ];
    expectObservationPatterns(electronApp, 'electron_audit', electronPatterns);
    expectObservationPatterns(electronAsar, 'electron_audit', electronPatterns);

    for (const pattern of [...frontendPatterns, 'frontend_secret_scan:obs:secret-<n>']) {
      expect(designFrontend.includes(pattern), 'design frontend observation id ' + pattern).toBe(
        true,
      );
      expect(workflowFrontend.includes(pattern), 'workflows F observation id ' + pattern).toBe(
        true,
      );
    }
    for (const pattern of electronPatterns) {
      expect(designElectron.includes(pattern), 'design electron observation id ' + pattern).toBe(
        true,
      );
      expect(workflowElectron.includes(pattern), 'workflows G observation id ' + pattern).toBe(
        true,
      );
    }
    const returnsPrefix = (pattern: string): string =>
      pattern.endsWith('-<n>') ? pattern.slice(0, -'-<n>'.length) : pattern;
    for (const pattern of frontendPatterns) {
      expect(
        tool('frontend_audit').returns.includes(returnsPrefix(pattern)),
        'returns prefix ' + pattern,
      ).toBe(true);
    }
    expect(tool('frontend_secret_scan').returns.includes('frontend_secret_scan:obs:secret')).toBe(
      true,
    );
    for (const pattern of electronPatterns) {
      expect(
        tool('electron_audit').returns.includes(returnsPrefix(pattern)),
        'returns prefix ' + pattern,
      ).toBe(true);
    }
  });

  it('documents the error code and exit code tables consistently', () => {
    const errorDocs = [
      ['README.md', readme],
      ['docs/design.md', design],
      ['docs/evidence-contract.md', evidenceContract],
      ['skills/ward/references/workflows.md', workflows],
    ] as Array<[string, string]>;
    for (const [docName, doc] of errorDocs) {
      const tables = parseMarkdownTables(doc).filter((table) => {
        const firstHeader = table.header[0] ?? '';
        return (
          table.header.includes('Exit') && (firstHeader === 'Code' || firstHeader === 'Error code')
        );
      });
      expect(tables.length, docName + ' error table count').toBe(1);
      const table = tables[0];
      if (table === undefined) throw new Error('Missing error table in ' + docName);
      const documented: Record<string, number> = {};
      for (const row of table.rows) {
        const code = stripTicks(row[table.header[0] ?? '']);
        if (!/^[A-Z_]+$/.test(code)) continue;
        documented[code] = Number((row['Exit'] ?? '').trim());
      }
      expect(documented, docName + ' error code map').toEqual(ERROR_EXIT_CODES);
      expect(Object.keys(documented), docName + ' error code count').toHaveLength(10);
    }

    for (const code of Object.keys(ERROR_EXIT_CODES)) {
      expect(skill.includes(code), 'SKILL should mention ' + code).toBe(true);
      expect(workflows.includes(code), 'workflows should mention ' + code).toBe(true);
    }
  });

  it('documents masking, evidence kinds, schema version and ASAR conventions accurately', () => {
    const schema = JSON.parse(readDoc('schema/ward-result.schema.json')) as JsonValue;
    const schemaProps = requireRecord(
      requireRecord(schema, 'schema').properties,
      'schema.properties',
    );
    expect(requireRecord(schemaProps['schemaVersion'], 'schemaVersion')['const']).toBe(1);

    const enums: string[][] = [];
    const collectEnums = (value: JsonValue): void => {
      if (Array.isArray(value)) {
        for (const item of value) collectEnums(item);
        return;
      }
      if (isRecord(value)) {
        const enumValue = value['enum'];
        if (Array.isArray(enumValue) && enumValue.every((item) => typeof item === 'string')) {
          enums.push(enumValue as string[]);
        }
        for (const item of Object.values(value)) collectEnums(item);
      }
    };
    collectEnums(schema);
    const evidenceEnum = enums.find(
      (values) => values.includes('http') && values.includes('tls') && values.includes('location'),
    );
    expect(evidenceEnum).toBeDefined();
    const expectedKinds = ['address', 'file', 'http', 'json', 'location', 'string', 'tls'];
    expect([...(evidenceEnum ?? [])].sort()).toEqual(expectedKinds);

    const kindsSection = sliceBetween(
      evidenceContract,
      '## 6. Evidence kinds',
      '## 7. Limitations',
    );
    const kindsTable = parseMarkdownTables(kindsSection).find((table) =>
      table.header.includes('Kind'),
    );
    if (kindsTable === undefined) throw new Error('Missing evidence kinds table');
    expect(kindsTable.rows.map((row) => stripTicks(row['Kind'])).sort()).toEqual(expectedKinds);

    const contract14 = evidenceContract.slice(
      evidenceContract.indexOf('## 14. Local frontend and Electron tool conventions (Phase 3)'),
    );
    expectIncludes('docs/evidence-contract §14', contract14, [
      'schemaVersion: 1',
      'no new evidence kinds',
      'web-frontend',
      'electron-app',
      'javascript-bundle',
      'asar-archive',
      'maxFiles',
      'maxFileSizeBytes',
      'maxTotalBytes',
      'app.asar:dist/main.js',
      '<archive basename>:<entry path>',
      '<map relative path> → <sources[i]>',
      'redactSecretsInText()',
      'maskSecret(raw)',
      'first 4 characters + `…` (U+2026) + the last 2 characters',
      '<redacted>',
      'output.data',
      'asarEntriesScanned',
      'asarEntriesSkipped',
    ]);
    for (const kind of ['file', 'json', 'location', 'string']) {
      expect(contract14.includes('`' + kind + '`'), 'contract §14 should mention ' + kind).toBe(
        true,
      );
    }

    const skillEvidence41 = sliceBetween(
      skillEvidence,
      '### 4.1 Phase 3 本地前端 / Electron evidence 约定（复用既有 kinds，无新增 kind）',
      '## 5. 引用规则（Citation）',
    );
    expectIncludes('skill evidence §4.1', skillEvidence41, [
      '无新增 kind',
      'redactSecretsInText()',
      'maskSecret(raw)',
      '…',
      '<redacted>',
      '<archive basename>:<entry path>',
      '<map relative path> → <sources[i]>',
      'location',
      'json',
      'file',
    ]);

    expectIncludes('design masking conventions', design, [
      'maskSecret',
      'first 4 + `…` (U+2026) + last 2',
      '<redacted>',
      'redactSecretsInText()',
    ]);
    expectIncludes('workflows masking conventions', workflows, [
      '<redacted>',
      '…',
      '掩码',
      '-----BEGIN ... PRIVATE KEY----- <redacted>',
    ]);

    expect(design.includes(ASAR_INVALID_HINT), 'design should document ASAR invalid hint').toBe(
      true,
    );
    expect(
      workflows.includes(ASAR_INVALID_HINT),
      'workflows should document ASAR invalid hint',
    ).toBe(true);
    expectIncludes('design ASAR unpacked handling', design, [
      'unpacked: true',
      'app.asar.unpacked',
    ]);
    expectIncludes('workflows ASAR unpacked handling', workflows, [
      'unpacked: true',
      'app.asar.unpacked',
    ]);
    expect(tool('electron_audit').limitations.some((line) => line.includes('unpacked'))).toBe(true);
  });
});
