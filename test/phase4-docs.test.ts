import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { checkSchemaCompiles } from '../src/core/args.js';
import {
  ERROR_EXIT_CODES,
  WARD_VERSION,
  listTargets,
  listTools,
  runTool,
  validateToolRunResult,
} from '../src/core/index.js';
import type { ToolDescriptor } from '../src/core/types.js';
import { FACT_KINDS, getBuiltinRulePacks } from '../src/rules/index.js';
import type { RulePack } from '../src/rules/index.js';
import { BUILTIN_RULE_COUNT, ITEM_27_CATALOG } from './fixtures/builtin-rules.js';
import {
  EXPECTED_SERVER_CONFIG_RULES,
  FIXED_NOW,
  cleanupTempDirs,
  createTempDir,
  vulnerableFixtureFiles,
  writeFixtureTree,
} from './server-config-fixtures.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BACKSLASH = String.fromCharCode(92);
const BT = String.fromCharCode(96);

type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
type MarkdownTable = { header: string[]; rows: Array<Record<string, string>> };

function cs(value: string): string {
  return BT + value + BT;
}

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

function stripTicks(cell: string | undefined): string {
  let value = (cell ?? '').trim();
  while (value.startsWith(BT)) value = value.slice(1);
  while (value.endsWith(BT)) value = value.slice(0, -1);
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
    if (line.trimStart().startsWith('~~~') || line.trimStart().startsWith(BT + BT + BT)) {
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

function expectNeedles(label: string, text: string, needles: readonly string[]): void {
  for (const needle of needles) {
    expect(text.includes(needle), label + ' should include ' + JSON.stringify(needle)).toBe(true);
  }
}

function expectPatterns(label: string, text: string, patterns: readonly RegExp[]): void {
  for (const pattern of patterns) {
    expect(pattern.test(text), label + ' should match ' + String(pattern)).toBe(true);
  }
}

function expectWellFormedTables(docName: string, doc: string): number {
  const lines = doc.split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
  let inFence = false;
  let checkedRows = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    if (line.trimStart().startsWith('~~~') || line.trimStart().startsWith(BT + BT + BT)) {
      inFence = !inFence;
      continue;
    }
    if (inFence || !line.includes('|')) continue;
    const separatorLine = lines[i + 1];
    if (separatorLine === undefined || !separatorLine.includes('|')) continue;
    const headerCells = splitTableRow(line);
    if (!isSeparatorRow(splitTableRow(separatorLine))) continue;
    const expected = headerCells.length;
    let j = i + 2;
    for (; j < lines.length; j += 1) {
      const rowLine = lines[j] ?? '';
      if (!rowLine.includes('|')) break;
      const cells = splitTableRow(rowLine);
      if (isSeparatorRow(cells)) continue;
      expect(
        cells.length,
        docName + ' table row width at line ' + String(j + 1) + ': ' + rowLine.slice(0, 100),
      ).toBe(expected);
      checkedRows += 1;
    }
    i = j - 1;
  }
  return checkedRows;
}

function serverConfigRuleRows(
  doc: string,
): Array<{ header: string[]; row: Record<string, string> }> {
  const entries: Array<{ header: string[]; row: Record<string, string> }> = [];
  for (const table of parseMarkdownTables(doc)) {
    if (!table.header.includes('Rule id')) continue;
    for (const row of table.rows) {
      if (stripTicks(row['Rule id']).startsWith('server-config.')) {
        entries.push({ header: table.header, row });
      }
    }
  }
  return entries;
}

function unknownServerConfigRuleRows(doc: string, expectedIds: ReadonlySet<string>): string[] {
  const unknown: string[] = [];
  for (const table of parseMarkdownTables(doc)) {
    if (!table.header.includes('Rule id')) continue;
    for (const row of table.rows) {
      const id = stripTicks(row['Rule id']);
      if (id.startsWith('server-config.') && !expectedIds.has(id)) unknown.push(id);
    }
  }
  return unknown;
}

const SERVER_CONFIG_TOOL = 'server_config_audit';
const SERVER_CONFIG_PACK = 'server-config';
const SERVER_CONFIG_PACK_VERSION = '1.0.0';
const SERVER_CONFIG_FORMATS = [
  'nginx',
  'sshd',
  'systemd',
  'dockerfile',
  'compose',
  'kubernetes',
  'tls',
] as const;
const SERVER_CONFIG_DATA_FIELDS = [
  'targetKind',
  'filesScanned',
  'filesSkipped',
  'bytesRead',
  'truncated',
  'filesByFormat',
  'observations',
  'parseErrors',
  'rulePacks',
  'rulesEvaluated',
  'rulesMatched',
] as const;
const OBSERVATION_PREFIX = 'server_config_audit:obs:<format>-<n>';
const CONCLUSION_PREFIX = 'server_config_audit:rule:<ruleId>';
const OBSERVATION_CAP_LIMITATION =
  'Observation limit (2000) reached; remaining findings were not recorded.';
const UNSUPPORTED_CANDIDATE_LIMITATION =
  'Skipped N file(s) not recognized as a supported server-config format.';
const BINARY_HINT = 'Pass a text configuration file (binary files are not supported).';
const SUPPORTED_FORMATS_HINT =
  'Pass a supported server-config format: nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON manifest, or PEM TLS certificate/private key.';
const NON_REGULAR_HINT = 'Pass a file or directory path.';

function integerRange(
  descriptor: ToolDescriptor,
  name: string,
): { name: string; default: number; min: number; max: number } {
  const properties = requireRecord(
    descriptor.inputSchema['properties'],
    descriptor.name + '.properties',
  );
  const property = requireRecord(properties[name], descriptor.name + '.' + name);
  expect(property['type'], descriptor.name + '.' + name).toBe('integer');
  const defaultValue = property['default'];
  const minimum = property['minimum'];
  const maximum = property['maximum'];
  if (
    typeof defaultValue !== 'number' ||
    typeof minimum !== 'number' ||
    typeof maximum !== 'number'
  ) {
    throw new Error('Expected numeric range for ' + descriptor.name + '.' + name);
  }
  return { name, default: defaultValue, min: minimum, max: maximum };
}

function collectEnums(value: JsonValue, enums: string[][]): void {
  if (Array.isArray(value)) {
    for (const item of value) collectEnums(item, enums);
    return;
  }
  if (isRecord(value)) {
    const enumValue = value['enum'];
    if (Array.isArray(enumValue) && enumValue.every((item) => typeof item === 'string')) {
      enums.push(enumValue as string[]);
    }
    for (const item of Object.values(value)) collectEnums(item, enums);
  }
}

afterEach(() => {
  cleanupTempDirs();
});

describe('phase 4 docs consistency', () => {
  const packs = getBuiltinRulePacks();
  const serverConfigPack: RulePack | undefined = packs.find(
    (pack) => pack.id === SERVER_CONFIG_PACK,
  );
  const tools = listTools();
  const targets = listTargets();
  const descriptor = tools.find((entry) => entry.tool.name === SERVER_CONFIG_TOOL)?.tool;
  if (descriptor === undefined) throw new Error('Missing ' + SERVER_CONFIG_TOOL + ' descriptor');
  if (serverConfigPack === undefined) throw new Error('Missing server-config rule pack');

  const readme = readDoc('README.md');
  const design = readDoc('docs/design.md');
  const evidenceContract = readDoc('docs/evidence-contract.md');
  const skill = readDoc('skills/ward/SKILL.md');
  const workflows = readDoc('skills/ward/references/workflows.md');
  const skillEvidence = readDoc('skills/ward/references/evidence-contract.md');
  const agents = readDoc('AGENTS.md');

  const designPhase4 = sliceBetween(
    design,
    '### Phase 4 Option C — ' + cs('server-config') + ' adapter',
    '**Every adapter must ship:**',
  );
  const skillPhase4 = sliceBetween(
    skill,
    '- ' + cs('server_config_audit') + '（本地 server 配置静态基线审计，Phase 4 Option C）：',
    'CLI 调用示例：',
  );
  const workflowH = workflows.slice(workflows.indexOf('## H. Server configuration baseline audit'));
  const skillEvidence42 = sliceBetween(
    skillEvidence,
    '### 4.2 Phase 4 本地 server-config evidence 约定（复用既有 kinds，无新增 kind）',
    '## 5. 引用规则（Citation）',
  );
  const contract15 = evidenceContract.slice(
    evidenceContract.indexOf('## 15. Server configuration baseline tool conventions (Phase 4)'),
  );

  const allDocs: Array<[string, string]> = [
    ['README.md', readme],
    ['docs/design.md', design],
    ['docs/evidence-contract.md', evidenceContract],
    ['skills/ward/SKILL.md', skill],
    ['skills/ward/references/workflows.md', workflows],
    ['skills/ward/references/evidence-contract.md', skillEvidence],
    ['AGENTS.md', agents],
  ];

  it('matches the Phase 4 plan rule catalog exactly', () => {
    expect(EXPECTED_SERVER_CONFIG_RULES).toHaveLength(53);
    expect(serverConfigPack.title).toBe('Server configuration security baseline');
    expect(serverConfigPack.version).toBe(SERVER_CONFIG_PACK_VERSION);
    expect(serverConfigPack.rules).toHaveLength(53);
    expect(serverConfigPack.rules.map((rule) => rule.id)).toEqual(
      EXPECTED_SERVER_CONFIG_RULES.map((rule) => rule.id),
    );
    serverConfigPack.rules.forEach((rule, index) => {
      const expected = EXPECTED_SERVER_CONFIG_RULES[index];
      if (expected === undefined) throw new Error('Missing expected rule at ' + String(index));
      const label = 'rule ' + String(index + 1) + ' ' + expected.id;
      expect(rule.id, label + ' id').toBe(expected.id);
      expect(rule.kind, label + ' kind').toBe(expected.id);
      expect(rule.appliesTo, label + ' appliesTo').toBe(expected.appliesTo);
      expect(rule.severity, label + ' severity').toBe(expected.severity);
      expect(rule.cwe, label + ' cwe').toEqual([...expected.cwe]);
      expect(rule.confidence, label + ' confidence').toBe(expected.confidence);
      expect(rule.verification.status, label + ' verification').toBe(expected.verification);
      expect((rule.verification.method ?? '').trim().length, label + ' method').toBeGreaterThan(0);
      expect(rule.title.trim().length, label + ' title').toBeGreaterThan(0);
      expect(rule.description.trim().length, label + ' description').toBeGreaterThan(0);
      expect(rule.limitations.length, label + ' limitations').toBeGreaterThan(0);
      for (const limitation of rule.limitations) {
        expect(limitation.trim().length, label + ' limitation').toBeGreaterThan(0);
      }
      expect(
        rule.remediation.summary.trim().length,
        label + ' remediation summary',
      ).toBeGreaterThan(0);
      expect((rule.remediation.steps ?? []).length, label + ' remediation steps').toBeGreaterThan(
        0,
      );
      for (const step of rule.remediation.steps ?? []) {
        expect(step.trim().length, label + ' remediation step').toBeGreaterThan(0);
      }
      expect((rule.remediation.links ?? []).length, label + ' remediation links').toBeGreaterThan(
        0,
      );
      for (const link of rule.remediation.links ?? []) {
        expect(link.startsWith('https://'), label + ' link ' + link).toBe(true);
      }
      expect(typeof rule.evaluate, label + ' evaluate').toBe('function');
    });
    const ids = serverConfigPack.rules.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(53);
    const exceeds = serverConfigPack.rules.filter((rule) => rule.id.startsWith('server-config.'));
    expect(exceeds).toHaveLength(53);
  });

  it('documents all 53 plan rule rows in design, workflows and skill evidence tables', () => {
    const expectedIds = new Set(EXPECTED_SERVER_CONFIG_RULES.map((rule) => rule.id));
    const docTables: Array<[string, string]> = [
      ['docs/design.md', design],
      ['skills/ward/references/workflows.md', workflows],
      ['skills/ward/references/evidence-contract.md', skillEvidence],
    ];
    for (const [docName, doc] of docTables) {
      const entries = serverConfigRuleRows(doc);
      expect(entries.length, docName + ' server-config rule rows').toBe(53);
      expect(
        entries.map((entry) => stripTicks(entry.row['Rule id'])),
        docName + ' rule id order',
      ).toEqual(EXPECTED_SERVER_CONFIG_RULES.map((rule) => rule.id));
      entries.forEach((entry, index) => {
        const expected = EXPECTED_SERVER_CONFIG_RULES[index];
        if (expected === undefined) throw new Error('Missing expected rule at ' + String(index));
        const row = entry.row;
        const label = docName + ' ' + expected.id;
        expect(entry.header, label + ' header').toContain('Rule id');
        expect(stripTicks(row['Kind']), label + ' kind').toBe(expected.id);
        expect((row['Severity'] ?? '').trim(), label + ' severity').toBe(expected.severity);
        expect(
          stripTicks(row['CWE'])
            .split('/')
            .map((part) => part.trim()),
          label + ' cwe',
        ).toEqual([...expected.cwe]);
        expect(Number((row['Confidence'] ?? '').trim()), label + ' confidence').toBe(
          expected.confidence,
        );
        expect((row['Verification'] ?? '').trim(), label + ' verification').toBe(
          expected.verification,
        );
        if (docName === 'docs/design.md') {
          expect(entry.header, label + ' design columns').toContain('Applies to / matches');
          expect(entry.header, label + ' design remediation column').toContain('Remediation focus');
          expect(stripTicks(row['#']), label + ' design row number').toBe(String(index + 1));
          const applies = row['Applies to / matches'] ?? '';
          expect(applies.includes(expected.appliesTo), label + ' appliesTo').toBe(true);
          for (const check of expected.checks) {
            expect(applies.includes("check === '" + check + "'"), label + ' check ' + check).toBe(
              true,
            );
          }
          expect(
            (row['Remediation focus'] ?? '').trim().length,
            label + ' remediation focus',
          ).toBeGreaterThan(0);
        }
        if (docName === 'skills/ward/references/workflows.md') {
          expect(entry.header, label + ' workflow columns').toContain('检查内容 / 含义');
          expect(
            (row['检查内容 / 含义'] ?? '').trim().length,
            label + ' workflow meaning',
          ).toBeGreaterThan(0);
        }
      });
      expect(unknownServerConfigRuleRows(doc, expectedIds), docName + ' unknown rule rows').toEqual(
        [],
      );
    }
    expect(skillEvidence).toContain('### ' + cs('server-config') + ' pack v1.0.0（53 条）');
    for (const expected of EXPECTED_SERVER_CONFIG_RULES) {
      expect(workflows.includes(expected.id), 'workflows should include ' + expected.id).toBe(true);
      expect(design.includes(expected.id), 'design should include ' + expected.id).toBe(true);
    }
  });

  it('documents descriptor arguments, schema, returns and limitations consistently', () => {
    expect(checkSchemaCompiles(descriptor.inputSchema)).toBeNull();
    expect(descriptor.inputSchema['type']).toBe('object');
    expect(descriptor.inputSchema['additionalProperties']).toBe(false);
    const dialect = descriptor.inputSchema['$schema'];
    if (dialect !== undefined) {
      expect(dialect).toBe('https://json-schema.org/draft/2020-12/schema');
    }
    const properties = requireRecord(
      descriptor.inputSchema['properties'],
      'server_config_audit.properties',
    );
    expect(Object.keys(properties).sort()).toEqual([
      'maxFileSizeBytes',
      'maxFiles',
      'maxTotalBytes',
      'rules',
    ]);
    expect(descriptor.readOnly).toBe(true);

    const ranges = ['maxFiles', 'maxFileSizeBytes', 'maxTotalBytes'].map((name) =>
      integerRange(descriptor, name),
    );
    expect(ranges).toEqual([
      { name: 'maxFiles', default: 1000, min: 1, max: 5000 },
      { name: 'maxFileSizeBytes', default: 2097152, min: 1024, max: 16777216 },
      { name: 'maxTotalBytes', default: 16777216, min: 1024, max: 67108864 },
    ]);
    const rulesProperty = requireRecord(properties['rules'], 'server_config_audit.rules');
    expect(rulesProperty['oneOf']).toEqual([
      { type: 'string', minLength: 1 },
      {
        type: 'array',
        minItems: 1,
        maxItems: 50,
        items: { type: 'string', minLength: 1 },
      },
    ]);

    const argTable = parseMarkdownTables(contract15).find((table) =>
      table.header.includes('Argument'),
    );
    if (argTable === undefined) throw new Error('Missing contract §15 arguments table');
    const argRows = argTable.rows;
    const rulesRow = argRows.find((row) => stripTicks(row['Argument']) === 'rules');
    if (rulesRow === undefined) throw new Error('Missing rules argument row');
    expect((rulesRow['Type / bounds'] ?? '').trim()).toContain(
      'string or array of 1..50 non-empty strings',
    );
    expect((rulesRow['Default'] ?? '').includes('omitted')).toBe(true);

    for (const range of ranges) {
      expect(readme).toContain(
        cs(range.name) +
          ' (' +
          String(range.default) +
          ', ' +
          String(range.min) +
          '..' +
          String(range.max) +
          ')',
      );
      expect(designPhase4).toContain(
        cs(range.name) +
          ' integer default ' +
          cs(String(range.default)) +
          ' (range ' +
          String(range.min) +
          '..' +
          String(range.max) +
          ')',
      );
      expect(skillPhase4).toContain(
        cs(range.name) +
          ' 可选整数 ' +
          String(range.min) +
          '..' +
          String(range.max) +
          '（默认 ' +
          String(range.default) +
          '）',
      );
      expect(workflowH).toContain(
        cs(range.name) +
          '：整数 ' +
          String(range.min) +
          '..' +
          String(range.max) +
          '，默认 **' +
          String(range.default) +
          '**',
      );
      expect(skillEvidence42).toContain(
        cs(range.name) +
          '（' +
          String(range.default) +
          '，' +
          String(range.min) +
          '..' +
          String(range.max) +
          '）',
      );
      expect(workflows).toContain(
        cs(range.name) + ' ' + String(range.min) + '..' + String(range.max),
      );
      const row = argRows.find((entry) => stripTicks(entry['Argument']) === range.name);
      if (row === undefined) throw new Error('Missing argument row ' + range.name);
      expect((row['Type / bounds'] ?? '').trim()).toContain(
        'integer ' + String(range.min) + '..' + String(range.max),
      );
      expect(stripTicks(row['Default'])).toBe(String(range.default));
    }

    expectNeedles('README rules selection', readme, [
      'Shared ' + cs('rules') + ' selection for rule-scan tools',
      'runs the built-in rule packs',
      'returns observations only',
    ]);
    expectNeedles('design rules schema', designPhase4, [
      'optional string or array of 1..50 non-empty strings',
      '=' + ' built-in packs',
    ]);
    expectNeedles('SKILL rules schema', skillPhase4, ['string 或 1..50 项 string 数组']);
    expectNeedles('workflows rules schema', workflowH, ['string 或 1..50 项 string 数组']);
    expectNeedles('contract rules schema', contract15, [
      'string or array of 1..50 non-empty strings',
    ]);

    expect(descriptor.returns.trim().length).toBeGreaterThan(0);
    for (const field of SERVER_CONFIG_DATA_FIELDS) {
      expect(descriptor.returns.includes(field), 'returns field ' + field).toBe(true);
    }
    for (const format of SERVER_CONFIG_FORMATS) {
      expect(descriptor.returns.includes(format), 'returns format ' + format).toBe(true);
    }
    expectNeedles('descriptor returns', descriptor.returns, [
      OBSERVATION_PREFIX,
      'server_config_audit:rule:<rule-id>',
      'Observation limit (2000) reached; remaining findings were not recorded.',
      'keyName',
      'maskedValue',
      'stringData',
      '<= 200',
    ]);

    const limitationsText = descriptor.limitations.join('\n');
    expectNeedles('descriptor limitations', limitationsText, [
      'Local read-only offline static analysis only',
      'no network connections, host probing, port scanning, live checks or configuration tests, file writes, command execution or target modification',
      'configuration content is never executed',
      'nginx include directives are not followed',
      'add_header inheritance are not resolved',
      'sshd Match blocks and Include directives are not resolved',
      'systemd drop-ins and unit overrides are not resolved',
      'Dockerfile base image contents, multi-stage copy semantics and build-time environment are not inspected',
      'compose env_file (string, list and object path form, basic dotenv syntax',
      'extends (same-file service or target-root-relative compose file with limited merge semantics',
      'compose includes',
      'Kubernetes admission controllers, defaulting, mutating webhooks, policy engines, CRDs and controller behavior are not evaluated, kind: List wrappers are expanded recursively',
      'local yaml package with safe defaults (no custom tags or code execution, bounded alias expansion)',
      'parse errors increment data.parseErrors and add a run limitation',
      'no certificate-chain building, revocation (CRL/OCSP), hostname or network checks',
      'certificate expiry is evaluated at the run timestamp',
      'exactly one certificate and one private key',
      'standalone private-key strength is checked only when no certificate block is present',
      'encrypted private keys are not inspected',
      'TLS evidence never includes certificate or private key body material',
      'keyName and maskedValue',
      'stringData facts list sorted key names only',
      'snippet fields are bounded to <= 200 characters',
      'Directory targets skip .git, .hg, .svn, node_modules, .cache, .turbo, .parcel-cache, __pycache__ and .venv',
      'symbolic links are never followed',
      'NUL byte in the first 8192 bytes',
      'capped at 2000 per run',
      'TARGET_REJECTED',
      'min(maxFileSizeBytes, maxTotalBytes)',
    ]);
  });

  it('keeps output.data fields, ids and schema aligned with real results and docs', async () => {
    const root = createTempDir();
    writeFixtureTree(root, vulnerableFixtureFiles());
    const result = await runTool(
      { tool: SERVER_CONFIG_TOOL, target: root, kind: SERVER_CONFIG_PACK },
      { now: () => FIXED_NOW, version: WARD_VERSION },
    );
    expect(validateToolRunResult(result)).toEqual(result);
    expect(result.schemaVersion).toBe(1);
    expect(result.meta.tool).toBe(SERVER_CONFIG_TOOL);
    expect(result.meta.adapter).toBe(SERVER_CONFIG_PACK);
    expect(result.summary?.length ?? 0).toBeGreaterThan(0);
    const data = requireRecord(result.data, 'result.data');
    expect(Object.keys(data).sort()).toEqual([...SERVER_CONFIG_DATA_FIELDS].sort());
    expect(data['targetKind']).toBe(SERVER_CONFIG_PACK);
    for (const field of ['filesByFormat', 'observations'] as const) {
      expect(Object.keys(requireRecord(data[field], field)).sort()).toEqual(
        [...SERVER_CONFIG_FORMATS].sort(),
      );
    }
    expect(data['truncated']).toBe(false);
    expect(data['parseErrors']).toBe(0);

    const observations = result.findings.filter((finding) => finding.findingType === 'observation');
    const conclusions = result.findings.filter((finding) => finding.findingType === 'conclusion');
    expect(observations.length).toBeGreaterThan(0);
    expect(conclusions.length).toBeGreaterThan(0);
    const observationPattern =
      /^server_config_audit:obs:(nginx|sshd|systemd|dockerfile|compose|kubernetes|tls)-[0-9]+$/;
    const kindPattern = /^server-config\.(nginx|sshd|systemd|dockerfile|compose|kubernetes|tls)$/;
    const observationIds = new Set<string>();
    for (const observation of observations) {
      expect(observationPattern.test(observation.id), 'observation id ' + observation.id).toBe(
        true,
      );
      expect(kindPattern.test(observation.kind), 'observation kind ' + observation.kind).toBe(true);
      observationIds.add(observation.id);
      for (const evidence of observation.evidence) {
        expect(evidence.kind, observation.id + ' evidence kind').toBe('location');
      }
    }
    const conclusionPattern = /^server_config_audit:rule:server-config\.[a-z0-9.-]+(:[0-9]+)?$/;
    for (const conclusion of conclusions) {
      expect(conclusionPattern.test(conclusion.id), 'conclusion id ' + conclusion.id).toBe(true);
      expect(conclusion.kind, conclusion.id + ' kind').toMatch(/^server-config\./);
      expect(conclusion.rule, conclusion.id + ' rule').toEqual({
        id: conclusion.kind,
        pack: SERVER_CONFIG_PACK,
        version: SERVER_CONFIG_PACK_VERSION,
      });
      expect((conclusion.references ?? []).length).toBeGreaterThan(0);
      for (const reference of conclusion.references ?? []) {
        expect(observationIds.has(reference), conclusion.id + ' reference ' + reference).toBe(true);
      }
      for (const evidence of conclusion.evidence) {
        expect(evidence.kind, conclusion.id + ' evidence kind').toBe('location');
      }
    }

    const docFieldChecks: Array<[string, string]> = [
      ['README.md', readme],
      ['docs/design.md', designPhase4],
      ['skills/ward/SKILL.md', skillPhase4],
      ['workflows §H', workflowH],
      ['skill evidence §4.2', skillEvidence42],
      ['docs/evidence-contract §15', contract15],
    ];
    for (const [name, text] of docFieldChecks) {
      for (const field of SERVER_CONFIG_DATA_FIELDS) {
        expect(text.includes(field), name + ' data field ' + field).toBe(true);
      }
      for (const format of SERVER_CONFIG_FORMATS) {
        expect(text.includes(format), name + ' format ' + format).toBe(true);
      }
      expect(text.includes(OBSERVATION_PREFIX), name + ' observation prefix').toBe(true);
    }
    for (const [name, text] of [
      ['docs/design.md', designPhase4],
      ['skills/ward/SKILL.md', skill],
      ['workflows §H', workflowH],
      ['skill evidence §4.2', skillEvidence42],
    ] as Array<[string, string]>) {
      expect(text.includes(CONCLUSION_PREFIX), name + ' conclusion prefix').toBe(true);
    }
    expect(contract15.includes('<tool>:rule:<ruleId>')).toBe(true);

    const marker = '### ' + cs('output.data');
    const markerIndex = contract15.indexOf(marker);
    expect(markerIndex, 'contract §15 output.data section').toBeGreaterThanOrEqual(0);
    const fenceStart = contract15.indexOf(BT + BT + BT + 'json', markerIndex);
    expect(fenceStart, 'contract §15 output.data json fence').toBeGreaterThanOrEqual(0);
    const fenceEnd = contract15.indexOf(BT + BT + BT, fenceStart + 7);
    expect(fenceEnd, 'contract §15 output.data json fence end').toBeGreaterThan(fenceStart);
    const sample = requireRecord(
      JSON.parse(contract15.slice(fenceStart + 7, fenceEnd)) as JsonValue,
      'contract §15 output.data sample',
    );
    expect(Object.keys(sample).sort()).toEqual([...SERVER_CONFIG_DATA_FIELDS].sort());
    expect(
      Object.keys(requireRecord(sample['filesByFormat'], 'sample filesByFormat')).sort(),
    ).toEqual([...SERVER_CONFIG_FORMATS].sort());
    expect(
      Object.keys(requireRecord(sample['observations'], 'sample observations')).sort(),
    ).toEqual([...SERVER_CONFIG_FORMATS].sort());
    expect(sample['targetKind']).toBe(SERVER_CONFIG_PACK);
    expect(sample['rulePacks']).toEqual([
      { id: SERVER_CONFIG_PACK, version: SERVER_CONFIG_PACK_VERSION },
    ]);

    const schema = JSON.parse(readDoc('schema/ward-result.schema.json')) as JsonValue;
    const schemaRecord = requireRecord(schema, 'schema');
    expect(requireRecord(schemaRecord['properties'], 'schema.properties')['schemaVersion']).toEqual(
      {
        const: 1,
      },
    );
    expect(
      Object.keys(requireRecord(schemaRecord['properties'], 'schema.properties')).sort(),
    ).toEqual(['data', 'findings', 'limitations', 'meta', 'schemaVersion', 'summary']);
    expect(Array.isArray(schemaRecord['required']), 'schema.required').toBe(true);
    expect(schemaRecord['required']).toEqual(['schemaVersion', 'meta', 'findings', 'limitations']);
    const defs = requireRecord(schemaRecord['$defs'], 'schema.$defs');
    const finding = requireRecord(defs['finding'], 'schema.$defs.finding');
    expect(Object.keys(requireRecord(finding['properties'], 'finding.properties')).sort()).toEqual([
      'confidence',
      'cwe',
      'data',
      'evidence',
      'findingType',
      'id',
      'kind',
      'limitations',
      'meta',
      'references',
      'remediation',
      'rule',
      'severity',
      'summary',
      'tags',
      'title',
      'verification',
    ]);
    const enums: string[][] = [];
    collectEnums(schema, enums);
    const evidenceEnum = enums.find(
      (values) => values.includes('location') && values.includes('http') && values.includes('tls'),
    );
    expect(evidenceEnum).toBeDefined();
    expect([...(evidenceEnum ?? [])].sort()).toEqual([
      'address',
      'file',
      'http',
      'json',
      'location',
      'string',
      'tls',
    ]);

    expectNeedles('docs/evidence-contract §15', contract15, [
      'schemaVersion: 1',
      'no new evidence kinds',
      'source: ' + "'path'",
      'TargetKind.source',
      'server_config_audit',
      '53 rules, version ' + cs(SERVER_CONFIG_PACK_VERSION),
      'seven Phase 4 fact kinds',
      '28 total',
      'server_config_audit:obs:<format>-<n>',
      '<tool>:rule:<ruleId>[:<n>]',
      '2000',
      OBSERVATION_CAP_LIMITATION,
      'yaml',
      'ISC',
      '^2.x',
      'keyName',
      'maskedValue',
      'stringData',
      'redactSecretsInText',
      'redactSecretsInJsonValue',
      'boundSnippetsInJsonValue',
      'readTextFileCapped(absPath, Math.min(maxFileSizeBytes, maxTotalBytes))',
      'TARGET_NOT_FOUND',
      'TARGET_REJECTED',
      NON_REGULAR_HINT,
    ]);
    expectNeedles('skill evidence §4.2', skillEvidence42, [
      'Phase 4 本地 server-config evidence 约定',
      '无新增 kind',
      '^2.x',
      'yaml',
      'ISC',
      OBSERVATION_PREFIX,
      'server_config_audit:rule:<ruleId>[:<n>]',
      'output.data',
      '2000',
      OBSERVATION_CAP_LIMITATION,
      'keyName',
      'maskedValue',
      'stringData',
      'maskSecret',
      'redactSecretsInText',
      'redactSecretsInJsonValue',
      'boundSnippetsInJsonValue',
      'TARGET_REJECTED',
      'maxFiles',
      'maxFileSizeBytes',
      'maxTotalBytes',
    ]);
    expectNeedles('skill evidence version note', skillEvidence, [
      cs('schemaVersion') + ' 仍为 ' + cs('1'),
      '无新增 evidence kind',
      cs('FACT_KINDS') +
        ' 当时共 28 种（5 + 8 + 8 + 7；item #27 后 29 种，增加 ' +
        cs('generic.secret') +
        '）',
      `item #27 后为 ${ITEM_27_CATALOG.packs} 个 / ${ITEM_27_CATALOG.rules} 条`,
    ]);
  });

  it('documents builtin pack counts, tools and kinds and marks Phase 4 as shipped', () => {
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
      expect(pack.version).toBe(pack.id === 'website' ? '1.1.0' : SERVER_CONFIG_PACK_VERSION);
    }
    const factValues = Object.values(FACT_KINDS);
    expect(factValues).toHaveLength(32);
    expect(factValues.filter((kind) => kind.startsWith('server-config.'))).toHaveLength(7);
    expect(factValues.filter((kind) => kind.startsWith('generic.'))).toHaveLength(1);
    expect(factValues.filter((kind) => kind.startsWith('go-binary.'))).toHaveLength(3);

    const toolNames = tools.map((entry) => entry.tool.name);
    const kindIds = targets.map((entry) => entry.kind.id);
    expect(toolNames).toHaveLength(9);
    expect(kindIds).toHaveLength(8);
    expect([...toolNames].sort()).toEqual([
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
    expect([...kindIds].sort()).toEqual([
      'asar-archive',
      'electron-app',
      'generic-file',
      'go-binary',
      'javascript-bundle',
      'server-config',
      'web-frontend',
      'website',
    ]);

    expectNeedles('README.md', readme, [
      'Phase 4 (Option C, shipped)',
      'Shipped (Phase 4 Option C)',
      `Built-in rule packs total ${BUILTIN_RULE_COUNT} rules`,
      'there are 9 built-in tools, 8 target kinds and 32 ' + cs('FACT_KINDS') + ' constants',
      'server_config_audit',
      cs('server-config') + ' adapter',
      OBSERVATION_PREFIX,
    ]);
    expectNeedles('docs/design.md', design, [
      'Phase 4 Option C (shipped)',
      `Built-in rule packs total ${BUILTIN_RULE_COUNT} rules`,
      'built-in tools total 9 across 8 target kinds, and ' +
        cs('FACT_KINDS') +
        ' holds 32 constants',
      '### Phase 4 Option C — ' + cs('server-config') + ' adapter',
      cs('server-config') + ' rule pack (53 rules, version ' + cs(SERVER_CONFIG_PACK_VERSION) + ')',
      OBSERVATION_PREFIX,
      'server_config_audit',
    ]);
    expectNeedles('skills/ward/SKILL.md', skill, [
      'Phase 4 Option C',
      '均已实现',
      `内置共 ${BUILTIN_RULE_COUNT} 条规则`,
      '9 个工具、8 个 target kind、32 种 fact kind',
      'server_config_audit',
      cs('server-config'),
      OBSERVATION_PREFIX,
    ]);
    expectNeedles('skills/ward/references/workflows.md', workflows, [
      '### D.3 server-config（Phase 4 Option C，已实现）',
      '## H. Server configuration baseline audit（server_config_audit，Phase 4 Option C 已实现）',
      'rule pack ' + cs('server-config') + ' 53 条',
      'D.5–D.7 仍尚未实现',
      OBSERVATION_PREFIX,
      'server_config_audit',
    ]);
    expectNeedles('skill evidence quick reference', skillEvidence, [
      'Phase 4 Option C 同样不修改 result contract',
      '### ' + cs('server-config') + ' pack v1.0.0（53 条）',
      'Phase 4 时内置 rule packs 共 4 个 / 120 条',
      cs('FACT_KINDS') +
        ' 当时共 28 种（5 + 8 + 8 + 7；item #27 后 29 种，增加 ' +
        cs('generic.secret') +
        '）',
      OBSERVATION_PREFIX,
      'server_config_audit',
    ]);
    expectNeedles('docs/evidence-contract.md', evidenceContract, [
      '## 15. Server configuration baseline tool conventions (Phase 4)',
      'server_config_audit',
      cs('server-config') + ' (53 rules, version ' + cs(SERVER_CONFIG_PACK_VERSION) + ')',
      'no new evidence kinds',
      'schemaVersion: 1',
      'seven Phase 4 fact kinds',
      '28 total',
      OBSERVATION_PREFIX,
    ]);
    expectNeedles('AGENTS.md', agents, [
      `builtin rules total ${ITEM_27_CATALOG.rules} across ${ITEM_27_CATALOG.packs} packs`,
      `Builtin packs (${packs.length}, ${BUILTIN_RULE_COUNT} rules)`,
      'rule pack ' + cs('server-config') + ' with 53 rules',
      '32 fact kinds',
      cs('FACT_KINDS') + ' holds 32 kinds',
      'Phase 4 = Option C',
      'server_config_audit',
      cs('server-config'),
    ]);
    for (const [name, doc] of allDocs) {
      expect(doc.includes('server_config_audit'), name + ' mentions server_config_audit').toBe(
        true,
      );
      expect(doc.includes(SERVER_CONFIG_PACK), name + ' mentions server-config').toBe(true);
    }
    const forbidden = [
      'phase 4 later',
      'phase 4 (planned)',
      'phase 4 option c (planned)',
      'phase 4 is not implemented',
      'server-config adapter is planned',
      'server-config adapter is not implemented',
      'server_config_audit is planned',
      'server_config_audit is not implemented',
      'not yet registered',
      'not registered yet',
    ];
    for (const [name, doc] of allDocs) {
      const lower = doc.toLowerCase();
      for (const phrase of forbidden) {
        expect(lower.includes(phrase), name + ' contradictory phrase: ' + phrase).toBe(false);
      }
    }
  });

  it('documents the yaml dependency, ISC license and offline read-only boundary consistently', () => {
    const pkg = requireRecord(JSON.parse(readDoc('package.json')) as JsonValue, 'package.json');
    const dependencies = requireRecord(pkg['dependencies'], 'package.json dependencies');
    expect(Object.keys(dependencies).sort()).toEqual(['@modelcontextprotocol/sdk', 'ajv', 'yaml']);
    expect(dependencies['yaml']).toBe('^2.9.1');
    const lock = requireRecord(
      JSON.parse(readDoc('package-lock.json')) as JsonValue,
      'package-lock.json',
    );
    const packages = requireRecord(lock['packages'], 'package-lock.json packages');
    const rootPackage = requireRecord(packages[''], 'package-lock root package');
    expect(requireRecord(rootPackage['dependencies'], 'lock root dependencies')['yaml']).toBe(
      '^2.9.1',
    );
    const yamlPackage = requireRecord(packages['node_modules/yaml'], 'lock yaml package');
    expect(yamlPackage['version']).toBe('2.9.1');
    expect(yamlPackage['license']).toBe('ISC');
    const installed = requireRecord(
      JSON.parse(readDoc('node_modules/yaml/package.json')) as JsonValue,
      'installed yaml package',
    );
    expect(installed['version']).toBe('2.9.1');
    expect(installed['license']).toBe('ISC');

    for (const [name, doc] of allDocs) {
      expect(doc.includes('yaml'), name + ' should mention yaml').toBe(true);
      expect(doc.includes('ISC'), name + ' should mention ISC').toBe(true);
      expect(/\^2\.[0-9x]/.test(doc), name + ' should mention the yaml version range').toBe(true);
    }
    for (const [name, doc] of [
      ['README.md', readme],
      ['docs/design.md', designPhase4],
      ['docs/evidence-contract.md §15', contract15],
      ['AGENTS.md', agents],
    ] as Array<[string, string]>) {
      expect(/read-only/i.test(doc), name + ' read-only').toBe(true);
      expect(/offline/i.test(doc), name + ' offline').toBe(true);
    }
    for (const [name, doc] of [
      ['skills/ward/SKILL.md', skill],
      ['workflows §H', workflowH],
      ['skill evidence', skillEvidence],
    ] as Array<[string, string]>) {
      expect(doc.includes('只读'), name + ' 只读').toBe(true);
      expect(doc.includes('离线'), name + ' 离线').toBe(true);
    }
    expect(descriptor.readOnly).toBe(true);
    expectPatterns('README offline boundary', readme, [/no host connections/i, /no port scans/i]);
    expectPatterns('design offline boundary', designPhase4, [
      /no network connections/i,
      /port scanning/i,
      /configuration content is never executed/i,
    ]);
    expectPatterns('contract §15 offline boundary', contract15, [
      /never opens network connections/i,
      /never probes live hosts or scans ports/i,
      /never executes configuration content/i,
    ]);
    expectNeedles('AGENTS offline boundary', agents, [
      'no network connections, no host probing/port scanning, no live checks, no file writes, no command execution',
    ]);
  });

  it('documents static limitations, masking, caps, hints and error tables consistently', () => {
    const englishStaticNeedles = [
      'include',
      'Match',
      'Include',
      'drop-in',
      'env_file',
      'extends',
      'includes',
      'admission',
      'defaulting',
      'kind: List',
      'chain',
      'revocation',
      'timestamp',
      'encrypted',
      'mismatch',
      'keyName',
      'maskedValue',
      'stringData',
      'body',
    ];
    for (const [name, doc] of [
      ['README.md', readme],
      ['docs/design.md', designPhase4],
      ['docs/evidence-contract.md §15', contract15],
      ['AGENTS.md', agents],
    ] as Array<[string, string]>) {
      expectNeedles(name + ' static limitations', doc, englishStaticNeedles);
      if (name !== 'AGENTS.md') {
        expect(doc.includes('add_header'), name + ' add_header').toBe(true);
      } else {
        expect(doc.includes('header inheritance'), name + ' header inheritance').toBe(true);
      }
    }
    const chineseStaticNeedles = [
      'include',
      'add_header',
      'Match',
      'Include',
      'drop-in',
      'env_file',
      'extends',
      'includes',
      'admission',
      'defaulting',
      'kind: List',
      'chain',
      'revocation',
      'timestamp',
      '加密私钥',
      'mismatch',
      'keyName',
      'maskedValue',
      'stringData',
      '正文',
    ];
    for (const [name, doc] of [
      ['skills/ward/SKILL.md', skillPhase4],
      ['workflows §H', workflowH],
      ['skill evidence §4.2', skillEvidence42],
    ] as Array<[string, string]>) {
      expectNeedles(name + ' static limitations', doc, chineseStaticNeedles);
      expectPatterns(name + ' snippet bound', doc, [/≤\s*200|<= 200/]);
      expectPatterns(name + ' offline static analysis', doc, [/只读|静态/]);
    }

    expectNeedles('docs/design.md masking helpers', designPhase4, [
      'maskSecret',
      'redactSecretsInText',
      'redactSecretsInJsonValue',
      'boundSnippetsInJsonValue',
    ]);
    expectNeedles('docs/evidence-contract §15 masking helpers', contract15, [
      'maskSecret',
      'redactSecretsInText',
      'redactSecretsInJsonValue',
      'boundSnippetsInJsonValue',
    ]);
    expectNeedles('skill evidence §4.2 masking helpers', skillEvidence42, [
      'maskSecret',
      'redactSecretsInText',
      'redactSecretsInJsonValue',
      'boundSnippetsInJsonValue',
    ]);
    expectNeedles('AGENTS masking helpers', agents, [
      'maskSecret',
      'redactSecretsInText',
      'redactSecretsInJsonValue',
      'boundSnippetsInJsonValue',
    ]);
    expectNeedles('README masking', readme, [
      'keyName',
      'maskedValue',
      'stringData',
      'never emit raw secrets',
    ]);
    expectNeedles('docs/design.md masking', designPhase4, [
      'never appear in any result field',
      'TLS evidence never includes certificate or private-key bodies',
      'stringData keys: <names>',
    ]);
    expectNeedles('contract §15 masking', contract15, [
      'MUST NOT appear in any result field',
      'TLS evidence never includes key or certificate body content',
      'stringData keys: <names>',
    ]);
    expectNeedles('skills/ward/SKILL.md masking', skillPhase4, [
      '绝不包含证书/私钥正文',
      '仅列排序后的 key 名称',
    ]);
    expectNeedles('workflows §H masking', workflowH, [
      '绝不 dump 证书/私钥正文',
      '只列 sorted key 名称',
    ]);
    expectNeedles('skill evidence §4.2 masking', skillEvidence42, [
      '绝不包含证书或私钥正文',
      'stringData keys: <names>',
    ]);

    for (const [name, doc] of [
      ['docs/design.md', designPhase4],
      ['skills/ward/SKILL.md', skillPhase4],
      ['workflows §H', workflowH],
      ['skill evidence §4.2', skillEvidence42],
      ['docs/evidence-contract.md §15', contract15],
    ] as Array<[string, string]>) {
      expect(doc.includes(OBSERVATION_CAP_LIMITATION), name + ' observation cap limitation').toBe(
        true,
      );
    }
    for (const [name, doc] of [
      ['docs/design.md', designPhase4],
      ['skills/ward/SKILL.md', skillPhase4],
      ['workflows §H', workflowH],
      ['docs/evidence-contract.md §15', contract15],
    ] as Array<[string, string]>) {
      expect(
        doc.includes(UNSUPPORTED_CANDIDATE_LIMITATION),
        name + ' unsupported candidate limitation',
      ).toBe(true);
      expect(doc.includes('min(maxFileSizeBytes, maxTotalBytes)'), name + ' single-file cap').toBe(
        true,
      );
      expect(doc.includes('2000'), name + ' observation cap').toBe(true);
    }

    expectNeedles('README hints', readme, [
      BINARY_HINT,
      SUPPORTED_FORMATS_HINT,
      NON_REGULAR_HINT,
      'TARGET_REJECTED',
      'TARGET_NOT_FOUND',
    ]);
    expectNeedles('docs/design.md hints', designPhase4, [
      SUPPORTED_FORMATS_HINT,
      NON_REGULAR_HINT,
      'TARGET_REJECTED',
      'TARGET_NOT_FOUND',
    ]);
    expectNeedles('workflows §H hints', workflowH, [
      SUPPORTED_FORMATS_HINT,
      NON_REGULAR_HINT,
      'TARGET_REJECTED',
    ]);
    expectNeedles('skills/ward/SKILL.md hints', skillPhase4, [NON_REGULAR_HINT, 'TARGET_REJECTED']);
    expectNeedles('contract §15 hints', contract15, [
      NON_REGULAR_HINT,
      'TARGET_NOT_FOUND',
      'TARGET_REJECTED',
    ]);
    expectNeedles('skill evidence §4.2 rejection', skillEvidence42, ['TARGET_REJECTED']);

    for (const [docName, doc] of [
      ['README.md', readme],
      ['docs/design.md', design],
      ['docs/evidence-contract.md', evidenceContract],
      ['skills/ward/references/workflows.md', workflows],
    ] as Array<[string, string]>) {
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
    expectNeedles('contract §15 error behavior', contract15, [
      'TARGET_NOT_FOUND',
      'TARGET_REJECTED',
      'readTextFileCapped',
    ]);
  });

  it('keeps all documentation tables well-formed', () => {
    for (const [name, doc] of allDocs) {
      const tables = parseMarkdownTables(doc).length;
      const checked = expectWellFormedTables(name, doc);
      if (tables > 0) {
        expect(checked, name + ' table rows checked').toBeGreaterThan(0);
      } else {
        expect(checked, name + ' table rows checked').toBe(0);
      }
    }
  });
});
