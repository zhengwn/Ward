import { canonicalJson, WARD_VERSION } from '../core/index.js';
import type {
  ErrorPayload,
  Evidence,
  JsonObject,
  JsonValue,
  TargetCatalogEntry,
  ToolCatalogEntry,
  ToolRunResult,
} from '../core/index.js';
import { redactSecretsInText } from '../adapters/shared/secrets.js';
import { boundText } from '../adapters/shared/text.js';
import type { CliCommand } from './args.js';

const MAX_ERROR_ISSUES = 20;
const MAX_ERROR_DETAIL_CHARS = 200;

function isJsonRecord(value: JsonValue | undefined): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function globalUsage(): string {
  return [
    `Ward ${WARD_VERSION} - evidence-first analysis toolkit for authorized security research`,
    '',
    'Usage:',
    '  ward <command> [options]',
    '',
    'Commands:',
    '  targets   List registered target kinds with their adapter and tools',
    '  tools     List registered tools, optionally filtered by target kind or adapter id',
    '  run       Run a registered tool against a target (file, directory, or URL depending on kind)',
    '',
    'Global options:',
    '  -h, --help     Show this help',
    '  -V, --version  Show the Ward version',
    '',
    'Run "ward <command> --help" for command-specific options.',
  ].join('\n');
}

export function commandUsage(command: CliCommand): string {
  switch (command) {
    case 'targets':
      return [
        'Usage: ward targets [--json]',
        '',
        'List registered target kinds with their adapter, tools and external tools.',
        '',
        'Options:',
        '  --json      Output canonical JSON: { "targets": TargetCatalogEntry[] }',
        '  -h, --help  Show this help',
      ].join('\n');
    case 'tools':
      return [
        'Usage: ward tools [selector] [--json]',
        '',
        'List registered tools. selector may be a target kind id (e.g. generic-file)',
        'or an adapter id (e.g. generic-strings).',
        '',
        'Options:',
        '  --json      Output canonical JSON: { "tools": ToolCatalogEntry[] }',
        '  -h, --help  Show this help',
      ].join('\n');
    case 'run':
      return [
        'Usage: ward run <tool> --target <target> [--kind <kind>] [--args <json>] [--json]',
        '',
        'Run a registered tool against a target (file, directory, or URL depending on kind).',
        '',
        'Arguments:',
        '  <tool>  Registered tool name, e.g. generic_strings_extract',
        '',
        'Options:',
        '  --target <target>  Target path or URL depending on kind (required)',
        '  --kind <kind>    Target kind id (required for some tools, see "ward tools")',
        '  --args <json>    Tool arguments as a JSON object (default: {})',
        '  --json           Output the canonical ToolRunResult JSON',
        '  -h, --help       Show this help',
        '',
        'Example:',
        `  ward run generic_strings_extract --target ./sample.bin --args '{"minLength":6}' --json`,
      ].join('\n');
  }
}

function sanitizeErrorDetail(value: string): string {
  const whole = redactSecretsInText(value, { extendedAssignments: true });
  // A second pass per whitespace token catches assignments preceded by a
  // benign `label: KEY=value` prefix that the whole-string scan can consume.
  const tokenized = whole
    .split(/\s+/)
    .map((token) => redactSecretsInText(token, { extendedAssignments: true }))
    .join(' ');
  return boundText(tokenized.trim(), MAX_ERROR_DETAIL_CHARS);
}

function renderErrorDetails(details: JsonObject | undefined): string[] {
  if (details === undefined) return [];
  const lines: string[] = [];
  const issues = details['issues'];
  if (Array.isArray(issues)) {
    const rendered: string[] = [];
    for (const rawIssue of issues.slice(0, MAX_ERROR_ISSUES)) {
      if (!isJsonRecord(rawIssue)) continue;
      const rawPath = rawIssue['path'];
      const rawMessage = rawIssue['message'];
      const issuePath =
        typeof rawPath === 'string' && rawPath.length > 0 ? sanitizeErrorDetail(rawPath) : '/';
      const issueMessage = typeof rawMessage === 'string' ? sanitizeErrorDetail(rawMessage) : '';
      rendered.push(issueMessage.length > 0 ? `${issuePath}: ${issueMessage}` : issuePath);
    }
    if (rendered.length > 0) {
      lines.push('details.issues:');
      for (const issue of rendered) lines.push(`  - ${issue}`);
      if (issues.length > MAX_ERROR_ISSUES) {
        lines.push(`  - ... and ${String(issues.length - MAX_ERROR_ISSUES)} more issue(s)`);
      }
    }
  }
  const allowedKinds = details['allowedKinds'];
  if (Array.isArray(allowedKinds)) {
    const names = allowedKinds.filter((item): item is string => typeof item === 'string');
    if (names.length > 0) {
      lines.push(`details.allowedKinds: ${names.map(sanitizeErrorDetail).join(', ')}`);
    }
  }
  return lines;
}

export function renderError(payload: ErrorPayload): string {
  const lines = [`ward: error [${payload.error.code}]: ${payload.error.message}`];
  if (payload.error.hint !== undefined) lines.push(`hint: ${payload.error.hint}`);
  lines.push(...renderErrorDetails(payload.error.details));
  return lines.join('\n') + '\n';
}

export function renderTargets(entries: TargetCatalogEntry[]): string {
  if (entries.length === 0) return 'No targets registered.\n';
  const header = ['KIND', 'ADAPTER', 'TOOLS', 'EXTERNAL TOOLS', 'DESCRIPTION'];
  const rows: string[][] = entries.map((entry) => [
    entry.kind.id,
    entry.adapterId,
    entry.tools.length > 0 ? entry.tools.join(', ') : '-',
    entry.externalTools.length > 0 ? entry.externalTools.map((tool) => tool.name).join(', ') : '-',
    entry.kind.description,
  ]);
  const widths = header.map((title, column) => {
    const cellWidths = rows.map((row) => (row[column] ?? '').length);
    return Math.max(title.length, ...cellWidths);
  });
  const formatRow = (row: string[]): string =>
    row
      .map((cell, column) => {
        if (column === row.length - 1) return cell;
        return cell.padEnd(widths[column] ?? 0);
      })
      .join('  ')
      .trimEnd();
  return [formatRow(header), ...rows.map(formatRow)].join('\n') + '\n';
}

function formatLiteral(value: JsonValue | undefined): string {
  if (value === undefined) return 'undefined';
  return canonicalJson(value);
}

function describeType(value: JsonValue | undefined): string {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    const names = value.filter((item): item is string => typeof item === 'string');
    if (names.length > 0) return names.join(' | ');
  }
  return 'any';
}

function describeSchemaType(schema: JsonObject, depth = 0): string {
  const direct = describeType(schema['type']);
  if (direct !== 'any') {
    if (schema['type'] === 'array') {
      const items = schema['items'];
      if (isJsonRecord(items)) {
        const itemType = describeSchemaType(items, depth + 1);
        if (itemType !== 'any') {
          return itemType.includes(' | ') ? `(${itemType})[]` : `${itemType}[]`;
        }
      }
      return 'array';
    }
    return direct;
  }
  if (depth >= 4) return 'any';
  const variantsRaw = schema['oneOf'] ?? schema['anyOf'];
  if (Array.isArray(variantsRaw)) {
    const names: string[] = [];
    for (const variant of variantsRaw) {
      if (!isJsonRecord(variant)) continue;
      const name = describeSchemaType(variant, depth + 1);
      if (name !== 'any' && !names.includes(name)) names.push(name);
    }
    if (names.length > 0) return names.join(' | ');
  }
  return 'any';
}

function formatArgument(name: string, rawSchema: JsonValue | undefined, required: boolean): string {
  const schema: JsonObject = isJsonRecord(rawSchema) ? rawSchema : {};
  const type = describeSchemaType(schema);
  const flags: string[] = [];
  if (required) flags.push('required');
  const enumValues = schema['enum'];
  if (Array.isArray(enumValues) && enumValues.length > 0) {
    flags.push('enum: ' + enumValues.map((item) => formatLiteral(item)).join(' | '));
  }
  const defaultValue = schema['default'];
  if (defaultValue !== undefined) flags.push('default: ' + formatLiteral(defaultValue));
  const minimum = schema['minimum'];
  if (typeof minimum === 'number') flags.push('minimum: ' + String(minimum));
  const maximum = schema['maximum'];
  if (typeof maximum === 'number') flags.push('maximum: ' + String(maximum));
  const head = flags.length > 0 ? `${name}  ${type} (${flags.join('; ')})` : `${name}  ${type}`;
  const description = schema['description'];
  if (typeof description === 'string' && description.length > 0) return `${head}  ${description}`;
  return head;
}

function renderToolEntry(entry: ToolCatalogEntry): string {
  const { tool } = entry;
  const kinds = entry.targetKinds.map((kind) => kind.id).join(', ') || '-';
  const lines: string[] = [];
  lines.push(`${tool.name}  (adapter: ${entry.adapterId}; targets: ${kinds})`);
  const explicit = entry.targetKinds.filter((kind) => kind.requiresExplicitKind);
  if (explicit.length > 0) {
    lines.push(`  --kind required for: ${explicit.map((kind) => kind.id).join(', ')}`);
  }
  lines.push(`  ${tool.description}`);
  lines.push(`  Returns: ${tool.returns}`);

  const schema = tool.inputSchema;
  const propertiesValue = schema['properties'];
  const properties = isJsonRecord(propertiesValue) ? propertiesValue : undefined;
  const propertyNames = properties === undefined ? [] : Object.keys(properties);
  if (propertyNames.length === 0) {
    lines.push('    Arguments: (none)');
  } else {
    const requiredRaw = schema['required'];
    const required = new Set(
      Array.isArray(requiredRaw)
        ? requiredRaw.filter((item): item is string => typeof item === 'string')
        : [],
    );
    lines.push('  Arguments:');
    for (const name of propertyNames) {
      const propertySchema = properties === undefined ? undefined : properties[name];
      lines.push(`    ${formatArgument(name, propertySchema, required.has(name))}`);
    }
  }

  lines.push('  Limitations:');
  for (const limitation of tool.limitations) lines.push(`    - ${limitation}`);
  return lines.join('\n');
}

export function renderTools(entries: ToolCatalogEntry[]): string {
  if (entries.length === 0) return 'No tools registered.\n';
  return entries.map(renderToolEntry).join('\n\n') + '\n';
}

function formatEvidence(evidence: Evidence): string {
  const parts: string[] = [evidence.kind, evidence.source];
  if (evidence.offset !== undefined) {
    parts.push(`offset=0x${evidence.offset.toString(16)} (${evidence.offset})`);
  }
  if (evidence.length !== undefined) parts.push(`length=${evidence.length}`);
  if (evidence.address !== undefined) parts.push(`address=${evidence.address}`);
  if (evidence.location !== undefined) {
    parts.push(`location=${evidence.location.line}:${evidence.location.column}`);
  }
  if (evidence.snippet !== undefined) parts.push(`snippet=${JSON.stringify(evidence.snippet)}`);
  if (evidence.note !== undefined) parts.push(`note=${JSON.stringify(evidence.note)}`);
  if (evidence.extra !== undefined) parts.push(`extra=${canonicalJson(evidence.extra)}`);
  return parts.join(' ');
}

export function renderRunResult(result: ToolRunResult): string {
  const { meta } = result;
  const { target } = meta;
  const lines: string[] = [];
  lines.push(`Tool: ${meta.tool}  (adapter: ${meta.adapter}, target kind: ${target.kind})`);
  if (target.sizeBytes !== undefined && target.sha256 !== undefined) {
    lines.push(
      `Target: ${target.path} (${String(target.sizeBytes)} bytes, sha256: ${target.sha256})`,
    );
  } else {
    lines.push(`Target: ${target.path} (kind: ${target.kind})`);
  }
  lines.push(`Run at: ${meta.timestamp} in ${meta.durationMs} ms (ward ${meta.wardVersion})`);
  if (result.summary !== undefined) lines.push(`Summary: ${result.summary}`);

  if (result.findings.length === 0) {
    lines.push('Findings: none');
  } else {
    lines.push(`Findings (${result.findings.length}):`);
    result.findings.forEach((finding, index) => {
      lines.push(
        `  [${index}] ${finding.id}  ${finding.findingType}  ${finding.kind}  ${finding.title}`,
      );
      if (finding.summary !== undefined) lines.push(`       summary: ${finding.summary}`);
      for (const evidence of finding.evidence) {
        lines.push(`       evidence: ${formatEvidence(evidence)}`);
      }
      if (finding.confidence !== undefined) {
        lines.push(`       confidence: ${finding.confidence}`);
      }
      if (finding.cwe !== undefined && finding.cwe.length > 0) {
        lines.push(`       cwe: ${finding.cwe.join(', ')}`);
      }
      if (finding.tags !== undefined && finding.tags.length > 0) {
        lines.push(`       tags: ${finding.tags.join(', ')}`);
      }
      if (finding.verification !== undefined) {
        const method =
          finding.verification.method !== undefined
            ? ` (method: ${finding.verification.method})`
            : '';
        lines.push(`       verification: ${finding.verification.status}${method}`);
      }
      if (finding.references !== undefined && finding.references.length > 0) {
        lines.push(`       references: ${finding.references.join(', ')}`);
      }
      if (finding.severity !== undefined) {
        lines.push(`       severity: ${finding.severity}`);
      }
      if (finding.rule !== undefined) {
        lines.push(
          `       rule: ${finding.rule.id} (pack ${finding.rule.pack} v${finding.rule.version})`,
        );
      }
      if (finding.remediation !== undefined) {
        lines.push(`       remediation: ${finding.remediation.summary}`);
        for (const step of finding.remediation.steps ?? []) {
          lines.push(`       step: ${step}`);
        }
        for (const link of finding.remediation.links ?? []) {
          lines.push(`       link: ${link}`);
        }
      }
      for (const limitation of finding.limitations) {
        lines.push(`       limitation: ${limitation}`);
      }
      lines.push(`       data: ${canonicalJson(finding.data)}`);
    });
  }

  lines.push('Limitations:');
  for (const limitation of result.limitations) lines.push(`  - ${limitation}`);
  if (result.data !== undefined) lines.push(`Data: ${canonicalJson(result.data)}`);
  return lines.join('\n') + '\n';
}
