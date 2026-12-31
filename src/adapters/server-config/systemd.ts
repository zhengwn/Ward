import type { Evidence, JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../../rules/facts.js';
import { redactSecretsInText } from '../shared/secrets.js';
import { boundText, lineTextAt } from '../shared/text.js';
import {
  compareStrings,
  findPlaintextSecretInText,
  isPlaceholderValue,
  isSensitiveKey,
  makeLocationEvidence,
  redactAndBoundText,
  redactLabel,
} from './common.js';
import type {
  FormatAnalysisInput,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigFormat,
} from './types.js';
import type { ServerSystemdCheck } from '../../rules/facts.js';

export const format: ServerConfigFormat = 'systemd';

const MASKED_VALUE_SHAPE = /^[\s\S]{4}\u2026[\s\S]{2}$/;
const SENSITIVE_ASSIGNMENT_REGEX =
  /(?<![A-Za-z0-9_.-])((?:--)?[A-Za-z_][A-Za-z0-9_.-]*)([ \t]*[:=][ \t]*|[ \t]+)/g;
const PRIVILEGED_REGEX = /(?<![A-Za-z0-9_-])--privileged(?![A-Za-z0-9_-])/;
const CHMOD_777_REGEX = /\bchmod\b(?:\s+(?:-[A-Za-z]+|--[A-Za-z-]+))*\s+0?777\b/;

const CHECK_ORDER: Record<ServerSystemdCheck, number> = {
  'runs-as-root': 0,
  'missing-hardening': 1,
  'plaintext-secret': 2,
  'dangerous-command': 3,
};

const SECRET_DIRECTIVES: ReadonlySet<string> = new Set([
  'environment',
  'execstart',
  'execstartpre',
  'execstartpost',
]);
const EXEC_DIRECTIVES: ReadonlySet<string> = new Set([
  'execstart',
  'execstartpre',
  'execstartpost',
]);

function stripQuotes(value: string): string {
  if (value.length >= 2) {
    const first = value[0];
    const last = value[value.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return value.slice(1, -1);
    }
  }
  return value;
}

/**
 * Mask everything from the first non-placeholder sensitive assignment value to
 * the end of the text. Shared redaction covers curated patterns and quoted
 * generic assignments, but short or unquoted sensitive assignments (for
 * example `--password=hunter2`) would otherwise remain in snippets.
 */
function maskSensitiveAssignments(text: string): string {
  const regex = new RegExp(SENSITIVE_ASSIGNMENT_REGEX.source, SENSITIVE_ASSIGNMENT_REGEX.flags);
  let found: RegExpExecArray | null;
  while ((found = regex.exec(text)) !== null) {
    const matched = found[0];
    if (matched.length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    const rawKey = found[1] ?? '';
    const key = rawKey.replace(/^--/, '');
    if (!isSensitiveKey(key)) continue;
    const valueStart = found.index + matched.length;
    const rest = text.slice(valueStart);
    const tokenMatch = /^(?:"[^"]*"|'[^']*'|[^\s'"]+)/.exec(rest);
    const token = tokenMatch?.[0] ?? '';
    const inner = stripQuotes(token.trim());
    if (
      inner.length === 0 ||
      inner === '<redacted>' ||
      MASKED_VALUE_SHAPE.test(inner) ||
      isPlaceholderValue(inner)
    ) {
      continue;
    }
    return text.slice(0, valueStart) + '<redacted>';
  }
  return text;
}

function safeText(text: string, maxLength = 200): string {
  return boundText(maskSensitiveAssignments(redactSecretsInText(text)), maxLength);
}

function safeLabel(text: string): string {
  return safeText(redactLabel(text), 200);
}

interface SystemdEntry {
  line: number;
  column: number;
  section: string | null;
  key: string;
  lowerKey: string;
  value: string;
}

interface ParsedSystemd {
  entries: SystemdEntry[];
  serviceHeader: { line: number; column: number } | null;
  sawOutsideDirective: boolean;
}

function parseSystemd(content: string): ParsedSystemd {
  const rawLines = content.split('\n');
  const entries: SystemdEntry[] = [];
  let currentSection: string | null = null;
  let serviceHeader: { line: number; column: number } | null = null;
  let sawOutsideDirective = false;
  let index = 0;
  while (index < rawLines.length) {
    const rawLine = (rawLines[index] ?? '').replace(/\r$/, '');
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#') || trimmed.startsWith(';')) {
      index += 1;
      continue;
    }
    const startLine = index + 1;
    const leading = rawLine.length - rawLine.trimStart().length;
    const column = leading + 1;
    let logical = rawLine;
    let consumed = 1;
    while (logical.trimEnd().endsWith('\\') && index + consumed < rawLines.length) {
      const withoutSlash = logical.trimEnd().slice(0, -1);
      const nextRaw = (rawLines[index + consumed] ?? '').replace(/\r$/, '');
      const nextTrimmed = nextRaw.trim();
      if (nextTrimmed.length === 0 || nextTrimmed.startsWith('#') || nextTrimmed.startsWith(';')) {
        consumed += 1;
        continue;
      }
      logical = withoutSlash + ' ' + nextTrimmed;
      consumed += 1;
    }
    let logicalTrimmed = logical.trim();
    if (logicalTrimmed.endsWith('\\')) {
      logicalTrimmed = logicalTrimmed.slice(0, -1).trim();
    }
    index += consumed;
    if (logicalTrimmed.length === 0) continue;
    const sectionMatch = /^\[([^\]]*)\]$/.exec(logicalTrimmed);
    if (sectionMatch !== null) {
      const sectionName = (sectionMatch[1] ?? '').trim();
      currentSection = sectionName;
      if (sectionName === 'Service' && serviceHeader === null) {
        serviceHeader = { line: startLine, column };
      }
      continue;
    }
    const equals = logicalTrimmed.indexOf('=');
    if (equals === -1) {
      if (currentSection === null) sawOutsideDirective = true;
      continue;
    }
    const key = logicalTrimmed.slice(0, equals).trim();
    const value = logicalTrimmed.slice(equals + 1).trim();
    if (key.length === 0) continue;
    if (currentSection === null) sawOutsideDirective = true;
    entries.push({
      line: startLine,
      column,
      section: currentSection,
      key,
      lowerKey: key.toLowerCase(),
      value,
    });
  }
  return { entries, serviceHeader, sawOutsideDirective };
}

const HARDENING_DIRECTIVES: ReadonlyArray<{
  name: string;
  accepted: ReadonlySet<string>;
}> = [
  { name: 'NoNewPrivileges', accepted: new Set(['yes', 'true', 'on', '1']) },
  { name: 'ProtectSystem', accepted: new Set(['strict', 'full', 'yes', 'true']) },
  { name: 'PrivateTmp', accepted: new Set(['yes', 'true', 'on', '1']) },
  { name: 'ProtectHome', accepted: new Set(['yes', 'true', 'tmpfs']) },
];

interface PendingFinding {
  line: number;
  column: number;
  order: number;
  sequence: number;
  finding: ServerConfigFinding;
}

function buildData(
  file: string,
  line: number,
  column: number,
  check: ServerSystemdCheck,
  unit: string,
  value: string | null,
  extra: { missing?: string[]; keyName?: string | null; maskedValue?: string | null } = {},
): JsonObject {
  const data: JsonObject = { file, line, column, check, unit, value };
  if (extra.missing !== undefined) data['missing'] = extra.missing;
  if (extra.keyName !== undefined) data['keyName'] = extra.keyName;
  if (extra.maskedValue !== undefined) data['maskedValue'] = extra.maskedValue;
  return data;
}

export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  try {
    const { content, relativePath } = input;
    const fileLabel = safeLabel(relativePath);
    const normalizedPath = relativePath.replace(/\\/g, '/');
    const baseName =
      normalizedPath
        .split('/')
        .filter((part) => part.length > 0)
        .pop() ?? '';
    const unitLabel = safeLabel(baseName.length > 0 ? baseName : relativePath);

    const parsed = parseSystemd(content);
    const limitations: string[] = [];
    if (parsed.sawOutsideDirective) {
      limitations.push(
        'systemd unit ' +
          unitLabel +
          ' has directive lines outside a section; those lines were ignored.',
      );
    }
    const serviceEntries = parsed.entries.filter((entry) => entry.section === 'Service');
    if (parsed.serviceHeader === null) {
      return { findings: [], limitations, parseErrors: 0 };
    }
    return analyzeService(input, fileLabel, unitLabel, parsed, serviceEntries, limitations);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      findings: [],
      limitations: ['Failed to analyze systemd unit: ' + redactAndBoundText(message, 200)],
      parseErrors: 1,
    };
  }
}

function analyzeService(
  input: FormatAnalysisInput,
  fileLabel: string,
  unitLabel: string,
  parsed: ParsedSystemd,
  serviceEntries: SystemdEntry[],
  limitations: string[],
): ServerConfigFileAnalysis {
  const { content } = input;
  const header = parsed.serviceHeader ?? { line: 1, column: 1 };
  const pending: PendingFinding[] = [];
  let sequence = 0;

  const addFinding = (
    line: number,
    column: number,
    check: ServerSystemdCheck,
    value: string | null,
    title: string,
    summary: string,
    note: string,
    extra: { missing?: string[]; keyName?: string | null; maskedValue?: string | null } = {},
    snippetOverride?: string,
  ): void => {
    const snippet = snippetOverride ?? safeText(lineTextAt(content, line), 200);
    const evidence: Evidence[] = [
      makeLocationEvidence(fileLabel, content, { line, column }, note, { snippet }),
    ];
    pending.push({
      line,
      column,
      order: CHECK_ORDER[check],
      sequence,
      finding: {
        factKind: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
        title: safeText(title, 200),
        summary: safeText(summary, 300),
        data: buildData(fileLabel, line, column, check, unitLabel, value, extra),
        evidence,
        tags: ['systemd', check],
      },
    });
    sequence += 1;
  };

  // 1. runs-as-root.
  const userEntries = serviceEntries.filter(
    (entry) => entry.lowerKey === 'user' && entry.value.trim().length > 0,
  );
  const lastUser = userEntries[userEntries.length - 1];
  if (lastUser === undefined) {
    addFinding(
      header.line,
      header.column,
      'runs-as-root',
      'root (default: no User= directive)',
      'systemd unit has no User= directive (runs as root)',
      'The [Service] section has no User= directive, so the service runs as root by default.',
      '[Service] has no User= directive (defaults to root)',
    );
  } else {
    const userValue = stripQuotes(lastUser.value.trim());
    const lowerUser = userValue.toLowerCase();
    if (lowerUser === 'root' || lowerUser === '0') {
      addFinding(
        lastUser.line,
        lastUser.column,
        'runs-as-root',
        'root (explicit)',
        'systemd unit runs as root (explicit User=)',
        'The last User= directive in [Service] selects root; run the service as a dedicated non-root user.',
        'User= selects root in [Service]',
      );
    }
  }

  // 2. missing-hardening.
  const missing: string[] = [];
  for (const directive of HARDENING_DIRECTIVES) {
    const lowerName = directive.name.toLowerCase();
    let lastValue: string | null = null;
    for (const entry of serviceEntries) {
      if (entry.lowerKey === lowerName) lastValue = entry.value;
    }
    const normalized = lastValue === null ? null : stripQuotes(lastValue.trim()).toLowerCase();
    if (normalized === null || !directive.accepted.has(normalized)) {
      missing.push(directive.name);
    }
  }
  if (missing.length > 0) {
    missing.sort(compareStrings);
    addFinding(
      header.line,
      header.column,
      'missing-hardening',
      null,
      'systemd unit is missing hardening directives',
      'The [Service] section is missing hardening directives: ' + missing.join(', ') + '.',
      '[Service] lacks hardening directives: ' + missing.join(', '),
      { missing },
    );
  }

  // 3. plaintext-secret (one per directive line).
  for (const entry of serviceEntries) {
    if (!SECRET_DIRECTIVES.has(entry.lowerKey)) continue;
    const context = entry.lowerKey === 'environment' ? 'environment' : 'shell';
    const match = findPlaintextSecretInText(entry.value, { context });
    if (match === null) continue;
    const keyDisplay = match.keyName ?? 'secret';
    addFinding(
      entry.line,
      entry.column,
      'plaintext-secret',
      null,
      'plaintext secret in systemd unit (' + keyDisplay + ')',
      'Directive ' +
        entry.key +
        ' contains a literal secret (' +
        keyDisplay +
        '); move it to an EnvironmentFile, credential or secret manager.',
      'Plaintext secret detected in ' + entry.key + ' for ' + keyDisplay,
      { keyName: match.keyName, maskedValue: match.maskedValue },
      safeText(lineTextAt(content, entry.line), 200),
    );
  }

  // 4. dangerous-command.
  for (const entry of serviceEntries) {
    if (!EXEC_DIRECTIVES.has(entry.lowerKey)) continue;
    let matchedPhrase: string | null = null;
    if (PRIVILEGED_REGEX.test(entry.value)) {
      matchedPhrase = '--privileged';
    } else if (CHMOD_777_REGEX.test(entry.value)) {
      matchedPhrase = 'chmod 777';
    }
    if (matchedPhrase === null) continue;
    addFinding(
      entry.line,
      entry.column,
      'dangerous-command',
      matchedPhrase,
      'dangerous command in systemd unit (' + matchedPhrase + ')',
      'Directive ' +
        entry.key +
        ' contains a dangerous command (' +
        matchedPhrase +
        '); avoid privileged execution and world-writable chmod modes.',
      entry.key + ' contains dangerous command: ' + matchedPhrase,
    );
  }

  pending.sort((a, b) => {
    if (a.line !== b.line) return a.line - b.line;
    if (a.order !== b.order) return a.order - b.order;
    if (a.column !== b.column) return a.column - b.column;
    return a.sequence - b.sequence;
  });

  return {
    findings: pending.map((entry) => entry.finding),
    limitations,
    parseErrors: 0,
  };
}
