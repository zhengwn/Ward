import type { Evidence, JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type { ServerSshdCheck, ServerSshdFactData } from '../../rules/facts.js';
import { compareStrings, makeLocationEvidence, redactAndBoundText, redactLabel } from './common.js';
import type {
  FormatAnalysisInput,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigFormat,
} from './types.js';

export const format: ServerConfigFormat = 'sshd';

const FACT_KIND = FACT_KINDS.SERVER_CONFIG_SSHD;

const MATCH_INCLUDE_LIMITATION =
  'sshd_config Match blocks and Include directives are not resolved; directives are evaluated as written.';

const CHECK_TEXT: Record<ServerSshdCheck, { title: string; note: string }> = {
  'permit-root-login': {
    title: 'Root login permitted over SSH',
    note: 'sshd_config PermitRootLogin is set to yes',
  },
  'permit-empty-passwords': {
    title: 'Empty SSH passwords permitted',
    note: 'sshd_config PermitEmptyPasswords is set to yes',
  },
  'password-authentication': {
    title: 'SSH password authentication enabled',
    note: 'sshd_config PasswordAuthentication is set to yes',
  },
  'weak-kex': {
    title: 'Weak SSH key exchange algorithm enabled',
    note: 'sshd_config KexAlgorithms includes a weak algorithm',
  },
  'weak-ciphers': {
    title: 'Weak SSH cipher enabled',
    note: 'sshd_config Ciphers includes a weak cipher',
  },
  'weak-macs': {
    title: 'Weak SSH MAC algorithm enabled',
    note: 'sshd_config MACs includes a weak MAC',
  },
  'max-auth-tries-high': {
    title: 'High SSH MaxAuthTries value',
    note: 'sshd_config MaxAuthTries is greater than 4',
  },
  'x11-forwarding': {
    title: 'SSH X11 forwarding enabled',
    note: 'sshd_config X11Forwarding is set to yes',
  },
  'allow-tcp-forwarding': {
    title: 'SSH TCP forwarding allowed',
    note: 'sshd_config AllowTcpForwarding enables forwarding',
  },
  'permit-user-environment': {
    title: 'SSH user environment permitted',
    note: 'sshd_config PermitUserEnvironment is set to yes',
  },
};

const WEAK_KEX_EXACT: ReadonlySet<string> = new Set([
  'diffie-hellman-group1-sha1',
  'diffie-hellman-group14-sha1',
  'diffie-hellman-group-exchange-sha1',
]);

const WEAK_KEX_PREFIXES: readonly string[] = [
  'gss-gex-sha1-',
  'gss-group1-sha1-',
  'gss-group14-sha1-',
];

const WEAK_CIPHERS: ReadonlySet<string> = new Set([
  '3des-cbc',
  'aes128-cbc',
  'aes192-cbc',
  'aes256-cbc',
  'arcfour',
  'arcfour128',
  'arcfour256',
  'blowfish-cbc',
  'cast128-cbc',
  'rijndael-cbc@lysator.liu.se',
]);

const WEAK_MACS: ReadonlySet<string> = new Set([
  'hmac-md5',
  'hmac-md5-96',
  'hmac-md5-etm@openssh.com',
  'hmac-sha1',
  'hmac-sha1-96',
  'hmac-sha1-etm@openssh.com',
]);

type WeakListKind = 'kex' | 'ciphers' | 'macs';

interface ParsedLine {
  line: number;
  column: number;
  keyword: string;
  lowerKeyword: string;
  value: string;
}

function stripInlineComment(line: string): string {
  let quote: string | null = null;
  for (let index = 0; index < line.length; index += 1) {
    const ch = line.charAt(index);
    if (quote !== null) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#') return line.slice(0, index);
  }
  return line;
}

function stripSurroundingQuotes(value: string): string {
  if (value.length >= 2) {
    const first = value.charAt(0);
    const last = value.charAt(value.length - 1);
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return value.slice(1, -1);
    }
  }
  return value;
}

function isWeakToken(kind: WeakListKind, token: string): boolean {
  if (kind === 'kex') {
    if (WEAK_KEX_EXACT.has(token)) return true;
    return WEAK_KEX_PREFIXES.some((prefix) => token.startsWith(prefix));
  }
  if (kind === 'ciphers') return WEAK_CIPHERS.has(token);
  return WEAK_MACS.has(token);
}

function matchWeakTokens(value: string, kind: WeakListKind): string[] {
  const matched = new Set<string>();
  for (const part of value.split(',')) {
    let token = part.trim();
    if (token.length === 0) continue;
    if (token.startsWith('-')) continue;
    while (token.startsWith('+') || token.startsWith('^')) token = token.slice(1);
    if (token.length === 0) continue;
    const lower = token.toLowerCase();
    if (isWeakToken(kind, lower)) matched.add(lower);
  }
  return [...matched].sort(compareStrings);
}

function parseLines(content: string): { lines: ParsedLine[]; matchOrInclude: boolean } {
  const parsed: ParsedLine[] = [];
  let matchOrInclude = false;
  const rawLines = content.split('\n');
  for (let index = 0; index < rawLines.length; index += 1) {
    const lineNumber = index + 1;
    const rawLine = (rawLines[index] ?? '').replace(/\r$/, '');
    let start = 0;
    while (start < rawLine.length && (rawLine[start] === ' ' || rawLine[start] === '\t')) {
      start += 1;
    }
    if (start >= rawLine.length) continue;
    if (rawLine[start] === '#') continue;
    const cleaned = stripInlineComment(rawLine.slice(start)).trim();
    if (cleaned.length === 0) continue;
    const keywordMatch = /^([A-Za-z][A-Za-z0-9]*)/.exec(cleaned);
    if (keywordMatch === null) continue;
    const keyword = keywordMatch[1] ?? '';
    if (keyword.length === 0) continue;
    const lowerKeyword = keyword.toLowerCase();
    if (lowerKeyword === 'match' || lowerKeyword === 'include') matchOrInclude = true;
    const rest = cleaned.slice(keyword.length);
    let rawValue = '';
    const equalsMatch = /^[ \t]*=[ \t]*(.*)$/.exec(rest);
    if (equalsMatch !== null) {
      rawValue = (equalsMatch[1] ?? '').trim();
    } else if (rest.length > 0 && (rest.startsWith(' ') || rest.startsWith('\t'))) {
      rawValue = rest.trim();
    } else if (rest.length > 0) {
      continue;
    }
    const value = stripSurroundingQuotes(rawValue).trim();
    parsed.push({
      line: lineNumber,
      column: start + 1,
      keyword,
      lowerKeyword,
      value,
    });
  }
  return { lines: parsed, matchOrInclude };
}

function pushFinding(
  findings: ServerConfigFinding[],
  relativePath: string,
  content: string,
  check: ServerSshdCheck,
  parsed: ParsedLine,
  matched?: string[],
): void {
  const text = CHECK_TEXT[check];
  const value = redactAndBoundText(parsed.value, 200);
  const data: ServerSshdFactData = {
    file: redactLabel(relativePath),
    line: parsed.line,
    column: parsed.column,
    check,
    directive: parsed.lowerKeyword,
    value,
  };
  if (matched !== undefined) data.matched = matched;
  const evidence: Evidence[] = [
    makeLocationEvidence(
      relativePath,
      content,
      { line: parsed.line, column: parsed.column },
      text.note,
    ),
  ];
  findings.push({
    factKind: FACT_KIND,
    title: text.title,
    summary: text.note,
    data: { ...data } as unknown as JsonObject,
    evidence,
    tags: ['server-config', 'sshd', check],
  });
}

function analyze(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  const relativePath = input.relativePath;
  const content = input.content;
  const { lines, matchOrInclude } = parseLines(content);
  const findings: ServerConfigFinding[] = [];

  for (const parsed of lines) {
    const lowerValue = parsed.value.toLowerCase();
    switch (parsed.lowerKeyword) {
      case 'permitrootlogin':
        if (lowerValue === 'yes') {
          pushFinding(findings, relativePath, content, 'permit-root-login', parsed);
        }
        break;
      case 'permitemptypasswords':
        if (lowerValue === 'yes') {
          pushFinding(findings, relativePath, content, 'permit-empty-passwords', parsed);
        }
        break;
      case 'passwordauthentication':
        if (lowerValue === 'yes') {
          pushFinding(findings, relativePath, content, 'password-authentication', parsed);
        }
        break;
      case 'maxauthtries': {
        if (/^[0-9]+$/.test(parsed.value) && Number(parsed.value) > 4) {
          pushFinding(findings, relativePath, content, 'max-auth-tries-high', parsed);
        }
        break;
      }
      case 'x11forwarding':
        if (lowerValue === 'yes') {
          pushFinding(findings, relativePath, content, 'x11-forwarding', parsed);
        }
        break;
      case 'allowtcpforwarding':
        if (lowerValue === 'yes' || lowerValue === 'all') {
          pushFinding(findings, relativePath, content, 'allow-tcp-forwarding', parsed);
        }
        break;
      case 'permituserenvironment':
        if (lowerValue === 'yes') {
          pushFinding(findings, relativePath, content, 'permit-user-environment', parsed);
        }
        break;
      case 'kexalgorithms': {
        const matched = matchWeakTokens(parsed.value, 'kex');
        if (matched.length > 0) {
          pushFinding(findings, relativePath, content, 'weak-kex', parsed, matched);
        }
        break;
      }
      case 'ciphers': {
        const matched = matchWeakTokens(parsed.value, 'ciphers');
        if (matched.length > 0) {
          pushFinding(findings, relativePath, content, 'weak-ciphers', parsed, matched);
        }
        break;
      }
      case 'macs': {
        const matched = matchWeakTokens(parsed.value, 'macs');
        if (matched.length > 0) {
          pushFinding(findings, relativePath, content, 'weak-macs', parsed, matched);
        }
        break;
      }
      default:
        break;
    }
  }

  const limitations: string[] = [];
  if (matchOrInclude) limitations.push(MATCH_INCLUDE_LIMITATION);
  return { findings, limitations, parseErrors: 0 };
}

/**
 * Analyze an sshd_config file. Keywords are case-insensitive, values may use
 * "Key value" or "Key=value" syntax, and surrounding quotes are stripped.
 * Never throws: malformed lines are ignored; Match/Include presence yields an
 * explicit limitation.
 */
export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  try {
    return analyze(input);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      findings: [],
      limitations: [
        'Failed to analyze sshd_config ' +
          redactLabel(input.relativePath) +
          ': ' +
          redactAndBoundText(message.replace(/\s+/g, ' ').trim(), 200),
      ],
      parseErrors: 1,
    };
  }
}
