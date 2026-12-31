import type { Evidence, JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type { ServerNginxCheck, ServerNginxFactData } from '../../rules/facts.js';
import { compareStrings, makeLocationEvidence, redactAndBoundText, redactLabel } from './common.js';
import type {
  FormatAnalysisInput,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigFormat,
} from './types.js';

export const format: ServerConfigFormat = 'nginx';

const FACT_KIND = FACT_KINDS.SERVER_CONFIG_NGINX;

/** Documented check order (tie-breaker for findings on the same line). */
const CHECK_INDEX: Record<ServerNginxCheck, number> = {
  'weak-ssl-protocols': 0,
  'ssl-protocols-missing': 1,
  'weak-ssl-ciphers': 2,
  'missing-security-headers': 3,
  'autoindex-enabled': 4,
  'server-tokens-enabled': 5,
  'cors-wildcard': 6,
  'proxy-pass-http': 7,
  'alias-traversal-risk': 8,
};

const CHECK_TEXT: Record<ServerNginxCheck, { title: string; note: string }> = {
  'weak-ssl-protocols': {
    title: 'Weak SSL/TLS protocol enabled',
    note: 'nginx ssl_protocols directive includes a weak protocol',
  },
  'ssl-protocols-missing': {
    title: 'TLS server block without explicit ssl_protocols',
    note: 'TLS server block inherits no ssl_protocols directive',
  },
  'weak-ssl-ciphers': {
    title: 'Weak SSL cipher enabled',
    note: 'nginx ssl_ciphers directive includes a weak cipher token',
  },
  'missing-security-headers': {
    title: 'Security headers missing from server block',
    note: 'nginx server block lacks required add_header directives',
  },
  'autoindex-enabled': {
    title: 'Directory autoindex enabled',
    note: 'nginx autoindex directive is set to on',
  },
  'server-tokens-enabled': {
    title: 'Server version tokens exposed',
    note: 'nginx server_tokens directive exposes version information',
  },
  'cors-wildcard': {
    title: 'CORS wildcard origin allowed',
    note: 'nginx add_header Access-Control-Allow-Origin allows any origin',
  },
  'proxy-pass-http': {
    title: 'Plaintext HTTP upstream in proxy_pass',
    note: 'nginx proxy_pass uses an unencrypted http:// upstream',
  },
  'alias-traversal-risk': {
    title: 'Alias path traversal risk',
    note: 'nginx location/alias combination may allow path traversal',
  },
};

const INCLUDE_LIMITATION =
  'nginx include directives are not followed; only files physically present in the target were analyzed.';
const ADD_HEADER_LIMITATION =
  'nginx add_header inheritance rules and context overrides are not resolved; headers are matched statically per server block.';

const REQUIRED_SECURITY_HEADERS: readonly string[] = [
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'content-security-policy',
];

const WEAK_PROTOCOLS: ReadonlySet<string> = new Set([
  'sslv2',
  'sslv3',
  'tlsv1',
  'tlsv1.0',
  'tlsv1.1',
]);

const WEAK_CIPHER_REGEX =
  /rc4|3des|md5|null|export|anull|enull|anon|sha1|low|(?:^|[^a-z0-9])des(?:[^a-z0-9]|$)/;

interface NginxToken {
  text: string;
  line: number;
  column: number;
}

interface NginxDirective {
  name: string;
  lowerName: string;
  args: NginxToken[];
  line: number;
  column: number;
}

interface NginxFrame {
  name: string;
  lowerName: string;
  args: NginxToken[];
  line: number;
  column: number;
  parent: NginxFrame | null;
  directives: NginxDirective[];
  blocks: NginxFrame[];
}

interface OrderedFinding {
  finding: ServerConfigFinding;
  line: number;
  column: number;
  checkOrder: number;
  sequence: number;
}

function createFrame(
  tokens: NginxToken[],
  fallbackLine: number,
  fallbackColumn: number,
  parent: NginxFrame | null,
): NginxFrame {
  const nameToken = tokens[0];
  const name = nameToken?.text ?? '';
  return {
    name,
    lowerName: name.toLowerCase(),
    args: tokens.slice(1),
    line: nameToken?.line ?? fallbackLine,
    column: nameToken?.column ?? fallbackColumn,
    parent,
    directives: [],
    blocks: [],
  };
}

/**
 * Brace/statement tokenizer. Comments start with '#' outside quotes and run
 * to the end of the line; quoted strings keep whitespace, ';', '{', '}' and
 * '#' literal; statements end with ';' and blocks open with '{'.
 * Malformed input never throws: stray '}' tokens and unterminated statements
 * are ignored.
 */
function parseNginx(content: string): NginxFrame {
  const root = createFrame([], 1, 1, null);
  const stack: NginxFrame[] = [root];
  let currentTokens: NginxToken[] = [];
  let index = 0;
  let line = 1;
  let column = 1;

  const advance = (count = 1): void => {
    for (let step = 0; step < count && index < content.length; step += 1) {
      if (content.charCodeAt(index) === 10) {
        line += 1;
        column = 1;
      } else {
        column += 1;
      }
      index += 1;
    }
  };

  const addToken = (text: string, tokenLine: number, tokenColumn: number): void => {
    currentTokens.push({ text, line: tokenLine, column: tokenColumn });
  };

  while (index < content.length) {
    const ch = content[index] ?? '';
    if (ch === '#') {
      while (index < content.length && content[index] !== '\n') advance();
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const tokenLine = line;
      const tokenColumn = column;
      advance();
      let text = '';
      while (index < content.length) {
        const inner = content[index] ?? '';
        if (inner === '\\' && index + 1 < content.length) {
          const escaped = content[index + 1] ?? '';
          text += escaped;
          advance(2);
          continue;
        }
        if (inner === quote) {
          advance();
          break;
        }
        text += inner;
        advance();
      }
      addToken(text, tokenLine, tokenColumn);
      continue;
    }
    if (ch === '{') {
      const parent = stack[stack.length - 1] ?? root;
      const block = createFrame(currentTokens, line, column, parent);
      parent.blocks.push(block);
      stack.push(block);
      currentTokens = [];
      advance();
      continue;
    }
    if (ch === '}') {
      currentTokens = [];
      if (stack.length > 1) stack.pop();
      advance();
      continue;
    }
    if (ch === ';') {
      const owner = stack[stack.length - 1] ?? root;
      const nameToken = currentTokens[0];
      if (nameToken !== undefined) {
        owner.directives.push({
          name: nameToken.text,
          lowerName: nameToken.text.toLowerCase(),
          args: currentTokens.slice(1),
          line: nameToken.line,
          column: nameToken.column,
        });
      }
      currentTokens = [];
      advance();
      continue;
    }
    if (/\s/.test(ch)) {
      advance();
      continue;
    }
    const tokenLine = line;
    const tokenColumn = column;
    let text = '';
    while (index < content.length) {
      const next = content[index] ?? '';
      if (/\s/.test(next) || next === ';' || next === '{' || next === '}' || next === '#') {
        break;
      }
      if (next === '"' || next === "'") break;
      text += next;
      advance();
    }
    if (text.length > 0) addToken(text, tokenLine, tokenColumn);
    else advance();
  }

  return root;
}

function walkFrames(frame: NginxFrame, visit: (frame: NginxFrame) => void): void {
  visit(frame);
  for (const block of frame.blocks) walkFrames(block, visit);
}

function hasDirective(frame: NginxFrame, lowerName: string): boolean {
  if (frame.directives.some((directive) => directive.lowerName === lowerName)) return true;
  return frame.blocks.some((block) => hasDirective(block, lowerName));
}

function collectAddHeaders(frame: NginxFrame, out: NginxDirective[]): void {
  for (const directive of frame.directives) {
    if (directive.lowerName === 'add_header') out.push(directive);
  }
  for (const block of frame.blocks) collectAddHeaders(block, out);
}

function listenArgMentionsTls(argText: string): boolean {
  const lower = argText.toLowerCase();
  for (const part of lower.split(/\s+/)) {
    if (part.length === 0) continue;
    if (part === 'ssl') return true;
    if (part === '443' || /:443$/.test(part)) return true;
  }
  return false;
}

function isTlsServerBlock(server: NginxFrame): boolean {
  for (const directive of server.directives) {
    if (directive.lowerName === 'listen') {
      for (const arg of directive.args) {
        if (listenArgMentionsTls(arg.text)) return true;
      }
    }
  }
  return hasDirective(server, 'ssl_certificate');
}

function inheritsSslProtocols(server: NginxFrame): boolean {
  let cursor: NginxFrame | null = server;
  while (cursor !== null) {
    if (cursor.directives.some((directive) => directive.lowerName === 'ssl_protocols')) {
      return true;
    }
    cursor = cursor.parent;
  }
  return false;
}

function enclosingLocation(frame: NginxFrame): NginxFrame | null {
  let cursor: NginxFrame | null = frame;
  while (cursor !== null) {
    if (cursor.lowerName === 'location') return cursor;
    cursor = cursor.parent;
  }
  return null;
}

function splitProtocolTokens(directive: NginxDirective): string[] {
  const result: string[] = [];
  for (const arg of directive.args) {
    for (const token of arg.text.split(/\s+/)) {
      const trimmed = token.trim();
      if (trimmed.length > 0) result.push(trimmed);
    }
  }
  return result;
}

function splitCipherTokens(directive: NginxDirective): string[] {
  const result: string[] = [];
  for (const arg of directive.args) {
    for (const raw of arg.text.split(':')) {
      const trimmed = raw.trim();
      if (trimmed.length === 0) continue;
      for (const piece of trimmed.split(/\s+/)) {
        const token = piece.trim();
        if (token.length > 0) result.push(token);
      }
    }
  }
  return result;
}

function pushFinding(
  collected: OrderedFinding[],
  sequenceHolder: { value: number },
  relativePath: string,
  content: string,
  check: ServerNginxCheck,
  line: number,
  column: number,
  value: string | null,
  missing?: string[],
): void {
  const text = CHECK_TEXT[check];
  const data: ServerNginxFactData = {
    file: redactLabel(relativePath),
    line,
    column,
    check,
    value,
  };
  if (missing !== undefined) data.missing = missing;
  const evidence: Evidence[] = [
    makeLocationEvidence(relativePath, content, { line, column }, text.note),
  ];
  const finding: ServerConfigFinding = {
    factKind: FACT_KIND,
    title: text.title,
    summary: text.note,
    data: { ...data } as unknown as JsonObject,
    evidence,
    tags: ['server-config', 'nginx', check],
  };
  sequenceHolder.value += 1;
  collected.push({
    finding,
    line,
    column,
    checkOrder: CHECK_INDEX[check],
    sequence: sequenceHolder.value,
  });
}

function analyze(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  const relativePath = input.relativePath;
  const content = input.content;
  const root = parseNginx(content);
  const collected: OrderedFinding[] = [];
  const sequenceHolder = { value: 0 };
  const limitations: string[] = [];
  let includeSeen = false;
  const frames: NginxFrame[] = [];
  walkFrames(root, (frame) => frames.push(frame));

  for (const frame of frames) {
    for (const directive of frame.directives) {
      if (directive.lowerName === 'include') includeSeen = true;
      if (directive.lowerName === 'ssl_protocols') {
        const weak: string[] = [];
        for (const token of splitProtocolTokens(directive)) {
          const lower = token.toLowerCase();
          if (!WEAK_PROTOCOLS.has(lower)) continue;
          if (!weak.includes(lower)) weak.push(lower);
        }
        if (weak.length > 0) {
          pushFinding(
            collected,
            sequenceHolder,
            relativePath,
            content,
            'weak-ssl-protocols',
            directive.line,
            directive.column,
            redactAndBoundText(weak.join(', '), 200),
          );
        }
      }
      if (directive.lowerName === 'ssl_ciphers') {
        const weak: string[] = [];
        for (const token of splitCipherTokens(directive)) {
          const first = token.charAt(0);
          if (first === '!' || first === '-' || first === '@') continue;
          const lower = token.toLowerCase();
          if (!WEAK_CIPHER_REGEX.test(lower)) continue;
          if (!weak.includes(lower)) weak.push(lower);
        }
        if (weak.length > 0) {
          pushFinding(
            collected,
            sequenceHolder,
            relativePath,
            content,
            'weak-ssl-ciphers',
            directive.line,
            directive.column,
            redactAndBoundText(weak.join(', '), 200),
          );
        }
      }
      if (directive.lowerName === 'autoindex') {
        const value = directive.args[0]?.text.trim().toLowerCase() ?? '';
        if (value === 'on') {
          pushFinding(
            collected,
            sequenceHolder,
            relativePath,
            content,
            'autoindex-enabled',
            directive.line,
            directive.column,
            'on',
          );
        }
      }
      if (directive.lowerName === 'server_tokens') {
        const value = directive.args[0]?.text.trim().toLowerCase() ?? '';
        if (value === 'on' || value === 'build') {
          pushFinding(
            collected,
            sequenceHolder,
            relativePath,
            content,
            'server-tokens-enabled',
            directive.line,
            directive.column,
            value,
          );
        }
      }
      if (directive.lowerName === 'add_header') {
        const headerName = directive.args[0]?.text.trim().toLowerCase() ?? '';
        const headerValue = directive.args[1]?.text.trim() ?? '';
        if (headerName === 'access-control-allow-origin' && headerValue === '*') {
          pushFinding(
            collected,
            sequenceHolder,
            relativePath,
            content,
            'cors-wildcard',
            directive.line,
            directive.column,
            '*',
          );
        }
      }
      if (directive.lowerName === 'proxy_pass') {
        const url = directive.args[0]?.text.trim() ?? '';
        if (/^http:\/\//i.test(url)) {
          pushFinding(
            collected,
            sequenceHolder,
            relativePath,
            content,
            'proxy-pass-http',
            directive.line,
            directive.column,
            redactAndBoundText(url, 200),
          );
        }
      }
      if (directive.lowerName === 'alias') {
        const location = enclosingLocation(frame);
        const locationPrefix = location?.args[location.args.length - 1]?.text.trim() ?? '';
        const aliasPath = directive.args[0]?.text.trim() ?? '';
        if (location !== null && locationPrefix.length > 0 && aliasPath.length > 0) {
          const traversal = aliasPath.includes('..');
          const slashMismatch = !locationPrefix.endsWith('/') && aliasPath.endsWith('/');
          if (traversal || slashMismatch) {
            const display = 'location ' + locationPrefix + ' alias ' + aliasPath;
            pushFinding(
              collected,
              sequenceHolder,
              relativePath,
              content,
              'alias-traversal-risk',
              directive.line,
              directive.column,
              redactAndBoundText(display, 200),
            );
          }
        }
      }
    }
  }

  let serverCount = 0;
  for (const frame of frames) {
    if (frame.lowerName !== 'server') continue;
    serverCount += 1;
    const tls = isTlsServerBlock(frame);
    if (tls && !inheritsSslProtocols(frame)) {
      pushFinding(
        collected,
        sequenceHolder,
        relativePath,
        content,
        'ssl-protocols-missing',
        frame.line,
        1,
        null,
      );
    }
    const addHeaders: NginxDirective[] = [];
    collectAddHeaders(frame, addHeaders);
    const present = new Set<string>();
    for (const header of addHeaders) {
      const name = header.args[0]?.text.trim().toLowerCase() ?? '';
      if (name.length > 0) present.add(name);
    }
    const required = [...REQUIRED_SECURITY_HEADERS];
    if (tls) required.push('strict-transport-security');
    const missing = required.filter((name) => !present.has(name)).sort(compareStrings);
    if (missing.length > 0) {
      pushFinding(
        collected,
        sequenceHolder,
        relativePath,
        content,
        'missing-security-headers',
        frame.line,
        1,
        null,
        missing,
      );
    }
  }

  if (serverCount > 0) limitations.push(ADD_HEADER_LIMITATION);
  if (includeSeen) limitations.push(INCLUDE_LIMITATION);

  collected.sort((a, b) => {
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    if (a.checkOrder !== b.checkOrder) return a.checkOrder - b.checkOrder;
    return a.sequence - b.sequence;
  });

  return {
    findings: collected.map((entry) => entry.finding),
    limitations,
    parseErrors: 0,
  };
}

/**
 * Analyze an nginx configuration file. Never throws: malformed or partial
 * configuration text yields zero or partial findings plus explicit
 * limitations (include directives and add_header inheritance are static).
 */
export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  try {
    return analyze(input);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      findings: [],
      limitations: [
        'Failed to analyze nginx configuration ' +
          redactLabel(input.relativePath) +
          ': ' +
          redactAndBoundText(message.replace(/\s+/g, ' ').trim(), 200),
      ],
      parseErrors: 1,
    };
  }
}
