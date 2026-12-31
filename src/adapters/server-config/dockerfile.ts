import type { Evidence, JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type { ServerDockerfileCheck } from '../../rules/facts.js';
import { maskSecret, redactSecretsInText } from '../shared/secrets.js';
import { boundText, lineTextAt } from '../shared/text.js';
import {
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

export const format: ServerConfigFormat = 'dockerfile';

const MASKED_VALUE_SHAPE = /^[\s\S]{4}\u2026[\s\S]{2}$/;
const SENSITIVE_ASSIGNMENT_REGEX =
  /(?<![A-Za-z0-9_.-])((?:--)?[A-Za-z_][A-Za-z0-9_.-]*)([ \t]*[:=][ \t]*|[ \t]+)/g;
const PRIVILEGED_REGEX = /(?<![A-Za-z0-9_-])--privileged(?![A-Za-z0-9_-])/;
const REMOTE_URL_REGEX = /^(?:(?:https?|git|ssh):\/\/|git@)/i;
const CURL_PIPE_REGEX = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:sh|bash)\b/i;
const ASSIGNMENT_KEY_REGEX = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

const CHECK_ORDER: Record<ServerDockerfileCheck, number> = {
  'root-user': 0,
  'missing-user': 0,
  'latest-tag': 1,
  privileged: 2,
  'add-remote-url': 3,
  'curl-pipe-shell': 4,
  'docker-sock': 5,
  'plaintext-secret': 6,
};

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
 * the end of the text so short or unquoted sensitive assignments (for example
 * `--password=hunter2` or legacy `ENV PASSWORD hunter2`) never reach a
 * snippet, value or summary.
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

interface LogicalInstruction {
  line: number;
  column: number;
  instruction: string;
  args: string;
  rawText: string;
}

function parseDockerfileInstructions(content: string): LogicalInstruction[] {
  const rawLines = content.split('\n');
  const instructions: LogicalInstruction[] = [];
  let parts: string[] = [];
  let startLine = 0;
  let startColumn = 1;
  let pending = false;

  const flush = (): void => {
    if (!pending) return;
    const joined = parts.join(' ');
    parts = [];
    pending = false;
    const rawText = joined.replace(/\s+/g, ' ').trim();
    if (rawText.length === 0) return;
    const match = /^(\S+)(?:\s+([\s\S]*))?$/.exec(rawText);
    if (match === null) return;
    const instruction = (match[1] ?? '').toLowerCase();
    const args = (match[2] ?? '').trim();
    if (instruction.length === 0) return;
    instructions.push({ line: startLine, column: startColumn, instruction, args, rawText });
  };

  for (let index = 0; index < rawLines.length; index += 1) {
    const rawLine = (rawLines[index] ?? '').replace(/\r$/, '');
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
    if (!pending) {
      startLine = index + 1;
      startColumn = rawLine.length - rawLine.trimStart().length + 1;
      pending = true;
    }
    const trimmedEnd = rawLine.trimEnd();
    const continues = trimmedEnd.endsWith('\\');
    const part = continues ? trimmedEnd.slice(0, -1).trim() : trimmedEnd.trim();
    if (part.length > 0) parts.push(part);
    if (!continues) flush();
  }
  flush();
  return instructions;
}

/** Split whitespace-separated tokens while keeping quoted spans (and quotes) together. */
function splitTokens(text: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: string | null = null;
  let started = false;
  for (let index = 0; index < text.length; index += 1) {
    const ch = text[index] ?? '';
    if (quote !== null) {
      current += ch;
      if (ch === '\\' && index + 1 < text.length) {
        current += text[index + 1] ?? '';
        index += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      started = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (started) {
        tokens.push(current);
        current = '';
        started = false;
      }
      continue;
    }
    current += ch;
    started = true;
  }
  if (started) tokens.push(current);
  return tokens;
}

function isArgTrimChar(ch: string): boolean {
  return /\s/.test(ch) || ch === '[' || ch === ']' || ch === '"' || ch === "'" || ch === ',';
}

function cleanArgToken(token: string): string {
  let start = 0;
  let end = token.length;
  while (start < end && isArgTrimChar(token[start] ?? '')) start += 1;
  while (end > start && isArgTrimChar(token[end - 1] ?? '')) end -= 1;
  return token.slice(start, end);
}

interface DockerAssignment {
  key: string;
  value: string;
}

function parseAssignments(args: string): DockerAssignment[] {
  const tokens = splitTokens(args);
  if (tokens.length === 0) return [];
  const first = tokens[0] ?? '';
  const firstEquals = first.indexOf('=');
  if (firstEquals > 0 && ASSIGNMENT_KEY_REGEX.test(first.slice(0, firstEquals))) {
    const assignments: DockerAssignment[] = [];
    for (const token of tokens) {
      const equals = token.indexOf('=');
      if (equals <= 0) continue;
      const key = token.slice(0, equals).trim();
      if (!ASSIGNMENT_KEY_REGEX.test(key)) continue;
      assignments.push({ key, value: stripQuotes(token.slice(equals + 1)) });
    }
    return assignments;
  }
  const key = stripQuotes(first).trim();
  if (!ASSIGNMENT_KEY_REGEX.test(key)) return [];
  const value = stripQuotes(tokens.slice(1).join(' ').trim());
  return [{ key, value }];
}

function detectInstructionSecret(
  instruction: string,
  args: string,
): { keyName: string | null; maskedValue: string } | null {
  if (instruction === 'env' || instruction === 'arg') {
    for (const assignment of parseAssignments(args)) {
      const value = assignment.value.trim();
      if (value.length === 0) continue;
      if (!isSensitiveKey(assignment.key)) continue;
      if (isPlaceholderValue(value)) continue;
      if (value === '<redacted>' || MASKED_VALUE_SHAPE.test(value)) continue;
      return {
        keyName: assignment.key.replace(/^--/, ''),
        maskedValue: maskSecret(value),
      };
    }
    return findPlaintextSecretInText(args);
  }
  if (instruction === 'run' || instruction === 'cmd' || instruction === 'entrypoint') {
    return findPlaintextSecretInText(args, { context: 'shell' });
  }
  return null;
}

function extractDockerSockContext(args: string): string | null {
  const lower = args.toLowerCase();
  const index = lower.indexOf('docker.sock');
  if (index === -1) return null;
  const isDelimiter = (ch: string): boolean =>
    /\s/.test(ch) ||
    ch === '"' ||
    ch === "'" ||
    ch === '(' ||
    ch === ')' ||
    ch === ',' ||
    ch === ';' ||
    ch === '[' ||
    ch === ']';
  let start = index;
  while (start > 0) {
    const ch = args[start - 1] ?? '';
    if (ch.length === 0 || isDelimiter(ch)) break;
    start -= 1;
  }
  let end = index + 'docker.sock'.length;
  while (end < args.length) {
    const ch = args[end] ?? '';
    if (ch.length === 0 || isDelimiter(ch)) break;
    end += 1;
  }
  return args.slice(start, end);
}

interface DockerStage {
  index: number;
  alias: string | null;
  aliasLower: string | null;
  fromLine: number;
  fromColumn: number;
  image: string;
  user: { line: number; column: number; value: string } | null;
}

interface PendingFinding {
  line: number;
  column: number;
  order: number;
  sequence: number;
  finding: ServerConfigFinding;
}

export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  try {
    const { content, relativePath } = input;
    const fileLabel = safeLabel(relativePath);
    const instructions = parseDockerfileInstructions(content);
    const stages: DockerStage[] = [];
    const definedAliases = new Set<string>();
    let currentStage: DockerStage | null = null;
    const pending: PendingFinding[] = [];
    let sequence = 0;

    const stageLabel = (stage: DockerStage | null): string | null =>
      stage === null ? null : (stage.alias ?? 'stage ' + String(stage.index));

    const addFinding = (
      line: number,
      column: number,
      check: ServerDockerfileCheck,
      instruction: string,
      stage: string | null,
      value: string | null,
      title: string,
      summary: string,
      note: string,
      snippetSource: string,
      extra: { keyName?: string | null; maskedValue?: string | null } = {},
    ): void => {
      const snippet = safeText(snippetSource, 200);
      const data: JsonObject = { file: fileLabel, line, column, check, instruction, stage, value };
      if (extra.keyName !== undefined) data['keyName'] = extra.keyName;
      if (extra.maskedValue !== undefined) data['maskedValue'] = extra.maskedValue;
      const evidence: Evidence[] = [
        makeLocationEvidence(fileLabel, content, { line, column }, note, { snippet }),
      ];
      pending.push({
        line,
        column,
        order: CHECK_ORDER[check],
        sequence,
        finding: {
          factKind: FACT_KINDS.SERVER_CONFIG_DOCKERFILE,
          title: safeText(title, 200),
          summary: safeText(summary, 300),
          data,
          evidence,
          tags: ['dockerfile', check],
        },
      });
      sequence += 1;
    };

    for (const item of instructions) {
      const { line, column, instruction, args, rawText } = item;
      let instructionStageLabel = stageLabel(currentStage);

      if (instruction === 'from') {
        const tokens = splitTokens(args)
          .map((token) => stripQuotes(token))
          .filter((token) => token.length > 0);
        let tokenIndex = 0;
        while (tokenIndex < tokens.length && (tokens[tokenIndex] ?? '').startsWith('--')) {
          tokenIndex += 1;
        }
        const image = tokens[tokenIndex] ?? '';
        const asKeyword = (tokens[tokenIndex + 1] ?? '').toLowerCase();
        const aliasToken = asKeyword === 'as' ? (tokens[tokenIndex + 2] ?? '') : '';
        instructionStageLabel = null;
        if (image.length > 0) {
          const alias = aliasToken.length > 0 ? aliasToken : null;
          const stage: DockerStage = {
            index: stages.length,
            alias,
            aliasLower: alias === null ? null : alias.toLowerCase(),
            fromLine: line,
            fromColumn: column,
            image,
            user: null,
          };
          const imageLower = image.toLowerCase();
          const isScratch = imageLower === 'scratch';
          const isAliasRef = definedAliases.has(imageLower);
          stages.push(stage);
          if (stage.aliasLower !== null) definedAliases.add(stage.aliasLower);
          currentStage = stage;
          instructionStageLabel = stageLabel(stage);
          if (!isScratch && !isAliasRef && !image.includes('@')) {
            const lastSegment = image.split('/').pop() ?? image;
            const colon = lastSegment.lastIndexOf(':');
            const tag = colon === -1 ? '' : lastSegment.slice(colon + 1);
            const skipped = tag.startsWith('$');
            if (!skipped && (tag.length === 0 || tag.toLowerCase() === 'latest')) {
              const safeImage = safeText(image, 200);
              addFinding(
                line,
                column,
                'latest-tag',
                'from',
                instructionStageLabel,
                safeImage,
                'Dockerfile FROM uses an unpinned or latest tag',
                'Base image ' + safeImage + ' is not pinned to a specific version tag or digest.',
                'FROM image is unpinned or uses the latest tag',
                rawText,
              );
            }
          }
        }
      } else if (instruction === 'user') {
        if (currentStage !== null) {
          const tokens = splitTokens(args);
          const userToken = stripQuotes(tokens[0] ?? '');
          const userPart = (userToken.split(':')[0] ?? userToken).trim();
          if (userPart.length > 0) {
            currentStage.user = { line, column, value: userPart };
          }
        }
      }

      if (PRIVILEGED_REGEX.test(args)) {
        addFinding(
          line,
          column,
          'privileged',
          instruction,
          instructionStageLabel,
          '--privileged',
          'Dockerfile instruction uses --privileged',
          'Instruction ' +
            instruction +
            ' contains --privileged; avoid privileged flags in build steps.',
          instruction + ' uses --privileged',
          rawText,
        );
      }

      if (instruction === 'add') {
        let remoteUrl: string | null = null;
        for (const token of splitTokens(args).map((part) => cleanArgToken(part))) {
          if (token.startsWith('--')) continue;
          if (REMOTE_URL_REGEX.test(token)) {
            remoteUrl = token;
            break;
          }
        }
        if (remoteUrl !== null) {
          const safeUrl = safeText(remoteUrl, 200);
          addFinding(
            line,
            column,
            'add-remote-url',
            instruction,
            instructionStageLabel,
            safeUrl,
            'Dockerfile ADD fetches a remote URL',
            'ADD downloads ' + safeUrl + '; prefer COPY plus a verified download step.',
            'ADD references a remote URL',
            rawText,
          );
        }
      }

      if (instruction === 'run') {
        const match = CURL_PIPE_REGEX.exec(args);
        if (match !== null) {
          const excerpt = safeText((match[0] ?? '').trim(), 200);
          addFinding(
            line,
            column,
            'curl-pipe-shell',
            instruction,
            instructionStageLabel,
            excerpt,
            'Dockerfile RUN pipes a download into a shell',
            'RUN downloads and executes a remote script by piping curl/wget into a shell.',
            'RUN pipes curl/wget output into sh/bash',
            rawText,
          );
        }
      }

      const sockContext = extractDockerSockContext(args);
      if (sockContext !== null) {
        const safeContext = safeText(sockContext, 200);
        addFinding(
          line,
          column,
          'docker-sock',
          instruction,
          instructionStageLabel,
          safeContext,
          'Dockerfile references the Docker socket',
          'Instruction ' +
            instruction +
            ' references docker.sock; avoid exposing the host Docker socket.',
          instruction + ' references docker.sock',
          rawText,
        );
      }

      const secret = detectInstructionSecret(instruction, args);
      if (secret !== null) {
        const keyDisplay = secret.keyName ?? 'secret';
        addFinding(
          line,
          column,
          'plaintext-secret',
          instruction,
          instructionStageLabel,
          null,
          'plaintext secret in Dockerfile (' + keyDisplay + ')',
          'Instruction ' +
            instruction +
            ' contains a literal secret (' +
            keyDisplay +
            '); use build secrets instead of literal values.',
          instruction + ' contains a plaintext secret for ' + keyDisplay,
          rawText,
          { keyName: secret.keyName, maskedValue: secret.maskedValue },
        );
      }
    }

    const finalStage = stages[stages.length - 1] ?? null;
    let parseErrors = 0;
    const limitations: string[] = [];
    if (finalStage === null) {
      parseErrors = 1;
      limitations.push('Dockerfile has no FROM instruction.');
    } else {
      const finalLabel = stageLabel(finalStage);
      if (finalStage.user === null) {
        addFinding(
          finalStage.fromLine,
          finalStage.fromColumn,
          'missing-user',
          'from',
          finalLabel,
          'no USER directive (defaults to root)',
          'Dockerfile final stage has no USER directive',
          'Final stage ' +
            (finalLabel ?? '') +
            ' has no USER directive and runs as root by default.',
          'No USER directive in final stage (defaults to root)',
          lineTextAt(content, finalStage.fromLine),
        );
      } else {
        const lowerUser = finalStage.user.value.toLowerCase();
        if (lowerUser === 'root' || lowerUser === '0') {
          addFinding(
            finalStage.user.line,
            finalStage.user.column,
            'root-user',
            'user',
            finalLabel,
            finalStage.user.value,
            'Dockerfile final stage runs as root',
            'Final stage ' +
              (finalLabel ?? '') +
              ' sets USER ' +
              finalStage.user.value +
              '; run as a non-root user.',
            'Final stage USER is root',
            lineTextAt(content, finalStage.user.line),
          );
        }
      }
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
      parseErrors,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      findings: [],
      limitations: ['Failed to analyze Dockerfile: ' + redactAndBoundText(message, 200)],
      parseErrors: 1,
    };
  }
}
