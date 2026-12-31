/**
 * Pure, bounded `.env` parser for Compose `env_file` resolution.
 *
 * Supported subset: blank lines, `#` comment lines and inline comments after
 * whitespace, `KEY=VALUE`, optional `export ` prefix, single-quoted values,
 * double-quoted values with basic backslash escapes (`\n`, `\r`, `\t`, `\"`,
 * `\\`) and unquoted simple values. Unsupported syntax is skipped and reported
 * as a line-number-only limitation (never echoing file content or values).
 * No I/O, no interpolation and no variable expansion are performed; values
 * that look like `${VAR}`/`$VAR`/`$(...)` remain literal text so the shared
 * placeholder check can skip them.
 */

export interface EnvVariable {
  key: string;
  /** Raw (unquoted/unescaped) value; callers must mask before emission. */
  rawValue: string;
  /** 1-based line number in the `.env` file. */
  line: number;
  /** 1-based column of the key start in the `.env` file. */
  column: number;
}

export interface EnvFileParseResult {
  variables: EnvVariable[];
  limitations: string[];
}

const ENV_KEY_REGEX = /^([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*$/;
const EXPORT_PREFIX_REGEX = /^export[ \t]+/;
const TRAILING_AFTER_QUOTE_REGEX = /^(?:[ \t]*|[ \t]+#.*)$/;

function splitLines(content: string): string[] {
  return content.split(/\r\n|\n|\r/);
}

function unescapeDoubleQuoted(value: string): string {
  let result = '';
  for (let index = 0; index < value.length; index += 1) {
    const ch = value[index] ?? '';
    if (ch !== '\\') {
      result += ch;
      continue;
    }
    const next = value[index + 1];
    if (next === undefined) {
      result += '\\';
      continue;
    }
    switch (next) {
      case 'n':
        result += '\n';
        break;
      case 'r':
        result += '\r';
        break;
      case 't':
        result += '\t';
        break;
      case '"':
        result += '"';
        break;
      case '\\':
        result += '\\';
        break;
      default:
        result += '\\' + next;
        break;
    }
    index += 1;
  }
  return result;
}

function parseQuotedValue(
  input: string,
  quote: '"' | "'",
  line: number,
  limitations: string[],
): string | null {
  let close = -1;
  for (let index = 1; index < input.length; index += 1) {
    const ch = input[index];
    if (quote === '"' && ch === '\\') {
      index += 1;
      continue;
    }
    if (ch === quote) {
      close = index;
      break;
    }
  }
  if (close === -1) {
    limitations.push(
      'Unsupported .env syntax at line ' +
        String(line) +
        ': unterminated quoted value; the line was skipped.',
    );
    return null;
  }
  const remainder = input.slice(close + 1);
  if (!TRAILING_AFTER_QUOTE_REGEX.test(remainder)) {
    limitations.push(
      'Unsupported .env syntax at line ' +
        String(line) +
        ': unexpected content after quoted value; the line was skipped.',
    );
    return null;
  }
  const inner = input.slice(1, close);
  return quote === '"' ? unescapeDoubleQuoted(inner) : inner;
}

function parseUnquotedValue(input: string): string {
  let end = input.length;
  for (let index = 0; index < input.length; index += 1) {
    if (input[index] !== '#') continue;
    if (index === 0 || input[index - 1] === ' ' || input[index - 1] === '\t') {
      end = index;
      break;
    }
  }
  return input.slice(0, end).trimEnd();
}

/**
 * Parse `.env` content. Never throws; malformed/unsupported lines are skipped
 * with deterministic line-number-only limitations (no raw content or values).
 */
export function parseEnvFile(content: string): EnvFileParseResult {
  const variables: EnvVariable[] = [];
  const limitations: string[] = [];
  const lines = splitLines(content);
  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    let rawLine = lines[index] ?? '';
    if (index === 0 && rawLine.startsWith('\uFEFF')) rawLine = rawLine.slice(1);
    const trimmedStart = rawLine.trimStart();
    if (trimmedStart.length === 0 || trimmedStart.startsWith('#')) continue;
    let offset = rawLine.length - trimmedStart.length;
    let rest = trimmedStart;
    const exportMatch = EXPORT_PREFIX_REGEX.exec(rest);
    if (exportMatch !== null) {
      offset += exportMatch[0].length;
      rest = rest.slice(exportMatch[0].length);
    }
    if (rest.trim().length === 0) {
      limitations.push(
        'Unsupported .env syntax at line ' +
          String(lineNumber) +
          ': missing KEY=VALUE assignment; the line was skipped.',
      );
      continue;
    }
    const separator = rest.indexOf('=');
    if (separator <= 0) {
      limitations.push(
        'Unsupported .env syntax at line ' +
          String(lineNumber) +
          ': expected KEY=VALUE assignment; the line was skipped.',
      );
      continue;
    }
    const rawKey = rest.slice(0, separator);
    const keyMatch = ENV_KEY_REGEX.exec(rawKey);
    if (keyMatch === null) {
      limitations.push(
        'Unsupported .env syntax at line ' +
          String(lineNumber) +
          ': invalid key syntax; the line was skipped.',
      );
      continue;
    }
    const key = keyMatch[1] ?? '';
    if (key.length === 0) continue;
    let valuePart = rest.slice(separator + 1);
    const leadingWhitespace = /^[ \t]*/.exec(valuePart)?.[0] ?? '';
    valuePart = valuePart.slice(leadingWhitespace.length);
    let rawValue: string | null;
    if (valuePart.length === 0) {
      rawValue = '';
    } else if (valuePart.startsWith('"')) {
      rawValue = parseQuotedValue(valuePart, '"', lineNumber, limitations);
    } else if (valuePart.startsWith("'")) {
      rawValue = parseQuotedValue(valuePart, "'", lineNumber, limitations);
    } else {
      if (/\\[ \t]*$/.test(rest)) {
        limitations.push(
          'Unsupported .env syntax at line ' +
            String(lineNumber) +
            ': line continuation is not supported; the line was skipped.',
        );
        continue;
      }
      rawValue = parseUnquotedValue(valuePart);
    }
    if (rawValue === null) continue;
    variables.push({
      key,
      rawValue,
      line: lineNumber,
      column: offset + 1,
    });
  }
  return { variables, limitations };
}
