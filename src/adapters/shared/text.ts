/**
 * Bound text to at most maxLength characters, appending '...' when cut.
 * Mirrors the website adapter's boundText helper.
 */
export function boundText(value: string, maxLength: number): string {
  if (value.length <= maxLength) return value;
  if (maxLength <= 3) return value.slice(0, Math.max(0, maxLength));
  return value.slice(0, maxLength - 3) + '...';
}

/** Bound a snippet to maxLength characters; leading/trailing whitespace is trimmed first. */
export function boundSnippet(value: string, maxLength = 200): string {
  return boundText(value.trim(), maxLength);
}

/**
 * Recursively bound every string stored under a "snippet" key to maxLength
 * characters. Use this as the final step after secret redaction/masking so
 * redaction replacement text can never push a snippet past its documented
 * limit.
 */
export function boundSnippetsInJsonValue<T>(value: T, maxLength = 200): T {
  if (Array.isArray(value)) {
    return value.map((entry) => boundSnippetsInJsonValue(entry, maxLength)) as T;
  }
  if (typeof value === 'object' && value !== null) {
    const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      result[key] =
        key === 'snippet' && typeof entry === 'string'
          ? boundText(entry, maxLength)
          : boundSnippetsInJsonValue(entry, maxLength);
    }
    return result as T;
  }
  return value;
}

function clampIndex(text: string, index: number): number {
  if (!Number.isFinite(index)) return 0;
  const truncated = Math.trunc(index);
  if (truncated < 0) return 0;
  if (truncated > text.length) return text.length;
  return truncated;
}

/**
 * 1-based line and column for a character index in text. The index is clamped
 * to [0, text.length]. Columns count characters (CRLF: the '\n' starts the
 * next line).
 */
export function lineColumnAt(text: string, index: number): { line: number; column: number } {
  const end = clampIndex(text, index);
  let line = 1;
  let column = 1;
  for (let i = 0; i < end; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      column = 1;
    } else {
      column += 1;
    }
  }
  return { line, column };
}

/** 1-based line content without its trailing newline (and trailing CR for CRLF); '' when out of range. */
export function lineTextAt(text: string, line: number): string {
  if (!Number.isInteger(line) || line < 1) return '';
  const lines = text.split('\n');
  const value = lines[line - 1];
  if (value === undefined) return '';
  return value.replace(/\r$/, '');
}

/**
 * Bounded single-line excerpt around a character index: the trimmed line
 * containing the index, truncated to maxLength characters with '...' when cut.
 * Secret redaction is the caller's responsibility (run redactSecretsInText on
 * the source text before building snippets that may include secret values).
 */
export function snippetAround(text: string, index: number, maxLength = 200): string {
  const clamped = clampIndex(text, index);
  let start = clamped;
  while (start > 0 && text.charCodeAt(start - 1) !== 10) start -= 1;
  let end = clamped;
  while (end < text.length && text.charCodeAt(end) !== 10) end += 1;
  const rawLine = text.slice(start, end).replace(/\r$/, '').trim();
  return boundText(rawLine, maxLength);
}
