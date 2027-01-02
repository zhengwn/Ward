import { redactSecretsInText } from '../shared/secrets.js';
import { boundText } from '../shared/text.js';

/** Maximum snippet length used in location evidence (characters). */
export const MAX_SNIPPET_LENGTH = 200;

function clampIndex(text: string, index: number): number {
  if (!Number.isFinite(index)) return 0;
  const truncated = Math.trunc(index);
  if (truncated < 0) return 0;
  if (truncated > text.length) return text.length;
  return truncated;
}

/**
 * Sanitize an error/status message for output: raw secret patterns are masked,
 * whitespace is collapsed to a single line and the text is bounded (<= 200
 * characters by default).
 */
export function sanitizeErrorText(message: string, maxLength = 200): string {
  const singleLine = redactSecretsInText(message, { extendedAssignments: true })
    .replace(/\s+/g, ' ')
    .trim();
  return boundText(singleLine, maxLength);
}

/**
 * Bounded, secret-redacted single-line excerpt around a character index. The
 * full source line is redacted before truncation so a partially cut secret can
 * never leak; long lines keep a window around the index with "..." markers.
 */
export function maskedSnippetAt(
  text: string,
  index: number,
  maxLength = MAX_SNIPPET_LENGTH,
): string {
  const clamped = clampIndex(text, index);
  let lineStart = clamped;
  while (lineStart > 0 && text.charCodeAt(lineStart - 1) !== 10) lineStart -= 1;
  let lineEnd = clamped;
  while (lineEnd < text.length && text.charCodeAt(lineEnd) !== 10) lineEnd += 1;
  const rawLine = text.slice(lineStart, lineEnd).replace(/\r$/, '').trim();
  const redacted = redactSecretsInText(rawLine, { extendedAssignments: true });
  if (redacted.length <= maxLength) return redacted;
  if (maxLength <= 6) return redacted.slice(0, maxLength);
  const relative = Math.max(0, Math.min(clamped - lineStart, redacted.length));
  const windowSize = maxLength - 6;
  const start = Math.max(
    0,
    Math.min(relative - Math.floor(windowSize / 2), redacted.length - windowSize),
  );
  const piece = redacted.slice(start, start + windowSize);
  return `${start > 0 ? '...' : ''}${piece}${start + windowSize < redacted.length ? '...' : ''}`;
}
