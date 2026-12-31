import { parseTagAttributes } from './html.js';

export type FrontendPatternId =
  'postmessage-wildcard' | 'eval' | 'innerhtml' | 'target-blank' | 'token-storage';

export interface PatternMatch {
  patternId: FrontendPatternId;
  /** Character offset of the matched construct in the scanned text. */
  offset: number;
}

const PATTERN_ORDER: readonly FrontendPatternId[] = [
  'postmessage-wildcard',
  'eval',
  'innerhtml',
  'target-blank',
  'token-storage',
];

const EVAL_REGEX = /\beval\s*\(/g;
const INNER_HTML_REGEX = /\.innerHTML\s*\+?=/g;
const DANGEROUS_HTML_REGEX = /\bdangerouslySetInnerHTML\b/g;
const POST_MESSAGE_CALL_REGEX = /\bpostMessage\s*\(/g;
const ANCHOR_TAG_REGEX = /<a\b[^>]*>/gi;
const SAFE_REL_REGEX = /\b(?:noopener|noreferrer)\b/i;

const TOKEN_STORAGE_SET_ITEM_REGEX =
  /\b(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*['"`]([^'"`]*)['"`]/g;
const TOKEN_STORAGE_PROPERTY_REGEX =
  /\b(?:localStorage|sessionStorage)\s*\.\s*([A-Za-z_$][\w$]*)\s*=/g;
const TOKEN_STORAGE_BRACKET_REGEX =
  /\b(?:localStorage|sessionStorage)\s*\[\s*['"`]([^'"`]+)['"`]\s*\]\s*=/g;
const TOKEN_STORAGE_KEY_REGEX = /(token|jwt|auth|credential|api[-_]?key|secret|password)/i;

interface Span {
  start: number;
  end: number;
}

function skipQuoted(text: string, index: number, quote: string): number {
  let i = index + 1;
  while (i < text.length) {
    const char = text[i];
    if (char === '\\') {
      i += 2;
      continue;
    }
    if (char === quote) return i + 1;
    i += 1;
  }
  return text.length;
}

/** Find the matching ')' for an already-opened '(' at openIndex (bounded scan). */
function findClosingParen(text: string, openIndex: number, maxScan = 1000): number {
  let depth = 0;
  const limit = Math.min(text.length, openIndex + maxScan);
  for (let i = openIndex; i < limit; i += 1) {
    const char = text[i];
    if (char === undefined) break;
    if (char === '"' || char === "'" || char === '`') {
      i = skipQuoted(text, i, char) - 1;
      continue;
    }
    if (char === '(') {
      depth += 1;
    } else if (char === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/** Split call argument text on top-level commas (bounded, quote/paren aware). */
function splitTopLevelArguments(argsText: string): string[] {
  const args: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < argsText.length; i += 1) {
    const char = argsText[i];
    if (char === '"' || char === "'" || char === '`') {
      i = skipQuoted(argsText, i, char) - 1;
      continue;
    }
    if (char === '(' || char === '[' || char === '{') {
      depth += 1;
    } else if (char === ')' || char === ']' || char === '}') {
      if (depth > 0) depth -= 1;
    } else if (char === ',' && depth === 0) {
      args.push(argsText.slice(start, i));
      start = i + 1;
    }
  }
  const tail = argsText.slice(start);
  if (tail.trim().length > 0 || args.length > 0) args.push(tail);
  return args;
}

function isWildcardOrigin(argument: string): boolean {
  const trimmed = argument.trim();
  if (trimmed.length !== 3) return false;
  const first = trimmed[0];
  const last = trimmed[trimmed.length - 1];
  if (first !== last) return false;
  if (first !== '"' && first !== "'" && first !== '`') return false;
  return trimmed[1] === '*';
}

function detectPostMessageWildcard(content: string): Span[] {
  const spans: Span[] = [];
  const regex = new RegExp(POST_MESSAGE_CALL_REGEX.source, POST_MESSAGE_CALL_REGEX.flags);
  let found: RegExpExecArray | null;
  while ((found = regex.exec(content)) !== null) {
    const openIndex = found.index + found[0].length - 1;
    const closeIndex = findClosingParen(content, openIndex);
    if (closeIndex === -1) continue;
    const argsText = content.slice(openIndex + 1, closeIndex);
    const args = splitTopLevelArguments(argsText);
    const targetOrigin = args[1];
    if (targetOrigin !== undefined && isWildcardOrigin(targetOrigin)) {
      spans.push({ start: found.index, end: closeIndex + 1 });
    }
  }
  return spans;
}

function detectRegexSpans(content: string, regex: RegExp): Span[] {
  const spans: Span[] = [];
  const matcher = new RegExp(regex.source, regex.flags);
  let found: RegExpExecArray | null;
  while ((found = matcher.exec(content)) !== null) {
    if (found[0].length === 0) {
      matcher.lastIndex += 1;
      continue;
    }
    spans.push({ start: found.index, end: found.index + found[0].length });
  }
  return spans;
}

function detectTargetBlank(content: string): Span[] {
  const spans: Span[] = [];
  const regex = new RegExp(ANCHOR_TAG_REGEX.source, ANCHOR_TAG_REGEX.flags);
  let found: RegExpExecArray | null;
  while ((found = regex.exec(content)) !== null) {
    const attributes = parseTagAttributes(found[0]);
    const target = (attributes.get('target') ?? '').trim().toLowerCase();
    if (target !== '_blank') continue;
    const rel = attributes.get('rel') ?? '';
    if (SAFE_REL_REGEX.test(rel)) continue;
    spans.push({ start: found.index, end: found.index + found[0].length });
  }
  return spans;
}

function detectTokenStorage(content: string): Span[] {
  const spans: Span[] = [];
  const patterns = [
    TOKEN_STORAGE_SET_ITEM_REGEX,
    TOKEN_STORAGE_PROPERTY_REGEX,
    TOKEN_STORAGE_BRACKET_REGEX,
  ];
  for (const pattern of patterns) {
    const regex = new RegExp(pattern.source, pattern.flags);
    let found: RegExpExecArray | null;
    while ((found = regex.exec(content)) !== null) {
      if (found[0].length === 0) {
        regex.lastIndex += 1;
        continue;
      }
      const keyName = found[1] ?? '';
      if (!TOKEN_STORAGE_KEY_REGEX.test(keyName)) continue;
      spans.push({ start: found.index, end: found.index + found[0].length });
    }
  }
  return spans;
}

/**
 * Detect unsafe frontend code patterns via deterministic static text
 * heuristics. Returned matches are sorted by offset (then fixed pattern order)
 * and deduplicated when spans overlap.
 */
export function detectUnsafePatterns(content: string): PatternMatch[] {
  const raw: Array<{ patternId: FrontendPatternId; start: number; end: number }> = [];
  const collect = (patternId: FrontendPatternId, spans: Span[]): void => {
    for (const span of spans) raw.push({ patternId, start: span.start, end: span.end });
  };
  collect('postmessage-wildcard', detectPostMessageWildcard(content));
  collect('eval', detectRegexSpans(content, EVAL_REGEX));
  collect('innerhtml', detectRegexSpans(content, INNER_HTML_REGEX));
  collect('innerhtml', detectRegexSpans(content, DANGEROUS_HTML_REGEX));
  collect('target-blank', detectTargetBlank(content));
  collect('token-storage', detectTokenStorage(content));
  const orderIndex = new Map<FrontendPatternId, number>();
  PATTERN_ORDER.forEach((id, index) => orderIndex.set(id, index));
  raw.sort(
    (a, b) =>
      a.start - b.start ||
      (orderIndex.get(a.patternId) ?? 0) - (orderIndex.get(b.patternId) ?? 0) ||
      a.end - b.end,
  );
  const accepted: Array<{ patternId: FrontendPatternId; start: number; end: number }> = [];
  for (const candidate of raw) {
    if (
      accepted.some((existing) => candidate.start < existing.end && existing.start < candidate.end)
    ) {
      continue;
    }
    accepted.push(candidate);
  }
  return accepted.map((candidate) => ({
    patternId: candidate.patternId,
    offset: candidate.start,
  }));
}
