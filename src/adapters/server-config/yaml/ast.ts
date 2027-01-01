import { isAlias, isMap, isPair, isScalar, isSeq, parseAllDocuments } from 'yaml';
import type {
  Alias,
  LineCounter,
  Document,
  Pair,
  ParsedNode,
  Scalar,
  YAMLMap,
  YAMLSeq,
} from 'yaml';
import { redactAndBoundText } from '../common.js';

/**
 * YAML traversal is strictly AST-only (we never call toJS()), so aliases are
 * never expanded into JavaScript values. Alias dereferences are bounded per
 * document (same default limit as yaml's maxAliasCount: 100 resolutions,
 * 32 redirect hops and 100000 visited nodes); exceeding a budget stops
 * analysis and returns parseErrors=1 plus a limitation instead of hanging.
 */
const MAX_ALIAS_RESOLUTIONS = 100;
const MAX_ALIAS_HOPS = 32;
const MAX_NODE_VISITS = 100_000;

export type ParsedMap = YAMLMap.Parsed;
export type ParsedSeq = YAMLSeq.Parsed;
export type ParsedScalar = Scalar.Parsed;
export type YamlDocument = Document.Parsed<ParsedNode, true>;

export interface Position {
  line: number;
  column: number;
}

export interface AstContext {
  doc: YamlDocument;
  lineCounter: LineCounter;
  aliasResolutions: number;
  nodeVisits: number;
  aliasCache: Map<ParsedNode, ParsedNode | null>;
}

export class YamlBudgetError extends Error {
  constructor() {
    super('YAML alias expansion limit exceeded');
    this.name = 'YamlBudgetError';
  }
}

export function bump(ctx: AstContext): void {
  ctx.nodeVisits += 1;
  if (ctx.nodeVisits > MAX_NODE_VISITS) throw new YamlBudgetError();
}

export function isParsedNode(value: unknown): value is ParsedNode {
  return isAlias(value) || isScalar(value) || isMap(value) || isSeq(value);
}

export function derefNode(value: unknown, ctx: AstContext): ParsedNode | null {
  if (!isParsedNode(value)) return null;
  let current: ParsedNode = value;
  let hops = 0;
  while (isAlias(current)) {
    bump(ctx);
    hops += 1;
    ctx.aliasResolutions += 1;
    if (hops > MAX_ALIAS_HOPS || ctx.aliasResolutions > MAX_ALIAS_RESOLUTIONS) {
      throw new YamlBudgetError();
    }
    if (ctx.aliasCache.has(current)) {
      const cached = ctx.aliasCache.get(current);
      if (cached === null || cached === undefined) return null;
      current = cached;
      continue;
    }
    let resolved: unknown;
    try {
      resolved = (current as Alias).resolve(ctx.doc as Document);
    } catch {
      ctx.aliasCache.set(current, null);
      return null;
    }
    const next = isParsedNode(resolved) ? resolved : null;
    ctx.aliasCache.set(current, next);
    if (next === null) return null;
    current = next;
  }
  return current;
}

export function mapNode(node: unknown, ctx: AstContext): ParsedMap | null {
  const resolved = derefNode(node, ctx);
  if (resolved === null || !isMap(resolved)) return null;
  return resolved as ParsedMap;
}

export function seqNode(node: unknown, ctx: AstContext): ParsedSeq | null {
  const resolved = derefNode(node, ctx);
  if (resolved === null || !isSeq(resolved)) return null;
  return resolved as ParsedSeq;
}

export function scalarNode(node: ParsedNode | null): ParsedScalar | null {
  if (node === null || !isScalar(node)) return null;
  return node as ParsedScalar;
}

export function scalarText(node: ParsedNode | null): string | null {
  const scalar = scalarNode(node);
  if (scalar === null) return null;
  const value: unknown = scalar.value;
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return null;
}

export function positionOf(node: ParsedNode | null, ctx: AstContext, fallback: Position): Position {
  if (node !== null) {
    const range: unknown = node.range;
    if (Array.isArray(range) && typeof range[0] === 'number' && Number.isFinite(range[0])) {
      const pos = ctx.lineCounter.linePos(range[0]);
      if (pos.line >= 1) {
        return { line: pos.line, column: Math.max(1, Math.trunc(pos.col)) };
      }
    }
  }
  return fallback;
}

export interface MapEntry {
  key: string;
  keyNode: ParsedNode;
  value: ParsedNode | null;
}

export function mapEntries(map: ParsedMap, ctx: AstContext): MapEntry[] {
  const entries: MapEntry[] = [];
  const items: unknown = map.items;
  if (!Array.isArray(items)) return entries;
  for (const rawItem of items) {
    bump(ctx);
    if (!isPair(rawItem)) continue;
    const pair = rawItem as Pair<unknown, unknown>;
    const rawKey = pair.key;
    const resolvedKey = derefNode(rawKey, ctx);
    const key = scalarText(resolvedKey);
    if (key === null) continue;
    const keyNode = isParsedNode(rawKey) ? rawKey : resolvedKey;
    if (keyNode === null) continue;
    const rawValue = isParsedNode(pair.value) ? pair.value : null;
    const value = rawValue === null ? null : derefNode(rawValue, ctx);
    entries.push({ key, keyNode, value });
  }
  return entries;
}

export function findEntry(entries: readonly MapEntry[], key: string): MapEntry | undefined {
  return entries.find((entry) => entry.key === key);
}

interface SeqItem {
  raw: ParsedNode;
  value: ParsedNode | null;
}

export function seqItems(seq: ParsedSeq, ctx: AstContext): SeqItem[] {
  const items: SeqItem[] = [];
  const rawItems: unknown = seq.items;
  if (!Array.isArray(rawItems)) return items;
  for (const rawItem of rawItems) {
    bump(ctx);
    if (!isParsedNode(rawItem)) continue;
    items.push({ raw: rawItem, value: derefNode(rawItem, ctx) });
  }
  return items;
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function firstYamlError(docs: readonly YamlDocument[]): string | null {
  for (const doc of docs) {
    const errors: unknown = doc.errors;
    if (!Array.isArray(errors) || errors.length === 0) continue;
    const first: unknown = errors[0];
    if (first !== null && typeof first === 'object' && 'message' in first) {
      const message = (first as { message?: unknown }).message;
      if (typeof message === 'string' && message.trim().length > 0) return message;
    }
    return 'Invalid YAML';
  }
  return null;
}

export function parseYamlDocuments(content: string, lineCounter: LineCounter): YamlDocument[] {
  const docs = parseAllDocuments<ParsedNode, true>(content, {
    prettyErrors: false,
    logLevel: 'silent',
    lineCounter,
  });
  return Array.from(docs as readonly YamlDocument[]);
}

export function createAstContext(doc: YamlDocument, lineCounter: LineCounter): AstContext {
  return { doc, lineCounter, aliasResolutions: 0, nodeVisits: 0, aliasCache: new Map() };
}

export function analysisFailure(label: string, error: unknown): string {
  if (error instanceof YamlBudgetError) {
    return 'YAML alias expansion limit exceeded in ' + label + '; the document was not analyzed.';
  }
  return 'Failed to analyze YAML in ' + label + ': ' + redactAndBoundText(errorMessage(error), 200);
}
