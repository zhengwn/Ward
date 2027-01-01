import { LineCounter, isAlias, isMap, isPair, isScalar, isSeq, parseAllDocuments } from 'yaml';
import type { Alias, Document, Pair, ParsedNode, Scalar, YAMLMap, YAMLSeq } from 'yaml';
import { redactAndBoundText, redactLabel } from '../common.js';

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

type ParsedMap = YAMLMap.Parsed;
type ParsedSeq = YAMLSeq.Parsed;
type ParsedScalar = Scalar.Parsed;
type YamlDocument = Document.Parsed<ParsedNode, true>;

interface Position {
  line: number;
  column: number;
}

interface AstContext {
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

function bump(ctx: AstContext): void {
  ctx.nodeVisits += 1;
  if (ctx.nodeVisits > MAX_NODE_VISITS) throw new YamlBudgetError();
}

function isParsedNode(value: unknown): value is ParsedNode {
  return isAlias(value) || isScalar(value) || isMap(value) || isSeq(value);
}

function derefNode(value: unknown, ctx: AstContext): ParsedNode | null {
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

function mapNode(node: unknown, ctx: AstContext): ParsedMap | null {
  const resolved = derefNode(node, ctx);
  if (resolved === null || !isMap(resolved)) return null;
  return resolved as ParsedMap;
}

function scalarNode(node: ParsedNode | null): ParsedScalar | null {
  if (node === null || !isScalar(node)) return null;
  return node as ParsedScalar;
}

function scalarText(node: ParsedNode | null): string | null {
  const scalar = scalarNode(node);
  if (scalar === null) return null;
  const value: unknown = scalar.value;
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return null;
}

function positionOf(node: ParsedNode | null, ctx: AstContext, fallback: Position): Position {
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

function mapEntries(map: ParsedMap, ctx: AstContext): MapEntry[] {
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

function findEntry(entries: readonly MapEntry[], key: string): MapEntry | undefined {
  return entries.find((entry) => entry.key === key);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function firstYamlError(docs: readonly YamlDocument[]): string | null {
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

function parseYamlDocuments(content: string, lineCounter: LineCounter): YamlDocument[] {
  const docs = parseAllDocuments<ParsedNode, true>(content, {
    prettyErrors: false,
    logLevel: 'silent',
    lineCounter,
  });
  return Array.from(docs as readonly YamlDocument[]);
}

function isMeaningfulDocument(doc: YamlDocument): boolean {
  if (doc.contents === null) return false;
  const scalar = scalarNode(doc.contents);
  if (scalar !== null) {
    const value: unknown = scalar.value;
    if (value === null || value === undefined) return false;
  }
  return true;
}

export interface SourceText {
  /** Normalized raw relative path (forward slashes); never emitted directly. */
  relativePath: string;
  fileLabel: string;
  content: string;
}

export interface SourceInfo extends SourceText {
  ctx: AstContext;
  serviceEntries: MapEntry[];
}

type ParsedSource = { ok: true; source: SourceInfo } | { ok: false; limitation: string };

export function analysisFailure(label: string, error: unknown): string {
  if (error instanceof YamlBudgetError) {
    return 'YAML alias expansion limit exceeded in ' + label + '; the document was not analyzed.';
  }
  return 'Failed to analyze YAML in ' + label + ': ' + redactAndBoundText(errorMessage(error), 200);
}

/** Each file has its own line counter and traversal budget, shared by all its services. */
export function parseSource(
  relativePath: string,
  content: string,
  kind: 'main' | 'reference',
): ParsedSource {
  const fileLabel = redactLabel(relativePath);
  const lineCounter = new LineCounter();
  const parseFailure = (message: string): ParsedSource => ({
    ok: false,
    limitation: 'Failed to parse YAML in ' + fileLabel + ': ' + redactAndBoundText(message, 200),
  });
  const collapse = (message: string) => message.replace(/\s+/g, ' ').trim() || 'Invalid YAML';
  let docs: YamlDocument[];
  try {
    docs = parseYamlDocuments(content, lineCounter);
  } catch (error) {
    const message = errorMessage(error);
    return parseFailure(kind === 'main' ? collapse(message) : message);
  }
  const yamlError = firstYamlError(docs);
  if (yamlError !== null) return parseFailure(collapse(yamlError));
  const doc = docs.find(isMeaningfulDocument);
  if (doc === undefined) return parseFailure('no YAML document found');

  const ctx: AstContext = {
    doc,
    lineCounter,
    aliasResolutions: 0,
    nodeVisits: 0,
    aliasCache: new Map(),
  };
  try {
    const root = mapNode(doc.contents, ctx);
    const entry = root === null ? undefined : findEntry(mapEntries(root, ctx), 'services');
    const services = entry === undefined ? null : mapNode(entry.value, ctx);
    return {
      ok: true,
      source: {
        relativePath: relativePath.replace(/\\/g, '/'),
        fileLabel,
        content,
        ctx,
        serviceEntries: services === null ? [] : mapEntries(services, ctx),
      },
    };
  } catch (error) {
    return { ok: false, limitation: analysisFailure(fileLabel, error) };
  }
}

export interface NodeOrigin {
  source: SourceText;
  node: ParsedNode | null;
  position: Position;
}

export interface NormScalar {
  kind: 'scalar';
  value: unknown;
  text: string | null;
  origin: NodeOrigin;
}

export interface NormMapEntry {
  key: string;
  keyOrigin: NodeOrigin;
  value: NormValue;
}

export interface NormMap {
  kind: 'map';
  entries: NormMapEntry[];
  origin: NodeOrigin;
}

export interface NormSeqItem {
  origin: NodeOrigin;
  value: NormValue;
}

interface NormSeq {
  kind: 'seq';
  items: NormSeqItem[];
  origin: NodeOrigin;
}

interface NormOther {
  kind: 'other';
  origin: NodeOrigin;
}

export type NormValue = NormScalar | NormMap | NormSeq | NormOther;

export function normScalarText(value: NormValue | undefined): string | null {
  return value?.kind === 'scalar' ? value.text : null;
}

export function normRawScalar(value: NormValue | undefined): unknown {
  if (value === undefined || value.kind !== 'scalar') return undefined;
  return value.value;
}

export function normStringScalar(value: NormValue | undefined): string | null {
  if (value === undefined || value.kind !== 'scalar') return null;
  return typeof value.value === 'string' ? value.value : null;
}

export function findNormEntry(
  entries: readonly NormMapEntry[],
  key: string,
): NormMapEntry | undefined {
  return entries.find((entry) => entry.key === key);
}

function convertNode(
  rawNode: ParsedNode | null,
  source: SourceInfo,
  fallback: Position,
): NormValue {
  const { ctx } = source;
  const resolved = derefNode(rawNode, ctx);
  // Use the alias location for evidence and the resolved node for its value.
  const origin: NodeOrigin = {
    source,
    node: resolved,
    position: positionOf(rawNode, ctx, fallback),
  };
  if (resolved === null) return { kind: 'other', origin };
  if (isScalar(resolved)) {
    return { kind: 'scalar', value: resolved.value, text: scalarText(resolved), origin };
  }
  if (isMap(resolved)) {
    const map = resolved as ParsedMap;
    const entries: NormMapEntry[] = [];
    const items: unknown = map.items;
    if (Array.isArray(items)) {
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
        const keyOrigin: NodeOrigin = {
          source,
          node: resolvedKey ?? keyNode,
          position: positionOf(keyNode, ctx, origin.position),
        };
        const rawValue = isParsedNode(pair.value) ? pair.value : null;
        const value: NormValue =
          rawValue === null
            ? { kind: 'other', origin: keyOrigin }
            : convertNode(rawValue, source, keyOrigin.position);
        entries.push({ key, keyOrigin, value });
      }
    }
    return { kind: 'map', entries, origin };
  }
  if (isSeq(resolved)) {
    const seq = resolved as ParsedSeq;
    const items: NormSeqItem[] = [];
    const rawItems: unknown = seq.items;
    if (Array.isArray(rawItems)) {
      for (const rawItem of rawItems) {
        bump(ctx);
        if (!isParsedNode(rawItem)) continue;
        const value = convertNode(rawItem, source, origin.position);
        items.push({ origin: value.origin, value });
      }
    }
    return { kind: 'seq', items, origin };
  }
  return { kind: 'other', origin };
}

// A missing field points to the service key. A present field keeps its own origin.
export function convertServiceMap(
  source: SourceInfo,
  entry: MapEntry,
): { map: NormMap; keyOrigin: NodeOrigin } | null {
  const position = positionOf(entry.keyNode, source.ctx, { line: 1, column: 1 });
  const map = convertNode(entry.value, source, position);
  if (map.kind !== 'map') return null;
  return { map, keyOrigin: { source, node: entry.keyNode, position } };
}
