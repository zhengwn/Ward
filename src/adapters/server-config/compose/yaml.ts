import { LineCounter, isMap, isPair, isScalar, isSeq } from 'yaml';
import type { Pair, ParsedNode } from 'yaml';
import { redactAndBoundText, redactLabel } from '../common.js';
import {
  analysisFailure,
  bump,
  createAstContext,
  derefNode,
  errorMessage,
  findEntry,
  firstYamlError,
  isParsedNode,
  mapEntries,
  mapNode,
  parseYamlDocuments,
  positionOf,
  scalarNode,
  scalarText,
} from '../yaml/ast.js';
import type {
  AstContext,
  MapEntry,
  ParsedMap,
  ParsedSeq,
  Position,
  YamlDocument,
} from '../yaml/ast.js';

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

  const ctx = createAstContext(doc, lineCounter);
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
