import { LineCounter, isAlias, isMap, isPair, isScalar, isSeq, parseAllDocuments } from 'yaml';
import type { Alias, Document, Pair, ParsedNode, Scalar, YAMLMap, YAMLSeq } from 'yaml';
import { maskSecret } from '../shared/secrets.js';
import { lineTextAt } from '../shared/text.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type { ServerComposeCheck } from '../../rules/facts.js';
import type { JsonObject } from '../../core/types.js';
import {
  compareStrings,
  isPlaceholderValue,
  isSensitiveKey,
  makeLocationEvidence,
  redactAndBoundText,
  redactLabel,
} from './common.js';
import { parseEnvFile } from './env-file.js';
import type { EnvFileParseResult } from './env-file.js';
import {
  MAX_COMPOSE_EXTENDS_DEPTH,
  MAX_COMPOSE_REFERENCED_FILE_BYTES,
  MAX_COMPOSE_REFERENCED_FILES,
  MAX_COMPOSE_REFERENCED_TOTAL_BYTES,
} from './references.js';
import type {
  FormatAnalysisInput,
  ReferenceReadFailure,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigFormat,
} from './types.js';

export const format: ServerConfigFormat = 'compose';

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

const DANGEROUS_CAPABILITIES: ReadonlySet<string> = new Set([
  'ALL',
  'SYS_ADMIN',
  'NET_ADMIN',
  'SYS_PTRACE',
  'SYS_MODULE',
  'DAC_OVERRIDE',
  'SYS_RAWIO',
  'SYS_TIME',
  'MKNOD',
  'SETUID',
  'SETGID',
]);

/**
 * Compose `extends` limited merge semantics: sequence values for these keys
 * are appended (base then child); mappings are deep-merged with child keys
 * overriding base keys; `environment` is merged as a keyed mapping (base
 * entries retained, child keys override, new child keys appended); every
 * other value is overridden by the child.
 */
const ADDITIVE_SEQUENCE_KEYS: ReadonlySet<string> = new Set([
  'volumes',
  'ports',
  'expose',
  'env_file',
  'cap_add',
  'cap_drop',
  'dns',
  'dns_search',
  'tmpfs',
  'secrets',
  'external_links',
  'extra_hosts',
  'security_opt',
  'sysctls',
  'group_add',
  'devices',
  'volumes_from',
  'links',
]);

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

class YamlBudgetError extends Error {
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

interface MapEntry {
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

function parseFailure(label: string, message: string): ServerConfigFileAnalysis {
  const collapsed = message.replace(/\s+/g, ' ').trim();
  const safeMessage = redactAndBoundText(collapsed.length > 0 ? collapsed : 'Invalid YAML', 200);
  return {
    findings: [],
    limitations: ['Failed to parse YAML in ' + label + ': ' + safeMessage],
    parseErrors: 1,
  };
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

function lineBounds(content: string, line: number): { start: number; end: number } | null {
  let currentLine = 1;
  let start = 0;
  for (let index = 0; index < content.length && currentLine < line; index += 1) {
    if (content.charCodeAt(index) === 10) {
      currentLine += 1;
      start = index + 1;
    }
  }
  if (currentLine !== line) return null;
  let end = content.indexOf('\n', start);
  if (end === -1) end = content.length;
  if (end > start && content.charCodeAt(end - 1) === 13) end -= 1;
  return { start, end };
}

function scalarRange(node: ParsedNode | null): [number, number] | null {
  if (node === null || !isScalar(node)) return null;
  const range: unknown = node.range;
  if (!Array.isArray(range)) return null;
  const start = range[0];
  const end = range[1];
  if (typeof start !== 'number' || typeof end !== 'number') return null;
  if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
  if (start < 0 || end < start) return null;
  return [start, end];
}

function safeSecretSnippet(
  content: string,
  line: number,
  node: ParsedNode | null,
  rawValue: string,
  maskedValue: string,
): string {
  const lineText = lineTextAt(content, line);
  if (rawValue.length > 0 && lineText.includes(rawValue)) {
    return lineText.split(rawValue).join(maskedValue);
  }
  const range = scalarRange(node);
  if (range !== null) {
    const bounds = lineBounds(content, line);
    if (bounds !== null && range[0] >= bounds.start && range[0] <= bounds.end) {
      const suffix = range[1] <= bounds.end ? content.slice(range[1], bounds.end) : '';
      return content.slice(bounds.start, range[0]) + maskedValue + suffix;
    }
  }
  // Never fall back to raw line text when the line may contain any fragment
  // of the secret (multi-line or unaligned scalar values).
  if (lineContainsSecretMaterial(lineText, rawValue)) return maskedValue;
  return lineText;
}

function lineContainsSecretMaterial(lineText: string, rawValue: string): boolean {
  if (rawValue.length === 0) return false;
  if (lineText.includes(rawValue)) return true;
  for (const token of rawValue.split(/\s+/)) {
    if (token.length > 0 && lineText.includes(token)) return true;
  }
  return false;
}

// ---- Normalized provenance-aware AST model ----

interface SourceInfo {
  /** Normalized raw relative path (forward slashes); never emitted directly. */
  relativePath: string;
  fileLabel: string;
  content: string;
  lineCounter: LineCounter;
  doc: YamlDocument;
  ctx: AstContext;
  serviceEntries: MapEntry[];
  servicesMap: ParsedMap | null;
}

interface NodeOrigin {
  source: SourceInfo;
  node: ParsedNode | null;
  position: Position;
}

interface NormScalar {
  kind: 'scalar';
  value: unknown;
  text: string | null;
  origin: NodeOrigin;
}

interface NormMapEntry {
  key: string;
  keyOrigin: NodeOrigin;
  value: NormValue;
}

interface NormMap {
  kind: 'map';
  entries: NormMapEntry[];
  origin: NodeOrigin;
}

interface NormSeqItem {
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

type NormValue = NormScalar | NormMap | NormSeq | NormOther;

function normScalarText(value: NormValue | undefined): string | null {
  if (value === undefined || value.kind !== 'scalar') return null;
  const raw: unknown = value.value;
  if (typeof raw === 'string') return raw;
  if (typeof raw === 'number' || typeof raw === 'boolean') return String(raw);
  return null;
}

function normRawScalar(value: NormValue | undefined): unknown {
  if (value === undefined || value.kind !== 'scalar') return undefined;
  return value.value;
}

function normStringScalar(value: NormValue | undefined): string | null {
  if (value === undefined || value.kind !== 'scalar') return null;
  return typeof value.value === 'string' ? value.value : null;
}

function findNormEntry(entries: readonly NormMapEntry[], key: string): NormMapEntry | undefined {
  return entries.find((entry) => entry.key === key);
}

function convertNode(
  rawNode: ParsedNode | null,
  ctx: AstContext,
  source: SourceInfo,
  fallback: Position,
  rawPositionNode?: ParsedNode | null,
): NormValue {
  const positionNode = rawPositionNode ?? rawNode;
  if (rawNode === null) {
    const origin: NodeOrigin = {
      source,
      node: null,
      position: positionOf(positionNode, ctx, fallback),
    };
    return { kind: 'other', origin };
  }
  const resolved = derefNode(rawNode, ctx);
  if (resolved === null) {
    const origin: NodeOrigin = {
      source,
      node: null,
      position: positionOf(positionNode, ctx, fallback),
    };
    return { kind: 'other', origin };
  }
  const origin: NodeOrigin = {
    source,
    node: resolved,
    position: positionOf(positionNode, ctx, fallback),
  };
  if (isScalar(resolved)) {
    const scalar = resolved as ParsedScalar;
    const value: unknown = scalar.value;
    const text =
      typeof value === 'string'
        ? value
        : typeof value === 'number' || typeof value === 'boolean'
          ? String(value)
          : null;
    return { kind: 'scalar', value, text, origin };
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
        const value =
          rawValue === null
            ? ({ kind: 'other', origin: keyOrigin } as NormOther)
            : convertNode(rawValue, ctx, source, keyOrigin.position, rawValue);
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
        const value = convertNode(rawItem, ctx, source, origin.position, rawItem);
        items.push({ origin: value.origin, value });
      }
    }
    return { kind: 'seq', items, origin };
  }
  return { kind: 'other', origin };
}

function convertServiceMap(
  source: SourceInfo,
  serviceEntry: MapEntry,
  servicePosition: Position,
): NormMap | null {
  const value = convertNode(
    serviceEntry.value,
    source.ctx,
    source,
    servicePosition,
    serviceEntry.value,
  );
  if (value.kind !== 'map') return null;
  // Position of service entries uses the service key origin; value origin is
  // the map node, which is fine for fallbacks.
  return value;
}

interface EnvEntry {
  key: string;
  rawValue: string | null;
  keyOrigin: NodeOrigin;
  valueNode: ParsedNode | null;
}

function environmentEntries(value: NormValue | undefined): EnvEntry[] {
  if (value === undefined) return [];
  if (value.kind === 'map') {
    const entries: EnvEntry[] = [];
    for (const entry of value.entries) {
      const rawValue = entry.value.kind === 'scalar' ? normScalarText(entry.value) : null;
      const valueNode =
        entry.value.kind === 'scalar' ? entry.value.origin.node : entry.keyOrigin.node;
      entries.push({
        key: entry.key,
        rawValue,
        keyOrigin: entry.keyOrigin,
        valueNode,
      });
    }
    return entries;
  }
  if (value.kind === 'seq') {
    const entries: EnvEntry[] = [];
    for (const item of value.items) {
      if (item.value.kind !== 'scalar') continue;
      const text = normStringScalar(item.value);
      if (text === null) continue;
      const separator = text.indexOf('=');
      let key: string;
      let rawValue: string | null;
      if (separator <= 0) {
        key = text.trim();
        rawValue = null;
      } else {
        key = text.slice(0, separator).trim();
        rawValue = text.slice(separator + 1);
      }
      if (key.length === 0) continue;
      entries.push({
        key,
        rawValue,
        keyOrigin: item.origin,
        valueNode: item.value.origin.node,
      });
    }
    return entries;
  }
  return [];
}

function mergeEnvEntries(base: readonly EnvEntry[], child: readonly EnvEntry[]): EnvEntry[] {
  const result = [...base];
  const indexByKey = new Map<string, number>();
  result.forEach((entry, index) => {
    if (!indexByKey.has(entry.key)) indexByKey.set(entry.key, index);
  });
  for (const entry of child) {
    const existing = indexByKey.get(entry.key);
    if (existing === undefined) {
      indexByKey.set(entry.key, result.length);
      result.push(entry);
    } else {
      result[existing] = entry;
    }
  }
  return result;
}

interface ServiceModel {
  serviceName: string;
  serviceKeyOrigin: NodeOrigin;
  /** Fields except `environment` (which is normalized into envEntries). */
  fields: Map<string, NormMapEntry>;
  envEntries: EnvEntry[];
}

function extractServiceModel(
  rawMap: NormMap,
  serviceName: string,
  serviceKeyOrigin: NodeOrigin,
): ServiceModel {
  const fields = new Map<string, NormMapEntry>();
  let envEntries: EnvEntry[] = [];
  for (const entry of rawMap.entries) {
    if (entry.key === 'environment') {
      envEntries = environmentEntries(entry.value);
      continue;
    }
    if (!fields.has(entry.key)) fields.set(entry.key, entry);
    else fields.set(entry.key, entry);
  }
  return { serviceName, serviceKeyOrigin, fields, envEntries };
}

function mergeNormMaps(base: NormMap, child: NormMap): NormMap {
  const entries = [...base.entries];
  const indexByKey = new Map<string, number>();
  entries.forEach((entry, index) => {
    if (!indexByKey.has(entry.key)) indexByKey.set(entry.key, index);
  });
  for (const childEntry of child.entries) {
    const existing = indexByKey.get(childEntry.key);
    if (existing === undefined) {
      indexByKey.set(childEntry.key, entries.length);
      entries.push(childEntry);
      continue;
    }
    const baseEntry = entries[existing];
    if (baseEntry === undefined) continue;
    const mergedValue = mergeFieldValue(childEntry.key, baseEntry.value, childEntry.value);
    entries[existing] = {
      key: childEntry.key,
      keyOrigin: childEntry.keyOrigin,
      value: mergedValue,
    };
  }
  return { kind: 'map', entries, origin: child.origin };
}

function additiveItems(value: NormValue): NormSeqItem[] {
  if (value.kind === 'seq') return value.items;
  if (value.kind === 'other') return [];
  return [{ origin: value.origin, value }];
}

function mergeFieldValue(key: string, base: NormValue, child: NormValue): NormValue {
  if (ADDITIVE_SEQUENCE_KEYS.has(key)) {
    // Normalize every shape (scalar string, object form, sequence) into
    // additive items so scalar+scalar / object+object / seq+scalar / scalar+seq
    // all keep base entries followed by child entries (env_file, volumes, ...).
    return {
      kind: 'seq',
      items: [...additiveItems(base), ...additiveItems(child)],
      origin: child.origin,
    };
  }
  if (base.kind === 'map' && child.kind === 'map') {
    return mergeNormMaps(base, child);
  }
  return child;
}

function mergeServiceModels(base: ServiceModel, child: ServiceModel): ServiceModel {
  const fields = new Map<string, NormMapEntry>();
  for (const [key, entry] of base.fields) fields.set(key, entry);
  for (const [key, childEntry] of child.fields) {
    const baseEntry = fields.get(key);
    if (baseEntry === undefined) {
      fields.set(key, childEntry);
      continue;
    }
    fields.set(key, {
      key,
      keyOrigin: childEntry.keyOrigin,
      value: mergeFieldValue(key, baseEntry.value, childEntry.value),
    });
  }
  return {
    serviceName: child.serviceName,
    serviceKeyOrigin: child.serviceKeyOrigin,
    fields,
    envEntries: mergeEnvEntries(base.envEntries, child.envEntries),
  };
}

// ---- Reference failure descriptions ----

function describeReferenceFailure(failure: ReferenceReadFailure, fromSource: SourceInfo): string {
  const safeLabel =
    failure.label.trim().length > 0 ? redactAndBoundText(failure.label, 120) : '(empty)';
  const fromLabel = fromSource.fileLabel;
  const prefix = 'Compose reference "' + safeLabel + '" in ' + fromLabel;
  switch (failure.reason) {
    case 'unsupported_path':
      return (
        prefix +
        ' was skipped: only static relative file paths inside the target root are resolved.'
      );
    case 'absolute_path':
      return prefix + ' was skipped: absolute paths are not allowed.';
    case 'outside_root':
      return (
        prefix +
        ' was skipped: the path resolves outside the target root (including symbolic links).'
      );
    case 'missing':
      return prefix + ' was skipped: file not found (or broken symbolic link).';
    case 'not_file':
      return prefix + ' was skipped: not a regular file.';
    case 'unreadable':
      return prefix + ' was skipped: file could not be read.';
    case 'binary':
      return prefix + ' was skipped: binary file (NUL byte in the first 8192 bytes).';
    case 'too_large':
      return (
        prefix +
        ' was skipped: larger than MAX_COMPOSE_REFERENCED_FILE_BYTES=' +
        String(MAX_COMPOSE_REFERENCED_FILE_BYTES) +
        ' bytes.'
      );
    case 'file_cap':
      return (
        'Referenced-file limit (' +
        String(MAX_COMPOSE_REFERENCED_FILES) +
        ') reached; remaining compose references were skipped.'
      );
    case 'byte_cap':
      return (
        'Referenced-file byte limit (' +
        String(MAX_COMPOSE_REFERENCED_TOTAL_BYTES) +
        ') reached; remaining compose references were skipped.'
      );
  }
}

interface ExtendsSpec {
  file: string | null;
  service: string;
}

function readExtendsSpec(entry: NormMapEntry): ExtendsSpec | null {
  const value = entry.value;
  if (value.kind === 'scalar') {
    const service = value.text?.trim() ?? '';
    if (service.length === 0) return null;
    return { file: null, service };
  }
  if (value.kind === 'map') {
    const serviceEntry = findNormEntry(value.entries, 'service');
    const service = normScalarText(serviceEntry?.value)?.trim() ?? '';
    if (service.length === 0) return null;
    const fileEntry = findNormEntry(value.entries, 'file');
    let file: string | null = null;
    if (fileEntry !== undefined) {
      const text = normScalarText(fileEntry.value)?.trim() ?? '';
      if (text.length === 0) return null;
      file = text;
    }
    return { file, service };
  }
  return null;
}

interface EnvFileSpec {
  path: string;
  required: boolean;
  origin: NodeOrigin;
}

interface ParsedEnvFileEntry {
  specs: EnvFileSpec[];
  limitations: string[];
}

function parseEnvFileEntry(entry: NormMapEntry, serviceName: string): ParsedEnvFileEntry {
  const specs: EnvFileSpec[] = [];
  const limitations: string[] = [];
  const serviceLabel = redactAndBoundText(serviceName, 120);
  const sourceLabel = entry.keyOrigin.source.fileLabel;
  const invalid = (reason: string): void => {
    limitations.push(
      'Invalid env_file entry in service "' +
        serviceLabel +
        '" in ' +
        sourceLabel +
        ': ' +
        reason +
        '; the entry was skipped.',
    );
  };
  const addScalar = (value: NormScalar, origin: NodeOrigin): void => {
    if (typeof value.value !== 'string') {
      invalid('expected a relative path string');
      return;
    }
    const spec = value.value.trim();
    if (spec.length === 0) {
      invalid('path is empty');
      return;
    }
    specs.push({ path: spec, required: true, origin });
  };
  const addMap = (map: NormMap): void => {
    const pathEntry = findNormEntry(map.entries, 'path');
    const pathValue = normStringScalar(pathEntry?.value)?.trim() ?? '';
    if (pathEntry === undefined || pathValue.length === 0) {
      invalid('object form requires a non-empty string path');
      return;
    }
    let required = true;
    const requiredEntry = findNormEntry(map.entries, 'required');
    if (requiredEntry !== undefined) {
      const raw = normRawScalar(requiredEntry.value);
      if (typeof raw !== 'boolean') {
        invalid('object form required must be a boolean');
        return;
      }
      required = raw;
    }
    const formatEntry = findNormEntry(map.entries, 'format');
    if (formatEntry !== undefined) {
      const format = normStringScalar(formatEntry.value)?.trim().toLowerCase() ?? '';
      if (format !== 'dotenv') {
        invalid('only the dotenv env_file format is supported');
        return;
      }
    }
    specs.push({ path: pathValue, required, origin: map.origin });
  };

  const value = entry.value;
  if (value.kind === 'scalar') {
    addScalar(value, entry.keyOrigin);
  } else if (value.kind === 'map') {
    addMap(value);
  } else if (value.kind === 'seq') {
    for (const item of value.items) {
      if (item.value.kind === 'scalar') addScalar(item.value, item.origin);
      else if (item.value.kind === 'map') addMap(item.value);
      else invalid('expected a path string or object with path');
    }
  } else {
    invalid('expected a path string, list or object with path');
  }
  return { specs, limitations };
}

// ---- Finding construction ----

interface ComposeFindingParams {
  source: SourceInfo;
  position: Position;
  service: string;
  check: ServerComposeCheck;
  value: string | null;
  keyName?: string;
  maskedValue?: string;
  title: string;
  summary: string;
  note: string;
  snippet?: string;
}

function makeComposeFinding(params: ComposeFindingParams): ServerConfigFinding {
  const file = params.source.fileLabel;
  const data: JsonObject = {
    file,
    line: params.position.line,
    column: params.position.column,
    service: params.service,
    check: params.check,
    value: params.value,
  };
  if (params.keyName !== undefined) data['keyName'] = params.keyName;
  if (params.maskedValue !== undefined) data['maskedValue'] = params.maskedValue;
  const evidence = makeLocationEvidence(
    params.source.relativePath,
    params.source.content,
    params.position,
    params.note,
    params.snippet !== undefined ? { snippet: params.snippet } : {},
  );
  return {
    factKind: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    title: params.title,
    summary: params.summary,
    data,
    evidence: [evidence],
    tags: ['config', 'compose'],
  };
}

// ---- Session ----

class ComposeSession {
  readonly input: FormatAnalysisInput;
  private readonly mainSource: SourceInfo;
  private readonly findings: ServerConfigFinding[] = [];
  private readonly limitations: string[] = [];
  private parseErrors = 0;
  private truncated = false;
  private noLoaderReported = false;
  private readonly sourceCache = new Map<string, SourceInfo | null>();
  private readonly rawModelCache = new Map<string, ServiceModel | null>();
  private readonly badSources = new Set<string>();
  private readonly envFileCache = new Map<string, EnvFileParseResult>();
  private readonly recordedEnvParseLimitations = new Set<string>();

  constructor(input: FormatAnalysisInput, mainSource: SourceInfo) {
    this.input = input;
    this.mainSource = mainSource;
    this.sourceCache.set(mainSource.relativePath, mainSource);
  }

  private addLimitation(text: string): void {
    if (text.trim().length === 0) return;
    this.limitations.push(redactAndBoundText(text, 300));
  }

  private addTruncatedLimitation(text: string): void {
    this.truncated = true;
    this.addLimitation(text);
  }

  private failReference(failure: ReferenceReadFailure, fromSource: SourceInfo): void {
    const message = describeReferenceFailure(failure, fromSource);
    if (failure.truncated) this.truncated = true;
    this.addLimitation(message);
  }

  private reportNoLoader(): void {
    if (this.input.referenceLoader !== undefined) return;
    if (this.noLoaderReported) return;
    this.noLoaderReported = true;
    this.addLimitation(
      'Compose env_file/extends references could not be resolved because no target-root reference loader was provided; those references were skipped.',
    );
  }

  private sourceKey(source: SourceInfo, serviceName: string): string {
    return source.relativePath + '\u0000' + serviceName;
  }

  private findServiceEntries(source: SourceInfo, name: string): MapEntry | undefined {
    return source.serviceEntries.find((entry) => entry.key === name);
  }

  private getRawModel(source: SourceInfo, serviceName: string): ServiceModel | null {
    const key = this.sourceKey(source, serviceName);
    if (this.rawModelCache.has(key)) return this.rawModelCache.get(key) ?? null;
    const entry = this.findServiceEntries(source, serviceName);
    if (entry === undefined) {
      this.rawModelCache.set(key, null);
      return null;
    }
    const servicePosition =
      entry.keyNode !== undefined
        ? positionOf(entry.keyNode, source.ctx, { line: 1, column: 1 })
        : { line: 1, column: 1 };
    try {
      const rawMap = convertServiceMap(source, entry, servicePosition);
      if (rawMap === null) {
        this.rawModelCache.set(key, null);
        return null;
      }
      const keyOrigin: NodeOrigin = {
        source,
        node: entry.keyNode,
        position: servicePosition,
      };
      const model = extractServiceModel(rawMap, serviceName, keyOrigin);
      this.rawModelCache.set(key, model);
      return model;
    } catch (error) {
      if (error instanceof YamlBudgetError) {
        if (source === this.mainSource) throw error;
        if (!this.badSources.has(source.relativePath)) {
          this.badSources.add(source.relativePath);
          this.parseErrors += 1;
          this.addLimitation(
            'YAML alias expansion limit exceeded in ' +
              source.fileLabel +
              '; the document was not analyzed.',
          );
        }
        this.rawModelCache.set(key, null);
        return null;
      }
      throw error;
    }
  }

  private loadReferencedSource(relativePath: string, content: string): SourceInfo | null {
    const normalized = relativePath.replace(/\\/g, '/');
    if (this.sourceCache.has(normalized)) return this.sourceCache.get(normalized) ?? null;
    const fileLabel = redactLabel(normalized);
    const lineCounter = new LineCounter();
    let docs: YamlDocument[];
    try {
      docs = parseYamlDocuments(content, lineCounter);
    } catch (error) {
      this.parseErrors += 1;
      this.addLimitation(
        'Failed to parse YAML in ' +
          fileLabel +
          ': ' +
          redactAndBoundText(errorMessage(error), 200),
      );
      this.sourceCache.set(normalized, null);
      return null;
    }
    const yamlError = firstYamlError(docs);
    if (yamlError !== null) {
      const safe = redactAndBoundText(yamlError.replace(/\s+/g, ' ').trim() || 'Invalid YAML', 200);
      this.parseErrors += 1;
      this.addLimitation('Failed to parse YAML in ' + fileLabel + ': ' + safe);
      this.sourceCache.set(normalized, null);
      return null;
    }
    const document = docs.find((entry) => isMeaningfulDocument(entry));
    if (document === undefined) {
      this.parseErrors += 1;
      this.addLimitation('Failed to parse YAML in ' + fileLabel + ': no YAML document found');
      this.sourceCache.set(normalized, null);
      return null;
    }
    const ctx: AstContext = {
      doc: document,
      lineCounter,
      aliasResolutions: 0,
      nodeVisits: 0,
      aliasCache: new Map(),
    };
    try {
      const rootMap = mapNode(document.contents, ctx);
      let servicesMap: ParsedMap | null = null;
      let serviceEntries: MapEntry[] = [];
      if (rootMap !== null) {
        const rootEntries = mapEntries(rootMap, ctx);
        const servicesEntry = findEntry(rootEntries, 'services');
        servicesMap = servicesEntry === undefined ? null : mapNode(servicesEntry.value, ctx);
        if (servicesMap !== null) serviceEntries = mapEntries(servicesMap, ctx);
      }
      const source: SourceInfo = {
        relativePath: normalized,
        fileLabel,
        content,
        lineCounter,
        doc: document,
        ctx,
        serviceEntries,
        servicesMap,
      };
      this.sourceCache.set(normalized, source);
      return source;
    } catch (error) {
      if (error instanceof YamlBudgetError) {
        this.parseErrors += 1;
        this.addLimitation(
          'YAML alias expansion limit exceeded in ' +
            fileLabel +
            '; the document was not analyzed.',
        );
      } else {
        this.parseErrors += 1;
        this.addLimitation(
          'Failed to analyze YAML in ' +
            fileLabel +
            ': ' +
            redactAndBoundText(errorMessage(error), 200),
        );
      }
      this.sourceCache.set(normalized, null);
      return null;
    }
  }

  private resolveService(
    source: SourceInfo,
    serviceName: string,
    stack: readonly string[],
    depth: number,
  ): ServiceModel | null {
    const key = this.sourceKey(source, serviceName);
    if (stack.includes(key)) {
      this.addLimitation(
        'Compose service extends cycle detected at "' +
          redactAndBoundText(serviceName, 120) +
          '" in ' +
          source.fileLabel +
          '; inheritance was not resolved.',
      );
      return null;
    }
    if (depth > MAX_COMPOSE_EXTENDS_DEPTH) {
      this.addTruncatedLimitation(
        'Compose extends depth limit (' +
          String(MAX_COMPOSE_EXTENDS_DEPTH) +
          ') exceeded at "' +
          redactAndBoundText(serviceName, 120) +
          '" in ' +
          source.fileLabel +
          '; deeper inheritance was skipped.',
      );
      return null;
    }
    const rawModel = this.getRawModel(source, serviceName);
    if (rawModel === null) return null;
    const nextStack = [...stack, key];
    const extendsEntry = rawModel.fields.get('extends');
    let effective = rawModel;
    if (extendsEntry !== undefined) {
      const spec = readExtendsSpec(extendsEntry);
      if (spec === null) {
        this.addLimitation(
          'Invalid extends entry in service "' +
            redactAndBoundText(serviceName, 120) +
            '" in ' +
            source.fileLabel +
            '; inheritance was skipped.',
        );
      } else {
        let baseSource: SourceInfo | null = source;
        const baseServiceName = spec.service;
        if (spec.file !== null) {
          const loader = this.input.referenceLoader;
          if (loader === undefined) {
            this.reportNoLoader();
            baseSource = null;
          } else {
            const result = loader.read(source.relativePath, spec.file);
            if (!result.ok) {
              this.failReference(result, source);
              baseSource = null;
            } else {
              baseSource = this.loadReferencedSource(result.relativePath, result.content);
            }
          }
        }
        if (baseSource !== null) {
          const baseEntry = this.findServiceEntries(baseSource, baseServiceName);
          if (baseEntry === undefined) {
            this.addLimitation(
              'Extended service "' +
                redactAndBoundText(baseServiceName, 120) +
                '" was not found in ' +
                baseSource.fileLabel +
                '; inheritance was skipped.',
            );
          } else {
            const baseModel = this.resolveService(
              baseSource,
              baseServiceName,
              nextStack,
              depth + 1,
            );
            if (baseModel !== null) {
              effective = mergeServiceModels(baseModel, rawModel);
            }
          }
        }
      }
    }
    return effective;
  }

  analyzeMainServices(): void {
    for (const serviceEntry of this.mainSource.serviceEntries) {
      if (serviceEntry.key.trim().length === 0) continue;
      const model = this.resolveService(this.mainSource, serviceEntry.key, [], 0);
      if (model === null) continue;
      this.analyzeServiceModel(model);
    }
  }

  private emit(params: {
    origin: NodeOrigin;
    service: string;
    check: ServerComposeCheck;
    value: string | null;
    title: string;
    summary: string;
    note: string;
    keyName?: string;
    maskedValue?: string;
    snippet?: string;
  }): void {
    const findingParams: ComposeFindingParams = {
      source: params.origin.source,
      position: params.origin.position,
      service: params.service,
      check: params.check,
      value: params.value,
      title: params.title,
      summary: params.summary,
      note: params.note,
    };
    if (params.keyName !== undefined) findingParams.keyName = params.keyName;
    if (params.maskedValue !== undefined) findingParams.maskedValue = params.maskedValue;
    if (params.snippet !== undefined) findingParams.snippet = params.snippet;
    this.findings.push(makeComposeFinding(findingParams));
  }

  private analyzeEnvFileFinding(spec: EnvFileSpec, serviceName: string, seen: Set<string>): void {
    const loader = this.input.referenceLoader;
    if (loader === undefined) {
      this.reportNoLoader();
      return;
    }
    const result = loader.read(spec.origin.source.relativePath, spec.path);
    if (!result.ok) {
      // Compose `required: false` treats a missing optional env_file as absent
      // without failing; skip it silently. Unsafe/out-of-root/invalid
      // references still produce limitations regardless of `required`.
      if (!spec.required && result.reason === 'missing') return;
      this.failReference(result, spec.origin.source);
      return;
    }
    let parsed = this.envFileCache.get(result.relativePath);
    if (parsed === undefined) {
      parsed = parseEnvFile(result.content);
      this.envFileCache.set(result.relativePath, parsed);
      if (
        parsed.limitations.length > 0 &&
        !this.recordedEnvParseLimitations.has(result.relativePath)
      ) {
        this.recordedEnvParseLimitations.add(result.relativePath);
        for (const limitation of parsed.limitations) {
          this.addLimitation(
            'In .env file ' + redactLabel(result.relativePath) + ': ' + limitation,
          );
        }
      }
    }
    const envSource: SourceInfo = {
      relativePath: result.relativePath,
      fileLabel: redactLabel(result.relativePath),
      content: result.content,
      lineCounter: this.mainSource.lineCounter,
      doc: this.mainSource.doc,
      ctx: this.mainSource.ctx,
      serviceEntries: [],
      servicesMap: null,
    };
    for (const variable of parsed.variables) {
      if (!isSensitiveKey(variable.key)) continue;
      if (variable.rawValue.trim().length === 0) continue;
      if (isPlaceholderValue(variable.rawValue)) continue;
      const dedupeKey = result.relativePath + '\u0000' + variable.key;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      const maskedValue = maskSecret(variable.rawValue);
      const keyName = redactAndBoundText(variable.key, 200);
      const lineText = lineTextAt(result.content, variable.line);
      const snippet =
        variable.rawValue.length > 0 && lineText.includes(variable.rawValue)
          ? lineText.split(variable.rawValue).join(maskedValue)
          : variable.key + '=' + maskedValue;
      const origin: NodeOrigin = {
        source: envSource,
        node: null,
        position: { line: variable.line, column: variable.column },
      };
      this.emit({
        origin,
        service: serviceName,
        check: 'plaintext-secret',
        value: null,
        title: 'Docker Compose service "' + serviceName + '" stores a plaintext secret in env_file',
        summary:
          'Resolved env_file ' +
          envSource.fileLabel +
          ' contains a literal sensitive value (masked).',
        note: 'Compose env_file plaintext secret check',
        keyName,
        maskedValue,
        snippet,
      });
    }
  }

  private analyzeServiceModel(model: ServiceModel): void {
    const serviceName = redactAndBoundText(model.serviceName, 200);
    const serviceOrigin = model.serviceKeyOrigin;
    const fields = model.fields;

    // 1. privileged
    const privilegedEntry = fields.get('privileged');
    if (privilegedEntry !== undefined && normRawScalar(privilegedEntry.value) === true) {
      this.emit({
        origin: privilegedEntry.keyOrigin,
        service: serviceName,
        check: 'privileged',
        value: 'true',
        title: 'Docker Compose service "' + serviceName + '" runs privileged',
        summary: 'Service sets privileged: true, granting the container elevated host access.',
        note: 'Compose privileged mode check',
      });
    }

    // 2. root-user
    const userEntry = fields.get('user');
    if (userEntry !== undefined) {
      const rawUser = normScalarText(userEntry.value);
      if (rawUser !== null) {
        const trimmed = rawUser.trim();
        const lower = trimmed.toLowerCase();
        if (
          lower === 'root' ||
          lower === '0' ||
          lower.startsWith('root:') ||
          lower.startsWith('0:')
        ) {
          this.emit({
            origin: userEntry.keyOrigin,
            service: serviceName,
            check: 'root-user',
            value: redactAndBoundText(trimmed, 200),
            title: 'Docker Compose service "' + serviceName + '" runs as root',
            summary: 'Service user resolves to root (uid 0).',
            note: 'Compose root user check',
          });
        }
      }
    }

    // 3. docker-sock
    const volumesEntry = fields.get('volumes');
    if (volumesEntry !== undefined && volumesEntry.value.kind === 'seq') {
      for (const item of volumesEntry.value.items) {
        const value = item.value;
        if (value.kind === 'scalar') {
          const text = normStringScalar(value);
          if (text === null) continue;
          if (!text.includes('docker.sock')) continue;
          const hostPath = (text.split(':')[0] ?? text).trim();
          if (hostPath.length === 0) continue;
          const origin = item.origin;
          this.emit({
            origin,
            service: serviceName,
            check: 'docker-sock',
            value: redactAndBoundText(hostPath, 200),
            title: 'Docker Compose service "' + serviceName + '" mounts the Docker socket',
            summary: 'Service volume mounts docker.sock, exposing the container runtime daemon.',
            note: 'Compose Docker socket mount check',
          });
        } else if (value.kind === 'map') {
          let matchedPath: string | null = null;
          for (const field of ['source', 'src', 'target']) {
            const fieldEntry = findNormEntry(value.entries, field);
            if (fieldEntry === undefined) continue;
            const fieldValue = normStringScalar(fieldEntry.value);
            if (fieldValue !== null && fieldValue.includes('docker.sock')) {
              matchedPath = fieldValue;
              break;
            }
          }
          if (matchedPath === null) continue;
          const trimmed = matchedPath.trim();
          if (trimmed.length === 0) continue;
          this.emit({
            origin: item.origin,
            service: serviceName,
            check: 'docker-sock',
            value: redactAndBoundText(trimmed, 200),
            title: 'Docker Compose service "' + serviceName + '" mounts the Docker socket',
            summary: 'Service volume mounts docker.sock, exposing the container runtime daemon.',
            note: 'Compose Docker socket mount check',
          });
        }
      }
    }

    // 4. dangerous-capability
    const capAddEntry = fields.get('cap_add');
    if (capAddEntry !== undefined && capAddEntry.value.kind === 'seq') {
      const matched = new Set<string>();
      let firstMatchedOrigin: NodeOrigin | null = null;
      for (const item of capAddEntry.value.items) {
        if (item.value.kind !== 'scalar') continue;
        const text = normStringScalar(item.value);
        if (text === null) continue;
        const normalized = text.trim().toUpperCase();
        if (!DANGEROUS_CAPABILITIES.has(normalized)) continue;
        if (firstMatchedOrigin === null) firstMatchedOrigin = item.origin;
        matched.add(normalized);
      }
      if (matched.size > 0) {
        const position = firstMatchedOrigin ?? capAddEntry.keyOrigin;
        const sorted = [...matched].sort(compareStrings);
        this.emit({
          origin: position,
          service: serviceName,
          check: 'dangerous-capability',
          value: redactAndBoundText(sorted.join(', '), 200),
          title: 'Docker Compose service "' + serviceName + '" adds dangerous Linux capabilities',
          summary: 'Service adds one or more powerful capabilities via cap_add.',
          note: 'Compose dangerous capability check',
        });
      }
    }

    // 5. host-network
    const networkEntry = fields.get('network_mode');
    if (networkEntry !== undefined) {
      const text = normStringScalar(networkEntry.value);
      if (text !== null && text.trim().toLowerCase() === 'host') {
        this.emit({
          origin: networkEntry.keyOrigin,
          service: serviceName,
          check: 'host-network',
          value: 'host',
          title: 'Docker Compose service "' + serviceName + '" uses host networking',
          summary: 'Service shares the host network namespace via network_mode: host.',
          note: 'Compose host network mode check',
        });
      }
    }

    // 6. plaintext-secret (inline environment, then resolved env_file entries)
    for (const envEntry of model.envEntries) {
      if (!isSensitiveKey(envEntry.key)) continue;
      if (envEntry.rawValue === null || envEntry.rawValue.trim().length === 0) continue;
      if (isPlaceholderValue(envEntry.rawValue)) continue;
      const maskedValue = maskSecret(envEntry.rawValue);
      const keyName = redactAndBoundText(envEntry.key, 200);
      const position = envEntry.keyOrigin.position;
      const snippet = safeSecretSnippet(
        envEntry.keyOrigin.source.content,
        position.line,
        envEntry.valueNode,
        envEntry.rawValue,
        maskedValue,
      );
      this.emit({
        origin: envEntry.keyOrigin,
        service: serviceName,
        check: 'plaintext-secret',
        value: null,
        title:
          'Docker Compose service "' + serviceName + '" stores a plaintext secret in environment',
        summary: 'Service environment contains a literal sensitive value (masked).',
        note: 'Compose plaintext secret check',
        keyName,
        maskedValue,
        snippet,
      });
    }
    const envFileEntry = fields.get('env_file');
    if (envFileEntry !== undefined) {
      const parsed = parseEnvFileEntry(envFileEntry, model.serviceName);
      for (const limitation of parsed.limitations) this.addLimitation(limitation);
      const seen = new Set<string>();
      for (const spec of parsed.specs) {
        this.analyzeEnvFileFinding(spec, serviceName, seen);
      }
    }

    // 7. latest-image
    const imageEntry = fields.get('image');
    if (imageEntry !== undefined) {
      const imageText = normStringScalar(imageEntry.value);
      if (imageText !== null) {
        const image = imageText.trim();
        if (image.length > 0 && !image.includes('@')) {
          const lastSlash = image.lastIndexOf('/');
          const lastSegment = lastSlash >= 0 ? image.slice(lastSlash + 1) : image;
          const lastColon = lastSegment.lastIndexOf(':');
          const tag = lastColon >= 0 ? lastSegment.slice(lastColon + 1).trim() : null;
          const skipVariable = tag !== null && tag.includes('$');
          const untaggedOrLatest =
            tag === null || tag.length === 0 || tag.toLowerCase() === 'latest';
          if (!skipVariable && untaggedOrLatest) {
            this.emit({
              origin: imageEntry.keyOrigin,
              service: serviceName,
              check: 'latest-image',
              value: redactAndBoundText(image, 200),
              title:
                'Docker Compose service "' + serviceName + '" uses an unpinned or latest image tag',
              summary: 'Service image has no explicit version tag or uses the mutable latest tag.',
              note: 'Compose image tag pinning check',
            });
          }
        }
      }
    }

    // 8. missing-healthcheck
    const healthcheckEntry = fields.get('healthcheck');
    if (healthcheckEntry === undefined) {
      this.emit({
        origin: serviceOrigin,
        service: serviceName,
        check: 'missing-healthcheck',
        value: 'missing',
        title: 'Docker Compose service "' + serviceName + '" has no healthcheck',
        summary: 'Service does not define a healthcheck configuration.',
        note: 'Compose healthcheck presence check',
      });
    } else if (healthcheckEntry.value.kind === 'map') {
      const disableEntry = findNormEntry(healthcheckEntry.value.entries, 'disable');
      if (disableEntry !== undefined && normRawScalar(disableEntry.value) === true) {
        this.emit({
          origin: disableEntry.keyOrigin,
          service: serviceName,
          check: 'missing-healthcheck',
          value: 'disabled',
          title: 'Docker Compose service "' + serviceName + '" disables its healthcheck',
          summary: 'Service sets healthcheck.disable: true.',
          note: 'Compose healthcheck disable check',
        });
      }
    }
  }

  result(): ServerConfigFileAnalysis {
    const seen = new Set<string>();
    const limitations: string[] = [];
    for (const limitation of this.limitations) {
      if (seen.has(limitation)) continue;
      seen.add(limitation);
      limitations.push(limitation);
    }
    const analysis: ServerConfigFileAnalysis = {
      findings: this.findings,
      limitations,
      parseErrors: this.parseErrors,
    };
    if (this.truncated) analysis.truncated = true;
    return analysis;
  }
}

export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  const label = redactLabel(input.relativePath);
  const lineCounter = new LineCounter();
  let docList: YamlDocument[];
  try {
    docList = parseYamlDocuments(input.content, lineCounter);
  } catch (error) {
    return parseFailure(label, errorMessage(error));
  }
  const yamlError = firstYamlError(docList);
  if (yamlError !== null) return parseFailure(label, yamlError);
  const document = docList.find((entry) => isMeaningfulDocument(entry));
  if (document === undefined) return parseFailure(label, 'no YAML document found');

  const ctx: AstContext = {
    doc: document,
    lineCounter,
    aliasResolutions: 0,
    nodeVisits: 0,
    aliasCache: new Map(),
  };

  try {
    const rootMap = mapNode(document.contents, ctx);
    if (rootMap === null) {
      return {
        findings: [],
        limitations: ['No services mapping found in ' + label + '.'],
        parseErrors: 0,
      };
    }
    const rootEntries = mapEntries(rootMap, ctx);
    const servicesEntry = findEntry(rootEntries, 'services');
    const servicesMap = servicesEntry === undefined ? null : mapNode(servicesEntry.value, ctx);
    if (servicesMap === null) {
      return {
        findings: [],
        limitations: ['No services mapping found in ' + label + '.'],
        parseErrors: 0,
      };
    }
    const serviceEntries = mapEntries(servicesMap, ctx);
    if (serviceEntries.length === 0) {
      return {
        findings: [],
        limitations: ['No services mapping found in ' + label + '.'],
        parseErrors: 0,
      };
    }
    const relativePath = input.relativePath.replace(/\\/g, '/');
    const source: SourceInfo = {
      relativePath,
      fileLabel: label,
      content: input.content,
      lineCounter,
      doc: document,
      ctx,
      serviceEntries,
      servicesMap,
    };
    const session = new ComposeSession(input, source);
    session.analyzeMainServices();
    return session.result();
  } catch (error) {
    if (error instanceof YamlBudgetError) {
      return {
        findings: [],
        limitations: [
          'YAML alias expansion limit exceeded in ' + label + '; the document was not analyzed.',
        ],
        parseErrors: 1,
      };
    }
    return {
      findings: [],
      limitations: [
        'Failed to analyze YAML in ' + label + ': ' + redactAndBoundText(errorMessage(error), 200),
      ],
      parseErrors: 1,
    };
  }
}
