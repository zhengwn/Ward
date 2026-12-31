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
import type {
  FormatAnalysisInput,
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

function seqNode(node: unknown, ctx: AstContext): ParsedSeq | null {
  const resolved = derefNode(node, ctx);
  if (resolved === null || !isSeq(resolved)) return null;
  return resolved as ParsedSeq;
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

function scalarLiteral(node: ParsedNode | null): string | null {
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

interface SeqItem {
  raw: ParsedNode;
  value: ParsedNode | null;
}

function seqItems(seq: ParsedSeq, ctx: AstContext): SeqItem[] {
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
    if (bounds !== null && range[0] >= bounds.start && range[1] <= bounds.end) {
      return (
        content.slice(bounds.start, range[0]) + maskedValue + content.slice(range[1], bounds.end)
      );
    }
  }
  return lineText;
}

interface ComposeFindingParams {
  file: string;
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

function makeComposeFinding(
  input: FormatAnalysisInput,
  params: ComposeFindingParams,
): ServerConfigFinding {
  const data: JsonObject = {
    file: params.file,
    line: params.position.line,
    column: params.position.column,
    service: params.service,
    check: params.check,
    value: params.value,
  };
  if (params.keyName !== undefined) data['keyName'] = params.keyName;
  if (params.maskedValue !== undefined) data['maskedValue'] = params.maskedValue;
  const evidence = makeLocationEvidence(
    input.relativePath,
    input.content,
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

function analyzeService(
  input: FormatAnalysisInput,
  ctx: AstContext,
  file: string,
  rawServiceName: string,
  serviceEntry: MapEntry,
  findings: ServerConfigFinding[],
): void {
  const serviceMap = mapNode(serviceEntry.value, ctx);
  if (serviceMap === null) return;
  const serviceName = redactAndBoundText(rawServiceName, 200);
  const servicePosition = positionOf(serviceEntry.keyNode, ctx, { line: 1, column: 1 });
  const entries = mapEntries(serviceMap, ctx);

  const emit = (
    position: Position,
    check: ServerComposeCheck,
    value: string | null,
    title: string,
    summary: string,
    note: string,
    extras: { keyName?: string; maskedValue?: string; snippet?: string } = {},
  ): void => {
    const params: ComposeFindingParams = {
      file,
      position,
      service: serviceName,
      check,
      value,
      title,
      summary,
      note,
    };
    if (extras.keyName !== undefined) params.keyName = extras.keyName;
    if (extras.maskedValue !== undefined) params.maskedValue = extras.maskedValue;
    if (extras.snippet !== undefined) params.snippet = extras.snippet;
    findings.push(makeComposeFinding(input, params));
  };

  // 1. privileged
  const privilegedEntry = findEntry(entries, 'privileged');
  if (privilegedEntry) {
    const scalar = scalarNode(privilegedEntry.value);
    if (scalar !== null && scalar.value === true) {
      emit(
        positionOf(privilegedEntry.keyNode, ctx, servicePosition),
        'privileged',
        'true',
        'Docker Compose service "' + serviceName + '" runs privileged',
        'Service sets privileged: true, granting the container elevated host access.',
        'Compose privileged mode check',
      );
    }
  }

  // 2. root-user
  const userEntry = findEntry(entries, 'user');
  if (userEntry) {
    const rawUser = scalarLiteral(userEntry.value);
    if (rawUser !== null) {
      const trimmed = rawUser.trim();
      const lower = trimmed.toLowerCase();
      if (
        lower === 'root' ||
        lower === '0' ||
        lower.startsWith('root:') ||
        lower.startsWith('0:')
      ) {
        emit(
          positionOf(userEntry.keyNode, ctx, servicePosition),
          'root-user',
          redactAndBoundText(trimmed, 200),
          'Docker Compose service "' + serviceName + '" runs as root',
          'Service user resolves to root (uid 0).',
          'Compose root user check',
        );
      }
    }
  }

  // 3. docker-sock
  const volumesEntry = findEntry(entries, 'volumes');
  if (volumesEntry) {
    const volumesSeq = seqNode(volumesEntry.value, ctx);
    if (volumesSeq !== null) {
      for (const item of seqItems(volumesSeq, ctx)) {
        const itemPosition = positionOf(item.raw, ctx, servicePosition);
        const value = item.value;
        if (value === null) continue;
        if (isScalar(value)) {
          const scalar = value as ParsedScalar;
          if (typeof scalar.value !== 'string') continue;
          const text = scalar.value;
          if (!text.includes('docker.sock')) continue;
          const hostPath = (text.split(':')[0] ?? text).trim();
          if (hostPath.length === 0) continue;
          emit(
            itemPosition,
            'docker-sock',
            redactAndBoundText(hostPath, 200),
            'Docker Compose service "' + serviceName + '" mounts the Docker socket',
            'Service volume mounts docker.sock, exposing the container runtime daemon.',
            'Compose Docker socket mount check',
          );
        } else if (isMap(value)) {
          const volumeEntries = mapEntries(value as ParsedMap, ctx);
          let matchedPath: string | null = null;
          for (const field of ['source', 'src', 'target']) {
            const fieldEntry = findEntry(volumeEntries, field);
            if (!fieldEntry) continue;
            const fieldValue = scalarNode(fieldEntry.value);
            if (
              fieldValue !== null &&
              typeof fieldValue.value === 'string' &&
              fieldValue.value.includes('docker.sock')
            ) {
              matchedPath = fieldValue.value;
              break;
            }
          }
          if (matchedPath === null) continue;
          const trimmed = matchedPath.trim();
          if (trimmed.length === 0) continue;
          emit(
            itemPosition,
            'docker-sock',
            redactAndBoundText(trimmed, 200),
            'Docker Compose service "' + serviceName + '" mounts the Docker socket',
            'Service volume mounts docker.sock, exposing the container runtime daemon.',
            'Compose Docker socket mount check',
          );
        }
      }
    }
  }

  // 4. dangerous-capability
  const capAddEntry = findEntry(entries, 'cap_add');
  if (capAddEntry) {
    const capSeq = seqNode(capAddEntry.value, ctx);
    const matched = new Set<string>();
    let firstMatchedPosition: Position | null = null;
    if (capSeq !== null) {
      for (const item of seqItems(capSeq, ctx)) {
        const scalar = scalarNode(item.value);
        if (scalar === null || typeof scalar.value !== 'string') continue;
        const normalized = scalar.value.trim().toUpperCase();
        if (!DANGEROUS_CAPABILITIES.has(normalized)) continue;
        if (firstMatchedPosition === null) {
          firstMatchedPosition = positionOf(
            item.raw,
            ctx,
            positionOf(capAddEntry.keyNode, ctx, servicePosition),
          );
        }
        matched.add(normalized);
      }
    }
    if (matched.size > 0) {
      const position =
        firstMatchedPosition ?? positionOf(capAddEntry.keyNode, ctx, servicePosition);
      const sorted = [...matched].sort(compareStrings);
      emit(
        position,
        'dangerous-capability',
        redactAndBoundText(sorted.join(', '), 200),
        'Docker Compose service "' + serviceName + '" adds dangerous Linux capabilities',
        'Service adds one or more powerful capabilities via cap_add.',
        'Compose dangerous capability check',
      );
    }
  }

  // 5. host-network
  const networkEntry = findEntry(entries, 'network_mode');
  if (networkEntry) {
    const scalar = scalarNode(networkEntry.value);
    if (
      scalar !== null &&
      typeof scalar.value === 'string' &&
      scalar.value.trim().toLowerCase() === 'host'
    ) {
      emit(
        positionOf(networkEntry.keyNode, ctx, servicePosition),
        'host-network',
        'host',
        'Docker Compose service "' + serviceName + '" uses host networking',
        'Service shares the host network namespace via network_mode: host.',
        'Compose host network mode check',
      );
    }
  }

  // 6. plaintext-secret
  const environmentEntry = findEntry(entries, 'environment');
  if (environmentEntry && environmentEntry.value !== null) {
    if (isMap(environmentEntry.value)) {
      const envEntries = mapEntries(environmentEntry.value as ParsedMap, ctx);
      for (const envEntry of envEntries) {
        const key = envEntry.key;
        if (!isSensitiveKey(key)) continue;
        const rawValue = scalarLiteral(envEntry.value);
        if (rawValue === null || rawValue.trim().length === 0) continue;
        if (isPlaceholderValue(rawValue)) continue;
        const maskedValue = maskSecret(rawValue);
        const keyName = redactAndBoundText(key, 200);
        const position = positionOf(envEntry.keyNode, ctx, servicePosition);
        const snippet = safeSecretSnippet(
          input.content,
          position.line,
          envEntry.value,
          rawValue,
          maskedValue,
        );
        emit(
          position,
          'plaintext-secret',
          null,
          'Docker Compose service "' + serviceName + '" stores a plaintext secret in environment',
          'Service environment contains a literal sensitive value (masked).',
          'Compose plaintext secret check',
          { keyName, maskedValue, snippet },
        );
      }
    } else if (isSeq(environmentEntry.value)) {
      const envItems = seqItems(environmentEntry.value as ParsedSeq, ctx);
      for (const envItem of envItems) {
        const scalar = scalarNode(envItem.value);
        if (scalar === null || typeof scalar.value !== 'string') continue;
        const text = scalar.value;
        const separator = text.indexOf('=');
        if (separator <= 0) continue;
        const key = text.slice(0, separator).trim();
        const rawValue = text.slice(separator + 1);
        if (key.length === 0 || rawValue.trim().length === 0) continue;
        if (!isSensitiveKey(key)) continue;
        if (isPlaceholderValue(rawValue)) continue;
        const maskedValue = maskSecret(rawValue);
        const keyName = redactAndBoundText(key, 200);
        const position = positionOf(envItem.raw, ctx, servicePosition);
        const snippet = safeSecretSnippet(
          input.content,
          position.line,
          envItem.value,
          rawValue,
          maskedValue,
        );
        emit(
          position,
          'plaintext-secret',
          null,
          'Docker Compose service "' + serviceName + '" stores a plaintext secret in environment',
          'Service environment contains a literal sensitive value (masked).',
          'Compose plaintext secret check',
          { keyName, maskedValue, snippet },
        );
      }
    }
  }

  // 7. latest-image
  const imageEntry = findEntry(entries, 'image');
  if (imageEntry) {
    const scalar = scalarNode(imageEntry.value);
    if (scalar !== null && typeof scalar.value === 'string') {
      const image = scalar.value.trim();
      if (image.length > 0 && !image.includes('@')) {
        const lastSlash = image.lastIndexOf('/');
        const lastSegment = lastSlash >= 0 ? image.slice(lastSlash + 1) : image;
        const lastColon = lastSegment.lastIndexOf(':');
        const tag = lastColon >= 0 ? lastSegment.slice(lastColon + 1).trim() : null;
        const skipVariable = tag !== null && tag.includes('$');
        const untaggedOrLatest = tag === null || tag.length === 0 || tag.toLowerCase() === 'latest';
        if (!skipVariable && untaggedOrLatest) {
          emit(
            positionOf(imageEntry.keyNode, ctx, servicePosition),
            'latest-image',
            redactAndBoundText(image, 200),
            'Docker Compose service "' + serviceName + '" uses an unpinned or latest image tag',
            'Service image has no explicit version tag or uses the mutable latest tag.',
            'Compose image tag pinning check',
          );
        }
      }
    }
  }

  // 8. missing-healthcheck
  const healthcheckEntry = findEntry(entries, 'healthcheck');
  if (!healthcheckEntry) {
    emit(
      servicePosition,
      'missing-healthcheck',
      'missing',
      'Docker Compose service "' + serviceName + '" has no healthcheck',
      'Service does not define a healthcheck configuration.',
      'Compose healthcheck presence check',
    );
  } else {
    const healthcheckMap = mapNode(healthcheckEntry.value, ctx);
    if (healthcheckMap !== null) {
      const healthcheckEntries = mapEntries(healthcheckMap, ctx);
      const disableEntry = findEntry(healthcheckEntries, 'disable');
      if (disableEntry) {
        const scalar = scalarNode(disableEntry.value);
        if (scalar !== null && scalar.value === true) {
          emit(
            positionOf(
              disableEntry.keyNode,
              ctx,
              positionOf(healthcheckEntry.keyNode, ctx, servicePosition),
            ),
            'missing-healthcheck',
            'disabled',
            'Docker Compose service "' + serviceName + '" disables its healthcheck',
            'Service sets healthcheck.disable: true.',
            'Compose healthcheck disable check',
          );
        }
      }
    }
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
    const file = redactLabel(input.relativePath);
    const findings: ServerConfigFinding[] = [];
    for (const serviceEntry of serviceEntries) {
      if (serviceEntry.key.trim().length === 0) continue;
      analyzeService(input, ctx, file, serviceEntry.key, serviceEntry, findings);
    }
    return { findings, limitations: [], parseErrors: 0 };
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
