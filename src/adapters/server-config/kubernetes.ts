import { LineCounter, isAlias, isMap, isPair, isScalar, isSeq, parseAllDocuments } from 'yaml';
import type { Alias, Document, Pair, ParsedNode, Scalar, YAMLMap, YAMLSeq } from 'yaml';
import { maskSecret } from '../shared/secrets.js';
import { lineTextAt } from '../shared/text.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type { ServerKubernetesCheck } from '../../rules/facts.js';
import type { JsonObject } from '../../core/types.js';
import {
  compareStrings,
  isPlaceholderValue,
  isSensitiveKey,
  makeLocationEvidence,
  redactAndBoundText,
  redactLabel,
} from './common.js';
import { MAX_KUBERNETES_LIST_ITEMS, MAX_KUBERNETES_LIST_NESTING_DEPTH } from './references.js';
import type {
  FormatAnalysisInput,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigFormat,
} from './types.js';

export const format: ServerConfigFormat = 'kubernetes';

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

const POD_LIKE_SPEC_PATHS: Readonly<Record<string, readonly string[]>> = {
  Pod: ['spec'],
  Deployment: ['spec', 'template', 'spec'],
  StatefulSet: ['spec', 'template', 'spec'],
  DaemonSet: ['spec', 'template', 'spec'],
  ReplicaSet: ['spec', 'template', 'spec'],
  Job: ['spec', 'template', 'spec'],
  CronJob: ['spec', 'jobTemplate', 'spec', 'template', 'spec'],
};

const CONTAINER_ARRAY_KEYS: readonly string[] = [
  'containers',
  'initContainers',
  'ephemeralContainers',
];

const HOST_NAMESPACE_KEYS: readonly string[] = ['hostNetwork', 'hostPID', 'hostIPC'];

const RBAC_WILDCARD_FIELDS: readonly string[] = [
  'apiGroups',
  'resources',
  'verbs',
  'nonResourceURLs',
];

const ENCRYPTION_ANNOTATIONS: ReadonlySet<string> = new Set([
  'sealedsecrets.bitnami.com/managed',
  'sealedsecrets.bitnami.com/name',
  'external-secrets.io/managed',
  'vault.hashicorp.com/agent-inject',
  'encryption.ward/enabled',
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

function parseYamlDocuments(content: string, lineCounter: LineCounter): YamlDocument[] {
  const docs = parseAllDocuments<ParsedNode, true>(content, {
    prettyErrors: false,
    logLevel: 'silent',
    lineCounter,
  });
  return Array.from(docs as readonly YamlDocument[]);
}

function parseFailure(
  label: string,
  message: string,
  formatLabel: 'YAML' | 'JSON' = 'YAML',
): ServerConfigFileAnalysis {
  const collapsed = message.replace(/\s+/g, ' ').trim();
  const safeMessage = redactAndBoundText(
    collapsed.length > 0 ? collapsed : 'Invalid ' + formatLabel,
    200,
  );
  return {
    findings: [],
    limitations: ['Failed to parse ' + formatLabel + ' in ' + label + ': ' + safeMessage],
    parseErrors: 1,
  };
}

function isJsonPath(relativePath: string): boolean {
  return relativePath.replace(/\\/g, '/').toLowerCase().endsWith('.json');
}

function validateJsonText(content: string): string | null {
  const withoutBom = content.startsWith('\uFEFF') ? content.slice(1) : content;
  try {
    JSON.parse(withoutBom);
    return null;
  } catch (error) {
    return errorMessage(error);
  }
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

function booleanEntryValue(entry: MapEntry | undefined): boolean | undefined {
  if (entry === undefined) return undefined;
  const scalar = scalarNode(entry.value);
  if (scalar === null) return undefined;
  const value: unknown = scalar.value;
  return typeof value === 'boolean' ? value : undefined;
}

function isTrueEntry(entry: MapEntry | undefined): boolean {
  if (entry === undefined) return false;
  const scalar = scalarNode(entry.value);
  if (scalar === null) return false;
  return scalar.value === true;
}

function isZeroRunAsUser(value: unknown): boolean {
  return value === 0 || value === '0';
}

interface DocumentBase {
  file: string;
  documentIndex: number;
  kind: string;
  name: string | null;
}

interface KubernetesFindingParams {
  base: DocumentBase;
  position: Position;
  check: ServerKubernetesCheck;
  value: string | null;
  keyName?: string;
  maskedValue?: string;
  title: string;
  summary: string;
  note: string;
  snippet?: string;
}

function makeKubernetesFinding(
  input: FormatAnalysisInput,
  params: KubernetesFindingParams,
): ServerConfigFinding {
  const data: JsonObject = {
    file: params.base.file,
    line: params.position.line,
    column: params.position.column,
    documentIndex: params.base.documentIndex,
    kind: params.base.kind,
    name: params.base.name,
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
    factKind: FACT_KINDS.SERVER_CONFIG_KUBERNETES,
    title: params.title,
    summary: params.summary,
    data,
    evidence: [evidence],
    tags: ['config', 'kubernetes'],
  };
}

interface Emitter {
  (params: {
    position: Position;
    check: ServerKubernetesCheck;
    value: string | null;
    title: string;
    summary: string;
    note: string;
    keyName?: string;
    maskedValue?: string;
    snippet?: string;
  }): void;
}

function makeEmitter(
  input: FormatAnalysisInput,
  base: DocumentBase,
  findings: ServerConfigFinding[],
): Emitter {
  return (params) => {
    const findingParams: KubernetesFindingParams = {
      base,
      position: params.position,
      check: params.check,
      value: params.value,
      title: params.title,
      summary: params.summary,
      note: params.note,
    };
    if (params.keyName !== undefined) findingParams.keyName = params.keyName;
    if (params.maskedValue !== undefined) findingParams.maskedValue = params.maskedValue;
    if (params.snippet !== undefined) findingParams.snippet = params.snippet;
    findings.push(makeKubernetesFinding(input, findingParams));
  };
}

function resolvePodSpec(
  rootEntries: readonly MapEntry[],
  kind: string,
  ctx: AstContext,
): { entries: MapEntry[] } | null {
  const specPath = POD_LIKE_SPEC_PATHS[kind];
  if (specPath === undefined) return null;
  let entries: MapEntry[] = [...rootEntries];
  for (const segment of specPath) {
    const entry = findEntry(entries, segment);
    if (!entry) return null;
    const map = mapNode(entry.value, ctx);
    if (map === null) return null;
    entries = mapEntries(map, ctx);
  }
  return { entries };
}

function analyzePodSpec(
  input: FormatAnalysisInput,
  ctx: AstContext,
  base: DocumentBase,
  podSpecEntries: readonly MapEntry[],
  kindKeyNode: ParsedNode,
  emit: Emitter,
): void {
  const fallback = positionOf(kindKeyNode, ctx, { line: 1, column: 1 });

  // host-namespace
  for (const namespaceKey of HOST_NAMESPACE_KEYS) {
    const entry = findEntry(podSpecEntries, namespaceKey);
    if (entry === undefined) continue;
    if (!isTrueEntry(entry)) continue;
    emit({
      position: positionOf(entry.keyNode, ctx, fallback),
      check: 'host-namespace',
      value: namespaceKey,
      title: 'Kubernetes ' + base.kind + ' uses ' + namespaceKey + ' host namespace',
      summary: 'Pod spec sets ' + namespaceKey + ': true.',
      note: 'Kubernetes host namespace check',
    });
  }

  // hostpath-mount
  const volumesEntry = findEntry(podSpecEntries, 'volumes');
  if (volumesEntry) {
    const volumesSeq = seqNode(volumesEntry.value, ctx);
    if (volumesSeq !== null) {
      for (const item of seqItems(volumesSeq, ctx)) {
        const volumePosition = positionOf(item.raw, ctx, fallback);
        if (item.value === null || !isMap(item.value)) continue;
        const volumeEntries = mapEntries(item.value as ParsedMap, ctx);
        const hostPathEntry = findEntry(volumeEntries, 'hostPath');
        if (!hostPathEntry) continue;
        const hostPathMap = mapNode(hostPathEntry.value, ctx);
        if (hostPathMap === null) continue;
        const hostPathEntries = mapEntries(hostPathMap, ctx);
        const pathEntry = findEntry(hostPathEntries, 'path');
        if (!pathEntry) continue;
        const pathScalar = scalarNode(pathEntry.value);
        if (pathScalar === null || typeof pathScalar.value !== 'string') continue;
        const pathValue = pathScalar.value.trim();
        if (pathValue.length === 0) continue;
        emit({
          position: positionOf(pathEntry.keyNode, ctx, volumePosition),
          check: 'hostpath-mount',
          value: redactAndBoundText(pathValue, 200),
          title: 'Kubernetes ' + base.kind + ' mounts a hostPath volume',
          summary: 'Volume hostPath.path references a path on the host node.',
          note: 'Kubernetes hostPath volume check',
        });
      }
    }
  }

  const podSecurityContextEntry = findEntry(podSpecEntries, 'securityContext');
  const podSecurityContextMap =
    podSecurityContextEntry === undefined ? null : mapNode(podSecurityContextEntry.value, ctx);
  const podSecurityContextEntries =
    podSecurityContextMap === null ? [] : mapEntries(podSecurityContextMap, ctx);

  // Pod-level runAsUser: 0 (emitted once per pod spec at its own line)
  const podRunAsUserEntry = findEntry(podSecurityContextEntries, 'runAsUser');
  if (podRunAsUserEntry) {
    const scalar = scalarNode(podRunAsUserEntry.value);
    if (scalar !== null && isZeroRunAsUser(scalar.value)) {
      emit({
        position: positionOf(podRunAsUserEntry.keyNode, ctx, fallback),
        check: 'run-as-root',
        value: '0',
        title: 'Kubernetes ' + base.kind + ' runs as root',
        summary: 'Pod securityContext sets runAsUser: 0.',
        note: 'Kubernetes runAsUser root check',
      });
    }
  }

  const podRunAsNonRoot = booleanEntryValue(findEntry(podSecurityContextEntries, 'runAsNonRoot'));

  // containers, initContainers, ephemeralContainers
  for (const arrayKey of CONTAINER_ARRAY_KEYS) {
    const arrayEntry = findEntry(podSpecEntries, arrayKey);
    if (!arrayEntry) continue;
    const containerSeq = seqNode(arrayEntry.value, ctx);
    if (containerSeq === null) continue;
    const items = seqItems(containerSeq, ctx);
    for (let index = 0; index < items.length; index += 1) {
      const item = items[index];
      if (item === undefined) continue;
      const containerPosition = positionOf(item.raw, ctx, fallback);
      if (item.value === null || !isMap(item.value)) continue;
      const containerEntries = mapEntries(item.value as ParsedMap, ctx);
      const nameEntry = findEntry(containerEntries, 'name');
      const nameScalar = nameEntry ? scalarNode(nameEntry.value) : null;
      const containerName =
        nameScalar !== null &&
        typeof nameScalar.value === 'string' &&
        nameScalar.value.trim().length > 0
          ? redactAndBoundText(nameScalar.value.trim(), 200)
          : null;
      const containerLabel =
        containerName !== null ? 'container ' + containerName : 'container #' + String(index + 1);
      const containerNamePosition = nameEntry
        ? positionOf(nameEntry.keyNode, ctx, containerPosition)
        : containerPosition;

      const securityContextEntry = findEntry(containerEntries, 'securityContext');
      const securityContextMap =
        securityContextEntry === undefined ? null : mapNode(securityContextEntry.value, ctx);
      const securityContextEntries =
        securityContextMap === null ? [] : mapEntries(securityContextMap, ctx);

      // privileged
      const privilegedEntry = findEntry(securityContextEntries, 'privileged');
      if (isTrueEntry(privilegedEntry)) {
        emit({
          position: positionOf(privilegedEntry?.keyNode ?? null, ctx, containerPosition),
          check: 'privileged',
          value: 'true',
          title: 'Kubernetes container runs privileged',
          summary: 'Container securityContext sets privileged: true.',
          note: 'Kubernetes privileged container check',
        });
      }

      // allow-privilege-escalation
      const escalationEntry = findEntry(securityContextEntries, 'allowPrivilegeEscalation');
      if (isTrueEntry(escalationEntry)) {
        emit({
          position: positionOf(escalationEntry?.keyNode ?? null, ctx, containerPosition),
          check: 'allow-privilege-escalation',
          value: 'true',
          title: 'Kubernetes container allows privilege escalation',
          summary: 'Container securityContext sets allowPrivilegeEscalation: true.',
          note: 'Kubernetes privilege escalation check',
        });
      }

      // run-as-root (container)
      const runAsUserEntry = findEntry(securityContextEntries, 'runAsUser');
      if (runAsUserEntry) {
        const scalar = scalarNode(runAsUserEntry.value);
        if (scalar !== null && isZeroRunAsUser(scalar.value)) {
          emit({
            position: positionOf(runAsUserEntry.keyNode, ctx, containerPosition),
            check: 'run-as-root',
            value: '0',
            title: 'Kubernetes ' + containerLabel + ' runs as root',
            summary: 'Container securityContext sets runAsUser: 0.',
            note: 'Kubernetes runAsUser root check',
          });
        }
      }

      // missing-run-as-non-root
      const containerRunAsNonRoot = booleanEntryValue(
        findEntry(securityContextEntries, 'runAsNonRoot'),
      );
      const effectiveNonRoot =
        containerRunAsNonRoot === true ||
        (podRunAsNonRoot === true && containerRunAsNonRoot !== false);
      if (!effectiveNonRoot) {
        emit({
          position: containerNamePosition,
          check: 'missing-run-as-non-root',
          value: containerLabel,
          title: 'Kubernetes ' + containerLabel + ' does not enforce runAsNonRoot',
          summary: 'Neither the container nor the pod securityContext sets runAsNonRoot: true.',
          note: 'Kubernetes non-root enforcement check',
        });
      }

      // env plaintext secrets
      const envEntry = findEntry(containerEntries, 'env');
      if (envEntry) {
        const envSeq = seqNode(envEntry.value, ctx);
        if (envSeq !== null) {
          for (const envItem of seqItems(envSeq, ctx)) {
            if (envItem.value === null || !isMap(envItem.value)) continue;
            const entryPosition = positionOf(envItem.raw, ctx, containerPosition);
            const itemEntries = mapEntries(envItem.value as ParsedMap, ctx);
            const envNameEntry = findEntry(itemEntries, 'name');
            const envValueEntry = findEntry(itemEntries, 'value');
            if (!envNameEntry || !envValueEntry) continue;
            const envNameScalar = scalarNode(envNameEntry.value);
            const envValueScalar = scalarNode(envValueEntry.value);
            if (envNameScalar === null || typeof envNameScalar.value !== 'string') continue;
            if (envValueScalar === null || typeof envValueScalar.value !== 'string') continue;
            const envName = envNameScalar.value.trim();
            const rawValue = envValueScalar.value;
            if (envName.length === 0 || rawValue.trim().length === 0) continue;
            if (!isSensitiveKey(envName)) continue;
            if (isPlaceholderValue(rawValue)) continue;
            const maskedValue = maskSecret(rawValue);
            const safeName = redactAndBoundText(envName, 200);
            const snippet = safeSecretSnippet(
              input.content,
              entryPosition.line,
              envValueEntry.value,
              rawValue,
              maskedValue,
            );
            emit({
              position: entryPosition,
              check: 'secret-plaintext',
              value: 'env ' + safeName,
              keyName: safeName,
              maskedValue,
              snippet,
              title: 'Kubernetes container stores a plaintext secret in env',
              summary: 'Container env entry contains a literal sensitive value (masked).',
              note: 'Kubernetes plaintext env secret check',
            });
          }
        }
      }
    }
  }
}

function analyzeRbac(
  ctx: AstContext,
  base: DocumentBase,
  rootEntries: readonly MapEntry[],
  kindKeyNode: ParsedNode,
  emit: Emitter,
): void {
  const fallback = positionOf(kindKeyNode, ctx, { line: 1, column: 1 });
  const rulesEntry = findEntry(rootEntries, 'rules');
  if (!rulesEntry) return;
  const rulesSeq = seqNode(rulesEntry.value, ctx);
  if (rulesSeq === null) return;
  for (const ruleItem of seqItems(rulesSeq, ctx)) {
    if (ruleItem.value === null || !isMap(ruleItem.value)) continue;
    const ruleEntries = mapEntries(ruleItem.value as ParsedMap, ctx);
    const matched: string[] = [];
    for (const field of RBAC_WILDCARD_FIELDS) {
      const fieldEntry = findEntry(ruleEntries, field);
      if (!fieldEntry) continue;
      const fieldSeq = seqNode(fieldEntry.value, ctx);
      if (fieldSeq === null) continue;
      let hasWildcard = false;
      for (const valueItem of seqItems(fieldSeq, ctx)) {
        const scalar = scalarNode(valueItem.value);
        if (scalar !== null && scalar.value === '*') {
          hasWildcard = true;
          break;
        }
      }
      if (hasWildcard) matched.push(field);
    }
    if (matched.length === 0) continue;
    const sorted = [...matched].sort(compareStrings);
    emit({
      position: positionOf(ruleItem.raw, ctx, fallback),
      check: 'rbac-wildcard',
      value: redactAndBoundText('wildcards: ' + sorted.join(', '), 200),
      title: 'Kubernetes ' + base.kind + ' grants wildcard RBAC permissions',
      summary: 'RBAC rule uses * in one or more permission fields.',
      note: 'Kubernetes RBAC wildcard check',
    });
  }
}

function analyzeIngress(
  ctx: AstContext,
  rootEntries: readonly MapEntry[],
  kindKeyNode: ParsedNode,
  emit: Emitter,
): void {
  const fallback = positionOf(kindKeyNode, ctx, { line: 1, column: 1 });
  const specEntry = findEntry(rootEntries, 'spec');
  let missingTls = false;
  let evaluable = true;
  if (specEntry === undefined) {
    missingTls = true;
  } else if (specEntry.value === null) {
    missingTls = true;
  } else if (isMap(specEntry.value)) {
    const specEntries = mapEntries(specEntry.value as ParsedMap, ctx);
    const tlsEntry = findEntry(specEntries, 'tls');
    if (tlsEntry === undefined) {
      missingTls = true;
    } else if (tlsEntry.value === null) {
      missingTls = true;
    } else if (isScalar(tlsEntry.value)) {
      const scalar = tlsEntry.value as ParsedScalar;
      if (scalar.value === null) missingTls = true;
      else evaluable = false;
    } else if (isSeq(tlsEntry.value)) {
      const tlsSeq = tlsEntry.value as ParsedSeq;
      if (!Array.isArray(tlsSeq.items) || tlsSeq.items.length === 0) missingTls = true;
    } else {
      evaluable = false;
    }
  } else {
    evaluable = false;
  }
  if (!evaluable || !missingTls) return;
  emit({
    position: positionOf(specEntry ? specEntry.keyNode : kindKeyNode, ctx, fallback),
    check: 'ingress-missing-tls',
    value: 'missing',
    title: 'Kubernetes Ingress does not configure TLS',
    summary: 'Ingress spec.tls is absent or empty.',
    note: 'Kubernetes Ingress TLS check',
  });
}

function analyzeSecret(
  ctx: AstContext,
  rootEntries: readonly MapEntry[],
  metadataInfo: {
    metadataEntry: MapEntry | undefined;
    metadataEntries: readonly MapEntry[];
  },
  kindKeyNode: ParsedNode,
  emit: Emitter,
): void {
  const fallback = positionOf(kindKeyNode, ctx, { line: 1, column: 1 });
  const stringDataEntry = findEntry(rootEntries, 'stringData');
  if (stringDataEntry !== undefined) {
    const stringDataMap = mapNode(stringDataEntry.value, ctx);
    if (stringDataMap !== null) {
      const stringDataEntries = mapEntries(stringDataMap, ctx);
      const keyNames: string[] = [];
      for (const entry of stringDataEntries) {
        const safeKey = redactAndBoundText(entry.key, 200);
        if (safeKey.length > 0) keyNames.push(safeKey);
      }
      if (keyNames.length > 0) {
        const sorted = [...new Set(keyNames)].sort(compareStrings);
        const value = redactAndBoundText('stringData keys: ' + sorted.join(', '), 200);
        emit({
          position: positionOf(stringDataEntry.keyNode, ctx, fallback),
          check: 'secret-plaintext',
          value,
          snippet: value,
          title: 'Kubernetes Secret stores plaintext values in stringData',
          summary: 'Secret manifest embeds plaintext stringData entries (values omitted).',
          note: 'Kubernetes Secret stringData check',
        });
      }
    }
  }

  let hasEncryptionAnnotation = false;
  const annotationsEntry = findEntry(metadataInfo.metadataEntries, 'annotations');
  if (annotationsEntry !== undefined) {
    const annotationsMap = mapNode(annotationsEntry.value, ctx);
    if (annotationsMap !== null) {
      const annotationEntries = mapEntries(annotationsMap, ctx);
      for (const annotation of annotationEntries) {
        if (ENCRYPTION_ANNOTATIONS.has(annotation.key)) {
          hasEncryptionAnnotation = true;
          break;
        }
      }
    }
  }
  if (hasEncryptionAnnotation) return;
  const positionNode =
    metadataInfo.metadataEntry !== undefined ? metadataInfo.metadataEntry.keyNode : kindKeyNode;
  emit({
    position: positionOf(positionNode, ctx, fallback),
    check: 'secret-missing-encryption-annotation',
    value: 'missing encryption/sealed-secret annotation',
    title: 'Kubernetes Secret lacks an encryption or sealed-secret annotation',
    summary: 'Secret metadata.annotations has no recognized encryption/sealed-secret marker.',
    note: 'Kubernetes Secret encryption annotation check',
  });
}

interface ListExpansionState {
  findings: ServerConfigFinding[];
  limitations: string[];
  expandedItems: number;
  itemCapHit: boolean;
  truncated: boolean;
  file: string;
}

function analyzeResourceNode(
  input: FormatAnalysisInput,
  ctx: AstContext,
  node: ParsedNode,
  documentIndex: number,
  state: ListExpansionState,
  listDepth: number,
): boolean {
  const rootMap = mapNode(node, ctx);
  if (rootMap === null) return false;
  const rootEntries = mapEntries(rootMap, ctx);
  const apiVersionEntry = findEntry(rootEntries, 'apiVersion');
  const kindEntry = findEntry(rootEntries, 'kind');
  if (!apiVersionEntry || !kindEntry) return false;
  const apiVersionScalar = scalarNode(apiVersionEntry.value);
  const kindScalar = scalarNode(kindEntry.value);
  if (apiVersionScalar === null || typeof apiVersionScalar.value !== 'string') return false;
  if (kindScalar === null || typeof kindScalar.value !== 'string') return false;
  if (apiVersionScalar.value.trim().length === 0) return false;
  const kindRaw = kindScalar.value.trim();
  if (kindRaw.length === 0) return false;

  if (kindRaw === 'List') {
    if (listDepth >= MAX_KUBERNETES_LIST_NESTING_DEPTH) {
      state.truncated = true;
      state.limitations.push(
        'Kubernetes kind: List nesting depth limit (' +
          String(MAX_KUBERNETES_LIST_NESTING_DEPTH) +
          ') exceeded; nested items were skipped.',
      );
      return true;
    }
    const itemsEntry = findEntry(rootEntries, 'items');
    if (itemsEntry === undefined || itemsEntry.value === null) {
      state.limitations.push(
        'Kubernetes kind: List has no items sequence; the wrapper was skipped.',
      );
      return true;
    }
    const itemsSeq = seqNode(itemsEntry.value, ctx);
    if (itemsSeq === null) {
      state.limitations.push(
        'Kubernetes kind: List items is not a sequence; the wrapper was skipped.',
      );
      return true;
    }
    let skippedHere = 0;
    for (const item of seqItems(itemsSeq, ctx)) {
      if (state.expandedItems >= MAX_KUBERNETES_LIST_ITEMS) {
        state.itemCapHit = true;
        state.truncated = true;
        break;
      }
      state.expandedItems += 1;
      if (item.value === null) {
        skippedHere += 1;
        continue;
      }
      const accepted = analyzeResourceNode(
        input,
        ctx,
        item.value,
        documentIndex,
        state,
        listDepth + 1,
      );
      if (!accepted) skippedHere += 1;
    }
    if (skippedHere > 0) {
      state.limitations.push(
        'Skipped ' +
          String(skippedHere) +
          ' item(s) in Kubernetes kind: List without string apiVersion and kind.',
      );
    }
    if (state.itemCapHit) {
      state.limitations.push(
        'Kubernetes kind: List item limit (' +
          String(MAX_KUBERNETES_LIST_ITEMS) +
          ') reached; remaining items were skipped.',
      );
    }
    return true;
  }

  const metadataEntry = findEntry(rootEntries, 'metadata');
  const metadataMap = metadataEntry === undefined ? null : mapNode(metadataEntry.value, ctx);
  const metadataEntries = metadataMap === null ? [] : mapEntries(metadataMap, ctx);
  const nameEntry = findEntry(metadataEntries, 'name');
  let name: string | null = null;
  if (nameEntry) {
    const nameScalar = scalarNode(nameEntry.value);
    if (
      nameScalar !== null &&
      typeof nameScalar.value === 'string' &&
      nameScalar.value.trim().length > 0
    ) {
      name = redactAndBoundText(nameScalar.value.trim(), 200);
    }
  }
  const base: DocumentBase = {
    file: state.file,
    documentIndex,
    kind: redactAndBoundText(kindRaw, 200),
    name,
  };
  const kindKeyNode = kindEntry.keyNode;
  const emit = makeEmitter(input, base, state.findings);

  if (Object.prototype.hasOwnProperty.call(POD_LIKE_SPEC_PATHS, kindRaw)) {
    const podSpec = resolvePodSpec(rootEntries, kindRaw, ctx);
    if (podSpec !== null) {
      analyzePodSpec(input, ctx, base, podSpec.entries, kindKeyNode, emit);
    }
  } else if (kindRaw === 'Role' || kindRaw === 'ClusterRole') {
    analyzeRbac(ctx, base, rootEntries, kindKeyNode, emit);
  } else if (kindRaw === 'Ingress') {
    analyzeIngress(ctx, rootEntries, kindKeyNode, emit);
  } else if (kindRaw === 'Secret') {
    analyzeSecret(ctx, rootEntries, { metadataEntry, metadataEntries }, kindKeyNode, emit);
  }
  return true;
}

export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  const label = redactLabel(input.relativePath);
  const jsonFile = isJsonPath(input.relativePath);
  if (jsonFile) {
    const jsonError = validateJsonText(input.content);
    if (jsonError !== null) return parseFailure(label, jsonError, 'JSON');
  }
  const lineCounter = new LineCounter();
  let docList: YamlDocument[];
  try {
    docList = parseYamlDocuments(input.content, lineCounter);
  } catch (error) {
    return parseFailure(label, errorMessage(error), jsonFile ? 'JSON' : 'YAML');
  }
  const yamlError = firstYamlError(docList);
  if (yamlError !== null) return parseFailure(label, yamlError, jsonFile ? 'JSON' : 'YAML');

  const file = redactLabel(input.relativePath);
  const state: ListExpansionState = {
    findings: [],
    limitations: [],
    expandedItems: 0,
    itemCapHit: false,
    truncated: false,
    file,
  };

  try {
    for (let index = 0; index < docList.length; index += 1) {
      const doc = docList[index];
      if (doc === undefined || doc.contents === null) continue;
      const ctx: AstContext = {
        doc,
        lineCounter,
        aliasResolutions: 0,
        nodeVisits: 0,
        aliasCache: new Map(),
      };
      analyzeResourceNode(input, ctx, doc.contents, index, state, 0);
    }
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

  const limitations: string[] = [];
  const seen = new Set<string>();
  for (const limitation of state.limitations) {
    if (seen.has(limitation)) continue;
    seen.add(limitation);
    limitations.push(limitation);
  }
  const analysis: ServerConfigFileAnalysis = {
    findings: state.findings,
    limitations,
    parseErrors: 0,
  };
  if (state.truncated) analysis.truncated = true;
  return analysis;
}
