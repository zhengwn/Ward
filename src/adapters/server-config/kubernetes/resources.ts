import type { LineCounter, ParsedNode } from 'yaml';
import { redactAndBoundText } from '../common.js';
import { MAX_KUBERNETES_LIST_ITEMS, MAX_KUBERNETES_LIST_NESTING_DEPTH } from '../references.js';
import type {
  FormatAnalysisInput,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
} from '../types.js';
import {
  createAstContext,
  findEntry,
  mapEntries,
  mapNode,
  scalarNode,
  seqItems,
  seqNode,
} from '../yaml/ast.js';
import type { AstContext, YamlDocument } from '../yaml/ast.js';
import { analyzeIngress, analyzeRbac, analyzeSecret } from './checks.js';
import { makeEmitter } from './evidence.js';
import type { DocumentBase } from './evidence.js';
import { analyzePodSpec, resolvePodSpec } from './workloads.js';

interface ListExpansionState {
  findings: ServerConfigFinding[];
  limitations: Set<string>;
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
      state.limitations.add(
        'Kubernetes kind: List nesting depth limit (' +
          String(MAX_KUBERNETES_LIST_NESTING_DEPTH) +
          ') exceeded; nested items were skipped.',
      );
      return true;
    }
    const itemsEntry = findEntry(rootEntries, 'items');
    if (itemsEntry === undefined || itemsEntry.value === null) {
      state.limitations.add(
        'Kubernetes kind: List has no items sequence; the wrapper was skipped.',
      );
      return true;
    }
    const itemsSeq = seqNode(itemsEntry.value, ctx);
    if (itemsSeq === null) {
      state.limitations.add(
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
      state.limitations.add(
        'Skipped ' +
          String(skippedHere) +
          ' item(s) in Kubernetes kind: List without string apiVersion and kind.',
      );
    }
    if (state.itemCapHit) {
      state.limitations.add(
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

  const podSpec = resolvePodSpec(rootEntries, kindRaw, ctx);
  if (podSpec !== null) {
    analyzePodSpec(input, ctx, base, podSpec.entries, kindKeyNode, emit);
  } else if (kindRaw === 'Role' || kindRaw === 'ClusterRole') {
    analyzeRbac(ctx, base, rootEntries, kindKeyNode, emit);
  } else if (kindRaw === 'Ingress') {
    analyzeIngress(ctx, rootEntries, kindKeyNode, emit);
  } else if (kindRaw === 'Secret') {
    analyzeSecret(ctx, rootEntries, { metadataEntry, metadataEntries }, kindKeyNode, emit);
  }
  return true;
}

export function analyzeDocuments(
  input: FormatAnalysisInput,
  file: string,
  docs: readonly YamlDocument[],
  lineCounter: LineCounter,
): ServerConfigFileAnalysis {
  // List limits and diagnostic order span the file. Alias budgets reset per document.
  const state: ListExpansionState = {
    findings: [],
    limitations: new Set(),
    expandedItems: 0,
    itemCapHit: false,
    truncated: false,
    file,
  };
  for (const [index, doc] of docs.entries()) {
    if (doc.contents === null) continue;
    const ctx = createAstContext(doc, lineCounter);
    analyzeResourceNode(input, ctx, doc.contents, index, state, 0);
  }
  const analysis: ServerConfigFileAnalysis = {
    findings: state.findings,
    limitations: [...state.limitations],
    parseErrors: 0,
  };
  if (state.truncated) analysis.truncated = true;
  return analysis;
}
