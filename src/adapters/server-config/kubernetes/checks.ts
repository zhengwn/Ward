import { isMap, isScalar, isSeq } from 'yaml';
import type { ParsedNode } from 'yaml';
import { compareStrings, redactAndBoundText } from '../common.js';
import {
  findEntry,
  mapEntries,
  mapNode,
  positionOf,
  scalarNode,
  seqItems,
  seqNode,
} from '../yaml/ast.js';
import type { AstContext, MapEntry, ParsedMap, ParsedScalar, ParsedSeq } from '../yaml/ast.js';
import type { DocumentBase, Emitter } from './evidence.js';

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

export function analyzeRbac(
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

export function analyzeIngress(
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

export function analyzeSecret(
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
