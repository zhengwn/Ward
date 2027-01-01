import { isMap } from 'yaml';
import type { ParsedNode } from 'yaml';
import { maskSecret } from '../../shared/secrets.js';
import { isPlaceholderValue, isSensitiveKey, redactAndBoundText } from '../common.js';
import type { FormatAnalysisInput } from '../types.js';
import {
  findEntry,
  mapEntries,
  mapNode,
  positionOf,
  scalarNode,
  seqItems,
  seqNode,
} from '../yaml/ast.js';
import type { AstContext, MapEntry, ParsedMap, Position } from '../yaml/ast.js';
import { safeSecretSnippet } from '../yaml/snippets.js';
import type { DocumentBase, Emitter } from './evidence.js';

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

function booleanEntryValue(entry: MapEntry | undefined): boolean | undefined {
  if (entry === undefined) return undefined;
  const scalar = scalarNode(entry.value);
  if (scalar === null) return undefined;
  const value: unknown = scalar.value;
  return typeof value === 'boolean' ? value : undefined;
}

function isTrueEntry(entry: MapEntry | undefined): boolean {
  return booleanEntryValue(entry) === true;
}

function isZeroRunAsUser(value: unknown): boolean {
  return value === 0 || value === '0';
}

export function resolvePodSpec(
  rootEntries: readonly MapEntry[],
  kind: string,
  ctx: AstContext,
): { entries: MapEntry[] } | null {
  if (!Object.prototype.hasOwnProperty.call(POD_LIKE_SPEC_PATHS, kind)) return null;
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

export function analyzePodSpec(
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
  analyzeContainers(input, ctx, podSpecEntries, podRunAsNonRoot, fallback, emit);
}

function analyzeContainers(
  input: FormatAnalysisInput,
  ctx: AstContext,
  podSpecEntries: readonly MapEntry[],
  podRunAsNonRoot: boolean | undefined,
  fallback: Position,
  emit: Emitter,
): void {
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

      analyzeContainerEnvironment(input, ctx, containerEntries, containerPosition, emit);
    }
  }
}

function analyzeContainerEnvironment(
  input: FormatAnalysisInput,
  ctx: AstContext,
  containerEntries: readonly MapEntry[],
  containerPosition: Position,
  emit: Emitter,
): void {
  const envEntry = findEntry(containerEntries, 'env');
  if (!envEntry) return;
  const envSeq = seqNode(envEntry.value, ctx);
  if (envSeq === null) return;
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
