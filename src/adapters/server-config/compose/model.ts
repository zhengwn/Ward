import type { ParsedNode } from 'yaml';
import { findNormEntry, normScalarText, normStringScalar } from './yaml.js';
import type { NodeOrigin, NormMap, NormMapEntry, NormSeqItem, NormValue } from './yaml.js';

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

export interface ServiceModel {
  serviceName: string;
  serviceKeyOrigin: NodeOrigin;
  /** Fields except `environment` (which is normalized into envEntries). */
  fields: Map<string, NormMapEntry>;
  envEntries: EnvEntry[];
}

export function extractServiceModel(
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
    fields.set(entry.key, entry);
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

export function mergeServiceModels(base: ServiceModel, child: ServiceModel): ServiceModel {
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

interface ExtendsSpec {
  file: string | null;
  service: string;
}

export function readExtendsSpec(entry: NormMapEntry): ExtendsSpec | null {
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
