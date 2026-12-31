import { getDefaultRegistry } from '../adapters/index.js';
import type { AdapterRegistry, ExternalTool, TargetKind, ToolDescriptor } from './types.js';

export interface TargetCatalogEntry {
  kind: TargetKind;
  adapterId: string;
  adapterName: string;
  /** Tool names exposed by the owning adapter, sorted. */
  tools: string[];
  externalTools: ExternalTool[];
}

export interface ToolCatalogEntry {
  tool: ToolDescriptor;
  adapterId: string;
  adapterName: string;
  targetKinds: TargetKind[];
  externalTools: ExternalTool[];
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Catalog of registered target kinds, sorted by kind id. */
export function listTargets(
  registry: AdapterRegistry = getDefaultRegistry(),
): TargetCatalogEntry[] {
  return registry
    .listTargetKinds()
    .map((record) => ({
      kind: record.kind,
      adapterId: record.adapter.id,
      adapterName: record.adapter.name,
      tools: record.adapter.tools.map((tool) => tool.name).sort(compareStrings),
      externalTools: record.externalTools,
    }))
    .sort((a, b) => compareStrings(a.kind.id, b.kind.id));
}

/**
 * Catalog of registered tools, sorted by tool name. An optional selector
 * (target kind id or adapter id) narrows the list; validation is delegated to
 * the registry so unknown selectors raise INVALID_ARGUMENT.
 */
export function listTools(
  registry: AdapterRegistry = getDefaultRegistry(),
  selector?: string,
): ToolCatalogEntry[] {
  return registry
    .listTools(selector)
    .map((record) => ({
      tool: record.tool,
      adapterId: record.adapter.id,
      adapterName: record.adapter.name,
      targetKinds: record.targetKinds,
      externalTools: record.adapter.externalTools,
    }))
    .sort((a, b) => compareStrings(a.tool.name, b.tool.name));
}
