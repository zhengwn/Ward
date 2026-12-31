import { createRegistry } from '../core/registry.js';
import type { AdapterRegistry, TargetAdapter } from '../core/types.js';
import { genericStringsAdapter } from './generic-strings/index.js';

/** Built-in adapters registered in the default Ward registry. */
export const builtinAdapters: TargetAdapter[] = [genericStringsAdapter];

/** Create a fresh registry pre-populated with every built-in adapter. */
export function createBuiltinRegistry(): AdapterRegistry {
  return createRegistry({ adapters: [...builtinAdapters] });
}

let defaultRegistry: AdapterRegistry | undefined;

/** Process-wide default registry (created lazily on first use). */
export function getDefaultRegistry(): AdapterRegistry {
  defaultRegistry ??= createBuiltinRegistry();
  return defaultRegistry;
}

export { genericStringsAdapter };
