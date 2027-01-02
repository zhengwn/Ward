import { createRegistry } from '../core/registry.js';
import type { AdapterRegistry, TargetAdapter } from '../core/types.js';
import { electronAdapter } from './electron/index.js';
import { frontendAdapter } from './frontend/index.js';
import { genericStringsAdapter } from './generic-strings/index.js';
import { goBinaryAdapter } from './go-binary/index.js';
import { serverConfigAdapter } from './server-config/index.js';
import { websiteAdapter } from './website/index.js';

/** Built-in adapters registered in the default Ward registry. */
export const builtinAdapters: TargetAdapter[] = [
  genericStringsAdapter,
  websiteAdapter,
  frontendAdapter,
  electronAdapter,
  serverConfigAdapter,
  goBinaryAdapter,
];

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

export {
  electronAdapter,
  frontendAdapter,
  genericStringsAdapter,
  goBinaryAdapter,
  serverConfigAdapter,
  websiteAdapter,
};
