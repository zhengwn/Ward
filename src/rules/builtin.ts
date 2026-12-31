import { websiteRulePack } from './packs/website.js';
import type { RulePack } from './types.js';

/** Built-in rule packs registered for rule-scan tools. Extended by later phases. */
export const builtinRulePacks: RulePack[] = [websiteRulePack];

/** Return the built-in rule packs available to rule-scan tools. */
export function getBuiltinRulePacks(): RulePack[] {
  return builtinRulePacks;
}
