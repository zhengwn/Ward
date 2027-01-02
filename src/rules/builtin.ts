import { electronRulePack } from './packs/electron.js';
import { frontendRulePack } from './packs/frontend.js';
import { genericSecretsRulePack } from './packs/generic-secrets.js';
import { goBinaryRulePack } from './packs/go-binary.js';
import { serverConfigRulePack } from './packs/server-config/index.js';
import { websiteRulePack } from './packs/website.js';
import type { RulePack } from './types.js';

/** Built-in rule packs registered for rule-scan tools (website, frontend, electron, server-config, generic-secrets, go-binary). */
export const builtinRulePacks: RulePack[] = [
  websiteRulePack,
  frontendRulePack,
  electronRulePack,
  serverConfigRulePack,
  genericSecretsRulePack,
  goBinaryRulePack,
];

/** Return the built-in rule packs available to rule-scan tools. */
export function getBuiltinRulePacks(): RulePack[] {
  return builtinRulePacks;
}
