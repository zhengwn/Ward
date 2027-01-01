import { getBuiltinRulePacks } from '../../src/rules/builtin.js';

// Derive default-selection expectations from registration, independently of evaluateRules().
export const BUILTIN_RULE_IDS: readonly string[] = getBuiltinRulePacks().flatMap((pack) =>
  pack.rules.map((rule) => rule.id),
);
export const BUILTIN_RULE_COUNT = BUILTIN_RULE_IDS.length;

// Historical release notes keep their original totals as the live catalog grows.
export const ITEM_27_CATALOG = { packs: 5, rules: 124 } as const;
