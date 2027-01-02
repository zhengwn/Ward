import { WardError } from '../../core/errors.js';
import type { JsonObject } from '../../core/types.js';

/**
 * Read the optional "rules" selection argument. Returns undefined when
 * omitted; accepts a string or an array of strings and throws
 * INVALID_ARGUMENT with an actionable hint otherwise.
 */
export function readRulesSelectionArg(args: JsonObject): string | string[] | undefined {
  const value = args['rules'];
  if (value === undefined) return undefined;
  if (typeof value === 'string') return value;
  if (Array.isArray(value) && value.every((entry): entry is string => typeof entry === 'string')) {
    return value;
  }
  throw new WardError({
    code: 'INVALID_ARGUMENT',
    message: 'Tool argument "rules" must be a string or an array of strings',
    hint: 'Omit rules or pass "default", "none", a rule pack id, a rule id, or an array of pack/rule ids; unknown selectors fail with INVALID_ARGUMENT and list available ids in details.availablePacks/details.availableRules.',
    details: { field: 'rules' },
  });
}

/**
 * Read an integer tool argument, returning fallback when absent or not an
 * integer. The runner's Ajv schema validation already enforces type, range
 * and defaults; this helper keeps adapter code defensive.
 */
export function readIntegerArg(args: JsonObject, key: string, fallback: number): number {
  const value = args[key];
  return typeof value === 'number' && Number.isInteger(value) ? value : fallback;
}
