import { parseArgs } from 'node:util';
import { WardError } from '../core/errors.js';
import type { JsonObject } from '../core/types.js';

export type CliCommand = 'targets' | 'tools' | 'run';

export interface CliOptionSpec {
  type: 'string' | 'boolean';
  short?: string;
}

export interface ParsedCommandArgs {
  values: Record<string, string | boolean | undefined>;
  positionals: string[];
}

/**
 * Parse command-specific arguments with Node's parseArgs in strict mode.
 * Any parse failure (unknown option, missing option value, ...) is converted
 * into a WardError INVALID_ARGUMENT so no Node parse error text or stack leaks.
 */
export function parseCommandArgs(
  command: string,
  args: string[],
  options: Record<string, CliOptionSpec>,
): ParsedCommandArgs {
  try {
    const parsed = parseArgs({ args, options, allowPositionals: true, strict: true });
    return {
      values: parsed.values as unknown as Record<string, string | boolean | undefined>,
      positionals: parsed.positionals,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: `Invalid arguments for "ward ${command}": ${message}`,
      hint: `Run "ward ${command} --help" or "ward --help" for usage.`,
      details: { command },
    });
  }
}

export function optionString(
  values: ParsedCommandArgs['values'],
  name: string,
): string | undefined {
  const value = values[name];
  return typeof value === 'string' ? value : undefined;
}

export function optionBoolean(values: ParsedCommandArgs['values'], name: string): boolean {
  return values[name] === true;
}

/** Parse the --args value: it must be valid JSON describing a plain object. */
export function parseArgsJson(raw: string): JsonObject {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: `Invalid --args value: not valid JSON (${reason})`,
      hint: `Pass --args as a JSON object, for example: --args '{"minLength":6}'`,
      details: { value: raw },
    });
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: 'Invalid --args value: expected a JSON object',
      hint: `Pass --args as a JSON object, for example: --args '{"minLength":6}'`,
      details: { value: raw },
    });
  }
  return parsed as JsonObject;
}
