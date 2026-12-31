import { Ajv2020 } from 'ajv/dist/2020.js';
import type { ErrorObject, ValidateFunction } from 'ajv';
import { WardError } from './errors.js';
import type { JsonObject, JsonSchema, ToolDescriptor } from './types.js';

export interface ArgumentIssue {
  /** JSON Pointer-ish path to the offending value; "/" for the root object. */
  path: string;
  message: string;
}

const ajv = new Ajv2020({ allErrors: true, useDefaults: true, strict: true });

const validatorCache = new WeakMap<ToolDescriptor, ValidateFunction>();

/** True when the value is a plain JSON object schema declaring `type: "object"`. */
export function isObjectSchema(schema: unknown): schema is JsonSchema {
  return (
    typeof schema === 'object' &&
    schema !== null &&
    !Array.isArray(schema) &&
    (schema as Record<string, unknown>)['type'] === 'object'
  );
}

/**
 * Compile a schema with Ajv. Returns null when it compiles, or a human
 * readable reason when it does not.
 */
export function checkSchemaCompiles(schema: JsonSchema): string | null {
  try {
    ajv.compile(schema);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

/** Compile (and cache) the validator for a tool's inputSchema. */
export function getToolValidator(tool: ToolDescriptor): ValidateFunction {
  const cached = validatorCache.get(tool);
  if (cached !== undefined) return cached;
  let validate: ValidateFunction;
  try {
    validate = ajv.compile(tool.inputSchema);
  } catch (error) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: `Tool "${tool.name}" has an invalid inputSchema: ${error instanceof Error ? error.message : String(error)}`,
      hint: 'Fix the JSON Schema (draft 2020-12) declared by the adapter so it compiles with Ajv 2020-12.',
      details: { tool: tool.name },
    });
  }
  validatorCache.set(tool, validate);
  return validate;
}

function cloneArguments(toolName: string, args: JsonObject): JsonObject {
  let text: string | undefined;
  try {
    text = JSON.stringify(args);
  } catch (error) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: `Invalid arguments for tool "${toolName}": ${error instanceof Error ? error.message : String(error)}`,
      hint: 'Pass tool arguments as a plain JSON object.',
      details: { tool: toolName },
    });
  }
  if (text === undefined) {
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: `Invalid arguments for tool "${toolName}": arguments are not JSON-serializable`,
      hint: 'Pass tool arguments as a plain JSON object.',
      details: { tool: toolName },
    });
  }
  return JSON.parse(text) as JsonObject;
}

function toIssues(errors: ErrorObject[] | null | undefined): ArgumentIssue[] {
  return (errors ?? []).map((error) => {
    const path = error.instancePath.length > 0 ? error.instancePath : '/';
    let message = error.message ?? 'is invalid';
    const params = error.params as Record<string, unknown>;
    if (error.keyword === 'additionalProperties') {
      const property = params['additionalProperty'];
      if (typeof property === 'string') message = `${message} ("${property}")`;
    }
    return { path, message };
  });
}

/**
 * Validate raw tool arguments against the tool's inputSchema. Raw arguments
 * are cloned first so schema defaults are applied to the clone, never to the
 * caller's object. Throws WardError INVALID_ARGUMENT listing every issue.
 */
export function validateToolArgs(tool: ToolDescriptor, args: JsonObject = {}): JsonObject {
  const clone = cloneArguments(tool.name, args);
  const validate = getToolValidator(tool);
  if (!validate(clone)) {
    const issues = toIssues(validate.errors);
    throw new WardError({
      code: 'INVALID_ARGUMENT',
      message: `Invalid arguments for tool "${tool.name}"`,
      hint: 'Run "ward tools" (or "ward tools <kind>") to inspect the argument schema.',
      details: {
        tool: tool.name,
        issues: issues.map((issue) => ({ path: issue.path, message: issue.message })),
      },
    });
  }
  return clone;
}
