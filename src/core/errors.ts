import type { JsonObject } from './types.js';

export type ErrorCode =
  | 'INVALID_ARGUMENT'
  | 'TARGET_NOT_FOUND'
  | 'TARGET_NOT_A_FILE'
  | 'TARGET_UNSUPPORTED'
  | 'TARGET_REJECTED'
  | 'TOOL_NOT_FOUND'
  | 'MISSING_EXTERNAL_TOOL'
  | 'TOOL_EXECUTION_FAILED'
  | 'RESULT_INVALID'
  | 'INTERNAL_ERROR';

/** Process exit codes per error class; shared with the CLI. */
export const ERROR_EXIT_CODES: Record<ErrorCode, number> = {
  INVALID_ARGUMENT: 2,
  TARGET_NOT_FOUND: 3,
  TARGET_NOT_A_FILE: 3,
  TARGET_UNSUPPORTED: 3,
  TARGET_REJECTED: 3,
  TOOL_NOT_FOUND: 4,
  MISSING_EXTERNAL_TOOL: 5,
  TOOL_EXECUTION_FAILED: 1,
  RESULT_INVALID: 1,
  INTERNAL_ERROR: 1,
};

/** Machine-readable error payload (CLI --json on stderr, MCP isError content). */
export interface ErrorPayload {
  error: {
    code: ErrorCode;
    message: string;
    hint?: string;
    details?: JsonObject;
  };
}

export interface WardErrorInit {
  code: ErrorCode;
  message: string;
  hint?: string;
  details?: JsonObject;
  cause?: unknown;
}

/**
 * The only expected error type crossing Ward layers. Every error must be
 * actionable: a message explaining what went wrong and, when possible, a hint
 * explaining what to do next. Never silently degrade on these errors.
 */
export class WardError extends Error {
  readonly code: ErrorCode;
  readonly hint?: string;
  readonly details?: JsonObject;
  readonly exitCode: number;

  constructor(init: WardErrorInit) {
    super(init.message, init.cause === undefined ? undefined : { cause: init.cause });
    this.name = 'WardError';
    this.code = init.code;
    this.hint = init.hint;
    this.details = init.details;
    this.exitCode = ERROR_EXIT_CODES[init.code];
  }

  toJSON(): ErrorPayload {
    const error: ErrorPayload['error'] = { code: this.code, message: this.message };
    if (this.hint !== undefined) error.hint = this.hint;
    if (this.details !== undefined) error.details = this.details;
    return { error };
  }
}

export function isWardError(value: unknown): value is WardError {
  return value instanceof WardError;
}

/** Convert any thrown value into a stable error payload. */
export function toErrorPayload(error: unknown): ErrorPayload {
  if (error instanceof WardError) return error.toJSON();
  const message = error instanceof Error ? error.message : String(error);
  return { error: { code: 'INTERNAL_ERROR', message } };
}
