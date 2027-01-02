import type { JsonObject } from '../../../core/types.js';

/**
 * Pure runtime shape guards for server-config fact payloads. Rules must return
 * null instead of throwing when a fact payload is missing fields or has the
 * wrong type. This module has no I/O, network, filesystem or clock access.
 */

export type FieldBag<T> = Partial<Record<keyof T, unknown>>;

export function fieldBag<T>(data: JsonObject): FieldBag<T> {
  return data as unknown as FieldBag<T>;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

export function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

/**
 * Read an optional string-or-null field while preserving absence (undefined)
 * separately from an explicit null so conclusion data mirrors fact presence.
 */
export function optionalString(
  raw: Record<string, unknown>,
  key: string,
): { ok: true; value: string | null | undefined } | { ok: false } {
  if (!(key in raw)) return { ok: true, value: undefined };
  const value = raw[key];
  if (value === null || typeof value === 'string') return { ok: true, value };
  return { ok: false };
}

export function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

export function booleanOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

export function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
