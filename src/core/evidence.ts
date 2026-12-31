import { WardError } from './errors.js';
import type { JsonValue, ToolRunResult } from './types.js';

export const RESULT_SCHEMA_VERSION = 1 as const;

export const EVIDENCE_KINDS = ['file', 'string', 'address', 'json', 'location'] as const;

/**
 * Deterministic JSON serialization: object keys are sorted lexicographically at
 * every depth, array order is preserved, and only JSON values are accepted.
 * Unknown/undefined object properties are skipped, matching JSON.stringify.
 */
export function canonicalJson(value: JsonValue): string {
  if (value === null) return 'null';
  const type = typeof value;
  if (type === 'string' || type === 'number' || type === 'boolean') {
    const text = JSON.stringify(value);
    if (text === undefined) throw new TypeError(`Value of type ${type} is not JSON-serializable`);
    return text;
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  if (type === 'object') {
    const record = value as Record<string, JsonValue | undefined>;
    const keys = Object.keys(record).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const entry = record[key];
      if (entry === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJson(entry)}`);
    }
    return `{${parts.join(',')}}`;
  }
  throw new TypeError(`Value of type ${type} is not JSON-serializable`);
}

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

const ISO_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

function isTimestamp(value: unknown): value is string {
  return typeof value === 'string' && ISO_TIMESTAMP.test(value) && !Number.isNaN(Date.parse(value));
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function invalidResult(issues: string[]): WardError {
  return new WardError({
    code: 'RESULT_INVALID',
    message: `Result does not satisfy the Ward result contract (${issues.length} issue${issues.length === 1 ? '' : 's'})`,
    hint: 'Fix the producing adapter or runner so every finding has evidence, limitations and meta (target/tool/adapter/timestamp).',
    details: { issues },
  });
}

function validateTargetRef(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(`${path}: expected object`);
    return;
  }
  if (!isNonEmptyString(value['path'])) issues.push(`${path}.path: expected non-empty string`);
  if (!isNonEmptyString(value['kind'])) issues.push(`${path}.kind: expected non-empty string`);
  if (!isNonEmptyString(value['adapter']))
    issues.push(`${path}.adapter: expected non-empty string`);
  const sizeBytes = value['sizeBytes'];
  if (sizeBytes !== undefined && !isNonNegativeInteger(sizeBytes)) {
    issues.push(`${path}.sizeBytes: expected non-negative integer`);
  }
  const sha256 = value['sha256'];
  if (sha256 !== undefined && !(typeof sha256 === 'string' && /^[0-9a-f]{64}$/.test(sha256))) {
    issues.push(`${path}.sha256: expected lowercase hex SHA-256`);
  }
}

function validateMetaFields(
  value: unknown,
  path: string,
  issues: string[],
  resultLevel: boolean,
): void {
  if (!isRecord(value)) {
    issues.push(`${path}: expected object`);
    return;
  }
  validateTargetRef(value['target'], `${path}.target`, issues);
  if (!isNonEmptyString(value['tool'])) issues.push(`${path}.tool: expected non-empty string`);
  if (!isNonEmptyString(value['adapter']))
    issues.push(`${path}.adapter: expected non-empty string`);
  if (!isTimestamp(value['timestamp'])) {
    issues.push(`${path}.timestamp: expected ISO-8601 UTC timestamp`);
  }
  if (resultLevel) {
    if (!isNonEmptyString(value['wardVersion'])) {
      issues.push(`${path}.wardVersion: expected non-empty string`);
    }
    const durationMs = value['durationMs'];
    if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0) {
      issues.push(`${path}.durationMs: expected non-negative finite number`);
    }
  }
}

function validateEvidence(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(`${path}: expected object`);
    return;
  }
  const kind = value['kind'];
  if (typeof kind !== 'string' || !(EVIDENCE_KINDS as readonly string[]).includes(kind)) {
    issues.push(`${path}.kind: expected one of ${EVIDENCE_KINDS.join(', ')}`);
  }
  if (!isNonEmptyString(value['source'])) issues.push(`${path}.source: expected non-empty string`);
  const offset = value['offset'];
  if (offset !== undefined && !isNonNegativeInteger(offset)) {
    issues.push(`${path}.offset: expected non-negative integer`);
  }
  const length = value['length'];
  if (length !== undefined && !isNonNegativeInteger(length)) {
    issues.push(`${path}.length: expected non-negative integer`);
  }
  const address = value['address'];
  if (address !== undefined && !(typeof address === 'string' && /^0x[0-9a-fA-F]+$/.test(address))) {
    issues.push(`${path}.address: expected hex string such as "0x401000"`);
  }
  const location = value['location'];
  if (location !== undefined) {
    if (!isRecord(location)) {
      issues.push(`${path}.location: expected object`);
    } else {
      const line = location['line'];
      const column = location['column'];
      if (typeof line !== 'number' || !Number.isInteger(line) || line < 1) {
        issues.push(`${path}.location.line: expected integer >= 1`);
      }
      if (typeof column !== 'number' || !Number.isInteger(column) || column < 1) {
        issues.push(`${path}.location.column: expected integer >= 1`);
      }
    }
  }
  const snippet = value['snippet'];
  if (snippet !== undefined && typeof snippet !== 'string') {
    issues.push(`${path}.snippet: expected string`);
  }
  const note = value['note'];
  if (note !== undefined && typeof note !== 'string') {
    issues.push(`${path}.note: expected string`);
  }
  const extra = value['extra'];
  if (extra !== undefined && !isRecord(extra)) {
    issues.push(`${path}.extra: expected object`);
  }
}

function validateFinding(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(`${path}: expected object`);
    return;
  }
  if (!isNonEmptyString(value['id'])) issues.push(`${path}.id: expected non-empty string`);
  if (!isNonEmptyString(value['kind'])) issues.push(`${path}.kind: expected non-empty string`);
  if (!isNonEmptyString(value['title'])) issues.push(`${path}.title: expected non-empty string`);
  const summary = value['summary'];
  if (summary !== undefined && typeof summary !== 'string') {
    issues.push(`${path}.summary: expected string`);
  }
  if (!('data' in value)) issues.push(`${path}.data: required`);
  const evidence = value['evidence'];
  if (!Array.isArray(evidence) || evidence.length === 0) {
    issues.push(`${path}.evidence: expected non-empty array`);
  } else {
    evidence.forEach((item, index) => validateEvidence(item, `${path}.evidence[${index}]`, issues));
  }
  const limitations = value['limitations'];
  if (
    !isStringArray(limitations) ||
    limitations.length === 0 ||
    limitations.some((item) => item.trim().length === 0)
  ) {
    issues.push(`${path}.limitations: expected non-empty array of non-empty strings`);
  }
  validateMetaFields(value['meta'], `${path}.meta`, issues, false);
}

/**
 * Validate an unknown value against the result contract. Throws WardError
 * (RESULT_INVALID) listing every violated invariant; returns the value typed
 * as ToolRunResult otherwise.
 */
export function validateToolRunResult(value: unknown): ToolRunResult {
  const issues: string[] = [];
  if (!isRecord(value)) {
    throw invalidResult(['result: expected object']);
  }
  if (value['schemaVersion'] !== RESULT_SCHEMA_VERSION) {
    issues.push(`schemaVersion: expected ${RESULT_SCHEMA_VERSION}`);
  }
  validateMetaFields(value['meta'], 'meta', issues, true);
  const findings = value['findings'];
  if (!Array.isArray(findings)) {
    issues.push('findings: expected array');
  } else {
    const seen = new Set<string>();
    findings.forEach((finding, index) => {
      const path = `findings[${index}]`;
      const before = issues.length;
      validateFinding(finding, path, issues);
      if (issues.length === before && isRecord(finding) && typeof finding['id'] === 'string') {
        const id = finding['id'];
        if (seen.has(id)) issues.push(`${path}.id: duplicate finding id "${id}"`);
        seen.add(id);
      }
    });
  }
  const limitations = value['limitations'];
  if (
    !isStringArray(limitations) ||
    limitations.length === 0 ||
    limitations.some((item) => item.trim().length === 0)
  ) {
    issues.push('limitations: expected non-empty array of non-empty strings');
  }
  const summary = value['summary'];
  if (summary !== undefined && typeof summary !== 'string') {
    issues.push('summary: expected string');
  }
  const data = value['data'];
  if (data !== undefined && !isRecord(data)) {
    issues.push('data: expected object');
  }
  if (issues.length > 0) throw invalidResult(issues);
  return value as unknown as ToolRunResult;
}

/** Serialize a result to stable, canonical JSON. Validates first; throws RESULT_INVALID. */
export function serializeResult(result: ToolRunResult): string {
  const valid = validateToolRunResult(result);
  try {
    return canonicalJson(valid as unknown as JsonValue);
  } catch (error) {
    throw invalidResult([error instanceof Error ? error.message : String(error)]);
  }
}

/** Parse and validate canonical result JSON. Throws RESULT_INVALID on bad input. */
export function deserializeResult(text: string): ToolRunResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new WardError({
      code: 'RESULT_INVALID',
      message: `Result is not valid JSON: ${reason}`,
      hint: 'Pass a string produced by serializeResult() or the CLI --json output.',
      details: { issues: [`result: invalid JSON (${reason})`] },
    });
  }
  return validateToolRunResult(parsed);
}
