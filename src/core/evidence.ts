import { WardError } from './errors.js';
import type { JsonValue, ToolRunResult } from './types.js';

export const RESULT_SCHEMA_VERSION = 1 as const;

export const EVIDENCE_KINDS = [
  'file',
  'string',
  'address',
  'json',
  'location',
  'http',
  'tls',
] as const;
export const FINDING_TYPES = ['observation', 'conclusion'] as const;
export const VERIFICATION_STATUSES = ['unverified', 'verified', 'refuted'] as const;
export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export const CWE_ID_PATTERN = /^CWE-[1-9][0-9]*$/;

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
    if (text === undefined)
      throw new TypeError('Value of type ' + type + ' is not JSON-serializable');
    return text;
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  if (type === 'object') {
    const record = value as Record<string, JsonValue | undefined>;
    const keys = Object.keys(record).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const entry = record[key];
      if (entry === undefined) continue;
      parts.push(JSON.stringify(key) + ':' + canonicalJson(entry));
    }
    return '{' + parts.join(',') + '}';
  }
  throw new TypeError('Value of type ' + type + ' is not JSON-serializable');
}

type JsonRecord = Record<string, unknown>;

const TARGET_REF_KEYS = ['path', 'kind', 'adapter', 'sizeBytes', 'sha256'] as const;
const FINDING_META_KEYS = ['target', 'tool', 'adapter', 'timestamp'] as const;
const RESULT_META_KEYS = [
  'target',
  'tool',
  'adapter',
  'timestamp',
  'wardVersion',
  'durationMs',
] as const;
const EVIDENCE_KEYS = [
  'kind',
  'source',
  'offset',
  'length',
  'address',
  'location',
  'snippet',
  'note',
  'extra',
] as const;
const LOCATION_KEYS = ['line', 'column'] as const;
const VERIFICATION_KEYS = ['status', 'method', 'notes'] as const;
const REMEDIATION_KEYS = ['summary', 'steps', 'links'] as const;
const RULE_KEYS = ['id', 'pack', 'version'] as const;
const FINDING_KEYS = [
  'id',
  'findingType',
  'kind',
  'title',
  'summary',
  'data',
  'evidence',
  'limitations',
  'confidence',
  'cwe',
  'tags',
  'verification',
  'references',
  'severity',
  'remediation',
  'rule',
  'meta',
] as const;
const RESULT_KEYS = [
  'schemaVersion',
  'meta',
  'findings',
  'limitations',
  'summary',
  'data',
] as const;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function isNonEmptyStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.length > 0 && value.every((item) => isNonEmptyString(item));
}

/** Deep JSON equality via canonical serialization; non-JSON values never compare equal. */
function canonicalEquals(a: unknown, b: unknown): boolean {
  try {
    return canonicalJson(a as JsonValue) === canonicalJson(b as JsonValue);
  } catch {
    return false;
  }
}

const ISO_TIMESTAMP = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,3})?Z$/;

function isTimestamp(value: unknown): value is string {
  return typeof value === 'string' && ISO_TIMESTAMP.test(value) && !Number.isNaN(Date.parse(value));
}

function checkKeys(
  record: JsonRecord,
  allowed: readonly string[],
  path: string,
  issues: string[],
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (!allowedSet.has(key)) issues.push(path + '.' + key + ': unexpected property');
  }
}

function invalidResult(issues: string[]): WardError {
  const count = issues.length;
  return new WardError({
    code: 'RESULT_INVALID',
    message:
      'Result does not satisfy the Ward result contract (' +
      count +
      ' issue' +
      (count === 1 ? '' : 's') +
      ')',
    hint: 'Fix the producing adapter or runner so every finding has evidence, limitations and meta (target/tool/adapter/timestamp), and see docs/evidence-contract.md.',
    details: { issues },
  });
}

function validateTargetRef(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(path + ': expected object');
    return;
  }
  checkKeys(value, TARGET_REF_KEYS, path, issues);
  if (!isNonEmptyString(value['path'])) issues.push(path + '.path: expected non-empty string');
  if (!isNonEmptyString(value['kind'])) issues.push(path + '.kind: expected non-empty string');
  if (!isNonEmptyString(value['adapter'])) {
    issues.push(path + '.adapter: expected non-empty string');
  }
  const sizeBytes = value['sizeBytes'];
  if (sizeBytes !== undefined && !isNonNegativeInteger(sizeBytes)) {
    issues.push(path + '.sizeBytes: expected non-negative integer');
  }
  const sha256 = value['sha256'];
  if (sha256 !== undefined && !(typeof sha256 === 'string' && /^[0-9a-f]{64}$/.test(sha256))) {
    issues.push(path + '.sha256: expected lowercase hex SHA-256');
  }
}

function validateMetaFields(
  value: unknown,
  path: string,
  issues: string[],
  resultLevel: boolean,
): void {
  if (!isRecord(value)) {
    issues.push(path + ': expected object');
    return;
  }
  checkKeys(value, resultLevel ? RESULT_META_KEYS : FINDING_META_KEYS, path, issues);
  validateTargetRef(value['target'], path + '.target', issues);
  if (!isNonEmptyString(value['tool'])) issues.push(path + '.tool: expected non-empty string');
  if (!isNonEmptyString(value['adapter'])) {
    issues.push(path + '.adapter: expected non-empty string');
  }
  if (!isTimestamp(value['timestamp'])) {
    issues.push(path + '.timestamp: expected ISO-8601 UTC timestamp');
  }
  if (resultLevel) {
    if (!isNonEmptyString(value['wardVersion'])) {
      issues.push(path + '.wardVersion: expected non-empty string');
    }
    const durationMs = value['durationMs'];
    if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0) {
      issues.push(path + '.durationMs: expected non-negative finite number');
    }
  }
}

function validateEvidence(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(path + ': expected object');
    return;
  }
  checkKeys(value, EVIDENCE_KEYS, path, issues);
  const kind = value['kind'];
  if (typeof kind !== 'string' || !(EVIDENCE_KINDS as readonly string[]).includes(kind)) {
    issues.push(path + '.kind: expected one of ' + EVIDENCE_KINDS.join(', '));
  }
  if (!isNonEmptyString(value['source'])) issues.push(path + '.source: expected non-empty string');
  const offset = value['offset'];
  if (offset !== undefined && !isNonNegativeInteger(offset)) {
    issues.push(path + '.offset: expected non-negative integer');
  }
  const length = value['length'];
  if (length !== undefined && !isNonNegativeInteger(length)) {
    issues.push(path + '.length: expected non-negative integer');
  }
  const address = value['address'];
  if (address !== undefined && !(typeof address === 'string' && /^0x[0-9a-fA-F]+$/.test(address))) {
    issues.push(path + '.address: expected hex string such as "0x401000"');
  }
  const location = value['location'];
  if (location !== undefined) {
    if (!isRecord(location)) {
      issues.push(path + '.location: expected object');
    } else {
      checkKeys(location, LOCATION_KEYS, path + '.location', issues);
      const line = location['line'];
      const column = location['column'];
      if (typeof line !== 'number' || !Number.isInteger(line) || line < 1) {
        issues.push(path + '.location.line: expected integer >= 1');
      }
      if (typeof column !== 'number' || !Number.isInteger(column) || column < 1) {
        issues.push(path + '.location.column: expected integer >= 1');
      }
    }
  }
  const snippet = value['snippet'];
  if (snippet !== undefined && typeof snippet !== 'string') {
    issues.push(path + '.snippet: expected string');
  }
  const note = value['note'];
  if (note !== undefined && typeof note !== 'string') {
    issues.push(path + '.note: expected string');
  }
  const extra = value['extra'];
  if (extra !== undefined && !isRecord(extra)) {
    issues.push(path + '.extra: expected object');
  }
}

function validateVerification(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(path + ': expected object');
    return;
  }
  checkKeys(value, VERIFICATION_KEYS, path, issues);
  const status = value['status'];
  if (
    typeof status !== 'string' ||
    !(VERIFICATION_STATUSES as readonly string[]).includes(status)
  ) {
    issues.push(path + '.status: expected one of ' + VERIFICATION_STATUSES.join(', '));
  }
  const method = value['method'];
  if (method !== undefined && typeof method !== 'string') {
    issues.push(path + '.method: expected string');
  }
  const notes = value['notes'];
  if (notes !== undefined && typeof notes !== 'string') {
    issues.push(path + '.notes: expected string');
  }
}

function validateRemediation(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(path + ': expected object');
    return;
  }
  checkKeys(value, REMEDIATION_KEYS, path, issues);
  if (!isNonEmptyString(value['summary'])) {
    issues.push(path + '.summary: expected non-empty string');
  }
  const steps = value['steps'];
  if (steps !== undefined && !isNonEmptyStringArray(steps)) {
    issues.push(path + '.steps: expected non-empty array of non-empty strings');
  }
  const links = value['links'];
  if (links !== undefined && !isNonEmptyStringArray(links)) {
    issues.push(path + '.links: expected non-empty array of non-empty strings');
  }
}

function validateRuleRef(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(path + ': expected object');
    return;
  }
  checkKeys(value, RULE_KEYS, path, issues);
  for (const key of RULE_KEYS) {
    if (!isNonEmptyString(value[key])) {
      issues.push(path + '.' + key + ': expected non-empty string');
    }
  }
}

function validateFinding(value: unknown, path: string, issues: string[]): void {
  if (!isRecord(value)) {
    issues.push(path + ': expected object');
    return;
  }
  checkKeys(value, FINDING_KEYS, path, issues);
  if (!isNonEmptyString(value['id'])) issues.push(path + '.id: expected non-empty string');
  const findingType = value['findingType'];
  if (
    typeof findingType !== 'string' ||
    !(FINDING_TYPES as readonly string[]).includes(findingType)
  ) {
    issues.push(path + '.findingType: expected one of ' + FINDING_TYPES.join(', '));
  }
  if (!isNonEmptyString(value['kind'])) issues.push(path + '.kind: expected non-empty string');
  if (!isNonEmptyString(value['title'])) issues.push(path + '.title: expected non-empty string');
  const summary = value['summary'];
  if (summary !== undefined && typeof summary !== 'string') {
    issues.push(path + '.summary: expected string');
  }
  if (!('data' in value)) issues.push(path + '.data: required');
  const evidence = value['evidence'];
  if (!Array.isArray(evidence) || evidence.length === 0) {
    issues.push(path + '.evidence: expected non-empty array');
  } else {
    evidence.forEach((item, index) =>
      validateEvidence(item, path + '.evidence[' + index + ']', issues),
    );
  }
  if (!isNonEmptyStringArray(value['limitations'])) {
    issues.push(path + '.limitations: expected non-empty array of non-empty strings');
  }
  const confidence = value['confidence'];
  if (
    confidence !== undefined &&
    !(
      typeof confidence === 'number' &&
      Number.isFinite(confidence) &&
      confidence >= 0 &&
      confidence <= 1
    )
  ) {
    issues.push(path + '.confidence: expected number between 0 and 1');
  }
  const cwe = value['cwe'];
  if (cwe !== undefined) {
    if (!Array.isArray(cwe) || cwe.length === 0) {
      issues.push(path + '.cwe: expected non-empty array');
    } else {
      const seenCwe = new Set<string>();
      cwe.forEach((item, index) => {
        if (typeof item !== 'string' || !CWE_ID_PATTERN.test(item)) {
          issues.push(path + '.cwe[' + index + ']: expected CWE identifier like "CWE-79"');
        } else if (seenCwe.has(item)) {
          issues.push(path + '.cwe[' + index + ']: duplicate CWE identifier "' + item + '"');
        } else {
          seenCwe.add(item);
        }
      });
    }
  }
  const tags = value['tags'];
  if (tags !== undefined && !isNonEmptyStringArray(tags)) {
    issues.push(path + '.tags: expected non-empty array of non-empty strings');
  }
  const verification = value['verification'];
  if (verification !== undefined) {
    validateVerification(verification, path + '.verification', issues);
  }
  const references = value['references'];
  if (references !== undefined && !isNonEmptyStringArray(references)) {
    issues.push(path + '.references: expected non-empty array of finding ids');
  }
  const severity = value['severity'];
  if (
    severity !== undefined &&
    (typeof severity !== 'string' || !(SEVERITIES as readonly string[]).includes(severity))
  ) {
    issues.push(path + '.severity: expected one of ' + SEVERITIES.join(', '));
  }
  const remediation = value['remediation'];
  if (remediation !== undefined) {
    validateRemediation(remediation, path + '.remediation', issues);
  }
  const rule = value['rule'];
  if (rule !== undefined) {
    validateRuleRef(rule, path + '.rule', issues);
  }
  if (findingType === 'conclusion') {
    if (confidence === undefined) {
      issues.push(path + '.confidence: required when findingType is "conclusion"');
    }
    if (references === undefined) {
      issues.push(path + '.references: required when findingType is "conclusion"');
    }
  }
  if (rule !== undefined) {
    if (findingType !== 'conclusion') {
      issues.push(path + '.findingType: rule conclusions require findingType "conclusion"');
    }
    if (severity === undefined) {
      issues.push(path + '.severity: rule conclusions require severity');
    }
    if (cwe === undefined) {
      issues.push(path + '.cwe: rule conclusions require cwe');
    }
    if (remediation === undefined) {
      issues.push(path + '.remediation: rule conclusions require remediation');
    }
    if (verification === undefined) {
      issues.push(path + '.verification: rule conclusions require verification');
    }
  }
  validateMetaFields(value['meta'], path + '.meta', issues, false);
}

/**
 * Validate an unknown value against the result contract. Throws WardError
 * (RESULT_INVALID) listing every violated invariant; returns the value typed
 * as ToolRunResult otherwise. The structural rules mirror
 * schema/ward-result.schema.json; the validator additionally enforces the
 * semantic rules JSON Schema cannot express: unique finding ids, same-result
 * observation references for rule conclusions, meta.target.adapter === meta.adapter,
 * and every finding's meta matching the result meta.
 */
export function validateToolRunResult(value: unknown): ToolRunResult {
  const issues: string[] = [];
  if (!isRecord(value)) {
    throw invalidResult(['result: expected object']);
  }
  checkKeys(value, RESULT_KEYS, 'result', issues);
  if (value['schemaVersion'] !== RESULT_SCHEMA_VERSION) {
    issues.push('schemaVersion: expected ' + RESULT_SCHEMA_VERSION);
  }
  validateMetaFields(value['meta'], 'meta', issues, true);
  const resultMeta = value['meta'];
  if (
    isRecord(resultMeta) &&
    isRecord(resultMeta['target']) &&
    isNonEmptyString(resultMeta['target']['adapter']) &&
    isNonEmptyString(resultMeta['adapter']) &&
    resultMeta['target']['adapter'] !== resultMeta['adapter']
  ) {
    issues.push(
      'meta.target.adapter: must equal meta.adapter ("' +
        resultMeta['target']['adapter'] +
        '" != "' +
        resultMeta['adapter'] +
        '")',
    );
  }
  const findings = value['findings'];
  if (!Array.isArray(findings)) {
    issues.push('findings: expected array');
  } else {
    const typesById = new Map<string, unknown>();
    findings.forEach((finding, index) => {
      const path = 'findings[' + index + ']';
      validateFinding(finding, path, issues);
      if (isRecord(resultMeta) && isRecord(finding) && isRecord(finding['meta'])) {
        const findingMeta = finding['meta'];
        const resultTarget = resultMeta['target'];
        const findingTarget = findingMeta['target'];
        if (
          isRecord(resultTarget) &&
          isRecord(findingTarget) &&
          !canonicalEquals(resultTarget, findingTarget)
        ) {
          issues.push(path + '.meta.target: must equal meta.target');
        }
        if (findingMeta['tool'] !== resultMeta['tool']) {
          issues.push(path + '.meta.tool: must equal meta.tool');
        }
        if (findingMeta['adapter'] !== resultMeta['adapter']) {
          issues.push(path + '.meta.adapter: must equal meta.adapter');
        }
        if (findingMeta['timestamp'] !== resultMeta['timestamp']) {
          issues.push(path + '.meta.timestamp: must equal meta.timestamp');
        }
      }
      // Unrelated field errors must not hide an id from duplicate or reference checks.
      if (isRecord(finding) && isNonEmptyString(finding['id'])) {
        const id = finding['id'];
        if (typesById.has(id)) issues.push(path + '.id: duplicate finding id "' + id + '"');
        typesById.set(id, finding['findingType']);
      }
    });
    // Resolve after indexing so forward references work. Analyst conclusions
    // may cite observations from other results and cannot be resolved here.
    findings.forEach((finding, index) => {
      if (!isRecord(finding) || finding['rule'] === undefined) return;
      const references = finding['references'];
      if (!isNonEmptyStringArray(references)) return;
      references.forEach((id, position) => {
        if (typesById.get(id) !== 'observation') {
          issues.push(
            `findings[${index}].references[${position}]: rule conclusions must reference an observation in the same result`,
          );
        }
      });
    });
  }
  if (!isNonEmptyStringArray(value['limitations'])) {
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
      message: 'Result is not valid JSON: ' + reason,
      hint: 'Pass a string produced by serializeResult() or the CLI --json output.',
      details: { issues: ['result: invalid JSON (' + reason + ')'] },
    });
  }
  return validateToolRunResult(parsed);
}
