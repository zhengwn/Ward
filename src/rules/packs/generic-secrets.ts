import type { JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../facts.js';
import type { GenericSecretFactData } from '../facts.js';
import type { RuleMatch, RulePack } from '../types.js';

/**
 * Runtime shape guards for generic.secret fact payloads. Rules are pure and
 * must return null instead of throwing when a fact payload is missing fields.
 */

type FieldBag<T> = Partial<Record<keyof T, unknown>>;

function fieldBag<T>(data: JsonObject): FieldBag<T> {
  return data as unknown as FieldBag<T>;
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function booleanOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

interface GenericSecretView {
  patternId: string | null;
  category: string | null;
  label: string | null;
  maskedValue: string | null;
  offset: number | null;
  length: number | null;
  line: number | null;
  column: number | null;
  binary: boolean | null;
  keyName: string | null;
}

function parseSecret(fact: { data: JsonObject }): GenericSecretView {
  const raw = fieldBag<GenericSecretFactData>(fact.data);
  return {
    patternId: stringOrNull(raw['patternId']),
    category: stringOrNull(raw['category']),
    label: stringOrNull(raw['label']),
    maskedValue: stringOrNull(raw['maskedValue']),
    offset: numberOrNull(raw['offset']),
    length: numberOrNull(raw['length']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    binary: booleanOrNull(raw['binary']),
    keyName: stringOrNull(raw['keyName']),
  };
}

/**
 * Deterministic, masked-only conclusion context shared by the generic-secrets
 * rules. Only masked metadata copied from the observation fact is included;
 * raw secret values are never present in facts or conclusions.
 */
function secretMatch(data: GenericSecretView): RuleMatch {
  const result: JsonObject = {
    patternId: data.patternId,
    category: data.category,
    label: data.label,
    maskedValue: data.maskedValue,
    offset: data.offset,
    length: data.length,
    binary: data.binary,
  };
  if (data.keyName !== null) result['keyName'] = data.keyName;
  if (data.line !== null) result['line'] = data.line;
  if (data.column !== null) result['column'] = data.column;
  return { data: result };
}

/** Deterministic generic file secret rule pack. */
export const genericSecretsRulePack: RulePack = {
  id: 'generic-secrets',
  version: '1.0.0',
  title: 'Generic file secret scan baseline',
  description:
    'Deterministic baseline rules over masked generic_secret_scan observations for private key blocks, cloud provider keys, access tokens and generic sensitive-key assignments found in arbitrary local files.',
  rules: [
    {
      id: 'generic-secrets.private-key',
      title: 'Private key material found in file',
      description:
        'A private key block (for example an RSA, EC, OpenSSH or PKCS#8 private key) was detected by the generic file secret scan. Private keys must never be stored in plain files, logs, backups or build artifacts.',
      kind: 'generic-secrets.private-key',
      severity: 'high',
      cwe: ['CWE-321'],
      tags: ['generic-secrets', 'secret', 'private-key'],
      confidence: 0.75,
      appliesTo: FACT_KINDS.GENERIC_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'private-key') return null;
        if (data.maskedValue === null || data.maskedValue.trim().length === 0) return null;
        return secretMatch(data);
      },
      remediation: {
        summary:
          'Remove the private key from the scanned file, treat the key as compromised and rotate it, then move key material to an encrypted secret store.',
        steps: [
          'Revoke and reissue the key pair whose private key was exposed; assume the key is compromised even if it appeared only in a log, backup or build artifact.',
          'Purge the key from the affected file, version history, caches and any copies or backups found during triage.',
          'Load signing or decryption keys at runtime from a dedicated secret store or hardware-backed key service instead of plain files.',
          'Add a pre-commit or CI secret scan so private key material cannot be committed or written into artifacts again.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/321.html',
          'https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched the private key block header (-----BEGIN ... PRIVATE KEY-----) in scanned file bytes with the curated detector; the key is masked and never validated.',
      },
      limitations: [
        'Pattern-based detection: any "-----BEGIN ... PRIVATE KEY-----" header is flagged even when the block is an example, a test fixture or a placeholder with no usable key material.',
        'Adjacent unterminated PEM headers separated only by whitespace are merged into one observation by the scanner; the value is never parsed, validated or used.',
        'Only bytes read within the requested scan range/window are covered; keys encoded, compressed, encrypted or stored without a PEM header are not detected.',
      ],
    },
    {
      id: 'generic-secrets.cloud-key',
      title: 'Cloud provider access key found in file',
      description:
        'A cloud provider access key (for example an AWS access key id, Google API key or Stripe live key) was detected by the generic file secret scan. Such identifiers are high-value credentials when not restricted to public client use.',
      kind: 'generic-secrets.cloud-key',
      severity: 'high',
      cwe: ['CWE-798'],
      tags: ['generic-secrets', 'secret', 'credential'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.GENERIC_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'cloud-key') return null;
        if (data.maskedValue === null || data.maskedValue.trim().length === 0) return null;
        return secretMatch(data);
      },
      remediation: {
        summary:
          'Remove the cloud credential from the scanned file, revoke it in the provider console and replace it with a runtime secret or short-lived scoped credential.',
        steps: [
          'Deactivate the exposed access key in the cloud IAM console and review audit logs for unauthorized use.',
          'Remove the key from the file, logs, backups and version history, then rotate it to a fresh credential stored outside the repository.',
          'Where the credential is meant for public client use, restrict it by referrer, origin or scope and treat it as non-secret configuration.',
          'Use short-lived credentials or workload identity instead of long-lived static keys where possible.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched curated cloud provider key patterns (AWS access key id, Google API key, Stripe live key) in scanned file bytes; only the masked value is recorded and the credential is never validated or used.',
      },
      limitations: [
        'Pattern-based heuristic: a matching token may be a test key, public client key or placeholder, and the credential is never used or validated.',
        'A key may be intentionally restricted for client use (for example an API key limited by HTTP referrer), which still warrants review but is not automatically a breach.',
        'Keys fetched at runtime, split across chunks beyond the scan window or transformed/encoded are not detected.',
      ],
    },
    {
      id: 'generic-secrets.token',
      title: 'Access token found in file',
      description:
        'A bearer or API token (for example a GitHub token, Slack token, JWT or generic token-like secret) was detected by the generic file secret scan. Tokens embedded in files, logs or artifacts can grant access to the issuing service.',
      kind: 'generic-secrets.token',
      severity: 'high',
      cwe: ['CWE-798'],
      tags: ['generic-secrets', 'secret', 'token'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.GENERIC_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'token') return null;
        if (data.maskedValue === null || data.maskedValue.trim().length === 0) return null;
        return secretMatch(data);
      },
      remediation: {
        summary:
          'Revoke the exposed token, remove it from the scanned file and replace it with a short-lived token or runtime secret lookup.',
        steps: [
          'Revoke the token with the issuing provider (for example GitHub, Slack or Stripe) and review its recent usage for abuse.',
          'Remove the token from the file, logs, backups and version history; never store live tokens in plain files or artifacts.',
          'Issue short-lived, least-privilege tokens from a backend or secret manager instead of embedding static tokens.',
          'Add a secret scanner to pre-commit hooks and CI to catch future token leaks.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched curated token patterns (provider API tokens and JWT structure) in scanned file bytes; the token is masked and never validated or used.',
      },
      limitations: [
        'Pattern-based heuristic: test tokens, public identifiers and example strings can match the same patterns, and the token is never used or validated.',
        'A JWT is flagged by structure only; whether it carries sensitive claims, is expired or is long-lived is not evaluated.',
        'Tokens obtained at runtime, split across chunks beyond the scan window or transformed/encoded are not detected.',
      ],
    },
    {
      id: 'generic-secrets.generic-assignment',
      title: 'Sensitive-key assignment with a literal secret found in file',
      description:
        'A sensitive key such as api_key, token, secret, password or client_secret was assigned a non-placeholder literal value in the scanned file (benign identifier-like or same-key values such as a plain authentication/password word are filtered out). Although heuristic, such assignments often indicate embedded credentials that should be reviewed and rotated.',
      kind: 'generic-secrets.generic-assignment',
      severity: 'medium',
      cwe: ['CWE-798'],
      tags: ['generic-secrets', 'secret', 'heuristic'],
      confidence: 0.5,
      appliesTo: FACT_KINDS.GENERIC_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'generic') return null;
        if (data.maskedValue === null || data.maskedValue.trim().length === 0) return null;
        // Short or brief values are masked as <redacted> by the scanner and
        // remain observations only; do not elevate them to conclusions.
        if (data.maskedValue === '<redacted>') return null;
        return secretMatch(data);
      },
      remediation: {
        summary:
          'Confirm whether the assigned value is a real credential, rotate it if so, and move secrets out of plain files into a secret manager or environment injection.',
        steps: [
          'Inspect the flagged occurrence and confirm whether the assigned value is a real credential; rotate it if it is.',
          'Replace hardcoded values with runtime configuration loaded from a secret manager or environment injection.',
          'Keep examples and defaults as obvious placeholders and never store live credentials in logs, dumps or configuration files.',
          'Add a secret scanner to pre-commit hooks and CI to catch future hardcoded credentials.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://12factor.net/config',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched a sensitive-key assignment (quoted or unquoted key/value) detected by generic_secret_scan; only the masked value is recorded and the value is never validated or used.',
      },
      limitations: [
        'Heuristic pattern with a moderate false-positive rate: configuration keys, example values and non-secret constants assigned to sensitive names can match.',
        'Short values masked as <redacted> are intentionally not elevated to conclusions by this rule; inspect the backing observation manually.',
        'Placeholders, environment references (${...}, $(...), $VAR), numeric/boolean unquoted values, already-masked values and long benign identifier-like or same-key values (for example authentication, document.cookie, password) are filtered by the detector, but test fixtures and documentation examples can still be reported.',
        'The value is masked and never validated against any service.',
      ],
    },
  ],
};
