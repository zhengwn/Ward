import { describe, expect, it } from 'vitest';
import type { FindingDraft, JsonObject, JsonValue, Severity } from '../src/core/types.js';
import {
  FACT_KINDS,
  evaluateRules,
  type FactKind,
  type Rule,
  type RuleFact,
  type RulePack,
} from '../src/rules/index.js';
import { nginxRules } from '../src/rules/packs/server-config/nginx.js';
import { sshdRules } from '../src/rules/packs/server-config/sshd.js';
import { systemdRules } from '../src/rules/packs/server-config/systemd.js';

const FIXED_TIME = '2026-12-31T00:00:00.000Z';
const TOOL_NAME = 'server_config_audit';
const NGINX_CHECKS = [
  'weak-ssl-protocols',
  'ssl-protocols-missing',
  'weak-ssl-ciphers',
  'missing-security-headers',
  'autoindex-enabled',
  'server-tokens-enabled',
  'cors-wildcard',
  'proxy-pass-http',
  'alias-traversal-risk',
];
const SSHD_CHECKS = [
  'permit-root-login',
  'permit-empty-passwords',
  'password-authentication',
  'weak-kex',
  'weak-ciphers',
  'weak-macs',
  'max-auth-tries-high',
  'x11-forwarding',
  'allow-tcp-forwarding',
  'permit-user-environment',
];
const SYSTEMD_CHECKS = [
  'runs-as-root',
  'missing-hardening',
  'plaintext-secret',
  'dangerous-command',
];

const OUR_RULES: Rule[] = [...nginxRules, ...sshdRules, ...systemdRules];

interface ExpectedRule {
  id: string;
  severity: Severity;
  cwe: string[];
  confidence: number;
  status: 'verified' | 'unverified';
  appliesTo: FactKind;
  hints: string[];
}

const EXPECTED_RULES: ExpectedRule[] = [
  {
    id: 'server-config.nginx.weak-ssl-protocols',
    severity: 'high',
    cwe: ['CWE-327'],
    confidence: 0.95,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['ssl_protocols TLSv1.2 TLSv1.3;'],
  },
  {
    id: 'server-config.nginx.ssl-protocols-missing',
    severity: 'medium',
    cwe: ['CWE-326'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['ssl_protocols TLSv1.2 TLSv1.3;'],
  },
  {
    id: 'server-config.nginx.weak-ssl-ciphers',
    severity: 'high',
    cwe: ['CWE-327'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['ssl_ciphers'],
  },
  {
    id: 'server-config.nginx.missing-security-headers',
    severity: 'medium',
    cwe: ['CWE-693'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['add_header X-Content-Type-Options nosniff always;'],
  },
  {
    id: 'server-config.nginx.autoindex-enabled',
    severity: 'medium',
    cwe: ['CWE-548'],
    confidence: 0.95,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['autoindex off;'],
  },
  {
    id: 'server-config.nginx.server-tokens-enabled',
    severity: 'low',
    cwe: ['CWE-200'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['server_tokens off;'],
  },
  {
    id: 'server-config.nginx.cors-wildcard',
    severity: 'medium',
    cwe: ['CWE-942'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['Access-Control-Allow-Origin'],
  },
  {
    id: 'server-config.nginx.proxy-pass-http',
    severity: 'medium',
    cwe: ['CWE-319'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['proxy_pass https://upstream;'],
  },
  {
    id: 'server-config.nginx.alias-traversal-risk',
    severity: 'high',
    cwe: ['CWE-22'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    hints: ['trailing slash'],
  },
  {
    id: 'server-config.sshd.permit-root-login',
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['PermitRootLogin no'],
  },
  {
    id: 'server-config.sshd.permit-empty-passwords',
    severity: 'high',
    cwe: ['CWE-258'],
    confidence: 0.95,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['PermitEmptyPasswords no'],
  },
  {
    id: 'server-config.sshd.password-authentication',
    severity: 'medium',
    cwe: ['CWE-308'],
    confidence: 0.75,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['PasswordAuthentication no'],
  },
  {
    id: 'server-config.sshd.weak-kex',
    severity: 'medium',
    cwe: ['CWE-327'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['KexAlgorithms'],
  },
  {
    id: 'server-config.sshd.weak-ciphers',
    severity: 'medium',
    cwe: ['CWE-327'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['Ciphers chacha20-poly1305@openssh.com'],
  },
  {
    id: 'server-config.sshd.weak-macs',
    severity: 'medium',
    cwe: ['CWE-327'],
    confidence: 0.9,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['MACs hmac-sha2-256-etm@openssh.com'],
  },
  {
    id: 'server-config.sshd.max-auth-tries-high',
    severity: 'medium',
    cwe: ['CWE-307'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['MaxAuthTries 4'],
  },
  {
    id: 'server-config.sshd.x11-forwarding',
    severity: 'low',
    cwe: ['CWE-269'],
    confidence: 0.8,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['X11Forwarding no'],
  },
  {
    id: 'server-config.sshd.allow-tcp-forwarding',
    severity: 'medium',
    cwe: ['CWE-923'],
    confidence: 0.75,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['AllowTcpForwarding no'],
  },
  {
    id: 'server-config.sshd.permit-user-environment',
    severity: 'low',
    cwe: ['CWE-15'],
    confidence: 0.8,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    hints: ['PermitUserEnvironment no'],
  },
  {
    id: 'server-config.systemd.runs-as-root',
    severity: 'medium',
    cwe: ['CWE-250'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    hints: ['User=<non-root>'],
  },
  {
    id: 'server-config.systemd.missing-hardening',
    severity: 'medium',
    cwe: ['CWE-693'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    hints: ['NoNewPrivileges=yes', 'ProtectSystem=strict', 'PrivateTmp=yes', 'ProtectHome=yes'],
  },
  {
    id: 'server-config.systemd.plaintext-secret',
    severity: 'high',
    cwe: ['CWE-798'],
    confidence: 0.7,
    status: 'unverified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    hints: ['EnvironmentFile=', 'LoadCredential='],
  },
  {
    id: 'server-config.systemd.dangerous-command',
    severity: 'high',
    cwe: ['CWE-732'],
    confidence: 0.85,
    status: 'verified',
    appliesTo: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    hints: ['--privileged', 'chmod 777'],
  },
];

const OBSERVATION_IDS = new Map<string, string>();
nginxRules.forEach((rule, index) => {
  OBSERVATION_IDS.set(rule.id, `${TOOL_NAME}:obs:nginx-${index + 1}`);
});
sshdRules.forEach((rule, index) => {
  OBSERVATION_IDS.set(rule.id, `${TOOL_NAME}:obs:sshd-${index + 1}`);
});
systemdRules.forEach((rule, index) => {
  OBSERVATION_IDS.set(rule.id, `${TOOL_NAME}:obs:systemd-${index + 1}`);
});

interface FixtureSpec {
  payload: JsonObject;
  unexpected: JsonObject[];
}

const FIXTURES: Record<string, FixtureSpec> = {
  'server-config.nginx.weak-ssl-protocols': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 12,
      column: 5,
      check: 'weak-ssl-protocols',
      value: 'TLSv1, TLSv1.1',
    },
    unexpected: [{ value: null }, { value: '' }, { value: '   ' }],
  },
  'server-config.nginx.ssl-protocols-missing': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 20,
      column: 1,
      check: 'ssl-protocols-missing',
      value: null,
    },
    unexpected: [{ value: 'TLSv1.2 TLSv1.3' }],
  },
  'server-config.nginx.weak-ssl-ciphers': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 13,
      column: 5,
      check: 'weak-ssl-ciphers',
      value: 'RC4-SHA, DES-CBC3-SHA',
    },
    unexpected: [{ value: null }, { value: '' }],
  },
  'server-config.nginx.missing-security-headers': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 21,
      column: 1,
      check: 'missing-security-headers',
      value: null,
      missing: ['content-security-policy', 'x-content-type-options'],
    },
    unexpected: [{ missing: [] }, { missing: null }, { value: 'x-frame-options' }],
  },
  'server-config.nginx.autoindex-enabled': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 30,
      column: 5,
      check: 'autoindex-enabled',
      value: 'on',
    },
    unexpected: [{ value: 'off' }],
  },
  'server-config.nginx.server-tokens-enabled': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 5,
      column: 5,
      check: 'server-tokens-enabled',
      value: 'build',
    },
    unexpected: [{ value: 'off' }],
  },
  'server-config.nginx.cors-wildcard': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 34,
      column: 5,
      check: 'cors-wildcard',
      value: '*',
    },
    unexpected: [{ value: 'https://app.example.com' }],
  },
  'server-config.nginx.proxy-pass-http': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 40,
      column: 5,
      check: 'proxy-pass-http',
      value: 'http://127.0.0.1:8080/api',
    },
    unexpected: [{ value: 'https://upstream.internal/api' }, { value: null }],
  },
  'server-config.nginx.alias-traversal-risk': {
    payload: {
      file: 'nginx/nginx.conf',
      line: 45,
      column: 5,
      check: 'alias-traversal-risk',
      value: 'location /static alias /var/www/static/',
    },
    unexpected: [{ value: null }, { value: '' }],
  },
  'server-config.sshd.permit-root-login': {
    payload: {
      file: 'ssh/sshd_config',
      line: 10,
      column: 1,
      check: 'permit-root-login',
      directive: 'permitrootlogin',
      value: 'yes',
    },
    unexpected: [{ value: 'no' }],
  },
  'server-config.sshd.permit-empty-passwords': {
    payload: {
      file: 'ssh/sshd_config',
      line: 11,
      column: 1,
      check: 'permit-empty-passwords',
      directive: 'permitemptypasswords',
      value: 'yes',
    },
    unexpected: [{ value: 'no' }],
  },
  'server-config.sshd.password-authentication': {
    payload: {
      file: 'ssh/sshd_config',
      line: 12,
      column: 1,
      check: 'password-authentication',
      directive: 'passwordauthentication',
      value: 'yes',
    },
    unexpected: [{ value: 'no' }],
  },
  'server-config.sshd.weak-kex': {
    payload: {
      file: 'ssh/sshd_config',
      line: 14,
      column: 1,
      check: 'weak-kex',
      directive: 'kexalgorithms',
      value: 'diffie-hellman-group14-sha1,curve25519-sha256',
      matched: ['diffie-hellman-group14-sha1'],
    },
    unexpected: [{ matched: [] }, { matched: null }, { matched: [''] }],
  },
  'server-config.sshd.weak-ciphers': {
    payload: {
      file: 'ssh/sshd_config',
      line: 15,
      column: 1,
      check: 'weak-ciphers',
      directive: 'ciphers',
      value: 'aes128-cbc,aes256-gcm@openssh.com',
      matched: ['aes128-cbc'],
    },
    unexpected: [{ matched: [] }, { matched: null }, { matched: [''] }],
  },
  'server-config.sshd.weak-macs': {
    payload: {
      file: 'ssh/sshd_config',
      line: 16,
      column: 1,
      check: 'weak-macs',
      directive: 'macs',
      value: 'hmac-md5,hmac-sha2-256',
      matched: ['hmac-md5'],
    },
    unexpected: [{ matched: [] }, { matched: null }, { matched: [''] }],
  },
  'server-config.sshd.max-auth-tries-high': {
    payload: {
      file: 'ssh/sshd_config',
      line: 17,
      column: 1,
      check: 'max-auth-tries-high',
      directive: 'maxauthtries',
      value: '10',
    },
    unexpected: [{ value: '4' }, { value: '0' }, { value: 'abc' }],
  },
  'server-config.sshd.x11-forwarding': {
    payload: {
      file: 'ssh/sshd_config',
      line: 18,
      column: 1,
      check: 'x11-forwarding',
      directive: 'x11forwarding',
      value: 'yes',
    },
    unexpected: [{ value: 'no' }],
  },
  'server-config.sshd.allow-tcp-forwarding': {
    payload: {
      file: 'ssh/sshd_config',
      line: 19,
      column: 1,
      check: 'allow-tcp-forwarding',
      directive: 'allowtcpforwarding',
      value: 'all',
    },
    unexpected: [{ value: 'no' }, { value: 'local' }],
  },
  'server-config.sshd.permit-user-environment': {
    payload: {
      file: 'ssh/sshd_config',
      line: 20,
      column: 1,
      check: 'permit-user-environment',
      directive: 'permituserenvironment',
      value: 'yes',
    },
    unexpected: [{ value: 'no' }],
  },
  'server-config.systemd.runs-as-root': {
    payload: {
      file: 'systemd/demo.service',
      line: 8,
      column: 1,
      check: 'runs-as-root',
      unit: 'demo.service',
      value: 'root (explicit)',
    },
    unexpected: [{ value: 'www-data (explicit)' }, { value: null }],
  },
  'server-config.systemd.missing-hardening': {
    payload: {
      file: 'systemd/demo.service',
      line: 8,
      column: 1,
      check: 'missing-hardening',
      unit: 'demo.service',
      value: null,
      missing: ['NoNewPrivileges', 'ProtectSystem'],
    },
    unexpected: [{ missing: [] }, { value: 'still-bad' }],
  },
  'server-config.systemd.plaintext-secret': {
    payload: {
      file: 'systemd/demo.service',
      line: 12,
      column: 1,
      check: 'plaintext-secret',
      unit: 'demo.service',
      value: null,
      keyName: 'DB_PASSWORD',
      maskedValue: 'Supe…37',
    },
    unexpected: [
      { keyName: null },
      { maskedValue: null },
      { maskedValue: '' },
      { value: 'literal' },
    ],
  },
  'server-config.systemd.dangerous-command': {
    payload: {
      file: 'systemd/demo.service',
      line: 14,
      column: 1,
      check: 'dangerous-command',
      unit: 'demo.service',
      value: 'chmod 777',
    },
    unexpected: [{ value: 'systemctl restart app' }, { value: null }],
  },
};

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function requireRule(id: string): Rule {
  const rule = OUR_RULES.find((candidate) => candidate.id === id);
  if (rule === undefined) throw new Error(`Rule not found: ${id}`);
  return rule;
}

function requireFixture(id: string): FixtureSpec {
  const fixture = FIXTURES[id];
  if (fixture === undefined) throw new Error(`Fixture not found for rule: ${id}`);
  return fixture;
}

function kindForRule(id: string): FactKind {
  if (id.startsWith('server-config.nginx.')) return FACT_KINDS.SERVER_CONFIG_NGINX;
  if (id.startsWith('server-config.sshd.')) return FACT_KINDS.SERVER_CONFIG_SSHD;
  return FACT_KINDS.SERVER_CONFIG_SYSTEMD;
}

function checksForKind(kind: FactKind): string[] {
  if (kind === FACT_KINDS.SERVER_CONFIG_NGINX) return NGINX_CHECKS;
  if (kind === FACT_KINDS.SERVER_CONFIG_SSHD) return SSHD_CHECKS;
  return SYSTEMD_CHECKS;
}

function validFact(ruleId: string): RuleFact {
  const observationId = OBSERVATION_IDS.get(ruleId);
  if (observationId === undefined) throw new Error(`Observation id missing for rule: ${ruleId}`);
  return {
    kind: kindForRule(ruleId),
    observationId,
    data: clone(requireFixture(ruleId).payload),
  };
}

function deleteKey(data: JsonObject, key: string): JsonObject {
  const copy: Record<string, JsonValue> = { ...data };
  delete copy[key];
  return copy;
}

function wrongTypeFor(value: JsonValue): JsonValue {
  if (typeof value === 'string') return 42;
  if (typeof value === 'number') return '1';
  if (Array.isArray(value)) return 'not-an-array';
  if (typeof value === 'boolean') return 'not-a-boolean';
  return 42;
}

function malformedVariants(valid: JsonObject): Array<{ label: string; data: JsonObject }> {
  const variants: Array<{ label: string; data: JsonObject }> = [
    { label: 'empty object', data: {} },
    { label: 'wrong check type', data: { ...valid, check: 123 } },
  ];
  for (const key of Object.keys(valid)) {
    const current = valid[key] as JsonValue;
    variants.push({ label: `missing ${key}`, data: deleteKey(valid, key) });
    variants.push({
      label: `wrong type for ${key}`,
      data: { ...valid, [key]: wrongTypeFor(current) } as JsonObject,
    });
  }
  return variants;
}

function makeTestPack(): RulePack {
  return {
    id: 'server-config',
    version: '1.0.0',
    title: 'Server configuration security baseline (rules worker A subset)',
    description: 'Explicit pack for unit-testing the nginx, sshd and systemd rule modules.',
    rules: OUR_RULES,
  };
}

function makeObservation(fact: RuleFact): FindingDraft {
  return {
    id: fact.observationId,
    kind: fact.kind,
    title: 'Synthetic server-config observation',
    data: clone(fact.data),
    evidence: [
      {
        kind: 'location',
        source: typeof fact.data['file'] === 'string' ? fact.data['file'] : 'synthetic',
        location: {
          line: typeof fact.data['line'] === 'number' ? fact.data['line'] : 1,
          column: typeof fact.data['column'] === 'number' ? fact.data['column'] : 1,
        },
        snippet: 'Synthetic server-config directive line',
        note: 'Observation generated for rules worker A unit tests.',
      },
    ],
  };
}

describe('server-config rules worker A catalog invariants', () => {
  it('implements exactly 9 nginx, 10 sshd and 4 systemd rules in catalog order', () => {
    expect(nginxRules).toHaveLength(9);
    expect(sshdRules).toHaveLength(10);
    expect(systemdRules).toHaveLength(4);
    expect(OUR_RULES).toHaveLength(23);
    expect(OUR_RULES.map((rule) => rule.id)).toEqual(EXPECTED_RULES.map((entry) => entry.id));
  });

  it('has unique ids and does not own dockerfile non-root-user', () => {
    const ids = OUR_RULES.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).not.toContain('server-config.dockerfile.non-root-user');
    expect(ids.some((id) => id.includes('non-root-user'))).toBe(false);
    const allowedKinds = new Set([
      FACT_KINDS.SERVER_CONFIG_NGINX,
      FACT_KINDS.SERVER_CONFIG_SSHD,
      FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    ]);
    for (const rule of OUR_RULES) {
      expect(allowedKinds.has(rule.appliesTo as FactKind)).toBe(true);
      expect(checksForKind(rule.appliesTo as FactKind)).toBeDefined();
    }
  });

  it('matches the exact catalog metadata for every rule', () => {
    for (const expected of EXPECTED_RULES) {
      const rule = requireRule(expected.id);
      expect(rule.title.trim().length).toBeGreaterThan(0);
      expect(rule.description.trim().length).toBeGreaterThan(0);
      expect(rule.kind).toBe(expected.id);
      expect(rule.severity).toBe(expected.severity);
      expect(rule.cwe).toEqual(expected.cwe);
      expect(rule.confidence).toBe(expected.confidence);
      expect(rule.confidence).toBeGreaterThanOrEqual(0);
      expect(rule.confidence).toBeLessThanOrEqual(1);
      expect(rule.appliesTo).toBe(expected.appliesTo);
      expect(rule.verification.status).toBe(expected.status);
      expect(rule.verification.method ?? '').not.toBe('');
      expect(rule.tags).toBeDefined();
      expect(rule.tags?.length ?? 0).toBeGreaterThan(0);
      for (const tag of rule.tags ?? []) {
        expect(tag.trim().length).toBeGreaterThan(0);
      }
      expect(typeof rule.evaluate).toBe('function');
    }
  });

  it('carries CWE identifiers and matching reference links', () => {
    for (const rule of OUR_RULES) {
      expect(rule.cwe.length).toBeGreaterThan(0);
      for (const cwe of rule.cwe) {
        expect(cwe).toMatch(/^CWE-\d+$/);
        const numeric = cwe.replace('CWE-', '');
        expect(rule.remediation.links).toContain(
          `https://cwe.mitre.org/data/definitions/${numeric}.html`,
        );
      }
    }
  });

  it('has complete remediation, verification and limitation guidance with https links', () => {
    for (const expected of EXPECTED_RULES) {
      const rule = requireRule(expected.id);
      expect(rule.remediation.summary.trim().length).toBeGreaterThan(0);
      expect(rule.remediation.steps.length).toBeGreaterThan(0);
      for (const step of rule.remediation.steps) {
        expect(step.trim().length).toBeGreaterThan(0);
      }
      expect(rule.remediation.links.length).toBeGreaterThan(0);
      for (const link of rule.remediation.links) {
        expect(link.startsWith('https://')).toBe(true);
        expect(() => new URL(link)).not.toThrow();
      }
      expect(rule.limitations.length).toBeGreaterThan(0);
      for (const limitation of rule.limitations) {
        expect(limitation.trim().length).toBeGreaterThan(0);
      }
      const stepsText = rule.remediation.steps.join(' ');
      for (const hint of expected.hints) {
        expect(stepsText).toContain(hint);
      }
    }
  });
});

describe('server-config rules worker A matches', () => {
  for (const rule of OUR_RULES) {
    it(`${rule.id} matches its check and mirrors the fact payload`, () => {
      const fixture = requireFixture(rule.id);
      const fact = validFact(rule.id);
      const match = rule.evaluate(fact, { timestamp: FIXED_TIME });
      expect(match).not.toBeNull();
      expect(match?.data).toEqual(fixture.payload);
      expect(match?.data).not.toBe(fact.data);
      expect(match?.evidence).toBeUndefined();
      for (const field of Object.keys(fixture.payload)) {
        const value = fixture.payload[field];
        if (Array.isArray(value)) {
          expect(match?.data?.[field]).toEqual(value);
          expect(match?.data?.[field]).not.toBe(value);
        }
      }
      expect(fact.data).toEqual(fixture.payload);
    });
  }

  it('returns explicit copies of payload arrays', () => {
    const rule = requireRule('server-config.nginx.missing-security-headers');
    const fact = validFact(rule.id);
    const match = rule.evaluate(fact, { timestamp: FIXED_TIME });
    expect(match).not.toBeNull();
    const data = match?.data;
    expect(data).toBeDefined();
    const missing = data?.['missing'];
    expect(Array.isArray(missing)).toBe(true);
    if (Array.isArray(missing)) {
      missing.push('x-frame-options');
    }
    expect(fact.data['missing']).toEqual(['content-security-policy', 'x-content-type-options']);
  });
});

describe('server-config rules worker A non-matches', () => {
  for (const rule of OUR_RULES) {
    it(`${rule.id} returns null for different checks`, () => {
      const fact = validFact(rule.id);
      const currentCheck = fact.data['check'];
      expect(typeof currentCheck).toBe('string');
      for (const check of checksForKind(rule.appliesTo as FactKind)) {
        if (check === currentCheck) continue;
        const candidate: RuleFact = { ...fact, data: { ...fact.data, check } };
        expect(rule.evaluate(candidate, { timestamp: FIXED_TIME })).toBeNull();
      }
      const unknown: RuleFact = { ...fact, data: { ...fact.data, check: 'not-a-real-check' } };
      expect(rule.evaluate(unknown, { timestamp: FIXED_TIME })).toBeNull();
      const emptyCheck: RuleFact = { ...fact, data: { ...fact.data, check: '' } };
      expect(rule.evaluate(emptyCheck, { timestamp: FIXED_TIME })).toBeNull();
    });

    it(`${rule.id} returns null for malformed payloads and wrong field types`, () => {
      const fact = validFact(rule.id);
      const variants = malformedVariants(fact.data);
      for (const variant of variants) {
        const candidate: RuleFact = { ...fact, data: variant.data };
        expect(
          rule.evaluate(candidate, { timestamp: FIXED_TIME }),
          `${rule.id} should reject: ${variant.label}`,
        ).toBeNull();
      }
    });

    it(`${rule.id} returns null for unexpected values`, () => {
      const fact = validFact(rule.id);
      const fixture = requireFixture(rule.id);
      expect(fixture.unexpected.length).toBeGreaterThan(0);
      for (const patch of fixture.unexpected) {
        const data: JsonObject = { ...fact.data, ...patch };
        const candidate: RuleFact = { ...fact, data };
        expect(
          rule.evaluate(candidate, { timestamp: FIXED_TIME }),
          `${rule.id} should reject patch ${JSON.stringify(patch)}`,
        ).toBeNull();
      }
    });
  }
});

describe('server-config rules worker A masked secret handling', () => {
  it('preserves keyName and maskedValue and never emits the raw secret', () => {
    const rawSecret = 'SuperSecret-Value-9137';
    const rule = requireRule('server-config.systemd.plaintext-secret');
    const payload: JsonObject = {
      file: 'systemd/app.service',
      line: 12,
      column: 1,
      check: 'plaintext-secret',
      unit: 'app.service',
      value: null,
      keyName: 'DB_PASSWORD',
      maskedValue: 'Supe…37',
    };
    const fact: RuleFact = {
      kind: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
      observationId: 'server_config_audit:obs:systemd-9',
      data: clone(payload),
    };
    const match = rule.evaluate(fact, { timestamp: FIXED_TIME });
    expect(match).not.toBeNull();
    expect(match?.data).toEqual(payload);
    expect(match?.data?.['keyName']).toBe('DB_PASSWORD');
    expect(match?.data?.['maskedValue']).toBe('Supe…37');
    expect(JSON.stringify(match)).not.toContain(rawSecret);

    const observation = makeObservation(fact);
    const output = evaluateRules({
      toolName: TOOL_NAME,
      facts: [fact],
      observations: [observation],
      timestamp: FIXED_TIME,
      packs: [makeTestPack()],
    });
    expect(output.conclusions).toHaveLength(1);
    const conclusion = output.conclusions[0]!;
    expect(conclusion.data).toEqual(payload);
    expect(conclusion.data['keyName']).toBe('DB_PASSWORD');
    expect(conclusion.data['maskedValue']).toBe('Supe…37');
    expect(Object.keys(conclusion.data).sort()).toEqual([
      'check',
      'column',
      'file',
      'keyName',
      'line',
      'maskedValue',
      'unit',
      'value',
    ]);
    expect(JSON.stringify(output)).not.toContain(rawSecret);
  });
});

describe('server-config rules worker A engine integration', () => {
  it('evaluates all 23 rules through evaluateRules with explicit packs', () => {
    const pack = makeTestPack();
    const facts = OUR_RULES.map((rule) => validFact(rule.id));
    const observations = facts.map((fact) => makeObservation(fact));
    const input = {
      toolName: TOOL_NAME,
      facts,
      observations,
      timestamp: FIXED_TIME,
      packs: [pack],
    };
    const output = evaluateRules(input);

    expect(output.rulePacks).toEqual([{ id: 'server-config', version: '1.0.0' }]);
    expect(output.rulesEvaluated).toBe(23);
    expect(output.rulesMatched).toBe(23);
    expect(output.conclusions).toHaveLength(23);
    expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual(
      OUR_RULES.map((rule) => rule.id),
    );

    for (let index = 0; index < OUR_RULES.length; index += 1) {
      const rule = OUR_RULES[index]!;
      const conclusion = output.conclusions[index]!;
      const fixture = requireFixture(rule.id);
      const observation = observations[index]!;
      expect(conclusion.id).toBe(`${TOOL_NAME}:rule:${rule.id}`);
      expect(conclusion.findingType).toBe('conclusion');
      expect(conclusion.kind).toBe(rule.id);
      expect(conclusion.rule).toEqual({ id: rule.id, pack: 'server-config', version: '1.0.0' });
      expect(conclusion.severity).toBe(rule.severity);
      expect(conclusion.cwe).toEqual(rule.cwe);
      expect(conclusion.confidence).toBe(rule.confidence);
      expect(conclusion.verification).toEqual(rule.verification);
      expect(conclusion.references).toEqual([observation.id]);
      expect(conclusion.data).toEqual(fixture.payload);
      expect(conclusion.evidence).toEqual(observation.evidence);
      expect(conclusion.evidence).not.toBe(observation.evidence);
      expect(conclusion.remediation).toEqual(rule.remediation);
      expect(conclusion.limitations).toEqual(rule.limitations);
    }

    const repeated = evaluateRules(input);
    expect(JSON.stringify(repeated)).toBe(JSON.stringify(output));
  });

  it('keeps conclusion order deterministic regardless of fact input order', () => {
    const pack = makeTestPack();
    const facts = [...OUR_RULES].reverse().map((rule) => validFact(rule.id));
    const observations = facts.map((fact) => makeObservation(fact));
    const output = evaluateRules({
      toolName: TOOL_NAME,
      facts,
      observations,
      timestamp: FIXED_TIME,
      packs: [pack],
    });
    expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual(
      OUR_RULES.map((rule) => rule.id),
    );
  });

  it('supports explicit rule selection without asserting builtin pack contents', () => {
    const pack = makeTestPack();
    const facts = OUR_RULES.map((rule) => validFact(rule.id));
    const observations = facts.map((fact) => makeObservation(fact));
    const output = evaluateRules({
      toolName: TOOL_NAME,
      facts,
      observations,
      timestamp: FIXED_TIME,
      packs: [pack],
      selection: 'server-config.sshd.weak-kex',
    });
    expect(output.rulesEvaluated).toBe(1);
    expect(output.rulesMatched).toBe(1);
    expect(output.conclusions.map((conclusion) => conclusion.rule?.id)).toEqual([
      'server-config.sshd.weak-kex',
    ]);
  });

  it('produces no conclusions for malformed facts without throwing', () => {
    const pack = makeTestPack();
    const malformedFacts: RuleFact[] = [
      {
        kind: FACT_KINDS.SERVER_CONFIG_NGINX,
        observationId: 'server_config_audit:obs:nginx-bad',
        data: {},
      },
      {
        kind: FACT_KINDS.SERVER_CONFIG_SSHD,
        observationId: 'server_config_audit:obs:sshd-bad',
        data: { check: 42 },
      },
      {
        kind: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
        observationId: 'server_config_audit:obs:systemd-bad',
        data: { file: 7 },
      },
    ];
    const observations: FindingDraft[] = malformedFacts.map((fact) => ({
      id: fact.observationId,
      kind: fact.kind,
      title: 'Malformed server-config observation',
      data: fact.data,
      evidence: [
        {
          kind: 'location',
          source: 'synthetic',
          location: { line: 1, column: 1 },
        },
      ],
    }));
    const output = evaluateRules({
      toolName: TOOL_NAME,
      facts: malformedFacts,
      observations,
      timestamp: FIXED_TIME,
      packs: [pack],
    });
    expect(output.rulesMatched).toBe(0);
    expect(output.conclusions).toEqual([]);
  });
});
