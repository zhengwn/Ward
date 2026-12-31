import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../facts.js';
import type { ServerSystemdFactData } from '../../facts.js';
import type { Rule } from '../../types.js';
import { fieldBag, numberOrNull, stringOrNull } from './shared.js';

interface SystemdView {
  file: string;
  line: number;
  column: number;
  check: string;
  unit: string | null;
  value: string | null;
  missing: string[] | null;
  keyName: string | null | undefined;
  maskedValue: string | null | undefined;
}

function parseOptionalString(
  raw: Record<string, unknown>,
  key: string,
): { ok: true; value: string | null | undefined } | { ok: false } {
  if (!(key in raw)) return { ok: true, value: undefined };
  const value = raw[key];
  if (value === null || typeof value === 'string') return { ok: true, value };
  return { ok: false };
}

function parseSystemdFact(data: JsonObject): SystemdView | null {
  const raw = fieldBag<ServerSystemdFactData>(data);
  const record = raw as Record<string, unknown>;
  const file = stringOrNull(raw['file']);
  const line = numberOrNull(raw['line']);
  const column = numberOrNull(raw['column']);
  const check = stringOrNull(raw['check']);
  const unitRaw = record['unit'];
  const valueRaw = record['value'];
  if (file === null || file.length === 0) return null;
  if (line === null || line < 1) return null;
  if (column === null || column < 1) return null;
  if (check === null || check.length === 0) return null;
  if (!(unitRaw === null || typeof unitRaw === 'string')) return null;
  if (!(valueRaw === null || typeof valueRaw === 'string')) return null;

  const missingRaw = raw['missing'];
  let missing: string[] | null = null;
  if (missingRaw !== undefined) {
    if (!Array.isArray(missingRaw)) return null;
    if (!missingRaw.every((item) => typeof item === 'string' && item.length > 0)) return null;
    missing = [...(missingRaw as string[])];
  }

  const keyName = parseOptionalString(record, 'keyName');
  if (!keyName.ok) return null;
  const maskedValue = parseOptionalString(record, 'maskedValue');
  if (!maskedValue.ok) return null;

  return {
    file,
    line,
    column,
    check,
    unit: unitRaw,
    value: valueRaw,
    missing,
    keyName: keyName.value,
    maskedValue: maskedValue.value,
  };
}

function systemdData(view: SystemdView): JsonObject {
  const data: JsonObject = {
    file: view.file,
    line: view.line,
    column: view.column,
    check: view.check,
    unit: view.unit,
    value: view.value,
  };
  if (view.missing !== null) {
    data['missing'] = [...view.missing];
  }
  if (view.keyName !== undefined) {
    data['keyName'] = view.keyName;
  }
  if (view.maskedValue !== undefined) {
    data['maskedValue'] = view.maskedValue;
  }
  return data;
}

function nonEmptyString(value: string | null | undefined): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

export const systemdRules: Rule[] = [
  {
    id: 'server-config.systemd.runs-as-root',
    title: 'systemd service runs as root',
    description:
      'The unit runs its process as root, either through an explicit User=root/0 or because no User= directive is set, so any compromise gains full system privileges.',
    kind: 'server-config.systemd.runs-as-root',
    severity: 'medium',
    cwe: ['CWE-250'],
    tags: ['config', 'systemd', 'privilege'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    evaluate(fact) {
      const view = parseSystemdFact(fact.data);
      if (view === null || view.check !== 'runs-as-root') return null;
      if (!nonEmptyString(view.value)) return null;
      if (!view.value.trim().toLowerCase().startsWith('root')) return null;
      return { data: systemdData(view) };
    },
    remediation: {
      summary: 'Run the systemd service under a dedicated non-root user.',
      steps: [
        'Add or change `User=<non-root>` (and `Group=<non-root>`) in the [Service] section of the unit.',
        'Grant only the permissions the service needs; use capabilities such as `AmbientCapabilities=CAP_NET_BIND_SERVICE` instead of running as root.',
        'Run `systemd-analyze verify <unit>` and reload systemd with `systemctl daemon-reload` before restarting the service.',
      ],
      links: [
        'https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#User=',
        'https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Parsed [Service] User= directives and flagged explicit root/0 users or units with no User= directive.',
    },
    limitations: [
      'Static unit file analysis; systemd drop-ins, overrides and generators are not resolved.',
      'A service might drop privileges itself after startup; the rule reports only the configured User= value.',
    ],
  },
  {
    id: 'server-config.systemd.missing-hardening',
    title: 'systemd service is missing baseline hardening directives',
    description:
      'The [Service] section does not enable one or more recommended sandboxing directives (NoNewPrivileges, ProtectSystem, PrivateTmp, ProtectHome).',
    kind: 'server-config.systemd.missing-hardening',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['config', 'systemd', 'hardening'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    evaluate(fact) {
      const view = parseSystemdFact(fact.data);
      if (view === null || view.check !== 'missing-hardening') return null;
      if (view.value !== null) return null;
      if (view.missing === null || view.missing.length === 0) return null;
      return { data: systemdData(view) };
    },
    remediation: {
      summary: 'Enable baseline systemd sandboxing directives in the [Service] section.',
      steps: [
        'Add `NoNewPrivileges=yes` to the [Service] section.',
        'Add `ProtectSystem=strict` (or full) and make only required paths writable with `ReadWritePaths=`.',
        'Add `PrivateTmp=yes` and `ProtectHome=yes` to isolate temporary and home directories.',
      ],
      links: [
        'https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#NoNewPrivileges=',
        'https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html',
        'https://cwe.mitre.org/data/definitions/693.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Collected hardening directives from the [Service] section and listed the missing canonical directives.',
    },
    limitations: [
      'Static unit file only; drop-ins and vendor overrides are not resolved.',
      'Some services legitimately require relaxed sandboxing; review the missing list against actual service needs.',
    ],
  },
  {
    id: 'server-config.systemd.plaintext-secret',
    title: 'systemd service contains a plaintext secret',
    description:
      'A [Service] directive contains a literal credential or secret value; secrets should be loaded from protected files or a credential manager instead of unit text.',
    kind: 'server-config.systemd.plaintext-secret',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['config', 'systemd', 'secret'],
    confidence: 0.7,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    evaluate(fact) {
      const view = parseSystemdFact(fact.data);
      if (view === null || view.check !== 'plaintext-secret') return null;
      if (view.value !== null) return null;
      if (!nonEmptyString(view.keyName)) return null;
      if (!nonEmptyString(view.maskedValue)) return null;
      return { data: systemdData(view) };
    },
    remediation: {
      summary:
        'Move secrets out of the systemd unit into a protected EnvironmentFile or systemd credentials.',
      steps: [
        'Remove the literal secret from Environment= / ExecStart= in the unit and load it with `EnvironmentFile=/etc/<service>/env` (mode 0600, owned by the service user) or `LoadCredential=<name>:<path>`.',
        'Reference the credential in ExecStart with `%d/<name>` so the value never appears in the unit file.',
        'Rotate the exposed secret and reload systemd with `systemctl daemon-reload`.',
      ],
      links: [
        'https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#EnvironmentFile=',
        'https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Credentials',
        'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/798.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Heuristic scan of [Service] directive values (Environment=, ExecStart*) for literal secret-looking values; only the key name and masked value are recorded.',
    },
    limitations: [
      'Heuristic pattern matching can flag placeholders or non-secret constants; confirm the value is a real credential before rotating.',
      'Only unit file text is scanned; values from EnvironmentFile= files or credential stores are not inspected.',
      'The raw value is never emitted; the finding carries only the masked value and key name.',
    ],
  },
  {
    id: 'server-config.systemd.dangerous-command',
    title: 'systemd service runs a dangerous command',
    description:
      'An ExecStart* directive uses --privileged or chmod 777, granting excessive privileges or world-writable permissions.',
    kind: 'server-config.systemd.dangerous-command',
    severity: 'high',
    cwe: ['CWE-732'],
    tags: ['config', 'systemd', 'command'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SYSTEMD,
    evaluate(fact) {
      const view = parseSystemdFact(fact.data);
      if (view === null || view.check !== 'dangerous-command') return null;
      if (!nonEmptyString(view.value)) return null;
      const normalized = view.value.trim().toLowerCase();
      const matchedPhrase =
        normalized === '--privileged' || /^chmod\s+(?:-[a-z]+\s+)*0?777$/.test(normalized);
      if (!matchedPhrase) return null;
      return { data: systemdData(view) };
    },
    remediation: {
      summary:
        'Avoid --privileged execution and world-writable chmod 777 permissions in service commands.',
      steps: [
        'Replace `--privileged` with the minimal specific capabilities the process requires (for example `AmbientCapabilities=CAP_NET_BIND_SERVICE`).',
        'Replace `chmod 777` with restrictive permissions such as `chmod 750` or `chmod 700` owned by the correct user and group.',
        'Set permissions at install time or in a hardened entrypoint rather than in ExecStart=, then reload systemd.',
      ],
      links: [
        'https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#ExecStart=',
        'https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Capabilities',
        'https://cwe.mitre.org/data/definitions/732.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Scanned ExecStart/ExecStartPre/ExecStartPost directive values for --privileged and chmod 777 patterns.',
    },
    limitations: [
      'Static unit file text only; wrapper scripts and commands executed by the service are not inspected.',
      'Drop-ins and overrides are not resolved; a later override might replace the flagged command.',
    ],
  },
];
