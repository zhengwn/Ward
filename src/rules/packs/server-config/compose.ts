import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../facts.js';
import type { ServerComposeFactData } from '../../facts.js';
import type { Rule, RuleMatch } from '../../types.js';
import { fieldBag, isRecord, numberOrNull, optionalString, stringOrNull } from './shared.js';

/**
 * Runtime guards and normalized payload views for server-config.compose facts.
 * Rules are pure and must return null instead of throwing when a fact payload
 * is malformed or has the wrong field types.
 */

interface ComposeView {
  file: string;
  line: number;
  column: number;
  service: string;
  check: string;
  value: string | null;
  keyName: string | null | undefined;
  maskedValue: string | null | undefined;
}

function parseComposeFact(fact: { kind: string; data: JsonObject }): ComposeView | null {
  if (fact.kind !== FACT_KINDS.SERVER_CONFIG_COMPOSE) return null;
  if (!isRecord(fact.data)) return null;
  const raw = fieldBag<ServerComposeFactData>(fact.data);
  const file = stringOrNull(raw['file']);
  const line = numberOrNull(raw['line']);
  const column = numberOrNull(raw['column']);
  const service = stringOrNull(raw['service']);
  const check = stringOrNull(raw['check']);
  if (file === null || line === null || column === null || service === null || check === null) {
    return null;
  }
  const valueRaw = raw['value'];
  if (valueRaw !== null && typeof valueRaw !== 'string') return null;
  const keyName = optionalString(raw as Record<string, unknown>, 'keyName');
  if (!keyName.ok) return null;
  const maskedValue = optionalString(raw as Record<string, unknown>, 'maskedValue');
  if (!maskedValue.ok) return null;
  return {
    file,
    line,
    column,
    service,
    check,
    value: valueRaw,
    keyName: keyName.value,
    maskedValue: maskedValue.value,
  };
}

function composeMatch(data: ComposeView): RuleMatch {
  const result: JsonObject = {
    file: data.file,
    line: data.line,
    column: data.column,
    service: data.service,
    check: data.check,
    value: data.value,
  };
  if (data.keyName !== undefined) result['keyName'] = data.keyName;
  if (data.maskedValue !== undefined) result['maskedValue'] = data.maskedValue;
  return { data: result };
}

function evaluateComposeCheck(
  fact: { kind: string; data: JsonObject },
  check: string,
): RuleMatch | null {
  const data = parseComposeFact(fact);
  if (data === null) return null;
  if (data.check !== check) return null;
  return composeMatch(data);
}

/** Deterministic Docker Compose rules (catalog rows 31-38). */
export const composeRules: Rule[] = [
  {
    id: 'server-config.compose.privileged',
    title: 'Compose service runs in privileged mode',
    description:
      'A Compose service sets privileged: true, giving the container all capabilities and host device access. This weakens container isolation and increases the impact of a compromise.',
    kind: 'server-config.compose.privileged',
    severity: 'high',
    cwe: ['CWE-250'],
    tags: ['server-config', 'compose', 'privileged'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    evaluate(fact) {
      return evaluateComposeCheck(fact, 'privileged');
    },
    remediation: {
      summary:
        'Disable privileged mode and grant only the specific capabilities or devices the service needs.',
      steps: [
        'Set `privileged: false` on the service (or remove the key) instead of `privileged: true`.',
        'Grant only the required Linux capabilities with `cap_add` and drop all others with `cap_drop: [ALL]`.',
        'Map only the specific host devices the service needs (for example under `devices:`) rather than running privileged.',
        'Re-test the service without privileged mode and address the specific permission error with a narrower setting.',
      ],
      links: [
        'https://docs.docker.com/reference/compose-file/services/#privileged',
        'https://docs.docker.com/reference/cli/docker/container/run/#runtime-privilege-and-linux-capabilities',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Inspected the service mapping for `privileged: true` in the Compose file.',
    },
    limitations: [
      'Static YAML inspection only: overrides from other Compose files, `extends` or environment substitution are not resolved.',
      'Whether the deployed orchestrator enforces additional restrictions on the service is not verified.',
      'Runtime modifications applied through "docker compose run" flags are not visible to this rule.',
    ],
  },
  {
    id: 'server-config.compose.root-user',
    title: 'Compose service runs as root',
    description:
      'A Compose service sets `user` to root or uid 0 (or root:...), so the container process runs with root privileges inside the container.',
    kind: 'server-config.compose.root-user',
    severity: 'medium',
    cwe: ['CWE-250'],
    tags: ['server-config', 'compose', 'user'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    evaluate(fact) {
      return evaluateComposeCheck(fact, 'root-user');
    },
    remediation: {
      summary: 'Run the Compose service as a dedicated non-root user instead of root.',
      steps: [
        'Set a non-root user on the service, for example `user: "10001:10001"`.',
        'Create the matching user and ownership in the image (for example `useradd --uid 10001` and `COPY --chown=10001:10001`).',
        'Remove explicit `user: root` or `user: "0"` overrides and rely on the image USER only when it is non-root.',
        'Verify that mounted volumes and ports work for the unprivileged uid before deploying.',
      ],
      links: [
        'https://docs.docker.com/reference/compose-file/services/#user',
        'https://docs.docker.com/build/building/best-practices/#user',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected the service `user` value for root, uid 0 or a root-prefixed user specification.',
    },
    limitations: [
      'Static YAML inspection only: the image USER instruction and Compose overrides from other files are not resolved.',
      'Whether the process drops privileges after startup is not analyzed.',
      'Unrecognized user string formats are left to the analyzer and may not be reported.',
    ],
  },
  {
    id: 'server-config.compose.docker-sock',
    title: 'Compose service mounts the Docker socket',
    description:
      'A Compose service mounts docker.sock from the host. A process with access to the Docker daemon socket can control containers and effectively gain root on the host.',
    kind: 'server-config.compose.docker-sock',
    severity: 'high',
    cwe: ['CWE-250'],
    tags: ['server-config', 'compose', 'docker-socket'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    evaluate(fact) {
      return evaluateComposeCheck(fact, 'docker-sock');
    },
    remediation: {
      summary:
        'Do not mount the Docker socket in the service; use a narrowly scoped API or rootless builder instead.',
      steps: [
        'Do not mount `docker.sock` in the service `volumes` list; remove the socket mount.',
        'If the service needs container management, expose a restricted API or use a dedicated least-privilege mechanism instead of mounting `docker.sock`.',
        'For image builds, use a rootless build service or CI builder rather than sharing the host Docker socket.',
        'Audit other services and host bind mounts for `/var/run/docker.sock` references.',
      ],
      links: [
        'https://docs.docker.com/reference/compose-file/services/#volumes',
        'https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected service volumes entries (short string syntax and source/target mappings) for a `docker.sock` reference.',
    },
    limitations: [
      'Static YAML inspection only: volumes contributed by other Compose files, `extends` or orchestrator configuration are not resolved.',
      'Named volumes and volume drivers are not inspected for socket forwarding.',
      'Whether the service actually uses the mounted socket at runtime is not verified.',
    ],
  },
  {
    id: 'server-config.compose.dangerous-capability',
    title: 'Compose service adds dangerous Linux capabilities',
    description:
      'A Compose service adds powerful Linux capabilities such as SYS_ADMIN, NET_ADMIN or ALL through cap_add. These capabilities allow privilege escalation or host-level operations.',
    kind: 'server-config.compose.dangerous-capability',
    severity: 'high',
    cwe: ['CWE-250'],
    tags: ['server-config', 'compose', 'capabilities'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    evaluate(fact) {
      return evaluateComposeCheck(fact, 'dangerous-capability');
    },
    remediation: {
      summary: 'Drop all capabilities and add back only the minimal capability the service needs.',
      steps: [
        'Drop all capabilities with `cap_drop: [ALL]` (or a `cap_drop` list containing `ALL`) and add back only the specific capabilities the service requires.',
        'Remove broad capabilities such as `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_OVERRIDE` and `ALL` unless strictly required.',
        'Prefer non-privileged networking or volume configuration over capabilities such as NET_ADMIN or SYS_ADMIN.',
        'Document each remaining capability with its justification and least-privilege scope.',
      ],
      links: [
        'https://docs.docker.com/reference/compose-file/services/#cap_add',
        'https://docs.docker.com/reference/compose-file/services/#cap_drop',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected the service `cap_add` list against the dangerous capability set and reported the matched capabilities.',
    },
    limitations: [
      'Static YAML inspection only: capabilities added through other Compose files, `extends` or runtime flags are not resolved.',
      'A dangerous capability may be legitimately required by some workloads, such as network tooling; the rule reports the configuration, not exploitability.',
      'Capability names are matched case-insensitively against a fixed list and unknown custom capabilities are not evaluated.',
    ],
  },
  {
    id: 'server-config.compose.host-network',
    title: 'Compose service uses host network mode',
    description:
      'A Compose service sets network_mode: host, so the container shares the host network namespace and can bind or reach host ports directly, bypassing network isolation.',
    kind: 'server-config.compose.host-network',
    severity: 'medium',
    cwe: ['CWE-668'],
    tags: ['server-config', 'compose', 'network'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    evaluate(fact) {
      return evaluateComposeCheck(fact, 'host-network');
    },
    remediation: {
      summary:
        'Use a non-host dedicated bridge network and publish only the required ports instead of host networking.',
      steps: [
        'Replace `network_mode: host` with a non-host user-defined bridge network and publish only the required ports (`ports:`).',
        'If the service must listen on a privileged host port, map it with `ports: "443:8443"` instead of using host networking.',
        'For access to host services, use explicit host mappings or a proxy container on a shared network.',
        'Review firewall rules before exposing any published port publicly.',
      ],
      links: [
        'https://docs.docker.com/reference/compose-file/services/#network_mode',
        'https://docs.docker.com/engine/network/',
        'https://cwe.mitre.org/data/definitions/668.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Inspected the service `network_mode` value and reported `host` network mode.',
    },
    limitations: [
      'Static YAML inspection only: network settings inherited from other Compose files or orchestrator configuration are not resolved.',
      'Host-network exposure depends on host firewall and bind addresses, which are not inspected.',
      'Runtime network overrides applied with CLI flags are not visible to this rule.',
    ],
  },
  {
    id: 'server-config.compose.plaintext-secret',
    title: 'Secret value is hardcoded in the Compose file',
    description:
      'A Compose service environment entry (or resolved env_file assignment) assigns a literal value to a secret-like key (password, token, API key or private key) or contains a curated secret value pattern (cloud provider key, API token, JWT or private-key block). Compose files are commonly committed to source control, so the credential must be treated as exposed.',
    kind: 'server-config.compose.plaintext-secret',
    severity: 'high',
    cwe: ['CWE-798'],
    tags: ['server-config', 'compose', 'secret'],
    confidence: 0.7,
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    evaluate(fact) {
      return evaluateComposeCheck(fact, 'plaintext-secret');
    },
    remediation: {
      summary:
        'Remove the literal secret from the Compose environment block, rotate it, and load it from `env_file` or Compose `secrets`.',
      steps: [
        'Remove the literal secret from the `environment` entry and rotate it if it was a real credential.',
        'Reference a host environment variable instead of a literal value (for example `MY_SECRET: ${MY_SECRET}`), or use `env_file` pointing to an untracked file.',
        'For sensitive values, use Compose `secrets` backed by files or an external secret manager instead of environment literals, following `env_file`/`secrets` separation.',
        'Keep `.env` and `env_file` targets out of version control and scan Compose files for secrets in CI.',
      ],
      links: [
        'https://docs.docker.com/reference/compose-file/services/#environment',
        'https://docs.docker.com/reference/compose-file/services/#secrets',
        'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/798.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Matched sensitive environment keys with non-placeholder literal values and curated secret value patterns in Compose service environment or resolved env_file assignments; only the key or pattern name and masked value are recorded and the secret is never validated.',
    },
    limitations: [
      'Heuristic detection: test values, examples and public configuration values assigned to secret-like keys or matching a curated value pattern can be reported, and the value is masked and never validated.',
      'Static local inspection only: values supplied through environment substitution or external secret stores are not resolved or reported; env_file and extends are resolved only inside the target root.',
      'Secrets passed as command arguments or built at runtime, or encoded/split values, may not match the detector.',
    ],
  },
  {
    id: 'server-config.compose.latest-image',
    title: 'Compose service image is not pinned to an immutable tag or digest',
    description:
      'A Compose service image reference has no tag, uses the `latest` tag or lacks a digest. Unpinned images make deployments non-reproducible and can silently pull changed or compromised content.',
    kind: 'server-config.compose.latest-image',
    severity: 'low',
    cwe: ['CWE-1395'],
    tags: ['server-config', 'compose', 'supply-chain'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    evaluate(fact) {
      return evaluateComposeCheck(fact, 'latest-image');
    },
    remediation: {
      summary:
        'Pin each service image to an explicit version tag and, where possible, a digest so deployments are reproducible.',
      steps: [
        'Pin the service `image` to an explicit version tag instead of `latest` or an untagged name (for example `image: nginx:1.27.0-alpine`).',
        'Pin the image tag together with a digest for stronger reproducibility (for example `image: nginx:1.27.0-alpine@sha256:<digest>`).',
        'Update pinned versions deliberately through Renovate, Dependabot or a scheduled review.',
        'Check every service in the Compose file, not only the first one.',
      ],
      links: [
        'https://docs.docker.com/reference/compose-file/services/#image',
        'https://docs.docker.com/build/building/best-practices/#pin-base-image-versions',
        'https://cwe.mitre.org/data/definitions/1395.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Checked each service `image` reference for a missing tag, a `latest` tag, or a missing digest while skipping digest-pinned and variable-tagged references.',
    },
    limitations: [
      'Static YAML inspection only: whether the tag is mutable on the registry is not verified.',
      'Registry or mirror policies that rewrite tags are not considered.',
      'Image references whose tag is interpolated from an environment variable are skipped and not reported by this rule.',
    ],
  },
  {
    id: 'server-config.compose.missing-healthcheck',
    title: 'Compose service has no healthcheck or disables it',
    description:
      'A Compose service defines no `healthcheck` or explicitly disables it with `disable: true`, so orchestrators cannot detect an unhealthy container before routing traffic to it.',
    kind: 'server-config.compose.missing-healthcheck',
    severity: 'low',
    cwe: ['CWE-693'],
    tags: ['server-config', 'compose', 'healthcheck'],
    confidence: 0.75,
    appliesTo: FACT_KINDS.SERVER_CONFIG_COMPOSE,
    evaluate(fact) {
      return evaluateComposeCheck(fact, 'missing-healthcheck');
    },
    remediation: {
      summary: 'Add a meaningful healthcheck to the service or stop disabling the existing one.',
      steps: [
        'Add a `healthcheck` to the service with a meaningful `test` command, `interval`, `timeout` and `retries`.',
        'For example: `healthcheck:` with `test: ["CMD", "curl", "-f", "http://localhost:8080/healthz"]`, `interval: 30s`, `timeout: 5s` and `retries: 3`.',
        'Remove `disable: true` from any existing `healthcheck` block or replace it with the real readiness check.',
        'Expose a lightweight health endpoint in the application that checks critical dependencies.',
      ],
      links: [
        'https://docs.docker.com/reference/compose-file/services/#healthcheck',
        'https://docs.docker.com/reference/dockerfile/#healthcheck',
        'https://cwe.mitre.org/data/definitions/693.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Checked each service mapping for a `healthcheck` key and flagged a missing key or `disable: true` as reported by the analyzer.',
    },
    limitations: [
      'Static YAML inspection only: image-level Dockerfile HEALTHCHECK instructions are not resolved.',
      'Whether an existing healthcheck actually tests application readiness is not evaluated; only presence and disabled state are checked.',
      'Healthchecks inherited from other Compose files, `extends` or orchestrator probes are not resolved.',
    ],
  },
];
