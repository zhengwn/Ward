import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../facts.js';
import type { ServerSshdFactData } from '../../facts.js';
import type { Rule } from '../../types.js';
import { fieldBag, numberOrNull, stringOrNull } from './shared.js';

interface SshdView {
  file: string;
  line: number;
  column: number;
  check: string;
  directive: string;
  value: string;
  matched: string[] | null;
}

function parseSshdFact(data: JsonObject): SshdView | null {
  const raw = fieldBag<ServerSshdFactData>(data);
  const file = stringOrNull(raw['file']);
  const line = numberOrNull(raw['line']);
  const column = numberOrNull(raw['column']);
  const check = stringOrNull(raw['check']);
  const directive = stringOrNull(raw['directive']);
  const value = stringOrNull(raw['value']);
  if (file === null || file.length === 0) return null;
  if (line === null || line < 1) return null;
  if (column === null || column < 1) return null;
  if (check === null || check.length === 0) return null;
  if (directive === null || directive.length === 0) return null;
  if (value === null || value.length === 0) return null;

  const matchedRaw = raw['matched'];
  let matched: string[] | null = null;
  if (matchedRaw !== undefined) {
    if (!Array.isArray(matchedRaw)) return null;
    if (!matchedRaw.every((item) => typeof item === 'string' && item.length > 0)) return null;
    matched = [...(matchedRaw as string[])];
  }

  return { file, line, column, check, directive, value, matched };
}

function sshdData(view: SshdView): JsonObject {
  const data: JsonObject = {
    file: view.file,
    line: view.line,
    column: view.column,
    check: view.check,
    directive: view.directive,
    value: view.value,
  };
  if (view.matched !== null) {
    data['matched'] = [...view.matched];
  }
  return data;
}

function isYes(value: string): boolean {
  return value.trim().toLowerCase() === 'yes';
}

export const sshdRules: Rule[] = [
  {
    id: 'server-config.sshd.permit-root-login',
    title: 'sshd permits root login',
    description:
      'PermitRootLogin yes allows direct SSH login as root, exposing the most privileged account to brute-force and credential attacks.',
    kind: 'server-config.sshd.permit-root-login',
    severity: 'high',
    cwe: ['CWE-250'],
    tags: ['config', 'sshd', 'authentication'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'permit-root-login') return null;
      if (!isYes(view.value)) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary:
        'Disable direct root SSH login and use a non-root account with key-based authentication.',
      steps: [
        'Set `PermitRootLogin no` in sshd_config (or in the relevant Match block).',
        'Log in as an unprivileged user and use sudo or su for administrative tasks.',
        'Validate the configuration with `sshd -t` and reload sshd before closing the current session.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#PermitRootLogin',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/250.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Parsed sshd_config directives and matched an explicit permitrootlogin yes value.',
    },
    limitations: [
      'Static text analysis of sshd_config directives; Match blocks and Include files are not resolved.',
      'Value prohibit-password is still not root login with a password and is not reported by this rule.',
    ],
  },
  {
    id: 'server-config.sshd.permit-empty-passwords',
    title: 'sshd permits empty passwords',
    description:
      'PermitEmptyPasswords yes allows accounts with blank passwords to authenticate over SSH.',
    kind: 'server-config.sshd.permit-empty-passwords',
    severity: 'high',
    cwe: ['CWE-258'],
    tags: ['config', 'sshd', 'authentication'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'permit-empty-passwords') return null;
      if (!isYes(view.value)) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary: 'Disallow empty passwords for SSH authentication.',
      steps: [
        'Set `PermitEmptyPasswords no` in sshd_config.',
        'Audit system accounts and remove or lock accounts with empty password hashes.',
        'Validate the configuration with `sshd -t` and reload sshd.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#PermitEmptyPasswords',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/258.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Parsed sshd_config directives and matched an explicit permitemptypasswords yes value.',
    },
    limitations: [
      'Static text analysis of sshd_config directives; Match blocks and Include files are not resolved.',
      'Account password hashes and PAM configuration are outside the scanned config text.',
    ],
  },
  {
    id: 'server-config.sshd.password-authentication',
    title: 'sshd password authentication is enabled',
    description:
      'PasswordAuthentication yes allows password logins over SSH, which are susceptible to guessing and credential reuse; key-based authentication is stronger.',
    kind: 'server-config.sshd.password-authentication',
    severity: 'medium',
    cwe: ['CWE-308'],
    tags: ['config', 'sshd', 'authentication'],
    confidence: 0.75,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'password-authentication') return null;
      if (!isYes(view.value)) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary:
        'Prefer public-key authentication and disable SSH password logins where operationally possible.',
      steps: [
        'Set `PasswordAuthentication no` and rely on public-key authentication.',
        'Ensure users have authorized_keys with strong keys and correct permissions before disabling passwords.',
        'Keep keyboard-interactive settings consistent and validate the configuration with `sshd -t` before reloading sshd.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#PasswordAuthentication',
        'https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/308.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Parsed sshd_config directives and matched an explicit passwordauthentication yes value.',
    },
    limitations: [
      'Static configuration text only; Match blocks and Include directives are not resolved.',
      'The rule reports enabled password authentication without judging compensating controls such as network restrictions or MFA.',
    ],
  },
  {
    id: 'server-config.sshd.weak-kex',
    title: 'sshd offers weak key exchange algorithms',
    description:
      'KexAlgorithms includes legacy key exchange algorithms (for example SHA-1 group exchange or diffie-hellman-group1-sha1) with known weaknesses.',
    kind: 'server-config.sshd.weak-kex',
    severity: 'medium',
    cwe: ['CWE-327'],
    tags: ['config', 'sshd', 'crypto'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'weak-kex') return null;
      if (view.matched === null || view.matched.length === 0) return null;
      if (view.value.trim().length === 0) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary: 'Restrict sshd to modern key exchange algorithms.',
      steps: [
        'Set `KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512;` and remove SHA-1 and group1 algorithms.',
        'Confirm client compatibility and validate the configuration with `sshd -t` before reloading sshd.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#KexAlgorithms',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/327.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Matched weak key exchange tokens in KexAlgorithms directives.',
    },
    limitations: [
      'Static text check only; effective algorithms also depend on the OpenSSH version and runtime negotiation.',
      'sshd_config Match blocks and Include files are not resolved.',
    ],
  },
  {
    id: 'server-config.sshd.weak-ciphers',
    title: 'sshd offers weak ciphers',
    description:
      'Ciphers includes legacy CBC, RC4, 3DES or Blowfish cipher suites that should not be offered by an SSH server.',
    kind: 'server-config.sshd.weak-ciphers',
    severity: 'medium',
    cwe: ['CWE-327'],
    tags: ['config', 'sshd', 'crypto'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'weak-ciphers') return null;
      if (view.matched === null || view.matched.length === 0) return null;
      if (view.value.trim().length === 0) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary: 'Restrict sshd to modern AEAD and CTR ciphers.',
      steps: [
        'Set `Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr;` and remove CBC, RC4, Blowfish and Cast ciphers.',
        'Validate the configuration with `sshd -t`, reload sshd and verify client compatibility.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#Ciphers',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/327.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Matched weak cipher tokens in Ciphers directives.',
    },
    limitations: [
      'Static text check only; effective ciphers also depend on the OpenSSH version and runtime negotiation.',
      'sshd_config Match blocks and Include files are not resolved.',
    ],
  },
  {
    id: 'server-config.sshd.weak-macs',
    title: 'sshd offers weak MAC algorithms',
    description:
      'MACs includes legacy MD5 or SHA-1 message authentication algorithms that weaken SSH integrity protection.',
    kind: 'server-config.sshd.weak-macs',
    severity: 'medium',
    cwe: ['CWE-327'],
    tags: ['config', 'sshd', 'crypto'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'weak-macs') return null;
      if (view.matched === null || view.matched.length === 0) return null;
      if (view.value.trim().length === 0) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary: 'Restrict sshd to SHA-2 and AEAD MAC algorithms.',
      steps: [
        'Set `MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,umac-128-etm@openssh.com;` and remove MD5 and SHA-1 MACs.',
        'Validate the configuration with `sshd -t`, reload sshd and verify client compatibility.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#MACs',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/327.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Matched weak MAC tokens in MACs directives.',
    },
    limitations: [
      'Static text check only; effective MACs also depend on the OpenSSH version and runtime negotiation.',
      'sshd_config Match blocks and Include files are not resolved.',
    ],
  },
  {
    id: 'server-config.sshd.max-auth-tries-high',
    title: 'sshd MaxAuthTries is set above 4',
    description:
      'A high MaxAuthTries value allows more authentication attempts per connection, increasing brute-force exposure.',
    kind: 'server-config.sshd.max-auth-tries-high',
    severity: 'medium',
    cwe: ['CWE-307'],
    tags: ['config', 'sshd', 'authentication'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'max-auth-tries-high') return null;
      const trimmed = view.value.trim();
      if (!/^\d+$/.test(trimmed)) return null;
      if (Number.parseInt(trimmed, 10) <= 4) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary: 'Lower MaxAuthTries to a small value such as 4.',
      steps: [
        'Set `MaxAuthTries 4` in sshd_config to limit failed authentication attempts per connection.',
        'Pair the limit with firewall rate limiting or fail2ban for repeated failures.',
        'Validate the configuration with `sshd -t` and reload sshd.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#MaxAuthTries',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/307.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Parsed MaxAuthTries integer values and matched values greater than 4.',
    },
    limitations: [
      'Static directive check; fail2ban, firewall or other rate limiting outside sshd_config are not evaluated.',
      'sshd_config Match blocks and Include files are not resolved.',
    ],
  },
  {
    id: 'server-config.sshd.x11-forwarding',
    title: 'sshd X11 forwarding is enabled',
    description:
      'X11Forwarding yes exposes the X11 display protocol through SSH, broadening the attack surface and potentially leaking session data.',
    kind: 'server-config.sshd.x11-forwarding',
    severity: 'low',
    cwe: ['CWE-269'],
    tags: ['config', 'sshd', 'access'],
    confidence: 0.8,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'x11-forwarding') return null;
      if (!isYes(view.value)) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary: 'Disable X11 forwarding when graphical forwarding is not required.',
      steps: [
        'Set `X11Forwarding no` in sshd_config.',
        'Remove X11 display forwarding requirements for users who do not need it.',
        'Validate the configuration with `sshd -t` and reload sshd.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#X11Forwarding',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/269.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Parsed sshd_config directives and matched an explicit x11forwarding yes value.',
    },
    limitations: [
      'Static configuration text only; Match blocks and Include files are not resolved.',
      'Client-side X11 forwarding use is not observed by this static check.',
    ],
  },
  {
    id: 'server-config.sshd.allow-tcp-forwarding',
    title: 'sshd AllowTcpForwarding allows port forwarding',
    description:
      'AllowTcpForwarding yes or all lets SSH clients tunnel arbitrary TCP connections through the server, which can bypass network segmentation.',
    kind: 'server-config.sshd.allow-tcp-forwarding',
    severity: 'medium',
    cwe: ['CWE-923'],
    tags: ['config', 'sshd', 'access'],
    confidence: 0.75,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'allow-tcp-forwarding') return null;
      const normalized = view.value.trim().toLowerCase();
      if (normalized !== 'yes' && normalized !== 'all') return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary: 'Disable or restrict TCP forwarding in sshd_config.',
      steps: [
        'Set `AllowTcpForwarding no` in sshd_config (or local/remote only where a documented tunnel is required).',
        'Review AllowAgentForwarding and GatewayPorts settings for related exposure.',
        'Validate the configuration with `sshd -t` and reload sshd.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#AllowTcpForwarding',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/923.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Parsed sshd_config directives and matched allowtcpforwarding values yes or all.',
    },
    limitations: [
      'Static configuration text only; Match blocks and Include files are not resolved.',
      'Actual tunnel usage is not observed by this static check.',
    ],
  },
  {
    id: 'server-config.sshd.permit-user-environment',
    title: 'sshd PermitUserEnvironment is enabled',
    description:
      'PermitUserEnvironment yes allows users to set environment variables (for example LD_PRELOAD) that can influence privileged session processes.',
    kind: 'server-config.sshd.permit-user-environment',
    severity: 'low',
    cwe: ['CWE-15'],
    tags: ['config', 'sshd', 'environment'],
    confidence: 0.8,
    appliesTo: FACT_KINDS.SERVER_CONFIG_SSHD,
    evaluate(fact) {
      const view = parseSshdFact(fact.data);
      if (view === null || view.check !== 'permit-user-environment') return null;
      if (!isYes(view.value)) return null;
      return { data: sshdData(view) };
    },
    remediation: {
      summary: 'Disable user-controlled SSH environment files.',
      steps: [
        'Set `PermitUserEnvironment no` in sshd_config.',
        'Avoid relying on ~/.ssh/environment; configure required environment through system profiles or session setup instead.',
        'Validate the configuration with `sshd -t` and reload sshd.',
      ],
      links: [
        'https://man.openbsd.org/sshd_config#PermitUserEnvironment',
        'https://www.openssh.com/manual.html',
        'https://cwe.mitre.org/data/definitions/15.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Parsed sshd_config directives and matched an explicit permituserenvironment yes value.',
    },
    limitations: [
      'Static configuration text only; Match blocks and Include files are not resolved.',
      'User environment file contents are not inspected by this rule.',
    ],
  },
];
