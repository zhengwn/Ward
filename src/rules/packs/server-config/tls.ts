import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../facts.js';
import type { ServerTlsFactData } from '../../facts.js';
import type { Rule, RuleMatch } from '../../types.js';
import { fieldBag, isRecord, numberOrNull, stringOrNull } from './shared.js';

/**
 * Runtime guards and normalized payload views for server-config.tls facts.
 * Rules are pure and must return null instead of throwing when a fact payload
 * is malformed or has the wrong field types. Private key and certificate
 * bodies are never part of the fact payload.
 */

interface TlsView {
  file: string;
  line: number;
  column: number;
  blockIndex: number;
  check: string;
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  signatureAlgorithm: string | null;
  publicKeyType: string | null;
  publicKeyBits: number | null;
  value: string | null;
}

function parseTlsFact(fact: { kind: string; data: JsonObject }): TlsView | null {
  if (fact.kind !== FACT_KINDS.SERVER_CONFIG_TLS) return null;
  if (!isRecord(fact.data)) return null;
  const raw = fieldBag<ServerTlsFactData>(fact.data);
  const file = stringOrNull(raw['file']);
  const line = numberOrNull(raw['line']);
  const column = numberOrNull(raw['column']);
  const blockIndex = numberOrNull(raw['blockIndex']);
  const check = stringOrNull(raw['check']);
  if (file === null || line === null || column === null || blockIndex === null || check === null) {
    return null;
  }
  const subjectRaw = raw['subject'];
  if (subjectRaw !== null && typeof subjectRaw !== 'string') return null;
  const issuerRaw = raw['issuer'];
  if (issuerRaw !== null && typeof issuerRaw !== 'string') return null;
  const validFromRaw = raw['validFrom'];
  if (validFromRaw !== null && typeof validFromRaw !== 'string') return null;
  const validToRaw = raw['validTo'];
  if (validToRaw !== null && typeof validToRaw !== 'string') return null;
  const signatureAlgorithmRaw = raw['signatureAlgorithm'];
  if (signatureAlgorithmRaw !== null && typeof signatureAlgorithmRaw !== 'string') return null;
  const publicKeyTypeRaw = raw['publicKeyType'];
  if (publicKeyTypeRaw !== null && typeof publicKeyTypeRaw !== 'string') return null;
  const publicKeyBitsRaw = raw['publicKeyBits'];
  if (
    publicKeyBitsRaw !== null &&
    (typeof publicKeyBitsRaw !== 'number' || !Number.isFinite(publicKeyBitsRaw))
  ) {
    return null;
  }
  const valueRaw = raw['value'];
  if (valueRaw !== null && typeof valueRaw !== 'string') return null;
  return {
    file,
    line,
    column,
    blockIndex,
    check,
    subject: subjectRaw,
    issuer: issuerRaw,
    validFrom: validFromRaw,
    validTo: validToRaw,
    signatureAlgorithm: signatureAlgorithmRaw,
    publicKeyType: publicKeyTypeRaw,
    publicKeyBits: publicKeyBitsRaw,
    value: valueRaw,
  };
}

function tlsMatch(data: TlsView): RuleMatch {
  return {
    data: {
      file: data.file,
      line: data.line,
      column: data.column,
      blockIndex: data.blockIndex,
      check: data.check,
      subject: data.subject,
      issuer: data.issuer,
      validFrom: data.validFrom,
      validTo: data.validTo,
      signatureAlgorithm: data.signatureAlgorithm,
      publicKeyType: data.publicKeyType,
      publicKeyBits: data.publicKeyBits,
      value: data.value,
    },
  };
}

function evaluateTlsCheck(
  fact: { kind: string; data: JsonObject },
  check: string,
): RuleMatch | null {
  const data = parseTlsFact(fact);
  if (data === null) return null;
  if (data.check !== check) return null;
  return tlsMatch(data);
}

/** Deterministic PEM TLS material rules (catalog rows 49-53). */
export const tlsRules: Rule[] = [
  {
    id: 'server-config.tls.certificate-expired',
    title: 'TLS certificate has expired',
    description:
      'The certificate in the scanned PEM file has a validity end date in the past relative to the analysis timestamp. Clients will reject or warn on an expired certificate, breaking TLS trust.',
    kind: 'server-config.tls.certificate-expired',
    severity: 'medium',
    cwe: ['CWE-295'],
    tags: ['server-config', 'tls', 'certificate'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    evaluate(fact) {
      return evaluateTlsCheck(fact, 'certificate-expired');
    },
    remediation: {
      summary:
        'Renew the certificate and deploy the new certificate and matching key before expiry.',
      steps: [
        "Renew the certificate (for example with Let's Encrypt/ACME or your internal CA) and deploy it together with its matching private key.",
        'Automate renewal and service reload so certificates are replaced before the expiry date.',
        'Verify that the new certificate validity period covers the intended service window and add expiry monitoring with alerting.',
        'Replace any cached or bundled copy of the expired certificate in containers, load balancers and ingress controllers.',
      ],
      links: [
        'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
        'https://letsencrypt.org/docs/',
        'https://ssl-config.mozilla.org/',
        'https://cwe.mitre.org/data/definitions/295.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Compared the certificate validTo date parsed from the PEM block with the run timestamp; the certificate body is never recorded in evidence.',
    },
    limitations: [
      'Expiry is evaluated against the run timestamp and only for certificate PEM blocks in the local file; no live TLS handshake or chain validation is performed.',
      'Clock skew between the analysis host and the service host is not considered.',
      'Revocation status (CRL/OCSP) and certificate chain trust are not checked.',
    ],
  },
  {
    id: 'server-config.tls.certificate-not-yet-valid',
    title: 'TLS certificate is not yet valid',
    description:
      'The certificate validity start date is in the future relative to the analysis timestamp, so clients will reject it until that date.',
    kind: 'server-config.tls.certificate-not-yet-valid',
    severity: 'medium',
    cwe: ['CWE-295'],
    tags: ['server-config', 'tls', 'certificate'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    evaluate(fact) {
      return evaluateTlsCheck(fact, 'certificate-not-yet-valid');
    },
    remediation: {
      summary:
        'Issue a valid certificate whose validity period covers the current time and check system clocks.',
      steps: [
        'Issue a valid certificate whose validity start is in the past, or replace the certificate with one issued by a correctly configured CA.',
        'Check system clocks and time synchronization on the host or container that generated the certificate, since a fast clock can produce a not-yet-valid certificate.',
        'When staging certificates, allow for clock skew and deploy after the validity start time.',
        'Verify with `openssl x509 -in cert.pem -noout -dates` that the certificate is currently valid.',
      ],
      links: [
        'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
        'https://ssl-config.mozilla.org/',
        'https://cwe.mitre.org/data/definitions/295.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Compared the certificate validFrom date parsed from the PEM block with the run timestamp; the certificate body is never recorded in evidence.',
    },
    limitations: [
      'Validity start is evaluated against the run timestamp and only for certificate PEM blocks in the local file; no live TLS handshake or chain validation is performed.',
      'Clock skew between the analysis host and the service host is not considered.',
      'A certificate may become valid after the scan; re-run the audit once its validity period starts.',
    ],
  },
  {
    id: 'server-config.tls.weak-signature-algorithm',
    title: 'TLS certificate uses a weak signature algorithm',
    description:
      'The certificate is signed with a weak hash or signature algorithm (MD5 or SHA-1), which allows forged certificates or collision attacks against trust.',
    kind: 'server-config.tls.weak-signature-algorithm',
    severity: 'high',
    cwe: ['CWE-327'],
    tags: ['server-config', 'tls', 'signature'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    evaluate(fact) {
      return evaluateTlsCheck(fact, 'weak-signature-algorithm');
    },
    remediation: {
      summary: 'Reissue the certificate with a SHA-256 or stronger signature algorithm.',
      steps: [
        'Use SHA-256+ signatures: reissue the certificate from a CA using SHA-256 or stronger (for example `sha256WithRSAEncryption` or `ecdsa-with-SHA256`).',
        'Avoid MD5 and SHA-1 signatures for certificates and intermediates; configure the CA or certificate template to default to SHA-256 or stronger.',
        'Update any CA, ACME client or signing configuration that still selects SHA-1.',
        'After deployment, verify the signature algorithm with `openssl x509 -in cert.pem -noout -text`.',
      ],
      links: [
        'https://ssl-config.mozilla.org/',
        'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/327.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Inspected the certificate signature algorithm parsed from the PEM certificate block for MD5 or SHA-1 signatures; the certificate body is never recorded in evidence.',
    },
    limitations: [
      'Static file inspection only: the certificate chain, intermediates and trust store are not inspected, and no live handshake is performed.',
      'The algorithm name comes from the Node.js X509Certificate parser and is matched case-insensitively for MD5 and SHA-1 markers.',
      'A weak signature on an intermediate CA certificate outside the scanned file is not covered by this rule.',
    ],
  },
  {
    id: 'server-config.tls.weak-public-key',
    title: 'TLS certificate or private key uses a weak public key',
    description:
      'The certificate or standalone private key uses an RSA key smaller than 2048 bits or an EC key smaller than 256 bits, which is no longer considered secure.',
    kind: 'server-config.tls.weak-public-key',
    severity: 'high',
    cwe: ['CWE-326'],
    tags: ['server-config', 'tls', 'public-key'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    evaluate(fact) {
      return evaluateTlsCheck(fact, 'weak-public-key');
    },
    remediation: {
      summary:
        'Generate a new key pair with RSA >= 2048 bits or EC >= 256 bits (P-256 or stronger) and reissue the certificate.',
      steps: [
        'Generate a new key pair with RSA >= 2048 bits (for example `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`).',
        'Use EC >= 256 bits with a P-256+ curve (for example `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`) where elliptic-curve keys are preferred.',
        'Reissue the certificate for the new key and deploy the certificate together with its matching private key.',
        'Revoke the old weak key and replace it in all services, backups and configuration management; prefer P-256/P-384 or Ed25519 where supported.',
      ],
      links: [
        'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
        'https://ssl-config.mozilla.org/',
        'https://cwe.mitre.org/data/definitions/326.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Extracted the public key type and size from the certificate or standalone private key block and compared RSA/EC sizes against the minimum thresholds; key material is never recorded.',
    },
    limitations: [
      'Static file inspection only: DSA keys and unknown or unsupported key types are not size-evaluated by this rule.',
      'Private keys are parsed only to determine key type and size; no key material is recorded or exported.',
      'Key strength says nothing about certificate chain validity or live protocol negotiation.',
    ],
  },
  {
    id: 'server-config.tls.certificate-key-mismatch',
    title: 'TLS certificate does not match the private key',
    description:
      'The private key in the scanned file does not correspond to the certificate public key, so TLS handshakes using this pair will fail.',
    kind: 'server-config.tls.certificate-key-mismatch',
    severity: 'high',
    cwe: ['CWE-295'],
    tags: ['server-config', 'tls', 'key-pair'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_TLS,
    evaluate(fact) {
      return evaluateTlsCheck(fact, 'certificate-key-mismatch');
    },
    remediation: {
      summary: 'Deploy the certificate and private key that belong to the same key pair.',
      steps: [
        'Use matching certificate and private key: pair the certificate with the private key that was used to generate its CSR.',
        'If the original key is lost, reissue the certificate and deploy the new matching certificate and private key together.',
        'Verify the pair before deployment by comparing public keys (for example `openssl x509 -in cert.pem -noout -pubkey` with `openssl pkey -in key.pem -pubout`).',
        'Remove stale or mismatched certificate/key copies from configuration management and secret stores.',
      ],
      links: [
        'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
        'https://ssl-config.mozilla.org/',
        'https://cwe.mitre.org/data/definitions/295.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Compared the certificate public key with the public key derived from the private key; both blocks were parsed locally and no key material is recorded.',
    },
    limitations: [
      'Mismatch is evaluated only when the scanned file contains exactly one certificate and one parsed private key; other combinations are skipped by the analyzer.',
      'Encrypted private keys are not inspected, so a mismatch cannot be checked for them.',
      'Static file inspection only: the deployed service may load a different certificate/key pair at runtime.',
    ],
  },
];
