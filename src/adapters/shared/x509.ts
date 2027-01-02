/**
 * Pure, bounded X.509 certificate metadata helpers shared by the server-config
 * PEM analyzer and the online website TLS audit. No I/O, no network access and
 * no certificate or private-key body fields are ever returned; only bounded
 * metadata summaries and strength judgments are exposed.
 */
import type { KeyObject, X509Certificate } from 'node:crypto';
import type { PeerCertificate } from 'node:tls';
import { redactSecretsInText } from './secrets.js';
import { boundText } from './text.js';

/** Maximum retained length of a signature algorithm name. */
export const MAX_SIGNATURE_ALGORITHM_LENGTH = 200;
/** Maximum retained length of an EC named curve identifier. */
export const MAX_NAMED_CURVE_LENGTH = 100;
/** Maximum number of certificates inspected in a presented chain. */
export const MAX_CERTIFICATE_CHAIN_LENGTH = 6;

/** Public-key metadata extracted from a KeyObject / X.509 certificate. */
export interface X509PublicKeyInfo {
  /** Node asymmetric key type (e.g. "rsa", "ec", "ed25519"), null when unknown. */
  type: string | null;
  /** Key size in bits when determinable, null otherwise. */
  bits: number | null;
  /** Raw EC named curve when applicable, null otherwise. */
  curve: string | null;
}

/** Bounded certificate metadata derived from an X509Certificate. */
export interface X509CertificateMetadata {
  /** Bounded, secret-redacted signature algorithm name; null when unavailable. */
  signatureAlgorithm: string | null;
  publicKeyType: string | null;
  publicKeyBits: number | null;
  /** Bounded EC named curve; null for non-EC keys or when unavailable. */
  namedCurve: string | null;
  /** True when the certificate subject and issuer DNs are equal and non-empty. */
  selfSigned: boolean;
}

/** Bounded summary of a presented certificate chain. */
export interface X509CertificateChainSummary {
  /** Number of unique certificates inspected (1..maxLength). */
  chainLength: number;
  /** True when the chain exceeded the inspection bound. */
  truncated: boolean;
}

export const WEAK_SIGNATURE_ALGORITHM_HINTS: readonly string[] = ['md5', 'sha1'];

const EC_CURVE_BITS: Readonly<Record<string, number>> = {
  prime256v1: 256,
  secp256r1: 256,
  'P-256': 256,
  secp384r1: 384,
  'P-384': 384,
  secp521r1: 521,
  'P-521': 521,
  secp256k1: 256,
  secp224r1: 224,
  'P-224': 224,
  secp192r1: 192,
  'P-192': 192,
  prime192v1: 192,
  'P-192v1': 192,
};

const EC_CURVE_DISPLAY: Readonly<Record<string, string>> = {
  prime256v1: 'P-256',
  secp256r1: 'P-256',
  'P-256': 'P-256',
  secp384r1: 'P-384',
  'P-384': 'P-384',
  secp521r1: 'P-521',
  'P-521': 'P-521',
  secp256k1: 'secp256k1',
  secp224r1: 'P-224',
  'P-224': 'P-224',
  secp192r1: 'P-192',
  'P-192': 'P-192',
  prime192v1: 'P-192',
  'P-192v1': 'P-192',
};

const SUPPORTED_KEY_TYPES: ReadonlySet<string> = new Set([
  'rsa',
  'rsa-pss',
  'ec',
  'ed25519',
  'ed448',
]);

const WEAK_SIGNATURE_OIDS: ReadonlyArray<{ name: string; der: readonly number[] }> = [
  {
    name: 'md5WithRSAEncryption',
    der: [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04],
  },
  {
    name: 'sha1WithRSAEncryption',
    der: [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05],
  },
  { name: 'ecdsa-with-SHA1', der: [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01] },
  { name: 'dsaWithSHA1', der: [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03] },
];

/** Read the certificate signature algorithm, falling back to weak OID DER matching. */
export function readSignatureAlgorithm(cert: X509Certificate): string | null {
  const candidate = (cert as unknown as { signatureAlgorithm?: unknown }).signatureAlgorithm;
  if (typeof candidate === 'string' && candidate.trim().length > 0) return candidate.trim();
  const raw = cert.raw;
  for (const entry of WEAK_SIGNATURE_OIDS) {
    if (raw.indexOf(Buffer.from(entry.der)) !== -1) return entry.name;
  }
  return null;
}

/** Inspect a public or private KeyObject and return bounded key metadata. */
export function inspectPublicKey(key: KeyObject): X509PublicKeyInfo {
  const rawType = key.asymmetricKeyType;
  const type = typeof rawType === 'string' && rawType.length > 0 ? rawType : null;
  const details = key.asymmetricKeyDetails;
  const modulusLength = details?.modulusLength;
  const namedCurve = details?.namedCurve;
  let bits: number | null = null;
  let curve: string | null = null;
  if (type === 'rsa' || type === 'rsa-pss') {
    if (typeof modulusLength === 'number' && Number.isFinite(modulusLength)) {
      bits = modulusLength;
    }
  } else if (type === 'ec') {
    if (typeof namedCurve === 'string' && namedCurve.length > 0) {
      curve = namedCurve;
      const mapped = EC_CURVE_BITS[namedCurve];
      if (mapped !== undefined) bits = mapped;
    }
  } else if (type === 'ed25519') {
    bits = 256;
  } else if (type === 'ed448') {
    bits = 448;
  } else if (
    type === 'dsa' &&
    typeof modulusLength === 'number' &&
    Number.isFinite(modulusLength)
  ) {
    bits = modulusLength;
  }
  return { type, bits, curve };
}

/** True when the inspected key is weaker than RSA 2048-bit or EC 256-bit. */
export function isWeakPublicKey(info: X509PublicKeyInfo): boolean {
  if (info.type === 'rsa' || info.type === 'rsa-pss') {
    return info.bits !== null && info.bits < 2048;
  }
  if (info.type === 'ec') {
    return info.bits !== null && info.bits < 256;
  }
  return false;
}

/** True when the signature algorithm name contains MD5 or SHA-1. */
export function isWeakSignatureAlgorithm(signature: string | null): boolean {
  if (signature === null) return false;
  const lower = signature.toLowerCase();
  return WEAK_SIGNATURE_ALGORITHM_HINTS.some((hint) => lower.includes(hint));
}

/** True when the key type is one whose strength is evaluated. */
export function isSupportedPublicKeyType(type: string | null): boolean {
  return type !== null && SUPPORTED_KEY_TYPES.has(type);
}

/** Display an EC curve identifier with its common short name when known. */
export function displayEcCurveName(curve: string | null): string {
  const curveKey = curve ?? 'unknown';
  return EC_CURVE_DISPLAY[curveKey] ?? curveKey;
}

/** Human-readable key strength description used in observation evidence. */
export function describePublicKeyStrength(
  info: X509PublicKeyInfo,
  options: { privateKey?: boolean } = {},
): string {
  const privateKey = options.privateKey === true;
  const suffix = privateKey ? ' private key' : ' key';
  if (info.type === 'rsa' || info.type === 'rsa-pss') {
    const label = info.type === 'rsa-pss' ? 'RSA-PSS' : 'RSA';
    const bits = info.bits === null ? 'unknown' : String(info.bits) + '-bit';
    return label + ' ' + bits + suffix;
  }
  const display = displayEcCurveName(info.curve);
  const bitsText = info.bits === null ? 'unknown bits' : String(info.bits) + ' bits';
  return 'EC ' + display + ' (' + bitsText + ')' + (privateKey ? ' private key' : '');
}

function normalizeDnForComparison(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

/**
 * Extract bounded metadata from an X509Certificate. Never returns certificate
 * or private-key body material.
 */
export function extractX509CertificateMetadata(cert: X509Certificate): X509CertificateMetadata {
  const info = inspectPublicKey(cert.publicKey);
  const rawSignature = readSignatureAlgorithm(cert);
  const signatureAlgorithm =
    rawSignature === null
      ? null
      : boundText(redactSecretsInText(rawSignature), MAX_SIGNATURE_ALGORITHM_LENGTH);
  const namedCurve =
    info.curve === null ? null : boundText(redactSecretsInText(info.curve), MAX_NAMED_CURVE_LENGTH);
  const subject = normalizeDnForComparison(cert.subject);
  const issuer = normalizeDnForComparison(cert.issuer);
  return {
    signatureAlgorithm:
      signatureAlgorithm === null || signatureAlgorithm.length === 0 ? null : signatureAlgorithm,
    publicKeyType: info.type,
    publicKeyBits: info.bits,
    namedCurve: namedCurve === null || namedCurve.length === 0 ? null : namedCurve,
    selfSigned: subject.length > 0 && subject === issuer,
  };
}

function isCertRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function certificateIdentity(cert: Record<string, unknown>): string | null {
  const fingerprint = cert['fingerprint256'];
  if (typeof fingerprint === 'string') {
    const normalized = fingerprint.replace(/:/g, '').toLowerCase();
    if (normalized.length > 0) return normalized;
  }
  const raw = cert['raw'];
  if (Buffer.isBuffer(raw)) return raw.toString('base64');
  if (raw instanceof Uint8Array) return Buffer.from(raw).toString('base64');
  return null;
}

/**
 * Walk a PeerCertificate issuer chain with cycle protection and a hard bound
 * on the number of unique certificates inspected. Node represents a
 * self-signed root's issuerCertificate as a copy of itself, so identities are
 * compared by fingerprint/raw DER rather than object reference.
 */
export function measureCertificateChain(
  peer: PeerCertificate,
  maxLength: number = MAX_CERTIFICATE_CHAIN_LENGTH,
): X509CertificateChainSummary {
  const limit = Number.isInteger(maxLength) && maxLength > 1 ? maxLength : 1;
  const visited = new Set<string>();
  let current: unknown = peer;
  let chainLength = 0;
  let truncated = false;
  while (isCertRecord(current)) {
    const identity = certificateIdentity(current);
    if (identity !== null && visited.has(identity)) break;
    if (chainLength >= limit) {
      truncated = true;
      break;
    }
    chainLength += 1;
    if (identity !== null) visited.add(identity);
    const issuer = current['issuerCertificate'];
    if (!isCertRecord(issuer) || issuer === current) break;
    if (identity !== null) {
      const issuerIdentity = certificateIdentity(issuer);
      if (issuerIdentity !== null && visited.has(issuerIdentity)) break;
    }
    current = issuer;
  }
  return { chainLength, truncated };
}
