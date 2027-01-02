import { X509Certificate } from 'node:crypto';
import type { PeerCertificate } from 'node:tls';
import { describe, expect, it } from 'vitest';
import {
  MAX_CERTIFICATE_CHAIN_LENGTH,
  MAX_NAMED_CURVE_LENGTH,
  MAX_SIGNATURE_ALGORITHM_LENGTH,
  describePublicKeyStrength,
  displayEcCurveName,
  extractX509CertificateMetadata,
  inspectPublicKey,
  isSupportedPublicKeyType,
  isWeakPublicKey,
  isWeakSignatureAlgorithm,
  measureCertificateChain,
  readSignatureAlgorithm,
} from '../src/adapters/shared/x509.js';
import type { X509PublicKeyInfo } from '../src/adapters/shared/x509.js';
import { TEST_TLS_CERT_PEM } from './fixtures/tls.js';
import {
  TEST_TLS_CHAIN_INTERMEDIATE_CERT_PEM,
  TEST_TLS_CHAIN_LEAF_CERT_PEM,
  TEST_TLS_CHAIN_ROOT_CERT_PEM,
  TEST_TLS_EC_CERT_PEM,
  TEST_TLS_SHA1_CERT_PEM,
  TEST_TLS_WEAK_RSA_CERT_PEM,
} from './fixtures/tls-metadata.js';

function peerNode(fingerprint: string, issuer?: Record<string, unknown>): Record<string, unknown> {
  return {
    fingerprint256: fingerprint,
    issuerCertificate: issuer,
  };
}

function asPeerCertificate(value: Record<string, unknown>): PeerCertificate {
  return value as unknown as PeerCertificate;
}

describe('shared X.509 helpers', () => {
  it('extracts bounded metadata from RSA, EC, weak-signature and weak-key certificates', () => {
    const rsa = extractX509CertificateMetadata(new X509Certificate(TEST_TLS_CERT_PEM));
    expect(rsa).toEqual({
      signatureAlgorithm: 'sha256WithRSAEncryption',
      publicKeyType: 'rsa',
      publicKeyBits: 2048,
      namedCurve: null,
      selfSigned: true,
    });
    expect(rsa).not.toHaveProperty('raw');
    expect(JSON.stringify(rsa)).not.toContain('BEGIN CERTIFICATE');

    const ec = extractX509CertificateMetadata(new X509Certificate(TEST_TLS_EC_CERT_PEM));
    expect(ec).toEqual({
      signatureAlgorithm: 'ecdsa-with-SHA256',
      publicKeyType: 'ec',
      publicKeyBits: 256,
      namedCurve: 'prime256v1',
      selfSigned: true,
    });
    expect(isWeakSignatureAlgorithm(ec.signatureAlgorithm)).toBe(false);
    expect(
      isWeakPublicKey(inspectPublicKey(new X509Certificate(TEST_TLS_EC_CERT_PEM).publicKey)),
    ).toBe(false);

    const sha1 = extractX509CertificateMetadata(new X509Certificate(TEST_TLS_SHA1_CERT_PEM));
    expect(sha1.signatureAlgorithm).toBe('sha1WithRSAEncryption');
    expect(isWeakSignatureAlgorithm(sha1.signatureAlgorithm)).toBe(true);
    expect(sha1.publicKeyType).toBe('rsa');
    expect(sha1.publicKeyBits).toBe(2048);
    expect(sha1.selfSigned).toBe(true);

    const weakKey = new X509Certificate(TEST_TLS_WEAK_RSA_CERT_PEM);
    const weakKeyInfo = inspectPublicKey(weakKey.publicKey);
    expect(weakKeyInfo).toEqual({ type: 'rsa', bits: 1024, curve: null });
    expect(isWeakPublicKey(weakKeyInfo)).toBe(true);
    const weakMetadata = extractX509CertificateMetadata(weakKey);
    expect(weakMetadata.publicKeyType).toBe('rsa');
    expect(weakMetadata.publicKeyBits).toBe(1024);
    expect(weakMetadata.selfSigned).toBe(true);
  });

  it('marks a CA-issued leaf as not self-signed', () => {
    const leaf = extractX509CertificateMetadata(new X509Certificate(TEST_TLS_CHAIN_LEAF_CERT_PEM));
    expect(leaf.selfSigned).toBe(false);
    expect(leaf.publicKeyType).toBe('rsa');
    expect(leaf.publicKeyBits).toBe(2048);
    expect(leaf.signatureAlgorithm).toBe('sha256WithRSAEncryption');
    const intermediate = extractX509CertificateMetadata(
      new X509Certificate(TEST_TLS_CHAIN_INTERMEDIATE_CERT_PEM),
    );
    expect(intermediate.selfSigned).toBe(false);
    const root = extractX509CertificateMetadata(new X509Certificate(TEST_TLS_CHAIN_ROOT_CERT_PEM));
    expect(root.selfSigned).toBe(true);
  });

  it('applies weak signature and weak public key thresholds consistently with server-config', () => {
    for (const algorithm of [
      'md5WithRSAEncryption',
      'sha1WithRSAEncryption',
      'ecdsa-with-SHA1',
      'dsaWithSHA1',
      'MD5',
      'sha1',
    ]) {
      expect(isWeakSignatureAlgorithm(algorithm)).toBe(true);
    }
    for (const algorithm of [
      'sha256WithRSAEncryption',
      'sha384WithRSAEncryption',
      'sha512WithRSAEncryption',
      'ecdsa-with-SHA256',
      'ecdsa-with-SHA384',
      'ed25519',
      null,
    ]) {
      expect(isWeakSignatureAlgorithm(algorithm)).toBe(false);
    }

    const info = (type: string | null, bits: number | null, curve: string | null = null) =>
      ({ type, bits, curve }) satisfies X509PublicKeyInfo;
    expect(isWeakPublicKey(info('rsa', 2048))).toBe(false);
    expect(isWeakPublicKey(info('rsa', 2047))).toBe(true);
    expect(isWeakPublicKey(info('rsa-pss', 1024))).toBe(true);
    expect(isWeakPublicKey(info('ec', 256, 'prime256v1'))).toBe(false);
    expect(isWeakPublicKey(info('ec', 192, 'secp192r1'))).toBe(true);
    expect(isWeakPublicKey(info('ec', null, 'unknown-curve'))).toBe(false);
    expect(isWeakPublicKey(info('ed25519', 256))).toBe(false);
    expect(isWeakPublicKey(info(null, null))).toBe(false);

    expect(isSupportedPublicKeyType('rsa')).toBe(true);
    expect(isSupportedPublicKeyType('rsa-pss')).toBe(true);
    expect(isSupportedPublicKeyType('ec')).toBe(true);
    expect(isSupportedPublicKeyType('ed25519')).toBe(true);
    expect(isSupportedPublicKeyType('ed448')).toBe(true);
    expect(isSupportedPublicKeyType('dsa')).toBe(false);
    expect(isSupportedPublicKeyType(null)).toBe(false);

    expect(displayEcCurveName('prime256v1')).toBe('P-256');
    expect(displayEcCurveName('secp384r1')).toBe('P-384');
    expect(displayEcCurveName('secp256k1')).toBe('secp256k1');
    expect(displayEcCurveName(null)).toBe('unknown');
    expect(describePublicKeyStrength(info('rsa', 1024))).toBe('RSA 1024-bit key');
    expect(describePublicKeyStrength(info('rsa-pss', 1024), { privateKey: true })).toBe(
      'RSA-PSS 1024-bit private key',
    );
    expect(describePublicKeyStrength(info('ec', 192, 'secp192r1'))).toBe('EC P-192 (192 bits)');
    expect(describePublicKeyStrength(info('ec', null, 'unknown'), { privateKey: true })).toBe(
      'EC unknown (unknown bits) private key',
    );
  });

  it('falls back to weak signature OID DER matching when signatureAlgorithm is unavailable', () => {
    const oid = (der: readonly number[]): Buffer => Buffer.from(der);
    const cases: Array<[number[], string]> = [
      [[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04], 'md5WithRSAEncryption'],
      [[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05], 'sha1WithRSAEncryption'],
      [[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01], 'ecdsa-with-SHA1'],
      [[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03], 'dsaWithSHA1'],
    ];
    for (const [der, name] of cases) {
      const fake = { signatureAlgorithm: undefined, raw: oid(der) } as unknown as X509Certificate;
      expect(readSignatureAlgorithm(fake)).toBe(name);
    }
    const unknown = {
      signatureAlgorithm: undefined,
      raw: Buffer.from([0x01, 0x02, 0x03]),
    } as unknown as X509Certificate;
    expect(readSignatureAlgorithm(unknown)).toBeNull();
    const trimmed = {
      signatureAlgorithm: '  sha256WithRSAEncryption  ',
      raw: Buffer.alloc(0),
    } as unknown as X509Certificate;
    expect(readSignatureAlgorithm(trimmed)).toBe('sha256WithRSAEncryption');
    expect(MAX_SIGNATURE_ALGORITHM_LENGTH).toBe(200);
    expect(MAX_NAMED_CURVE_LENGTH).toBe(100);
  });

  it('counts presented certificate chains with cycle protection and a hard bound', () => {
    const selfSigned = peerNode('AA');
    selfSigned['issuerCertificate'] = peerNode('AA');
    expect(measureCertificateChain(asPeerCertificate(selfSigned))).toEqual({
      chainLength: 1,
      truncated: false,
    });

    const root = peerNode('CC');
    root['issuerCertificate'] = peerNode('CC');
    const intermediate = peerNode('BB', root);
    const leaf = peerNode('AA', intermediate);
    expect(measureCertificateChain(asPeerCertificate(leaf))).toEqual({
      chainLength: 3,
      truncated: false,
    });

    const loopA = peerNode('AA');
    const loopB = peerNode('BB', loopA);
    loopA['issuerCertificate'] = loopB;
    expect(measureCertificateChain(asPeerCertificate(loopA))).toEqual({
      chainLength: 2,
      truncated: false,
    });

    let current = peerNode('N8');
    for (let index = 7; index >= 1; index -= 1) {
      current = peerNode(`N${index}`, current);
    }
    expect(measureCertificateChain(asPeerCertificate(current))).toEqual({
      chainLength: MAX_CERTIFICATE_CHAIN_LENGTH,
      truncated: true,
    });
    expect(measureCertificateChain(asPeerCertificate(current), 2)).toEqual({
      chainLength: 2,
      truncated: true,
    });

    const rawOnlyRoot = { raw: Buffer.from([1, 2, 3]) };
    const rawOnlyLeaf = { raw: Buffer.from([4, 5, 6]), issuerCertificate: rawOnlyRoot };
    expect(measureCertificateChain(asPeerCertificate(rawOnlyLeaf))).toEqual({
      chainLength: 2,
      truncated: false,
    });

    const noIssuer = peerNode('AA');
    expect(measureCertificateChain(asPeerCertificate(noIssuer))).toEqual({
      chainLength: 1,
      truncated: false,
    });
  });
});
