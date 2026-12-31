import { X509Certificate, createPrivateKey, createPublicKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import type { Evidence, JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type { ServerTlsCheck, ServerTlsFactData } from '../../rules/facts.js';
import { redactSecretsInText } from '../shared/secrets.js';
import { boundText, lineColumnAt } from '../shared/text.js';
import { compareStrings, makeLocationEvidence, redactAndBoundText, redactLabel } from './common.js';
import type {
  FormatAnalysisInput,
  ServerConfigFileAnalysis,
  ServerConfigFinding,
  ServerConfigFormat,
} from './types.js';

export const format: ServerConfigFormat = 'tls';

const FACT_KIND = FACT_KINDS.SERVER_CONFIG_TLS;

const CHECK_INDEX: Record<ServerTlsCheck, number> = {
  'certificate-expired': 0,
  'certificate-not-yet-valid': 1,
  'weak-signature-algorithm': 2,
  'weak-public-key': 3,
  'certificate-key-mismatch': 4,
};

const CHECK_TEXT: Record<ServerTlsCheck, { title: string; note: string }> = {
  'certificate-expired': {
    title: 'TLS certificate expired',
    note: 'X.509 certificate is expired at the analysis time',
  },
  'certificate-not-yet-valid': {
    title: 'TLS certificate not yet valid',
    note: 'X.509 certificate is not yet valid at the analysis time',
  },
  'weak-signature-algorithm': {
    title: 'TLS certificate uses a weak signature algorithm',
    note: 'X.509 certificate signature algorithm is MD5 or SHA-1',
  },
  'weak-public-key': {
    title: 'TLS public key is weaker than the minimum size',
    note: 'Public key is below RSA 2048-bit or EC 256-bit strength',
  },
  'certificate-key-mismatch': {
    title: 'TLS certificate and private key do not match',
    note: 'Certificate public key differs from the private key public key',
  },
};

const WEAK_SIGNATURE_ALGORITHM_HINTS: readonly string[] = ['md5', 'sha1'];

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

interface PemBlock {
  label: string;
  beginOffset: number;
  pem: string;
}

interface OrderedFinding {
  finding: ServerConfigFinding;
  line: number;
  column: number;
  checkOrder: number;
  sequence: number;
}

interface KeyInfo {
  type: string | null;
  bits: number | null;
  curve: string | null;
}

interface CertificateSummary {
  blockIndex: number;
  line: number;
  column: number;
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  validFromMs: number;
  validToMs: number;
  signatureAlgorithm: string | null;
  publicKeyType: string | null;
  publicKeyBits: number | null;
  publicKey: KeyObject;
  keyInfo: KeyInfo;
}

interface ParsedKey {
  blockIndex: number;
  line: number;
  column: number;
  key: KeyObject;
}

interface AnalysisState {
  relativePath: string;
  content: string;
  fileLabel: string;
  now: string;
  nowMs: number;
  hasNow: boolean;
  findings: OrderedFinding[];
  limitations: string[];
  parseErrors: number;
  sequence: number;
  unsupportedKeyTypes: Set<string>;
  unknownCurves: Set<string>;
}

/**
 * Find complete PEM blocks with a linear scan. Every "-----BEGIN <LABEL>-----"
 * header requires a following newline (CRLF tolerated) and a matching
 * "-----END <LABEL>-----" marker. BEGIN/END offsets are deterministic.
 */
function findPemBlocks(content: string): PemBlock[] {
  const blocks: PemBlock[] = [];
  const beginMarker = '-----BEGIN ';
  let search = 0;
  while (search < content.length) {
    const begin = content.indexOf(beginMarker, search);
    if (begin === -1) break;
    const headerEnd = content.indexOf('-----', begin + beginMarker.length);
    if (headerEnd === -1) break;
    const label = content.slice(begin + beginMarker.length, headerEnd);
    if (!/^[A-Z0-9 ]+$/.test(label)) {
      search = begin + beginMarker.length;
      continue;
    }
    const lineEnd = content.indexOf('\n', headerEnd + 5);
    if (lineEnd === -1) {
      search = begin + beginMarker.length;
      continue;
    }
    const afterHeader = content.slice(headerEnd + 5, lineEnd);
    if (afterHeader !== '' && afterHeader !== '\r') {
      search = begin + beginMarker.length;
      continue;
    }
    const endMarker = '-----END ' + label + '-----';
    const endStart = content.indexOf(endMarker, lineEnd + 1);
    if (endStart === -1) {
      search = begin + beginMarker.length;
      continue;
    }
    const end = endStart + endMarker.length;
    blocks.push({ label, beginOffset: begin, pem: content.slice(begin, end) });
    search = end;
  }
  return blocks;
}

function isCertificateLabel(label: string): boolean {
  return label === 'CERTIFICATE';
}

function isPrivateKeyLabel(label: string): boolean {
  return label === 'PRIVATE KEY' || label.endsWith(' PRIVATE KEY');
}

function normalizePem(pem: string): string {
  return pem.replace(/\r\n/g, '\n');
}

function normalizeSubjectLine(value: string): string | null {
  const collapsed = value.replace(/\s+/g, ' ').trim();
  if (collapsed.length === 0) return null;
  const redacted = redactSecretsInText(collapsed);
  const bounded = boundText(redacted, 256);
  return bounded.length > 0 ? bounded : null;
}

function readSignatureAlgorithm(cert: X509Certificate): string | null {
  const candidate = (cert as unknown as { signatureAlgorithm?: unknown }).signatureAlgorithm;
  if (typeof candidate === 'string' && candidate.trim().length > 0) return candidate.trim();
  const raw = cert.raw;
  for (const entry of WEAK_SIGNATURE_OIDS) {
    if (raw.indexOf(Buffer.from(entry.der)) !== -1) return entry.name;
  }
  return null;
}

function inspectKey(key: KeyObject): KeyInfo {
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

function isWeakKeyInfo(info: KeyInfo): boolean {
  if (info.type === 'rsa' || info.type === 'rsa-pss') {
    return info.bits !== null && info.bits < 2048;
  }
  if (info.type === 'ec') {
    return info.bits !== null && info.bits < 256;
  }
  return false;
}

function keyStrengthValue(info: KeyInfo, privateKey: boolean): string {
  const suffix = privateKey ? ' private key' : ' key';
  if (info.type === 'rsa' || info.type === 'rsa-pss') {
    const label = info.type === 'rsa-pss' ? 'RSA-PSS' : 'RSA';
    const bits = info.bits === null ? 'unknown' : String(info.bits) + '-bit';
    return label + ' ' + bits + suffix;
  }
  const curveKey = info.curve ?? 'unknown';
  const display = EC_CURVE_DISPLAY[curveKey] ?? curveKey;
  const bitsText = info.bits === null ? 'unknown bits' : String(info.bits) + ' bits';
  return 'EC ' + display + ' (' + bitsText + ')' + (privateKey ? ' private key' : '');
}

function recordKeyLimitations(state: AnalysisState, info: KeyInfo): void {
  if (info.type !== null && !SUPPORTED_KEY_TYPES.has(info.type)) {
    state.unsupportedKeyTypes.add(info.type);
  }
  if (info.type === null) state.unsupportedKeyTypes.add('unknown');
  if (info.type === 'ec' && info.bits === null) {
    state.unknownCurves.add(info.curve ?? 'unknown');
  }
}

function headerSnippet(label: string): string {
  return '-----BEGIN ' + label + '-----';
}

function pushFinding(
  state: AnalysisState,
  check: ServerTlsCheck,
  line: number,
  column: number,
  blockIndex: number,
  blockLine: number,
  blockColumn: number,
  cert: CertificateSummary | null,
  value: string | null,
  snippetLabel: string,
  keyInfoOverride?: KeyInfo,
): void {
  const text = CHECK_TEXT[check];
  const data: ServerTlsFactData = {
    file: state.fileLabel,
    line,
    column,
    blockIndex,
    check,
    subject: cert?.subject ?? null,
    issuer: cert?.issuer ?? null,
    validFrom: cert?.validFrom ?? null,
    validTo: cert?.validTo ?? null,
    signatureAlgorithm: cert?.signatureAlgorithm ?? null,
    publicKeyType: cert?.publicKeyType ?? keyInfoOverride?.type ?? null,
    publicKeyBits: cert?.publicKeyBits ?? keyInfoOverride?.bits ?? null,
    value: value === null ? null : redactAndBoundText(value, 200),
  };
  const evidence: Evidence[] = [
    makeLocationEvidence(
      state.relativePath,
      state.content,
      { line: blockLine, column: blockColumn },
      text.note,
      { snippet: headerSnippet(snippetLabel) },
    ),
  ];
  state.sequence += 1;
  state.findings.push({
    finding: {
      factKind: FACT_KIND,
      title: text.title,
      summary: text.note,
      data: { ...data } as unknown as JsonObject,
      evidence,
      tags: ['server-config', 'tls', check],
    },
    line,
    column,
    checkOrder: CHECK_INDEX[check],
    sequence: state.sequence,
  });
}

function parseCertificate(
  state: AnalysisState,
  block: PemBlock,
  blockIndex: number,
): CertificateSummary | null {
  const position = lineColumnAt(state.content, block.beginOffset);
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(normalizePem(block.pem));
  } catch (error) {
    state.parseErrors += 1;
    const message = error instanceof Error ? error.message : String(error);
    state.limitations.push(
      'Could not parse certificate in ' +
        state.fileLabel +
        ' at line ' +
        String(position.line) +
        ': ' +
        redactAndBoundText(message.replace(/\s+/g, ' ').trim(), 200),
    );
    return null;
  }
  try {
    const fromDate =
      cert.validFromDate instanceof Date ? cert.validFromDate : new Date(cert.validFrom);
    const toDate = cert.validToDate instanceof Date ? cert.validToDate : new Date(cert.validTo);
    const keyInfo = inspectKey(cert.publicKey);
    recordKeyLimitations(state, keyInfo);
    const rawSignature = readSignatureAlgorithm(cert);
    return {
      blockIndex,
      line: position.line,
      column: position.column,
      subject: normalizeSubjectLine(cert.subject),
      issuer: normalizeSubjectLine(cert.issuer),
      validFrom: fromDate.toISOString(),
      validTo: toDate.toISOString(),
      validFromMs: fromDate.getTime(),
      validToMs: toDate.getTime(),
      signatureAlgorithm: rawSignature === null ? null : redactAndBoundText(rawSignature, 200),
      publicKeyType: keyInfo.type,
      publicKeyBits: keyInfo.bits,
      publicKey: cert.publicKey,
      keyInfo,
    };
  } catch (error) {
    state.parseErrors += 1;
    const message = error instanceof Error ? error.message : String(error);
    state.limitations.push(
      'Could not parse certificate in ' +
        state.fileLabel +
        ' at line ' +
        String(position.line) +
        ': ' +
        redactAndBoundText(message.replace(/\s+/g, ' ').trim(), 200),
    );
    return null;
  }
}

function isEncryptedOpenSshKey(label: string, pem: string): boolean {
  if (label !== 'OPENSSH PRIVATE KEY') return false;
  try {
    const body = pem
      .replace(/^-----BEGIN OPENSSH PRIVATE KEY-----/, '')
      .replace(/-----END OPENSSH PRIVATE KEY-----[\s\S]*$/, '')
      .replace(/\s+/g, '');
    if (body.length === 0) return false;
    const data = Buffer.from(body, 'base64');
    const magic = Buffer.from('openssh-key-v1\0', 'binary');
    if (data.length < magic.length + 4) return false;
    if (!data.subarray(0, magic.length).equals(magic)) return false;
    const offset = magic.length;
    const length = data.readUInt32BE(offset);
    const cipherStart = offset + 4;
    if (length > 64 || cipherStart + length > data.length) return false;
    const cipher = data.subarray(cipherStart, cipherStart + length).toString('ascii');
    return cipher.length > 0 && cipher !== 'none';
  } catch {
    return false;
  }
}

function looksEncryptedPem(label: string, pem: string): boolean {
  if (label === 'ENCRYPTED PRIVATE KEY') return true;
  if (/Proc-Type:\s*4,\s*ENCRYPTED/i.test(pem)) return true;
  if (/^DEK-Info:/im.test(pem)) return true;
  return isEncryptedOpenSshKey(label, pem);
}

function isEncryptedKeyError(message: string, code: string): boolean {
  if (/ERR_OSSL_(?:EVP_)?BAD_DECRYPT|BAD_PASSWORD|BAD_PASSPHRASE/i.test(code)) return true;
  return /encrypted|passphrase|pass phrase|bad decrypt|bad password/i.test(message);
}

function parsePrivateKey(
  state: AnalysisState,
  block: PemBlock,
  blockIndex: number,
): ParsedKey | null {
  const position = lineColumnAt(state.content, block.beginOffset);
  if (looksEncryptedPem(block.label, block.pem)) {
    state.limitations.push(
      'Encrypted private key block in ' +
        state.fileLabel +
        ' at line ' +
        String(position.line) +
        ' was not inspected.',
    );
    return null;
  }
  try {
    const key = createPrivateKey(normalizePem(block.pem));
    return { blockIndex, line: position.line, column: position.column, key };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const rawCode = (error as { code?: unknown } | null)?.code;
    const code = typeof rawCode === 'string' ? rawCode : '';
    if (isEncryptedKeyError(message, code)) {
      state.limitations.push(
        'Encrypted private key block in ' +
          state.fileLabel +
          ' at line ' +
          String(position.line) +
          ' was not inspected.',
      );
      return null;
    }
    state.parseErrors += 1;
    state.limitations.push(
      'Could not parse private key in ' +
        state.fileLabel +
        ' at line ' +
        String(position.line) +
        ': ' +
        redactAndBoundText(message.replace(/\s+/g, ' ').trim(), 200),
    );
    return null;
  }
}

function checkCertificate(
  state: AnalysisState,
  cert: CertificateSummary,
  blockLabel: string,
): void {
  if (state.hasNow) {
    if (state.nowMs > cert.validToMs && cert.validTo !== null) {
      pushFinding(
        state,
        'certificate-expired',
        cert.line,
        cert.column,
        cert.blockIndex,
        cert.line,
        cert.column,
        cert,
        'validTo=' + cert.validTo + ' now=' + state.now,
        blockLabel,
      );
    }
    if (state.nowMs < cert.validFromMs && cert.validFrom !== null) {
      pushFinding(
        state,
        'certificate-not-yet-valid',
        cert.line,
        cert.column,
        cert.blockIndex,
        cert.line,
        cert.column,
        cert,
        'validFrom=' + cert.validFrom + ' now=' + state.now,
        blockLabel,
      );
    }
  }
  const signature = cert.signatureAlgorithm;
  if (signature !== null) {
    const lower = signature.toLowerCase();
    if (WEAK_SIGNATURE_ALGORITHM_HINTS.some((hint) => lower.includes(hint))) {
      pushFinding(
        state,
        'weak-signature-algorithm',
        cert.line,
        cert.column,
        cert.blockIndex,
        cert.line,
        cert.column,
        cert,
        signature,
        blockLabel,
      );
    }
  }
  if (isWeakKeyInfo(cert.keyInfo)) {
    pushFinding(
      state,
      'weak-public-key',
      cert.line,
      cert.column,
      cert.blockIndex,
      cert.line,
      cert.column,
      cert,
      keyStrengthValue(cert.keyInfo, false),
      blockLabel,
    );
  }
}

function analyze(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  const rawLabel = redactLabel(input.relativePath);
  const fileLabel = rawLabel.length > 0 ? rawLabel : 'configuration';
  const parsedNow = Date.parse(input.now);
  const state: AnalysisState = {
    relativePath: input.relativePath,
    content: input.content,
    fileLabel,
    now: input.now,
    nowMs: parsedNow,
    hasNow: Number.isFinite(parsedNow),
    findings: [],
    limitations: [],
    parseErrors: 0,
    sequence: 0,
    unsupportedKeyTypes: new Set(),
    unknownCurves: new Set(),
  };

  const blocks = findPemBlocks(input.content);
  if (blocks.length === 0) {
    return {
      findings: [],
      limitations: ['No PEM certificate or private key blocks found in ' + fileLabel + '.'],
      parseErrors: 1,
    };
  }
  if (!state.hasNow) {
    state.limitations.push(
      'Analysis timestamp could not be parsed; certificate validity was not evaluated in ' +
        fileLabel +
        '.',
    );
  }

  let certificateBlocks = 0;
  let privateKeyBlocks = 0;
  const certificates: CertificateSummary[] = [];
  const parsedKeys: ParsedKey[] = [];

  for (let index = 0; index < blocks.length; index += 1) {
    const block = blocks[index];
    if (block === undefined) continue;
    if (isCertificateLabel(block.label)) {
      certificateBlocks += 1;
      const cert = parseCertificate(state, block, index);
      if (cert !== null) {
        certificates.push(cert);
        checkCertificate(state, cert, block.label);
      }
      continue;
    }
    if (isPrivateKeyLabel(block.label)) {
      privateKeyBlocks += 1;
      const parsed = parsePrivateKey(state, block, index);
      if (parsed !== null) parsedKeys.push(parsed);
    }
  }

  if (certificateBlocks === 0) {
    for (const parsed of parsedKeys) {
      let publicKey: KeyObject;
      try {
        publicKey = createPublicKey(parsed.key);
      } catch {
        publicKey = parsed.key;
      }
      const info = inspectKey(publicKey);
      recordKeyLimitations(state, info);
      if (isWeakKeyInfo(info)) {
        pushFinding(
          state,
          'weak-public-key',
          parsed.line,
          parsed.column,
          parsed.blockIndex,
          parsed.line,
          parsed.column,
          null,
          keyStrengthValue(info, true),
          blocks[parsed.blockIndex]?.label ?? 'PRIVATE KEY',
          info,
        );
      }
    }
  }

  if (certificateBlocks === 1 && privateKeyBlocks === 1) {
    if (certificates.length === 1 && parsedKeys.length === 1) {
      const cert = certificates[0];
      const parsed = parsedKeys[0];
      if (cert !== undefined && parsed !== undefined) {
        try {
          const certSpki = cert.publicKey.export({ type: 'spki', format: 'der' });
          const keySpki = createPublicKey(parsed.key).export({ type: 'spki', format: 'der' });
          if (!certSpki.equals(keySpki)) {
            const label = blocks[cert.blockIndex]?.label ?? 'CERTIFICATE';
            pushFinding(
              state,
              'certificate-key-mismatch',
              cert.line,
              cert.column,
              cert.blockIndex,
              cert.line,
              cert.column,
              cert,
              'certificate #1 matches no private key',
              label,
            );
          }
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          state.limitations.push(
            'Could not compare certificate and private key in ' +
              fileLabel +
              ': ' +
              redactAndBoundText(message.replace(/\s+/g, ' ').trim(), 200),
          );
        }
      }
    }
  } else if (certificateBlocks > 0 && privateKeyBlocks > 0) {
    state.limitations.push(
      'Certificate/private-key mismatch check skipped in ' +
        fileLabel +
        ': file contains ' +
        String(certificateBlocks) +
        ' certificate(s) and ' +
        String(privateKeyBlocks) +
        ' private key(s).',
    );
  }

  if (state.unsupportedKeyTypes.size > 0) {
    const types = [...state.unsupportedKeyTypes].sort(compareStrings).join(', ');
    state.limitations.push(
      'Public-key strength is not evaluated for ' + types + ' key(s) in ' + fileLabel + '.',
    );
  }
  if (state.unknownCurves.size > 0) {
    const curves = [...state.unknownCurves].sort(compareStrings).join(', ');
    state.limitations.push(
      'EC curve ' +
        curves +
        ' has no known bit size in ' +
        fileLabel +
        '; key strength was not evaluated.',
    );
  }

  state.findings.sort((a, b) => {
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    if (a.checkOrder !== b.checkOrder) return a.checkOrder - b.checkOrder;
    return a.sequence - b.sequence;
  });

  return {
    findings: state.findings.map((entry) => entry.finding),
    limitations: state.limitations,
    parseErrors: state.parseErrors,
  };
}

/**
 * Analyze PEM certificate and private-key blocks with node:crypto only (no
 * network, no file writes). Certificate expiry is evaluated against
 * input.now; encrypted private keys are never inspected; private key and
 * certificate body content never appears in findings, data or evidence
 * snippets. Keys other than RSA (>= 2048 bits) and EC (>= 256 bits) are not
 * flagged for weak public key strength and produce an explicit limitation.
 * Never throws: malformed PEM blocks yield parseErrors plus limitations.
 */
export function analyzeFile(input: FormatAnalysisInput): ServerConfigFileAnalysis {
  try {
    return analyze(input);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const label = redactLabel(input.relativePath);
    return {
      findings: [],
      limitations: [
        'Failed to analyze TLS file ' +
          (label.length > 0 ? label : 'configuration') +
          ': ' +
          redactAndBoundText(message.replace(/\s+/g, ' ').trim(), 200),
      ],
      parseErrors: 1,
    };
  }
}
