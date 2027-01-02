import { X509Certificate } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import { WardError } from '../../core/errors.js';
import type {
  Evidence,
  FindingDraft,
  JsonObject,
  ToolContext,
  ToolOutput,
} from '../../core/types.js';
import { evaluateRules } from '../../rules/engine.js';
import { FACT_KINDS } from '../../rules/facts.js';
import type { TlsHandshakeFactData, TlsProtocolProbeFactData } from '../../rules/facts.js';
import type { RuleFact } from '../../rules/types.js';
import { readIntegerArg, readRulesSelectionArg } from '../shared/args.js';
import {
  MAX_CERTIFICATE_CHAIN_LENGTH,
  MAX_NAMED_CURVE_LENGTH,
  MAX_SIGNATURE_ALGORITHM_LENGTH,
  extractX509CertificateMetadata,
  measureCertificateChain,
} from '../shared/x509.js';
import type { X509CertificateMetadata } from '../shared/x509.js';
import {
  LEGACY_PROBE_CAVEAT,
  RateLimiter,
  boundText,
  errorMessage,
  readNumberArg,
  readScopeArg,
} from './common.js';
import { assertHostInScope } from './scope.js';

const HANDSHAKE_OBSERVATION_ID = 'website_tls_audit:obs:handshake';
const MAX_SNIPPET_LENGTH = 1024;
const MAX_EVIDENCE_ERROR_LENGTH = 300;
/** Maximum length of a formatted certificate subject/issuer DN. */
export const MAX_DN_LENGTH = 512;
/** Maximum length of one subjectAltName entry. */
export const MAX_SAN_ENTRY_LENGTH = 255;
/** Maximum number of subjectAltName entries retained. */
export const MAX_SAN_ENTRIES = 64;

const LEGACY_PROTOCOLS = [
  { protocol: 'TLSv1', idSuffix: 'legacy-tlsv1' },
  { protocol: 'TLSv1.1', idSuffix: 'legacy-tlsv1_1' },
] as const;

type LegacyProtocol = (typeof LEGACY_PROTOCOLS)[number]['protocol'];

type CertificateSnapshot = {
  subject: string;
  issuer: string;
  san: string[];
  validFrom: string;
  validTo: string;
  fingerprintSha256: string;
  signatureAlgorithm: string | null;
  publicKeyType: string | null;
  publicKeyBits: number | null;
  namedCurve: string | null;
  selfSigned: boolean;
  chainLength: number;
};

type HandshakeSnapshot = {
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  hostnameValid: boolean;
  hostnameError: string | null;
  certificate: CertificateSnapshot | null;
  certificateTruncated: boolean;
  chainTruncated: boolean;
  metadataError: string | null;
};

/** Build an unbounded DN string from a certificate subject/issuer record. */
function formatDnRaw(value: unknown): string {
  if (typeof value !== 'object' || value === null) return '(unknown)';
  const record = value as Record<string, unknown>;
  const entries: string[] = [];
  for (const key of Object.keys(record).sort()) {
    const field = record[key];
    if (field === undefined || field === null) continue;
    if (Array.isArray(field)) {
      const joined = field
        .filter((item): item is string => typeof item === 'string' && item.length > 0)
        .join(', ');
      if (joined.length > 0) entries.push(`${key}=${joined}`);
    } else if (typeof field === 'string' && field.length > 0) {
      entries.push(`${key}=${field}`);
    }
  }
  return entries.length > 0 ? entries.join(', ') : '(unknown)';
}

/** Format a certificate DN bounded to MAX_DN_LENGTH characters. */
export function formatDn(value: unknown): string {
  return boundText(formatDnRaw(value), MAX_DN_LENGTH);
}

export interface SubjectAltNameSummary {
  entries: string[];
  truncated: boolean;
}

/**
 * Parse and bound a subjectAltName string: each entry is capped at
 * MAX_SAN_ENTRY_LENGTH characters and at most MAX_SAN_ENTRIES entries are
 * retained. Truncated values end with an ellipsis.
 */
export function parseSubjectAltNames(value: string | undefined): SubjectAltNameSummary {
  if (value === undefined || value.trim().length === 0) {
    return { entries: [], truncated: false };
  }
  const rawEntries = value
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  const retained = rawEntries.slice(0, MAX_SAN_ENTRIES);
  const truncated =
    rawEntries.length > MAX_SAN_ENTRIES ||
    retained.some((entry) => entry.length > MAX_SAN_ENTRY_LENGTH);
  return {
    entries: retained.map((entry) => boundText(entry, MAX_SAN_ENTRY_LENGTH)),
    truncated,
  };
}

function toIsoTimestamp(value: string | undefined): string {
  if (value === undefined || value.length === 0) return '(unknown)';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toISOString();
}

function normalizeFingerprint(value: string | undefined): string {
  return (value ?? '').replace(/:/g, '').toLowerCase();
}

function readCertificateMetadata(cert: tls.PeerCertificate): {
  metadata: X509CertificateMetadata | null;
  error: string | null;
} {
  const raw = (cert as unknown as { raw?: unknown }).raw;
  if (!Buffer.isBuffer(raw) || raw.length === 0) {
    return { metadata: null, error: 'certificate DER data is not available' };
  }
  try {
    const x509 = new X509Certificate(raw);
    return { metadata: extractX509CertificateMetadata(x509), error: null };
  } catch (error) {
    return {
      metadata: null,
      error: boundText(errorMessage(error), MAX_EVIDENCE_ERROR_LENGTH),
    };
  }
}

function extractCertificate(
  cert: tls.PeerCertificate,
  metadata: X509CertificateMetadata | null,
  chain: { chainLength: number; truncated: boolean },
): { certificate: CertificateSnapshot; truncated: boolean } | null {
  const record = cert as unknown as Record<string, unknown>;
  if (record === null || typeof record !== 'object' || Object.keys(record).length === 0) {
    return null;
  }
  const fingerprint = normalizeFingerprint(cert.fingerprint256);
  if (
    fingerprint.length === 0 &&
    cert.subject === undefined &&
    cert.issuer === undefined &&
    cert.valid_from === undefined
  ) {
    return null;
  }
  const rawSubject = formatDnRaw(cert.subject);
  const rawIssuer = formatDnRaw(cert.issuer);
  const subject = boundText(rawSubject, MAX_DN_LENGTH);
  const issuer = boundText(rawIssuer, MAX_DN_LENGTH);
  const san = parseSubjectAltNames(cert.subjectaltname);
  const truncated = subject !== rawSubject || issuer !== rawIssuer || san.truncated;
  const fallbackSelfSigned =
    rawSubject !== '(unknown)' && rawSubject === rawIssuer && rawIssuer !== '(unknown)';
  return {
    certificate: {
      subject,
      issuer,
      san: san.entries,
      validFrom: toIsoTimestamp(cert.valid_from),
      validTo: toIsoTimestamp(cert.valid_to),
      fingerprintSha256: fingerprint,
      signatureAlgorithm: metadata?.signatureAlgorithm ?? null,
      publicKeyType: metadata?.publicKeyType ?? null,
      publicKeyBits: metadata?.publicKeyBits ?? null,
      namedCurve: metadata?.namedCurve ?? null,
      selfSigned: metadata?.selfSigned ?? fallbackSelfSigned,
      chainLength: chain.chainLength,
    },
    truncated,
  };
}

function performHandshake(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<HandshakeSnapshot> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let socket: tls.TLSSocket | undefined;
    const timerRef: { current: ReturnType<typeof setTimeout> | undefined } = { current: undefined };

    const cleanup = (): void => {
      if (timerRef.current !== undefined) clearTimeout(timerRef.current);
      try {
        socket?.destroy();
      } catch {
        // Ignore cleanup failures.
      }
    };

    const fail = (cause: unknown): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(cause instanceof Error ? cause : new Error(String(cause)));
    };

    try {
      socket = tls.connect({
        host,
        port,
        servername: net.isIP(host) === 0 ? host : undefined,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      });
    } catch (error) {
      fail(error);
      return;
    }

    timerRef.current = setTimeout(() => {
      fail(new Error(`timed out after ${timeoutMs} ms`));
    }, timeoutMs);

    socket.once('secureConnect', () => {
      if (settled) return;
      try {
        const protocol = socket?.getProtocol() ?? null;
        const cipherInfo = socket?.getCipher();
        const cipher = cipherInfo?.name ?? cipherInfo?.standardName ?? null;
        const authorized = socket?.authorized === true;
        const rawAuthorizationError = socket?.authorizationError;
        const authorizationError =
          rawAuthorizationError !== undefined &&
          rawAuthorizationError !== null &&
          String(rawAuthorizationError).length > 0
            ? String(rawAuthorizationError)
            : null;
        const cert = socket?.getPeerCertificate(true) as tls.PeerCertificate | undefined;
        const metadataResult =
          cert === undefined ? { metadata: null, error: null } : readCertificateMetadata(cert);
        const chain =
          cert === undefined ? { chainLength: 0, truncated: false } : measureCertificateChain(cert);
        const extracted =
          cert === undefined ? null : extractCertificate(cert, metadataResult.metadata, chain);
        const certificate = extracted?.certificate ?? null;
        const certificateTruncated = extracted?.truncated ?? false;
        const chainTruncated = certificate !== null && chain.truncated;
        const metadataError = certificate !== null ? metadataResult.error : null;
        let hostnameValid = false;
        let hostnameError: string | null = null;
        if (cert !== undefined) {
          try {
            const identityError = tls.checkServerIdentity(host, cert);
            if (identityError === undefined) {
              hostnameValid = true;
            } else {
              hostnameError = identityError.message;
            }
          } catch (error) {
            hostnameValid = false;
            hostnameError = errorMessage(error);
          }
        } else {
          hostnameError = 'server did not present a certificate';
        }
        const snapshot: HandshakeSnapshot = {
          protocol,
          cipher,
          authorized,
          authorizationError,
          hostnameValid,
          hostnameError,
          certificate,
          certificateTruncated,
          chainTruncated,
          metadataError,
        };
        if (settled) return;
        settled = true;
        cleanup();
        resolve(snapshot);
      } catch (error) {
        fail(error);
      }
    });
    socket.on('error', (error) => {
      fail(error);
    });
    socket.on('timeout', () => {
      fail(new Error(`timed out after ${timeoutMs} ms`));
    });
    socket.on('close', () => {
      if (!settled) fail(new Error('connection closed before TLS handshake completed'));
    });
  });
}

function probeLegacyProtocol(
  host: string,
  port: number,
  protocol: LegacyProtocol,
  timeoutMs: number,
): Promise<{ supported: boolean; error: string | null }> {
  return new Promise((resolve) => {
    let settled = false;
    let socket: tls.TLSSocket | undefined;
    const timerRef: { current: ReturnType<typeof setTimeout> | undefined } = { current: undefined };

    const finish = (supported: boolean, error: string | null): void => {
      if (settled) return;
      settled = true;
      if (timerRef.current !== undefined) clearTimeout(timerRef.current);
      try {
        socket?.destroy();
      } catch {
        // Ignore cleanup failures.
      }
      resolve({ supported, error });
    };

    try {
      socket = tls.connect({
        host,
        port,
        servername: net.isIP(host) === 0 ? host : undefined,
        rejectUnauthorized: false,
        minVersion: protocol,
        maxVersion: protocol,
        timeout: timeoutMs,
      });
    } catch (error) {
      finish(false, boundText(errorMessage(error), MAX_EVIDENCE_ERROR_LENGTH));
      return;
    }

    timerRef.current = setTimeout(() => {
      finish(false, `timed out after ${timeoutMs} ms`);
    }, timeoutMs);
    socket.once('secureConnect', () => {
      finish(true, null);
    });
    socket.on('error', (error) => {
      finish(false, boundText(errorMessage(error), MAX_EVIDENCE_ERROR_LENGTH));
    });
    socket.on('timeout', () => {
      finish(false, `timed out after ${timeoutMs} ms`);
    });
    socket.on('close', () => {
      if (!settled) finish(false, 'connection closed before TLS handshake completed');
    });
  });
}

export async function executeWebsiteTlsAudit(context: ToolContext): Promise<ToolOutput> {
  const args = context.args;
  const scope = readScopeArg(args);
  const rulesSelection = readRulesSelectionArg(args);
  const timeoutMs = readIntegerArg(args, 'timeoutMs', 10000);
  const rateLimitPerSecond = readNumberArg(args, 'rateLimitPerSecond', 2);

  const targetUrlText = context.target.path;
  let parsed: URL;
  try {
    parsed = new URL(targetUrlText);
  } catch (error) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Invalid website URL "${targetUrlText}": ${errorMessage(error)}`,
      hint: 'Pass a valid https:// URL with a hostname to website_tls_audit.',
      details: { target: targetUrlText },
      cause: error,
    });
  }
  if (parsed.protocol !== 'https:') {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `website_tls_audit requires an https:// URL; received "${targetUrlText}"`,
      hint: 'Pass an https:// URL to website_tls_audit (use website_audit for plain HTTP checks).',
      details: { target: targetUrlText, scheme: parsed.protocol },
    });
  }
  if (parsed.hostname.length === 0) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Website URL "${targetUrlText}" does not contain a hostname`,
      hint: 'Pass a valid https:// URL with a hostname to website_tls_audit.',
      details: { target: targetUrlText },
    });
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Website URL "${targetUrlText}" must not include a username or password`,
      hint: 'Remove embedded credentials from the URL; Ward never sends credentials.',
      details: { target: targetUrlText },
    });
  }

  const host =
    parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname;
  const port = parsed.port.length > 0 ? Number(parsed.port) : 443;
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new WardError({
      code: 'TARGET_REJECTED',
      message: `Website URL "${targetUrlText}" has an invalid port`,
      hint: 'Use an https:// URL with a valid TCP port (1-65535) or omit the port for 443.',
      details: { target: targetUrlText },
    });
  }
  assertHostInScope(host, scope);

  const limiter = new RateLimiter(rateLimitPerSecond);
  let requestsMade = 0;

  await limiter.acquire();
  requestsMade += 1;
  let snapshot: HandshakeSnapshot;
  try {
    snapshot = await performHandshake(host, port, timeoutMs);
  } catch (error) {
    const causeText = errorMessage(error);
    throw new WardError({
      code: 'TOOL_EXECUTION_FAILED',
      message: `TLS handshake with "${host}:${port}" failed: ${causeText}`,
      hint: 'Check that the host and port are correct, reachable from this machine and serving TLS; a plain HTTP port or a rejected handshake cannot be inspected.',
      details: { host, port, cause: causeText },
      cause: error,
    });
  }

  const source = `${host}:${port}`;
  const handshakeData = {
    host,
    port,
    protocol: snapshot.protocol,
    cipher: snapshot.cipher,
    authorized: snapshot.authorized,
    authorizationError: snapshot.authorizationError,
    hostnameValid: snapshot.hostnameValid,
    hostnameError: snapshot.hostnameError,
    certificate: snapshot.certificate,
  } satisfies TlsHandshakeFactData;

  const certificateSubject = snapshot.certificate?.subject ?? '(none)';
  const handshakeSnippet = boundText(
    `TLS ${snapshot.protocol ?? 'unknown'}, cipher ${snapshot.cipher ?? 'unknown'}, certificate subject=${certificateSubject}; authorized=${String(snapshot.authorized)}; hostnameValid=${String(snapshot.hostnameValid)}`,
    MAX_SNIPPET_LENGTH,
  );
  const handshakeEvidence: Evidence = {
    kind: 'tls',
    source,
    snippet: handshakeSnippet,
    note: 'TLS handshake inspection; rejectUnauthorized is disabled only to read the certificate and record trust status, and no application data is sent.',
    extra: {
      protocol: snapshot.protocol,
      cipher: snapshot.cipher,
      authorized: snapshot.authorized,
      authorizationError: snapshot.authorizationError,
      hostnameValid: snapshot.hostnameValid,
      hostnameError: snapshot.hostnameError,
      certificate:
        snapshot.certificate === null
          ? null
          : {
              subject: snapshot.certificate.subject,
              issuer: snapshot.certificate.issuer,
              san: [...snapshot.certificate.san],
              validFrom: snapshot.certificate.validFrom,
              validTo: snapshot.certificate.validTo,
              fingerprintSha256: snapshot.certificate.fingerprintSha256,
              signatureAlgorithm: snapshot.certificate.signatureAlgorithm,
              publicKeyType: snapshot.certificate.publicKeyType,
              publicKeyBits: snapshot.certificate.publicKeyBits,
              namedCurve: snapshot.certificate.namedCurve,
              selfSigned: snapshot.certificate.selfSigned,
              chainLength: snapshot.certificate.chainLength,
            },
    },
  };
  const handshakeObservation: FindingDraft = {
    id: HANDSHAKE_OBSERVATION_ID,
    findingType: 'observation',
    kind: 'tls.handshake',
    title:
      snapshot.protocol !== null
        ? `TLS handshake with ${source} negotiated ${snapshot.protocol}`
        : `TLS handshake with ${source} failed to negotiate a protocol`,
    data: handshakeData,
    evidence: [handshakeEvidence],
  };

  const observationDrafts: FindingDraft[] = [handshakeObservation];
  const facts: RuleFact[] = [
    {
      kind: FACT_KINDS.TLS_HANDSHAKE,
      observationId: HANDSHAKE_OBSERVATION_ID,
      data: handshakeData,
    },
  ];
  const legacyProbes: Array<{ protocol: LegacyProtocol; supported: boolean }> = [];

  for (const legacy of LEGACY_PROTOCOLS) {
    await limiter.acquire();
    requestsMade += 1;
    const outcome = await probeLegacyProtocol(host, port, legacy.protocol, timeoutMs);
    legacyProbes.push({ protocol: legacy.protocol, supported: outcome.supported });
    const observationId = `website_tls_audit:obs:${legacy.idSuffix}`;
    const probeData = {
      host,
      port,
      protocol: legacy.protocol,
      supported: outcome.supported,
      error: outcome.error,
    } satisfies TlsProtocolProbeFactData;
    const statusText = outcome.supported ? 'supported' : 'not supported';
    const probeSnippet = boundText(
      `TLS protocol probe ${legacy.protocol} on ${source}: ${statusText}${
        outcome.error !== null ? ` (${outcome.error})` : ''
      }`,
      MAX_SNIPPET_LENGTH,
    );
    const probeObservation: FindingDraft = {
      id: observationId,
      findingType: 'observation',
      kind: 'tls.protocol-probe',
      title: `Legacy protocol probe ${legacy.protocol} on ${source}: ${statusText}`,
      data: probeData,
      evidence: [
        {
          kind: 'tls',
          source,
          snippet: probeSnippet,
          note: 'Legacy protocol support probe; success depends on both the server and the local Node.js/OpenSSL policy, so a failed probe does not prove the server rejected the protocol.',
          extra: {
            protocol: legacy.protocol,
            supported: outcome.supported,
            error: outcome.error,
          },
        },
      ],
    };
    observationDrafts.push(probeObservation);
    facts.push({ kind: FACT_KINDS.TLS_PROTOCOL_PROBE, observationId, data: probeData });
  }

  const engine = evaluateRules({
    toolName: 'website_tls_audit',
    facts,
    observations: observationDrafts,
    timestamp: context.timestamp,
    selection: rulesSelection,
  });

  const findings = [...observationDrafts, ...engine.conclusions];
  const summary = `TLS ${snapshot.protocol ?? 'unknown'} on ${source} with cipher ${
    snapshot.cipher ?? 'unknown'
  }; trusted=${String(snapshot.authorized)}; hostnameValid=${String(
    snapshot.hostnameValid,
  )}; ${observationDrafts.length} observation(s) and ${engine.conclusions.length} conclusion(s).`;
  const data: JsonObject = {
    host,
    port,
    protocol: snapshot.protocol,
    cipher: snapshot.cipher,
    authorized: snapshot.authorized,
    hostnameValid: snapshot.hostnameValid,
    legacyProbes: legacyProbes.map((probe) => ({
      protocol: probe.protocol,
      supported: probe.supported,
    })),
    requestsMade,
    rateLimitPerSecond,
    timeoutMs,
    scope,
    rulePacks: engine.rulePacks.map((pack) => ({ id: pack.id, version: pack.version })),
    rulesEvaluated: engine.rulesEvaluated,
    rulesMatched: engine.rulesMatched,
  };

  const runLimitations = [LEGACY_PROBE_CAVEAT];
  if (snapshot.certificateTruncated) {
    runLimitations.push(
      `Certificate details were truncated for output: subject/issuer are limited to ${MAX_DN_LENGTH} characters, each SAN entry to ${MAX_SAN_ENTRY_LENGTH} characters and at most ${MAX_SAN_ENTRIES} SAN entries are retained (truncated values end with "...").`,
    );
  }
  if (snapshot.chainTruncated) {
    runLimitations.push(
      `Certificate chain inspection stopped after the first ${MAX_CERTIFICATE_CHAIN_LENGTH} certificate(s); deeper issuers were not inspected.`,
    );
  }
  if (snapshot.metadataError !== null) {
    runLimitations.push(
      `Certificate X.509 metadata could not be parsed (${snapshot.metadataError}); signature algorithm, public key and self-signed fields are null or false. Signature algorithms are limited to ${MAX_SIGNATURE_ALGORITHM_LENGTH} characters and EC curve names to ${MAX_NAMED_CURVE_LENGTH} characters.`,
    );
  }

  return {
    findings,
    limitations: runLimitations,
    summary,
    data,
  };
}
