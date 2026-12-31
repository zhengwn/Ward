/**
 * Normalized fact payloads shared between adapters (collection) and rule packs
 * (judgment). This module declares types and fact kind constants only; it has
 * no runtime logic beyond FACT_KINDS.
 */

/** Fact kinds produced by collection adapters and consumed by rules. */
export const FACT_KINDS = {
  HTTP_RESPONSE: 'http.response',
  HTTP_COOKIE: 'http.cookie',
  HTTP_PROBE: 'http.probe',
  TLS_HANDSHAKE: 'tls.handshake',
  TLS_PROTOCOL_PROBE: 'tls.protocol-probe',
} as const;

/** Union of the normalized fact kind strings. */
export type FactKind = (typeof FACT_KINDS)[keyof typeof FACT_KINDS];

/** One in-scope redirect hop recorded while fetching a URL. */
export interface HttpRedirectHop {
  /** URL that returned the redirect response. */
  url: string;
  /** 3xx response status. */
  status: number;
  /** Raw Location header value, if present. */
  location: string | null;
}

/** Payload for the "http.response" fact kind. */
export interface HttpResponseFactData {
  /** Requested target URL. */
  url: string;
  /** Final URL after in-scope redirects were followed. */
  finalUrl: string;
  method: 'GET' | 'HEAD';
  /** Final response status. */
  status: number;
  /** True when finalUrl uses https:. */
  isHttps: boolean;
  /** All response header names, lowercased, unique (deterministic order: sorted). */
  headerNames: string[];
  /** Selected response headers, lowercase keys; null when absent; values bounded/redacted. Keys include: strict-transport-security, content-security-policy, x-content-type-options, x-frame-options, referrer-policy, permissions-policy, access-control-allow-origin, access-control-allow-credentials, server, x-powered-by, content-type. */
  headers: Record<string, string | null>;
  cors: {
    allowOrigin: string | null;
    allowCredentials: boolean;
    /** Benign Origin header value sent with the root request. */
    probeOrigin: string;
    /** True when allowOrigin equals probeOrigin. */
    reflected: boolean;
  };
  redirectChain: HttpRedirectHop[];
  /** True when the root body looks like a directory listing (e.g. contains "Index of /"). */
  directoryListing: boolean;
  bodyBytesRead: number;
  bodyTruncated: boolean;
}

/** Payload for the "http.cookie" fact kind. */
export interface HttpCookieFactData {
  /** Final URL of the response that set the cookie. */
  url: string;
  name: string;
  secure: boolean;
  httpOnly: boolean;
  /** Lowercase SameSite attribute; null when absent. */
  sameSite: 'strict' | 'lax' | 'none' | null;
}

/** Curated exposure probe indicators found in a probed path response. */
export interface HttpProbeIndicators {
  gitHead: boolean;
  envFile: boolean;
  backupFile: boolean;
  serverStatus: boolean;
}

/** Payload for the "http.probe" fact kind. */
export interface HttpProbeFactData {
  url: string;
  path: string;
  status: number;
  contentType: string | null;
  indicators: HttpProbeIndicators;
}

/** Certificate summary embedded in a TLS handshake fact. */
export interface TlsCertificateFactData {
  subject: string;
  issuer: string;
  san: string[];
  /** ISO-8601 UTC timestamp. */
  validFrom: string;
  /** ISO-8601 UTC timestamp. */
  validTo: string;
  /** Lowercase hex SHA-256 fingerprint. */
  fingerprintSha256: string;
}

/** Payload for the "tls.handshake" fact kind. */
export interface TlsHandshakeFactData {
  host: string;
  port: number;
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  hostnameValid: boolean;
  hostnameError: string | null;
  certificate: TlsCertificateFactData | null;
}

/** Payload for the "tls.protocol-probe" fact kind. */
export interface TlsProtocolProbeFactData {
  host: string;
  port: number;
  protocol: 'TLSv1' | 'TLSv1.1';
  supported: boolean;
  error: string | null;
}
