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
  FRONTEND_SOURCE_MAP: 'frontend.source-map',
  FRONTEND_ENV_FILE: 'frontend.env-file',
  FRONTEND_DEBUG_CONFIG: 'frontend.debug-config',
  FRONTEND_DEPENDENCY: 'frontend.dependency',
  FRONTEND_SECRET: 'frontend.secret',
  FRONTEND_PATTERN: 'frontend.pattern',
  FRONTEND_SRI: 'frontend.sri',
  FRONTEND_HTML_CSP: 'frontend.html-csp',
  ELECTRON_WEB_PREFERENCES: 'electron.web-preferences',
  ELECTRON_HTML_CSP: 'electron.html-csp',
  ELECTRON_CONTEXT_BRIDGE: 'electron.context-bridge',
  ELECTRON_NAVIGATION: 'electron.navigation',
  ELECTRON_OPEN_EXTERNAL: 'electron.open-external',
  ELECTRON_CERT_VALIDATION: 'electron.cert-validation',
  ELECTRON_AUTO_UPDATE: 'electron.auto-update',
  ELECTRON_SECRET: 'electron.secret',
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

/** Coarse category of a detected secret. */
export type SecretCategory = 'private-key' | 'cloud-key' | 'token' | 'generic';

/** Stable identifier of a curated secret detector pattern. */
export type SecretPatternId =
  | 'private-key'
  | 'aws-access-key'
  | 'google-api-key'
  | 'stripe-live-key'
  | 'github-token'
  | 'slack-token'
  | 'jwt'
  | 'generic-assignment';

/** Payload for the "frontend.source-map" fact kind. */
export interface FrontendSourceMapFactData {
  file: string;
  line: number;
  column: number;
  /** As written (bounded <=256); null for a bare .map file found in the tree. */
  mappingUrl: string | null;
  /** Relative path of the .map file in the target when present. */
  mapFile: string | null;
  mapIsPresent: boolean;
  /** True when the parsed map has at least one non-empty sourcesContent string. */
  mapHasSourcesContent: boolean;
  /** Number of entries in map.sources (0 when absent/unparsed). */
  mapSourcesCount: number;
  /** Bounded (<=200) error when .map is present but invalid JSON/schema. */
  mapParseError: string | null;
}

/** Payload for the "frontend.env-file" fact kind. */
export interface FrontendEnvFileFactData {
  /** Relative path (e.g. ".env", "config/.env.production"). */
  file: string;
  /** Sorted unique key names only; NEVER values; capped at 50. */
  keyNames: string[];
  /** Total key count (may exceed keyNames.length). */
  keyCount: number;
}

/** Payload for the "frontend.debug-config" fact kind. */
export interface FrontendDebugConfigFactData {
  file: string;
  line: number;
  column: number;
  indicator: 'node-env-development' | 'debug-true' | 'dev-flag-true' | 'mode-development';
  /** Bounded <=200, secret-redacted. */
  snippet: string;
}

/** Payload for the "frontend.dependency" fact kind. */
export interface FrontendDependencyFactData {
  /** "package.json" or a relative path. */
  file: string;
  line: number;
  column: number;
  name: string;
  /** Declared range, bounded <=120. */
  versionRange: string;
  scope: 'dependencies' | 'devDependencies' | 'peerDependencies' | 'optionalDependencies';
}

/** Payload for the "frontend.secret" fact kind. */
export interface FrontendSecretFactData {
  patternId: SecretPatternId;
  category: SecretCategory;
  /** Human pattern label, e.g. "AWS access key id". */
  label: string;
  /** Relative path or "<map> → <source>". */
  file: string;
  line: number;
  column: number;
  /** maskSecret output only. */
  maskedValue: string;
  /** Present for generic-assignment matches. */
  keyName?: string;
}

/** Payload for the "frontend.pattern" fact kind. */
export interface FrontendPatternFactData {
  patternId: 'postmessage-wildcard' | 'eval' | 'innerhtml' | 'target-blank' | 'token-storage';
  file: string;
  line: number;
  column: number;
  /** Bounded <=200, secret-redacted. */
  snippet: string;
}

/** Payload for the "frontend.sri" fact kind. */
export interface FrontendSriFactData {
  file: string;
  line: number;
  column: number;
  tag: 'script' | 'link';
  /** Bounded <=256, secret-redacted (src/href as written). */
  url: string;
}

/** Payload for the "frontend.html-csp" and "electron.html-csp" fact kinds. */
export interface HtmlCspMetaFactData {
  file: string;
  line: number;
  column: number;
  hasMetaCsp: boolean;
  /** Bounded <=512 CSP meta content when present. */
  content: string | null;
  hasUnsafeInline: boolean;
  /** A bare '*' source expression is present. */
  hasWildcard: boolean;
}

/** Payload for the "electron.web-preferences" fact kind. */
export interface ElectronWebPreferencesFactData {
  file: string;
  line: number;
  column: number;
  nodeIntegration: boolean | null;
  contextIsolation: boolean | null;
  sandbox: boolean | null;
  webSecurity: boolean | null;
  allowRunningInsecureContent: boolean | null;
  enableRemoteModule: boolean | null;
  /** Literal preload path when present, bounded. */
  preload: string | null;
}

/** Payload for the "electron.context-bridge" fact kind. */
export interface ElectronContextBridgeFactData {
  file: string;
  line: number;
  column: number;
  /** First arg to exposeInMainWorld (bounded). */
  apiName: string;
  /** Exposed object exposes ipcRenderer directly. */
  exposesIpcRenderer: boolean;
  /** Exposed function passes an arbitrary channel to ipcRenderer send/invoke. */
  genericIpcPassthrough: boolean;
  /** Sorted: shell, fs, child_process, require, exec, etc. */
  dangerousModules: string[];
}

/** Payload for the "electron.navigation" fact kind. */
export interface ElectronNavigationFactData {
  /** Relative files referencing BrowserWindow (sorted). */
  mainFiles: string[];
  /** will-navigate handler registered in scanned sources. */
  hasWillNavigate: boolean;
  /** setWindowOpenHandler called in scanned sources. */
  hasWindowOpenHandler: boolean;
  /** setPermissionRequestHandler called in scanned sources. */
  hasPermissionRequestHandler: boolean;
  /** Literal http:// URL passed to loadURL. */
  loadsHttpUrl: boolean;
}

/** Payload for the "electron.open-external" fact kind. */
export interface ElectronOpenExternalFactData {
  file: string;
  line: number;
  column: number;
  /** Bounded <=200 secret-redacted argument text. */
  argument: string;
  /** True when argument is a plain string literal. */
  isLiteral: boolean;
  literalUrlScheme: 'http' | 'https' | 'file' | 'other' | null;
}

/** Payload for the "electron.cert-validation" fact kind. */
export interface ElectronCertValidationFactData {
  file: string;
  line: number;
  column: number;
  indicator:
    'certificate-error-allow' | 'set-certificate-verify-proc-zero' | 'reject-unauthorized-false';
}

/** Payload for the "electron.auto-update" fact kind. */
export interface ElectronAutoUpdateFactData {
  /** Relative files referencing autoUpdater / electron-updater (sorted). */
  files: string[];
  /** First literal feed URL found (bounded <=256). */
  feedUrl: string | null;
  feedScheme: 'http' | 'https' | null;
  /** Literal allowDowngrade value when found. */
  allowDowngrade: boolean | null;
  /** Scanned sources mention verifyUpdateCodeSignature / verifyUpdateSignature / verifySignature. */
  hasSignatureVerification: boolean;
}

/** Payload for the "electron.secret" fact kind. */
export interface ElectronSecretFactData {
  patternId: SecretPatternId;
  category: SecretCategory;
  label: string;
  /** Relative path or "app.asar:<entry>". */
  file: string;
  line: number;
  column: number;
  /** maskSecret output only. */
  maskedValue: string;
  /** Present for generic-assignment matches. */
  keyName?: string;
}
