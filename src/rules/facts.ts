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
  SERVER_CONFIG_NGINX: 'server-config.nginx',
  SERVER_CONFIG_SSHD: 'server-config.sshd',
  SERVER_CONFIG_SYSTEMD: 'server-config.systemd',
  SERVER_CONFIG_DOCKERFILE: 'server-config.dockerfile',
  SERVER_CONFIG_COMPOSE: 'server-config.compose',
  SERVER_CONFIG_KUBERNETES: 'server-config.kubernetes',
  SERVER_CONFIG_TLS: 'server-config.tls',
  GENERIC_SECRET: 'generic.secret',
  GO_BINARY_BUILDINFO: 'go-binary.buildinfo',
  GO_BINARY_BUILD_SETTING: 'go-binary.build-setting',
  GO_BINARY_MODULE: 'go-binary.module',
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

/** An HTTPS-to-HTTP redirect downgrade that was blocked and not followed. */
export type HttpBlockedDowngrade = {
  /** HTTPS URL that returned the redirect response. */
  url: string;
  /** 3xx response status. */
  status: number;
  /** Bounded, sanitized Location header value, if present. */
  location: string | null;
  /** Sanitized plain-HTTP redirect target that was not requested. */
  targetUrl: string;
};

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
  /** Selected response headers, lowercase keys; null when absent; values bounded/redacted. Keys include: strict-transport-security, content-security-policy, content-security-policy-report-only, x-content-type-options, x-frame-options, referrer-policy, permissions-policy, cross-origin-opener-policy, cross-origin-embedder-policy, cross-origin-resource-policy, access-control-allow-origin, access-control-allow-credentials, server, x-powered-by, content-type. */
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
  /** HTTPS-to-HTTP redirect downgrade that was blocked and not followed; null when none occurred. */
  blockedDowngrade: HttpBlockedDowngrade | null;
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
  /** Lowercased Domain attribute without a leading dot, bounded to 253 characters; null when absent. */
  domain?: string | null;
  /** Bounded Path attribute value; null when absent. */
  path?: string | null;
  /** ISO-8601 UTC timestamp parsed from the Expires attribute; null when absent or invalid. */
  expires?: string | null;
  /** Integer seconds parsed from the Max-Age attribute; null when absent or invalid. */
  maxAge?: number | null;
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
  /** Bounded, secret-redacted signature algorithm (e.g. sha256WithRSAEncryption); null when unavailable. */
  signatureAlgorithm?: string | null;
  /** Public key algorithm type (e.g. rsa, rsa-pss, ec, ed25519); null when unavailable. */
  publicKeyType?: string | null;
  /** Public key size in bits; null when unknown. */
  publicKeyBits?: number | null;
  /** EC named curve (e.g. prime256v1) when applicable; null otherwise. */
  namedCurve?: string | null;
  /** True when the certificate subject equals its issuer (self-signed leaf). */
  selfSigned?: boolean;
  /** Number of unique certificates inspected in the presented chain (bounded 1..6). */
  chainLength?: number;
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

/** Payload check kinds for the "server-config.nginx" fact kind. */
export type ServerNginxCheck =
  | 'weak-ssl-protocols'
  | 'ssl-protocols-missing'
  | 'weak-ssl-ciphers'
  | 'missing-security-headers'
  | 'autoindex-enabled'
  | 'server-tokens-enabled'
  | 'cors-wildcard'
  | 'proxy-pass-http'
  | 'alias-traversal-risk';

/** Payload for the "server-config.nginx" fact kind. */
export interface ServerNginxFactData {
  file: string;
  line: number;
  column: number;
  check: ServerNginxCheck;
  value: string | null;
  missing?: string[];
}

/** Payload check kinds for the "server-config.sshd" fact kind. */
export type ServerSshdCheck =
  | 'permit-root-login'
  | 'permit-empty-passwords'
  | 'password-authentication'
  | 'weak-kex'
  | 'weak-ciphers'
  | 'weak-macs'
  | 'max-auth-tries-high'
  | 'x11-forwarding'
  | 'allow-tcp-forwarding'
  | 'permit-user-environment';

/** Payload for the "server-config.sshd" fact kind. */
export interface ServerSshdFactData {
  file: string;
  line: number;
  column: number;
  check: ServerSshdCheck;
  directive: string;
  value: string;
  matched?: string[];
}

/** Payload check kinds for the "server-config.systemd" fact kind. */
export type ServerSystemdCheck =
  'runs-as-root' | 'missing-hardening' | 'plaintext-secret' | 'dangerous-command';

/** Payload for the "server-config.systemd" fact kind. */
export interface ServerSystemdFactData {
  file: string;
  line: number;
  column: number;
  check: ServerSystemdCheck;
  unit: string | null;
  value: string | null;
  missing?: string[];
  keyName?: string | null;
  maskedValue?: string | null;
}

/** Payload check kinds for the "server-config.dockerfile" fact kind. */
export type ServerDockerfileCheck =
  | 'root-user'
  | 'missing-user'
  | 'privileged'
  | 'latest-tag'
  | 'add-remote-url'
  | 'curl-pipe-shell'
  | 'plaintext-secret'
  | 'docker-sock';

/** Payload for the "server-config.dockerfile" fact kind. */
export interface ServerDockerfileFactData {
  file: string;
  line: number;
  column: number;
  check: ServerDockerfileCheck;
  instruction: string;
  stage: string | null;
  value: string | null;
  keyName?: string | null;
  maskedValue?: string | null;
}

/** Payload check kinds for the "server-config.compose" fact kind. */
export type ServerComposeCheck =
  | 'privileged'
  | 'root-user'
  | 'docker-sock'
  | 'dangerous-capability'
  | 'host-network'
  | 'plaintext-secret'
  | 'latest-image'
  | 'missing-healthcheck';

/** Payload for the "server-config.compose" fact kind. */
export interface ServerComposeFactData {
  file: string;
  line: number;
  column: number;
  service: string;
  check: ServerComposeCheck;
  value: string | null;
  keyName?: string | null;
  maskedValue?: string | null;
}

/** Payload check kinds for the "server-config.kubernetes" fact kind. */
export type ServerKubernetesCheck =
  | 'privileged'
  | 'allow-privilege-escalation'
  | 'run-as-root'
  | 'missing-run-as-non-root'
  | 'hostpath-mount'
  | 'host-namespace'
  | 'rbac-wildcard'
  | 'ingress-missing-tls'
  | 'secret-plaintext'
  | 'secret-missing-encryption-annotation';

/** Payload for the "server-config.kubernetes" fact kind. */
export interface ServerKubernetesFactData {
  file: string;
  line: number;
  column: number;
  documentIndex: number;
  kind: string;
  name: string | null;
  check: ServerKubernetesCheck;
  value: string | null;
  keyName?: string | null;
  maskedValue?: string | null;
}

/** Payload check kinds for the "server-config.tls" fact kind. */
export type ServerTlsCheck =
  | 'certificate-expired'
  | 'certificate-not-yet-valid'
  | 'weak-signature-algorithm'
  | 'weak-public-key'
  | 'certificate-key-mismatch';

/** Payload for the "generic.secret" fact kind (generic_secret_scan observation data). */
export interface GenericSecretFactData {
  patternId: SecretPatternId;
  category: SecretCategory;
  label: string;
  /** maskSecret/private-key masked output only; never the raw secret. */
  maskedValue: string;
  /** Absolute byte offset of the match in the scanned file. */
  offset: number;
  /** Matched span length in bytes. */
  length: number;
  /** 1-based line for text files; omitted for binary files. */
  line?: number;
  /** 1-based column for text files; omitted for binary files. */
  column?: number;
  /** True when the target was classified as binary/raw bytes. */
  binary: boolean;
  /** Present for generic-assignment matches. */
  keyName?: string;
}

/** Payload for the "server-config.tls" fact kind. */
export interface ServerTlsFactData {
  file: string;
  line: number;
  column: number;
  blockIndex: number;
  check: ServerTlsCheck;
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  signatureAlgorithm: string | null;
  publicKeyType: string | null;
  publicKeyBits: number | null;
  value: string | null;
}

/** Payload for the "go-binary.buildinfo" fact kind (one per parseable slice buildinfo). */
export interface GoBinaryBuildInfoFactData {
  container: 'elf' | 'macho' | 'macho-fat' | 'pe';
  format: 'elf' | 'macho' | 'pe';
  bits: 32 | 64;
  endianness: 'little' | 'big';
  /** Fat Mach-O slice index; null for single-image containers. */
  sliceIndex: number | null;
  /** Slice architecture label for fat Mach-O; null otherwise. */
  arch: string | null;
  /** Containing section name, or null when found by bounded magic fallback. */
  section: string | null;
  sectionSource: 'named-section' | 'fallback-scan';
  sectionOffset: number;
  fileOffset: number;
  length: number;
  /** Bounded, redacted toolchain version string (for example go1.22.1). */
  toolchain: string;
  modinfoPresent: boolean;
  /** Bounded, redacted package path from the `path` record; null when absent. */
  packagePath: string | null;
  /** Bounded, redacted main module path from the `mod` record; null when absent. */
  mainModulePath: string | null;
  /** Parsed module records (main + dependencies + replace) in file order. */
  moduleCount: number;
  dependencyCount: number;
  replaceCount: number;
  buildSettingCount: number;
  /** True when a `-trimpath=true` (or empty flag) build setting is recorded. */
  hasTrimpath: boolean;
  /** True when a non-empty `vcs.revision` build setting is recorded. */
  vcsRevisionPresent: boolean;
  /** Parsed `vcs.modified` value; null when absent or not true/false. */
  vcsModified: boolean | null;
  /** True when the underlying parser truncated modules/fields/bytes. */
  truncated: boolean;
}

/** Payload for the "go-binary.build-setting" fact kind. */
export interface GoBinaryBuildSettingFactData {
  /** Bounded, redacted setting key. */
  key: string;
  /** Bounded, redacted setting value; raw secret values never appear. */
  value: string;
}

/** Payload for the "go-binary.module" fact kind. */
export interface GoBinaryModuleFactData {
  role: 'main' | 'dependency' | 'replace';
  /** Bounded, redacted module path. */
  path: string;
  /** Bounded, redacted module version. */
  version: string;
  /** Bounded, redacted module sum; null when absent. */
  sum: string | null;
  /** True when this main/dependency record was replaced by a following `=>` line. */
  replaced: boolean;
  /** For replace records: replaced module path; null otherwise. */
  replacesPath: string | null;
  /** For replace records: replaced module version; null otherwise. */
  replacesVersion: string | null;
  /** For replace records: target path is a local filesystem path. */
  localPath: boolean;
  /** True when any module field was truncated by the parser field cap. */
  truncated: boolean;
}
