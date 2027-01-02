import type { JsonObject } from '../../core/types.js';
import { FACT_KINDS } from '../facts.js';
import type {
  FrontendDebugConfigFactData,
  FrontendDependencyFactData,
  FrontendEnvFileFactData,
  FrontendPatternFactData,
  FrontendSecretFactData,
  FrontendSourceMapFactData,
  FrontendSriFactData,
  HtmlCspMetaFactData,
} from '../facts.js';
import type { RuleMatch, RulePack } from '../types.js';

/**
 * Runtime shape guards for fact payloads. Rules are pure and must return null
 * instead of throwing when a fact payload is missing optional fields.
 */

type FieldBag<T> = Partial<Record<keyof T, unknown>>;

function fieldBag<T>(data: JsonObject): FieldBag<T> {
  return data as unknown as FieldBag<T>;
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function booleanOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

interface SecretView {
  patternId: string | null;
  category: string | null;
  label: string | null;
  file: string | null;
  line: number | null;
  column: number | null;
  maskedValue: string | null;
  keyName: string | null;
}

function parseSecret(fact: { data: JsonObject }): SecretView {
  const raw = fieldBag<FrontendSecretFactData>(fact.data);
  return {
    patternId: stringOrNull(raw['patternId']),
    category: stringOrNull(raw['category']),
    label: stringOrNull(raw['label']),
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    maskedValue: stringOrNull(raw['maskedValue']),
    keyName: stringOrNull(raw['keyName']),
  };
}

/** Deterministic, masked-only secret context shared by the four frontend secret rules. */
function secretMatch(data: SecretView): RuleMatch {
  const result: JsonObject = {
    file: data.file,
    line: data.line,
    column: data.column,
    patternId: data.patternId,
    category: data.category,
    label: data.label,
    maskedValue: data.maskedValue,
  };
  if (data.keyName !== null) result['keyName'] = data.keyName;
  return { data: result };
}

interface SourceMapView {
  file: string | null;
  line: number | null;
  column: number | null;
  mappingUrl: string | null;
  mapFile: string | null;
  mapIsPresent: boolean;
  mapHasSourcesContent: boolean;
  mapSourcesCount: number | null;
  mapParseError: string | null;
}

function parseSourceMap(fact: { data: JsonObject }): SourceMapView {
  const raw = fieldBag<FrontendSourceMapFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    mappingUrl: stringOrNull(raw['mappingUrl']),
    mapFile: stringOrNull(raw['mapFile']),
    mapIsPresent: raw['mapIsPresent'] === true,
    mapHasSourcesContent: raw['mapHasSourcesContent'] === true,
    mapSourcesCount: numberOrNull(raw['mapSourcesCount']),
    mapParseError: stringOrNull(raw['mapParseError']),
  };
}

interface EnvFileView {
  file: string | null;
  keyNames: string[];
  keyCount: number | null;
}

function parseEnvFile(fact: { data: JsonObject }): EnvFileView {
  const raw = fieldBag<FrontendEnvFileFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    keyNames: stringArray(raw['keyNames']),
    keyCount: numberOrNull(raw['keyCount']),
  };
}

interface DebugConfigView {
  file: string | null;
  line: number | null;
  column: number | null;
  indicator: string | null;
  snippet: string | null;
}

function parseDebugConfig(fact: { data: JsonObject }): DebugConfigView {
  const raw = fieldBag<FrontendDebugConfigFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    indicator: stringOrNull(raw['indicator']),
    snippet: stringOrNull(raw['snippet']),
  };
}

interface DependencyView {
  file: string | null;
  line: number | null;
  column: number | null;
  name: string | null;
  versionRange: string | null;
  scope: string | null;
}

function parseDependency(fact: { data: JsonObject }): DependencyView {
  const raw = fieldBag<FrontendDependencyFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    name: stringOrNull(raw['name']),
    versionRange: stringOrNull(raw['versionRange']),
    scope: stringOrNull(raw['scope']),
  };
}

const UNPINNED_RANGES: ReadonlySet<string> = new Set(['*', 'latest', 'x', '>=0', '>=0.0.0']);
const UNPINNED_PREFIXES: readonly string[] = ['http://', 'https://', 'git+', 'github:'];

function isUnpinnedRange(versionRange: string | null): boolean {
  if (versionRange === null) return false;
  const normalized = versionRange.trim().toLowerCase();
  if (normalized === '') return false;
  if (UNPINNED_RANGES.has(normalized)) return true;
  return UNPINNED_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}

interface PatternView {
  patternId: string | null;
  file: string | null;
  line: number | null;
  column: number | null;
  snippet: string | null;
}

function parsePattern(fact: { data: JsonObject }): PatternView {
  const raw = fieldBag<FrontendPatternFactData>(fact.data);
  return {
    patternId: stringOrNull(raw['patternId']),
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    snippet: stringOrNull(raw['snippet']),
  };
}

function patternMatch(data: PatternView): RuleMatch {
  return {
    data: {
      patternId: data.patternId,
      file: data.file,
      line: data.line,
      column: data.column,
      snippet: data.snippet,
    },
  };
}

interface SriView {
  file: string | null;
  line: number | null;
  column: number | null;
  tag: string | null;
  url: string | null;
}

function parseSri(fact: { data: JsonObject }): SriView {
  const raw = fieldBag<FrontendSriFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    tag: stringOrNull(raw['tag']),
    url: stringOrNull(raw['url']),
  };
}

interface HtmlCspView {
  file: string | null;
  line: number | null;
  column: number | null;
  hasMetaCsp: boolean | null;
  content: string | null;
  hasUnsafeInline: boolean;
  hasWildcard: boolean;
}

function parseHtmlCsp(fact: { data: JsonObject }): HtmlCspView {
  const raw = fieldBag<HtmlCspMetaFactData>(fact.data);
  return {
    file: stringOrNull(raw['file']),
    line: numberOrNull(raw['line']),
    column: numberOrNull(raw['column']),
    hasMetaCsp: booleanOrNull(raw['hasMetaCsp']),
    content: stringOrNull(raw['content']),
    hasUnsafeInline: raw['hasUnsafeInline'] === true,
    hasWildcard: raw['hasWildcard'] === true,
  };
}

/** Deterministic web frontend security baseline rule pack. */
export const frontendRulePack: RulePack = {
  id: 'frontend',
  version: '1.0.0',
  title: 'Web frontend security baseline',
  description:
    'Deterministic baseline rules for hardcoded frontend secrets, exposed source maps, committed environment files, debug configuration, unpinned dependencies, unsafe DOM and messaging patterns, missing Subresource Integrity and missing or weak Content-Security-Policy meta tags.',
  rules: [
    {
      id: 'frontend.secret.private-key',
      title: 'Private key material found in frontend source',
      description:
        'A private key block (for example an RSA, EC or OpenSSH private key) was detected in frontend source or a source map. Anything shipped to a browser is readable by any visitor, so the key must be treated as compromised.',
      kind: 'frontend.secret.private-key',
      severity: 'high',
      cwe: ['CWE-321'],
      tags: ['frontend', 'secret', 'private-key'],
      confidence: 0.75,
      appliesTo: FACT_KINDS.FRONTEND_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'private-key') return null;
        return secretMatch(data);
      },
      remediation: {
        summary:
          'Remove the private key from frontend code and assets, rotate it, and keep signing keys only on a trusted backend.',
        steps: [
          'Revoke and reissue every key pair whose private key was exposed; treat the key as compromised even if it only appeared in a build artifact.',
          'Remove the private key from source, bundles, source maps and version history, and load it at runtime from a server-side secret store.',
          'Purge build caches and CDN artifacts that still contain the old bundle, then rebuild and redeploy.',
          'Add a pre-commit or CI secret scan so private key material cannot be committed again.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/321.html',
          'https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched the private key block header (-----BEGIN ... PRIVATE KEY-----) in scanned frontend text with the curated detector; the key is masked and never validated.',
      },
      limitations: [
        'Pattern-based detection: any "-----BEGIN ... PRIVATE KEY-----" header is flagged even when the block is an example, a test fixture or a placeholder with no usable key material.',
        'Adjacent unterminated PEM headers separated only by whitespace are merged into one finding to keep pathological repeated-header inputs linear; the scan is marked truncated and a limitation is added.',
        'The key is never parsed or validated, and only the masked value is reported; real key material could exist without its header in the scanned files.',
        'Only scanned files and source maps are covered; keys injected at build time or kept in a backend secret store are not visible to the scan.',
      ],
    },
    {
      id: 'frontend.secret.cloud-key',
      title: 'Cloud provider access key embedded in frontend code',
      description:
        'A cloud provider access key (for example an AWS access key id or Google API key) was detected in frontend source. Bundled JavaScript is public, so the credential must be treated as compromised.',
      kind: 'frontend.secret.cloud-key',
      severity: 'high',
      cwe: ['CWE-798'],
      tags: ['frontend', 'secret', 'credential'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.FRONTEND_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'cloud-key') return null;
        return secretMatch(data);
      },
      remediation: {
        summary:
          'Remove the cloud credential from frontend code, revoke it, and move privileged cloud calls behind a backend or short-lived scoped credentials.',
        steps: [
          'Deactivate the exposed access key in the cloud IAM console and review audit logs for unauthorized use.',
          'Remove the key from source and bundles, and move cloud API calls to a backend service that holds the credential server-side.',
          'Where the browser genuinely needs cloud access, issue short-lived credentials scoped to the minimum required permissions.',
          'Rebuild and redeploy all artifacts, including CDN caches and source maps that embedded the old value.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched curated cloud provider key patterns (AWS access key id, Google API key and similar) in scanned frontend text; only the masked value is recorded.',
      },
      limitations: [
        'Pattern-based heuristic: a matching token may be a test key, public client key or placeholder, and the credential is never used or validated.',
        'A key may be intentionally restricted for client use (for example an API key limited by HTTP referrer), which still warrants review but is not automatically a breach.',
        'Only text in scanned files and source maps is covered; keys fetched at runtime are not detected.',
      ],
    },
    {
      id: 'frontend.secret.token',
      title: 'Access token embedded in frontend code',
      description:
        'A bearer or API token (for example a Stripe live key, GitHub token, Slack token or JWT) was detected in frontend source. Client-side code is readable by anyone who loads the application.',
      kind: 'frontend.secret.token',
      severity: 'high',
      cwe: ['CWE-798'],
      tags: ['frontend', 'secret', 'token'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.FRONTEND_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'token') return null;
        return secretMatch(data);
      },
      remediation: {
        summary:
          'Revoke the exposed token, remove it from frontend code, and exchange user sessions for short-lived tokens through a backend.',
        steps: [
          'Revoke the token with the issuing provider (for example GitHub, Stripe or Slack) and review its recent usage for abuse.',
          'Remove the token from source, bundles and source maps; perform privileged API calls from a backend or serverless function instead.',
          'For user sessions, use short-lived access tokens issued by your own backend instead of embedding static tokens in the client.',
          'Rebuild and redeploy, and purge CDN caches that still serve bundles containing the token.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched curated token patterns (provider API tokens and JWT structure) in scanned frontend text; the token is masked and never validated.',
      },
      limitations: [
        'Pattern-based heuristic: test tokens, public identifiers and example strings can match the same patterns, and the token is never used or validated.',
        'A JWT is flagged by structure only; whether it carries sensitive claims or is long-lived is not evaluated.',
        'Only text in scanned files and source maps is covered; tokens obtained at runtime are not detected.',
      ],
    },
    {
      id: 'frontend.secret.generic-assignment',
      title: 'Hardcoded credential-like assignment found in frontend code',
      description:
        'A quoted assignment of a secret-like value to a key such as api_key, secret, password or access_token was detected in frontend source. Client-side values are public, so such assignments risk leaking credentials.',
      kind: 'frontend.secret.generic-assignment',
      severity: 'medium',
      cwe: ['CWE-798'],
      tags: ['frontend', 'secret', 'heuristic'],
      confidence: 0.55,
      appliesTo: FACT_KINDS.FRONTEND_SECRET,
      evaluate(fact) {
        const data = parseSecret(fact);
        if (data.category !== 'generic') return null;
        // Short values masked as <redacted> stay observations only.
        if (data.maskedValue === '<redacted>') return null;
        return secretMatch(data);
      },
      remediation: {
        summary:
          'Move real secret values out of frontend code, load them from a backend, and confirm any detected value is not a usable credential.',
        steps: [
          'Inspect the flagged occurrence and confirm whether the assigned value is a real credential; rotate it if it is.',
          'Replace hardcoded values with runtime configuration fetched from a backend or with non-secret public identifiers.',
          'Keep examples and defaults as obvious placeholders and load real secrets from a server-side secret store.',
          'Add a secret scanner to pre-commit hooks and CI to catch future hardcoded credentials.',
        ],
        links: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/798.html',
          'https://12factor.net/config',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched curated generic assignments (quoted values of 12 or more characters) or extended sensitive-key assignments (quoted or unquoted env-style token/password keys) in scanned frontend text, skipping common placeholders and benign identifier-like or same-key values (for example authentication, document.cookie, password); only the masked value is recorded.',
      },
      limitations: [
        'Heuristic pattern with a high false-positive rate: public configuration keys, analytics ids and test strings assigned to secret-like names are flagged too.',
        'Values built by concatenation, loaded from configuration or minified beyond recognition are not detected; extended assignment values skip benign identifier-like/enum words and values that repeat the key name.',
        'Plain lowercase generic values, dotted identifier-like values and lowercase hyphenated words are treated as benign and skipped; the value is masked and never validated against any service, and obvious placeholders (changeme, your_, example, redacted) are skipped by the detector.',
        'Short values masked as <redacted> remain observations only and are not elevated to conclusions by this rule; inspect the backing observation manually.',
      ],
    },
    {
      id: 'frontend.sourcemap.exposed',
      title: 'Source map is reachable alongside the frontend bundle',
      description:
        'A sourceMappingURL comment or a .map file in the target indicates that a source map is shipped with the frontend. Source maps expose original source structure and can disclose internal code, file paths and comments.',
      kind: 'frontend.sourcemap.exposed',
      severity: 'medium',
      cwe: ['CWE-540'],
      tags: ['frontend', 'source-map'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.FRONTEND_SOURCE_MAP,
      evaluate(fact) {
        const data = parseSourceMap(fact);
        if (!data.mapIsPresent) return null;
        return {
          data: {
            file: data.file,
            line: data.line,
            column: data.column,
            mappingUrl: data.mappingUrl,
            mapFile: data.mapFile,
            mapIsPresent: data.mapIsPresent,
            mapHasSourcesContent: data.mapHasSourcesContent,
            mapSourcesCount: data.mapSourcesCount,
            mapParseError: data.mapParseError,
          },
        };
      },
      remediation: {
        summary:
          'Do not publish source maps to production, or restrict access to them and exclude them from the deployed bundle.',
        steps: [
          'Disable source map generation for production builds (for example build.sourcemap: false in Vite or output.sourceMap: false in webpack) or upload maps to an error-monitoring service instead of shipping them.',
          'Delete existing .map files from the deployment bundle and CDN, and remove the //# sourceMappingURL comments from public assets.',
          'If maps must exist for debugging, store them behind authentication and access control rather than on the public origin.',
          'Rebuild and redeploy, then re-check that .map paths are no longer served.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Tools/Debugger/How_to/Use_a_source_map',
          'https://web.dev/articles/source-maps',
          'https://cwe.mitre.org/data/definitions/540.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Traced sourceMappingURL comments to .map files and bare .map files in the scanned target; the rule matches when the referenced or found map file is present in the target.',
      },
      limitations: [
        'Confirms a source map is present in the scanned target; whether the deployment server actually serves it publicly is not tested.',
        'Source maps uploaded only to an error-monitoring service outside the target never appear as files and are not reported.',
        'The map contents beyond the presence of embedded sources are not analysed by this rule.',
      ],
    },
    {
      id: 'frontend.sourcemap.sources-content',
      title: 'Source map embeds original source code (sourcesContent)',
      description:
        'The source map present in the target embeds original sources via sourcesContent, so the complete readable source of the application is shipped with the build.',
      kind: 'frontend.sourcemap.sources-content',
      severity: 'high',
      cwe: ['CWE-540'],
      tags: ['frontend', 'source-map', 'code-disclosure'],
      confidence: 0.95,
      appliesTo: FACT_KINDS.FRONTEND_SOURCE_MAP,
      evaluate(fact) {
        const data = parseSourceMap(fact);
        if (!data.mapIsPresent || !data.mapHasSourcesContent) return null;
        return {
          data: {
            file: data.file,
            line: data.line,
            column: data.column,
            mappingUrl: data.mappingUrl,
            mapFile: data.mapFile,
            mapIsPresent: data.mapIsPresent,
            mapHasSourcesContent: data.mapHasSourcesContent,
            mapSourcesCount: data.mapSourcesCount,
            mapParseError: data.mapParseError,
          },
        };
      },
      remediation: {
        summary:
          'Remove source maps that embed sourcesContent from production artifacts and rotate anything the leaked source reveals.',
        steps: [
          'Disable source map generation or use a hidden-source-map mode that does not embed sourcesContent in public artifacts.',
          'Delete .map files with embedded sources from the bundle and CDN, and remove sourceMappingURL comments from public assets.',
          'Review the leaked source for hardcoded secrets, internal endpoints and comments, and rotate any exposed credentials or keys.',
          'If debugging maps are needed, upload them privately to an error monitor instead of serving them publicly.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Tools/Debugger/How_to/Use_a_source_map',
          'https://web.dev/articles/source-maps',
          'https://webpack.js.org/configuration/devtool/',
          'https://cwe.mitre.org/data/definitions/540.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed the source map found at the target and checked map.sourcesContent for at least one non-empty source string.',
      },
      limitations: [
        'Only the map files present in the scanned target are parsed; a map served from another origin is not fetched or inspected.',
        'The embedded source is not scanned for secrets by this rule; secret rules run separately on scanned text.',
        'A map with sourcesContent may be intentionally restricted to authenticated debugging tools; exposure depends on deployment.',
      ],
    },
    {
      id: 'frontend.env.committed',
      title: 'Environment file (.env) is present in the frontend target',
      description:
        'An environment file such as .env or .env.production was found in the scanned target. Environment files commonly hold credentials, API keys and deployment configuration and should not ship with frontend source or builds.',
      kind: 'frontend.env-file',
      severity: 'medium',
      cwe: ['CWE-538'],
      tags: ['frontend', 'config', 'env'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.FRONTEND_ENV_FILE,
      evaluate(fact) {
        const data = parseEnvFile(fact);
        return {
          data: {
            file: data.file,
            keyNames: data.keyNames,
            keyCount: data.keyCount,
          },
        };
      },
      remediation: {
        summary:
          'Remove environment files from frontend source and build output, keep them out of version control, and inject public settings at build time.',
        steps: [
          'Remove .env and .env.* files from the repository and from deployed build artifacts; add them to .gitignore.',
          'Commit only an example template (.env.example) with placeholder values and document the required keys.',
          'Treat every value in the file as exposed: rotate credentials and API keys it contained, and replace frontend-relevant values with public build-time configuration.',
          'If history contains the file, purge it from version history or treat all historical values as compromised.',
        ],
        links: [
          'https://12factor.net/config',
          'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/538.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Detected a file named .env or .env.<suffix> (excluding template names such as .env.example) in the scanned target and parsed its variable names only.',
      },
      limitations: [
        'Reports the presence of an environment file, not whether its values are sensitive or actually used by the frontend build.',
        'Only key names are parsed and reported; values are never read into the result and are not assessed.',
        'Template files (.env.example, .env.sample, .env.template, .env.dist) are excluded by the detector.',
      ],
    },
    {
      id: 'frontend.debug.config',
      title: 'Development or debug configuration indicator found',
      description:
        'A debug-oriented configuration value was found (for example NODE_ENV set to development, a debug flag set to true, a dev flag enabled or mode set to development). Debug modes can enable verbose errors, source maps and development builds in production.',
      kind: 'frontend.debug-config',
      severity: 'low',
      cwe: ['CWE-489'],
      tags: ['frontend', 'debug', 'config'],
      confidence: 0.65,
      appliesTo: FACT_KINDS.FRONTEND_DEBUG_CONFIG,
      evaluate(fact) {
        const data = parseDebugConfig(fact);
        return {
          data: {
            file: data.file,
            line: data.line,
            column: data.column,
            indicator: data.indicator,
            snippet: data.snippet,
          },
        };
      },
      remediation: {
        summary:
          'Ensure production builds do not contain development or debug flags, and gate diagnostics behind explicit, disabled-by-default settings.',
        steps: [
          'Set NODE_ENV and the bundler mode to production for production builds.',
          'Remove or default to false any debug flags (debug: true, devMode: true) in configuration shipped to users.',
          'Verify the production bundle does not contain development warnings, verbose error output or dev-only tooling.',
          'Rebuild and redeploy after correcting the configuration.',
        ],
        links: [
          'https://cwe.mitre.org/data/definitions/489.html',
          'https://12factor.net/config',
          'https://owasp.org/www-project-web-security-testing-guide/',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched curated debug configuration indicators (development NODE_ENV, debug/dev flags set to true, development mode) in scanned text.',
      },
      limitations: [
        'Pattern-based heuristic: values inside comments, tests, stories or dev-only entry points can trigger the rule.',
        'A development indicator does not prove debug information is exposed in the deployed production build.',
        'Only literal configuration text in scanned files is inspected; values computed at runtime or injected by the build environment are not observed.',
      ],
    },
    {
      id: 'frontend.dependency.unpinned',
      title: 'Dependency declared with an unpinned or remote version range',
      description:
        'A dependency in package.json uses a wildcard, latest, a loose >=0 range or a remote URL/alias instead of a bounded version range. Unpinned ranges allow unreviewed or malicious versions to be installed without a deliberate update.',
      kind: 'frontend.dependency',
      severity: 'low',
      cwe: ['CWE-1395'],
      tags: ['frontend', 'dependency'],
      confidence: 0.9,
      appliesTo: FACT_KINDS.FRONTEND_DEPENDENCY,
      evaluate(fact) {
        const data = parseDependency(fact);
        if (!isUnpinnedRange(data.versionRange)) return null;
        return {
          data: {
            file: data.file,
            line: data.line,
            column: data.column,
            name: data.name,
            versionRange: data.versionRange,
            scope: data.scope,
          },
        };
      },
      remediation: {
        summary:
          'Pin dependencies to reviewed versions or narrow ranges, and install from a lockfile with integrity checks.',
        steps: [
          'Replace wildcard, latest, x, >=0 and >=0.0.0 ranges with an exact version or a narrow range that matches the audited release.',
          'Replace remote URL, git+ and github: specifiers with registry versions, or pin them to a specific commit and review the source.',
          'Commit the lockfile (package-lock.json) so installs resolve to the same reviewed versions.',
          'Enable automated dependency review or Dependabot alerts to track updates deliberately.',
        ],
        links: [
          'https://semver.org/',
          'https://owasp.org/www-project-dependency-check/',
          'https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/1395.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Parsed package.json dependency scopes and compared the declared version range against wildcard, latest, x, >=0, >=0.0.0 and remote specifier (http://, https://, git+, github:) forms.',
      },
      limitations: [
        'Checks only declared ranges in package.json; installed or transitive dependency versions are not resolved.',
        'An unpinned range is a supply-chain hygiene risk, not proof that a vulnerable or malicious version is installed.',
        'A lockfile entry, npm overrides or trusted registry policies can mitigate the range in practice and are not evaluated.',
      ],
    },
    {
      id: 'frontend.pattern.postmessage-wildcard',
      title: 'postMessage called with a wildcard target origin',
      description:
        'postMessage was called with "*" as the target origin. A wildcard target origin sends the message to any origin framing or hosting the page and cannot restrict who receives the data.',
      kind: 'frontend.pattern.postmessage-wildcard',
      severity: 'medium',
      cwe: ['CWE-346'],
      tags: ['frontend', 'pattern', 'postmessage'],
      confidence: 0.7,
      appliesTo: FACT_KINDS.FRONTEND_PATTERN,
      evaluate(fact) {
        const data = parsePattern(fact);
        if (data.patternId !== 'postmessage-wildcard') return null;
        return patternMatch(data);
      },
      remediation: {
        summary:
          'Pass an explicit, trusted target origin to postMessage and validate message origin and source on the receiver.',
        steps: [
          "Replace the '*' target origin with the exact origin of the intended receiver (for example 'https://app.example.com').",
          'On the receiving side, verify event.origin against an allow-list and check event.source before using the message data.',
          'Do not send secrets, tokens or personal data through postMessage to wildcard targets.',
          'Keep the allowed origin in configuration so a mismatch fails visibly instead of leaking data.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage',
          'https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html',
          'https://html.spec.whatwg.org/multipage/web-messaging.html',
          'https://cwe.mitre.org/data/definitions/346.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          "Matched postMessage calls whose targetOrigin argument is a wildcard '*' literal in scanned frontend source.",
      },
      limitations: [
        'Pattern-based heuristic: a wildcard may be intentional for messages that carry no sensitive data, and formatting or variables can hide the receiver origin.',
        'The rule does not verify whether the receiving page validates event.origin.',
        'Minified or dynamically constructed postMessage calls are not reliably detected.',
      ],
    },
    {
      id: 'frontend.pattern.eval',
      title: 'Use of eval or dynamic code execution construct',
      description:
        'A direct eval() or equivalent string-to-code evaluation was found in frontend source. Evaluating strings as code can turn attacker-controlled data into script execution and blocks a strict CSP.',
      kind: 'frontend.pattern.eval',
      severity: 'medium',
      cwe: ['CWE-95'],
      tags: ['frontend', 'pattern', 'code-execution'],
      confidence: 0.6,
      appliesTo: FACT_KINDS.FRONTEND_PATTERN,
      evaluate(fact) {
        const data = parsePattern(fact);
        if (data.patternId !== 'eval') return null;
        return patternMatch(data);
      },
      remediation: {
        summary:
          'Remove string-based code execution and replace it with static code or a safe parser.',
        steps: [
          'Replace eval() with explicit logic, JSON.parse for data, or property access into an allow-list.',
          'If a library requires eval, move the computation to a trusted backend or switch to a build-time alternative.',
          'Remove unsafe-eval from the Content-Security-Policy after replacing eval so regressions are blocked.',
          'Review data flows into any remaining dynamic constructs for attacker influence.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval',
          'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/95.html',
        ],
      },
      verification: {
        status: 'unverified',
        method: 'Matched eval( occurrences in scanned frontend source.',
      },
      limitations: [
        'Pattern-based heuristic: eval in tests, dependencies or comments can trigger the rule, and indirect eval or Function constructors can be missed.',
        'Flagged code may operate only on trusted input; exploitability is not evaluated.',
        'Only scanned text is matched; heavy minification and dynamic property access can obscure the call.',
      ],
    },
    {
      id: 'frontend.pattern.innerhtml',
      title: 'Assignment to innerHTML with dynamic content',
      description:
        'The code assigns to innerHTML, outerHTML or insertAdjacentHTML. When the assigned string can include user-controlled data, this becomes a DOM-based cross-site scripting sink.',
      kind: 'frontend.pattern.innerhtml',
      severity: 'medium',
      cwe: ['CWE-79'],
      tags: ['frontend', 'pattern', 'dom-xss'],
      confidence: 0.55,
      appliesTo: FACT_KINDS.FRONTEND_PATTERN,
      evaluate(fact) {
        const data = parsePattern(fact);
        if (data.patternId !== 'innerhtml') return null;
        return patternMatch(data);
      },
      remediation: {
        summary:
          'Avoid HTML string sinks and build DOM nodes with textContent or a context-aware sanitizer.',
        steps: [
          'Use textContent, createElement or framework templating for dynamic text instead of innerHTML.',
          'When HTML is required, sanitize it with a well-maintained library such as DOMPurify and restrict allowed tags and attributes.',
          'Enable a strict Content-Security-Policy without unsafe-inline to limit the impact of any missed sink.',
          'Audit the data source of each assignment to confirm whether user or URL input reaches the sink.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML',
          'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html',
          'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/79.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched innerHTML, outerHTML and insertAdjacentHTML assignments in scanned frontend source.',
      },
      limitations: [
        'Pattern-based heuristic: templates that render static or already escaped content also match and require manual review.',
        'The rule cannot determine whether attacker-controlled data reaches the sink, so it does not prove DOM XSS.',
        'Minified, aliased or framework-internal rendering code may evade the pattern.',
      ],
    },
    {
      id: 'frontend.pattern.target-blank',
      title: 'Link using target="_blank" without rel="noopener"',
      description:
        'An anchor with target="_blank" does not include rel="noopener" or rel="noreferrer". Without it the opened page can access window.opener and navigate the original tab (reverse tabnabbing), although modern browsers default to noopener in many cases.',
      kind: 'frontend.pattern.target-blank',
      severity: 'low',
      cwe: ['CWE-1022'],
      tags: ['frontend', 'pattern', 'link'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.FRONTEND_PATTERN,
      evaluate(fact) {
        const data = parsePattern(fact);
        if (data.patternId !== 'target-blank') return null;
        return patternMatch(data);
      },
      remediation: {
        summary: 'Add rel="noopener noreferrer" to every link that opens in a new tab.',
        steps: [
          'Add rel="noopener" (and "noreferrer" when the target should not see the referrer) to every anchor with target="_blank".',
          'For links created from JavaScript, set link.rel = "noopener noreferrer" alongside link.target = "_blank".',
          'Keep a linter or template rule that requires rel on target="_blank" anchors.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/rel/noopener',
          'https://developer.mozilla.org/en-US/docs/Web/HTML/Element/a',
          'https://cwe.mitre.org/data/definitions/1022.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected anchors with target="_blank" in scanned markup and checked whether rel contains noopener or noreferrer.',
      },
      limitations: [
        'Modern browsers implicitly apply noopener to target="_blank" anchors, so the practical risk is limited to older engines and special contexts.',
        'Markup constructed at runtime in JavaScript is only detected when the pattern is present in static text.',
        'Links whose rel attribute is computed dynamically may be reported or missed.',
      ],
    },
    {
      id: 'frontend.pattern.token-storage',
      title: 'Token or credential stored in browser storage',
      description:
        'A token-like value was assigned to or read from localStorage or sessionStorage (setItem, dot or bracket assignment forms). Browser storage is readable by any script on the page, so a single XSS exposes the stored token.',
      kind: 'frontend.pattern.token-storage',
      severity: 'low',
      cwe: ['CWE-922'],
      tags: ['frontend', 'pattern', 'storage'],
      confidence: 0.55,
      appliesTo: FACT_KINDS.FRONTEND_PATTERN,
      evaluate(fact) {
        const data = parsePattern(fact);
        if (data.patternId !== 'token-storage') return null;
        return patternMatch(data);
      },
      remediation: {
        summary:
          'Keep session credentials in HttpOnly, Secure, SameSite cookies or in memory instead of browser storage.',
        steps: [
          'Move access and refresh tokens out of localStorage and sessionStorage; prefer HttpOnly, Secure, SameSite cookies managed by the server.',
          'If a token must live client-side, keep it in memory for the lifetime of the page and renew it from a refresh cookie.',
          'Add a strict Content-Security-Policy and output encoding to reduce the XSS risk that turns storage access into token theft.',
          'Clear legacy stored tokens and expire them server-side after the change.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage',
          'https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/922.html',
        ],
      },
      verification: {
        status: 'unverified',
        method:
          'Matched localStorage and sessionStorage setItem calls, dot properties and bracket assignments using token-like key names in scanned frontend source; quoted literal values are masked in evidence at any length (short values become <redacted>).',
      },
      limitations: [
        'Pattern-based heuristic: storage of non-sensitive preferences with a token-like name can be flagged.',
        'Storage keys built dynamically or obfuscated in minified bundles may not be detected.',
        'Quoted literal values stored through setItem, dot and bracket forms (including window./globalThis prefixes) are masked at any literal length; non-literal expressions are not masked beyond general secret/URL redaction.',
        'The rule does not check for XSS vulnerabilities that would be required to read the stored value.',
      ],
    },
    {
      id: 'frontend.sri.missing',
      title: 'External script or stylesheet loaded without Subresource Integrity',
      description:
        'An external script src or stylesheet link points at a cross-origin URL without an integrity attribute. Without Subresource Integrity a compromise of the third-party host or CDN can inject arbitrary code into the page.',
      kind: 'frontend.sri',
      severity: 'medium',
      cwe: ['CWE-353'],
      tags: ['frontend', 'html', 'sri'],
      confidence: 0.85,
      appliesTo: FACT_KINDS.FRONTEND_SRI,
      evaluate(fact) {
        const data = parseSri(fact);
        return {
          data: {
            file: data.file,
            line: data.line,
            column: data.column,
            tag: data.tag,
            url: data.url,
          },
        };
      },
      remediation: {
        summary:
          'Add a Subresource Integrity hash to every external script and stylesheet, or self-host the asset.',
        steps: [
          'Compute an SRI hash for the exact file version (for example with openssl dgst -sha384 -binary file.js | openssl base64 -A) and add integrity="sha384-..." to the tag.',
          'Add crossorigin="anonymous" so the browser can perform the integrity check on cross-origin responses.',
          'Prefer self-hosting or a locked vendor copy for critical scripts, and pin versions so integrity hashes stay valid.',
          'Update the integrity hash as part of any dependency upgrade.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity',
          'https://www.w3.org/TR/SRI/',
          'https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/353.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected external http(s):// or protocol-relative script src and stylesheet link tags in scanned HTML/JSX for a missing integrity attribute.',
      },
      limitations: [
        'Checked only for tags present in scanned markup; assets injected dynamically or by third-party scripts at runtime are not observed.',
        'The detector emits this fact only for cross-origin URL forms (http://, https://, //) without an integrity attribute, and the rule does not validate an existing hash.',
        'First-party same-origin assets are not expected to carry SRI and are skipped by the detector.',
      ],
    },
    {
      id: 'frontend.csp.missing-meta',
      title: 'No Content-Security-Policy meta tag in HTML document',
      description:
        'The scanned HTML document has no <meta http-equiv="Content-Security-Policy"> tag. For static frontends that cannot set response headers, a CSP meta tag is the baseline control against injected scripts and inline execution.',
      kind: 'frontend.csp-meta',
      severity: 'low',
      cwe: ['CWE-693'],
      tags: ['frontend', 'html', 'csp'],
      confidence: 0.8,
      appliesTo: FACT_KINDS.FRONTEND_HTML_CSP,
      evaluate(fact) {
        const data = parseHtmlCsp(fact);
        if (data.hasMetaCsp !== false) return null;
        return {
          data: {
            file: data.file,
            line: data.line,
            column: data.column,
            hasMetaCsp: data.hasMetaCsp,
            content: data.content,
            hasUnsafeInline: data.hasUnsafeInline,
            hasWildcard: data.hasWildcard,
          },
        };
      },
      remediation: {
        summary:
          'Add a restrictive Content-Security-Policy meta tag (or response header) to every HTML entry point.',
        steps: [
          "Add <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\"> to the document head.",
          "Avoid 'unsafe-inline' and 'unsafe-eval' and use nonces or hashes for inline scripts when needed.",
          'Where the hosting platform allows it, send Content-Security-Policy as an HTTP response header as well or instead.',
          'Test the policy on every page that loads the application, including error and login pages.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
          'https://developer.mozilla.org/en-US/docs/Web/HTML/Element/meta',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          'Inspected HTML/JSX documents in the scanned target for a <meta http-equiv="Content-Security-Policy"> tag.',
      },
      limitations: [
        'Checks only meta tag CSP in scanned markup; a CSP delivered as an HTTP response header is invisible to this static scan and may already exist.',
        'A missing meta CSP is a configuration observation and does not prove that script injection is possible.',
        'Only scanned HTML/JSX documents are covered; templates rendered elsewhere or at runtime are not inspected.',
      ],
    },
    {
      id: 'frontend.csp.weak-meta',
      title: 'Content-Security-Policy meta tag allows unsafe or wildcard sources',
      description:
        "The document's Content-Security-Policy meta tag contains 'unsafe-inline' or a wildcard '*' source expression, weakening protection against script injection.",
      kind: 'frontend.csp-meta',
      severity: 'medium',
      cwe: ['CWE-693'],
      tags: ['frontend', 'html', 'csp'],
      confidence: 0.8,
      appliesTo: FACT_KINDS.FRONTEND_HTML_CSP,
      evaluate(fact) {
        const data = parseHtmlCsp(fact);
        if (data.hasMetaCsp !== true) return null;
        if (!data.hasUnsafeInline && !data.hasWildcard) return null;
        return {
          data: {
            file: data.file,
            line: data.line,
            column: data.column,
            hasMetaCsp: true,
            content: data.content,
            hasUnsafeInline: data.hasUnsafeInline,
            hasWildcard: data.hasWildcard,
          },
        };
      },
      remediation: {
        summary:
          "Remove 'unsafe-inline' and wildcard source expressions from the Content-Security-Policy and replace them with explicit trusted sources, nonces or hashes.",
        steps: [
          "Replace 'unsafe-inline' in script-src and style-src with nonces or hashes for the inline code that is actually required.",
          "Replace bare '*' source expressions with the explicit origins the application needs (for example 'self' and your API or CDN origins).",
          'Avoid unsafe-eval and review third-party origins so only required sources are allowed.',
          'Deploy the tightened policy in report-only mode first to catch breakage, then enforce it.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy',
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/693.html',
        ],
      },
      verification: {
        status: 'verified',
        method:
          "Parsed the content of the Content-Security-Policy meta tag and checked whether it contains 'unsafe-inline' or a bare '*' source expression.",
      },
      limitations: [
        'A meta tag CSP cannot use frame-ancestors, report-uri or sandbox, so a response-header CSP may still be needed for full coverage.',
        "The rule checks only for 'unsafe-inline' and bare '*' tokens; other weak sources such as data:, http: or broad third-party origins are not evaluated.",
        "The policy's effectiveness depends on directives that may be added by other tags or headers, which are not combined by this check.",
      ],
    },
  ],
};
