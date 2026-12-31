import type { JsonObject } from '../../../core/types.js';
import { FACT_KINDS } from '../../facts.js';
import type { ServerNginxFactData } from '../../facts.js';
import type { Rule } from '../../types.js';
import { fieldBag, numberOrNull, stringOrNull } from './shared.js';

interface NginxView {
  file: string;
  line: number;
  column: number;
  check: string;
  value: string | null;
  missing: string[] | null;
}

function parseNginxFact(data: JsonObject): NginxView | null {
  const raw = fieldBag<ServerNginxFactData>(data);
  const file = stringOrNull(raw['file']);
  const line = numberOrNull(raw['line']);
  const column = numberOrNull(raw['column']);
  const check = stringOrNull(raw['check']);
  const valueRaw = raw['value'];
  if (file === null || file.length === 0) return null;
  if (line === null || line < 1) return null;
  if (column === null || column < 1) return null;
  if (check === null || check.length === 0) return null;
  if (!(valueRaw === null || typeof valueRaw === 'string')) return null;

  const missingRaw = raw['missing'];
  let missing: string[] | null = null;
  if (missingRaw !== undefined) {
    if (!Array.isArray(missingRaw)) return null;
    if (!missingRaw.every((item) => typeof item === 'string' && item.length > 0)) return null;
    missing = [...(missingRaw as string[])];
  }

  return { file, line, column, check, value: valueRaw, missing };
}

function nginxData(view: NginxView): JsonObject {
  const data: JsonObject = {
    file: view.file,
    line: view.line,
    column: view.column,
    check: view.check,
    value: view.value,
  };
  if (view.missing !== null) {
    data['missing'] = [...view.missing];
  }
  return data;
}

function nonEmptyString(value: string | null): value is string {
  return value !== null && value.trim().length > 0;
}

export const nginxRules: Rule[] = [
  {
    id: 'server-config.nginx.weak-ssl-protocols',
    title: 'nginx enables weak SSL/TLS protocols',
    description:
      'The ssl_protocols directive enables deprecated protocols (SSLv2, SSLv3, TLSv1.0 or TLSv1.1) that have known cryptographic weaknesses.',
    kind: 'server-config.nginx.weak-ssl-protocols',
    severity: 'high',
    cwe: ['CWE-327'],
    tags: ['config', 'nginx', 'tls'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'weak-ssl-protocols') return null;
      if (!nonEmptyString(view.value)) return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary:
        'Restrict nginx to modern TLS protocols and disable deprecated SSLv2, SSLv3, TLSv1 and TLSv1.1.',
      steps: [
        'Set `ssl_protocols TLSv1.2 TLSv1.3;` in the http or server block and remove SSLv2, SSLv3, TLSv1 and TLSv1.1.',
        'Pair the modern protocol list with a strong explicit `ssl_ciphers` list and `ssl_prefer_server_ciphers on;`.',
        'Validate the configuration with `nginx -t` and test the served protocols with a TLS scanner before reloading.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_ssl_module.html',
        'https://ssl-config.mozilla.org/',
        'https://cwe.mitre.org/data/definitions/327.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Scanned ssl_protocols directives in the nginx configuration and matched explicit weak protocol tokens.',
    },
    limitations: [
      'Static text analysis only: nginx include directives are not followed and protocol lists assembled in other files are not resolved.',
      'The finding reports configured directive values rather than the protocols negotiated by a running server.',
    ],
  },
  {
    id: 'server-config.nginx.ssl-protocols-missing',
    title: 'nginx TLS server block has no ssl_protocols directive',
    description:
      'A TLS-enabled server block without an explicit ssl_protocols directive inherits the nginx default, which may allow deprecated protocols depending on the nginx build.',
    kind: 'server-config.nginx.ssl-protocols-missing',
    severity: 'medium',
    cwe: ['CWE-326'],
    tags: ['config', 'nginx', 'tls'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'ssl-protocols-missing') return null;
      if (view.value !== null) return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary:
        'Declare an explicit modern `ssl_protocols TLSv1.2 TLSv1.3;` list for every TLS server block or the enclosing http block.',
      steps: [
        'Add `ssl_protocols TLSv1.2 TLSv1.3;` to every TLS server block (or once in the enclosing http block).',
        'Do not rely on nginx defaults for protocol selection; keep the directive explicit so future default changes cannot weaken TLS.',
        'Reload nginx with `nginx -t && nginx -s reload` after verifying the configuration.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_ssl_module.html',
        'https://ssl-config.mozilla.org/',
        'https://cwe.mitre.org/data/definitions/326.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Identified TLS server blocks and checked for an ssl_protocols directive in the server block or enclosing http block.',
    },
    limitations: [
      'ssl_protocols directives supplied through nginx include files or inherited from other context are not resolved.',
      'Only static configuration text is inspected; no live TLS handshake is performed.',
    ],
  },
  {
    id: 'server-config.nginx.weak-ssl-ciphers',
    title: 'nginx enables weak SSL/TLS cipher suites',
    description:
      'The ssl_ciphers directive accepts weak cipher tokens (RC4, 3DES, DES, MD5, NULL, EXPORT, aNULL, eNULL, ANON, SHA1 or LOW) that weaken transport encryption.',
    kind: 'server-config.nginx.weak-ssl-ciphers',
    severity: 'high',
    cwe: ['CWE-327'],
    tags: ['config', 'nginx', 'tls'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'weak-ssl-ciphers') return null;
      if (!nonEmptyString(view.value)) return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary: 'Replace weak cipher tokens with an explicit modern ssl_ciphers list.',
      steps: [
        'Set an explicit strong list such as `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;` without RC4, 3DES, DES, MD5, NULL, EXPORT, aNULL, eNULL, ANON, SHA1 or LOW tokens.',
        'Add `ssl_prefer_server_ciphers on;` so the server chooses the strongest mutually supported cipher.',
        'Reload nginx with `nginx -t` and re-test the endpoint with a TLS configuration scanner.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_ssl_module.html',
        'https://ssl-config.mozilla.org/',
        'https://cwe.mitre.org/data/definitions/327.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Parsed ssl_ciphers tokens and matched explicit weak cipher markers.',
    },
    limitations: [
      'Static check only; cipher availability also depends on the linked OpenSSL build and runtime configuration.',
      'nginx include directives and variables are not resolved when collecting ssl_ciphers directives.',
    ],
  },
  {
    id: 'server-config.nginx.missing-security-headers',
    title: 'nginx server block is missing recommended security headers',
    description:
      'A server block does not add one or more baseline security response headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Content-Security-Policy and Strict-Transport-Security on TLS blocks).',
    kind: 'server-config.nginx.missing-security-headers',
    severity: 'medium',
    cwe: ['CWE-693'],
    tags: ['config', 'nginx', 'headers'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'missing-security-headers') return null;
      if (view.value !== null) return null;
      if (view.missing === null || view.missing.length === 0) return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary: 'Add the missing security headers to every server block with add_header.',
      steps: [
        'Add `add_header X-Content-Type-Options nosniff always;` to the server block.',
        'Add `add_header X-Frame-Options DENY always;` (or SAMEORIGIN when framing is required).',
        'Add `add_header Referrer-Policy strict-origin-when-cross-origin always;` and a Content-Security-Policy suited to the site.',
        'For TLS server blocks also add `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_headers_module.html',
        'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/693.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Collected add_header directives per server block and compared lower-case header names against the required header set.',
    },
    limitations: [
      'nginx add_header inheritance is not resolved: a nested block that declares any add_header replaces parent headers, and headers added through included snippets are not detected.',
      'Headers may also be set by an upstream application; the absence of add_header only describes the nginx configuration.',
    ],
  },
  {
    id: 'server-config.nginx.autoindex-enabled',
    title: 'nginx autoindex is enabled',
    description:
      'autoindex on exposes automatic directory listings and file names when an index file is missing.',
    kind: 'server-config.nginx.autoindex-enabled',
    severity: 'medium',
    cwe: ['CWE-548'],
    tags: ['config', 'nginx', 'exposure'],
    confidence: 0.95,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'autoindex-enabled') return null;
      if (view.value === null || view.value.trim().toLowerCase() !== 'on') return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary: 'Disable automatic directory listings with autoindex off.',
      steps: [
        'Set `autoindex off;` in the http, server or location block that currently enables it.',
        'Ensure each public directory has an appropriate index file or returns an explicit 403/404 response.',
        'Reload nginx after validating the configuration with `nginx -t`.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_autoindex_module.html',
        'https://cwe.mitre.org/data/definitions/548.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Matched autoindex directives carrying an enabled (on) value.',
    },
    limitations: [
      'Only directives physically present in the scanned configuration are evaluated; autoindex enabled through included files is not detected.',
      'Directory listing exposure also depends on whether index files exist at runtime.',
    ],
  },
  {
    id: 'server-config.nginx.server-tokens-enabled',
    title: 'nginx server_tokens exposes version information',
    description:
      'server_tokens on or build includes the nginx version in error pages and the Server response header, helping attackers target known builds.',
    kind: 'server-config.nginx.server-tokens-enabled',
    severity: 'low',
    cwe: ['CWE-200'],
    tags: ['config', 'nginx', 'information-disclosure'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'server-tokens-enabled') return null;
      if (view.value === null) return null;
      const normalized = view.value.trim().toLowerCase();
      if (normalized !== 'on' && normalized !== 'build') return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary: 'Suppress nginx version disclosure with server_tokens off.',
      steps: [
        'Set `server_tokens off;` in the http or server block.',
        'Adjust error pages and upstream proxy headers so upstream versions are not leaked either.',
        'Reload nginx after validating the configuration with `nginx -t`.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens',
        'https://cwe.mitre.org/data/definitions/200.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Matched server_tokens directives with the values on or build.',
    },
    limitations: [
      'Version disclosure is informational and does not by itself grant access; it is reported as a hardening gap.',
      'Included configuration files are not followed, so tokens directives set in includes may be missed.',
    ],
  },
  {
    id: 'server-config.nginx.cors-wildcard',
    title: 'nginx allows any origin with Access-Control-Allow-Origin: *',
    description:
      'Setting Access-Control-Allow-Origin to * lets any website read responses from this endpoint.',
    kind: 'server-config.nginx.cors-wildcard',
    severity: 'medium',
    cwe: ['CWE-942'],
    tags: ['config', 'nginx', 'cors'],
    confidence: 0.9,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'cors-wildcard') return null;
      if (view.value === null || view.value.trim() !== '*') return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary: 'Restrict CORS to explicit trusted origins instead of a wildcard.',
      steps: [
        'Replace `add_header Access-Control-Allow-Origin "*" always;` with an explicit trusted origin such as `add_header Access-Control-Allow-Origin "https://app.example.com" always;`.',
        'When multiple origins are required, validate the Origin request header against an allow-list and echo only accepted values.',
        'Avoid combining Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_headers_module.html',
        'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS',
        'https://cwe.mitre.org/data/definitions/942.html',
      ],
    },
    verification: {
      status: 'verified',
      method:
        'Matched Access-Control-Allow-Origin add_header directives whose value is the wildcard *.',
    },
    limitations: [
      'Static configuration text only; CORS headers may also be produced by the upstream application or echoed dynamically.',
      'The rule flags a wildcard origin without judging whether the response data is public.',
    ],
  },
  {
    id: 'server-config.nginx.proxy-pass-http',
    title: 'nginx proxy_pass uses plaintext HTTP upstream',
    description:
      'An http:// proxy_pass sends traffic between nginx and the upstream server unencrypted, allowing interception or tampering on the network.',
    kind: 'server-config.nginx.proxy-pass-http',
    severity: 'medium',
    cwe: ['CWE-319'],
    tags: ['config', 'nginx', 'proxy'],
    confidence: 0.85,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'proxy-pass-http') return null;
      if (!nonEmptyString(view.value)) return null;
      if (!/^http:\/\//i.test(view.value.trim())) return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary: 'Use an https:// upstream for proxy_pass or a private encrypted transport.',
      steps: [
        'Change `proxy_pass http://upstream;` to `proxy_pass https://upstream;` and configure the upstream to serve TLS.',
        'Verify upstream certificates with `proxy_ssl_verify on;` and a trusted `proxy_ssl_trusted_certificate`.',
        'If the upstream is strictly local Unix-socket traffic, use a unix socket upstream and document the exception.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass',
        'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/319.html',
      ],
    },
    verification: {
      status: 'verified',
      method: 'Matched proxy_pass directives whose upstream URL uses the http:// scheme.',
    },
    limitations: [
      'Static directive check; upstream TLS settings such as proxy_ssl_verify are not evaluated.',
      'HTTP on a loopback or Unix-socket upstream carries less network risk; the rule reports the scheme regardless of upstream location.',
    ],
  },
  {
    id: 'server-config.nginx.alias-traversal-risk',
    title: 'nginx alias directive may allow path traversal',
    description:
      'An alias directive combined with a location prefix mismatch (missing trailing slash or .. segments) can expose files outside the intended directory.',
    kind: 'server-config.nginx.alias-traversal-risk',
    severity: 'high',
    cwe: ['CWE-22'],
    tags: ['config', 'nginx', 'path-traversal'],
    confidence: 0.7,
    appliesTo: FACT_KINDS.SERVER_CONFIG_NGINX,
    evaluate(fact) {
      const view = parseNginxFact(fact.data);
      if (view === null || view.check !== 'alias-traversal-risk') return null;
      if (!nonEmptyString(view.value)) return null;
      return { data: nginxData(view) };
    },
    remediation: {
      summary:
        'Align the location prefix and alias path so aliases cannot resolve outside the intended directory.',
      steps: [
        'Use a trailing slash on both the location prefix and alias target (for example `location /static/ { alias /var/www/static/; }`) so path segments cannot escape the root.',
        'Remove `..` segments from alias paths and keep aliases confined to the intended root directory.',
        'Prefer `root` instead of `alias` where it matches the filesystem layout.',
      ],
      links: [
        'https://nginx.org/en/docs/http/ngx_http_core_module.html#alias',
        'https://owasp.org/www-community/attacks/Path_Traversal',
        'https://cwe.mitre.org/data/definitions/22.html',
      ],
    },
    verification: {
      status: 'unverified',
      method:
        'Heuristic static check of location/alias pairs for missing trailing slashes or .. segments.',
    },
    limitations: [
      'Heuristic based on static directive text; nginx location normalization and regex locations are not fully emulated.',
      'Traversal is only exploitable when attacker-controlled paths reach the aliased location; confirm reachability manually.',
    ],
  },
];
