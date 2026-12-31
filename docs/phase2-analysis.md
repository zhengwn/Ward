# Ward — Phase 2 Analysis: Security Audit Scope, Rule-Scan Design and Candidate Plans

> **Status:** analysis and proposal for owner decision only. This change adds this document and nothing else: no adapter, contract, skill, code, CI or release change is included, and Phase 2 scope is not final.
>
> **Baseline:** Phase 1 as currently on `main` — `schemaVersion: 1`; evidence kinds `file`, `string`, `address`, `json`, `location`; one shipped adapter (`generic-strings`, tool `generic_strings_extract`, target kind `generic-file`); eight test files with 128 passing tests; CLI commands `ward targets | tools | run`; MCP stdio server `dist/mcp/server.js`; all tools are `readOnly: true` and make no network calls. See [design.md](./design.md), [evidence-contract.md](./evidence-contract.md) and [AGENTS.md](../AGENTS.md).

## Executive summary

Owner decisions this analysis responds to:

1. The primary use case is **security auditing of websites, client-side (endpoint) applications and server infrastructure** — finding weaknesses and prescribing fixes, not only reporting forensic facts.
2. Phase 2 scope is **decided after reviewing this analysis**, not by this document.
3. There is **no release** in the near term (no npm publish, no GitHub release, no CI trigger).
4. **Both conclusion styles are required:** tools produce verifiable facts (`observation`), and optional rule-scan tools may directly produce `conclusion` findings carrying CWE, `confidence`, `references`, `verification` and remediation; the agent summarizes and advises using the Skill.

Key findings:

- The Phase 1 evidence contract already has the security skeleton — `findingType: "observation" | "conclusion"`, `confidence`, `cwe`, `tags`, `verification`, `references` — and `validateToolRunResult` enforces conclusion requirements. However, it has **no remediation, severity or rule-provenance fields**, and no evidence kind can cleanly represent an HTTP exchange or a TLS handshake/certificate.
- The framework is **local-file-only today**: `TargetRef.path` is an absolute file path, and the runner validates the target with `path.resolve` → `fs.stat` → `isFile` before resolving an adapter (SHA-256 is computed later, before execute). There is no URL target or directory target. Website auditing (URL target) and frontend/server-config auditing (directory targets) therefore need a small target-model extension.
- The normative wording currently says tools emit observations only (see [evidence-contract.md](./evidence-contract.md) §3 and the comment on `FindingType` in `src/core/types.ts`). Supporting optional rule-scan tools requires a deliberate contract update that permits rule-backed conclusions produced by tools while keeping raw collection tools observation-only.
- A **separate, deterministic rule layer** (not rule logic baked into each adapter) is the cleanest fit: adapters collect facts as observation findings; rule packs turn facts into conclusion findings with CWE, severity, confidence, remediation, verification, and `references` back to the backing observation ids.
- Recommended Phase 2 scope: **Option A — website audit minimum closed loop** plus the reusable contract/rule-layer foundation (about 12–17 worker-days). Options B (Option A + Web frontend + Electron) and C (Option B + server-config baseline) are documented for comparison. Mobile (APK/IPA) is recommended to stay out of Phase 2.
- Four owner decisions remain, each with a recommendation in §6: Phase 2 scope, contract evolution approach, rule-scan default behavior, and mobile scope.

---

## 1. Scenario requirements breakdown

Across all three target families, "find the vulnerability and give a fix" means every reported issue should be:

- **Evidence-backed** — an observation fact or rule conclusion cites concrete, re-checkable evidence (URL/response headers, TLS handshake data, file path + line/column + snippet, bundle offset, etc.).
- **Classified** — CWE ids, `severity`, `confidence`, `verification` state and `tags`.
- **Actionable** — a structured remediation (summary + concrete steps + links), ideally including a patch/config snippet the coding agent can apply after user approval.
- **Scoped and authorized** — only read-only, non-exploitative checks against targets the user declared authority over.

**Explicit non-goals for Phase 2 analysis:** exploitation, payload injection, brute force/fuzzing, credential attacks, denial of service, authentication bypass attempts, port scanning, or writing changes to any target. Ward audits configuration, exposure, TLS/HTTP posture, static source/bundle/config content, and reports findings with fixes; it is not a penetration-testing exploit framework. Anything that needs active exploitation is out of scope and must be stated as unverified in `limitations` / `verification`.

Remediation uses one shared structure proposed in §2.4 (`remediation: { summary, steps?, links? }`) for all three scenarios; examples below show the expected content per scenario.

### 1.1 Websites

**Typical audit questions**

- Is HTTPS enforced and is the TLS configuration/certificate healthy?
- Are the expected security headers present and correctly configured (HSTS, CSP, `X-Content-Type-Options`, frame protections, `Referrer-Policy`, `Permissions-Policy`, COOP/COEP/CORP)?
- Are cookies set with `Secure`, `HttpOnly` and appropriate `SameSite`?
- Is CORS overly permissive (wildcard or reflected arbitrary origin, especially with credentials)?
- Are sensitive files, admin/debug surfaces or listing endpoints exposed (`.git`, `.env`, backups, directory listing, source maps, API docs, debug consoles)?
- Does the server disclose versions/framework details or verbose error pages?
- Are there mixed-content references, missing SRI, or weak CSP directives in the fetched HTML/headers?
- Are HTTP methods or redirects configured safely (e.g. plain HTTP does not redirect to HTTPS)?

**Vulnerability classes to detect** (indicative CWE mapping; exact mapping lives in rule metadata)

| Class                                        | Examples                                                                                                                                                  | Indicative CWE                              |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| Missing/weak security headers                | Missing CSP, `unsafe-inline`/`unsafe-eval`/wildcard CSP, missing HSTS, missing `X-Content-Type-Options`, missing frame protection, weak `Referrer-Policy` | CWE-693, CWE-1021, CWE-319, CWE-200         |
| TLS / certificate problems                   | TLS 1.0/1.1 or SSLv3 enabled, weak cipher suites, expired/not-yet-valid certificate, hostname mismatch, self-signed/untrusted chain                       | CWE-326, CWE-327, CWE-295, CWE-297          |
| Security headers / transport                 | No HTTP→HTTPS redirect, mixed content, missing SRI                                                                                                        | CWE-319, CWE-311, CWE-353                   |
| Cookie flags                                 | Missing `Secure`, missing `HttpOnly`, missing/insecure `SameSite`                                                                                         | CWE-614, CWE-1004, CWE-1275                 |
| CORS misconfiguration                        | Wildcard `Access-Control-Allow-Origin`, origin reflection, wildcard with credentials                                                                      | CWE-942, CWE-346                            |
| Exposed management surface / sensitive files | Exposed `.git`, `.env`, backup/archive files, directory listing, debug/admin consoles, API docs, deployed source maps                                     | CWE-538, CWE-530, CWE-548, CWE-489, CWE-540 |
| Information disclosure                       | `Server`/`X-Powered-By` version headers, stack traces/verbose errors                                                                                      | CWE-200, CWE-209                            |

**Data to collect**

- HTTP status, final URL and redirect chain for the root document and a bounded, opt-in list of well-known public paths (e.g. `/robots.txt`, `/.well-known/security.txt`, common exposed-file probes from a fixed curated list only).
- Response headers (full header names; bounded values for selected headers), selected body snippets (bounded), HTML `<head>` facts (CSP meta, mixed-content references, script/SRI hints).
- TLS handshake facts for the target host: negotiated protocol, cipher suite, certificate subject/issuer/SAN/validity/chain/self-signed status (and for weak-protocol checks, a bounded probe limited to the same authorized host:port).
- Run metadata: requested URL, scope allow-list, timestamp, request count, rate-limit settings, truncation indicators.

**Evidence form**

- New `http` evidence kind: `source` = URL, `snippet` = bounded raw header/body excerpt, `note` = what the response shows, `extra` = structured facts such as `{ method, status, finalUrl, headers }`.
- New `tls` evidence kind: `source` = `host:port`, `snippet` = bounded summary, `extra` = `{ protocol, cipher, certificate: { subject, issuer, san, validFrom, validTo, fingerprintSha256 } }`.
- (Local config/source evidence in other scenarios uses existing `location`/`json`/`string`/`file` kinds — see §2.3.)

Example `http` evidence:

```json
{
  "kind": "http",
  "source": "https://example.com/",
  "snippet": "HTTP/1.1 200 OK\nserver: nginx/1.24.0\ncontent-type: text/html; charset=utf-8",
  "note": "GET response headers for the root document; redirects were not followed off-scope.",
  "extra": {
    "method": "GET",
    "status": 200,
    "finalUrl": "https://example.com/",
    "headers": {
      "strict-transport-security": null,
      "x-content-type-options": null,
      "server": "nginx/1.24.0"
    }
  }
}
```

Example `tls` evidence:

```json
{
  "kind": "tls",
  "source": "example.com:443",
  "snippet": "TLSv1.2, cipher TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, certificate CN=example.com (expires 2027-01-01T00:00:00Z)",
  "extra": {
    "protocol": "TLSv1.2",
    "cipher": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "certificate": {
      "subject": "CN=example.com",
      "issuer": "CN=Example CA",
      "san": ["example.com", "www.example.com"],
      "validFrom": "2026-01-01T00:00:00Z",
      "validTo": "2027-01-01T00:00:00Z",
      "fingerprintSha256": "<64-hex-sha256>"
    }
  }
}
```

**Remediation format**

Structured `remediation`: `summary` (what to change and why), `steps` (concrete server/CDN/config directives or actions), optional `links` (MDN/OWASP/RFC). Example: `{ "summary": "Send Strict-Transport-Security on every HTTPS response.", "steps": ["Add header Strict-Transport-Security: max-age=31536000; includeSubDomains after confirming all subdomains support HTTPS.", "Ensure the header is emitted on error responses too."], "links": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"] }`.

**Authorization and safety guardrails**

- **Explicit scope declaration:** website tools require a scope allow-list (`scope`/`allowedHosts`) covering the target origin; default is the target host only. Any URL/host not in scope is rejected with `TARGET_REJECTED` before sending a request. The updated Skill (Phase 2) requires the user to confirm ownership/authorization and in-scope hosts before the first call.
- **Read-only network access:** only `GET`/`HEAD` requests; no `POST`/`PUT`/`DELETE`, no login/credential submission, no exploit payloads, no fuzzing or brute force. Exposure checks use a **fixed curated path list** (small, bounded), not a wordlist attack.
- **Bounded and rate-limited:** default conservative limits (proposal: ≤ 2 requests/second, ≤ 100 requests per tool run, per-request timeout and bounded response body/snippet capture; exact defaults specified in the tool descriptor and configurable within hard caps). Redirects are followed only within scope (max redirect count, no downgrade to plain HTTP unless explicitly investigating redirect behavior).
- **TLS verification stays on:** the audit records certificate errors as findings instead of disabling verification; it never sends credentials or authenticated session cookies.
- **No sensitive-value capture:** `Set-Cookie` values, `Authorization`, and tokens are redacted from snippets/extra; only flag presence/metadata is recorded. Evidence snippets are bounded.
- **Clear labelling:** website tools/descriptors state that they make network requests; `readOnly` remains `true` (no target modification). Network errors are reported, never masked.

### 1.2 Client-side / endpoint applications (端侧应用)

**Scope definition used in this analysis:** "client-side / endpoint apps" covers **Web frontend artifacts** and **Electron desktop apps** (source tree and packaged `app.asar`). **Mobile apps (Android APK / iOS IPA) are explicitly excluded from Phase 2** and listed as a future candidate in §4 (they require external Java/mobile toolchains such as `jadx`/`apktool`, have high complexity, and fit the daily coding-agent workflow less directly). Final inclusion is owner question Q4 in §6.

#### 1.2.1 Web frontend (source or build output)

**Typical audit questions**

- Are secrets/credentials embedded in source, build output or source maps?
- Are source maps or development/debug builds deployed?
- Are dependency versions known and outdated/vulnerable (CVE matching needs an advisory data source; version facts work offline)?
- Are internal endpoints, debug flags or verbose config exposed to the client?
- Are there unsafe DOM sinks, wildcard `postMessage` targets, unsafe `target="_blank"`, or tokens stored in web storage?
- Are CSP meta tags / external script SRI hints adequate in static HTML?

**Vulnerability classes**

| Class                          | Examples                                                                                                        | Indicative CWE                                                          |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| Hardcoded secrets              | API keys, bearer tokens, private keys, cloud credentials in JS/HTML/config/source maps                          | CWE-798, CWE-321, CWE-200                                               |
| Source/debug exposure          | `.map` files with `sourcesContent`, dev builds, debug flags, committed `.env`                                   | CWE-540, CWE-489, CWE-538                                               |
| Unsafe client-side code        | `innerHTML`/`dangerouslySetInnerHTML` with untrusted input, `eval`/`new Function`, `document.write` (heuristic) | CWE-79, CWE-95                                                          |
| Message/origin handling        | `postMessage(..., '*')`, missing origin check on `message` listeners                                            | CWE-346                                                                 |
| Token storage                  | Session/JWT tokens in `localStorage`/`sessionStorage`                                                           | CWE-922, CWE-522                                                        |
| Link/embedding issues          | `target="_blank"` without `rel="noopener"`, missing SRI, mixed content                                          | CWE-1022, CWE-353, CWE-319                                              |
| Vulnerable dependency versions | Outdated package versions matched against an advisory source                                                    | CWE-1395 (requires advisory data; version facts alone are observations) |

**Data to collect**

Directory tree within the declared target root (skipping `node_modules`, `.git`, caches and binaries; bounded file count/size), `package.json` and lockfiles when present, HTML, built JS/CSS, source maps, `.env*` and config files. Patterns/regex and lightweight parsing only; no JS execution or network access.

**Evidence form**

- `location` for text files (path + 1-based line/column + bounded snippet), including config/HTML/JS source.
- `string` with offset/length for minified bundle matches; source-map entries identified via `source` like `dist/app.js.map → src/api.ts`.
- `json` for structured fields such as `package.json` `dependencies` entries (source path, location, snippet, `extra` key path).
- `file` for whole-file facts/hashes. Secret snippets are masked (e.g. first/last few characters or `<redacted>`) while retaining location/offset so the user can verify locally; the note states masking was applied.

**Remediation format**

Examples: remove the secret from client code and rotate it server-side, then move the call behind a backend proxy; remove production source maps or exclude them from deployment; upgrade a dependency to a fixed version when advisory data is available (otherwise state "review against advisory database"); set `rel="noopener noreferrer"`; replace `innerHTML` with safe DOM APIs.

**Authorization and safety guardrails**

Local read-only file access only; no JS execution, no network requests and no probing of endpoints discovered in code; never attempt to validate/use discovered secrets; stay within the target root (guard against symlink escape); skip `node_modules`/`.git`/large binaries by default; bound file count and snippet size.

#### 1.2.2 Electron desktop apps (source or packaged ASAR)

**Typical audit questions**

- Are `BrowserWindow` `webPreferences` insecure (`nodeIntegration: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, `allowRunningInsecureContent: true`, remote module enabled)?
- Is a strict CSP present and is remote content loaded over HTTPS?
- Are navigation/new-window/permission handlers missing, and is `shell.openExternal` called with untrusted input?
- Does the preload/contextBridge expose an overly broad IPC surface? Is `ipcRenderer` used directly?
- Is auto-update integrity verification configured? Are certificate errors ignored or verification disabled?
- Are secrets/config embedded in the app/ASAR?

**Vulnerability classes**

| Class                     | Examples                                                                                     | Indicative CWE                     |
| ------------------------- | -------------------------------------------------------------------------------------------- | ---------------------------------- |
| Insecure `webPreferences` | `nodeIntegration: true`, `contextIsolation: false`, `sandbox: false`                         | CWE-749, CWE-693                   |
| Origin/transport bypass   | `webSecurity: false`, `allowRunningInsecureContent: true`, loading remote/plain HTTP content | CWE-346, CWE-942, CWE-319, CWE-311 |
| Missing hardening         | No CSP, no `will-navigate`/window-open handling, no permission request handler               | CWE-693, CWE-601, CWE-862          |
| Verification bypass       | Ignored certificate errors, `setCertificateVerifyProc` bypass, unsigned auto-update          | CWE-295, CWE-345                   |
| Dangerous API exposure    | Overbroad IPC/contextBridge API, `shell.openExternal` on untrusted input                     | CWE-749, CWE-78, CWE-20            |
| Embedded secrets          | Keys/tokens in bundled source or `package.json`                                              | CWE-798, CWE-321                   |

**Data to collect**

Electron main/preload/renderer source files, `package.json` (Electron version and build/asar config), HTML/CSP meta tags, and packaged ASAR header + selected entries (pure TypeScript parsing of the ASAR header and inline file data, in memory, no extraction to disk).

**Evidence form**

- `location` for source files (line/column + snippet, e.g. the `new BrowserWindow({ webPreferences: ... })` call).
- `json` for `package.json` fields (e.g. `build` config, Electron dependency version).
- For ASAR entries: `location`/`json` with `source` formatted like `app.asar:dist/main.js` (the contract already allows sub-source strings such as "`package.json` inside the asar") and bounded snippet.

**Remediation format**

Concrete code/config changes, e.g. `webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true, webSecurity: true }`, adding an allow-listed `contextBridge.exposeInMainWorld` API, handling `will-navigate`/`setWindowOpenHandler`, adding a CSP, and verifying update signatures. Recommendations fit the coding-agent workflow: the agent can turn them into a patch for user approval.

**Authorization and safety guardrails**

Local files only; never launch the app or execute JS; in-memory ASAR parsing with entry/size bounds; do not write extracted files; redact secret values in snippets/notes; no network.

#### 1.2.3 Mobile (explicitly excluded from Phase 2)

Android/iOS static audits (manifest permissions/`android:exported`/cleartext traffic, Info.plist ATS exceptions, hardcoded secrets, insecure WebViews) are valuable but require external tools (e.g. `jadx`, `apktool`, JDK, platform tooling), binary format handling and substantially more effort. The existing [design.md](./design.md) §6 roadmap already rates APK as high complexity. This analysis recommends deferring mobile to a later phase and keeping the rule-layer design reusable for it (manifest/permission rules can plug in later).

### 1.3 Servers / infrastructure (static configuration baseline)

**Scope for Phase 2 candidate:** local configuration files the user already has, analyzed statically: nginx (and optionally Caddy/Apache) server blocks, `sshd_config`, systemd unit files, `Dockerfile` and `docker-compose.yml`, Kubernetes manifests (subset), and TLS certificate files. **No live remote connections, no port scanning, no SSH login, no system modification.** Runtime/live host posture checks belong to a later phase and require separate authorization handling.

**Typical audit questions**

- Web server: weak TLS protocols/ciphers, missing security headers (HSTS, nosniff, frame protection), directory listing enabled, server token/version disclosure, permissive CORS, exposed internal/status locations, plaintext auth.
- SSH: root login allowed, empty passwords allowed, password authentication enabled, weak Kex/MAC/ciphers, risky forwarding/X11 settings.
- systemd: service runs as root / missing `User=`, missing sandboxing/hardening directives, secrets in `Environment=`.
- Containers: image runs as root / missing `USER`, privileged mode, host network/PID, mounted Docker socket, dangerous added capabilities, unpinned base image tags, secrets in `ENV`/`ARG`, `curl | sh` / remote `ADD` without integrity checks.
- Kubernetes: privileged containers, `runAsUser: 0`, `allowPrivilegeEscalation`, `hostNetwork`/`hostPID`/`hostIPC`, hostPath mounts, wildcard RBAC, missing Ingress TLS, secrets in env.
- TLS files: expired/not-yet-valid certificates, weak key sizes.

**Data to collect**

Parsed configuration structures with original line/column positions: normalized directives for nginx (`ssl_protocols`, `add_header`, `autoindex`, `server_tokens`, `location` blocks), key/value directives for `sshd_config`, INI sections for systemd, Dockerfile instructions, YAML/JSON documents for compose/K8s, certificate metadata (via Node `crypto`/X.509 parsing). Directory scans are bounded (file count/size) and only touch declared config paths.

**Evidence form**

Existing `location` kind: `source` = config file path (relative to target root when a directory target is analyzed), `location: { line, column }`, bounded `snippet` containing the offending directive/line, `note`, and optional `extra` (e.g. directive name, normalized value, enclosing block). For structured YAML/JSON values, `json` evidence with pointer-like info in `extra` is also acceptable; an additional config-specific evidence kind is not necessary (see §2.3).

**Remediation format**

Patch snippets the agent can propose for the exact file: before/after directive text in `steps`, e.g. nginx `ssl_protocols TLSv1.2 TLSv1.3;` and `server_tokens off;` + `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`; sshd `PermitRootLogin no`, `PasswordAuthentication no`; systemd `User=app`, `NoNewPrivileges=true`; Dockerfile `USER nonroot`; K8s `securityContext: { runAsNonRoot: true, allowPrivilegeEscalation: false }`. Remediation must state that Ward does not apply changes automatically and the user should reload/validate after review.

**Authorization and safety guardrails**

Local read-only files only; never apply edits or reload services; never connect to hosts or scan ports; redact literal secret values found in config (keep line reference so the user can verify); target root/path must be explicitly provided; bound file/dir sizes; report unsupported dialects clearly in `limitations`; the baseline is a focused security checklist, not a full CIS benchmark.

---

## 2. Gaps against the existing framework

### 2.1 Capability gap matrix

| Needed capability                                                  | Phase 1 state (verified)                                                                                                                                                                                                                     | Gap / proposed change                                                                                                                                                                                                                                                               | Compatibility impact                                                                                                                                                                     |
| ------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rule-scan tools emitting conclusion findings                       | Contract supports `findingType: "conclusion"` with `confidence` + `references`, and `FindingDraft`/runner copies those fields; but normative docs and `FindingType` comment say tools emit observations only, and no tool emits conclusions. | Allow rule-backed conclusions from rule-scan tools; raw collection tools stay observation-only. Update docs/comments (not just implementation).                                                                                                                                     | No breaking schema change: existing tools/results unchanged.                                                                                                                             |
| Fix advice                                                         | No field.                                                                                                                                                                                                                                    | Add optional structured `remediation` (see §2.4).                                                                                                                                                                                                                                   | Additive optional; shared-contract sync required; strict validators need updating.                                                                                                       |
| Risk ordering                                                      | No severity field; only free-form `tags` and `cwe`.                                                                                                                                                                                          | Add optional `severity` enum (`info`/`low`/`medium`/`high`/`critical`).                                                                                                                                                                                                             | Additive optional.                                                                                                                                                                       |
| Rule provenance / distinguishing tool rules from agent conclusions | No rule metadata. Conclusion can only be attributed to tool via `meta.tool`.                                                                                                                                                                 | Add optional `rule: { id, pack, version }`; present only on rule-engine conclusions; agent conclusions omit it.                                                                                                                                                                     | Additive optional; schema + validator semantic rules.                                                                                                                                    |
| HTTP/TLS evidence                                                  | Kinds are `file`, `string`, `address`, `json`, `location`; none fits URL/status/headers/certificate.                                                                                                                                         | Add `http` and `tls` evidence kinds (details in `extra`/`snippet`).                                                                                                                                                                                                                 | Additive enum values; old strict validators reject unknown kinds, but the Phase 1 contract (schemaVersion 1) is unreleased (see §2.5).                                                   |
| URL and directory targets                                          | `TargetRef.path` is an absolute file path; runner does `path.resolve` + `fs.stat` + `isFile` before resolving the adapter, then computes SHA-256 before execute; only `generic-file`.                                                        | Extend target-kind metadata with optional source type (`file` default, `directory`, `url`); runner handles URL/directory (skip stat/hash appropriately; resolve before stat where needed); URL stored in `TargetRef.path` as locator, `sizeBytes`/`sha256` omitted for URL targets. | Internal type extension + runner behavior; local-file flow and results unchanged. CLI/MCP help text and human render update (render currently prints `sizeBytes`/`sha256` as `unknown`). |
| Rule layer                                                         | None; only `AdapterRegistry` and plugin loader for adapters.                                                                                                                                                                                 | Add independent rule layer (`src/rules/`): rule-pack metadata, deterministic evaluation over facts, output to conclusion drafts; adapters perform I/O/collection.                                                                                                                   | New modules; no effect on Phase 1 adapters. Shared `Finding` types extended as above.                                                                                                    |
| Scope/authorization declaration                                    | Skill asks agent to confirm scope in prose; no machine-enforced scope for network targets (Phase 1 tools never network).                                                                                                                     | Website tools require a scope allow-list argument and enforce it in the adapter before requests/redirects; Skill adds mandatory authorization/scope step for network targets.                                                                                                       | New tool arguments only on new tools; Phase 1 tools unchanged.                                                                                                                           |
| Skill methodology                                                  | `skills/ward/` covers strings triage, firmware/application strings audit, error recovery; roadmap mention of planned adapters.                                                                                                               | Add workflows for website audit, Web frontend/Electron, server-config; document rule conclusions vs agent conclusions, remediation reporting, conflict/false-positive handling; update contract quick reference.                                                                    | Docs/skill updates; no code contract break.                                                                                                                                              |
| CLI / MCP presentation                                             | CLI human render prints specific fields (`confidence`, `cwe`, `tags`, `verification`, `references`); MCP returns canonical JSON + structuredContent.                                                                                         | CLI human render adds `severity`, `rule`, `remediation`; MCP output already preserves new fields in JSON; tool descriptions/`returns` updated.                                                                                                                                      | Human output becomes richer; `--json` canonical shape extended additively.                                                                                                               |
| Validation                                                         | `validateToolRunResult` mirrors schema plus semantic rules (unique ids, meta equality); JSON Schema 2020-12 mirror; Ajv 2020-12 for tool args.                                                                                               | Extend schema + validator for new fields/kinds and semantics (§2.4); update schema/validator agreement tests and fixtures.                                                                                                                                                          | Strict validators updated together; old results remain valid.                                                                                                                            |

### 2.2 Why conclusions need explicit contract support (not just `data`)

The contract already promises that conclusions carry `confidence`, `references` and evidence, and that observations/conclusions are never mixed in one finding. Encoding remediation, severity and rule ids inside `data` or `tags` would work unofficially but would undermine cross-tool comparability, reporting, and validation: consumers could not reliably order findings by severity or render fix advice, and rule provenance would be ambiguous. First-class optional fields keep `additionalProperties: false` meaningful and let the validator enforce the rule-conclusion guarantees (e.g. rule conclusions must carry CWE and remediation).

### 2.3 Evidence kinds and target model

**Evidence kinds.** Add only two kinds:

- `http` — an HTTP request/response fact. Required `source` (URL); recommended `snippet` (bounded header/body excerpt); structured details in `extra` (`method`, `status`, `finalUrl`, selected `headers`, etc.).
- `tls` — a TLS handshake/certificate fact. `source` = `host:port`; `extra` = `protocol`, `cipher`, `certificate` metadata; `snippet` = bounded summary.

A separate `config` kind is **not** recommended: local config/source facts already fit `location` (path + line/column + snippet) and `json`/`string`/`file`; adding `config` would duplicate those without adding verifiability. HTTP/TLS are genuinely new shapes (no line/offset semantics, structured protocol facts), so dedicated kinds keep rules and reports simple and avoid overloading `extra` on generic kinds. The alternative — keep the five existing kinds and encode HTTP/TLS in `json`/`string` + `extra` — avoids a contract enum change but makes evidence semantics loose and rules harder to consume; not recommended.

**Target model.** Phase 1's runner is file-centric (`fs.stat`, regular file, SHA-256, `TargetRef.path` absolute path). Minimum proposal for Phase 2:

- Add optional `source?: 'file' | 'directory' | 'url'` to `TargetKind` (default `'file'`; omit in catalog output for `'file'` to keep existing output stable).
- Runner: resolve adapter/kind before attempting filesystem operations when the target may be a URL or when explicit `kind` indicates a non-file source; for `file`/`directory` validate existence/type and compute SHA-256 as today (for directories, size/hash may be omitted or a bounded tree digest added later; minimum: omit optional `sizeBytes`/`sha256`); for `url` validate syntax via adapter and do **no** `stat`/`sha256`. Store the locator in `TargetRef.path` (for URL targets it is the canonical URL) and document `path` as the target locator whose meaning depends on `kind`. `meta.target` equality rules stay unchanged.
- Errors: reuse existing error codes where semantics fit — scope/URL rejection → `TARGET_REJECTED` (exit 3); missing/invalid args → `INVALID_ARGUMENT` (exit 2); network/auth/TLS failures during collection → `TOOL_EXECUTION_FAILED` (exit 1) with actionable `hint`/`details` (or a future dedicated `NETWORK_ERROR` code if owner prefers; not required for Phase 2). `TARGET_NOT_FOUND` / `TARGET_NOT_A_FILE` stay file-target errors. Do not add new error codes unless needed; keep the 10-code surface stable.
- MCP/CLI: `target` remains the reserved argument; descriptions/help text updated to say "target path or URL depending on kind"; `ward run` usage text changes from "target file" to "target (file, directory, or URL depending on kind)". `TargetInput.path` keeps its name but is documented as the locator for uniformity (internal type; no external rename required).

**Directory targets** are needed for directory-shaped frontend/Electron/server-config artifacts. For Option A (website only), directory support can be deferred; if Option B/C is selected it becomes part of the foundation. Still designed once so the runner change is shared.

### 2.4 Proposed contract extensions (concrete shapes)

**These are proposed shapes only:** they are not implemented yet, and the current `schema/ward-result.schema.json` (`additionalProperties: false`, fixed evidence-kind enum) would reject them until the Phase 2 contract update lands; do not treat the examples in this section as valid against the current Phase 1 contract.

Types (additive, optional on `Finding`; also added to `FindingDraft` and copied by runner `finalizeResult`, which currently only copies `summary`, `confidence`, `cwe`, `tags`, `verification`, `references`):

```ts
// New optional fields on Finding and FindingDraft
type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

interface Remediation {
  summary: string; // required when remediation is present, non-empty
  steps?: string[]; // non-empty array of non-empty strings
  links?: string[]; // non-empty array of non-empty reference URLs
}

interface RuleRef {
  id: string; // e.g. "web.headers.missing-hsts"
  pack: string; // e.g. "website"
  version: string; // rule-pack version, e.g. "1.0.0"
}

// Finding additions:
//   severity?: Severity
//   remediation?: Remediation
//   rule?: RuleRef

// EvidenceKind additions: 'http' | 'tls'
```

Proposed semantic rules (mirrored in schema where expressible and in `validateToolRunResult` for the rest):

- `rule` present ⇒ `findingType === 'conclusion'`, `cwe` present and non-empty, `remediation` present, `severity` present. (All rule-scan conclusions must be actionable, classified claims; existing `confidence` + `references` requirements already apply to every conclusion.)
- `remediation` present ⇒ `summary` non-empty; if `steps`/`links` present they are non-empty arrays of non-empty strings.
- Rule conclusions from tool runs keep `meta.tool`/`meta.adapter` equal to the rule-scan tool (runner stamps it as today), and `references` point at the observation finding ids in the same result that back the rule. The validator does not check reference existence globally because the contract explicitly allows references to observations from other results (Phase 1 skill examples); the rule engine and its tests enforce same-result references for rule conclusions.
- Agent conclusions: `findingType: "conclusion"` without `rule`, with `confidence` and non-empty `references` as today; `severity`/`remediation` optional; when serialized in a report, agents cite observation ids and/or rule conclusion ids per the updated Skill. Agents must not fabricate `rule` metadata.
- New kinds `http`/`tls`: same base `Evidence` fields (`source` non-empty; optional `snippet`/`note`/`extra`); `offset`/`length`/`location` are not expected for them but remain allowed by the shared shape (documented as not applicable). `extra` carries structured kind-specific fields.

Example rule conclusion draft (proposed shape — not valid under the current Phase 1 schema until implemented; runner adds `meta` and validates after the Phase 2 contract update):

```json
{
  "id": "website_audit:rule:web.headers.missing-hsts",
  "findingType": "conclusion",
  "kind": "web.header.missing",
  "title": "Strict-Transport-Security header is missing",
  "summary": "The HTTPS response does not send Strict-Transport-Security, so browsers are not instructed to enforce HTTPS for future visits.",
  "data": { "header": "strict-transport-security", "url": "https://example.com/" },
  "evidence": [
    {
      "kind": "http",
      "source": "https://example.com/",
      "snippet": "HTTP/1.1 200 OK\ncontent-type: text/html",
      "note": "Response headers for the root document.",
      "extra": { "method": "GET", "status": 200, "headers": { "strict-transport-security": null } }
    }
  ],
  "limitations": [
    "Checked only on the fetched HTTPS root response; HSTS has no effect over plain HTTP."
  ],
  "confidence": 0.95,
  "cwe": ["CWE-319"],
  "tags": ["web", "headers", "tls"],
  "verification": {
    "status": "verified",
    "method": "GET https://example.com/ response headers inspected directly."
  },
  "references": ["website_audit:obs:http-root"],
  "severity": "medium",
  "remediation": {
    "summary": "Send Strict-Transport-Security on every HTTPS response.",
    "steps": [
      "Emit Strict-Transport-Security: max-age=31536000; includeSubDomains after verifying all subdomains support HTTPS.",
      "Ensure the header is also sent on error responses."
    ],
    "links": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"]
  },
  "rule": { "id": "web.headers.missing-hsts", "pack": "website", "version": "1.0.0" }
}
```

Confidence/verification guidance for rule packs:

- Directly observed deterministic absence/presence (header missing, `PermitRootLogin yes`, `nodeIntegration: true`) → high `confidence` (proposal: 0.9–0.95) and `verification.status: "verified"` with the reproducible method (e.g. the exact request/line inspected).
- Pattern/heuristic checks (secret-like string, unsafe DOM sink, possible secret in ENV) → lower `confidence` (proposal: 0.5–0.75) and `verification.status: "unverified"` unless directly confirmed.
- Impact confirmation ("is this exploitable") is never claimed by rules without verification; `limitations` states what was not tested.

### 2.5 `schemaVersion`: stay on 1 or bump?

- **Recommendation: keep `schemaVersion: 1` and evolve it additively now.** The contract is explicitly unreleased in Phase 1 (`package.json` is `private: true`, no npm publish; `docs/evidence-contract.md` §12 says the security fields are finalized in this unreleased Phase 1 contract and future breaking changes bump `schemaVersion`). All proposed changes are optional fields, two added evidence-kind enum values, and additive target-kind metadata. Existing Phase 1 results, tools and `generic_strings_extract` output remain valid and unchanged; the validator will accept both old and new results.
- **Caveat:** `additionalProperties: false` and strict evidence-kind enums mean old strict validators would reject new shapes; because the contract is unpublished and the repository is the only consumer, staying on 1 is acceptable now. When implemented, the in-repo JSON Schema and validator (`schema/ward-result.schema.json`, `validateToolRunResult` in `src/core/evidence.ts`) and their agreement tests are updated together in the same shared-contract change; there are no external consumers today. If the contract had been published or external consumers depended on it, the new fields/kinds would require `schemaVersion: 2`.
- **Rejected alternative:** encode remediation/severity/rule/HTTP facts inside `data`/`extra`/`tags` without touching the contract. It avoids schema edits but breaks the contract's strictness benefits (no schema validation for fixes/rule provenance, no reliable report rendering, rule conclusions couldn't guarantee CWE/remediation).
- **Shared-contract change process (serial, per [AGENTS.md](../AGENTS.md) and [design.md](./design.md) §7.2):** when implementation starts, update together: `src/core/types.ts`, `src/core/evidence.ts`, `schema/ward-result.schema.json`, `docs/evidence-contract.md`, `docs/design.md`, `skills/ward/references/evidence-contract.md`, `skills/ward/SKILL.md`/`references/workflows.md`, `AGENTS.md`, `README.md`, `src/core/runner.ts` (target handling + new-field passthrough), `src/cli/render.ts`, and tests/fixtures (`test/contract-security.test.ts`, `test/evidence.test.ts`, CLI/MCP tests). Schema and validator agreement must be re-proven with tests.
- **Compatibility impact on Phase 1 delivered interfaces:** CLI commands/options/flags and exit codes unchanged; MCP protocol/handshake/`tools/list`/`tools/call` shapes unchanged (new tools appear dynamically, existing tools unchanged); `generic_strings_extract` arguments/results unchanged; `runTool`/registry/plugin-loader signatures unchanged; new optional fields only appear on results from new tools. No CI/publish impact.

### 2.6 Skill methodology gaps

Phase 1 Skill ([SKILL.md](../skills/ward/SKILL.md)) is oriented to local files/strings triage and its workflows cover CTF/binary strings and firmware/application strings. Additions needed when Phase 2 scope is approved:

- Approval/scope workflow for network targets: confirm target URL(s), authorization basis, in-scope hosts, stop conditions; record scope in the report.
- New playbooks in `references/workflows.md`: website audit (headers/CORS/cookies/TLS/exposure), frontend + Electron audit, server-config baseline.
- Guidance on consuming rule conclusions: rule conclusions are tool-produced claims with rule metadata; report them with CWE/severity/confidence/remediation; cite `rule.id` and observation ids; do not silently drop or edit tool results.
- Guidance on agent conclusions vs rule conclusions, false-positive/refutation handling (see §3.6), and remediation presentation (prioritize by severity/confidence; include concrete patch steps; note Ward does not apply fixes).
- Update the skill's evidence-contract quick reference with `http`/`tls` kinds and new fields; update the shared contract doc statement "tools emit observations only" to "collection tools emit observations; optional rule-scan tools may emit rule-backed conclusions (with `rule` metadata)".

---

## 3. Rule-scan design

### 3.1 Where rules live: independent rule layer

Options considered:

| Option                               | Description                                                                                                                      | Pros                                                                                                                                                                         | Cons                                                                                                                                           | Verdict                                          |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| Adapter-embedded rules               | Each adapter detects and emits conclusions directly                                                                              | Fewest abstractions                                                                                                                                                          | Rules coupled to adapters; duplicated logic across website/config/frontend; hard to reuse; mixing collection and judgment makes adapters large | Rejected                                         |
| Independent rule layer (recommended) | Adapters collect facts as observations; rule packs evaluate facts and produce conclusion findings; shared engine in `src/rules/` | Separation of collection and judgment; deterministic unit-testable rules; shared rule packs across adapters; easy to add/select packs; rule metadata/versioning in one place | New module/interface to design; adapters must normalize facts                                                                                  | **Recommended**                                  |
| External JSON/YAML rule packs        | Rules stored as declarative data outside code                                                                                    | User-editable, portable                                                                                                                                                      | Needs a matcher DSL + parser/validation; limited expressive power for parsers/context; YAML dependency                                         | Not needed for Phase 2; keep as future extension |

Recommended layout (proposal, not implementation): `src/rules/` with rule-pack types, selection/validation, pure evaluation engine; built-in packs e.g. `src/rules/packs/website.ts`, `electron.ts`, `server-config.ts`; exported from `src/index.ts` for library use. Rule evaluation is pure and does no I/O — all network/file collection remains in adapters, so rules are easy to unit test and cannot make unintended requests.

### 3.2 Rule pack declaration

A rule pack is versioned metadata plus rules bound to normalized fact types produced by adapters:

```ts
interface RulePack {
  id: string; // e.g. "website"
  version: string; // e.g. "1.0.0"
  title: string;
  description: string;
  rules: Rule[];
}

interface Rule {
  id: string; // namespaced, stable, e.g. "web.headers.missing-hsts"
  title: string;
  description: string;
  severity: Severity;
  cwe: string[]; // non-empty, valid CWE ids
  tags: string[];
  confidence: number; // base confidence 0..1
  appliesTo: string; // fact type, e.g. "http.response" | "config.directive"
  evaluate(fact: RuleFact, context: RuleContext): RuleMatch | null;
  remediation: Remediation | ((match: RuleMatch) => Remediation);
  verificationMethod?: string;
  limitations: string[]; // rule-specific limitations
}
```

Example skeleton (illustrative):

```ts
const websiteHeadersPack: RulePack = {
  id: 'website',
  version: '1.0.0',
  title: 'Website HTTP headers, cookies and CORS baseline',
  description: 'Rule baseline for HTTP response headers, cookie attributes and CORS policy.',
  rules: [
    {
      id: 'web.headers.missing-hsts',
      title: 'Strict-Transport-Security header is missing',
      description: 'HTTPS responses should instruct browsers to enforce HTTPS.',
      severity: 'medium',
      cwe: ['CWE-319'],
      tags: ['web', 'headers', 'tls'],
      confidence: 0.95,
      appliesTo: 'http.response',
      evaluate(fact) {
        if (
          fact.url.startsWith('https:') &&
          !fact.headerNames.includes('strict-transport-security')
        ) {
          return { data: { url: fact.url, header: 'strict-transport-security' } };
        }
        return null;
      },
      remediation: {
        summary: 'Send Strict-Transport-Security on every HTTPS response.',
        steps: [
          'Add Strict-Transport-Security: max-age=31536000; includeSubDomains after verifying subdomains.',
        ],
        links: [
          'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
        ],
      },
      verificationMethod: 'HTTP response headers inspected directly.',
      limitations: ['Checked only on the fetched response; HSTS is not applicable to plain HTTP.'],
    },
  ],
};
```

Rule id conventions: `<domain>.<area>.<check>` (e.g. `web.headers.missing-hsts`, `tls.protocol.weak`, `cookie.missing-secure`, `electron.webpreferences.node-integration`, `frontend.secret.private-key`, `server.nginx.ssl-protocols`, `server.sshd.permit-root-login`). Rule conclusion `kind` may group by category (e.g. `web.header.missing`); `rule.id` provides exact identity. Rule packs declare their metadata in code in Phase 2 (typed, no extra dependency, validated by tests); declarative JSON/YAML rule packs can be added later if user-authored packs become a requirement.

### 3.3 From facts to findings (pipeline)

1. **Collect** — the adapter performs read-only collection (HTTP fetch, TLS handshake, file parsing, directory walk) and emits **observation findings** for facts: e.g. `http.response` observation (URL/status/headers), `tls.handshake` observation, `file.directive` observation (config line), `source.match` observation (bundle/config match). Observations use deterministic explicit ids (e.g. `website_audit:obs:http-root`, `website_audit:obs:header-strict-transport-security`).
2. **Normalize** — the adapter builds typed facts from the collected data for rule evaluation (no extra I/O).
3. **Evaluate** — the rule engine runs selected rule packs against applicable facts. Rules return `null` or a match payload; engine builds a conclusion `FindingDraft` per match: `findingType: "conclusion"`, `kind`, `title`, `summary`/`data`, `cwe`, `severity`, `tags`, `confidence`, `verification`, `remediation`, `rule: { id, pack, version }`, `limitations` = rule limitations + tool static limitations (runner merges tool limitations when finding limitations are omitted), `references` = backing observation ids, and `evidence` copied/summarized from the referenced observations (contract requires ≥1 evidence entry on every finding).
4. **Stamp & validate** — the existing runner finalizes `meta`, ids (explicit rule ids), canonical result and runs `validateToolRunResult` with the extended semantic rules; rule-scan tool fails loudly (no silent skipping of broken rules) if evaluation produces invalid output.
5. **Aggregate metadata** — `result.data` includes `{ rulePacks: [{ id, version }], rulesEvaluated, rulesMatched, collection: { requests, truncated, ... } }` and observation ids; `result.summary` summarizes counts by severity/type.

Tool shape recommendation: each rule-scan tool collects and evaluates in one call, returning observations + rule conclusions in a single `ToolRunResult`. A `rules` argument allows selecting packs/rule ids or `"none"`/`[]` to disable conclusions and return observations only; unknown pack/rule ids yield `INVALID_ARGUMENT` with available ids in the hint. Collection primitives remain available through the same tool with `rules: "none"` (simpler than maintaining parallel collect/audit tools and keeps the MCP tool list small). All names above are proposals, not shipped identifiers.

Determinism: findings order is collection order (observations) then rule evaluation order (conclusions sorted by rule id/occurrence); ids are explicit and deterministic; `meta.timestamp`/`durationMs` are the only run-dependent fields (existing runner behavior). Tests can freeze `now` via existing `RunOptions.now` and assert exact finding ids/titles/CWEs/evidence/remediation.

### 3.4 Confidence, verification and references policy

- `confidence` comes from the rule's base confidence (optionally adjusted by rule logic within documented bounds); guide: deterministic observation-backed checks 0.9–0.95, strong static support 0.75–0.9, heuristic pattern matches 0.5–0.75.
- `verification`: default `{ status: "verified", method: <reproducible step> }` for deterministic direct observations (e.g. "GET response at <url> did not include header X"); `{ status: "unverified", method: ... }` for heuristics requiring human/runtime confirmation (e.g. suspected secret validity, unsafe DOM sink reachability). `refuted` is used in report-level triage (§3.6), not by the rule engine.
- `references`: rule conclusions must reference the observation ids that back them in the same result; the engine can assert references are non-empty and resolve before finalization (tests enforce this). Agent conclusions (outside tool results) may reference observations from multiple tool runs and rule conclusion ids per Skill conventions; the validator intentionally does not require same-result resolution globally (Phase 1 contract allows cross-result references).

### 3.5 Rule evaluation boundary and error handling

- Rule engine does not perform I/O, spawn processes, or fetch network resources; all data acquisition is in the adapter layer and captured as observations.
- Unknown rule pack/rule id in `rules` argument → `INVALID_ARGUMENT` (exit 2) with available ids in hint. Rule evaluation throwing → `TOOL_EXECUTION_FAILED` (or `RESULT_INVALID` if the resulting draft violates contract) — never silently skipped; details include rule id/pack.
- Rule packs are versioned with the package (`rule.pack`/`rule.version` in every conclusion; pack list in `result.data`). Changing a rule's detection logic/severity/remediation bumps the pack version. Rule pack metadata is included in emitted results so historical results stay reproducible.
- Third-party/external packs are out of scope for Phase 2; the interface leaves room for a future pack loader analogous to `AdapterPluginLoader`.

### 3.6 Agent conclusions and rule conclusions: coexistence and conflicts

- **Origin is explicit:** findings with `rule` are rule-engine conclusions produced by the rule-scan tool; conclusions without `rule` are agent/analyst conclusions produced in the report per the Skill. `meta.tool`/`meta.adapter` also identify the producing tool for tool findings. Agent conclusions must not set `rule` or modify tool output JSON.
- **Report coexistence:** the report/template includes observations (facts), rule conclusions (with rule id, CWE, severity, confidence, verification, remediation), and agent conclusions (synthesis, prioritization, extra impact, or refutations), each citing observation ids/rule ids. A rule conclusion's raw tool result is preserved; agent triage annotates it rather than rewriting it.
- **Agent agrees:** cite the rule conclusion id/observation ids, keep its remediation, and add context; do not duplicate the same finding as a separate agent conclusion with inflated confidence — reference the rule conclusion instead.
- **Agent suspects false positive / context exception:** report the rule conclusion with a refutation note or an agent conclusion whose `verification` is `{ status: "refuted", method, notes }` and evidence/context; explain why (e.g. header added by upstream CDN, exception documented). Confidence for the agent's assessment is separate; rule's original confidence is not silently overwritten. Do not omit the rule finding from the report.
- **Agent finds extra impact not covered by any rule:** create an agent conclusion referencing the relevant observations/rule conclusions, stating confidence per the guide and verification status; propose remediation. If a new reusable rule emerges, add it to a rule pack in a later change (with tests).
- **Rule vs rule or rule vs agent confidence conflicts:** keep both informative outputs; report both rule id and agent assessment; prioritize by severity/confidence in the summary, explain discrepancies, and mark unverified claims distinctly. Never present an unverified heuristic as a confirmed vulnerability.
- **Verification workflow:** the agent may use other Ward tools or user-approved reproduction (still read-only/non-exploitative) to confirm/refute; record reproducible `verification.method`; unresolved items stay `unverified` with explicit next steps/limitations.

---

## 4. Candidate adapters / capabilities and evaluation matrix

### 4.1 Evaluation matrix

Legend: value = user value for the security-audit scenario; complexity/effort is rough implementation effort in worker-days including tests and docs (excluding review rounds); compliance risk = authorization/abuse/compliance sensitivity; workflow fit = how directly it complements coding-agent work on apps the user owns.

| Candidate                                        | Proposed target kinds                                    | What it audits                                                                                                                | Value                               | Complexity / effort                     | External tool dependencies                                                                                | Authorization / compliance risk                                                                                  | Coding-agent workflow fit                              | Evidence kinds                                  | Sample rules                                                                                                                                                                                                                                                            | Phase 2 recommendation                                                        |
| ------------------------------------------------ | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- | --------------------------------------- | --------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ | ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `website`                                        | `website` (URL)                                          | HTTP headers, cookies, CORS, safe exposed-path checks, info disclosure, TLS handshake/certificate                             | High                                | Medium, 7–10d (adapter + rules + tests) | None — Node built-ins (`http`/`https`/`tls`/`fetch`)                                                      | Medium — network requests; requires scope allow-list, rate limits, GET/HEAD only, curated paths, no exploitation | High — most coding agents work on web apps/sites       | `http`, `tls` (new)                             | missing HSTS/CSP/X-Content-Type-Options, wildcard CORS, cookie flags, TLS 1.0/1.1, expired cert, exposed `.env`/`.git` (curated), version headers                                                                                                                       | **Recommended for Phase 2 (Option A)**                                        |
| `tls-endpoint`                                   | `tls-endpoint` (host:port)                               | TLS protocol/cipher/certificate audit for non-website endpoints                                                               | Medium                              | Low–medium, 2–4d standalone             | None — Node `tls`                                                                                         | Medium — network; scope allow-list required                                                                      | Medium — API/infra endpoints                           | `tls`                                           | weak protocol/cipher, expiring/expired cert, hostname mismatch                                                                                                                                                                                                          | Fold into `website` for Phase 2; standalone later                             |
| `frontend` (Web frontend / JS bundle)            | `web-frontend` (directory) or `javascript-bundle` (file) | Secrets, source maps, debug/dev config, dependency versions, unsafe DOM/message patterns, SRI/CSP meta                        | High                                | Medium, 5–8d                            | None — pure Node; optional source-map parsing in-repo                                                     | Low — local read-only files                                                                                      | Very high — web app repos                              | `location`, `json`, `string`, `file` (existing) | hardcoded API key patterns, private-key headers, deployed `.map` with `sourcesContent`, `.env` committed, `postMessage` wildcard, `eval`/`innerHTML` heuristic (low confidence), outdated dependency version facts                                                      | Phase 3 (Option B)                                                            |
| `electron`                                       | `electron-app` (directory), `asar-archive` (file)        | Electron `webPreferences`, CSP, preload/IPC surface, navigation/permission handlers, cert/update validation, embedded secrets | High                                | Medium, 5–8d                            | None — pure Node ASAR header parser                                                                       | Low — local read-only files                                                                                      | Very high — Electron apps common for desktop/web teams | `location`, `json`, `string`, `file` (existing) | `nodeIntegration: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, `allowRunningInsecureContent: true`, missing CSP, ignored cert errors, unsigned autoUpdater, overbroad contextBridge, `shell.openExternal` untrusted input                  | Phase 3 (Option B)                                                            |
| `server-config`                                  | `server-config` (file or directory)                      | Static baselines for nginx, `sshd_config`, systemd units, Dockerfile/compose, Kubernetes subset, TLS cert files               | High for infra audits               | Large, 8–13d initial                    | None for nginx/sshd/systemd/Dockerfile/JSON; YAML parser dependency (`yaml`) if compose/K8s YAML included | Low–medium — local files; must avoid live host seams; no remote scans                                            | High — infra/coding agents edit these files            | `location`, `json` (existing)                   | nginx weak `ssl_protocols`/missing headers/`autoindex on`/`server_tokens on`/CORS wildcard; sshd `PermitRootLogin yes`/`PermitEmptyPasswords yes`/weak Kex; systemd root user/missing hardening/secrets in env; Docker root user/privileged/docker.sock/`:latest`/`curl | sh`/secrets in ENV; K8s privileged/root/hostPath/wildcard RBAC/no Ingress TLS | Phase 4 candidate (Option C) |
| `mobile`                                         | `apk`, `ipa` (future)                                    | Manifest permissions/exported components, cleartext traffic, ATS exceptions, hardcoded secrets, insecure WebViews             | Medium (niche for current audience) | XL, 8–15d+                              | **Yes** — `jadx`/`apktool` + JDK for APK; Xcode-style tooling for IPA                                     | Low–medium — local files; external tool licensing/install handling                                               | Lower — not daily coding-agent flow                    | `location`, `json`, `string`, `file`            | exported activity without permission, cleartext traffic allowed, debug build, hardcoded key, WebView JS bridge                                                                                                                                                          | **Deferred** (recommended excluded from Phase 2; owner Q4)                    |
| `generic-secrets` (rule pack over strings/files) | reuses `generic-file`; adds a new tool                   | Secret-pattern/entropy heuristics over existing strings extraction or text files                                              | Medium–high                         | Low, 2–3d after rule layer exists       | None                                                                                                      | Low — local read-only                                                                                            | High — works on any artifact                           | `string`, `file`, `location`                    | private-key header, cloud key prefixes (e.g. AWS/GCP), JWT pattern, high-entropy token with allow-list                                                                                                                                                                  | Cheap follow-up after rule layer; not required for Option A                   |

(Note: `generic-secrets` would add a new tool such as `generic_secrets_audit`; it is not a Phase 1 tool and no names are shipped.)

### 4.2 Relation to the existing roadmap in `docs/design.md` §6

[design.md](./design.md) §6 proposes adapters in this order: `website` → `javascript`/`electron` → `go-binary` → `native-binary` → `apk` → `dotnet`. This analysis keeps `website` and `javascript`/`electron` at the front, adds the **rule layer** as a prerequisite for "find and suggest fixes", and adds `server-config` as a new high-value candidate for the infrastructure scenario. Binary-centric adapters (`go-binary`, `native-binary`, `apk`, `dotnet`) remain future candidates but are not required for the security-audit scenario; the existing [evidence-contract.md](./evidence-contract.md) and [design.md](./design.md) are **not modified by this document** — they would be updated when the owner approves an implementation scope.

---

## 5. Candidate Phase 2 scope options

Effort estimates are rough worker-days (implementation + tests + docs), excluding owner/QA review cycles; work within an option can be parallelized across disjoint modules after the shared-contract/rule-layer foundation is done serially (shared contract files must not be edited concurrently).

| Option                                                  | Scope                                                                                                                                          | Effort estimate                                     | Dependencies                                                                                                                               | Main risks                                                                                                                                                                    |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **A — Website audit minimum closed loop (recommended)** | Contract additive extensions + rule layer + URL target support + `website` adapter + website rule packs + Skill/workflow/report update + tests | 12–17 worker-days (foundation 5–7d + website 7–10d) | Owner approval of contract changes/scope; no external tools; no new runtime deps (Node ≥ 22 built-ins); local test HTTP/TLS fixture server | Network safety/scope enforcement; TLS test complexity; potential false positives/messaging (configuration baseline vs pentest); keeping tool descriptors/limits clear         |
| **B — Website + client-side apps**                      | Option A + directory target support + `frontend` adapter + `electron` adapter (source + ASAR) + their rule packs + Skill workflows             | 24–35 worker-days (A + 12–18d)                      | Option A foundation; directory target support; no external tools; no new runtime deps                                                      | Larger review surface; heuristic false positives (secrets/DOM sinks) needing strict confidence/redaction; ASAR edge cases; secret leakage in evidence snippets must be tested |
| **C — Option B + server-config baseline**               | Option B + `server-config` adapter (nginx, sshd, systemd, Dockerfile/compose, K8s subset, TLS cert files) + rule packs + Skill workflow        | 32–48 worker-days (B + 8–13d)                       | Option B; YAML parser dependency decision for compose/K8s YAML (e.g. `yaml` package) vs restrict to non-YAML formats initially             | Config dialect coverage/includes; false positives; scope creep toward full CIS benchmark; YAML dependency/license/package-lock serial update                                  |

### 5.1 Option A (detailed)

**Deliverables**

1. **Foundation (shared contract, serial):** target-kind source extension + runner URL handling; `Finding`/`FindingDraft` additions (`severity`, `remediation`, `rule`); evidence kinds `http` and `tls`; schema 2020-12 + validator semantic rules + tests; docs (`evidence-contract.md`, `design.md` as needed, skill references) updated together; `schemaVersion` stays 1.
2. **Rule layer:** rule-pack types/metadata, selection and deterministic engine, rule validation/tests, built-in `website` pack(s) for headers/cookies/CORS/TLS/exposure/info-disclosure, plus rule unit tests (fact → match/no-match) and engine error tests.
3. **`website` adapter:** target kind `website` (URL); tools (proposed names) `website_audit` (HTTP checks: headers, cookies, CORS, curated exposure paths, info disclosure) and `website_tls_audit` (TLS handshake/certificate checks), both with mandatory scope allow-list, conservative defaults (GET/HEAD only, rate limit, request cap, bounded body/snippet capture, same-scope redirects), observation findings + rule conclusions, `rules` selection arg (`"none"` → observations only); descriptors with precise `returns`/`limitations`/`inputSchema` (Ajv 2020-12).
4. **Skill/workflows:** new website audit workflow with authorization/scope step, tool discovery, run pattern, interpretation of rule vs agent conclusions, remediation report template, false-positive/refutation guidance; update `references/evidence-contract.md` quick reference with new fields/kinds.
5. **Tests:** rule unit tests; adapter tests with local `http`/`https` fixture server bound to 127.0.0.1 (headers/cookies/CORS/redirects; self-signed fixture cert for TLS checks); scope enforcement tests proving no request is sent to out-of-scope hosts; rate-limit/request-cap tests; CLI end-to-end and MCP stdio end-to-end with new tools; schema+validator agreement and semantic-rule tests; canonical round-trip; no-network guarantee for non-website tools.

**Acceptance criteria**

- Given an authorized target (local fixture server in tests; a user-authorized URL manually), `website_audit` / `website_tls_audit` end-to-end produce a valid `ToolRunResult` (passes schema + `validateToolRunResult`) containing observation findings and rule conclusion findings with `rule` metadata (`id`/`pack`/`version`), `cwe`, `severity`, `confidence`, `verification`, `references` to observation ids in the same result, non-empty `evidence` (`http`/`tls`), `limitations`, and structured `remediation` (`summary`/`steps`/`links`).
- Out-of-scope hosts/redirects are refused before any request (test asserts only allow-listed requests occur); only GET/HEAD used; request rate/count caps enforced; response/snippet capture bounded; no exploit payloads/credentials.
- `rules: "none"` returns observations only (no conclusion findings); unknown rule/pack id fails with `INVALID_ARGUMENT` and available ids in hint.
- Existing Phase 1 behavior unchanged: `generic_strings_extract` output and existing CLI/MCP/error codes/exit codes unchanged; all existing tests still pass.
- CLI human output shows severity/rule/remediation; `--json` canonical output round-trips; MCP `tools/list` shows the new tools dynamically with updated descriptions.
- Skill/workflow/references updated; `npm run build && npm run check` passes; no CI triggered (only release/manual workflows exist); no npm publish/release.
- QA review confirms consistency with README, design, evidence-contract docs and tests; factual claims verified.

**Explicit non-goals for Option A:** frontend/Electron/server-config/mobile; authenticated pages/crawl; active exploitation or payload probes; CVE/advisory matching; port scanning/subdomain enumeration; publish/release.

### 5.2 Option B (Option A + Web frontend + Electron)

**Deliverables:** everything in Option A, plus directory target support (shared runner/registry/contract update), `frontend` adapter (proposed tools e.g. `frontend_audit`/`frontend_secret_scan`), `electron` adapter (proposed `electron_audit`, pure-TS ASAR reader), their rule packs (secrets/source maps/debug config/unsafe patterns; Electron webPreferences/preload/IPC/CSP/update/cert rules), secret redaction policy + tests, two new Skill workflows, fixture frontend/Electron projects and an in-test generated ASAR fixture.

**Dependencies:** Option A foundation + directory target support; no external tools; pure Node (source-map parsing can be in-repo or avoided initially by parsing `sourcesContent` and `sourceMappingURL` facts).

**Risks:** heuristic rules (secret/unsafe DOM sinks) can produce false positives — keep them lower-confidence with clear limitations, separate deterministic config rules from heuristics; secret values must never leak in snippets/notes; ASAR parsing edge cases (header bounds, size limits, malformed archives → clear errors/limitations); larger scope/review load; directory walks must skip `node_modules`/`.git` and enforce file/size caps.

**Acceptance criteria:** all Option A criteria, plus: authorized local frontend fixture produces expected secret/source-map/config/unsafe-pattern findings with file/line or offset evidence and remediation; Electron fixture (source and ASAR) flags insecure `webPreferences` etc. with file/line evidence; clean fixtures produce no false rule conclusions (or only expected heuristic unverified findings); secret masking verified in tests; CLI/MCP e2e; build/check pass; docs/skill updated.

### 5.3 Option C (Option B + server-config baseline)

**Deliverables:** everything in Option B, plus `server-config` adapter (proposed target kind `server-config`, file or directory) with analyzers/rules for nginx, `sshd_config`, systemd units, Dockerfile, docker-compose, Kubernetes manifests, TLS certificate files; Skill workflow for infra baseline; fixtures for each format (vulnerable + hardened).

**Dependencies:** Option B; decide YAML handling — add a well-maintained YAML parser dependency (e.g. `yaml`, permissive license) for compose/K8s YAML, or start with a restricted format set (nginx/sshd/systemd/Dockerfile/JSON-compose/TLS) and add YAML later. Adding a runtime dependency touches `package.json`/`package-lock.json` (serial shared-config change) and license review.

**Risks:** parser/dialect coverage (nginx includes, apache variants), false positives from contextless static parsing, scope creep to CIS benchmarks instead of focused high-value rules, YAML dependency/licensing, larger surface to QA; no live verification means findings remain static claims (clearly state limitations/verification).

**Acceptance criteria:** all Option B criteria, plus fixture files for each supported format yield expected rule conclusions with line/column evidence and patch-style remediation; unsupported formats produce clear limitations/errors rather than crashes; no network/live host access in any server-config tool; build/check pass; docs/skill updated.

### 5.4 Recommendation

**Recommend Option A for Phase 2.** It is the smallest end-to-end closed loop matching the primary scenario (find weaknesses on websites and prescribe fixes), forces the high-leverage shared design — additive contract fields, rule layer, URL/scope target model — to be proven against real evidence and rules, and requires no external tools or new runtime dependencies. Once Option A ships, Options B and C reuse the same contract and rule layer with lower risk; sequence proposal: Phase 2 = A; Phase 3 = B (frontend + Electron); later = C (server-config baseline), with mobile and binary adapters deferred unless priorities change. If the owner wants to avoid network access entirely in this phase, the frontend/Electron work could be carved out as a separate local-only option, but it would not deliver the website scenario that the primary use case names first.

---

## 6. Open questions for owner decision

Only decisions that affect scope/contract/product behavior are listed; each has a recommendation.

| #   | Question                              | Options                                                                                                                                                                                                                                                                 | Recommendation                                                                                             | Why                                                                                                                                                                                                                                                    |
| --- | ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Q1  | Which Phase 2 scope?                  | A: website closed loop + rule layer; B: A + Web frontend + Electron; C: B + server-config baseline                                                                                                                                                                      | **Option A**                                                                                               | Smallest end-to-end proof of "find + fix" with the least risk; establishes contract/rule layer for B/C; no external tools/deps; avoids spreading review over many parsers at once.                                                                     |
| Q2  | How to evolve the evidence contract?  | (a) Additive extension on `schemaVersion: 1` (`severity`, `remediation`, `rule`, evidence kinds `http`/`tls`, optional target-kind source type) with shared-contract sync; (b) keep contract unchanged and encode in `data`/`extra`/`tags`; (c) bump `schemaVersion: 2` | **(a) Additive on `schemaVersion: 1`**                                                                     | Contract is unpublished (`private: true`, no npm publish); old results stay valid; keeps strict validation and actionable rule conclusions; (b) weakens validation/reporting; (c) unnecessary churn while unreleased (would be required if published). |
| Q3  | Default behavior for rule-scan tools? | (a) Rule-scan tools run default rule packs by default and accept `rules: "none"` (or pack/rule selection) to return observations only; (b) tools always observations-only unless `rules` is explicitly enabled                                                          | **(a) Default-on with opt-out for rule-scan tools; collection-only remains available via `rules: "none"`** | Matches "tool outputs facts and optional rule conclusions" with a single run, reduces agent steps, and keeps raw observations usable; opt-out supports pure-fact workflows and debuggability.                                                          |
| Q4  | Is mobile (Android/iOS) in Phase 2?   | (a) Excluded from Phase 2, deferred to a later phase; (b) include Android APK in Phase 2                                                                                                                                                                                | **(a) Excluded from Phase 2**                                                                              | Requires external Java toolchain (`jadx`/`apktool`) and binary/format work; existing roadmap rates APK high complexity; less central to coding-agent workflow; rule layer stays reusable for mobile later.                                             |

Additional guardrail defaults proposed in §1.1 (mandatory scope allow-list, GET/HEAD only, curated path list, conservative rate/request caps, no exploitation) are intended as fixed baseline defaults for Phase 2; owner can override them in the decision if desired.
