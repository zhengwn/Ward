# Ward

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

**Ward — a security analysis toolkit for coding agents (MCP server + CLI).**

Ward is "REA for security": an extensible, evidence-first analysis toolkit for authorized security research, teaching, interoperability work, CTF challenges and debugging software you own. It gives coding agents and humans the same tools through two entry points — an MCP stdio server and a `ward` CLI — backed by one core runner and one verifiable result contract.

Ward is organized in three layers:

| Layer                    | What it is                                                                                                                                                                                                                         | Where it lives                                                                                             |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| **1. MCP tool surface**  | Target adapters expose read-only tools with agent-guiding descriptions, JSON Schema draft 2020-12 arguments and static limitations; a separate pure rule layer (`src/rules/`) turns normalized facts into rule-backed conclusions. | `src/core/`, `src/adapters/`, `src/rules/`, CLI `dist/cli/main.js`, MCP server `dist/mcp/server.js`        |
| **2. Skill methodology** | Agent instructions for when and how to use Ward: scope & authorization, tool selection, evidence collection, cross-verification, reporting and citation rules.                                                                     | `skills/ward/SKILL.md` + `skills/ward/references/`                                                         |
| **3. Evidence contract** | One shared `ToolRunResult` model (observations vs conclusions, evidence, limitations, meta) with a public JSON Schema.                                                                                                             | `src/core/types.ts`, `src/core/evidence.ts`, `schema/ward-result.schema.json`, `docs/evidence-contract.md` |

## Compliance and authorized use

**Ward is only for legal, authorized use.** It is intended for security research on systems you are allowed to test, education, interoperability work, CTF challenges and debugging software you own.

Ward **does not support or endorse** bypassing DRM, license or authorization checks, anti-cheat systems, or gaining unauthorized access to systems or data. Do not use it for those purposes. **You must ensure you have authorization** for every target you analyze; if authorization is unclear, stop and ask the target owner. All Ward tools are read-only and never modify the target.

Ward is source-available under the [MIT + No Capture License (MITNC-1.1)](LICENSE) © 2026 zhengwn. It is **not OSI open source** (GitHub classifies it as "Other"); the canonical license text is [the-shop/mitnc v1.1](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE).

**Phase 2 (Option A, shipped):** the owner-approved Phase 2 scope is the website audit minimum closed loop plus the reusable rule layer — additive contract extensions (`severity`, `remediation`, `rule`, `http`/`tls` evidence, target sources `file`/`directory`/`url`), the independent rule engine in `src/rules/`, and the `website` adapter (URL target kind; tools `website_audit`, `website_tls_audit`; rule pack `website` (43 rules at version 1.1.0 after Phase 6B-2)) plus the website audit workflow in `skills/ward/`. See [docs/phase2-analysis.md](docs/phase2-analysis.md) for the Phase 2 analysis and roadmap.

**Phase 3 (Option B, shipped):** local Web frontend and Electron audit — shared local guardrails (`src/adapters/shared/`: directory walker, secret detection/masking, text and argument helpers), the `frontend` adapter (target kinds `web-frontend` directory and `javascript-bundle` file; tools `frontend_audit`, `frontend_secret_scan`; rule pack `frontend` with 17 rules), the `electron` adapter (target kinds `electron-app` directory and `asar-archive` file; tool `electron_audit`; rule pack `electron` with 25 rules), and the frontend/Electron workflows in `skills/ward/`. Phase 3 is local-only and offline: no network requests, no JavaScript execution, no archive extraction to disk, no new dependencies and no external tools. Deferred mobile/native toolchains are not implemented yet.

**Phase 4 (Option C, shipped):** local server-configuration baseline audit — the `server-config` adapter (target kind `server-config` with `source: "path"`: a single regular file or a directory; tool `server_config_audit`; rule pack `server-config` with 53 rules), seven format analyzers (`nginx`, `sshd`, `systemd`, `dockerfile`, `compose`, `kubernetes`, `tls`), deterministic format classification, shared local guardrails and mandatory secret masking, and the server-config audit workflow in `skills/ward/` (§H). Built-in rule packs total 147 rules across 6 packs (`website` 43 + `frontend` 17 + `electron` 25 + `server-config` 53 + `generic-secrets` 4 + `go-binary` 5); built-in tools total 9 across 8 target kinds, with 32 `FACT_KINDS` constants (`website` 5 + `frontend` 8 + `electron` 8 + `server-config` 7 + `generic-secrets` 1 + `go-binary` 3). Phase 4 adds one runtime dependency, [`yaml`](https://eemeli.org/yaml/) `^2.9.1` (ISC license), used only for local, parse-only Docker Compose and Kubernetes YAML parsing: pure JavaScript, safe default schema, no custom tags or code execution, bounded alias expansion; YAML parse errors increment `data.parseErrors` and add a run limitation instead of aborting. `server_config_audit` is local, read-only and offline: it reads local files only, never connects to hosts, never probes ports, never runs live configuration checks, never writes files, never executes configuration content and never modifies the target. See [docs/evidence-contract.md](docs/evidence-contract.md) §15 for the normative conventions.

**Phase 5 item #26 (Phase 4.1 hardening + generic secret scan, shipped):** adds the `generic_secret_scan` tool to the existing `generic-strings` adapter / `generic-file` target kind (observation-only at item #26, with no new target kind; `generic_strings_extract` raw-byte scanning/offset/range semantics are unchanged, while its output is secret-aware masked since Phase 6A F1; item #27 adds the `generic-secrets` rule pack and `rules` selection). It scans any regular local file (text, JSON/YAML/INI, scripts, logs, binary printable strings or dumps) read-only and offline in bounded 64 KiB chunks with 64 KiB overlap (<= 128 KiB windows) plus 512 bytes of left context per window to avoid boundary false positives, detects secrets across chunk boundaries (shared curated patterns plus opt-in extended sensitive-key assignments with unquoted or quoted keys, including JSON `"api_token": "SuperSecret12345"` / `"password": "short"` and `API_TOKEN=...` forms; redaction masks every non-placeholder sensitive assignment including brief/lowercase values, and meta/error paths use the same policy), and emits unverified `secret.match` observations with masked `maskedValue`, absolute byte `offset`/`length`, 1-based text `line`/`column`, and secret-redacted bounded `snippet` <= 200 characters (`location` evidence for text, `string` evidence for binary; no raw secret ever appears). Arguments: `offset` (0), `limit` (1..67108864, optional), `maxBytes` (16777216, 1..67108864), `maxResults` (1000, 1..1000) and `minLength` (4, 1..4096); `output.data = { scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary }`; range capping (`maxBytes`/`limit` before EOF), `maxResults` capping and adjacent unterminated PEM header merging set `data.truncated: true` with an explicit limitation and continuation offset where applicable. Final windows read up to 64 KiB of lookahead past the cut: complete canonical matches ending exactly at the cut are reported by that scan (and suppressed on continuation by `end <= offset`), while matches continuing past the cut (mid-assignment/PEM blocks) are deferred and reported exactly once by the continuation, which looks back up to 64 KiB before `offset` with full length and no duplicates. Continuation offsets always advance (to `rangeEnd` for range-only cuts, or to the capped `lastEmittedEnd` with a single `Use offset` when `maxResults` also triggers and unreturned matches remain inside the scanned range), so repeated calls make progress; spans longer than the 64 KiB window/lookbehind remain covered by the static limitation. At item #26 built-in counts remained 4 packs / 120 rules / 28 `FACT_KINDS`; tools became 8 across 7 target kinds (item #27 adds the `generic-secrets` pack with 4 rules and the `generic.secret` fact kind: 5 packs / 124 rules / 29 `FACT_KINDS`). The same item hardens server-config secret masking (QA-1): trailing shell punctuation (`;`, `&`, `|`, `,`) is trimmed before masking only for unquoted server-config systemd `ExecStart*` and Dockerfile `RUN`/`CMD`/`ENTRYPOINT` shell assignments; systemd `Environment=` trims `;`, `&`, `|` but preserves trailing commas; other formats/directives (including Dockerfile `ENV`/`ARG`) keep literal trailing punctuation. Regression tests also cover URL userinfo/sensitive-query `meta.target.path` redaction in result and finding meta (QA-2). See [docs/evidence-contract.md](docs/evidence-contract.md) §16 and the new workflow in `skills/ward/references/workflows.md` §I.

**Phase 5 item #27 (generic-secrets rule pack, shipped):** adds a focused `generic-secrets` rule pack (version `1.0.0`, 4 rules) over masked `generic_secret_scan` observations and one additive fact kind `generic.secret` (`GenericSecretFactData`). Rules cover private-key blocks (`generic-secrets.private-key`), cloud provider keys (`generic-secrets.cloud-key`), access tokens (`generic-secrets.token`) and generic sensitive-key assignments (`generic-secrets.generic-assignment`, medium severity with heuristic confidence; short values masked as `<redacted>` remain observations only and are not elevated to conclusions). `generic_secret_scan` now accepts the shared `rules` argument: omitted/`"default"` evaluates the built-in packs (only `generic-secrets` matches `generic.secret` facts, so default output appends matching conclusions after observations), `"none"` returns observations only, and a pack id (`"generic-secrets"`), rule id or array selects specific rules; `output.data` adds `rulePacks`, `rulesEvaluated` and `rulesMatched`. Built-in counts at item #27 were 5 packs / 124 rules / 29 `FACT_KINDS` (now 147 rules across 6 packs after Phase 6B-2 and Phase 7); tools were 8 across 7 target kinds at that point (now 9 across 8 after Phase 7) and `schemaVersion` stays `1` with no new evidence kinds or finding/result fields. See [docs/evidence-contract.md](docs/evidence-contract.md) §17 and `skills/ward/references/workflows.md` §I.

**Phase 5 item #28 (server-config B-MVP parsing depth, shipped):** deepens the local, offline `server-config` analyzers with no new evidence kinds, fact kinds, rules, tools or target kinds (`schemaVersion: 1`, 53 server-config rules / then-current 5 packs / 124 rules / 29 `FACT_KINDS` unchanged). Compose `env_file` (scalar/list/single-object path form; basic dotenv syntax with comments, blank lines, `KEY=VALUE`, `export ` prefix, single/double quotes and simple unquoted inline values; unsupported syntax/options reported as limitations; object `required: false` missing files skipped silently) and `extends` (scalar same-file service or `{ service, file }` relative Compose file; limited merge semantics for mappings, keyed `environment` and additive keys where all scalar/object/sequence shapes such as `env_file` scalar+scalar/object+object/seq+* merge base then child) resolve referenced files read-only and strictly inside the target root via a per-run loader (`MAX_COMPOSE_REFERENCED_FILES=32`, `MAX_COMPOSE_REFERENCED_FILE_BYTES=262144`, `MAX_COMPOSE_REFERENCED_TOTAL_BYTES=1048576`, `MAX_COMPOSE_EXTENDS_DEPTH=8`; absolute paths, `../` escapes, symlinks whose realpath resolves outside the root realpath, missing/broken links, unreadable/directory/binary/oversize/malformed files and cycles are rejected/skipped before reading or with explicit limitations; reads re-validate realpath before open, use `O_NOFOLLOW` and confirm fstat `dev`/`ino`; residual TOCTOU risk on concurrent parent-directory symlink swaps is documented because Node.js lacks `openat`/dirfd-relative open; cap hits set `data.truncated: true`). `env_file` secrets emit only `keyName` + `maskedValue` (`value: null`) with `data.file`/evidence source/line/column pointing at the referenced file; `extends` findings inherited from a base file keep the audited service name and point at the base file; multi-line YAML scalar secrets mask the whole folded value in snippets and fall back to the masked placeholder, never raw line text. Kubernetes `kind: List` wrappers expand recursively (items audited by their own `apiVersion`/`kind` with original positions and parent `documentIndex`; nesting depth <= 4, <= 1000 items per file, malformed items skipped with limitations and caps setting `truncated: true`), and `.json` Kubernetes manifests are strictly parsed (`JSON.parse` validation before YAML-AST positioning; non-Kubernetes JSON skipped; Kubernetes JSON filenames keep classification on malformed JSON with `parseErrors`) alongside YAML files containing JSON. For single-file targets, the target root for Compose referenced files is the target file's parent directory. See [docs/evidence-contract.md](docs/evidence-contract.md) §15.

**Phase 6A F1 (generic_strings_extract secret-aware masking, shipped):** makes `generic_strings_extract` mask extracted secrets by default with no CLI/MCP argument or environment switch to return raw strings. Extracted strings pass through the shared curated patterns, extended sensitive-key assignments, URL credential redaction and private-key handling before output; masked findings carry `data.redacted: true` and `data.secretPatternIds` (distinct shared pattern ids in occurrence order, bounded; empty when only URL credentials or redaction-only benign sensitive-key assignments were masked), `data.value`/`title`/`evidence.snippet`/`evidence.source` labels are masked with shared forms (`first 4 + … + last 2` or `<redacted>`; private-key blocks `-----BEGIN ... PRIVATE KEY----- <redacted>` with body/END runs `<redacted>`), `offset`/`length` still refer to the original raw bytes, strings without sensitive matches under the redaction policy are returned unchanged (detection-benign sensitive-key assignments are still conservatively masked), snippets are masked then bounded to <= 200 characters, and output is finalized by recursively re-masking every string field with the same secret-aware masker + `boundSnippetsInJsonValue(..., 200)`; escaped-key/escaped-quote JSON assignments (including unterminated escaped values) and nested JSON assignment forms are masked, redaction is conservative (detection-benign sensitive-key literals such as `auth: "authentication"` are masked), and positive-offset scans use a bounded 64 KiB prefix lookback to mask PEM body/footer segments. Arguments, byte scanning, `pattern` filtering, truncation and `output.data = { scannedBytes, returned, truncated, encoding, minLength }` are unchanged; contract counts stayed at 8 tools / 7 target kinds / 5 packs / 124 rules / 29 `FACT_KINDS` at that point (142 rules after Phase 6B-2, 147 rules / 6 packs / 32 fact kinds after Phase 7). Tests cover text, binary/chunk-boundary, UTF-16LE, segmented reads, offset-segmented PEM blocks, escaped-key/unterminated escaped JSON, conservative benign masking, secret-like path labels and full CLI `--json`/human + MCP serialization with planted synthetic secrets. See [docs/evidence-contract.md](docs/evidence-contract.md) §18.

**Phase 6B-1 / Phase 6B-2 (website facts and value-level rule deepening, shipped):** Phase 6B-1 added the shared pure X.509 metadata helper (`src/adapters/shared/x509.ts`) and additive website collection facts (COOP/COEP/CORP/CSP-Report-Only headers, bounded cookie `domain`/`path`/`expires`/`maxAge` metadata redacted with `extendedAssignments: true`, and TLS certificate `signatureAlgorithm`/`publicKeyType`/`publicKeyBits`/`namedCurve`/`selfSigned`/`chainLength` from a bounded cycle-protected chain walk, never emitting certificate/private-key bodies). Phase 6B-2 upgrades the built-in `website` rule pack from `1.0.0` (25 rules) to `1.1.0` (43 rules) with value-level HTTP/TLS rules while keeping the same tools, target kinds, fact kinds, evidence kinds and `schemaVersion: 1`: HSTS max-age/includeSubDomains, structured CSP directives (unsafe sources, missing baseline, report-only separation), X-Frame-Options DENY/SAMEORIGIN plus real `frame-ancestors` directive, weak Referrer-Policy, missing/wildcard Permissions-Policy, low-severity COOP/COEP/CORP permissive values, CORS `null` and wildcard+credentials, cookie `__Host-`/`__Secure-` prefixes and SameSite=None without Secure, blocked HTTPS downgrade, and TLS weak signature/key, 30-day expiring-soon (injected timestamp) and deduplicated self-signed rules. At Phase 6B-2 built-in rules totaled 142 across 5 packs (`website` 43 + `frontend` 17 + `electron` 25 + `server-config` 53 + `generic-secrets` 4) with 29 `FACT_KINDS`, 8 tools and 7 target kinds; Phase 7 adds the `go-binary` adapter/tool/rule pack so current totals are 147 rules across 6 packs, 32 `FACT_KINDS`, 9 tools and 8 target kinds; see [docs/evidence-contract.md](docs/evidence-contract.md) §6 and `skills/ward/references/workflows.md` §E.

**Phase 7 (go-binary adapter and rule pack, shipped):** adds the local, read-only, offline `go-binary` adapter and target kind `go-binary` (single regular ELF/Mach-O/fat Mach-O/PE file; `source` omitted = file; `requiresExplicitKind: true`, `detect: () => 0`, so pass `--kind go-binary` explicitly), the tool `go_binary_audit` and the `go-binary` rule pack (version `1.0.0`, 5 unverified heuristic rules: `go-binary.toolchain.old` old toolchain baseline `< Go 1.22`, `go-binary.build.missing-trimpath`, `go-binary.vcs.modified`, `go-binary.vcs.missing` and `go-binary.replace.local-path`). It parses Go 1.18+ inline buildinfo bounded from local bytes (4 MiB buildinfo budget, 64 MiB fallback scan, `maxModules` 1..5000 default 1000, 2000 observations, snippet <= 200, 50 parseErrorDetails), supports ELF (32/64-bit, little/big endian), Mach-O (32/64-bit, including fat/universal per-slice) and PE32/PE32+ without disassembly, symbol/DWARF inspection, external tools (`go version -m`/`strings`/`objdump`), network access, target execution or modification. It emits deterministic observations `go_binary_audit:obs:buildinfo`, `setting-<n>` and `module-<n>` (plus `slice-<index>-...` for additional fat Mach-O slices) with `file` evidence absolute offset/length and secret-redacted bounded data/snippets/notes, three additive fact kinds (`go-binary.buildinfo`, `go-binary.build-setting`, `go-binary.module`; 32 `FACT_KINDS` total), and optional rule conclusions `go_binary_audit:rule:<rule-id>[:<n>]` selected by `rules`. Built-in counts are now 6 packs / 147 rules / 32 `FACT_KINDS`, 9 tools across 8 target kinds, `schemaVersion: 1` with no new evidence kinds or finding/result fields; pre-1.18 pointer layouts, wasm, Plan 9, XCOFF, packed binaries and unsupported containers fail with `TARGET_REJECTED` + actionable hints. See [docs/evidence-contract.md](docs/evidence-contract.md) §19 and `skills/ward/references/workflows.md` §J.

## Status (Phase 1 + Phase 2 Option A + Phase 3 Option B + Phase 4 Option C + Phase 5 items #26, #27 and #28 + Phase 6A F1 + Phase 6B-1 + Phase 6B-2 + Phase 7)

- **Shipped (Phase 1):** core framework (types, errors, evidence serialization/validation, registry, runner, catalog), the zero-dependency `generic-strings` adapter (`generic-file`), a CLI (`ward`, `dist/cli/main.js`), an MCP stdio server (`dist/mcp/server.js`), the public evidence contract + JSON Schema (`schema/ward-result.schema.json`) and the agent skill skeleton (`skills/ward/`).
- **Shipped (Phase 2 Option A):** additive contract extensions (`severity`, `remediation`, `rule`; evidence kinds `http` and `tls`), target sources (`file`/`directory`/`url`) with `TargetKind.source`, the independent pure rule layer in `src/rules/` (`evaluateRules`, rule-pack/fact types, `FACT_KINDS`), the `website` adapter (target kind `website` with `source: "url"`; tools `website_audit` and `website_tls_audit`), the built-in rule pack `website` (version `1.1.0`, 43 rules) and the website audit workflow in `skills/ward/`.
- **Shipped (Phase 3 Option B):** local directory and single-file guardrails (`src/adapters/shared/`: directory walker with skip lists/symlink no-follow/caps, secret detection + masking, text and argument helpers), the `frontend` adapter (target kinds `web-frontend` with `source: "directory"` and `javascript-bundle` with `source: "file"`; tools `frontend_audit` and `frontend_secret_scan`), the `electron` adapter (target kinds `electron-app` with `source: "directory"` and `asar-archive` with `source: "file"`; tool `electron_audit`), the pure-TS bounded ASAR reader, the built-in rule packs `frontend` (version `1.0.0`, 17 rules) and `electron` (version `1.0.0`, 25 rules), and the frontend/Electron workflows in `skills/ward/`. The contract stays at `schemaVersion: 1`; local tools reuse the existing evidence kinds (`file`/`string`/`json`/`location`) and mask secrets before emitting any fact, evidence, data or limitation. Both new adapters use `detect: () => 0`, so pass `--kind web-frontend | javascript-bundle | electron-app | asar-archive` explicitly. All Phase 3 frontend/Electron tools are local, read-only and offline: no network requests, no JavaScript execution, no app launch, ASAR archives are parsed in memory and never extracted to disk, and no external tools or new npm dependencies are required.
- **Shipped (Phase 4 Option C):** local, read-only, offline server-configuration baseline — the `server-config` adapter and its target kind `server-config` (`source: "path"`: regular file or directory; `detect: () => 0`, so pass `--kind server-config` explicitly), the single tool `server_config_audit`, seven deterministic format analyzers (`nginx`, `sshd`, `systemd`, `dockerfile`, `compose`, `kubernetes`, `tls`), and the built-in rule pack `server-config` (version `1.0.0`, 53 rules). Built-in rule packs total 147 rules (`website` 43 + `frontend` 17 + `electron` 25 + `server-config` 53 + `generic-secrets` 4 + `go-binary` 5); there are 9 built-in tools, 8 target kinds and 32 `FACT_KINDS` constants. `server_config_audit` arguments are `rules` (omit/`"default"` = all built-in packs, `"none"` = observations only, pack id / rule id / array; unknown → `INVALID_ARGUMENT` with available ids hint), `maxFiles` (1000, 1..5000), `maxFileSizeBytes` (2097152, 1024..16777216) and `maxTotalBytes` (16777216, 1024..67108864); for a single-file target the effective read cap is `min(maxFileSizeBytes, maxTotalBytes)`. Supported formats are nginx, sshd_config, systemd unit, Dockerfile, Docker Compose YAML (with root-confined `env_file`/`extends` resolution), Kubernetes YAML/JSON manifests (expanding `kind: List` recursively) and PEM TLS certificate/private key. The tool emits deterministic observations `server_config_audit:obs:<format>-<n>` with `location` evidence (redacted relative path or basename, 1-based line/column, bounded snippet <= 200 characters; for Compose findings from an `env_file` or extended base file, `data.file`/evidence source = that referenced file relative path and line/column point into it), `keyName` + masked-value secrets (Compose `environment` map/list and resolved `env_file` values are checked against sensitive key names and curated secret value patterns such as `STRIPE_KEY=sk_live_...`, emitting only `keyName`/`maskedValue`; Kubernetes `Secret` `stringData` reports sorted key names only), optional rule-backed conclusions, and `output.data = { targetKind, filesScanned, filesSkipped, bytesRead, truncated, filesByFormat, observations, parseErrors, rulePacks, rulesEvaluated, rulesMatched }`, capped at 2000 observations per run. Directory targets reuse the shared walker guardrails (`isCandidateFile` predicate with `.json` candidates, skip dirs, symlink no-follow, binary/oversize skips, caps; `.env` is not a standalone candidate); single-file targets use `readTextFileCapped()` (partial read sets `truncated: true`; binary files raise `TARGET_REJECTED` with hint `Pass a text configuration file (binary files are not supported).`, unsupported formats raise `TARGET_REJECTED` with hint `Pass a supported server-config format: nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON manifest, or PEM TLS certificate/private key.`, and non-regular paths use hint `Pass a file or directory path.`). Format classification is deterministic by priority (TLS extension, sshd name, nginx name, systemd extension, Dockerfile name, compose/Kubernetes YAML filename/content, Kubernetes JSON content in `.json` candidates, then sshd/nginx/systemd/Dockerfile/PEM content heuristics); unrecognized directory candidates are skipped with a limitation and counted in `filesSkipped`. Compose `env_file` (string/list/object path form, basic dotenv syntax) and `extends` (same-file/root-relative file, limited merge semantics) resolve only inside the target root with realpath confinement, cycle/depth caps and referenced-file/byte caps (`MAX_COMPOSE_REFERENCED_FILES=32`, `MAX_COMPOSE_REFERENCED_FILE_BYTES=262144`, `MAX_COMPOSE_REFERENCED_TOTAL_BYTES=1048576`, `MAX_COMPOSE_EXTENDS_DEPTH=8`); out-of-root/absolute/symlink-escape/missing/unreadable/binary/oversize/malformed references and compose `includes`/interpolation are rejected/skipped with limitations, and cap hits set `truncated: true`. Kubernetes `kind: List` expands recursively within nesting depth 4 / 1000 items per file (caps set `truncated: true`, malformed items add limitations); `.json` manifests are strictly JSON-parsed (no YAML-only features). Static limits (nginx includes/context override and `add_header` inheritance, sshd `Match`/`Include`, systemd drop-ins, Dockerfile base images/multi-stage/build environment, compose `includes`/interpolation, Kubernetes admission/defaulting/controllers and JSON YAML-only features, TLS chains/revocation/network checks, run-timestamp expiry, 1-certificate/1-key mismatch, standalone key strength and encrypted keys) are always listed in limitations. Phase 4 is local, read-only and offline: no host connections, no port scans, no live checks, no configuration tests, no file writes, no command execution and no configuration content execution; YAML parsing uses the local ISC-licensed `yaml` package only. The evidence contract stays at `schemaVersion: 1` with no new evidence kinds or finding/result fields (reusing `location`/`file`/`string`/`json`); see [docs/evidence-contract.md](docs/evidence-contract.md) §15.
- **Shipped (Phase 5 item #26):** Phase 4.1 hardening (QA-1 context-specific trailing-punctuation trimming for server-config unquoted shell assignments — systemd `ExecStart*` / Dockerfile `RUN`/`CMD`/`ENTRYPOINT` trim `;`, `&`, `|`, `,`, systemd `Environment=` preserves commas, all other formats/directives keep literal punctuation; QA-2 URL userinfo/sensitive-query `meta.target.path` redaction regression coverage) and the `generic_secret_scan` tool on the existing `generic-strings` adapter / `generic-file` target kind. `generic_secret_scan` scans any regular local file read-only and offline in bounded 64 KiB chunks with 64 KiB overlap plus 512 bytes of left context per window, handles secrets/PEM blocks across chunk boundaries without boundary false positives (shared curated patterns plus opt-in extended sensitive-key assignments with unquoted or quoted keys, including JSON `"api_token": "..."` / `"password": "..."`; redaction masks every non-placeholder sensitive assignment including adjacent/brief/lowercase values, and meta/error paths use the same policy), emits `secret.match` observations (masked `patternId`/`category`/`label`/`keyName?`/`maskedValue`, absolute byte `offset`/`length`, text 1-based `line`/`column`, `binary`, redacted bounded `snippet` <= 200; `location` or `string` evidence), and marks range/maxResults/PEM-merge truncation via `data.truncated` + limitations; complete matches ending exactly at a cut are reported by that scan, while matches continuing past the cut are deferred to continuation scans that look back up to 64 KiB before `offset` and report them once with full length without repeating matches ending at or before `offset`; when `maxResults` and a range cap both truncate a scan, limitations provide only the single effective capped `lastEmittedEnd` offset (no conflicting range `Use offset`), and continuation offsets always advance (>64 KiB spans are bounded by the static window/lookbehind limitation). Arguments are `offset` (0), `limit` (1..67108864 optional), `maxBytes` (16777216, 1..67108864), `maxResults` (1000, 1..1000) and `minLength` (4, 1..4096); `output.data = { scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary }`. The result contract stays `schemaVersion: 1` with no new evidence kinds, finding/result fields or target kinds; item #27 then adds one fact kind (`generic.secret`), the `generic-secrets` rule pack (4 rules) and rule selection for `generic_secret_scan` (5 packs / 124 rules / 29 `FACT_KINDS`; still 8 tools across 7 target kinds; see [docs/evidence-contract.md](docs/evidence-contract.md) §16 and §17).
- **Shipped (Phase 5 item #27):** the `generic-secrets` rule pack (version `1.0.0`, 4 rules: private-key, cloud-key, token, generic-assignment) over the new additive `generic.secret` fact kind (`GenericSecretFactData`), with `generic_secret_scan` `rules` selection (default evaluates built-in packs and appends generic-secrets conclusions; `"none"` observations only), new `output.data` fields `rulePacks`/`rulesEvaluated`/`rulesMatched`, heuristic `unverified` conclusions with CWE/severity/remediation, and false-positive control for short placeholder-like assignments; counts at that point were 5 packs / 124 rules / 29 `FACT_KINDS`, 8 tools across 7 target kinds (now 6 packs / 147 rules / 32 `FACT_KINDS`, 9 tools across 8 target kinds after Phase 7), `schemaVersion: 1`; see [docs/evidence-contract.md](docs/evidence-contract.md) §17.
- **Shipped (Phase 5 item #28):** server-config B-MVP parsing depth — Compose `env_file`/`extends` root-confined resolution (basic dotenv parser, limited merge semantics including all scalar/object/sequence additive shapes, `required:false` optional missing env_file skip, realpath confinement + O_NOFOLLOW/dev-ino checks with documented residual TOCTOU limitation, cycles/depth/reference caps, masked-only evidence and multi-line scalar snippet masking), Kubernetes `kind: List` recursive expansion and strict `.json` manifests; no contract/count changes at that point (`schemaVersion: 1`, 53 server-config rules, then 5 packs / 124 rules, 29 `FACT_KINDS`, 8 tools / 7 target kinds; current totals after Phase 7 are 6 packs / 147 rules / 32 `FACT_KINDS`, 9 tools / 8 target kinds); see [docs/evidence-contract.md](docs/evidence-contract.md) §15.
- **Shipped (Phase 6A F1):** `generic_strings_extract` secret-aware masking by default — shared curated patterns, extended sensitive-key assignments, URL credentials and private-key blocks are masked in `data.value`/title/snippet/evidence source labels before output; masked findings add `data.redacted: true` and `data.secretPatternIds`; `offset`/`length` remain raw byte positions; non-secret strings are unchanged; no raw-secret switch exists; snippets are masked then bounded to <= 200 characters; scanning/arguments/output.data and contract counts are unchanged; see [docs/evidence-contract.md](docs/evidence-contract.md) §18.

- **Shipped (Phase 6B-1 / Phase 6B-2):** shared X.509 metadata helper and additive website collection facts (Phase 6B-1), plus the `website` rule pack v1.1.0 with 43 value-level HTTP/TLS rules (Phase 6B-2: HSTS weak, CSP structured/unsafe sources/missing baseline/report-only, XFO/Referrer/Permissions values, COOP/COEP/CORP weak, CORS null & wildcard+credentials, cookie prefixes & SameSite=None Secure, HTTPS downgrade, TLS weak signature/key/expiring-soon/self-signed); at Phase 6B-2 built-in counts were 5 packs / 142 rules / 29 `FACT_KINDS`, 8 tools across 7 target kinds, `schemaVersion: 1`; see [docs/evidence-contract.md](docs/evidence-contract.md) §6 and [docs/design.md](docs/design.md) §6.

- **Shipped (Phase 7-1 / Phase 7-2):** the pure, offline, bounded `go-binary` parser core (`src/adapters/go-binary/{types,reader,containers,buildinfo,modinfo,parser}.ts`, PR 7-1; QA hardening removes raw modinfo verb/PE section-name echoes from parse/error messages and bounds ELF section tables and Mach-O load command reads) and the `go-binary` adapter/tool integration (PR 7-2): target kind `go-binary` (single regular ELF/Mach-O/fat Mach-O/PE file, `source: file`, `requiresExplicitKind: true`, `detect: () => 0`), tool `go_binary_audit` (arguments `rules` and `maxModules` 1..5000 default 1000; static limits buildinfo 4 MiB, fallback scan 64 MiB, 2000 observations, snippet <= 200, parseErrorDetails <= 50), observations `go_binary_audit:obs:buildinfo` / `setting-<n>` / `module-<n>` with `file` evidence absolute offset/length and `extra`, and three additive fact kinds (`go-binary.buildinfo`, `go-binary.build-setting`, `go-binary.module`, 32 total) plus the `go-binary` rule pack v1.0.0 (5 unverified heuristic rules: `go-binary.toolchain.old` < Go 1.22, `go-binary.build.missing-trimpath`, `go-binary.vcs.modified`, `go-binary.vcs.missing`, `go-binary.replace.local-path`). Built-in counts are now 6 packs / 147 rules / 32 `FACT_KINDS`, 9 tools across 8 target kinds, `schemaVersion: 1` with no new evidence kinds or finding/result fields; see [docs/evidence-contract.md](docs/evidence-contract.md) §19 and [docs/design.md](docs/design.md) §6.
- **Not yet implemented / deferred scope:** Phase 7 shipped the `go-binary` adapter (single local file ELF/Mach-O/fat Mach-O/PE, Go 1.18+ inline buildinfo) and `go-binary` rule pack; still deferred: native-binary/APK/.NET adapters (see [docs/design.md](docs/design.md) §6 and [docs/phase2-analysis.md](docs/phase2-analysis.md)), pre-Go 1.18 buildinfo, multi-file/directory binary scans, CVE/SCA matching, any GUI, and external-tool integrations (no Ghidra / jadx / ilspycmd support yet).
- **No npm publish.** Build from source and run `node dist/...` directly.

## Requirements

- **Node.js >= 22.19** (ESM, NodeNext resolution)
- **npm** (clean install from `package-lock.json`)
- Platform: macOS, Linux or Windows (all built-in adapters are pure Node.js; no external tools are required)
- **Runtime npm dependencies:** `@modelcontextprotocol/sdk` `^1.32.3` (MIT, MCP stdio server transport), `ajv` `^8.21.0` (MIT, JSON Schema draft 2020-12 argument validation) and `yaml` `^2.9.1` (ISC, local parse-only YAML parsing for Docker Compose and Kubernetes manifests). Third-party code keeps its original license notices and attribution: `yaml` is © Eemeli Aro and contributors and is distributed under the ISC license (see its `LICENSE` in the published package); the MCP SDK and Ajv are MIT-licensed. Ward does not relicense or strip these notices. No network tooling dependencies are added: website tools use Node built-in network APIs, frontend/Electron tools use Node built-in filesystem/archive parsing, and `yaml` is never used for network requests.

## Build, test and the local merge gate

```sh
npm ci            # clean install from package-lock.json
npm run build     # compile src/ to dist/ with tsc
npm test          # build (pretest) + run the vitest suite in test/
npm run check     # typecheck + lint + format:check + test
```

**The merge gate is local:** before finishing any change run `npm run build && npm run check` and report the exact commands and results. GitHub Actions CI (`.github/workflows/ci.yml`) runs **only** on a published release or manual `workflow_dispatch` — it is not triggered by push or pull requests. Ward does not publish to npm.

## Segmented file reads

`npm run bench:segments` compares hashing on every range with reusing the whole-file SHA-256 in a single process. The [benchmark report](docs/segmented-scan.md) explains the workload, measurements and limits.

For `generic_strings_extract` and `generic_secret_scan`, use the same MCP server or library runner for successive ranges. A new scan at offset zero always hashes the entire file. For positive offsets Ward can reuse the last matching file digest after checking file metadata. Each CLI invocation starts a new process and hashes independently. Use a stable local file and restart at zero if the digest changes.

## CLI quickstart

After `npm run build`:

```sh
node dist/cli/main.js --help
node dist/cli/main.js --version          # 0.1.0
node dist/cli/main.js targets
node dist/cli/main.js tools generic-file
node dist/cli/main.js tools frontend
node dist/cli/main.js tools electron
node dist/cli/main.js tools server-config
node dist/cli/main.js tools go-binary
```

`targets` lists target kinds (`KIND`, `ADAPTER`, `TOOLS`, `EXTERNAL TOOLS`, `DESCRIPTION`) including `generic-file`, `website`, `web-frontend`, `javascript-bundle`, `electron-app`, `asar-archive`, `server-config` and `go-binary`. `tools [selector]` lists tools; the optional selector is a target kind id (e.g. `generic-file`, `web-frontend`, `javascript-bundle`, `electron-app`, `asar-archive`, `server-config`, `go-binary`) or an adapter id (e.g. `generic-strings`, `website`, `frontend`, `electron`, `server-config`, `go-binary`), and the human output shows each tool's name, description, `Returns`, `Arguments` (from its JSON Schema, including defaults and ranges) and `Limitations`. Registered tools: `generic_secret_scan`, `generic_strings_extract`, `website_audit`, `website_tls_audit`, `frontend_audit`, `frontend_secret_scan`, `electron_audit`, `server_config_audit`, `go_binary_audit` (9 tools across 8 target kinds).

Run a tool against a local file:

```sh
node dist/cli/main.js run generic_strings_extract --target ./path/to/file --args '{"minLength":6,"maxResults":50}' --json
```

Filter with a JavaScript regular expression:

```sh
node dist/cli/main.js run generic_strings_extract --target ./file --args '{"pattern":"flag\\{[^}]+\\}"}'
```

Since Phase 6A F1, `generic_strings_extract` masks secret-like strings before output (`data.redacted: true`, `data.secretPatternIds`, masked `value`/`title`/`snippet`/`source`; raw `offset`/`length`; non-secret strings unchanged) and has no switch to return raw secrets. Use `generic_secret_scan` for classified credential checks, masked values and optional `generic-secrets` rule conclusions.

Scan any local file (text or binary) for masked secrets with byte-offset/line evidence:

```sh
node dist/cli/main.js run generic_secret_scan --target ./config.json --json
node dist/cli/main.js run generic_secret_scan --target ./firmware.bin --args '{"maxBytes":1048576,"maxResults":200}' --json
node dist/cli/main.js run generic_secret_scan --target ./large.log --args '{"offset":1048576,"limit":1048576}' --json
```

Phase 3 local audits (pass `--kind` explicitly for these target kinds; all paths below are placeholders for your authorized local target):

```sh
# Full Web frontend audit of a directory (source tree or build output)
node dist/cli/main.js run frontend_audit --target ./my-web-app --kind web-frontend --json
# Full audit of a single JS/CSS bundle, limited to the frontend rule pack
node dist/cli/main.js run frontend_audit --target ./dist/app.js --kind javascript-bundle --args '{"rules":"frontend"}' --json
# Hardcoded secret scan only (same caps/rules args as frontend_audit)
node dist/cli/main.js run frontend_secret_scan --target ./my-web-app --kind web-frontend --json
# Electron audit of unpacked app sources
node dist/cli/main.js run electron_audit --target ./my-electron-app --kind electron-app --json
# Electron audit of a packaged ASAR archive (bounded in-memory parse; never extracted to disk)
node dist/cli/main.js run electron_audit --target ./app.asar --kind asar-archive --args '{"maxAsarEntries":2000}' --json
```

Phase 4 local server-config audit (pass `--kind server-config` explicitly; paths are placeholders for your authorized local configuration):

```sh
# Single configuration file (nginx, sshd_config, systemd unit, Dockerfile, compose, Kubernetes YAML/JSON, PEM TLS cert/key)
node dist/cli/main.js run server_config_audit --target ./nginx.conf --kind server-config --json
# Directory of configuration files (recursive walk with guardrails and caps)
node dist/cli/main.js run server_config_audit --target ./configs --kind server-config --json
# Observations only (no rule conclusions)
node dist/cli/main.js run server_config_audit --target ./configs --kind server-config --args '{"rules":"none"}' --json
# Only the server-config rule pack, or a single rule id
node dist/cli/main.js run server_config_audit --target ./sshd_config --kind server-config --args '{"rules":"server-config"}' --json
node dist/cli/main.js run server_config_audit --target ./Dockerfile --kind server-config --args '{"rules":"server-config.dockerfile.non-root-user"}' --json
# Tighten directory caps and select several rules
node dist/cli/main.js run server_config_audit --target ./configs --kind server-config --args '{"maxFiles":500,"maxFileSizeBytes":1048576,"maxTotalBytes":8388608,"rules":["server-config","server-config.nginx.weak-ssl-protocols"]}' --json
```

Phase 7 Go binary audit (single regular file; pass `--kind go-binary` explicitly; paths are placeholders for your authorized binary):

```sh
# Standard audit: observations + optional go-binary rule conclusions (default all built-in packs)
node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --json
# Observations only, or only the go-binary pack / one rule
node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --args '{"rules":"none"}' --json
node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --args '{"rules":"go-binary"}' --json
# Cap module/replace observations (1..5000, default 1000)
node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --args '{"maxModules":500}' --json
```

Shared `rules` selection for rule-scan tools: omit or `"default"` runs the built-in rule packs (currently 6 packs, 147 rules: `website` 43, `frontend` 17, `electron` 25, `server-config` 53, `generic-secrets` 4, `go-binary` 5); `"none"` returns observations only (`rulePacks: []`, `rulesEvaluated: 0`, `rulesMatched: 0`); a pack id (e.g. `"frontend"`, `"electron"`, `"website"`, `"server-config"`, `"generic-secrets"`, `"go-binary"`), a rule id (e.g. `"server-config.nginx.weak-ssl-protocols"`, `"generic-secrets.private-key"`, `"go-binary.replace.local-path"`) or an array of pack/rule ids selects specific rules. Unknown selections fail with `INVALID_ARGUMENT` and a hint listing available pack/rule ids (`details.availablePacks` / `details.availableRules`). Each local tool supplies only its own fact kinds, so rules from other packs evaluate but cannot match (`frontend_audit`/`frontend_secret_scan` supply `frontend.*`, `electron_audit` supplies `electron.*`, `server_config_audit` supplies `server-config.*`, `generic_secret_scan` supplies `generic.secret`, `go_binary_audit` supplies `go-binary.*`). `frontend_audit` / `frontend_secret_scan` defaults cap `maxFiles` (1000, 1..5000), `maxFileSizeBytes` (2097152, 1024..16777216) and `maxTotalBytes` (16777216, 1024..67108864); `server_config_audit` uses the same three caps and ranges (for a single-file target the effective read cap is `min(maxFileSizeBytes, maxTotalBytes)`); `electron_audit` adds `maxAsarEntries` (2000, 1..10000) and `maxAsarEntryBytes` (2097152, 1024..16777216); for `asar-archive`, `maxFiles` bounds scanned entries and `maxTotalBytes` bounds cumulative entry bytes (`maxFileSizeBytes` applies to directory targets only) and caps stop scanning before exceeding the limit; `go_binary_audit` adds `maxModules` (1000, 1..5000).

### Human output vs `--json`

- **Human output** (default): a readable rendering of the same `ToolRunResult` — tool and target (path/size/sha256 for file targets, or `path (kind: ...)` for directory/URL targets), timestamp and duration, summary, each finding (id, findingType, kind, title, evidence, confidence, cwe, tags, verification, references, severity, rule, remediation, data) and the limitations list.
- **`--json`**: on success, prints a **canonical single-line `ToolRunResult` JSON** on stdout (sorted keys, no whitespace; identical to the MCP `structuredContent` and `serializeResult()` output).
- **Errors** always go to **stderr** and stdout stays empty; the exit code is the error's `exitCode`. With `--json`, stderr carries the canonical `ErrorPayload`:

```json
{
  "error": {
    "code": "TARGET_NOT_FOUND",
    "hint": "Check the path and try again.",
    "message": "Target \"./missing.bin\" does not exist"
  }
}
```

(Pretty-printed for readability with details omitted; the CLI emits the payload as canonical single-line JSON on stderr.)

### `ward run` invocation

```text
ward run <tool> --target <target> [--kind <kind>] [--args '<json-object>'] [--json]
```

- `--target` is required; pass a file path, directory path or URL depending on the target kind (file kinds accept regular files; directory kinds are chosen with `--kind`; URL kinds accept `http(s)://` URLs).
- Specify `--kind` for frontend (`web-frontend` or `javascript-bundle`), Electron (`electron-app` or `asar-archive`) and server configuration (`server-config`). The `generic-file` and `website` kinds support automatic detection. For `server-config`, `source: "path"` accepts either a regular file or a directory. Only regular files include `sizeBytes` and `sha256` in `meta.target`.
- `--args` is a JSON object of tool arguments, validated against the tool's `inputSchema` (defaults applied).
- `ward <command> --help` prints command help.

### Exit codes

| Code                    | Exit | Meaning                                                                   |
| ----------------------- | ---- | ------------------------------------------------------------------------- |
| `INVALID_ARGUMENT`      | 2    | Bad CLI arguments, bad `--args`, unknown selector, invalid tool arguments |
| `TARGET_NOT_FOUND`      | 3    | Target path does not exist                                                |
| `TARGET_NOT_A_FILE`     | 3    | Target exists but is not a regular file                                   |
| `TARGET_UNSUPPORTED`    | 3    | No adapter can handle the target, or unknown `--kind`                     |
| `TARGET_REJECTED`       | 3    | Adapter rejected the target (e.g. not readable, adapter-specific check)   |
| `TOOL_NOT_FOUND`        | 4    | Unknown tool, or tool not available for the resolved target kind          |
| `MISSING_EXTERNAL_TOOL` | 5    | A required external executable is not on `PATH` (see the `hint`)          |
| `TOOL_EXECUTION_FAILED` | 1    | The adapter's tool failed unexpectedly                                    |
| `RESULT_INVALID`        | 1    | The produced result violated the evidence contract                        |
| `INTERNAL_ERROR`        | 1    | Unexpected internal failure                                               |

## MCP server

Start the stdio MCP server (stdout is reserved for the MCP protocol):

```sh
node dist/mcp/server.js
```

Example client configuration (generic `mcpServers` JSON — Claude Desktop, Claude Code and Cursor accept this shape):

```json
{
  "mcpServers": {
    "ward": {
      "command": "node",
      "args": ["/abs/path/to/Ward/dist/mcp/server.js"]
    }
  }
}
```

Notes for common clients:

- **Claude Code:** `claude mcp add ward -- node /abs/path/to/Ward/dist/mcp/server.js`
- **Claude Desktop:** add the `mcpServers` entry above to `claude_desktop_config.json`.
- **Cursor:** add the same entry to `.cursor/mcp.json` (project) or the global MCP config.

Always point `args` at the **absolute** path of `dist/mcp/server.js` (run `npm run build` first).

### MCP tools are dynamic

`tools/list` is generated from the registry at startup: **one MCP tool per registered tool**, using the tool's own name (currently all 9 tools: `generic_secret_scan`, `generic_strings_extract`, `website_audit`, `website_tls_audit`, `frontend_audit`, `frontend_secret_scan`, `electron_audit`, `server_config_audit`). Each MCP tool:

- **description** = the tool's `description`, followed by `Returns: ...`, `Limitations: ...` and an explanation of the injected `target` / `kind` arguments;
- **inputSchema** = the tool's argument schema plus two injected properties:
  - `target` (string, **required**): path (file or directory) or URL of the target to analyze depending on the kind;
  - `kind` (string) lists the allowed values in `enum`. It is **required** for `frontend_audit` and `frontend_secret_scan` (`web-frontend` or `javascript-bundle`), `electron_audit` (`electron-app` or `asar-archive`), `server_config_audit` (`server-config`) and `go_binary_audit` (`go-binary`). It is optional for generic file and website tools. Website tools still require `scope`.
  - the tool's `additionalProperties` setting is preserved (for local/website tools it is `false`, so unknown arguments are rejected);
- **annotations**: `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`; `openWorldHint` is `true` only for the network-using website tools (`website_audit`, `website_tls_audit`) and `false` for local-only tools (`generic_secret_scan`, `generic_strings_extract`, `frontend_audit`, `frontend_secret_scan`, `electron_audit`, `server_config_audit`, `go_binary_audit`).

`tools/call` accepts `target`, the tool’s arguments and `kind` as specified in `inputSchema.required`. A missing or invalid required `kind` returns `INVALID_ARGUMENT` with `details.allowedKinds` before Ward reads the target. An example with automatic detection follows.

```json
{
  "name": "generic_strings_extract",
  "arguments": {
    "target": "/abs/path/to/sample.bin",
    "minLength": 6,
    "pattern": "flag\\{[^}]+\\}"
  }
}
```

A successful `tools/call` returns a `CallToolResult` whose `content[0].text` is the canonical `ToolRunResult` JSON and whose `structuredContent` is the same result object. Expected failures (bad arguments, missing file, unknown tool, missing external tool, invalid ASAR archive, binary bundle, binary or unsupported server-config single file, unknown `rules` selection) return `{ "isError": true, "content": [{ "type": "text", "text": <canonical ErrorPayload JSON> }] }` — the server does not crash.

Phase 3/4/7 local examples (explicit `kind` required):

```json
{
  "name": "frontend_audit",
  "arguments": {
    "target": "/abs/path/my-web-app",
    "kind": "web-frontend",
    "rules": "frontend"
  }
}
```

```json
{
  "name": "server_config_audit",
  "arguments": {
    "target": "/abs/path/nginx.conf",
    "kind": "server-config",
    "rules": "server-config"
  }
}
```

```json
{
  "name": "go_binary_audit",
  "arguments": {
    "target": "/abs/path/myservice",
    "kind": "go-binary",
    "rules": "go-binary"
  }
}
```

## Agent skill layer

`skills/ward/` is the portable methodology artifact for coding agents:

```text
skills/ward/
  SKILL.md                       # when to use Ward, 7-step workflow, citation rules, compliance
  references/evidence-contract.md  # field quick reference, observation vs conclusion, local evidence conventions, rule indexes, confidence guide
  references/workflows.md        # scenario playbooks (CTF triage, firmware audit, error recovery, §E website, §F Web frontend, §G Electron, §H server-config baseline, §I generic secret scan, §J go-binary audit, planned/deferred adapters)
```

**`SKILL.md` is the portable artifact** — copy or symlink `skills/ward/` into your agent's skills directory, or reference it from your agent rules. Directory conventions vary by agent and agent version; the examples below are common conventions, not guarantees:

- **Claude Code:** personal skills `~/.claude/skills/ward/SKILL.md`, or project skills `.claude/skills/ward/SKILL.md` (copy the whole `skills/ward/` directory so the `references/` resolve).
- **Codex-compatible agents:** point `AGENTS.md` at `skills/ward/SKILL.md`, or copy `skills/ward/` to the agent's skills directory (for example `~/.codex/skills/ward/`).
- **Cursor:** add a project rule such as `.cursor/rules/ward.mdc` that points to `skills/ward/SKILL.md`, or reference `skills/ward/SKILL.md` from `.cursor/rules` / `AGENTS.md`.

Three lines to paste into an `AGENTS.md` or `CLAUDE.md`:

```markdown
For authorized security analysis of local files, read `skills/ward/SKILL.md` first and follow its workflow.
Use the Ward MCP tools (`tools/list`, e.g. `generic_strings_extract`) or `node dist/cli/main.js`.
Every conclusion must cite Ward observation finding ids and evidence; never use Ward for DRM, license, anti-cheat or unauthorized access.
```

## Evidence contract in brief

Every Ward tool returns a `ToolRunResult`:

```text
{ schemaVersion: 1, meta, findings[], limitations[], summary?, data? }
```

- **Observations vs conclusions:** collection tools emit `findingType: "observation"` — a verifiable fact (e.g. an ASCII string at byte offset 0x120, an HTTP response's status and headers, or a hardcoded secret pattern at file/line with a masked value, backed by `evidence` of kind `file`/`string`/`address`/`json`/`location`/`http`/`tls`). Optional rule-scan tools (`website_audit`, `website_tls_audit`, `frontend_audit`, `frontend_secret_scan`, `electron_audit`, `server_config_audit`, `generic_secret_scan`, `go_binary_audit`) may emit rule-backed `findingType: "conclusion"` findings via the pure rule layer (`src/rules/`), carrying `rule: { id, pack, version }`, `confidence`, non-empty `references` to same-result observations, `evidence`, `cwe`, `severity`, `remediation` and `verification`. Analyst/agent conclusions omit `rule` and must carry `confidence` (0..1), non-empty `references` and at least one `evidence` entry. Phase 3/4/5 local tools reuse the existing evidence kinds and never emit raw secrets: only masked values (`first 4 + … + last 2` for raw secrets of length >= 10, otherwise `<redacted>`) appear in findings, evidence, `data` or limitations; URL userinfo is stripped, sensitive query-parameter values become `<redacted>`, secret-like file/source labels and `meta.target.path` are redacted by the runner, and `.env` env-file observations carry key names only while `.env` text is also scanned like other files with matched secrets reported masked. Frontend and Electron secret scanning uses curated patterns plus the shared extended sensitive-key assignments (for example `VITE_SECRET_TOKEN=...`, `API_TOKEN=...`) with matched values masked and raw fixture secrets never serialized. `generic_strings_extract` (Phase 6A F1) is secret-aware masked by default (conservative redaction mode, including escaped-key/nested JSON assignments and a bounded 64 KiB PEM lookback for positive offsets): masked strings carry `data.redacted: true` and `data.secretPatternIds`, `data.value`/`title`/`evidence.snippet`/`evidence.source` are masked, raw `offset`/`length` are preserved, strings without sensitive matches under the redaction policy are unchanged, and no CLI/MCP argument or environment variable returns raw secrets; see [docs/evidence-contract.md](docs/evidence-contract.md) §18. `generic_secret_scan` (Phase 5 items #26 and #27) emits `secret.match` observations `generic_secret_scan:<n>` with masked `maskedValue`, absolute byte `offset`/`length`, text 1-based `line`/`column`, `binary`, redacted bounded snippet <= 200 characters, `location`/`string` evidence and `verification: unverified`, followed by optional rule-backed conclusions from the `generic-secrets` pack (4 rules, `generic.secret` facts; ids `generic_secret_scan:rule:<rule-id>[:<n>]`) selected by the `rules` argument (omit/`"default"` runs built-in packs, `"none"` observations only; generic-assignment conclusions skip short values masked as `<redacted>`, and long benign identifier-like or same-key values such as `auth: "authentication"` are skipped by the shared noise filter); `output.data = { scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary, rulePacks, rulesEvaluated, rulesMatched }`; it scans in bounded 64 KiB chunks with 64 KiB overlap and marks `truncated: true` + limitations for `maxBytes`/`limit` range caps, `maxResults` caps and merged unterminated PEM headers. Full conventions are in [docs/evidence-contract.md](docs/evidence-contract.md) §16 and §17. `server_config_audit` (Phase 4) emits deterministic observations `server_config_audit:obs:<format>-<n>` (`nginx`, `sshd`, `systemd`, `dockerfile`, `compose`, `kubernetes`, `tls`) with `location` evidence (relative path or basename, 1-based line/column, secret-redacted snippet <= 200 characters), plaintext-secret facts carrying only `keyName` + `maskedValue` (trailing shell punctuation `;`, `&`, `|`, `,` in unquoted systemd `ExecStart*` / Dockerfile `RUN`/`CMD`/`ENTRYPOINT` assignments is trimmed before masking; systemd `Environment=` trims `;`, `&`, `|` but preserves commas; other formats/directives keep trailing punctuation), Kubernetes `Secret` `stringData` facts listing sorted key names only, and TLS evidence containing only a header line or redacted placeholder — never certificate or private-key body material. Observations are capped at 2000 per run; directory targets use the shared walker (`isCandidateFile` predicate, skip dirs, symlink no-follow, binary/oversize skips, `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` caps) and single-file targets use `readTextFileCapped()` (partial read sets `truncated: true`; binary/unsupported formats raise `TARGET_REJECTED` with an actionable hint). Docker Compose and Kubernetes YAML are parsed locally with the `yaml` package (safe defaults, no custom tags or code execution, bounded alias expansion; JSON manifests additionally validated with strict `JSON.parse` before YAML-AST positioning; parse errors become `data.parseErrors` + a run limitation). Compose `env_file` (string/list/object path form, basic dotenv syntax; object `required: false` missing files skipped silently) and `extends` (same-file/root-relative file, limited merge semantics where additive scalar/object/sequence forms such as `env_file` merge base then child) resolve only inside the target root with realpath confinement, pre-open realpath re-check + `O_NOFOLLOW` + fstat `dev`/`ino` confirmation (residual TOCTOU limitation documented; Node.js has no `openat`/dirfd-relative open), cycle detection and referenced-file/byte/depth caps (`MAX_COMPOSE_REFERENCED_FILES=32`, `MAX_COMPOSE_REFERENCED_FILE_BYTES=262144`, `MAX_COMPOSE_REFERENCED_TOTAL_BYTES=1048576`, `MAX_COMPOSE_EXTENDS_DEPTH=8`; caps set `data.truncated: true`), skipping absolute/`../`/symlink-outside-root/missing/unreadable/binary/oversize/malformed references with limitations and emitting only keyName/maskedValue for env_file secrets; multi-line YAML scalar secrets in Compose/Kubernetes snippets mask the whole value placeholder and never fall back to raw line text. Kubernetes `kind: List` expands recursively (depth <= 4, <= 1000 items per file, caps set `truncated: true`, skipped malformed items reported as limitations) and `.json` manifests are strictly parsed. Static parsing limits (nginx includes/context inheritance, sshd Match/Include, systemd drop-ins, compose includes/interpolation and rejected external references, Kubernetes admission/defaulting/controllers and JSON YAML-only features, TLS chains/revocation/network checks, run-timestamp expiry, 1-certificate/1-key mismatch, standalone key strength and encrypted keys) are always reported in limitations. Full conventions are in [docs/evidence-contract.md](docs/evidence-contract.md) §15 and §16. `go_binary_audit` (Phase 7) emits deterministic observations `go_binary_audit:obs:buildinfo`, `go_binary_audit:obs:setting-<n>` and `go_binary_audit:obs:module-<n>` (additional fat Mach-O slices use `slice-<index>-` prefixes) with `file` evidence absolute `offset`/`length`, `extra { container, slice?, section, sectionSource, sectionStart, sectionOffset, record }`, secret-redacted bounded `snippet`/`note` <= 200 and data fields (`go-binary.buildinfo` summary, `go-binary.build-setting` `{ key, value }`, `go-binary.module` `{ role, path, version, sum, replaced, replacesPath, replacesVersion, localPath, truncated }`), plus optional `go-binary` rule conclusions `go_binary_audit:rule:<rule-id>[:<n>]` (`go-binary.toolchain.old`, `go-binary.build.missing-trimpath`, `go-binary.vcs.modified`, `go-binary.vcs.missing`, `go-binary.replace.local-path`); full conventions are in [docs/evidence-contract.md](docs/evidence-contract.md) §19.
- Every finding must have at least one `evidence` entry, a non-empty `limitations` list and `meta` (target, tool, adapter, timestamp); finding ids are unique within a result, `meta.target.adapter` equals `meta.adapter`, and every finding `meta` equals the result `meta` (target/tool/adapter/timestamp); unknown properties are rejected.
- The normative prose is [docs/evidence-contract.md](docs/evidence-contract.md); the structural contract is [schema/ward-result.schema.json](schema/ward-result.schema.json) (JSON Schema 2020-12).

Validate a result against the schema with Ajv 2020-12:

```js
import Ajv2020 from 'ajv/dist/2020.js';
import { readFileSync } from 'node:fs';

const schema = JSON.parse(readFileSync('schema/ward-result.schema.json', 'utf8'));
const validate = new Ajv2020().compile(schema);
const ok = validate(JSON.parse(resultText));
if (!ok) console.error(validate.errors);
```

The built library also validates timestamps, unique finding ids and metadata consistency. It checks every rule reference against observations in the same result, regardless of order. Analyst conclusions can cite observations from other results.

```js
import { deserializeResult } from './dist/index.js';

const result = deserializeResult(resultText); // throws WardError RESULT_INVALID with issue details
```

## Repository layout

```text
src/
  core/            contracts + runtime: types, errors, evidence (canonical JSON + validation),
                   registry, args (Ajv validation), runner, catalog, version
  adapters/        built-in target adapters (generic-strings, website, frontend, electron, server-config,
                   go-binary; generic-strings/secret-scan.ts = bounded generic_secret_scan;
                   go-binary/ = pure offline ELF/Mach-O/PE Go buildinfo parser + adapter)
    shared/        internal local-adapter helpers: directory walker (directory.ts, optional
                   isCandidateFile predicate), secret detection/masking (secrets.ts), text
                   helpers (text.ts), arg readers (args.ts)
    server-config/ local offline server-config analyzers: index (descriptor/args/execute),
                   common (classification/redaction/secret heuristics), collect (observation
                   ids/cap/counts), types, format entry/modules (nginx, sshd, systemd,
                   dockerfile, compose, kubernetes, tls), references (root-confined loader),
                   env-file (dotenv parser), and focused subdirectories:
                   compose/ (yaml, model, session, checks, environment, evidence),
                   kubernetes/ (resources, workloads, checks, evidence) and
                   yaml/ (bounded YAML AST traversal and masked scalar snippets)
  rules/           pure rule layer: types, fact payloads (facts.ts: 32 fact kinds across website +
                   frontend + electron + server-config + generic-secrets + go-binary), evaluateRules
                   engine, builtin packs (packs/: website, frontend, electron, server-config/ with
                   nginx, sshd, systemd, dockerfile, compose, kubernetes, tls modules + shared
                   guards, generic-secrets.ts, go-binary.ts)
  cli/             CLI entry (src/cli/main.ts -> dist/cli/main.js, bin "ward")
  mcp/             MCP stdio server (src/mcp/server.ts -> dist/mcp/server.js)
  index.ts         public library surface (core + adapters + rules)
schema/            public JSON Schema files (ward-result.schema.json = ToolRunResult contract)
skills/ward/       agent skill: SKILL.md + references/ (evidence contract quick ref, workflows)
docs/              design (three layers, roadmap), evidence contract (normative), phase2 analysis,
                   segmented-scan (segmented-read hashing measurements and limits)
bench/             segmented-scan.mjs manual benchmark for segmented-read digest reuse (not run
                   by the test suite; needs ~324 MiB of temporary space)
test/              vitest specs (website/network tests use local 127.0.0.1 fixture servers; local
                   frontend/Electron/server-config/generic_secret_scan/go-binary fixtures are
                   generated at test runtime in temp directories)
.github/           CI workflow (release published / manual dispatch only)
```

**Library exports:** the package root (`src/index.ts` → `dist/index.js`) re-exports core APIs (`runTool`, `listTargets`, `listTools`, `serializeResult`, `deserializeResult`, `validateToolRunResult`, ...), adapters (`genericStringsAdapter`, `websiteAdapter`, `frontendAdapter`, `electronAdapter`, `serverConfigAdapter`, `goBinaryAdapter`, `builtinAdapters`, `createBuiltinRegistry`, `getDefaultRegistry`) and rules (`evaluateRules`, `builtinRulePacks`, `getBuiltinRulePacks`, `FACT_KINDS` and the fact payload types).

## Development docs

- [AGENTS.md](AGENTS.md) — working agreement, merge gate and non-negotiable rules
- [docs/design.md](docs/design.md) — three-layer technical design, interfaces, adapter roadmap
- [docs/evidence-contract.md](docs/evidence-contract.md) — normative result contract
- [docs/phase2-analysis.md](docs/phase2-analysis.md) — Phase 2 analysis, rule-scan design and owner-approved Option A scope
- [docs/segmented-scan.md](docs/segmented-scan.md) — segmented-read whole-file digest reuse: behavior, measurements and limits
- [schema/ward-result.schema.json](schema/ward-result.schema.json) — public JSON Schema (2020-12)
- [skills/ward/SKILL.md](skills/ward/SKILL.md) — agent methodology

## License

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

Ward is **source-available** under the [MIT + No Capture License (MITNC-1.1)](LICENSE) © 2026 zhengwn — **not OSI open source** (GitHub shows "Other"). The canonical text is [the-shop/mitnc v1.1](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE); the repository `LICENSE` is identical except for the copyright holder line.
