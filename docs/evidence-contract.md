# Ward Evidence Contract

**Status:** normative for Ward 0.1.0. **Contract version:** `schemaVersion: 1` (unreleased contract; Phase 2 adds optional `severity`, `remediation` and `rule` finding fields plus `http`/`tls` evidence kinds additively, so all Phase 1 results remain valid). **Structural contract:** [schema/ward-result.schema.json](../schema/ward-result.schema.json) (JSON Schema 2020-12). **Implementation:** `src/core/types.ts`, `src/core/evidence.ts`.

This document is the normative prose for the `ToolRunResult` model shared by the CLI (`--json`), the MCP server (`content[0].text` / `structuredContent`) and the library. The keywords **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT** and **MAY** are to be interpreted as requirements on producers (Ward tools, the runner, analysts/agents packaging conclusions) and consumers (validators, third-party tools).

Tool argument schemas (`ToolDescriptor.inputSchema`) are a separate contract: JSON Schema draft 2020-12 validated with Ajv 2020-12 (omit `$schema` or set the 2020-12 meta-schema; other dialects such as draft-07 are rejected at registration). The result contract in this document is also JSON Schema 2020-12 (structural) plus validator-enforced semantic rules.

## 1. Top-level `ToolRunResult`

```text
ToolRunResult {
  schemaVersion: 1            // required
  meta: ResultMeta            // required
  findings: Finding[]         // required (may be empty)
  limitations: string[]       // required, non-empty
  summary?: string            // optional
  data?: JsonObject           // optional, JSON object
}
```

| Field           | Required | Type               | Rules                                                                                                        |
| --------------- | -------- | ------------------ | ------------------------------------------------------------------------------------------------------------ |
| `schemaVersion` | yes      | integer            | MUST be exactly `1`. Future breaking changes bump this value.                                                |
| `meta`          | yes      | `ResultMeta`       | See §2.                                                                                                      |
| `findings`      | yes      | array of `Finding` | MAY be empty (e.g. a scan with zero matches); every item MUST satisfy §4.                                    |
| `limitations`   | yes      | array of strings   | MUST contain at least one non-empty string; run-level limitations (including the tool's static limitations). |
| `summary`       | no       | string             | Human-readable run summary.                                                                                  |
| `data`          | no       | object             | Tool-specific aggregate payload (JSON object).                                                               |

Unknown properties at the top level are rejected.

## 2. `ResultMeta`, `TargetRef`, `FindingMeta`

```text
ResultMeta { target: TargetRef, tool, adapter, timestamp, wardVersion, durationMs }
FindingMeta { target: TargetRef, tool, adapter, timestamp }
TargetRef { path, kind, adapter, sizeBytes?, sha256? }
```

| Object / field     | Required               | Type        | Rules                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------ | ---------------------- | ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `meta.target`      | yes                    | `TargetRef` | See below.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `meta.tool`        | yes                    | string      | Tool name (non-empty, contains a non-whitespace character), e.g. `generic_strings_extract`.                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `meta.adapter`     | yes                    | string      | Adapter id (non-empty), e.g. `generic-strings`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `meta.timestamp`   | yes                    | string      | ISO-8601 UTC timestamp matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,3})?Z$` and parseable by `Date.parse`; e.g. `2026-12-31T01:25:00.000Z`.                                                                                                                                                                                                                                                                                                                                            |
| `meta.wardVersion` | yes (result meta only) | string      | Ward package version, e.g. `0.1.0`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `meta.durationMs`  | yes (result meta only) | number      | Non-negative finite wall-clock duration in milliseconds.                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `target.path`      | yes                    | string      | Target locator (non-empty): absolute resolved path for file/directory targets (including `path`-source targets, which may be a regular file or a directory), or the URL for URL targets. The runner redacts `meta.target.path` in result and finding meta with `redactSecretsInText()` (secret-like path components masked; URL userinfo stripped and sensitive query-parameter values replaced with `<redacted>`; normal paths/URLs unchanged) while adapters still receive the raw locator for disk/network access. |
| `target.kind`      | yes                    | string      | Target kind id handled by the adapter, e.g. `generic-file` (non-empty).                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `target.adapter`   | yes                    | string      | Owning adapter id (non-empty); MUST equal `meta.adapter` (validated semantic rule, §8).                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `target.sizeBytes` | no                     | integer     | Non-negative integer byte size (set for file targets; omitted for directory and URL targets).                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `target.sha256`    | no                     | string      | Lowercase hexadecimal SHA-256 of the whole target: `^[0-9a-f]{64}$` (set for file targets; omitted for directory and URL targets).                                                                                                                                                                                                                                                                                                                                                                                    |

`FindingMeta` is the same as `ResultMeta` without `wardVersion` and `durationMs`. Every finding's `meta` MUST equal the result `meta` for `target` (deep JSON equality), `tool`, `adapter` and `timestamp`, so it is identical across findings of one result; the runner stamps it from the result context. Both meta-consistency MUSTs are validated semantic rules (§8).

The SHA-256 always covers the entire file, including for a range read. On a positive offset, the generic file tools can reuse a whole-file digest from the same runner when the file version still matches. A zero offset forces a fresh digest. Callers combining results should verify that the file size and digest agree across ranges. Use an immutable copy when file metadata cannot reliably identify changes. See [segmented file reads](segmented-scan.md) for the checks and limitations.

## 3. `Finding`

```text
Finding {
  id, findingType, kind, title, summary?,
  data, evidence[], limitations[],
  confidence?, cwe?, tags?, verification?, references?,
  severity?, remediation?, rule?,
  meta: FindingMeta
}
```

| Field          | Required    | Type          | Rules                                                                                                                                                                                                                                                                                                               |
| -------------- | ----------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`           | yes         | string        | Non-empty, **unique within the result** (semantic rule; see §8). The runner generates `<tool>:<index+1>` when an adapter omits it.                                                                                                                                                                                  |
| `findingType`  | yes         | enum          | `"observation"` (verifiable fact produced by a tool) or `"conclusion"` (vulnerability or risk claim). Collection tools emit `"observation"` only; optional rule-scan tools may emit rule-backed `"conclusion"` findings carrying `rule`. Tool output defaults to `"observation"`.                                   |
| `kind`         | yes         | string        | Finding kind (non-empty), e.g. `string.match` (observations) or `credential.hardcoded` (conclusions).                                                                                                                                                                                                               |
| `title`        | yes         | string        | Short human-readable title (non-empty).                                                                                                                                                                                                                                                                             |
| `summary`      | no          | string        | Longer explanation.                                                                                                                                                                                                                                                                                                 |
| `data`         | yes         | any JSON      | Tool- or analyst-specific payload. MUST be present (may be `null`, scalar, array or object).                                                                                                                                                                                                                        |
| `evidence`     | yes         | `Evidence[]`  | MUST contain at least one `Evidence` entry (§6).                                                                                                                                                                                                                                                                    |
| `limitations`  | yes         | string[]      | MUST contain at least one non-empty string: what this finding did NOT inspect or verify.                                                                                                                                                                                                                            |
| `confidence`   | conditional | number        | Number between `0` and `1`. **Required** when `findingType` is `"conclusion"`. MAY be present on observations. When omitted on an observation, the claim is a deterministic raw observation (treat as 1).                                                                                                           |
| `cwe`          | no          | string[]      | Non-empty array of **unique** CWE identifiers matching `^CWE-[1-9][0-9]*$`, e.g. `["CWE-798"]`.                                                                                                                                                                                                                     |
| `tags`         | no          | string[]      | Non-empty array of non-empty strings (free-form triage labels, e.g. `["credential","api-key"]`).                                                                                                                                                                                                                    |
| `verification` | no          | object        | `{ status, method?, notes? }`; `status` ∈ `"unverified" \| "verified" \| "refuted"` (§4).                                                                                                                                                                                                                           |
| `references`   | conditional | string[]      | Non-empty array of non-empty strings: ids of the observation finding(s) this finding is derived from. **Required** when `findingType` is `"conclusion"`; optional for observations. Rule conclusions reference observation ids in the same result; agent conclusions may reference observations from other results. |
| `severity`     | no          | enum          | `"info" \| "low" \| "medium" \| "high" \| "critical"`. **Required** on rule-backed conclusions; optional on observations and agent conclusions.                                                                                                                                                                     |
| `remediation`  | conditional | `Remediation` | `{ summary, steps?, links? }` (§3.1). **Required** on rule-backed conclusions; optional elsewhere.                                                                                                                                                                                                                  |
| `rule`         | no          | `RuleRef`     | `{ id, pack, version }` — rule provenance (§3.2). Present **only** on rule-backed conclusions produced by rule-scan tools; agent/analyst conclusions MUST omit it.                                                                                                                                                  |
| `meta`         | yes         | `FindingMeta` | See §2.                                                                                                                                                                                                                                                                                                             |

### Observation vs conclusion semantics

- **Observation** (`findingType: "observation"`): a verifiable fact observed by a tool — e.g. "printable ASCII string at byte offset 0x120" or "GET response returned status 200 with these headers". Its truth is checkable directly from the cited evidence. Observations MUST NOT be phrased as vulnerability claims. **Raw collection tools emit observations only.**
- **Conclusion** (`findingType: "conclusion"`): a vulnerability or risk claim derived from one or more observations. It **MUST** carry `confidence` (0..1) and a non-empty `references` array pointing at the observation finding ids it relies on, and it MUST still carry at least one `evidence` entry (typically copied or summarized from the referenced observation). A conclusion without references or confidence is invalid.
- **Rule-backed conclusions:** optional rule-scan tools may emit `conclusion` findings produced by the rule layer (`src/rules/`). They carry `rule: { id, pack, version }` and MUST additionally carry `cwe` (non-empty), `severity`, `remediation` and `verification`. Their `references` MUST point at observation finding ids in the **same result**, and their `evidence` is copied from (or summarizes) those observations. Rule conclusions come from deterministic rule evaluation over normalized facts; the adapter still emits the backing observations in the same result.
- **Rule conclusion `data` contract:** conclusion `data` is a JSON object derived from the matched fact payload. The default built-in contract is an exact mirror: conclusion `data` deep-equals the matched fact payload (for single-fact observations this equals the backing observation `data`). Fields absent from the fact payload stay absent (no null placeholders), explicit `null` values are preserved, and rules copy only their documented payload fields so unknown or unparsed fact fields are never echoed. The only built-in projection exception is the `website` pack: its rules emit a compact, rule-specific projection of the matched fact payload containing copied match-relevant fields plus fixed match indicators (for example `header`, `attribute`, `indicator`, `directives`, `evaluatedAt`); each rule's projected field whitelist is fixed and pinned by tests (`test/rules-website.test.ts`) and never includes secret values or unparsed fact fields. `frontend.dependency` facts are a payload-mirror note rather than a projection: observation `data` is consolidated (`{ files, dependencyCount, dependencies: [...] }`) while the matched fact and its conclusion mirror one per-entry dependency payload `{ file, line, column, name, versionRange, scope }` from `observation.data.dependencies`.
- **Agent conclusions:** analyst/agent conclusions omit `rule`. They may optionally carry `severity` and `remediation`, and their `references` may point at observations from other results (as in the Phase 1 contract). Agents MUST NOT fabricate `rule` metadata.
- Observations and conclusions MUST NOT be mixed in one finding: a finding is either a fact or a claim. An observation is never inflated into a conclusion without stated confidence and references.

### 3.1 `Remediation`

```text
Remediation { summary, steps?, links? }
```

| Field     | Required | Type     | Rules                                                                                      |
| --------- | -------- | -------- | ------------------------------------------------------------------------------------------ |
| `summary` | yes      | string   | Non-empty (contains a non-whitespace character): what to change and why.                   |
| `steps`   | no       | string[] | When present, non-empty array of non-empty strings: concrete actions or config directives. |
| `links`   | no       | string[] | When present, non-empty array of non-empty strings (reference URLs, e.g. MDN/OWASP/RFC).   |

Unknown properties are rejected. `remediation` is required on rule-backed conclusions and optional on observations and agent conclusions.

### 3.2 `RuleRef`

```text
RuleRef { id, pack, version }
```

| Field     | Required | Type   | Rules                                               |
| --------- | -------- | ------ | --------------------------------------------------- |
| `id`      | yes      | string | Non-empty rule id, e.g. `web.headers.missing-hsts`. |
| `pack`    | yes      | string | Non-empty rule pack id, e.g. `website`.             |
| `version` | yes      | string | Non-empty rule pack version, e.g. `1.0.0`.          |

Unknown properties are rejected. When `rule` is present, `findingType` MUST be `"conclusion"` and `cwe`, `severity`, `remediation` and `verification` MUST be present (in addition to the `confidence` and `references` required for every conclusion). The semantic validator reports these as `rule conclusions require ...`; the JSON Schema mirrors them with a conditional `if/then` rule.

### Severity guide

`severity` is one of `info`, `low`, `medium`, `high`, `critical`. Rule packs set it per rule; agents reporting agent conclusions should choose severity from the impact described in the finding and keep it consistent with `confidence` and `verification`.

### `confidence` guide

`confidence` is a number in `[0, 1]`. Convention used by the Ward skill: verified/reproduced ≥ 0.9; strong static support 0.6–0.9; hypothesis < 0.6 and `verification.status: "unverified"`. For observations, omit `confidence` for deterministic raw facts.

## 4. `Verification`

```text
Verification { status: "unverified" | "verified" | "refuted", method?: string, notes?: string }
```

| Field    | Required | Type   | Rules                                                                                                    |
| -------- | -------- | ------ | -------------------------------------------------------------------------------------------------------- |
| `status` | yes      | enum   | One of `unverified`, `verified`, `refuted`.                                                              |
| `method` | no       | string | Reproducible steps or method used to confirm or refute the finding (e.g. "re-read bytes at offset 288"). |
| `notes`  | no       | string | Additional verification notes.                                                                           |

## 5. `Evidence`

```text
Evidence {
  kind, source,
  offset?, length?, address?, location?, snippet?, note?, extra?
}
```

| Field      | Required | Type    | Rules                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ---------- | -------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `kind`     | yes      | enum    | One of `file`, `string`, `address`, `json`, `location`, `http`, `tls` (§6).                                                                                                                                                                                                                                                                                                                                                    |
| `source`   | yes      | string  | Non-empty target path (or sub-source, e.g. "package.json inside the asar"), URL for `http` evidence, or `host:port` for `tls` evidence, that this evidence points at.                                                                                                                                                                                                                                                          |
| `offset`   | no       | integer | Inclusive byte offset in the target, `>= 0` (bytes, not characters). Not applicable to `http`/`tls` evidence (allowed by the shared shape).                                                                                                                                                                                                                                                                                    |
| `length`   | no       | integer | Byte length of the referenced bytes, `>= 0`. Not applicable to `http`/`tls` evidence (allowed by the shared shape).                                                                                                                                                                                                                                                                                                            |
| `address`  | no       | string  | Instruction or virtual address as hex: `^0x[0-9a-fA-F]+$`, e.g. `"0x401000"`.                                                                                                                                                                                                                                                                                                                                                  |
| `location` | no       | object  | `{ line, column }` — **both required**, 1-based integers `>= 1`; for text targets. Not applicable to `http`/`tls` evidence.                                                                                                                                                                                                                                                                                                    |
| `snippet`  | no       | string  | Secret-redacted excerpt backing the finding (bounded: `generic-strings` masks secrets first then bounds to <= 200 characters with `...` when truncated; other tools use bounded snippets after redaction/masking). For `http` evidence a bounded raw header/body excerpt (root status + selected headers, plus up to 200 chars of normalized body only when `directoryListing` is true); for `tls` evidence a bounded summary. |
| `note`     | no       | string  | Human-readable explanation of what this evidence shows.                                                                                                                                                                                                                                                                                                                                                                        |
| `extra`    | no       | object  | Extra tool-specific JSON-serializable details. For `http`/`tls` evidence, the structured details of the exchange/handshake.                                                                                                                                                                                                                                                                                                    |

Every finding MUST have at least one `Evidence`. Unknown properties inside `Evidence` or `location` are rejected. The base `Evidence` shape is unchanged for the Phase 1 kinds; `http` and `tls` reuse the same fields (`source` required; optional `snippet`, `note`, `extra`).

## 6. Evidence kinds

| Kind       | When to use                                                                     | Required fields beyond `kind` + `source` | Typical optional fields                                                                                                         |
| ---------- | ------------------------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `file`     | Whole-file or byte-range reference (hash, header, region of a binary/file)      | —                                        | `offset`, `length`, `snippet`, `note`                                                                                           |
| `string`   | A printable or decoded string located in the target (e.g. `generic-strings`)    | —                                        | `offset`, `length`, `snippet`, `note`                                                                                           |
| `address`  | A virtual or instruction address (binary-analysis adapters)                     | — (SHOULD set `address`)                 | `address`, `length`, `note`, `extra`                                                                                            |
| `json`     | A structured field in an extracted JSON/document object                         | —                                        | `location`, `snippet`, `note`, `extra`                                                                                          |
| `location` | A line/column position in a text target                                         | — (SHOULD set `location`)                | `location`, `snippet`, `note`                                                                                                   |
| `http`     | An HTTP request/response exchange (status, headers, redirect chain, body facts) | — (SHOULD set `snippet`/`extra`)         | `source` (URL), bounded `snippet`, `note`, `extra` (e.g. `{ method, status, finalUrl, redirectChain, blockedDowngrade, cors }`) |
| `tls`      | A TLS handshake, certificate or weak-protocol probe fact                        | — (SHOULD set `snippet`/`extra`)         | `source` (`host:port`), bounded `snippet`, `note`, `extra` (e.g. `{ protocol, cipher, certificate }`)                           |

`offset` and `length` are byte-based; `location.line` and `location.column` are 1-based; `address` is a `0x`-prefixed hex string. `source` identifies the target path or sub-source; for `http` evidence it is the request/final URL and for `tls` evidence it is `host:port`. For `http`/`tls`, keep `snippet` bounded and redact sensitive values (e.g. `Set-Cookie` values, `Authorization` headers); put structured facts in `extra`. URLs and Location values written to results have embedded userinfo removed (redirects whose Location carries credentials are blocked and never sent). HTTPS-to-HTTP redirect downgrades are blocked and never followed (no plaintext request is sent); the blocked hop is recorded as `blockedDowngrade` (`{ url, status, location, targetUrl } | null`) in the `http.response` root data and root evidence `extra`, with a run limitation and `data.truncated: true`. The fixed `website_audit` exposure probes use the final in-scope http(s) URL origin after root redirects, falling back to the original target origin with a run limitation when unusable. TLS certificate `subject`/`issuer` strings are truncated to 512 characters, each SAN entry to 255 characters and at most 64 SAN entries are retained (truncated values end with `...`). Website tools accept only hostname scope entries (exact or `*.domain` wildcards); IPv6 literals such as `[::1]` are rejected (`INVALID_ARGUMENT` for scope, `TARGET_REJECTED` for the target). `offset`, `length`, `address` and `location` are not applicable to `http`/`tls` evidence but remain allowed by the shared `Evidence` shape. The Phase 1 kinds are unchanged.

**Website collection facts (Phase 6B-1, additive) and value-level rules (Phase 6B-2):** Phase 6B-1 added optional website fact fields without adding fact kinds, evidence kinds, tools, target kinds or contract versions (`FACT_KINDS` stays 29, `schemaVersion` stays 1; the `website` pack was 25 rules at version 1.0.0 at that point). Phase 6B-2 upgrades the `website` rule pack to version 1.1.0 with 43 rules (18 new value-level rules; built-in totals become 5 packs / 142 rules / 29 `FACT_KINDS`, still 8 tools across 7 target kinds) while keeping every existing fact payload, evidence kind and schema field unchanged:

- `http.response` `headers` additionally collects `content-security-policy-report-only`, `cross-origin-opener-policy`, `cross-origin-embedder-policy` and `cross-origin-resource-policy` (lowercase keys, `null` when absent, values bounded to 512 characters). `blockedDowngrade` remains in the root observation data and root evidence `extra` as described above. `website_audit` still makes only the fixed root/redirect/probe requests (5 curated probe paths) with the same scope, redirect, rate-limit, request-cap and GET-only guardrails.
- `http.cookie` data (`HttpCookieFactData`) adds optional `domain`, `path`, `expires` and `maxAge` metadata (`null` when absent or invalid; values are still never recorded): `domain` is lowercased, has one leading dot stripped, is secret-redacted with `extendedAssignments: true` (so unquoted sensitive assignments such as `Domain=api_key=...` never appear raw) and is bounded to 253 characters; `path` is trimmed, secret-redacted with `extendedAssignments: true` (so `Path=/token=...` values are masked) and bounded to 200 characters; `expires` is an ISO-8601 UTC timestamp parsed from the `Expires` attribute (invalid dates become `null`); `maxAge` is a safe integer parsed from `Max-Age` (invalid or out-of-safe-range values become `null`, including `0`/negative values). Cookie snippets keep `<name>=<redacted>` and append bounded attribute metadata (`Secure`, `HttpOnly`, `SameSite`, `Domain`, `Path`, `Expires`, `Max-Age`) without the cookie value; evidence `extra.cookie` carries the same fields. Existing `name`/`secure`/`httpOnly`/`sameSite` semantics and deterministic `website_audit:obs:cookie-<n>` ids are unchanged.
- `tls.handshake` `certificate` (`TlsCertificateFactData`) adds optional `signatureAlgorithm` (bounded to 200 characters and secret-redacted), `publicKeyType`, `publicKeyBits`, `namedCurve` (EC only, bounded to 100 characters; `null` otherwise), `selfSigned` (leaf subject equals issuer) and `chainLength` (number of unique presented certificates inspected, 1..6). `website_tls_audit` constructs a Node `X509Certificate` from the peer certificate DER and walks the `getPeerCertificate(true)` `issuerCertificate` links with cycle/visited protection; deeper chains set a run limitation instead of expanding, and an X.509 metadata parse failure records an explicit run limitation with `null`/`false` metadata while preserving the legacy certificate fields (`subject`/`issuer`/`san`/`validFrom`/`validTo`/`fingerprintSha256`). Certificate or private-key body material is never emitted, and `website_tls_audit` still uses the fixed three connections (one handshake plus two legacy protocol probes) with unchanged `rejectUnauthorized` handling.

**Website value-level rules (Phase 6B-2):** the `website` rule pack (version `1.1.0`, 43 rules) evaluates the same five website fact kinds with pure guards that return `null` for malformed or legacy payloads. Value-level checks include HSTS `max-age` and `includeSubDomains` (weak when `max-age` is missing/invalid, `0`, `< 15552000` seconds / 180 days, or `includeSubDomains` is absent; `web.headers.missing-hsts` remains missing-only), structured CSP directive parsing (unsafe-inline/unsafe-eval tokens, wildcard `*` and `http:`/`data:` script sources, missing baseline directives `default-src`/`object-src`/`base-uri`/`frame-ancestors`, and `Content-Security-Policy-Report-Only` reported as non-enforcing), X-Frame-Options accepting only `DENY`/`SAMEORIGIN` plus a real `frame-ancestors` directive, weak Referrer-Policy values (`unsafe-url`/`no-referrer-when-downgrade`), missing/wildcard Permissions-Policy, low-severity permissive COOP/COEP/CORP values, CORS `Access-Control-Allow-Origin: null` and wildcard+credentials, cookie `__Host-` (`Secure` + `Path=/` + no `Domain`) and `__Secure-` (`Secure`) prefixes plus `SameSite=None` requiring `Secure`, the blocked HTTPS-to-HTTP downgrade record (`web.transport.https-downgrade`; `web.transport.https-redirect-missing` remains for final plain-HTTP responses), and TLS certificate checks for MD5/SHA-1 signatures, RSA < 2048 / EC < 256 public keys, expiring-within-30-days (using the injected result timestamp and excluding already-expired certificates), and a deduplicated self-signed rule that stays silent when `tls.certificate.untrusted` already reports `authorized === false`. Rule conclusion `data` remains a fixed per-rule projection pinned by `test/rules-website.test.ts`; no certificate/private-key body, raw cookie value or fetched body content is added.

Because these fields are optional on the fact payloads, older fact payloads that omit them remain valid; rules and guards must tolerate missing fields.

## 7. Limitations

- Every finding `limitations` MUST be a non-empty array of non-empty strings (a string must contain a non-whitespace character).
- Result `limitations` MUST be a non-empty array of non-empty strings. The runner prepends the tool's static `ToolDescriptor.limitations` (in order, deduplicated) and appends tool-run limitations (e.g. generic-strings truncation).
- When a finding draft omits `limitations` (or gives an empty array), the runner fills it with the tool's static limitations. The runner rejects findings that still lack evidence or data.

## 8. Hard validation rules

`validateToolRunResult(value)` enforces all of the following; `schema/ward-result.schema.json` mirrors every structural rule with `additionalProperties: false`. The validator also enforces the semantic rules JSON Schema cannot express: **unique finding ids**, **same-result observation references for rule conclusions**, **timestamp parseability** (`Date.parse` must not return `NaN`), **meta.target.adapter === meta.adapter**, **every finding meta equals the result meta** (target/tool/adapter/timestamp), and the **rule conclusion requirements** (a finding carrying `rule` must be a conclusion with `cwe`, `severity`, `remediation` and `verification`).

1. **Strict objects:** unknown properties are rejected at every level (result, meta, target, finding, evidence, location, verification, remediation, rule). This includes `additionalProperties: false` in the schema.
2. **Non-empty strings:** wherever a string is required to be non-empty (`id`, `kind`, `title`, `tool`, `adapter`, `path`, `target.kind`, `source`, `limitations[]`, `tags[]`, `references[]`, `remediation.summary`, `remediation.steps[]`, `remediation.links[]`, `rule.id`, `rule.pack`, `rule.version`, `wardVersion`) it must contain at least one non-whitespace character (`pattern: "\S"` in the schema; `trim().length > 0` in the validator). `summary`, `snippet`, `note`, `verification.method` and `verification.notes` are plain strings.
3. **`schemaVersion`** MUST be `1`.
4. **Timestamp:** `meta.timestamp` in `ResultMeta` and every `FindingMeta.timestamp` MUST match `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,3})?Z$` and be a valid date (`Date.parse` is not `NaN`). UTC `Z` only.
5. **`sha256`** MUST match `^[0-9a-f]{64}$`; **`address`** MUST match `^0x[0-9a-fA-F]+$`; **`cwe[]`** MUST match `^CWE-[1-9][0-9]*$` with no duplicates; `cwe` and `tags` MUST be non-empty when present.
6. **Numbers:** `confidence` ∈ [0, 1]; `offset`, `length`, `sizeBytes` non-negative integers; `location.line`, `location.column` integers ≥ 1; `durationMs` a finite number ≥ 0.
7. **Evidence & limitations:** every finding MUST have ≥ 1 evidence and ≥ 1 non-empty limitation; result limitations MUST be non-empty; every finding MUST include `data`.
8. **Conclusions:** when `findingType` is `"conclusion"`, both `confidence` and non-empty `references` MUST be present. `references` entries MUST be non-empty strings.
9. **Unique ids:** finding `id`s MUST be unique within `findings` (validator-only semantic rule; `RESULT_INVALID` otherwise).
10. **Meta consistency:** `meta.target.adapter` MUST equal `meta.adapter`; every `findings[i].meta` MUST equal the result `meta` for `target` (deep JSON equality via canonical JSON), `tool`, `adapter` and `timestamp` (validator-only semantic rule; `RESULT_INVALID` otherwise).
11. **Data shapes:** `finding.data` may be any JSON value; `result.data` and `evidence.extra` MUST be JSON objects.
12. **Severity, remediation and rule shapes:** `severity`, when present, MUST be one of `info`, `low`, `medium`, `high`, `critical`. `remediation`, when present, MUST have a non-empty, non-whitespace `summary`; `steps` and `links`, when present, MUST be non-empty arrays of non-empty strings. `rule`, when present, MUST have non-empty, non-whitespace `id`, `pack` and `version`. Unknown properties inside `remediation` or `rule` are rejected. Both schema and validator mirror these structural rules.
13. **Rule conclusions:** when `rule` is present, `findingType` MUST be `"conclusion"`, and `cwe` (non-empty), `severity`, `remediation` and `verification` MUST be present; the existing conclusion requirements (`confidence` and non-empty `references`) also apply. The JSON Schema mirrors this with an `if/then` conditional; `validateToolRunResult` reports semantic issues such as `rule conclusions require severity`. Each entry in a rule conclusion’s `references` MUST identify an observation in the same result. `evaluateRules` checks the backing observation and its evidence even when a rule supplies its own summary evidence. `validateToolRunResult` resolves all rule references after indexing the findings, so order is immaterial. Missing ids, self-references and references to other conclusions produce `RESULT_INVALID` with the affected `findings[i].references[j]` path. Analyst conclusions omit `rule` and may cite observations from other results.

Violations throw `WardError` with code `RESULT_INVALID`, a `hint` pointing at this document, and `details.issues` listing every violation.

## 9. Canonical serialization

- `canonicalJson(value)` produces deterministic JSON: **object keys sorted lexicographically at every depth**, **array order preserved**, no extra whitespace, `undefined` object properties skipped, JSON values only (non-JSON values throw `TypeError`).
- `serializeResult(result)` validates `result` with `validateToolRunResult` first (throwing `RESULT_INVALID` if invalid) and returns the canonical JSON string. The CLI `--json` output and MCP `content[0].text` use this exact string; MCP `structuredContent` is the same object.
- `deserializeResult(text)` parses JSON and validates it, throwing `WardError` `RESULT_INVALID` (with `details.issues`) on invalid JSON or contract violations. It returns the typed `ToolRunResult`.
- **Round-trip guarantee:** for every valid `ToolRunResult` composed of JSON values, `deserializeResult(serializeResult(r))` is structurally equal to `r`, and serialization is deterministic (equal results serialize to identical strings). Object key order in the input does not affect the canonical form.

## 10. Validating a result (third parties)

### JSON Schema 2020-12 with Ajv

```js
import Ajv2020 from 'ajv/dist/2020.js';
import { readFileSync } from 'node:fs';

const schema = JSON.parse(readFileSync('schema/ward-result.schema.json', 'utf8'));
const validate = new Ajv2020().compile(schema);
const result = JSON.parse(resultText);

if (!validate(result)) {
  console.error(validate.errors); // [{ instancePath, message, ... }]
  process.exit(1);
}
```

### Built library

```js
import { deserializeResult, validateToolRunResult, serializeResult } from './dist/index.js';

// From text (CLI --json or MCP content[0].text):
const first = deserializeResult(resultText);

// From an already-parsed object:
const second = validateToolRunResult(JSON.parse(resultText));

// Canonical single-line JSON:
const line = serializeResult(second);
```

`deserializeResult` / `validateToolRunResult` additionally enforce the semantic rules the JSON Schema cannot express — **finding ids must be unique within a result**, `meta.target.adapter` must equal `meta.adapter`, every finding `meta` must equal the result `meta` (`target`, `tool`, `adapter`, `timestamp`), and **rule conclusions** must reference observations in the same result and have `cwe`, `severity`, `remediation` and `verification` — and check timestamp parseability. Use them when you need full conformance; use the JSON Schema alone for structural checks in other languages.

## 11. Error payload contract

Failures do not produce a partial `ToolRunResult`; they produce an `ErrorPayload`:

```text
ErrorPayload { error: { code, message, hint?, details? } }
```

- CLI with `--json`: errors go to **stderr** as canonical `ErrorPayload` JSON; stdout stays empty; the process exits with the code below.
- MCP: expected failures are returned as `{ isError: true, content: [{ type: "text", text: <canonical ErrorPayload> }] }` (no protocol crash).
- `code` is one of the error codes below; `message` explains what went wrong; `hint` (when present) is actionable; `details` (when present) is a JSON object with context.

| Code                    | Exit | Meaning                                            |
| ----------------------- | ---- | -------------------------------------------------- |
| `INVALID_ARGUMENT`      | 2    | Bad request, bad tool arguments, unknown selector  |
| `TARGET_NOT_FOUND`      | 3    | Target path does not exist                         |
| `TARGET_NOT_A_FILE`     | 3    | Target is not a regular file                       |
| `TARGET_UNSUPPORTED`    | 3    | No adapter handles the target, or unknown kind     |
| `TARGET_REJECTED`       | 3    | Adapter rejected the target (e.g. not readable)    |
| `TOOL_NOT_FOUND`        | 4    | Unknown tool, or not available for the target kind |
| `MISSING_EXTERNAL_TOOL` | 5    | Required external executable not found on PATH     |
| `TOOL_EXECUTION_FAILED` | 1    | Tool failed unexpectedly                           |
| `RESULT_INVALID`        | 1    | Result violated this contract                      |
| `INTERNAL_ERROR`        | 1    | Unexpected internal failure                        |

See [design.md](design.md) §3.5–3.6 for the full error model and CLI/MCP surface.

## 12. Versioning and compatibility policy

- **`schemaVersion`** is `1` for Ward 0.1.0. The security fields (`findingType`, `confidence`, `cwe`, `tags`, `verification`, `references`) are finalized in this unreleased contract. Phase 2 adds **additive optional** extensions on the same unreleased `schemaVersion: 1`: finding fields `severity`, `remediation` and `rule`, evidence kinds `http` and `tls`, and target-kind metadata `source` (`file`/`directory`/`url`/`path`, where `path` accepts a regular file or directory path). Phase 1 results remain valid and unchanged; future breaking changes MUST bump `schemaVersion`.
- **Additive optional fields are still a contract update:** validators reject unknown properties (`additionalProperties: false`), so a new optional field MUST be introduced together in `src/core/types.ts`, `src/core/evidence.ts`, `schema/ward-result.schema.json`, this document, `docs/design.md`, `AGENTS.md` and the skill references (`skills/ward/references/evidence-contract.md`, synchronized with the Phase 2 Option A skill stage), with schema/validator agreement tests (shared-contract change — do it serially).
- **Breaking changes** (removed/renamed fields, changed types/patterns, new required fields, changed observation/conclusion rules) MUST bump `schemaVersion`; validators reject any `schemaVersion` other than `1`.
- **Compatibility expectations:** consumers SHOULD reject unknown properties (as the official validator does) and MUST NOT rely on key ordering in parsed JSON (only canonical strings are ordered).

## 13. Worked examples

Both examples validate against `schema/ward-result.schema.json` (Ajv 2020-12) and against `validateToolRunResult` / `deserializeResult` (including the meta-consistency semantic rules: `meta.target.adapter === meta.adapter` and each finding `meta` equal to the result `meta`). Object key order in the printed blocks is for readability; `serializeResult` sorts keys canonically.

### (a) Full observation `ToolRunResult` from `generic_strings_extract`

```json
{
  "schemaVersion": 1,
  "meta": {
    "target": {
      "path": "/home/analyst/ctf/challenge.bin",
      "kind": "generic-file",
      "adapter": "generic-strings",
      "sizeBytes": 4096,
      "sha256": "9b2c4f8e1a6d3c7b5e0f2a4d6c8e1b3f5a7d9c2e4b6f8a0d2c4e6f8a1b3d5c7e"
    },
    "tool": "generic_strings_extract",
    "adapter": "generic-strings",
    "timestamp": "2026-12-31T01:25:00.000Z",
    "wardVersion": "0.1.0",
    "durationMs": 12
  },
  "findings": [
    {
      "id": "generic_strings_extract:1",
      "findingType": "observation",
      "kind": "string.match",
      "title": "String \"api_key=EXAMPLE_NOT_A_REAL_KEY\" at offset 0x120",
      "data": {
        "value": "api_key=EXAMPLE_NOT_A_REAL_KEY",
        "offset": 288,
        "length": 30,
        "encoding": "ascii"
      },
      "evidence": [
        {
          "kind": "string",
          "source": "/home/analyst/ctf/challenge.bin",
          "offset": 288,
          "length": 30,
          "snippet": "api_key=EXAMPLE_NOT_A_REAL_KEY",
          "note": "Printable ascii string at byte offset 0x120 (length 30 bytes)."
        }
      ],
      "limitations": [
        "Reads raw bytes only; strings produced by compression, encryption or custom encodings are not decoded.",
        "Only ASCII printable runs (0x20-0x7E) and UTF-16LE ASCII runs are recognized; UTF-8 multibyte text and other encodings are not decoded into Unicode.",
        "No semantic, cross-reference or disassembly analysis is performed; findings are raw string matches only.",
        "Extracted strings are secret-aware masked before output with the shared detectors and redactors (curated secret patterns, sensitive-key assignments including extendedAssignments, URL userinfo/query credentials and private-key blocks), plus an adapter-local supplementary pass for escaped-quote/escaped-key and nested JSON assignment forms and unterminated escaped values: raw secret values never appear in findings, evidence, titles, snippets or errors, and no CLI/MCP argument or environment variable returns raw secrets. Redaction is conservative (matching shared redaction mode): every non-placeholder value under a sensitive key is masked, including benign long identifier-like/same-key literals that detection-level noise filtering skips for generic_secret_scan, so data.redacted is true for masked strings with data.secretPatternIds listing the distinct matched shared pattern ids (bounded; empty when only URL credentials or redaction-only benign assignments were masked); offset and length still refer to the original raw bytes. Masked values collapse to first 4 characters + … (U+2026) + last 2 characters (length >= 10) or <redacted>, private-key blocks to their BEGIN header + <redacted>, snippets are masked then bounded to <= 200 characters, and source/title/error labels are redacted. Private-key body/END lines are masked while a BEGIN header is within the scanned range or a bounded 64 KiB lookback before a positive offset (including UTF-16LE); a BEGIN header farther than the lookback, secrets split across non-printable separators, or secrets hidden in non-ASCII encodings are not detected, and detection is deterministic static pattern matching with possible false positives/negatives (no secret is ever validated or used)."
      ],
      "meta": {
        "target": {
          "path": "/home/analyst/ctf/challenge.bin",
          "kind": "generic-file",
          "adapter": "generic-strings",
          "sizeBytes": 4096,
          "sha256": "9b2c4f8e1a6d3c7b5e0f2a4d6c8e1b3f5a7d9c2e4b6f8a0d2c4e6f8a1b3d5c7e"
        },
        "tool": "generic_strings_extract",
        "adapter": "generic-strings",
        "timestamp": "2026-12-31T01:25:00.000Z"
      }
    },
    {
      "id": "generic_strings_extract:2",
      "findingType": "observation",
      "kind": "string.match",
      "title": "String \"flag{strings_are_not_enough}\" at offset 0x340",
      "data": {
        "value": "flag{strings_are_not_enough}",
        "offset": 832,
        "length": 28,
        "encoding": "ascii"
      },
      "evidence": [
        {
          "kind": "string",
          "source": "/home/analyst/ctf/challenge.bin",
          "offset": 832,
          "length": 28,
          "snippet": "flag{strings_are_not_enough}",
          "note": "Printable ascii string at byte offset 0x340 (length 28 bytes)."
        }
      ],
      "limitations": [
        "Reads raw bytes only; strings produced by compression, encryption or custom encodings are not decoded.",
        "Only ASCII printable runs (0x20-0x7E) and UTF-16LE ASCII runs are recognized; UTF-8 multibyte text and other encodings are not decoded into Unicode.",
        "No semantic, cross-reference or disassembly analysis is performed; findings are raw string matches only.",
        "Extracted strings are secret-aware masked before output with the shared detectors and redactors (curated secret patterns, sensitive-key assignments including extendedAssignments, URL userinfo/query credentials and private-key blocks), plus an adapter-local supplementary pass for escaped-quote/escaped-key and nested JSON assignment forms and unterminated escaped values: raw secret values never appear in findings, evidence, titles, snippets or errors, and no CLI/MCP argument or environment variable returns raw secrets. Redaction is conservative (matching shared redaction mode): every non-placeholder value under a sensitive key is masked, including benign long identifier-like/same-key literals that detection-level noise filtering skips for generic_secret_scan, so data.redacted is true for masked strings with data.secretPatternIds listing the distinct matched shared pattern ids (bounded; empty when only URL credentials or redaction-only benign assignments were masked); offset and length still refer to the original raw bytes. Masked values collapse to first 4 characters + … (U+2026) + last 2 characters (length >= 10) or <redacted>, private-key blocks to their BEGIN header + <redacted>, snippets are masked then bounded to <= 200 characters, and source/title/error labels are redacted. Private-key body/END lines are masked while a BEGIN header is within the scanned range or a bounded 64 KiB lookback before a positive offset (including UTF-16LE); a BEGIN header farther than the lookback, secrets split across non-printable separators, or secrets hidden in non-ASCII encodings are not detected, and detection is deterministic static pattern matching with possible false positives/negatives (no secret is ever validated or used)."
      ],
      "meta": {
        "target": {
          "path": "/home/analyst/ctf/challenge.bin",
          "kind": "generic-file",
          "adapter": "generic-strings",
          "sizeBytes": 4096,
          "sha256": "9b2c4f8e1a6d3c7b5e0f2a4d6c8e1b3f5a7d9c2e4b6f8a0d2c4e6f8a1b3d5c7e"
        },
        "tool": "generic_strings_extract",
        "adapter": "generic-strings",
        "timestamp": "2026-12-31T01:25:00.000Z"
      }
    }
  ],
  "limitations": [
    "Reads raw bytes only; strings produced by compression, encryption or custom encodings are not decoded.",
    "Only ASCII printable runs (0x20-0x7E) and UTF-16LE ASCII runs are recognized; UTF-8 multibyte text and other encodings are not decoded into Unicode.",
    "No semantic, cross-reference or disassembly analysis is performed; findings are raw string matches only.",
    "Extracted strings are secret-aware masked before output with the shared detectors and redactors (curated secret patterns, sensitive-key assignments including extendedAssignments, URL userinfo/query credentials and private-key blocks), plus an adapter-local supplementary pass for escaped-quote/escaped-key and nested JSON assignment forms and unterminated escaped values: raw secret values never appear in findings, evidence, titles, snippets or errors, and no CLI/MCP argument or environment variable returns raw secrets. Redaction is conservative (matching shared redaction mode): every non-placeholder value under a sensitive key is masked, including benign long identifier-like/same-key literals that detection-level noise filtering skips for generic_secret_scan, so data.redacted is true for masked strings with data.secretPatternIds listing the distinct matched shared pattern ids (bounded; empty when only URL credentials or redaction-only benign assignments were masked); offset and length still refer to the original raw bytes. Masked values collapse to first 4 characters + … (U+2026) + last 2 characters (length >= 10) or <redacted>, private-key blocks to their BEGIN header + <redacted>, snippets are masked then bounded to <= 200 characters, and source/title/error labels are redacted. Private-key body/END lines are masked while a BEGIN header is within the scanned range or a bounded 64 KiB lookback before a positive offset (including UTF-16LE); a BEGIN header farther than the lookback, secrets split across non-printable separators, or secrets hidden in non-ASCII encodings are not detected, and detection is deterministic static pattern matching with possible false positives/negatives (no secret is ever validated or used)."
  ],
  "summary": "2 string(s) extracted from 4096 scanned byte(s) (encoding: ascii).",
  "data": {
    "scannedBytes": 4096,
    "returned": 2,
    "truncated": false,
    "encoding": "ascii",
    "minLength": 4
  }
}
```

Since Phase 6A F1, `generic_strings_extract` secret-aware masks extracted strings before output: `api_key=EXAMPLE_NOT_A_REAL_KEY` remains unchanged in this example because it is a placeholder, while non-placeholder secrets/credentials would appear only in masked form (e.g. `sk_l…90`, `<redacted>`) with `data.redacted: true` and `data.secretPatternIds` listed on the masked finding, the same raw `offset`/`length`, masked `title`/`evidence.snippet`, and redacted `source` labels; see §18.

### (b) Conclusion finding (shown inside a `ToolRunResult` envelope so the whole block validates against the root schema)

Phase 1 tools never emit conclusions. An analyst/agent packages a conclusion in a `ToolRunResult` envelope (copying the `meta` target/tool/adapter/wardVersion from the source observation, stamping the report timestamp) so it can be validated with the same schema and validator. The single finding below is the conclusion Finding object; it cites `generic_strings_extract:1` from example (a).

```json
{
  "schemaVersion": 1,
  "meta": {
    "target": {
      "path": "/home/analyst/ctf/challenge.bin",
      "kind": "generic-file",
      "adapter": "generic-strings",
      "sizeBytes": 4096,
      "sha256": "9b2c4f8e1a6d3c7b5e0f2a4d6c8e1b3f5a7d9c2e4b6f8a0d2c4e6f8a1b3d5c7e"
    },
    "tool": "generic_strings_extract",
    "adapter": "generic-strings",
    "timestamp": "2026-12-31T01:30:00.000Z",
    "wardVersion": "0.1.0",
    "durationMs": 0
  },
  "findings": [
    {
      "id": "conclusion:hardcoded-api-key",
      "findingType": "conclusion",
      "kind": "credential.hardcoded",
      "title": "Embedded API key string suggests a hardcoded credential",
      "summary": "A printable ASCII assignment at byte offset 0x120 embeds an API key in the target; treat it as a hardcoded-secret candidate until confirmed out of band.",
      "data": {
        "claim": "The target embeds a credential-like API key as a plaintext string.",
        "observedValue": "api_key=EXAMPLE_NOT_A_REAL_KEY",
        "offset": 288,
        "encoding": "ascii"
      },
      "evidence": [
        {
          "kind": "string",
          "source": "/home/analyst/ctf/challenge.bin",
          "offset": 288,
          "length": 30,
          "snippet": "api_key=EXAMPLE_NOT_A_REAL_KEY",
          "note": "Printable ascii string at byte offset 0x120 (length 30 bytes)."
        }
      ],
      "limitations": [
        "No runtime check was performed to confirm whether the embedded key is still valid or privileged.",
        "Static string presence alone does not prove the value is used as an authentication secret."
      ],
      "confidence": 0.86,
      "cwe": ["CWE-798"],
      "tags": ["credential", "api-key", "hardcoded-secret"],
      "verification": {
        "status": "unverified",
        "method": "Re-read bytes at offset 288 (for example with xxd) and inspect the surrounding 256 bytes for an api_key assignment"
      },
      "references": ["generic_strings_extract:1"],
      "meta": {
        "target": {
          "path": "/home/analyst/ctf/challenge.bin",
          "kind": "generic-file",
          "adapter": "generic-strings",
          "sizeBytes": 4096,
          "sha256": "9b2c4f8e1a6d3c7b5e0f2a4d6c8e1b3f5a7d9c2e4b6f8a0d2c4e6f8a1b3d5c7e"
        },
        "tool": "generic_strings_extract",
        "adapter": "generic-strings",
        "timestamp": "2026-12-31T01:30:00.000Z"
      }
    }
  ],
  "limitations": [
    "Conclusions are analyst-derived claims built on observation findings; they inherit the limitations of the referenced observations and are not tool output."
  ],
  "summary": "1 conclusion derived from observation generic_strings_extract:1."
}
```

## 14. Local frontend and Electron tool conventions (Phase 3)

Phase 3 adds local directory and single-file analysis tools (`frontend`: `frontend_audit`, `frontend_secret_scan`; `electron`: `electron_audit`) and their rule packs (`frontend`, `electron`). The contract stays at `schemaVersion: 1`: no new evidence kinds, finding fields or result fields are added; existing kinds are reused with the conventions below.

### Targets

- The MCP input schema requires `kind` for `frontend_audit`, `frontend_secret_scan` and `electron_audit`. Choose one of the target kinds listed for the tool. On the CLI, supply the same value via `--kind`.
- Directory targets (`web-frontend`, `electron-app`): `TargetRef` carries the absolute resolved `path`, the target `kind` and the owning `adapter`; `sizeBytes` and `sha256` MUST be omitted (there is no single file to hash). Target kinds with `source: 'path'` (Phase 4 `server-config`, §15) accept either a regular file or a directory; the runner stats the target first and chooses the file or directory flow accordingly.
- Single-file targets (`javascript-bundle`, `asar-archive`): regular file targets, so `TargetRef` includes `sizeBytes` and `sha256` as for any file target.
- Directory walks skip `.git`, `.hg`, `.svn`, `node_modules`, `.cache`, `.turbo`, `.parcel-cache`, `__pycache__` and `.venv`; symlinks are never followed (counted and reported in a limitation); over-size files are skipped without partial reads; `maxFiles`, `maxFileSizeBytes` and `maxTotalBytes` caps stop the scan with `truncated: true` in `data` plus an explicit run limitation. Unreadable files/directories are counted in `filesSkipped` and reported once as `Skipped N unreadable file(s) or director(ies).` without setting `truncated`. For ASAR targets, `maxAsarEntries` bounds examined entries, `maxAsarEntryBytes` bounds each entry, `maxFiles` bounds scanned entries and `maxTotalBytes` bounds cumulative read bytes; hitting any cap stops before exceeding it, counts remaining entries in `asarEntriesSkipped`, sets `truncated: true` and adds a limitation naming the cap.

### Evidence sources

- `source` is the path relative to the target root with forward slashes (e.g. `src/main.js`, `config/.env.production`); for single-file targets it is the file basename (e.g. `app.js`). Labels are secret-redacted everywhere they appear (title, `data.file`, evidence `source`/notes, limitations, summary; e.g. a file named `AKIAZ7Q2XK9MPL4RTUVW.js` appears as `AKIA…VW.js`).
- ASAR entries use `<archive basename>:<entry path>` (e.g. `app.asar:dist/main.js`); the location is inside the entry content (1-based line/column) and snippets are bounded.
- Source-map embedded sources use `<map relative path> → <sources[i]>` (bounded); map bodies are never dumped.
- Existing evidence kinds are reused: `location` for text matches (`location { line, column }` 1-based, bounded secret-redacted `snippet` <= 200 characters after redaction/masking, `note` describing the check), `json` for `package.json` facts (`extra.keyPath`), `file` for app-level facts (one entry per relevant file), and `string` where appropriate. No raw source-map body, archive dump or full file content is included in evidence.

### Secret redaction (mandatory)

- Raw secret values MUST NOT appear in any result field: not in `evidence` (`data`/`snippet`/`note`/`extra`), not in finding `data`/`summary`/`limitations`, not in `result.data`, and not in run limitations. All snippets, notes and fact payloads containing file text are passed through `redactSecretsInText()` (`src/adapters/shared/secrets.ts`) before being emitted. `redactSecretsInText()` also strips URL userinfo and replaces sensitive query-parameter values (`token`, `access_token`, `api_key`, `apikey`, `key`, `secret`, `auth`, `password`, `signature`, `sig`, `credential`, ...) with `<redacted>`; the same redaction is applied to titles, `data.file`, evidence `source`/notes, limitations, summary, ASAR `<archive>:<entry>` labels and source-map labels so secret-like filenames never appear raw (e.g. `AKIAZ7Q2XK9MPL4RTUVW.js` appears as `AKIA…VW.js`). Frontend/Electron tool output is recursively sanitized (`redactSecretsInJsonValue()`) before returning, and `snippet` fields are bounded again after redaction/masking so replacement text can never push a snippet past 200 characters (truncated values end with `...`). `WardError` `message`/`hint`/`details` raised by the local adapters redact secret-like path, ASAR entry and file labels as well, so secret-like filenames never appear raw in error output. The core runner also applies `redactSecretsInText()` to `meta.target.path` in the result meta and every finding meta after the adapter runs (adapters keep the raw locator for disk/network access), so secret-like target paths and URL credentials never appear raw in result JSON.
- Only masked values are reported: `maskSecret(raw)` returns the first 4 characters + `…` (U+2026) + the last 2 characters when the raw value length is >= 10, otherwise `<redacted>`; blank values are `<redacted>`. Private-key blocks collapse to their `-----BEGIN ... PRIVATE KEY-----` header followed by `<redacted>`; the key body and `END` line are never emitted. Trailing-punctuation trimming is context-specific: for unquoted shell assignments in systemd `ExecStart*` directives and Dockerfile `RUN`/`CMD`/`ENTRYPOINT` instructions, trailing shell punctuation (`;`, `&`, `|`, `,`) is trimmed from the value before masking so it never enters `maskedValue`; systemd `Environment=` trims `;`, `&`, `|` but preserves trailing commas `,` (commas can separate entries or belong to an environment value); all other formats and directives (including Dockerfile `ENV`/`ARG`) keep literal trailing punctuation.
- Curated detectors (`SECRET_PATTERNS`, scanned in order): private-key block (unbounded body through the `END` marker or end of input, so very long single-line keys are fully scrubbed), AWS access key id, Google API key, Stripe live secret key, GitHub token, Slack token, JWT, and generic quoted assignments for listed key names (including `token`, `jwt`, `auth`, `credential`, `access_token`, `refresh_token`, `api_key`, ...) with values of length >= 12, plus `localStorage`/`sessionStorage` quoted-literal assignments under sensitive key names in `setItem(key, "value")`, dot (`localStorage.token = "..."`) and bracket (`sessionStorage["token"] = "..."`) forms, with optional `window.`/`globalThis.` prefixes. Storage assignments mask literals of ANY length (short values become `<redacted>`); obvious placeholders such as `changeme`, `your_`, `example`, `placeholder`, `<...>`, `redacted`, `undefined`, `null`, `process.env`, `xxx` and `****` are skipped, and generic assignments additionally skip benign identifier-like values (plain lowercase words, dotted identifiers such as `document.cookie`, lowercase hyphenated words). Overlapping matches keep the higher-priority (earlier) pattern. Frontend and Electron secret scanning also opts into the shared `extendedAssignments` detector (see §16) for sensitive-key assignments such as `VITE_SECRET_TOKEN=...`/`API_TOKEN=...` and redacts content-derived snippets, labels and output with `extendedAssignments: true` (structural `id`/`observationId`/`references` keys are preserved). `.env`/`.env.*` env-file observations record only sorted key names and `keyCount` (never values), while `.env` text is scanned for secrets like any other file and matched values appear only masked (`maskedValue`). Detectors only match text; they never validate or use secrets and never make network requests.
- Secret scanning runs in a single linear pass (`scanSecretsInText()`): private-key spans and repeated unterminated `-----BEGIN ... PRIVATE KEY-----` headers are collected and merged in linear time, and adjacent unclosed headers separated only by whitespace collapse into one finding. Secret findings are capped at 1000 per run. When merging or the cap changes the emitted findings, `data.truncated` is `true` and an explicit run limitation is added.
- Secret findings remain observations (`findingType: "observation"`) backed by the matching fact (`frontend.secret` / `electron.secret`) and, when rules are enabled, rule-backed conclusions cite those observation ids and copy the redacted evidence. Output JSON MUST be free of every raw secret value; tests serialize the whole result and assert this.

### Finding data and determinism

- Tool observations use deterministic ids (`<tool>:obs:<group>-<n>`) and normalized facts declared in `src/rules/facts.ts` (`FACT_KINDS.FRONTEND_*`, `FACT_KINDS.ELECTRON_*`).
- Rule conclusion `data` mirrors the matched fact payload (see §3 rule conclusion `data` contract; `frontend.dependency` conclusions mirror their per-entry dependency fact payload).
- `output.data` reports `targetKind`, `filesScanned`, `filesSkipped`, `bytesRead`, `truncated`, per-group observation counts, selected `rulePacks`, `rulesEvaluated` and `rulesMatched`; Electron ASAR scans additionally report `asarEntriesScanned` / `asarEntriesSkipped` (`null` for directory targets).
- Local frontend/Electron tools are read-only and offline: no network requests, no JavaScript execution and no archive extraction to disk.

## 15. Server configuration baseline tool conventions (Phase 4)

Phase 4 (Option C) adds the local, offline `server-config` adapter with target kind `server-config` (`source: 'path'`), one tool `server_config_audit`, and the pure rule pack `server-config` (53 rules, version `1.0.0`). Phase 5 item #28 (B-MVP) deepens the existing analyzers without changing the contract, counters or rule catalog: Compose `env_file`/`extends` references are resolved strictly inside the target root (masked keyName/maskedValue evidence only), Kubernetes `kind: List` wrappers are expanded recursively and strict JSON manifests are supported. The contract stays at `schemaVersion: 1`: no new evidence kinds, fact kinds, rules, finding fields or result fields are added (counts remained 53 server-config rules, 5 packs / 142 rules, 29 `FACT_KINDS` at Phase 5 item #28; current totals after Phase 7 are 6 packs / 147 rules / 32 `FACT_KINDS`); existing kinds (`location`, `file`, `string`, `json`) are reused with the conventions below. `server_config_audit` is read-only and offline: it reads local files only, never opens network connections, never probes live hosts or scans ports, never writes files, never executes configuration content and never modifies the target.

### Targets

- `server-config` is a `path`-source target kind (`TargetKind.source: 'path'`): the target is a regular file or a directory, and the adapter validates which one it accepts. The runner stats the target first and chooses the file flow (regular file) or the directory flow (directory); missing paths raise `TARGET_NOT_FOUND` and non-regular entries (FIFO, socket, device) raise `TARGET_REJECTED` with message `Target "<raw>" is not a regular file or directory` and hint `Pass a file or directory path.`.
- Directory targets: `TargetRef` carries the absolute resolved `path`, `kind` `server-config` and `adapter` `server-config`; `sizeBytes` and `sha256` MUST be omitted (there is no single file to hash).
- Single-file targets: regular file targets, so `TargetRef` includes `sizeBytes` and `sha256` as for any file target.
- Specify `--kind server-config` on the CLI or `kind: "server-config"` in MCP. The adapter opts out of automatic detection. The MCP wrapper rejects a missing or incorrect `kind` with `INVALID_ARGUMENT` before accessing the target.

### Tool arguments (`server_config_audit`)

Draft 2020-12 object schema with `additionalProperties: false`; no `target` or `kind` properties.

| Argument           | Type / bounds                              | Default    | Meaning                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------ | ------------------------------------------ | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rules`            | string or array of 1..50 non-empty strings | (omitted)  | Rule selection: omitted/`"default"` runs every builtin pack (all 6 packs / 147 rules evaluate, but only `server-config` matches this tool's facts), `"none"` returns observations only, a pack id or rule id (or array) selects a subset; unknown selectors raise `INVALID_ARGUMENT` with pack names/counts in `hint` and full ids in `details.availablePacks`/`details.availableRules`. |
| `maxFiles`         | integer 1..5000                            | `1000`     | Maximum number of candidate files read from a directory target.                                                                                                                                                                                                                                                                                                                          |
| `maxFileSizeBytes` | integer 1024..16777216                     | `2097152`  | Maximum size of a single file read (2 MiB default); larger files are skipped by the directory walker, and a single-file target is partially read up to this cap.                                                                                                                                                                                                                         |
| `maxTotalBytes`    | integer 1024..67108864                     | `16777216` | Maximum total bytes read across a directory walk (16 MiB default); for a single-file target the effective read cap is `min(maxFileSizeBytes, maxTotalBytes)`.                                                                                                                                                                                                                            |

### Format classification and coverage

Seven supported formats: `nginx`, `sshd`, `systemd`, `dockerfile`, `compose`, `kubernetes`, `tls`. Classification is deterministic in this priority order (basename/extension lowercase first, then content heuristics):

1. **tls**: extension in `.pem`, `.crt`, `.cer`, `.key`, `.pub`, `.cert` or a PEM block marker (`-----BEGIN (CERTIFICATE|... PRIVATE KEY|PUBLIC KEY)-----`). PEM content sniffing is a fallback only for files that are not name-classified; inline tool text in config files never classifies as TLS.
2. **sshd**: basename `sshd_config`, `sshd_config.*`, `*.sshd_config`, path under `sshd_config.d/`, or content with sshd directives such as `PermitRootLogin`, `PasswordAuthentication`, `KexAlgorithms`.
3. **nginx**: basename `nginx.conf`/`nginx*.conf`, paths under nginx/`conf.d`/`sites-enabled`/`sites-available` with `.conf`, or `.conf` content with `server {`/nginx directives.
4. **systemd**: extension in `.service`, `.socket`, `.timer`, `.mount`, `.path`, `.target`, `.slice`, `.scope`, or content with `[Unit]`/`[Service]` sections.
5. **dockerfile**: basename `Dockerfile` (case-insensitive), `Dockerfile.*`, `*.Dockerfile`/`*.dockerfile`, or content whose first non-comment instruction is `FROM `.
6. **compose**: basename `docker-compose*.yml/.yaml`, `compose*.yml/.yaml` (case-insensitive), or YAML whose root mapping has `services` without `apiVersion`/`kind`.
7. **kubernetes**: `.yaml`/`.yml` whose parsed document(s) carry string `apiVersion` and `kind` (a document with both is Kubernetes even in a file with a compose-like name), or `.json` files parsed strictly as JSON whose root object carries string `apiVersion` and `kind` (Kubernetes JSON filenames `k8s*.json`, `kube*.json`, `kubernetes*.json` keep the kubernetes classification when malformed JSON raises a parse error; non-Kubernetes JSON and malformed unnamed JSON are unsupported). YAML documents whose content is JSON are parsed as YAML and therefore classify as Kubernetes too.
8. Otherwise **unsupported**: directory candidates are skipped with limitation `Skipped N file(s) not recognized as a supported server-config format.` (counted in `filesSkipped`, does not set `truncated`); single-file targets raise `TARGET_REJECTED` with a hint listing the supported formats (nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON manifest, PEM certificate/private key).

Directory candidate files are selected by the shared walker's `isCandidateFile` predicate (`isServerConfigCandidate`): case-insensitive extensions `.conf`, `.cfg`, `.cnf`, `.ini`, `.service`, `.socket`, `.timer`, `.mount`, `.path`, `.target`, `.slice`, `.scope`, `.yaml`, `.yml`, `.json`, `.pem`, `.crt`, `.cer`, `.key`, `.pub`, `.cert`, or basenames matching `sshd_config`, `sshd_config.*`, `nginx.conf`, `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `docker-compose*.yml/.yaml`, `compose*.yml/.yaml`. `.env`/`.env.*` files are not standalone directory candidates (they are only read when referenced by Compose `env_file`). `.yaml`/`.yml` files are parsed as YAML, `.json` files are parsed as strict JSON Kubernetes manifests (no JSON comments/trailing commas, no YAML anchors/custom tags/multi-document streams), and `.yaml`/`.yml` files containing JSON content are still parsed as YAML. Malformed YAML for a filename-classified compose/Kubernetes file is classified as that format and reported through `parseErrors` plus a limitation (never reclassified as unsupported); malformed YAML for an unnamed YAML candidate is unsupported and skipped; malformed JSON increments `parseErrors` with `Failed to parse JSON in <label>: ...` when the filename is a Kubernetes JSON name and is otherwise unsupported/skipped. A Dockerfile without `FROM` and PEM files without parseable blocks likewise increment `parseErrors` and add a limitation instead of crashing.

### Compose reference resolution (`env_file` / `extends`, Phase 5 item #28)

- `env_file` accepts a scalar path string, an array of scalar paths/object entries, or a single object entry `{ path: <relative path>, required?: <boolean>, format?: "dotenv" }`; only the `dotenv` format is supported (other `format` values and invalid entries are skipped with a limitation). Object entries with `required: false` treat a missing file (including broken symlinks resolving to missing) as absent and skip it silently (no limitation, no truncation); unsafe/out-of-root/binary/oversize references still report limitations regardless of `required`. Values are parsed from `.env` files with a basic dotenv subset: blank lines, `#` comment lines and inline comments after whitespace, `KEY=VALUE`, optional `export ` prefix, single-quoted values, double-quoted values with basic backslash escapes (`\n`, `\r`, `\t`, `\"`, `\\`) and simple unquoted values. Unsupported syntax (missing `=`, invalid key, unterminated/trailing quoted content, line continuation) is skipped with a line-number-only limitation that never echoes raw content. Compose `environment` (map and list forms) and resolved `env_file` values are checked against sensitive key names (`isSensitiveKey`) and the shared curated secret value patterns (`findSecretsInText`, e.g. Stripe/AWS/Google keys, GitHub/Slack tokens, JWTs and private-key blocks): non-placeholder matches produce `plaintext-secret` compose observations carrying only `keyName` + `maskedValue` (`keyName` is the key name for sensitive keys or the pattern id such as `stripe-live-key`/`github-token` for value-pattern matches; raw env_file content and values never appear) and the existing `server-config.compose.plaintext-secret` rule conclusion. Unsupported interpolation is not expanded; `${VAR}`/`$VAR`/`$(...)` values remain literal and are skipped by the shared placeholder check.
- `extends` accepts a scalar same-file service name or a mapping `{ service: <name>, file?: <relative path> }`; relative `file` paths resolve from the referencing Compose file's directory and are read through the same root-confined loader. Limited merge semantics: mappings are deep-merged with child keys overriding base keys, `environment` is merged as a keyed mapping (base keys retained, child keys override/add, new child keys appended), additive keys (`volumes`, `ports`, `expose`, `env_file`, `cap_add`, `cap_drop`, `dns`, `dns_search`, `tmpfs`, `secrets`, `external_links`, `extra_hosts`, `security_opt`, `sysctls`, `group_add`, `devices`, `volumes_from`, `links`) normalize **every** scalar/object/sequence shape into additive items and concatenate base items then child items (so `env_file` scalar+scalar, object+object, sequence+scalar, scalar+sequence and sequence+sequence combinations all keep and resolve base and child entries), and every other value is overridden by the child. Unsupported external/absolute paths, out-of-root paths, cycles, depth overflow, invalid/missing referenced services and malformed referenced YAML are skipped or recorded with limitations (malformed referenced YAML increments `parseErrors`); `includes` and interpolation remain unresolved.
- Security boundary (hard): referenced files are read-only and strictly confined to the target root. Paths are resolved relative to the referencing file; absolute paths, URL/dynamic specs, lexical `..` escapes and paths whose realpath resolves outside the root realpath (including symbolic links pointing outside the root) are rejected before any file content is opened. Missing paths, broken symlinks, directories/non-regular files, unreadable files, binary files (NUL byte in first 8192 bytes) and malformed files are skipped with limitations without crashing. Referenced files and bytes are bounded per run by `MAX_COMPOSE_REFERENCED_FILES = 32`, `MAX_COMPOSE_REFERENCED_FILE_BYTES = 262144` and `MAX_COMPOSE_REFERENCED_TOTAL_BYTES = 1048576`; `extends` depth is bounded by `MAX_COMPOSE_EXTENDS_DEPTH = 8` and cycles are detected deterministically. Cap hits set `data.truncated: true` plus a limitation (`Referenced-file limit (32) reached; ...`, `Referenced-file byte limit (1048576) reached; ...`, `Compose extends depth limit (8) exceeded ...`). For a single-file target the target root for referenced files is the target file's parent directory; `.env` values are cached per real path so repeated references do not consume extra file/byte budget. `.env` files are not recursively included (so env_file cycles cannot arise); symlink loops fail as unreadable references with a limitation. File reads re-validate `realpath` immediately before open, open with `O_NOFOLLOW` and confirm the opened `fstat` `dev`/`ino` matches the pre-open stat; Node.js has no `openat`/dirfd-relative open, so a residual TOCTOU window remains if another process concurrently swaps a parent directory with a symlink (documented limitation; local static audit assumes no concurrent hostile mutation of the target tree).
- Provenance: findings derived from a referenced Compose file or a resolved `env_file` keep the audited service name in `data.service`, set `data.file` and the location evidence `source` to the referenced file's redacted forward-slash relative path (within the target root), and point `line`/`column` (and the masked snippet) into that referenced file. `output.data` shape is unchanged; referenced-file reads do not increment `filesScanned`/`filesByFormat`/`bytesRead` (those count classified main files), only cap hits set `truncated` and skipped/malformed references add limitations/`parseErrors`.

### Kubernetes `kind: List` and JSON manifests (Phase 5 item #28)

- `kind: List` wrappers are expanded recursively: each sequence item is audited by its own `apiVersion`/`kind` using its original AST node positions/source; all items share the parent document's 0-based `documentIndex`. Nested `kind: List` wrappers are expanded up to `MAX_KUBERNETES_LIST_NESTING_DEPTH = 4` and at most `MAX_KUBERNETES_LIST_ITEMS = 1000` items are expanded per file; exceeding either cap sets `analysis.truncated` → `data.truncated: true` and adds a limitation. Empty `items: []` is valid and adds no limitation; malformed `items` (missing/non-sequence) and items without string `apiVersion`/`kind` are skipped with explicit limitations (`Kubernetes kind: List ...`, `Skipped N item(s) in Kubernetes kind: List without string apiVersion and kind.`). `null` items count as skipped. Admission/defaulting/webhooks/policy engines/CRDs/controllers remain outside static evaluation.
- JSON manifests (`.json` extension) are validated with `JSON.parse` (strict JSON) and then parsed through the local YAML AST only to preserve line/column positions; YAML-only features (comments, anchors, custom tags, multiple documents) are rejected as JSON parse errors. `.yaml`/`.yml` files whose content is JSON are parsed as YAML and work the same way. JSON parse errors increment `parseErrors` with `Failed to parse JSON in <label>: ...` and add a limitation.

### Evidence conventions

- Every observation has at least one `location` evidence: `source` is the forward-slash relative path for directory targets or the file basename for single-file targets, with secret-like labels redacted (`redactSecretsInText`); `location { line, column }` is 1-based (`column >= 1`) and points at the directive, instruction, key or block start; `snippet` is bounded to <= 200 characters after final redaction/masking (truncated values end with `...`); `note` is a short redacted check description (<= 200).
- `data.file` uses the same redacted source label; for Compose findings resolved from an extended base file or an `env_file` it is the referenced file's relative path (inside the target root) and `line`/`column` point into that referenced file, while `data.service` remains the audited service. Titles, summaries, limitations and detail labels are redacted with the shared helpers. No raw file body dumps are included, and TLS snippets contain only the PEM header line or a redacted placeholder - never certificate or private-key body material. Multi-line YAML scalar secret values (Compose/Kubernetes inline `environment`/`env`) mask the entire folded value using the `maskedValue` placeholder in snippets; when the raw value cannot be aligned to a single line the snippet falls back to the masked placeholder only and never echoes raw line text or prefixes.
- Fact payload fields are bounded/redacted by the adapter; plaintext-secret facts carry only `keyName` and `maskedValue` (`maskSecret` output) and `value: null`. Raw secret values never appear anywhere (see Secret masking below).

### Observation ids, fact kinds and conclusions

- Observation findings use deterministic ids `server_config_audit:obs:<format>-<n>` with a 1-based counter per format (`nginx`, `sshd`, `systemd`, `dockerfile`, `compose`, `kubernetes`, `tls`). Emission order is deterministic: files sorted by relative path (walker order), then each format module's documented check order; format counters are independent.
- Facts use the seven Phase 4 fact kinds added to `FACT_KINDS` (`src/rules/facts.ts`, 28 total at Phase 4; 29 after Phase 5 item #27's `generic.secret`): `server-config.nginx`, `server-config.sshd`, `server-config.systemd`, `server-config.dockerfile`, `server-config.compose`, `server-config.kubernetes`, `server-config.tls`, with payload interfaces `ServerNginxFactData`, `ServerSshdFactData`, `ServerSystemdFactData`, `ServerDockerfileFactData`, `ServerComposeFactData`, `ServerKubernetesFactData`, `ServerTlsFactData`. There is exactly one `RuleFact { kind: observation.kind, observationId: id, data: observation.data }` per observation.
- Output findings are the observations in emission order followed by rule-backed conclusions in `evaluateRules` order (rules in pack order, facts in order). Conclusion ids are `<tool>:rule:<ruleId>[:<n>]`; each conclusion carries `rule: { id, pack: 'server-config', version: '1.0.0' }`, `cwe`, `severity`, `confidence`, `verification`, `remediation` (summary, patch-style steps, links), non-empty `limitations`, `references` to the observation ids in the same result and evidence copied from those observations. Conclusion `data` deep-equals the matched fact payload (same fields and presence; optional `keyName`/`maskedValue` are omitted when absent).
- Determinism: the same input and timestamp produce identical serialized output. TLS expiry uses the result `timestamp` as `now`.

### `output.data`

```json
{
  "targetKind": "server-config",
  "filesScanned": 1,
  "filesSkipped": 0,
  "bytesRead": 120,
  "truncated": false,
  "filesByFormat": {
    "nginx": 1,
    "sshd": 0,
    "systemd": 0,
    "dockerfile": 0,
    "compose": 0,
    "kubernetes": 0,
    "tls": 0
  },
  "observations": {
    "nginx": 1,
    "sshd": 0,
    "systemd": 0,
    "dockerfile": 0,
    "compose": 0,
    "kubernetes": 0,
    "tls": 0
  },
  "parseErrors": 0,
  "rulePacks": [{ "id": "server-config", "version": "1.0.0" }],
  "rulesEvaluated": 53,
  "rulesMatched": 0
}
```

- Directory targets: `filesScanned` counts files classified and analyzed; `filesSkipped` is walker `filesSkipped` plus unrecognized candidate files; `bytesRead` is the sum of analyzed classified file sizes; `filesByFormat` counts analyzed files per format; `observations` counts emitted observation findings per format; `parseErrors` counts files that failed parsing/recognition after format classification (including malformed referenced Compose YAML and malformed JSON/List inputs); `truncated` is true when the walker truncated, the observation cap was hit, a single-file read was partial, or a Compose referenced-file/depth or Kubernetes List nesting/item cap was hit. Compose referenced files read through `env_file`/`extends` are bounded by their own per-run references caps (see above) and do not change `filesScanned`/`filesByFormat`/`bytesRead`.
- Single-file targets: `filesScanned: 1`, `filesSkipped: 0`, `bytesRead` is the byte count of content actually read (may be less than the file size when truncated), `filesByFormat` has `1` for the classified format, and `truncated` reflects the capped read.
- `output.summary` reports the same deterministic counts (files scanned/skipped, bytes read, per-format files/observations, parse errors, rule packs/evaluated/matched, truncation).

### Directory guardrails

- Directory targets use the shared walker (`walkTextFiles`) with `isCandidateFile: isServerConfigCandidate`: skip `.git`, `.hg`, `.svn`, `node_modules`, `.cache`, `.turbo`, `.parcel-cache`, `__pycache__`, `.venv`; never follow symlinks (counted and reported in a limitation); skip binary files (NUL byte in the first 8192 bytes) and over-size files without partial reads; enforce `maxFiles`, `maxFileSizeBytes` and `maxTotalBytes`.
- `walkLimitations()` is merged into run limitations; `truncated` is true for oversize skips and cap stops as well as the observation cap and single-file partial reads; skipped symlinks, binary files and non-candidate files are counted and reported without setting `truncated`.
- Observation cap: at most **2000** observation findings per run (`MAX_SERVER_CONFIG_OBSERVATIONS = 2000`). When exceeded, further observations/facts are not emitted, `data.truncated` is `true` and the run limitation `Observation limit (2000) reached; remaining findings were not recorded.` is added once.
- Fixtures with malformed/secret content are generated at test runtime in temp directories; no static bad-format fixture files are committed.

### Single-file behaviour

- Single-file targets are read with `readTextFileCapped(absPath, Math.min(maxFileSizeBytes, maxTotalBytes))`. A file larger than the effective cap is partially read, `data.truncated` is `true` and a limitation is added. Binary files (NUL byte in the first 8192 bytes) raise `TARGET_REJECTED` with a hint to pass a text config file; unreadable files raise `TARGET_REJECTED`; unsupported formats raise `TARGET_REJECTED` with a hint listing the supported formats. Labels in error `message`/`hint`/`details` are secret-redacted.

### YAML parsing dependency

The `yaml` package (ISC license, `^2.x`, pure JavaScript) is the only runtime dependency added for Phase 4 and is used solely for local, parse-only Docker Compose and Kubernetes YAML parsing. Parsing uses the safe default schema with no custom tags or code execution, bounded document/alias handling (YAML alias expansion limits are enforced by the parser) and `parseAllDocuments` error collection; parse errors become a limitation and increment `parseErrors` instead of crashing. JSON manifests are additionally validated with strict `JSON.parse` before YAML-AST position analysis. No network tooling dependencies are added.

### Secret masking (mandatory)

- Raw configuration secrets MUST NOT appear in any result field: not in `evidence` (`data`/`snippet`/`note`/`extra`), finding `data`/`summary`/`limitations`, `result.data`, `output.summary` or run limitations. This covers config passwords, private keys, tokens, API keys and environment variable values in systemd units, Dockerfiles, Compose services (including values resolved from root-confined `env_file` files: only keyName + maskedValue and masked snippets are emitted, never raw env_file content/values), and Kubernetes manifests.
- Secret facts carry only `keyName` (the sensitive key or pattern id) and `maskedValue` (`maskSecret` output: first 4 characters + `…` + last 2 when the raw length is >= 10, otherwise `<redacted>`); the raw value is never stored in a fact payload, snippet, note or error. Trailing-punctuation trimming is context-specific: for unquoted shell assignments in systemd `ExecStart*` and Dockerfile `RUN`/`CMD`/`ENTRYPOINT`, trailing shell punctuation (`;`, `&`, `|`, `,`) is trimmed from the value before masking so it never enters `maskedValue`; systemd `Environment=` trims `;`, `&`, `|` but preserves trailing commas `,`; all other formats and directives (including Dockerfile `ENV`/`ARG` and Compose `env_file` values) keep literal trailing punctuation. Kubernetes `Secret` `stringData` facts report only sorted key names (`stringData keys: <names>`), never values; environment-secret facts report `env <NAME>` plus key name and masked value. Compose `env_file`-sourced secrets carry only `keyName` and `maskedValue` with `value: null`.
- Every snippet, note, title, limitation, file/source label and error `message`/`hint`/`details` built from file text or paths is passed through `redactSecretsInText()`, which also redacts URL userinfo and sensitive query-parameter values; secret-like filenames appear masked everywhere, and `meta.target.path` in result and finding meta is redacted by the runner as described in §2 and §14. Tool output is recursively sanitized with `redactSecretsInJsonValue()` and snippets are bounded again with `boundSnippetsInJsonValue()` before returning; `snippet` fields are <= 200 characters after final redaction/masking. TLS evidence never includes key or certificate body content; private key material is never included in any field.
- Curated detectors only match text: they never validate or use secrets and never make network requests.

### Static-only limitations

- Findings describe static configuration text only: there is no live/host verification, no network connection, no port scan, no running configuration test and no file write. Configuration content is never executed.
- nginx `include` directives are not followed (only files physically present in the target are analyzed); nginx context override/`add_header` inheritance semantics are not resolved.
- sshd `Match` blocks and `Include` directives are not resolved; directives are evaluated as written.
- systemd drop-ins and unit overrides are not resolved; only `[Service]` directives in the scanned unit are evaluated.
- Dockerfile findings describe the file text only; base image contents, multi-stage copy semantics and build-time environment are not inspected.
- Compose `env_file` (string/list/object path form, basic dotenv syntax) and `extends` (same-file or target-root-relative file, limited merge semantics) are resolved only inside the target root; Compose `includes`, external/absolute paths, interpolation, unsupported dotenv syntax and unsupported env_file options are not resolved; out-of-root/escaping paths and symlinks resolving outside the root are rejected before reads, missing/unreadable/binary/oversize/malformed referenced files are skipped with limitations, and referenced files/bytes/extends depth are bounded by the documented caps.
- Kubernetes admission controllers, defaulting, mutating webhooks, policy engines, CRDs and controller behavior are not evaluated; `kind: List` wrappers are expanded recursively within bounded nesting/item caps with skipped/malformed items reported as limitations; JSON manifests are parsed strictly without YAML-only features; only explicit fields are checked.
- TLS checks are static: no certificate-chain building, revocation (CRL/OCSP) or network checks; expiry is evaluated at the run timestamp; certificate/private-key mismatch is checked only when the file contains exactly one certificate and one private key block; standalone private-key strength is checked only when no certificate block is present; encrypted private keys are not inspected.
- Secret detection is pattern/heuristic based and can miss or flag values; findings remain observations backed by rule conclusions that cite them, and raw values are never emitted.

## 16. Generic file secret scan conventions (Phase 5 item #26)

Phase 5 item #26 adds the `generic_secret_scan` tool to the existing `generic-strings` adapter and `generic-file` target kind (`source: file`) without adding a target kind and leaves `generic_strings_extract` raw-byte scanning/offset/range semantics unchanged (its output is secret-aware masked since Phase 6A F1, see §18); Phase 5 item #27 adds the `generic-secrets` rule pack, the `generic.secret` fact kind and `rules` selection to this tool (counts became 5 packs / 142 rules and 29 `FACT_KINDS` at that point; after Phase 7 totals are 6 packs / 147 rules / 32 `FACT_KINDS`, see §17 and §19). The contract stays at `schemaVersion: 1`: no new evidence kinds, finding fields or result fields are added; existing kinds (`location`, `string`) are reused with the conventions below. `generic_secret_scan` is local, read-only and offline: it reads local file bytes in bounded chunks only, never opens network connections, never writes files, never executes commands or target content and never modifies the target.

### Tool arguments (`generic_secret_scan`)

Draft 2020-12 object schema with `additionalProperties: false`; no `target` or `kind` properties.

| Argument     | Type / bounds                              | Default    | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------ | ------------------------------------------ | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `offset`     | integer >= 0                               | `0`        | Start byte offset in the file. Complete matches ending exactly at a previous cut were already reported by that scan; continuation scans (offset after a `maxBytes`/`limit` cut) look back up to 64 KiB before `offset` so matches continuing past the cut are found once with full length, and suppress matches ending at or before `offset` so earlier matches are not repeated.                                           |
| `limit`      | integer 1..67108864                        | (omitted)  | Maximum bytes to scan starting at `offset`; omit to scan to EOF or `maxBytes`, whichever comes first.                                                                                                                                                                                                                                                                                                                       |
| `maxBytes`   | integer 1..67108864                        | `16777216` | Maximum bytes read/scanned in this run starting at `offset`; scanning stops at the cap and reports `truncated: true` with a continuation offset.                                                                                                                                                                                                                                                                            |
| `maxResults` | integer 1..1000                            | `1000`     | Maximum number of masked secret matches returned (hard cap 1000 per run, matching the shared secret-finding cap).                                                                                                                                                                                                                                                                                                           |
| `minLength`  | integer 1..4096                            | `4`        | Minimum matched span length in bytes/characters to report.                                                                                                                                                                                                                                                                                                                                                                  |
| `rules`      | string or array of 1..50 non-empty strings | (omitted)  | Rule selection: omitted/`"default"` runs all 5 builtin packs / 142 rules (`generic-secrets` matches this tool's `generic.secret` facts and appends conclusions), `"none"` returns observations only, a pack id (`"generic-secrets"`) or rule id (or array) selects a subset; unknown selectors raise `INVALID_ARGUMENT` with pack names/counts in `hint` and full ids in `details.availablePacks`/`details.availableRules`. |

### Scanning behavior and evidence conventions

- Files are scanned in bounded 64 KiB chunks with a 64 KiB lookbehind overlap (window <= 128 KiB) plus 512 bytes of left context before each window start; matches starting in that context guard are ignored, and matches starting at/after the window start see the same preceding bytes as a full-file scan, so boundary word/lookbehind matches (e.g. `xapi_key` at a 64 KiB window start) do not false-positive. Secrets and PEM blocks that start in one chunk and complete in the next are detected whole without duplicate findings or truncated values; matches are committed in ascending absolute byte-offset order and deduplicated by pattern id + absolute offset. Raw bytes are decoded as latin1 (byte offset equals character offset); binary/raw files are supported, and `binary` is true when the first 8192 bytes contain a NUL byte (text files use `location` evidence with 1-based line/column counted in bytes; binary files use `string` evidence with byte offset only). **Canonical spans, completeness and exactly-once rule:** a canonical match span is the full-file span selected by the shared detectors (pattern boundaries plus lookahead; private-key block through its `END` marker when present, otherwise the base64/newline body; assignments through the closing quote or delimiter; tokens through their full literal). The final window of every range (including a `maxBytes`/`limit`-capped range) reads up to 64 KiB of lookahead past `rangeEnd` (bounded final-window read <= 64 KiB chunk + 64 KiB overlap + 512 bytes left context + 64 KiB lookahead). A canonical span is **complete** in a scan when its observed full end is at or before `rangeEnd` and it starts at/after the window start; a span extending past `rangeEnd` is incomplete for that cut and is not emitted there. Attribution: a complete span is reported in the first scan (or continuation) whose range contains its end (`end <= rangeEnd`) and overlaps the requested start (`end > rangeStart` / `end > offset`); for a range-only cut the continuation offset is `rangeEnd` (when `maxResults` also triggers, the single effective continuation offset is `lastEmittedEnd` because unreturned matches remain inside the scanned range; the range limitation then carries no conflicting `Use offset`), continuation scans start from `max(0, offset - 64 KiB)`, and emit each crossing span once with its true absolute offset and full length while suppressing anything ending at or before `offset`. Consequences: a complete match ending exactly at the cut is reported in the first scan and suppressed on continuation; a match cut mid-assignment or mid-PEM (including a PEM whose `END` marker is partly beyond the cut) is deferred and reported once by continuation; partial/unclosed intermediate states are never emitted. Across a first scan chain that follows each reported `offset`, every complete canonical span appears exactly once per `patternId` + `offset`. Continuation `offset` is the scanned `rangeEnd` for range-only truncation or `lastEmittedEnd` when `maxResults` also caps the scan; in both cases it is strictly greater than the previous `offset` while bytes remain (`maxBytes`/`limit` >= 1 and `maxResults` >= 1), so repeated continuation calls make deterministic progress and terminate at EOF; a span longer than the 64 KiB lookbehind/window can never be observed complete across cuts and is covered by the static window/lookbehind limitation rather than stalling the continuation.
- Every match is an observation (`findingType: "observation"`, `kind: "secret.match"`, deterministic id `generic_secret_scan:<n>` 1-based) carrying masked detector metadata only: `data = { patternId, category, label, keyName?, maskedValue, offset, length, line?, column?, binary }`; one `generic.secret` fact per observation feeds `evaluateRules`, and matching rule conclusions follow observations as ids `generic_secret_scan:rule:<rule-id>[:<n>]` (see §17). `maskedValue` is the shared `maskSecret`/private-key-masking output; raw secret values, private-key bodies and `END` markers never appear in any result field.
- Evidence is one entry per finding: for text files `kind: "location"` with `source` (secret-redacted target path), `offset`, `length`, `location { line, column }` (1-based, counted from the start of the file), secret-redacted bounded `snippet` <= 200 characters, `note` and `extra { patternId, category, keyName? }`; for binary/raw files `kind: "string"` with `source`, `offset`, `length`, printable bounded `snippet` <= 200 characters, `note` and `extra { patternId, category, keyName?, binary: true }`. Snippets are produced with `redactSecretsInText(..., { extendedAssignments: true })` and the returned output is passed through `redactSecretsInJsonValue(..., { extendedAssignments: true })` + `boundSnippetsInJsonValue(..., 200)` before returning. With `extendedAssignments: true`, redaction masks every non-placeholder sensitive-key assignment value in the text (including brief values such as `abc`/`"short"`, lowercase/benign values, quoted JSON keys such as `"api_token": "..."`/`"password": "short"` and adjacent `DB_PASSWORD=...`/`DB_PASSWORD="..."` assignments; `${...}`, `$(...)`, `$VAR`, `%VAR%`, `{{...}}`, typical placeholders and already-masked values are preserved) rather than reusing the filtered detection heuristics. Secret-like path labels in `source`, errors and result/finding `meta.target.path` are redacted with the same extended redaction: the core runner uses it for `meta.target.path` and target error labels, and `genericStringsAdapter.validateTarget`/execute errors use it; other tools' default redaction (without `extendedAssignments`) is unchanged.
- Detectors are the existing curated `SECRET_PATTERNS` plus storage-assignment detectors via `scanSecretsInText()`, with the tool opting into `extendedAssignments: true` to also match normalized sensitive-key assignments with unquoted OR quoted keys (double or single quotes in JSON/YAML/Python-like forms, optional whitespace around `:`/`=`; e.g. `"api_token": "SuperSecret12345"`, `"password": "short"`, `'api_key': 'abc'`, `API_TOKEN=...`, `password: "..."`, `aws_secret_key = '...'`, `--password=...`; quoted key names are supported). Detection reports non-placeholder literals under a sensitive key, including brief or lowercase quoted values (`"password": "short"`, `"api_key": "short2"`), while long benign identifier-like values (plain lowercase enum/semantic words such as `authentication`/`basic`/`password`, dotted identifiers such as `document.cookie`, lowercase hyphenated words) and values repeating the key name are skipped by the shared noise filter; unquoted values skip numeric/boolean values and function-call/expression shapes, and all forms skip env references/templates, placeholders and already-masked values; frontend/Electron secret scanning also enables this option, while other tools keep the default `false`: static text matching only, never validating or using secrets and never making network requests. Findings carry `verification: { status: "unverified", method: ... }`; false positives/negatives, encoding gaps (UTF-16LE/UTF-32, compressed/encrypted content), long-match/window bounds and lack of validation are stated in static limitations.

### `output.data`, truncation and continuation

```json
{
  "scannedBytes": 4096,
  "returned": 2,
  "truncated": false,
  "offset": 0,
  "maxResults": 1000,
  "maxBytes": 16777216,
  "minLength": 4,
  "binary": false,
  "rulePacks": [{ "id": "generic-secrets", "version": "1.0.0" }],
  "rulesEvaluated": 4,
  "rulesMatched": 0
}
```

- `scannedBytes` counts bytes covered inside the requested range (relative to the requested range, not an absolute file position); `offset` is the absolute range start; `returned` counts masked observation matches (not conclusions); `rulePacks`/`rulesEvaluated`/`rulesMatched` report the rule selection result; `summary` is `<returned> masked secret match(es) found in <scannedBytes> scanned byte(s)[ (binary/raw bytes)]; <conclusions> conclusion(s).` plus ` Output truncated.` when truncated.
- `truncated` is true when (a) `maxBytes` or `limit` stops before EOF (`Scan stopped at limit=<limit> byte(s) from offset <offset> (absolute byte offset 0x<hex>); remaining file bytes were not scanned. Use offset=<next> to continue or omit limit. Complete matches ending at the cut are reported here; matches continuing past the cut are deferred to a continuation scan. Continuation scans look back up to 65536 bytes before offset so crossing secrets are found once with their full span without repeating matches ending at or before offset.` or the corresponding `Scan reached maxBytes=<maxBytes> ...` message), (b) matches exceed `maxResults` (`Secret findings were capped at maxResults=<n>; additional secret matches may exist after byte offset 0x<hex>. Use offset=<next> to continue (matches ending at or before offset are not repeated).`), or (c) adjacent unterminated PEM headers are merged (`Adjacent unterminated private-key headers were merged into a single finding during secret scanning; repeated unclosed PEM headers are reported once and output is marked truncated.`). Exactly `maxResults` matches at EOF are not truncated. Complete matches ending exactly at `rangeEnd` (e.g. `" AKIA..."` at byte 21, `API_TOKEN=SuperSecret12345` at byte 26, a full 222-byte PEM block at byte 222) are reported in the truncated scan and suppressed on continuation (`end <= offset`); matches continuing past `rangeEnd` (a mid-value/mid-key assignment, a PEM cut in its body or `END` marker such as cuts 193..221 of a 222-byte block) are not emitted as partial findings and are reported exactly once by the continuation with their true absolute offset and full length; this applies identically to `limit` and `maxBytes` continuation. When `maxResults` and a range cap (`limit` or `maxBytes`) both trigger in one scan, only one continuation offset is emitted: the maxResults/capped offset (`lastEmittedEnd`, e.g. 62 for 50 newline-separated AWS keys with `{maxResults:3, limit:200}`), because matches already scanned inside the range were not returned yet. The range limitation still records the `limit=`/`maxBytes=` stop but contains no `Use offset` and explicitly says not to jump to the range end; following the unique `lastEmittedEnd` offset repeatedly (with the same args) returns all 50 keys once with no gaps or duplicates, and the same precedence applies to `maxResults` + `maxBytes`. Without a maxResults cap, range-only continuation offsets remain `rangeEnd`.
- Missing targets raise `TARGET_NOT_FOUND`, non-regular targets raise `TARGET_NOT_A_FILE`, unreadable/open/read failures raise `TARGET_REJECTED` with a hint to check permissions, and schema/argument violations raise `INVALID_ARGUMENT` with issue details and a hint; adapter `WardError` messages/hints/details and runner target error labels redact secret-like path labels (including extended sensitive-key assignments such as `API_TOKEN=...`) so raw values never appear in error payloads.
- Known bounds: the scan window is <= 128 KiB plus 512 bytes left context, final windows add <= 64 KiB lookahead past `rangeEnd`, and continuation lookbehind is <= 64 KiB; a single match or PEM block spanning more than the window/lookbehind may be missed or only partially matched (documented limitation; progress is still guaranteed because continuation `offset` always advances, to `rangeEnd` or the capped `lastEmittedEnd`); UTF-16LE/UTF-32/compressed/encrypted content is not decoded; matches are heuristics and remain unverified observations. Quoted key names are supported for double/single quotes (`"key": value` / `'key' = value`) with optional whitespace around the separator; keys containing quotes/escapes or nested structures are not parsed as JSON/YAML semantics, only matched as raw text. The tool emits observations followed by optional `generic-secrets` rule conclusions (§17) and is local read-only and offline: no network requests, command execution, file writes or target modification.

## 17. Generic secrets rule pack conventions (Phase 5 item #27)

Phase 5 item #27 adds a focused built-in `generic-secrets` rule pack (version `1.0.0`, 4 rules) over the masked observation output of `generic_secret_scan`. The contract stays at `schemaVersion: 1`: no new evidence kinds, target kinds or finding/result fields are added; the additive rule-layer changes are the `generic.secret` fact kind (`FACT_KINDS.GENERIC_SECRET`, payload `GenericSecretFactData`, 29 fact kinds total at that point; 32 after Phase 7), 4 new built-in rules (5 packs / 142 rules total at that point; 6 packs / 147 rules after Phase 7), and the shared `rules` argument on `generic_secret_scan`. The tool remains local, read-only and offline: no network requests, command execution, file writes or target modification.

### Rule pack (`generic-secrets` v1.0.0, 4 rules)

| Rule id                              | Kind                                 | Severity | CWE     | Confidence | Verification | Applies to / matches                                                                       |
| ------------------------------------ | ------------------------------------ | -------- | ------- | ---------- | ------------ | ------------------------------------------------------------------------------------------ |
| `generic-secrets.private-key`        | `generic-secrets.private-key`        | high     | CWE-321 | 0.75       | unverified   | `generic.secret` with `category === 'private-key'` (maskedValue non-empty)                 |
| `generic-secrets.cloud-key`          | `generic-secrets.cloud-key`          | high     | CWE-798 | 0.7        | unverified   | `generic.secret` with `category === 'cloud-key'` (maskedValue non-empty)                   |
| `generic-secrets.token`              | `generic-secrets.token`              | high     | CWE-798 | 0.7        | unverified   | `generic.secret` with `category === 'token'` (maskedValue non-empty)                       |
| `generic-secrets.generic-assignment` | `generic-secrets.generic-assignment` | medium   | CWE-798 | 0.5        | unverified   | `generic.secret` with `category === 'generic'`, maskedValue non-empty and not `<redacted>` |

- **Facts:** `generic_secret_scan` emits one `RuleFact { kind: 'generic.secret', observationId: 'generic_secret_scan:<n>', data: observation.data }` per `secret.match` observation; fact data mirrors the masked observation fields (`patternId`, `category`, `label`, `maskedValue`, `offset`, `length`, `line?`, `column?`, `binary`, `keyName?`). No raw secret is ever present in a fact.
- **Conclusions:** ids `generic_secret_scan:rule:<rule-id>[:<n>]`, `findingType: "conclusion"`, `rule: { id, pack: 'generic-secrets', version: '1.0.0' }`, `cwe`, `severity`, `confidence`, `verification` (`unverified`, heuristic static pattern match), `remediation` (summary/steps/https links), `limitations`, `references` to the backing observation id, and evidence copied from the observation. Conclusion `data` deep-equals the masked observation data (only masked fields `patternId`, `category`, `label`, `maskedValue`, `offset`, `length`, `line?`, `column?`, `binary`, `keyName?`; optional fields absent from the observation stay absent, e.g. `line`/`column` for binary files and `keyName` for non-generic matches).
- **Selection and default:** `generic_secret_scan` accepts `rules` (string or array of 1..50 non-empty strings). Omitted/`"default"` evaluates all built-in packs (142 rules; only `generic-secrets` matches `generic.secret` facts and its matching conclusions are appended after observations); `"none"` returns observations only (`rulePacks: []`, `rulesEvaluated: 0`, `rulesMatched: 0`); `"generic-secrets"`, a rule id or an array selects specific rules; unknown ids fail with `INVALID_ARGUMENT`, pack names/counts in `hint`, and full available pack/rule ids in `details.availablePacks`/`details.availableRules`.
- **False-positive controls:** private-key/cloud-key/token rules mirror the curated detectors; generic-assignment is medium severity (confidence 0.5) and skips observations whose `maskedValue` is `<redacted>`, so brief/quoted values such as `"auth": "true"` or `"password": "short"` remain observations only and produce no conclusion. Placeholders, environment references (`${...}`, `$(...)`, `$VAR`), already-masked values, unquoted numeric/boolean/expression shapes and long benign identifier-like/same-key values (for example `auth: "authentication"`, `token: "document.cookie"`, `password: "password"`) are skipped by the detector. All rules are heuristic, never validate or use secrets and never make network requests.
- **Static limitations:** pattern-based heuristics can produce false positives/negatives; test fixtures, examples and placeholders can match; short values masked as `<redacted>` are intentionally not elevated; only bytes read within the requested scan range/window are covered.

## 18. Generic strings extraction conventions (Phase 6A F1)

Phase 6A F1 makes `generic_strings_extract` secret-aware masked by default. The contract stays at `schemaVersion: 1` with no new evidence kinds, finding fields, result fields, target kinds, rules or dependencies; the tool keeps its arguments, byte scanning, `offset`/`length`, pattern filtering, truncation and `output.data` (`{ scannedBytes, returned, truncated, encoding, minLength }`) unchanged, and remains observation-only (`kind: "string.match"`, ids `generic_strings_extract:<n>`).

- **Default masking and markers (no raw-secret switch):** every extracted string passes through the shared redactor `redactSecretsInText(raw, { extendedAssignments: true })` (curated `SECRET_PATTERNS`, storage assignments, extended sensitive-key assignments, URL userinfo/sensitive query credentials, private-key blocks), with an adapter-local supplementary pass for escaped-quote/escaped-key assignments (e.g. JSON-escaped `\"...\"`, `{\"password\":\"...\"}`), sensitive assignments nested inside non-sensitive quoted/unquoted values (e.g. `Environment=API_TOKEN=...`, `data: "{\"password\":\"...\"}"`), and unterminated escaped-quote values (e.g. `password = \"secret`). When the string changes, `findings[].data` adds `redacted: true` and `secretPatternIds` (distinct shared pattern ids from `findSecretsInText(raw, { extendedAssignments: true })` in occurrence order, bounded to the shared pattern set; empty when only URL credentials or redaction-only benign sensitive-key assignments were masked). Redaction is conservative and follows the shared redaction mode: every non-placeholder value under a sensitive key is masked, including long benign identifier-like/same-key literals that detection-level noise filtering skips for `generic_secret_scan` findings (for example `auth: "authentication"` is masked in extract output with `redacted: true` and empty `secretPatternIds`). There is no CLI/MCP argument or environment variable to return raw secrets; `data.value`, `title`, `evidence.snippet` and evidence `source` labels are masked, while `offset` and `length` still locate the original raw bytes (unchanged by masking). Strings with no secret or sensitive-key assignment under the redaction policy are returned byte-for-byte unchanged with no `redacted`/`secretPatternIds` fields; detection-benign sensitive-key assignments are still conservatively masked.
- **Mask forms and bounds:** masked values use `maskSecret` (first 4 characters + `…` (U+2026) + last 2 characters when the raw value length is >= 10, otherwise `<redacted>`), private-key blocks collapse to `-----BEGIN ... PRIVATE KEY----- <redacted>`, and private-key body/END printable runs following a BEGIN header become `<redacted>` with `secretPatternIds: ["private-key"]` (tracked across runs before `minLength`/`pattern` filtering); for positive `offset`, a bounded prefix lookback of up to 64 KiB (plus 256-character marker lookahead) in the requested encoding (ASCII or UTF-16LE) resolves BEGIN/END block state across segment cuts (header/body/footer/mid-body segments all mask correctly, and runs after an END marker stay normal text), while a BEGIN header farther than the lookback cannot be identified. `title` uses the masked value truncated to 60 characters, `evidence.snippet` is the masked value bounded to <= 200 characters (`...` appended when truncated, with the `Snippet truncated to 200 characters.` note), and output is finalized by recursively re-masking every string field with the same secret-aware masker + `boundSnippetsInJsonValue(..., 200)`. Evidence source labels and open/`validateTarget` error labels redact secret-like path labels with the same extended policy.
- **Static limitations:** detection is deterministic static pattern matching over the shared detectors plus URL redaction (never validates or uses a secret, never makes network requests); false positives/negatives are possible; a BEGIN header farther than the 64 KiB positive-offset lookback cannot identify whether a body segment is inside a PEM block, and secrets split across non-printable separators or hidden in non-ASCII encodings (`utf16le` extracts ASCII code units but only shared text patterns apply) are not detected. Raw secrets must never appear in any result field, error payload, CLI `--json`/human output or MCP output; tests serialize the whole result and assert planted raw secrets never appear while masked values, markers and raw offsets/lengths are preserved.

## 19. Go binary tool conventions (Phase 7)

Phase 7 adds the local, read-only, offline `go-binary` adapter (`id: "go-binary"`, `externalTools: []`, `detect: () => 0`) and tool `go_binary_audit` on target kind `go-binary` (`source` omitted = `file`, single regular file, `requiresExplicitKind: true`) plus the built-in `go-binary` rule pack (version `1.0.0`, 5 rules). The contract stays at `schemaVersion: 1`: no new evidence kinds, finding fields, result fields or target source types are added; existing `file` evidence is reused. The additive rule-layer changes are three fact kinds (`go-binary.buildinfo` / `GoBinaryBuildInfoFactData`, `go-binary.build-setting` / `GoBinaryBuildSettingFactData`, `go-binary.module` / `GoBinaryModuleFactData`; 32 `FACT_KINDS` total), 5 new rules (6 packs / 147 rules total) and one new tool/target kind (9 tools across 8 target kinds). The adapter parses Go 1.18+ inline buildinfo in ELF (32/64-bit LE/BE), Mach-O (32/64-bit, including fat/universal per-slice) and PE32/PE32+ with bounded random-access reads only; it never disassembles, inspects symbols/DWARF/pclntab, executes the target, invokes external tools (`go version -m`/`strings`/`objdump`/`readelf`/`otool`), connects to the network, writes files or modifies the target. Pre-Go 1.18 pointer layouts, wasm, Plan 9, XCOFF, packed binaries, other containers, malformed/truncated files and oversized buildinfo blobs fail with `TARGET_REJECTED` + actionable hint (never a silent empty result).

### Tool arguments (`go_binary_audit`)

Draft 2020-12 object schema with `additionalProperties: false`; no `target` or `kind` properties.

| Argument     | Type / bounds                              | Default   | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------ | ------------------------------------------ | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `maxModules` | integer 1..5000                            | `1000`    | Maximum module/replace records collected from the inline modinfo (independent 1-based `go_binary_audit:obs:module-<n>` per parseable slice). Reaching the cap stops module collection, sets `data.truncated: true` and adds an explicit run limitation mentioning `maxModules`.                                                                                                                                                                                     |
| `rules`      | string or array of 1..50 non-empty strings | (omitted) | Rule selection: omitted/`"default"` runs all 6 built-in packs / 147 rules (`go-binary` matches this tool's `go-binary.*` facts and appends conclusions), `"none"` returns observations only (`rulePacks: []`, `rulesEvaluated: 0`, `rulesMatched: 0`), a pack id (`"go-binary"`), rule id or array selects a subset; unknown selectors raise `INVALID_ARGUMENT` with pack names/counts in `hint` and full ids in `details.availablePacks`/`details.availableRules`. |

Static limits (not arguments): buildinfo blob budget 4 MiB (`DEFAULT_MAX_BUILDINFO_BYTES`), bounded magic fallback scan 64 MiB (`DEFAULT_MAX_FALLBACK_SCAN_BYTES`), parser field cap 4096 (`DEFAULT_MAX_FIELD_LENGTH`), adapter output field/path cap 200 characters, snippet <= 200 characters, at most 2000 observations and 50 `parseErrorDetails` entries per run; cap hits set `data.truncated: true` and add run limitations. Bounded container hardening caps malformed ELF section header entries/tables (`MAX_ELF_SECTION_ENTRY_SIZE=1024`, `MAX_ELF_SECTION_TABLE_BYTES=1048576`) and a single Mach-O segment load command read (`MAX_MACHO_SEGMENT_COMMAND_BYTES=1048576`) before reading them; unknown modinfo record verbs and arbitrary PE section names never appear raw in `parseErrors`, errors or details (safe byte lengths/section indexes/whitelisted names only).

### Observations, evidence and redaction

- **Deterministic order and ids:** observations come first, then optional rule conclusions. For a single-image container (ELF, Mach-O, PE) ids are `go_binary_audit:obs:buildinfo`, then `go_binary_audit:obs:setting-<n>` (1-based setting order in modinfo), then `go_binary_audit:obs:module-<n>` (1-based module-record order: main, dependency and replace records in modinfo order). For fat/universal Mach-O every parseable slice is parsed in fat table order; the primary (first parseable) slice uses the unsuffixed ids above and additional parseable slices use `go_binary_audit:obs:slice-<sliceIndex>-buildinfo` / `slice-<sliceIndex>-setting-<n>` / `slice-<sliceIndex>-module-<n>`. Skipped slices produce no observations and are recorded in `data.parseErrors`/`data.parseErrorDetails`, `data.slices` and limitations.
- **Observation kinds and data:**
  - `go-binary.buildinfo`: `{ container (elf | macho | macho-fat | pe), format (elf | macho | pe), bits (32 | 64), endianness (little | big), sliceIndex (number or null), arch (string or null), section (bounded safe label or null for fallback scan), sectionSource (named-section | fallback-scan), sectionOffset (absolute containing section start), fileOffset (absolute buildinfo magic), length (bytes consumed from magic through parsed buildinfo/modinfo), toolchain (bounded/redacted), modinfoPresent, packagePath (bounded/redacted or null), mainModulePath (bounded/redacted or null), moduleCount, dependencyCount, replaceCount, buildSettingCount, hasTrimpath, vcsRevisionPresent, vcsModified (boolean or null), truncated }`.
  - `go-binary.build-setting`: `{ key, value }` (both bounded <= 200 and secret-redacted/masked).
  - `go-binary.module`: `{ role (main | dependency | replace), path, version, sum (string or null), replaced, replacesPath (string or null), replacesVersion (string or null), localPath, truncated }` (all string fields bounded <= 200 and secret-redacted/masked; local filesystem replace targets are masked with the shared `maskSecret` form while `localPath: true` preserves classification).
- **Evidence:** every observation carries at least one `kind: "file"` evidence entry with `source` = redacted single-file basename, `offset`/`length` = absolute byte range in the target file (`go_binary_audit` buildinfo observation uses the magic-through-consumed-data range; setting/module observations use the parser record line range), a `snippet` bounded <= 200 characters after redaction (buildinfo uses a safe descriptive summary, never raw binary bytes; setting/module snippets are redacted record text), a bounded redacted `note` <= 200 characters, and `extra = { container, slice? (fat Mach-O slice index), section, sectionSource, sectionStart (absolute containing section start), sectionOffset (record offset relative to section start), record (buildinfo | build-setting | mod | dep | replace) }` plus `keyOffset`/`valueOffset` for build settings and `pathOffset`/`versionOffset`/`sumOffset` for modules (buildinfo also carries `fileOffset`). Offsets/lengths are absolute file byte ranges and must be verifiable by re-reading the target file.
- **Fact bindings and F6:** one `RuleFact { kind: observation.kind, observationId: id, data: observation.data }` exists per observation. `go-binary` rule conclusions keep `data` deep-equal to the matched observation data (the fact payload is the observation data) and copy the backing observation's evidence.
- **Secret handling:** build settings (for example `-ldflags -X ...=secret` or `custom.password=...`), module paths/versions/sums, URL credentials and replace local paths may contain secrets or internal paths. All data fields, snippets, notes, titles, summaries, limitations, `meta.target.path` and `WardError` messages/hints/details are redacted with `redactSecretsInText`/`redactSecretsInJsonValue` using `{ extendedAssignments: true }` and bounded; raw values never appear in any result field. Redaction is pattern-based and not a full secret scanner; use `generic_secret_scan` for classified secret checks on the same file.
- **Parse errors and truncation:** malformed/unknown modinfo records and skipped slices increment `data.parseErrors` and produce at most 50 bounded redacted `data.parseErrorDetails` entries (`{ sliceIndex (number or null), code, offset, length, sectionOffset (number or null), message (redacted, <= 200) }`), plus a run limitation naming the count; exceeding 50 details sets `data.truncated: true`. Missing modinfo still emits the buildinfo observation with `modinfoPresent: false` and a limitation; missing-trimpath/vcs.missing rules require `modinfoPresent: true`. Fallback-scan location adds a limitation. Reaching `maxModules`, byte/field budgets, observation cap (exact limitation `Observation limit (2000) reached; remaining findings were not recorded.`) or detail cap sets `data.truncated: true` and adds limitations; truncated output is not proof that omitted records/issues do not exist.

### `output.data`, `summary` and errors

```json
{
  "targetKind": "go-binary",
  "container": "elf",
  "sliceIndex": null,
  "buildInfoFound": true,
  "toolchain": "go1.22.1",
  "moduleCount": 7,
  "dependencyCount": 4,
  "replaceCount": 2,
  "buildSettingCount": 14,
  "observations": { "buildinfo": 1, "settings": 14, "modules": 7 },
  "parseErrors": 0,
  "parseErrorDetails": [],
  "truncated": false,
  "maxModules": 1000,
  "rulePacks": [
    { "id": "website", "version": "1.1.0" },
    { "id": "frontend", "version": "1.0.0" },
    { "id": "electron", "version": "1.0.0" },
    { "id": "server-config", "version": "1.0.0" },
    { "id": "generic-secrets", "version": "1.0.0" },
    { "id": "go-binary", "version": "1.0.0" }
  ],
  "rulesEvaluated": 147,
  "rulesMatched": 1
}
```

- `output.data` fields: `targetKind: "go-binary"`, `container`, `sliceIndex` (primary fat Mach-O slice index or `null`), `buildInfoFound`, `toolchain`, `moduleCount`, `dependencyCount`, `replaceCount`, `buildSettingCount` (these primary-slice counts/toolchain mirror the top-level buildinfo data), `observations: { buildinfo, settings, modules }` (emitted observation counts across all parseable slices, capped at 2000 total), `parseErrors`, `parseErrorDetails`, `truncated`, `maxModules`, optional `slices` (fat Mach-O only: `{ sliceIndex, arch, parseable, toolchain, moduleCount, dependencyCount, replaceCount, buildSettingCount, parseErrors, skippedReason }`), `rulePacks: [{ id, version }]`, `rulesEvaluated`, `rulesMatched`. `rules: "none"` yields `rulePacks: []`, `rulesEvaluated: 0`, `rulesMatched: 0`.
- `output.summary` is a deterministic sentence with container, section, buildinfo file offset/length, toolchain, module/dependency/replace/setting/parse-error counts, truncation, selected rule packs, rules evaluated/matched and conclusion count.
- Errors: runner-level checks raise `TARGET_NOT_FOUND` for missing paths and `TARGET_NOT_A_FILE` for directories; `validateTarget`/`execute` map unreadable files, unsupported containers (wasm/Plan 9/XCOFF), pre-Go 1.18 pointer layouts, malformed/truncated containers or buildinfo, missing buildinfo and buildinfo larger than 4 MiB to `TARGET_REJECTED` with an actionable hint and `details { target, path, kind, reason, reasonDetail?, format?, offset?, length?, limit? }`; invalid arguments (including `maxModules` outside 1..5000, unknown `rules`, extra properties) raise `INVALID_ARGUMENT`. Error messages/hints/details and target labels are secret-redacted and bounded.

### Rule pack (`go-binary` v1.0.0, 5 rules, all unverified heuristics)

| Rule id                            | Kind                               | Severity | CWE      | Confidence | Verification | Applies to / matches                                                                                                                 |
| ---------------------------------- | ---------------------------------- | -------- | -------- | ---------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------ |
| `go-binary.toolchain.old`          | `go-binary.toolchain.old`          | low      | CWE-1395 | 0.6        | unverified   | `go-binary.buildinfo` with parseable `toolchain` older than Go 1.22 (major/minor < 1.22; devel/gccgo/tinygo/unparseable not matched) |
| `go-binary.build.missing-trimpath` | `go-binary.build.missing-trimpath` | low      | CWE-200  | 0.6        | unverified   | `go-binary.buildinfo` with `modinfoPresent === true` and `hasTrimpath === false`                                                     |
| `go-binary.vcs.modified`           | `go-binary.vcs.modified`           | low      | CWE-1357 | 0.7        | unverified   | `go-binary.buildinfo` with `vcsModified === true`                                                                                    |
| `go-binary.vcs.missing`            | `go-binary.vcs.missing`            | low      | CWE-1357 | 0.6        | unverified   | `go-binary.buildinfo` with `modinfoPresent === true` and `vcsRevisionPresent === false`                                              |
| `go-binary.replace.local-path`     | `go-binary.replace.local-path`     | medium   | CWE-1357 | 0.65       | unverified   | `go-binary.module` with `role === 'replace'` and `localPath === true`                                                                |

- All rules are pure heuristic build-metadata checks (no CVE/vulnerability matching, no exploitability claims) with non-empty `cwe`, `severity`, `remediation`, `verification`, `limitations` and `tags`, return `null` for malformed/missing fact fields, cite the backing observation id in `references`, copy its evidence, and produce conclusion data deep-equal to the matched observation data. Old-toolchain baseline (< Go 1.22) is documented in the rule description/limitations and updated only with a pack version bump; local replace paths are masked before output.
- **Testing:** ELF32/64 LE/BE, Mach-O, fat Mach-O (multiple/skipped slices) and PE32/PE32+ fixtures are synthesized at test runtime; tests verify evidence offsets by re-reading files, deterministic order, `rules` selection/unknown ids, `maxModules`/observation/detail caps, parse errors, full-result redaction across library/CLI `--json`/human/MCP, target errors, read-only mtime/hash, offline AST guard (adapter + rule file) and PR 7-1 QA regressions (unknown modinfo verb/PE section-name redaction and bounded ELF/Mach-O reads).
