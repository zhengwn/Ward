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

| Object / field     | Required               | Type        | Rules                                                                                                                                                                      |
| ------------------ | ---------------------- | ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `meta.target`      | yes                    | `TargetRef` | See below.                                                                                                                                                                 |
| `meta.tool`        | yes                    | string      | Tool name (non-empty, contains a non-whitespace character), e.g. `generic_strings_extract`.                                                                                |
| `meta.adapter`     | yes                    | string      | Adapter id (non-empty), e.g. `generic-strings`.                                                                                                                            |
| `meta.timestamp`   | yes                    | string      | ISO-8601 UTC timestamp matching `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,3})?Z$` and parseable by `Date.parse`; e.g. `2026-12-31T01:25:00.000Z`. |
| `meta.wardVersion` | yes (result meta only) | string      | Ward package version, e.g. `0.1.0`.                                                                                                                                        |
| `meta.durationMs`  | yes (result meta only) | number      | Non-negative finite wall-clock duration in milliseconds.                                                                                                                   |
| `target.path`      | yes                    | string      | Target locator (non-empty): absolute resolved path for file/directory targets, or the URL for URL targets.                                                                 |
| `target.kind`      | yes                    | string      | Target kind id handled by the adapter, e.g. `generic-file` (non-empty).                                                                                                    |
| `target.adapter`   | yes                    | string      | Owning adapter id (non-empty); MUST equal `meta.adapter` (validated semantic rule, §8).                                                                                    |
| `target.sizeBytes` | no                     | integer     | Non-negative integer byte size (set for file targets; omitted for directory and URL targets).                                                                              |
| `target.sha256`    | no                     | string      | Lowercase hexadecimal SHA-256 of the whole target: `^[0-9a-f]{64}$` (set for file targets; omitted for directory and URL targets).                                         |

`FindingMeta` is the same as `ResultMeta` without `wardVersion` and `durationMs`. Every finding's `meta` MUST equal the result `meta` for `target` (deep JSON equality), `tool`, `adapter` and `timestamp`, so it is identical across findings of one result; the runner stamps it from the result context. Both meta-consistency MUSTs are validated semantic rules (§8).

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

| Field      | Required | Type    | Rules                                                                                                                                                                                                                                                                                                                        |
| ---------- | -------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind`     | yes      | enum    | One of `file`, `string`, `address`, `json`, `location`, `http`, `tls` (§6).                                                                                                                                                                                                                                                  |
| `source`   | yes      | string  | Non-empty target path (or sub-source, e.g. "package.json inside the asar"), URL for `http` evidence, or `host:port` for `tls` evidence, that this evidence points at.                                                                                                                                                        |
| `offset`   | no       | integer | Inclusive byte offset in the target, `>= 0` (bytes, not characters). Not applicable to `http`/`tls` evidence (allowed by the shared shape).                                                                                                                                                                                  |
| `length`   | no       | integer | Byte length of the referenced bytes, `>= 0`. Not applicable to `http`/`tls` evidence (allowed by the shared shape).                                                                                                                                                                                                          |
| `address`  | no       | string  | Instruction or virtual address as hex: `^0x[0-9a-fA-F]+$`, e.g. `"0x401000"`.                                                                                                                                                                                                                                                |
| `location` | no       | object  | `{ line, column }` — **both required**, 1-based integers `>= 1`; for text targets. Not applicable to `http`/`tls` evidence.                                                                                                                                                                                                  |
| `snippet`  | no       | string  | Raw excerpt backing the finding (bounded for very long strings; `generic-strings` uses first 200 chars + `...`). For `http` evidence a bounded raw header/body excerpt (root status + selected headers, plus up to 200 chars of normalized body only when `directoryListing` is true); for `tls` evidence a bounded summary. |
| `note`     | no       | string  | Human-readable explanation of what this evidence shows.                                                                                                                                                                                                                                                                      |
| `extra`    | no       | object  | Extra tool-specific JSON-serializable details. For `http`/`tls` evidence, the structured details of the exchange/handshake.                                                                                                                                                                                                  |

Every finding MUST have at least one `Evidence`. Unknown properties inside `Evidence` or `location` are rejected. The base `Evidence` shape is unchanged for the Phase 1 kinds; `http` and `tls` reuse the same fields (`source` required; optional `snippet`, `note`, `extra`).

## 6. Evidence kinds

| Kind       | When to use                                                                     | Required fields beyond `kind` + `source` | Typical optional fields                                                                                       |
| ---------- | ------------------------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `file`     | Whole-file or byte-range reference (hash, header, region of a binary/file)      | —                                        | `offset`, `length`, `snippet`, `note`                                                                         |
| `string`   | A printable or decoded string located in the target (e.g. `generic-strings`)    | —                                        | `offset`, `length`, `snippet`, `note`                                                                         |
| `address`  | A virtual or instruction address (binary-analysis adapters)                     | — (SHOULD set `address`)                 | `address`, `length`, `note`, `extra`                                                                          |
| `json`     | A structured field in an extracted JSON/document object                         | —                                        | `location`, `snippet`, `note`, `extra`                                                                        |
| `location` | A line/column position in a text target                                         | — (SHOULD set `location`)                | `location`, `snippet`, `note`                                                                                 |
| `http`     | An HTTP request/response exchange (status, headers, redirect chain, body facts) | — (SHOULD set `snippet`/`extra`)         | `source` (URL), bounded `snippet`, `note`, `extra` (e.g. `{ method, status, finalUrl, redirectChain, cors }`) |
| `tls`      | A TLS handshake, certificate or weak-protocol probe fact                        | — (SHOULD set `snippet`/`extra`)         | `source` (`host:port`), bounded `snippet`, `note`, `extra` (e.g. `{ protocol, cipher, certificate }`)         |

`offset` and `length` are byte-based; `location.line` and `location.column` are 1-based; `address` is a `0x`-prefixed hex string. `source` identifies the target path or sub-source; for `http` evidence it is the request/final URL and for `tls` evidence it is `host:port`. For `http`/`tls`, keep `snippet` bounded and redact sensitive values (e.g. `Set-Cookie` values, `Authorization` headers); put structured facts in `extra`. URLs and Location values written to results have embedded userinfo removed (redirects whose Location carries credentials are blocked and never sent). TLS certificate `subject`/`issuer` strings are truncated to 512 characters, each SAN entry to 255 characters and at most 64 SAN entries are retained (truncated values end with `...`). Website tools accept only hostname scope entries (exact or `*.domain` wildcards); IPv6 literals such as `[::1]` are rejected (`INVALID_ARGUMENT` for scope, `TARGET_REJECTED` for the target). `offset`, `length`, `address` and `location` are not applicable to `http`/`tls` evidence but remain allowed by the shared `Evidence` shape. The Phase 1 kinds are unchanged.

## 7. Limitations

- Every finding `limitations` MUST be a non-empty array of non-empty strings (a string must contain a non-whitespace character).
- Result `limitations` MUST be a non-empty array of non-empty strings. The runner prepends the tool's static `ToolDescriptor.limitations` (in order, deduplicated) and appends tool-run limitations (e.g. generic-strings truncation).
- When a finding draft omits `limitations` (or gives an empty array), the runner fills it with the tool's static limitations. The runner rejects findings that still lack evidence or data.

## 8. Hard validation rules

`validateToolRunResult(value)` enforces all of the following; `schema/ward-result.schema.json` mirrors every structural rule with `additionalProperties: false`. The validator also enforces the semantic rules JSON Schema cannot express: **unique finding ids**, **timestamp parseability** (`Date.parse` must not return `NaN`), **meta.target.adapter === meta.adapter**, **every finding meta equals the result meta** (target/tool/adapter/timestamp), and the **rule conclusion requirements** (a finding carrying `rule` must be a conclusion with `cwe`, `severity`, `remediation` and `verification`).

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
13. **Rule conclusions:** when `rule` is present, `findingType` MUST be `"conclusion"`, and `cwe` (non-empty), `severity`, `remediation` and `verification` MUST be present; the existing conclusion requirements (`confidence` and non-empty `references`) also apply. The JSON Schema mirrors this with an `if/then` conditional; `validateToolRunResult` reports semantic issues such as `rule conclusions require severity`. Rule conclusion `references` MUST point at observation finding ids in the same result (enforced by the rule engine and its tests; the validator does not resolve reference ids globally because agent conclusions may reference observations from other results).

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

`deserializeResult` / `validateToolRunResult` additionally enforce the semantic rules the JSON Schema cannot express — **finding ids must be unique within a result**, `meta.target.adapter` must equal `meta.adapter`, every finding `meta` must equal the result `meta` (`target`, `tool`, `adapter`, `timestamp`), and **rule conclusions** must be conclusions with `cwe`, `severity`, `remediation` and `verification` — and check timestamp parseability. Use them when you need full conformance; use the JSON Schema alone for structural checks in other languages.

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

- **`schemaVersion`** is `1` for Ward 0.1.0. The security fields (`findingType`, `confidence`, `cwe`, `tags`, `verification`, `references`) are finalized in this unreleased contract. Phase 2 adds **additive optional** extensions on the same unreleased `schemaVersion: 1`: finding fields `severity`, `remediation` and `rule`, evidence kinds `http` and `tls`, and target-kind metadata `source` (`file`/`directory`/`url`). Phase 1 results remain valid and unchanged; future breaking changes MUST bump `schemaVersion`.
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
        "No semantic, cross-reference or disassembly analysis is performed; findings are raw string matches only."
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
        "No semantic, cross-reference or disassembly analysis is performed; findings are raw string matches only."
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
    "No semantic, cross-reference or disassembly analysis is performed; findings are raw string matches only."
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

- Directory targets (`web-frontend`, `electron-app`): `TargetRef` carries the absolute resolved `path`, the target `kind` and the owning `adapter`; `sizeBytes` and `sha256` MUST be omitted (there is no single file to hash).
- Single-file targets (`javascript-bundle`, `asar-archive`): regular file targets, so `TargetRef` includes `sizeBytes` and `sha256` as for any file target.
- Directory walks skip `.git`, `.hg`, `.svn`, `node_modules`, `.cache`, `.turbo`, `.parcel-cache`, `__pycache__` and `.venv`; symlinks are never followed (counted and reported in a limitation); over-size files are skipped without partial reads; `maxFiles`, `maxFileSizeBytes` and `maxTotalBytes` caps stop the scan with `truncated: true` in `data` plus an explicit run limitation. Unreadable files/directories are counted in `filesSkipped` and reported once as `Skipped N unreadable file(s) or director(ies).` without setting `truncated`. For ASAR targets, `maxAsarEntries` bounds examined entries, `maxAsarEntryBytes` bounds each entry, `maxFiles` bounds scanned entries and `maxTotalBytes` bounds cumulative read bytes; hitting any cap stops before exceeding it, counts remaining entries in `asarEntriesSkipped`, sets `truncated: true` and adds a limitation naming the cap.

### Evidence sources

- `source` is the path relative to the target root with forward slashes (e.g. `src/main.js`, `config/.env.production`); for single-file targets it is the file basename (e.g. `app.js`). Labels are secret-redacted everywhere they appear (title, `data.file`, evidence `source`/notes, limitations, summary; e.g. a file named `AKIAZ7Q2XK9MPL4RTUVW.js` appears as `AKIA…VW.js`).
- ASAR entries use `<archive basename>:<entry path>` (e.g. `app.asar:dist/main.js`); the location is inside the entry content (1-based line/column) and snippets are bounded.
- Source-map embedded sources use `<map relative path> → <sources[i]>` (bounded); map bodies are never dumped.
- Existing evidence kinds are reused: `location` for text matches (`location { line, column }` 1-based, bounded secret-redacted `snippet` <= 200 characters after redaction/masking, `note` describing the check), `json` for `package.json` facts (`extra.keyPath`), `file` for app-level facts (one entry per relevant file), and `string` where appropriate. No raw source-map body, archive dump or full file content is included in evidence.

### Secret redaction (mandatory)

- Raw secret values MUST NOT appear in any result field: not in `evidence` (`data`/`snippet`/`note`/`extra`), not in finding `data`/`summary`/`limitations`, not in `result.data`, and not in run limitations. All snippets, notes and fact payloads containing file text are passed through `redactSecretsInText()` (`src/adapters/shared/secrets.ts`) before being emitted. `redactSecretsInText()` also strips URL userinfo and replaces sensitive query-parameter values (`token`, `access_token`, `api_key`, `apikey`, `key`, `secret`, `auth`, `password`, `signature`, `sig`, `credential`, ...) with `<redacted>`; the same redaction is applied to titles, `data.file`, evidence `source`/notes, limitations, summary, ASAR `<archive>:<entry>` labels and source-map labels so secret-like filenames never appear raw (e.g. `AKIAZ7Q2XK9MPL4RTUVW.js` appears as `AKIA…VW.js`). Frontend/Electron tool output is recursively sanitized (`redactSecretsInJsonValue()`) before returning, and `snippet` fields are bounded again after redaction/masking so replacement text can never push a snippet past 200 characters (truncated values end with `...`). `WardError` `message`/`hint`/`details` raised by the local adapters redact secret-like path, ASAR entry and file labels as well, so secret-like filenames never appear raw in error output.
- Only masked values are reported: `maskSecret(raw)` returns the first 4 characters + `…` (U+2026) + the last 2 characters when the raw value length is >= 10, otherwise `<redacted>`; blank values are `<redacted>`. Private-key blocks collapse to their `-----BEGIN ... PRIVATE KEY-----` header followed by `<redacted>`; the key body and `END` line are never emitted.
- Curated detectors (`SECRET_PATTERNS`, scanned in order): private-key block (unbounded body through the `END` marker or end of input, so very long single-line keys are fully scrubbed), AWS access key id, Google API key, Stripe live secret key, GitHub token, Slack token, JWT, and generic quoted assignments for listed key names (including `token`, `jwt`, `auth`, `credential`, `access_token`, `refresh_token`, `api_key`, ...) with values of length >= 12, plus `localStorage`/`sessionStorage` quoted-literal assignments under sensitive key names in `setItem(key, "value")`, dot (`localStorage.token = "..."`) and bracket (`sessionStorage["token"] = "..."`) forms, with optional `window.`/`globalThis.` prefixes. Storage assignments mask literals of ANY length (short values become `<redacted>`); obvious placeholders such as `changeme`, `your_`, `example`, `placeholder`, `<...>`, `redacted`, `undefined`, `null`, `process.env`, `xxx` and `****` are skipped, and generic assignments additionally skip benign identifier-like values (plain lowercase words, dotted identifiers such as `document.cookie`, lowercase hyphenated words). Overlapping matches keep the higher-priority (earlier) pattern. Detectors only match text; they never validate or use secrets and never make network requests.
- Secret scanning runs in a single linear pass (`scanSecretsInText()`): private-key spans and repeated unterminated `-----BEGIN ... PRIVATE KEY-----` headers are collected and merged in linear time, and adjacent unclosed headers separated only by whitespace collapse into one finding. Secret findings are capped at 1000 per run. When merging or the cap changes the emitted findings, `data.truncated` is `true` and an explicit run limitation is added.
- Secret findings remain observations (`findingType: "observation"`) backed by the matching fact (`frontend.secret` / `electron.secret`) and, when rules are enabled, rule-backed conclusions cite those observation ids and copy the redacted evidence. Output JSON MUST be free of every raw secret value; tests serialize the whole result and assert this.

### Finding data and determinism

- Tool observations use deterministic ids (`<tool>:obs:<group>-<n>`) and normalized facts declared in `src/rules/facts.ts` (`FACT_KINDS.FRONTEND_*`, `FACT_KINDS.ELECTRON_*`).
- `output.data` reports `targetKind`, `filesScanned`, `filesSkipped`, `bytesRead`, `truncated`, per-group observation counts, selected `rulePacks`, `rulesEvaluated` and `rulesMatched`; Electron ASAR scans additionally report `asarEntriesScanned` / `asarEntriesSkipped` (`null` for directory targets).
- Local frontend/Electron tools are read-only and offline: no network requests, no JavaScript execution and no archive extraction to disk.
