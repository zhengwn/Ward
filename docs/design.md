# Ward — Technical Design

**Status:** Phase 1 (Ward 0.1.0, result contract `schemaVersion: 1`) plus Phase 2 Option A (shipped): additive contract extensions (`severity`, `remediation`, `rule`, evidence kinds `http`/`tls`), target sources (`file`/`directory`/`url`), the pure rule layer in `src/rules/`, the `website` adapter (`website_audit`, `website_tls_audit`) and the built-in `website` rule pack (25 rules). Phase 3 (Web frontend + Electron) and later server-config / mobile / native toolchains remain planned (see [phase2-analysis.md](phase2-analysis.md) and §6). This document describes the architecture by Ward's layers, states what ships, and lays out the adapter and skill roadmap. Normative field-level rules live in [evidence-contract.md](evidence-contract.md); the structural contract is [ward-result.schema.json](../schema/ward-result.schema.json).

## 1. Positioning, goals and non-goals

### 1.1 "REA for security"

Ward is a **security analysis toolkit for coding agents** — an MCP server plus a CLI with a shared core. It borrows the _architecture idea_ of REA (an MIT-licensed TypeScript MCP + CLI analysis toolkit with pluggable targets and an evidence model): pluggable **target adapters**, a shared **evidence model**, and **dual CLI/MCP entry points** over one core. Ward is self-built; it does not fork or copy REA code. "REA for security" is a positioning shorthand for the three-layer shape: tool surface, methodology skill, evidence contract.

### 1.2 Goals

1. Let coding agents (and humans) run **evidence-first security analysis** on local files/directories and (for Phase 2 website tools) explicitly scoped URLs: triage unknown binaries, extract strings with byte-accurate evidence, inspect artifacts and audit authorized web targets.
2. Make every finding **independently verifiable**: evidence (source + offset/length/address/snippet, or bounded HTTP/TLS evidence) + limitations + meta, with security semantics (`findingType`, `confidence`, `cwe`, `tags`, `verification`, `references`, and for rule findings `severity`, `remediation`, `rule`).
3. Provide **one shared core** (`runTool`) used by both the CLI and the MCP server, so behaviour cannot drift between surfaces.
4. Keep the tool surface **agent-guiding**: every tool declares a JSON Schema `inputSchema`, a `returns` description, a purpose/usage `description` and static `limitations`.
5. Ship a **stable, canonical JSON contract** (`ToolRunResult`, `schemaVersion: 1`) that third parties can validate.
6. Fail **loudly and actionably**: no silent degradation, no "best effort" results when a prerequisite is missing.
7. Stay **read-only**: no tool modifies the target or machine state. File/directory tools stay local; Phase 2 website tools make scoped, read-only GET/HEAD network requests only against an explicit scope allow-list (§8).

### 1.3 Non-goals

- Multiple production adapters beyond `generic-strings` in Phase 1; Phase 2 Option A adds the `website` adapter only (see §6 roadmap). Web frontend, Electron, server-config baseline, mobile and native toolchains remain later phases.
- Native-binary / Ghidra / jadx / ilspycmd integration (the registry and runner already model external tools; no adapter uses them yet).
- GUI or web UI.
- npm publish (`package.json` is `private: true`; run from source via `node dist/...`).
- Windows service packaging, remote/daemon mode, multi-target batch orchestration.
- Any feature whose purpose is DRM, license/anti-cheat bypass or unauthorized access.

### 1.4 Design principles

| Principle                     | Meaning in the codebase                                                                                                                                                                                                                                                                          |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Evidence-first**            | Every finding carries `evidence[]` (≥ 1), non-empty `limitations[]` and `meta`; `validateToolRunResult` rejects anything else.                                                                                                                                                                   |
| **No silent degradation**     | Missing targets, bad arguments, unknown tools/kinds and missing external tools raise a `WardError` with a `code`, a `hint` and `details`. Adapters never return "best effort".                                                                                                                   |
| **Observation vs conclusion** | Collection tools emit verifiable facts (`observation`); rule-scan tools may emit rule-backed `conclusion` findings via the pure rule layer carrying `rule` metadata, `cwe`, `severity`, `remediation`, `verification`, `confidence` and same-result `references`. Agent conclusions omit `rule`. |
| **Read-only**                 | `ToolDescriptor.readOnly` must be `true`; the registry rejects anything else. No tool modifies the target or machine state; website tools only issue scoped GET/HEAD requests.                                                                                                                   |
| **Single shared core**        | CLI and MCP only parse their surface and call `runTool`; no tool logic is duplicated in `src/cli/` or `src/mcp/`.                                                                                                                                                                                |
| **Stable canonical JSON**     | CLI `--json`, MCP `structuredContent` and the library serialize through `serializeResult()` (sorted keys, no whitespace).                                                                                                                                                                        |
| **Local merge gate**          | `npm run build && npm run check` is the merge requirement; CI runs only on release published / manual `workflow_dispatch`.                                                                                                                                                                       |
| **Authorized-use compliance** | Ward is only for legal, authorized security research, education, interoperability, CTF and debugging software you own (§8).                                                                                                                                                                      |

## 2. Architecture overview

```text
                    coding agents (MCP clients, CLIs)  /  humans
                                     │
                    ┌────────────────┴─────────────────┐
                    │  Layer 2 — Skill methodology     │
                    │  skills/ward/SKILL.md            │
                    │  + references/                   │
                    │  when, how, cite, compliance     │
                    └────────────────┬─────────────────┘
                                     │ guidance (read before running tools)
                    ┌────────────────┴─────────────────┐
                    │  Layer 1 — MCP tool surface      │
                    │  CLI "ward"      MCP stdio srv   │
                    │  src/cli/main.ts src/mcp/server.ts│
                    └────────────────┬─────────────────┘
                                     │ both call runTool(request, options?)
                    ┌────────────────┴─────────────────┐
                    │  Core runtime (src/core)         │
                    │  runner → registry → catalog     │
                    │  args (Ajv)   errors (WardError) │
                    └────────────────┬─────────────────┘
                                     │ TargetAdapter.execute(tool, ctx)
                    ┌────────────────┴─────────────────┐
                    │  Adapters (src/adapters)         │
                    │  generic-strings (Phase 1)       │
                    │  website (Phase 2 Option A)      │
                    │  js / electron / config / …      │ (later)
                    └───────┬──────────────────┬───────┘
                            │ observations     │ normalized facts
                            │                  ▼
                            │   ┌──────────────────────────────┐
                            │   │ Rule layer (src/rules)       │
                            │   │ evaluateRules(facts) →       │
                            │   │ rule-backed conclusions      │
                            │   │ pure: no I/O, no network     │
                            │   └──────────────────────────────┘
                            │ read-only access
                  target file / directory / scoped URL

  Layer 3 — Evidence contract spans every output above:
  ToolRunResult (src/core/types.ts, src/core/evidence.ts)
  → serializeResult() canonical JSON → schema/ward-result.schema.json
  → validateToolRunResult() mirrors schema + semantic rules
    (unique finding ids, meta.target.adapter === meta.adapter, finding meta === result meta)
```

The **catalog** (`src/core/catalog.ts`) turns the registry into the JSON shapes served by `ward targets --json`, `ward tools --json` and MCP `tools/list`. The **runner** (`src/core/runner.ts`) is the only path from a tool request to a `ToolRunResult`.

## 3. Layer 1 — MCP tool surface

### 3.1 Current state

- `generic-strings` adapter with one tool `generic_strings_extract`, target kind `generic-file`, zero external tools.
- `website` adapter with tools `website_audit` and `website_tls_audit`, target kind `website` (`source: "url"`), zero external tools, and the built-in `website` rule pack (Phase 2 Option A).
- Registry with static built-in registration plus a dynamic `AdapterPluginLoader` hook (`registerLoader` / `loadPlugins`).
- Shared runner implementing the pipeline in §3.4.
- CLI at `src/cli/main.ts` → `dist/cli/main.js`, bin `ward`.
- MCP stdio server at `src/mcp/server.ts` → `dist/mcp/server.js`.
- Catalog helpers `listTargets()` and `listTools(selector?)`.

### 3.2 Interfaces and files

#### `TargetAdapter` (`src/core/types.ts`)

| Member           | Type                                                                    | Meaning                                                                                                                                                                        |
| ---------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `id`             | `string`                                                                | Stable adapter id, `/^[a-z0-9-]+$/`, globally unique (e.g. `generic-strings`).                                                                                                 |
| `name`           | `string`                                                                | Human-readable name (non-empty).                                                                                                                                               |
| `description`    | `string`                                                                | What the adapter analyzes (non-empty).                                                                                                                                         |
| `targetKinds`    | `TargetKind[]`                                                          | ≥ 1 target kinds `{ id, label, description, source? }`; kind ids `/^[a-z0-9-]+$/`, globally unique. `source` is optional: `file` (default when omitted), `directory` or `url`. |
| `externalTools`  | `ExternalTool[]`                                                        | External executables the adapter may require (may be `[]`).                                                                                                                    |
| `tools`          | `ToolDescriptor[]`                                                      | ≥ 1 tools; tool names globally unique across adapters.                                                                                                                         |
| `detect?`        | `(input: { path, raw }) => number \| Promise<number>`                   | Optional auto-detection heuristic: 0 = cannot handle, 1 = certain.                                                                                                             |
| `validateTarget` | `(input: TargetInput) => TargetValidation \| Promise<TargetValidation>` | Checks the target is acceptable; failure is a `WardError` (never a silent "ok").                                                                                               |
| `execute`        | `(tool: string, context: ToolContext) => Promise<ToolOutput>`           | Runs the tool; throw `WardError` for expected failures.                                                                                                                        |

`TargetInput` = `{ path (locator: absolute resolved path for file/directory targets, or URL for url targets), kind, raw (original user string; may be a URL) }`.
`ToolContext` = `{ target: TargetRef, args: JsonObject (validated, defaults applied), timestamp (ISO-8601 UTC shared with result meta), signal? }`.
`ToolOutput` = `{ findings: FindingDraft[], limitations?, summary?, data? }`.

#### `ToolDescriptor`

| Field         | Type         | Requirement                                                                                                                                                                                                                   |
| ------------- | ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `name`        | `string`     | MCP-safe `/^[a-z0-9_]+$/`, unique across all adapters (e.g. `generic_strings_extract`).                                                                                                                                       |
| `description` | `string`     | Non-empty, agent-guiding: purpose + when to use.                                                                                                                                                                              |
| `returns`     | `string`     | Non-empty: finding `data` shape, `output.data` fields and `summary`.                                                                                                                                                          |
| `inputSchema` | `JsonSchema` | JSON Schema **draft 2020-12** object with `type: "object"`; must compile with Ajv 2020-12 (omit `$schema` or set the 2020-12 meta-schema; other dialects such as draft-07 are rejected); must NOT declare `target` or `kind`. |
| `limitations` | `string[]`   | Non-empty array of non-empty strings; always appended to the result.                                                                                                                                                          |
| `readOnly`    | `boolean`    | Must be `true` in Phase 1.                                                                                                                                                                                                    |

#### Supporting types

- `TargetKind` = `{ id, label, description, source? }`; `source` ∈ `"file" | "directory" | "url"`, omitted means `file` so existing catalogs are unchanged.
- `TargetRef` = `{ path (locator: absolute resolved path for file/directory targets, or URL for url targets), kind, adapter, sizeBytes?, sha256? }` — stamped by the runner; `sizeBytes`/`sha256` are set for file targets and omitted for directory/URL targets.
- `ExternalTool` = `{ name (executable on PATH), purpose, installHint, required }`.
- `FindingDraft` = finding fields without `meta`; `id` and `findingType` optional (`findingType` defaults to `"observation"`; the runner generates `id` = `<tool>:<index+1>` when omitted); `limitations` fall back to the tool's static limitations when omitted/empty; optional `severity`, `remediation` and `rule` are passed through by the runner (§5).
- `AdapterPluginLoader` = `{ id, load(): Promise<TargetAdapter[]> }`.
- `RunRequest` = `{ target, tool, kind?, args? }`; `RunOptions` = `{ registry?, now?, version?, hasExternalTool? }`.
- `WardError` (`src/core/errors.ts`) — `code`, `message`, optional `hint`/`details`, derived `exitCode`, `toJSON(): ErrorPayload`.

#### Catalog

`src/core/catalog.ts`:

- `listTargets(registry?)` → `TargetCatalogEntry[]`: `{ kind: TargetKind, adapterId, adapterName, tools: string[], externalTools: ExternalTool[] }`, sorted by kind id.
- `listTools(registry?, selector?)` → `ToolCatalogEntry[]`: `{ tool: ToolDescriptor, adapterId, adapterName, targetKinds: TargetKind[], externalTools: ExternalTool[] }`, sorted by tool name. `selector` is a target kind id or adapter id (see §3.3).

These are the exact payloads behind `ward targets --json` (`{ "targets": [...] }`) and `ward tools [selector] --json` (`{ "tools": [...] }`).

### 3.3 Registry semantics (`src/core/registry.ts`)

- **Static built-in registration:** `src/adapters/index.ts` exports `builtinAdapters` (currently `[genericStringsAdapter]`), `createBuiltinRegistry()` and the lazily created process-wide `getDefaultRegistry()`. `createRegistry({ adapters?, loaders? })` builds an isolated registry for tests or plugins.
- **Registration is validated and atomic.** `register(adapter)` validates adapter id/name/description, ≥ 1 target kind with valid unique kind ids, label, description and optional `source` (`file`|`directory`|`url`; omitted means `file` and is omitted from the stored kind record), ≥ 1 tool with valid name, description, returns, `readOnly: true`, non-empty limitations, an object `inputSchema` that compiles with Ajv 2020-12 (JSON Schema draft 2020-12) and does not declare reserved properties `target`/`kind`, and `externalTools` entries with name/purpose/installHint and boolean `required`, with no duplicate names. All checks pass before anything is committed; violations throw `INVALID_ARGUMENT` with a hint and details.
- **Sorting:** adapters by id, target kinds by kind id, tools by tool name.
- **Catalog selectors:** `listTools(selector?)` returns all tools when no selector is given. A selector matching a **target kind id takes precedence** over an adapter id; otherwise an adapter id selects that adapter's tools. An unknown selector throws `INVALID_ARGUMENT` listing available kinds and adapters.
- **Dynamic plugin hook:** `registerLoader(loader)` validates `{ id, load() }` and unique loader ids; `loadPlugins()` runs each registered loader **once** (a completed loader is skipped, a running one is awaited, a failed one rethrows its stored error), expects an array of adapters and registers them. Loader failures are wrapped as `INTERNAL_ERROR` (with the loader id in details) unless they are already a `WardError`. Phase 1 does not auto-discover plugins; the hook is the extension point.
- **Adapter/kind resolution — `resolveForPath({ path, raw, kind? })`:**
  - If `kind` is given: unknown kind → `TARGET_UNSUPPORTED` with `knownKinds`; otherwise that kind's owning adapter is used.
  - Otherwise every adapter's `detect({ path, raw })` runs in parallel (adapters without `detect` score 0; non-finite scores normalize to 0). The highest score **> 0** wins; ties break by adapter id ascending. No candidate → `TARGET_UNSUPPORTED`. The chosen kind is the winning adapter's first declared `targetKinds[0]`.
  - A `WardError` thrown by `detect` is rethrown; any other error becomes `INTERNAL_ERROR` with the adapter id.
- **`generic-strings` detection score:** `0.1` — it accepts any regular file at low confidence, so future specialized adapters (which will score higher for their formats) automatically win auto-detection.

### 3.4 Runner pipeline (`src/core/runner.ts`)

`runTool(request, options?)` is the single shared runner used by CLI and MCP. Pipeline in exact order:

1. **Request validation** (`INVALID_ARGUMENT`): `request` must be an object; `target` non-empty string; `tool` non-empty string; `kind`, if present, a non-empty string; `args`, if present, a plain JSON object.
2. **Runtime options:** `registry` (default `getDefaultRegistry()`), `now` (default `() => new Date().toISOString()`), `version` (default `WARD_VERSION` = `0.1.0`), `hasExternalTool` (default `hasExecutableOnPath`, which scans `PATH` for an executable file; on Windows it tries `PATHEXT` extensions). All four are injectable for deterministic tests.
3. **Determine target source flow:** resolve an explicit kind via `registry.getTargetKind(kind)`. An explicit kind with `source: "url"` uses the URL flow; explicit `source: "directory"` uses the directory flow; otherwise (kind omitted, unknown, or file source) the file flow is used — except that a URL-like raw target (`^https?://`, case-insensitive) with kind omitted uses the URL flow.
4. **Locator preparation and target checks:** **file flow** — `path.resolve(target)`, then `fs.stat`: `ENOENT`/`ENOTDIR` → `TARGET_NOT_FOUND`; other stat errors → `TARGET_REJECTED`; not a regular file → `TARGET_NOT_A_FILE`. **directory flow** — `path.resolve(target)`, then `fs.stat` (same stat errors); a non-directory → `TARGET_REJECTED` ("is not a directory", hint to pass a directory path). **URL flow** — locator is `target.trim()`; no `path.resolve`, no `fs.stat`, no hashing.
5. **Resolve adapter + kind:** `registry.resolveForPath({ path: locator-or-resolved-path, raw, kind })` (`TARGET_UNSUPPORTED` on failure). In the URL flow, if kind was omitted and resolution picks a kind whose `source !== "url"` (or resolution finds no candidate), throw `TARGET_UNSUPPORTED` "No adapter can analyze this URL target" with known kinds in the hint and `{ target, knownKinds }` in details.
6. **`adapter.validateTarget({ path: locator, kind, raw })`:** `ok: false` propagates its `WardError` (or `TARGET_REJECTED` if it wasn't one); a thrown `WardError` is rethrown, any other throw becomes `TARGET_REJECTED` with the adapter id.
7. **Tool lookup on the resolved adapter:** if the adapter does not expose `request.tool`, throw `TOOL_NOT_FOUND` — message distinguishes "not available for target kind ..." (tool registered elsewhere) from "Unknown tool ..."; hint lists the adapter's available tools and suggests `ward tools <kind>`.
8. **Required external tools probe:** for each `adapter.externalTools` with `required === true`, call the probe (`hasExternalTool(name)`). Probe failure → `INTERNAL_ERROR`. Not found → `MISSING_EXTERNAL_TOOL` with `hint = installHint` and details `{ tool, purpose, installHint, adapter, requestedTool }`. **Never fall back** to a degraded mode.
9. **Argument validation** (`src/core/args.ts`): raw `args` (default `{}`) are JSON-cloned, validated with Ajv 2020-12 (`allErrors`, `useDefaults`, `strict`; JSON Schema draft 2020-12); schema defaults are applied to the clone. A tool `inputSchema` that declares another `$schema` dialect (e.g. draft-07) is rejected at registration with `INVALID_ARGUMENT` and an actionable hint. Invalid args → `INVALID_ARGUMENT` with `details: { tool, issues: [{ path, message }] }` and hint to run `ward tools`.
10. **TargetRef:** file flow streams the file through SHA-256 (`computeSha256`; read failures → `TARGET_REJECTED`) and builds `TargetRef { path: absolutePath, kind, adapter, sizeBytes, sha256 }`. Directory and URL flows build `TargetRef { path: locator, kind, adapter }` with no `sizeBytes`/`sha256`.
11. **`adapter.execute(tool, { target, args, timestamp })`:** `timestamp = now()`; a thrown `WardError` propagates; any other error becomes `TOOL_EXECUTION_FAILED` with `{ tool, adapter, cause }`.
12. **Finalize + validate:** `finalizeResult` checks `output` is a plain object with a `findings` array (`RESULT_INVALID`). Limitations = tool static limitations (in order, deduplicated) followed by `output.limitations`. Each draft: evidence must be a non-empty array and `data` must be present (`RESULT_INVALID`); `id` defaults to `<tool>:<index+1>`, explicit/duplicate ids are checked (`RESULT_INVALID`); `findingType` defaults to `observation`; finding limitations use the draft's non-empty limitations or fall back to the tool's static limitations; optional `summary`, `confidence`, `cwe`, `tags`, `verification`, `references`, `severity`, `remediation` and `rule` are copied; `meta` is stamped `{ target, tool, adapter, timestamp }`. Result `meta` = `{ target, tool, adapter, timestamp, wardVersion, durationMs }` (`durationMs` = rounded non-negative wall clock). Optional `summary`/`data` are copied from output. Finally `validateToolRunResult(result)` enforces the evidence contract (including rule conclusion requirements).

Any adapter bug that slips past these checks surfaces as `RESULT_INVALID` or `INTERNAL_ERROR` with actionable hints — never as a partial result.

### 3.5 Error model

Every expected failure crossing a Ward layer is a `WardError`: `code`, `message`, optional actionable `hint`, optional JSON `details`, and derived `exitCode`.

| Code                    | Exit | Meaning                                         | Hint expectation                                               | Typical `details`                                                            |
| ----------------------- | ---- | ----------------------------------------------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `INVALID_ARGUMENT`      | 2    | Bad request, bad tool args, unknown selector    | What to pass / run `ward tools` to inspect the schema          | `{ tool, issues }`, `{ field }`, `{ selector }`, `{ pattern }`, `{ offset }` |
| `TARGET_NOT_FOUND`      | 3    | Target path does not exist                      | "Check the path and try again."                                | `{ target, path }`                                                           |
| `TARGET_NOT_A_FILE`     | 3    | Target is not a regular file                    | "Pass a path to a regular file."                               | `{ target, path }`                                                           |
| `TARGET_UNSUPPORTED`    | 3    | No adapter handles the target, or unknown kind  | Known target kinds / pass `--kind <kind>`                      | `{ path, raw, knownKinds }` or `{ kind, knownKinds }`                        |
| `TARGET_REJECTED`       | 3    | Adapter rejected the target or it is unreadable | Check readability / adapter-specific requirement               | `{ target, path }`, `{ path, adapter }`                                      |
| `TOOL_NOT_FOUND`        | 4    | Unknown tool, or not available for the kind     | List available tools for the kind; suggest `ward tools <kind>` | `{ tool, kind, adapter, availableTools }`                                    |
| `MISSING_EXTERNAL_TOOL` | 5    | Required external executable missing on `PATH`  | `hint` is the tool's `installHint`                             | `{ tool, purpose, installHint, adapter, requestedTool }`                     |
| `TOOL_EXECUTION_FAILED` | 1    | Adapter tool threw an unexpected error          | Likely adapter bug; re-run with `--json` for details           | `{ tool, adapter, cause }`                                                   |
| `RESULT_INVALID`        | 1    | Output violated the evidence contract           | Fix adapter/runner; see `docs/evidence-contract.md`            | `{ issues: string[] }` or context fields such as `{ tool, finding }`         |
| `INTERNAL_ERROR`        | 1    | Unexpected internal failure                     | Context-dependent (detect/probe/loader failure)                | `{ adapter, path }`, `{ tool, adapter }`, `{ loader }`                       |

**No silent degradation:** adapters must throw `WardError` for expected failures (`TARGET_REJECTED`, `INVALID_ARGUMENT`, `TOOL_EXECUTION_FAILED`); the runner never catches a `WardError` and continues; the CLI and MCP map `WardError.toJSON()` / `toErrorPayload()` to `ErrorPayload`. Non-`WardError` values are mapped to `INTERNAL_ERROR` by `toErrorPayload()`.

### 3.6 CLI surface

Entry: `dist/cli/main.js`, bin name `ward`.

| Invocation                                                                            | Behaviour                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ward --help \| -h \| help`                                                           | Usage and command list.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `ward --version \| -V`                                                                | Prints `WARD_VERSION` (`0.1.0`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `ward <command> --help`                                                               | Command help.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `ward targets [--json]`                                                               | Human table columns `KIND`, `ADAPTER`, `TOOLS`, `EXTERNAL TOOLS`, `DESCRIPTION`. `--json` → `{"targets": TargetCatalogEntry[]}` (fields: `kind{id,label,description}`, `adapterId`, `adapterName`, `tools[]`, `externalTools[]`).                                                                                                                                                                                                                                                                                                  |
| `ward tools [selector] [--json]`                                                      | Selector = target kind id (`generic-file`) or adapter id (`generic-strings`). Human output: tool name, description, `Returns`, `Arguments` (rendered from `inputSchema`), `Limitations`. `--json` → `{"tools": ToolCatalogEntry[]}` (fields: `tool{name,description,returns,inputSchema,limitations,readOnly}`, `adapterId`, `adapterName`, `targetKinds[]`, `externalTools[]`).                                                                                                                                                   |
| `ward run <tool> --target <target> [--kind <kind>] [--args '<json-object>'] [--json]` | Runs one registered tool through `runTool`; `--target` is a path or URL depending on the target kind. `--json` success → canonical single-line `ToolRunResult` on stdout. Human success → readable rendering of the same result: tool, target line (path/size/sha256 for file targets, `path (kind: ...)` for URL/directory targets), timestamp/duration, summary, findings (id, findingType, kind, title, evidence, confidence, cwe, tags, verification, references, severity, rule, remediation steps/links, data), limitations. |

**Streams and exit codes:** errors always go to **stderr**, stdout stays empty, exit code = `error.exitCode`. With `--json`, stderr carries the canonical `ErrorPayload`: `{"error":{"code","message","hint?","details?"}}`. Exit codes: `INVALID_ARGUMENT` 2; `TARGET_NOT_FOUND`, `TARGET_NOT_A_FILE`, `TARGET_UNSUPPORTED`, `TARGET_REJECTED` 3; `TOOL_NOT_FOUND` 4; `MISSING_EXTERNAL_TOOL` 5; `TOOL_EXECUTION_FAILED`, `RESULT_INVALID`, `INTERNAL_ERROR` 1. `--args` must parse to a JSON object; unknown flags/usage errors are `INVALID_ARGUMENT`.

### 3.7 MCP surface

Entry: `dist/mcp/server.js`, started with `node dist/mcp/server.js`, transport stdio via `@modelcontextprotocol/sdk`. **stdout is reserved for the MCP protocol**; diagnostics must never be written there.

- **`tools/list` is dynamic** from the registry: one MCP tool per registered tool, `name = tool.name` (e.g. `generic_strings_extract`).
- **Description composition:** `tool.description` + `Returns: <tool.returns>` + `Limitations: <tool.limitations>` + an explanation of the injected target arguments ("target" = file/directory path or URL depending on kind).
- **`inputSchema`:** the tool's `inputSchema` with two injected properties: `target` (string, **required**: path or URL of the target to analyze depending on the target kind) and `kind` (string, optional: target kind override). `additionalProperties` is preserved from the tool schema (for `generic_strings_extract` it is `false`).
- **`annotations`:** `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`; `openWorldHint` is `true` for network-facing tools (`website_audit`, `website_tls_audit`) and `false` for local tools (`generic_strings_extract`).
- **`tools/call`:** arguments are `{ target, kind?, ...toolArgs }`; the server separates `target`/`kind` and passes the remaining object as `args` to `runTool`.
  - **Success:** `CallToolResult` with `content[0].text` = canonical `ToolRunResult` JSON and `structuredContent` = the same result object.
  - **Expected failure** (bad args, missing file, unknown tool, missing external tool): `{ isError: true, content: [{ type: "text", text: canonical ErrorPayload JSON }] }` — no protocol crash.

### 3.8 `generic-strings` adapter walkthrough (`src/adapters/generic-strings/index.ts`)

- **Identity:** adapter `id: "generic-strings"`, name `Generic Strings`; target kind `generic-file` ("Any regular file scanned as a raw byte stream for printable strings."); `externalTools: []`; `detect: () => 0.1`.
- **`validateTarget`:** checks read access (`fs.access(path, R_OK)`); failure → `TARGET_REJECTED` ("is not readable", hint check permissions).
- **Tool `generic_strings_extract`** (`readOnly: true`): extracts printable ASCII runs (0x20–0x7E) or UTF-16LE ASCII runs, each match as one observation finding with byte-offset evidence.
- **Arguments** (`inputSchema`, `additionalProperties: false`):

  | Argument     | Type / domain                        | Default | Meaning                                                                                                 |
  | ------------ | ------------------------------------ | ------- | ------------------------------------------------------------------------------------------------------- |
  | `minLength`  | integer 1..4096                      | 4       | Minimum run length in characters (bytes for ascii, code units for utf16le).                             |
  | `encoding`   | `"ascii" \| "utf16le"`               | ascii   | Byte encoding scanned for printable runs.                                                               |
  | `offset`     | integer ≥ 0                          | 0       | Start byte offset. Must be **even** when `encoding: "utf16le"` (else `INVALID_ARGUMENT`).               |
  | `limit`      | integer 1..67108864, optional        | —       | Maximum bytes to scan starting at `offset`; omitted = to end of file.                                   |
  | `maxResults` | integer 1..10000                     | 500     | Maximum matching strings returned.                                                                      |
  | `pattern`    | string, optional JS regex (no flags) | —       | Only candidate strings matching `new RegExp(pattern)` are returned; invalid regex → `INVALID_ARGUMENT`. |

- **Scanning:** range is `[min(offset, fileSize), limit ? min(fileSize, start + limit) : fileSize)`.
  - _ascii:_ maximal runs of bytes 0x20–0x7E; run state is carried across 64 KiB chunk reads so runs never split at chunk boundaries. `length` = run length in bytes.
  - _utf16le:_ consecutive 2-byte code units aligned to even offsets from the scan start where byte0 is 0x20–0x7E and byte1 is 0x00; `value` is decoded as UTF-16LE; `minLength` counts code units; evidence `length` = units × 2 bytes.
  - Files are opened read-only (`fs.open(path, 'r')`); open failure → `TARGET_REJECTED`.
- **Finding shape:** `kind: "string.match"`; `id` generated by the runner as `generic_strings_extract:<n>` (1-based); `findingType` defaults to `observation`; `title` = `String "<value truncated to 60 chars + ...>" at offset 0x<hex>`; `data = { value, offset, length, encoding }`; one evidence entry:
  `{ kind: "string", source: <absolute target path>, offset, length, snippet (first 200 chars, "..." appended when truncated), note: "Printable <encoding> string at byte offset 0x<hex> (length <n> bytes)." (+ " Snippet truncated to 200 characters.") }`.
  Finding limitations fall back to the three static tool limitations:
  1. raw bytes only — compressed/encrypted/custom-encoded strings are not decoded;
  2. ASCII printable runs and UTF-16LE ASCII runs only — UTF-8 multibyte and other encodings are not decoded into Unicode;
  3. no semantic, cross-reference or disassembly analysis — raw string matches only.
- **Output:** `summary = "<returned> string(s) extracted from <scannedBytes> scanned byte(s) (encoding: <encoding>)." (+ " Output truncated.")`; `data = { scannedBytes, returned, truncated, encoding, minLength }`. `output.data.scannedBytes` is the number of bytes scanned inside the requested range (`offset..offset+limit`), **not** an absolute file position.
- **Truncation semantics:** scanning stops as soon as `maxResults` matching strings have been collected; `scannedBytes` records how far the scan got within the requested range, `truncated = true` when scanning stopped before the end of that range, and an extra run-level limitation is added: `Output truncated at maxResults=<maxResults>; additional matching strings may exist after byte offset 0x<lastScannedByte>`, where `lastScannedByte = rangeStart + scannedBytes - 1` is an **absolute** file byte offset (`rangeStart = min(offset, fileSize)`). Callers follow up with a higher `maxResults` and/or `offset = lastScannedByte + 1` / `pattern` rather than assuming completeness.
- **Errors:** non-string/invalid `pattern` → `INVALID_ARGUMENT` (`details.pattern`); odd `offset` with `utf16le` → `INVALID_ARGUMENT` (`details.offset`); unreadable file → `TARGET_REJECTED`; direct `execute` with another tool name → `TOOL_NOT_FOUND`.

### 3.9 Phase 1 scope and extension hooks

**In scope:** the adapter contract, registry (static + loaders), runner pipeline, Ajv argument validation, catalog, CLI, MCP stdio server and the single `generic-strings` adapter. Phase 2 adds target sources (`file`/`directory`/`url`), the contract extensions and the rule layer described above/§3.10.

**Not in Phase 1:** adapter auto-discovery/packaging, streaming results, timeouts/cancellation beyond the optional `ToolContext.signal`, MCP resources/prompts, write tools. Network access is **not** in Phase 1; Phase 2 website tools make scoped read-only GET/HEAD requests only (§8).

**Extension hooks:** `createRegistry({ adapters })` for programmatic adapters; `registerLoader()` + `loadPlugins()` for dynamic plugins; `RunOptions.registry` to run against a custom registry; `RunOptions.now/version/hasExternalTool` for deterministic tests; the `TargetAdapter` interface is the only adapter contract (no CLI/MCP coupling).

### 3.10 Rule layer (`src/rules/`)

A separate, pure judgment layer shared by rule-scan adapters:

- `src/rules/types.ts` — `RuleFact`, `RuleContext`, `RuleMatch`, `Rule`, `RulePack`, `EvaluateRulesInput`, `EvaluateRulesOutput`.
- `src/rules/facts.ts` — `FACT_KINDS` (`http.response`, `http.cookie`, `http.probe`, `tls.handshake`, `tls.protocol-probe`) and typed payload interfaces (`HttpResponseFactData`, `HttpCookieFactData`, `HttpProbeFactData`, `TlsHandshakeFactData`, `TlsProtocolProbeFactData`, `TlsCertificateFactData`, `HttpRedirectHop`). Types only; no runtime logic beyond the constants.
- `src/rules/engine.ts` — `evaluateRules(input)`; **pure and deterministic** (no I/O, no network, no filesystem, no clock). It selects packs/rules (`undefined`/`"default"` = all, `"none"` = none, pack id or rule id or array of them; unknown selection → `INVALID_ARGUMENT` with available ids), evaluates only facts with `fact.kind === rule.appliesTo`, passes `{ timestamp }` to `rule.evaluate`, wraps non-`WardError` evaluate throws as `TOOL_EXECUTION_FAILED`, and builds rule-backed `FindingDraft` conclusions: ids `<tool>:rule:<ruleId>` (then `:2`, `:3`, ... for additional matches), `findingType: "conclusion"`, copied/overridden evidence, `limitations` = rule + match limitations (omitted when empty so the runner falls back to tool static limitations), `confidence`, `cwe`, `tags`, `verification`, `remediation`, `severity`, `rule: { id, pack, version }`, `references: [fact.observationId]`. Missing observation/evidence → `RESULT_INVALID`. Output also reports `rulePacks`, `rulesEvaluated` and `rulesMatched`.
- `src/rules/builtin.ts` — `builtinRulePacks` / `getBuiltinRulePacks()` — registers the built-in `website` rule pack (version `1.0.0`, 25 rules in `src/rules/packs/website.ts`).
- `src/rules/index.ts` re-exports the layer from the package root (`src/index.ts`).

**Flow:** an adapter performs all collection (files/HTTP/TLS), emits **observation** findings with evidence, normalizes facts referencing those observation ids, calls `evaluateRules({ toolName, facts, observations, timestamp, selection, packs? })`, and returns observations + conclusions in the same `ToolOutput`. Raw collection tools stay observation-only and never call the engine. Rule logic lives in rule packs, not in adapters; adapters never do judgment beyond normalization.

## 4. Layer 2 — Skill methodology

### 4.1 Purpose

The skill layer teaches an agent **how to use Ward safely and rigorously** — not just what commands exist. A coding agent that only sees MCP tool descriptors knows _what_ a tool does; the skill tells it _when_ Ward is appropriate, _how_ to scope and authorize, how to collect and preserve evidence, how to cross-verify, how to phrase conclusions with confidence and citations, and how to state limitations. Without this layer an agent could over-claim from a raw string match or use Ward outside its compliance boundary.

### 4.2 Files

- `skills/ward/SKILL.md` — the agent-facing skill: YAML frontmatter (`name`, `description`) and numbered instructions: when/when not to use, prerequisites, 7-step standard workflow, evidence citation rules, output & error handling, compliance boundaries.
- `skills/ward/references/evidence-contract.md` — concise agent quick reference: field tables, observation vs conclusion rules, citation rules, confidence guide, valid conclusion JSON template, how to validate.
- `skills/ward/references/workflows.md` — scenario playbooks: CTF / unknown-binary string triage; authorized own-app / firmware strings audit; error-recovery table per error code; planned adapter workflows (clearly marked as planned and mapped to §6 / adapter roadmap).
- `README.md` — installation examples for Claude Code, Codex-compatible agents and Cursor; `SKILL.md` is the portable artifact and directory conventions vary by agent version.

### 4.3 Standard workflow

1. **Scope & authorization** — confirm with the user what is authorized, target path, out-of-scope systems and stop conditions; record the permission basis; refuse out-of-scope requests.
2. **Identify the target kind** — `ward targets` / catalog listing; record path, size and sha256 from the result `meta.target`; if no adapter supports the kind, report unsupported rather than guessing.
3. **Select the tool** — read `tools/list` or `ward tools <kind>`; read `description`, `returns` and `limitations`; pick the least invasive tool; check required external tools; plan parameters (broad first, then narrow via `pattern`, `minLength`, `offset`, `limit`, `maxResults`).
4. **Collect evidence** — call the tool with `target` + args; preserve the full `ToolRunResult` JSON; record tool, arguments, timestamp and target sha256; note `truncated` / limitation flags and follow up with `offset`/`limit` instead of assuming completeness.
5. **Cross-verify** — re-read target bytes at reported offsets (e.g. `xxd`/`dd`/`od`), or run a second targeted scan; attempt to refute before claiming; set `verification.status` / `method`; separate facts from interpretation.
6. **Grade & report** — write conclusions as `findingType: "conclusion"` with `confidence` 0..1, `references` (observation finding ids), `evidence`, optional `cwe`/`tags`/`verification`, `limitations`; never present an observation as a confirmed vulnerability without verification; structure the report: summary, scope/authorization, target metadata, observations, conclusions, verification, limitations, next steps.
7. **List limitations** — always list run/finding limitations and what was not tested; never claim exhaustive coverage; mention truncation, encoding gaps and absence of semantic analysis.

### 4.4 Compliance boundaries and citation rule

- Use Ward only for legal, authorized security research/testing, education, interoperability work, CTF and debugging software you own; never for DRM, license/authorization-check bypass, anti-cheat or unauthorized access. If authorization is unclear, stop and ask the user. Refuse out-of-scope requests and redirect to an authorized target.
- **Evidence citation rule:** every conclusion cites finding id(s) + evidence (source path + offset/length/snippet or address). Observations are never inflated into conclusions without stated `confidence` and non-empty `references`. Observations and conclusions are never mixed in one finding. Confidence guide: verified/reproduced ≥ 0.9; strong static support 0.6–0.9; hypothesis < 0.6 and `verification.status: "unverified"`.

### 4.5 Phase 1 scope and roadmap

**Phase 1:** the skeleton above — `SKILL.md`, evidence contract quick reference, workflows for generic strings + error recovery, README installation examples. **Phase 2 Option A skill stage (shipped):** website audit workflow (`references/workflows.md` §E), scope/authorization confirmation for network targets (explicit in-scope hosts before the first call), guidance on consuming rule conclusions (report `rule.id`, CWE, severity, confidence, remediation; cite observation ids; do not edit or silently drop tool output), agent vs rule conclusions, and updated evidence-contract quick reference for `severity`/`remediation`/`rule` and `http`/`tls`. **Later roadmap:** workflow references for Web frontend/Electron and server-config (§6), report templates per audience, automated validation of agent conclusions against the schema, localization.

## 5. Layer 3 — Evidence contract

### 5.1 Model

All surfaces exchange one shape, `ToolRunResult<TData extends JsonValue = JsonValue>` (`src/core/types.ts`; normative prose in [evidence-contract.md](evidence-contract.md)):

```text
ToolRunResult {
  schemaVersion: 1
  meta: ResultMeta { target: TargetRef, tool, adapter, timestamp, wardVersion, durationMs }
  findings: Finding[]
  limitations: string[]          // non-empty
  summary?: string
  data?: JsonObject
}
```

**TargetRef:** `{ path, kind, adapter, sizeBytes?, sha256? }` — `path` is the target locator (absolute resolved path for file/directory targets, URL for url targets); `sizeBytes` non-negative integer and `sha256` 64 lowercase hex are set for file targets and omitted for directory/URL targets.

**Finding:** `{ id, findingType, kind, title, summary?, data, evidence[], limitations[], confidence?, cwe?, tags?, verification?, references?, severity?, remediation?, rule?, meta }` with `meta = FindingMeta { target, tool, adapter, timestamp }`. `severity ∈ info | low | medium | high | critical`; `remediation = { summary, steps?, links? }`; `rule = { id, pack, version }` is present only on rule-backed conclusions.

**Evidence:** `{ kind, source, offset?, length?, address?, location?, snippet?, note?, extra? }`; `kind` ∈ `file | string | address | json | location | http | tls`; `location = { line, column }` (both 1-based). `offset` and `length` are non-negative integers (byte offset / byte length); `address` is hex like `"0x401000"`; `source` is the target path or sub-source this evidence points at (URL for `http`, `host:port` for `tls`); `snippet` is a bounded raw excerpt (or bounded TLS summary); `note` explains what the evidence shows; `extra` holds structured tool-specific JSON details. `offset`/`length`/`location` are not applicable to `http`/`tls` evidence (allowed by the shared shape).

**Verification:** `{ status: "unverified" | "verified" | "refuted", method?, notes? }`.

### 5.2 Observation vs conclusion rules

- Tool output defaults to `findingType: "observation"` (`FindingDraft.findingType` defaults to `"observation"` in the runner). An observation is a verifiable fact; when `confidence` is omitted on an observation, the claim is a deterministic raw observation (treat as 1). Raw collection tools emit observations only.
- A `findingType: "conclusion"` is a vulnerability/risk claim derived from observations. It **must** carry `confidence` (number 0..1) and non-empty `references` (observation finding ids — `Finding.references` is optional for observations).
- **Rule-backed conclusions** may be emitted by optional rule-scan tools (via `evaluateRules`). They carry `rule: { id, pack, version }` and **must** additionally carry `cwe` (non-empty), `severity`, `remediation` and `verification`; their `references` point at observation ids in the same result and their `evidence` is copied from / summarizes those observations. Agent/analyst conclusions omit `rule` (optional `severity`/`remediation` allowed) and may reference observations from other results.
- Every finding **must** have ≥ 1 `evidence` entry and ≥ 1 limitation (finding `limitations` non-empty; the runner falls back to the tool's static limitations). Result-level `limitations` must also be non-empty.
- Semantic rules beyond JSON Schema: finding `id`s must be unique within a result, `meta.target.adapter` must equal `meta.adapter`, every finding `meta` must match the result `meta` (target, tool, adapter, timestamp), and a finding with `rule` must be a conclusion carrying `cwe`, `severity`, `remediation` and `verification`; the validator enforces them (`RESULT_INVALID`).

### 5.3 Evidence kinds

| Kind       | Use it for                                                     | Typical fields                                                                            |
| ---------- | -------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `file`     | Whole-file or byte-range references (hashes, headers, regions) | `source`, `offset`, `length`, `snippet?`, `note?`                                         |
| `string`   | A decoded or printable string found in the target              | `source`, `offset`, `length`, `snippet`, `note?`                                          |
| `address`  | A virtual/instruction address (binary analysis adapters)       | `source`, `address` (`0x...`), `length?`, `note?`                                         |
| `json`     | A structured field in an extracted JSON/document object        | `source`, `location?`, `snippet?`, `extra?`                                               |
| `location` | A line/column in a text target                                 | `source`, `location { line, column }`, `snippet?`                                         |
| `http`     | An HTTP request/response exchange (status, headers, redirects) | `source` (URL), bounded `snippet`, `note?`, `extra` (structured exchange data)            |
| `tls`      | A TLS handshake, certificate or protocol-probe fact            | `source` (`host:port`), bounded `snippet`, `note?`, `extra` (protocol/cipher/certificate) |

`offset`/`length` are byte-based (not characters); `location.line`/`column` are 1-based; `address` is a hex string. `offset`/`length`/`location` are not applicable to `http`/`tls` evidence. Upper bounds and exact field rules are in `docs/evidence-contract.md`.

### 5.4 Stability, canonical JSON and validation

- **`canonicalJson(value)`** (`src/core/evidence.ts`): object keys sorted lexicographically at every depth, array order preserved, no whitespace, `undefined` properties skipped, JSON values only.
- **`serializeResult(result)`**: validates the result first (throws `RESULT_INVALID`), then returns canonical JSON. CLI `--json` and MCP `content[0].text`/structured payload use this form.
- **`deserializeResult(text)`**: parses and validates; invalid JSON or contract violations throw `WardError` `RESULT_INVALID` with `details.issues`. Round-trip: `deserializeResult(serializeResult(r))` deep-equals `r` for valid results.
- **`validateToolRunResult(value)`**: mirrors `schema/ward-result.schema.json` structurally (strict: unknown properties rejected at every level) and adds the semantic rules JSON Schema cannot express: unique finding ids, `meta.target.adapter === meta.adapter`, every finding `meta` equal to the result `meta` for target/tool/adapter/timestamp, timestamp validity via `Date.parse`, and rule conclusion requirements (a finding with `rule` must be a conclusion with `cwe`, `severity`, `remediation` and `verification`). Tests assert schema/validator agreement (`test/contract-security.test.ts`, `test/evidence.test.ts`), with validator-only tests for the semantic rules.
- **`schema/ward-result.schema.json`**: public structural contract (JSON Schema 2020-12, `$id`, `additionalProperties: false`, `$defs` for `severity`/`remediation`/`rule`, `if/then` requiring `confidence` + `references` when `findingType` is `conclusion`, and a second `if/then` requiring `findingType: "conclusion"` plus `confidence`, `references`, `severity`, `cwe`, `remediation` and `verification` when `rule` is present). The JSON Schema alone is structural; the semantic rules above are enforced by `validateToolRunResult`. `docs/evidence-contract.md` is the normative prose. Tool argument schemas (`ToolDescriptor.inputSchema`) are separate JSON Schema draft 2020-12 contracts validated with Ajv 2020-12.
- **`schemaVersion: 1`** is the unreleased Phase 1 contract; the security fields (`findingType`, `confidence`, `cwe`, `tags`, `verification`, `references`) are finalized now. Phase 2 adds **additive optional** fields/kinds on the same unreleased `schemaVersion: 1` (`severity`, `remediation`, `rule`, evidence kinds `http`/`tls`, target-kind `source`); Phase 1 results remain valid. Future breaking changes bump `schemaVersion`.

### 5.5 Scope and roadmap

**Phase 1:** the original five evidence kinds, observation/conclusion semantics, canonical JSON, schema + validator + tests, `generic_strings_extract` as the reference producer. **Phase 2 Option A (shipped):** evidence kinds `http`/`tls`, `severity`/`remediation`/`rule`, target sources and the pure rule layer producing rule-backed conclusions (`website` rule pack shipped). **Later roadmap:** structured/instruction range evidence, cryptographic/section-based evidence for native binaries (hash, section name, RVA), verification-workflow extensions, and report-level conclusion envelopes.

## 6. Adapter roadmap and phases

The owner decision after [phase2-analysis.md](phase2-analysis.md) is **Phase 2 = Option A** (rule layer + website minimum closed loop). Web frontend/Electron and server-config follow later; mobile and native-binary toolchains are deferred. Phase 1 shipped `generic-strings` as the reference adapter.

| Phase                   | Scope                                                                                                                                                                                                                                | Target kinds / tools                                                                     | Status                                                                                                      |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Phase 1                 | Core framework, evidence contract, reference adapter, CLI/MCP, skill skeleton                                                                                                                                                        | `generic-file` / `generic_strings_extract`                                               | shipped                                                                                                     |
| Phase 2 — Option A      | Additive contract extensions (`severity`, `remediation`, `rule`, `http`/`tls` evidence, target sources `file`/`directory`/`url`), independent rule layer `src/rules/`, website adapter + `website` rule pack, Skill/website workflow | `website` (URL) / `website_audit`, `website_tls_audit`; rule pack `website`              | shipped (contracts, target sources, rule layer, website adapter, website rule pack, Skill/website workflow) |
| Phase 3 — Option B      | Web frontend + Electron audit: source/build output, source maps, `package.json`, packaged `app.asar`                                                                                                                                 | `javascript-bundle`, `electron-app`, `asar-archive` (directory/file targets, planned)    | planned                                                                                                     |
| Later — Option C        | Server-config baseline (server configuration and misconfiguration checks)                                                                                                                                                            | config/directory target kinds (planned)                                                  | planned                                                                                                     |
| Deferred after Option C | Go build-info parsing, native PE/ELF/Mach-O (optional Ghidra/objdump), .NET assemblies, mobile APK/IPA (jadx/apktool)                                                                                                                | `go-binary`, `pe-binary`/`elf-binary`/`macho-binary`, `dotnet-assembly`, `apk` (planned) | deferred (mobile/binary out of Phase 2)                                                                     |

**Phase 2 Option A website closed loop:** the `website` adapter declares target kind `website` with `source: "url"` and exposes `website_audit` (HTTP response headers, CORS, cookies, curated exposure-path probes, directory listing) and `website_tls_audit` (TLS handshake/certificate facts and weak-protocol probes). It collects read-only observations and normalized facts (`src/rules/facts.ts`), then calls `evaluateRules` with the built-in rule pack `website` (`src/rules/packs/website.ts`, version `1.0.0`, 25 rules). All website checks are scoped, read-only GET/HEAD requests against an explicit allow-list (§8). Scenario requirements, candidate vulnerability classes, CWE mapping and the analysis behind this decision live in [phase2-analysis.md](phase2-analysis.md).

**Every adapter must ship:** `ToolDescriptor`s with agent-guiding `description`, `returns`, JSON Schema `inputSchema` with property descriptions and static `limitations`; `externalTools` with `installHint`; tests (unit + runner error paths + CLI/MCP coverage through existing helpers); skill workflow updates (`skills/ward/SKILL.md` / `references/workflows.md`) and any new evidence kinds (which is a shared-contract change — see §7). Raw collection tools emit observations only; rule-scan tools collect observations + facts and call `evaluateRules` (never inline judgment logic in adapters). The Phase 2 Option A names (`website`, `website_audit`, `website_tls_audit`, rule pack `website`) are shipped; names listed for later phases remain proposals, not shipped identifiers.

## 7. Extension guide and testing strategy

### 7.1 Adding a built-in adapter

1. Create `src/adapters/<name>/index.ts` exporting a `TargetAdapter`: `id`, `name`, `description`, `targetKinds`, `externalTools`, `tools` (agent-guiding `description`, `returns`, JSON Schema **draft 2020-12** `inputSchema` with property descriptions, non-empty static `limitations`), `detect`, `validateTarget`, `execute`. Remember: `inputSchema` must omit `$schema` or set `https://json-schema.org/draft/2020-12/schema` (other dialects such as draft-07 are rejected with `INVALID_ARGUMENT`); no `target`/`kind` properties in `inputSchema` (reserved by CLI/MCP); tool names `[a-z0-9_]+` unique; kind ids `[a-z0-9-]+` unique.
2. Register it in `src/adapters/index.ts` (`builtinAdapters`).
3. Keep tool logic in the adapter; never in CLI/MCP. Throw `WardError` for expected failures with actionable hints; never silently degrade.
4. Emit observations with `evidence` (≥ 1), `limitations` (or rely on tool static fallback), `data`; use `FindingDraft` without `meta` (runner stamps it). Raw collection tools emit **observations only**. Rule-scan tools additionally normalize facts (`src/rules/facts.ts`), call `evaluateRules({ toolName, facts, observations, timestamp, selection })` from `src/rules/` and return observations + rule-backed conclusions together; never inline rule judgment logic or perform I/O inside rules.
5. Declare the target kind `source` (`file`, `directory` or `url`) when the adapter does not analyze regular files; `detect` must score URL-like raw targets only if the adapter can actually analyze them. For URL/directory kinds the runner passes a locator (URL or absolute directory path) and omits `sizeBytes`/`sha256`.
6. Add unit tests (`test/<name>.test.ts`), runner error paths, and CLI/MCP end-to-end coverage through the existing helpers; website/network adapters must include scope-enforcement tests and run against local `127.0.0.1` fixture servers only (§7.4); document the adapter in `docs/design.md` (§6 table) and update `skills/ward/` if the methodology changes.

### 7.2 Changing the evidence contract

`package.json`, `package-lock.json`, `tsconfig.json`, lint/format config, `src/core/types.ts`, `src/core/errors.ts`, `src/core/evidence.ts`, `src/rules/types.ts`, `src/rules/facts.ts`, `schema/ward-result.schema.json`, `docs/evidence-contract.md` and `AGENTS.md` are **shared contracts**. Any change to `Finding`/`ToolRunResult` must update types, `validateToolRunResult`, the JSON Schema, `docs/evidence-contract.md`, the skill references and `AGENTS.md` together, with schema/validator agreement tests, and must be done serially (never concurrently with parallel workers). `src/rules/` is the shared API for rule packs and rule-scan adapters; keep `evaluateRules` pure (no I/O/network/clock).

### 7.3 Dynamic plugin loader

Third-party adapters can be loaded without editing the built-ins:

```ts
import { createRegistry } from './src/core/index.js';

const registry = createRegistry();
registry.registerLoader({
  id: 'my-plugin',
  async load() {
    return [myAdapter];
  },
});
await registry.loadPlugins();
const result = await runTool({ target, tool, args }, { registry });
```

`loadPlugins()` runs each loader once; a loader that returns a non-array or throws fails with `INTERNAL_ERROR` (or the thrown `WardError`) and stays failed. CLI/MCP do not yet auto-discover plugins in Phase 1.

### 7.4 Testing strategy

| Layer of tests             | What it proves                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Unit (adapter/core)        | Adapter scanning/parsing, registry validation (including target kind `source`), catalog ordering, canonical JSON, `validateToolRunResult` rules.                                                                                                                                                                                                                                                                                                                             |
| Rule unit tests            | `test/rules-engine.test.ts`: pack/rule selection (`default`/`none`/pack id/rule id/arrays), unknown selection diagnostics, deterministic ids/references/evidence copies, duplicate occurrence ids, missing observation/evidence errors, `appliesTo` filtering, timestamp injection, error wrapping. Individual rule packs get direct fact→match unit tests in `test/<pack>.test.ts`.                                                                                         |
| Runner error paths         | Every error code (`INVALID_ARGUMENT`, `TARGET_*`, `TOOL_NOT_FOUND`, `MISSING_EXTERNAL_TOOL`, `TOOL_EXECUTION_FAILED`, `RESULT_INVALID`, `INTERNAL_ERROR`) with hint/details; injected `now`/`version`/`hasExternalTool` for determinism; target-source flows (`test/target-sources.test.ts`).                                                                                                                                                                                |
| CLI end-to-end             | Spawn `node dist/cli/main.js`: human + `--json` output, stderr error payload, exit codes, empty stdout on errors.                                                                                                                                                                                                                                                                                                                                                            |
| MCP stdio end-to-end       | Spawn `node dist/mcp/server.js`: initialize, dynamic `tools/list`, `tools/call` success (`content[0].text` + `structuredContent`), `isError` error mapping.                                                                                                                                                                                                                                                                                                                  |
| Schema/validator agreement | Valid and invalid fixtures checked against both `schema/ward-result.schema.json` (Ajv 2020-12) and `validateToolRunResult`, including rule conclusion requirements and `http`/`tls` evidence.                                                                                                                                                                                                                                                                                |
| Round-trip                 | `deserializeResult(serializeResult(result))` deep-equals the result; canonical key order is stable.                                                                                                                                                                                                                                                                                                                                                                          |
| Website/network audit      | Website adapter tests run against local **`127.0.0.1` HTTP/HTTPS fixture servers** with self-signed test certificates — never real external targets. Required coverage: scope allow-list enforcement (out-of-scope URL/host rejected with `TARGET_REJECTED` before any request), redirect handling restricted to scope, request/rate caps, curated exposure-path probes, GET/HEAD-only behavior, redaction of sensitive values, and rule unit tests for rule pack `website`. |

**Merge gate:** `npm run build && npm run check` (typecheck, lint, format:check, test). CI runs only on release published or manual `workflow_dispatch`.

## 8. Security, privacy and compliance

- **Read-only:** no tool modifies the target or machine state; `ToolDescriptor.readOnly` is enforced `true` by the registry. File handles are opened read-only.
- **Local by default:** file and directory tools stay local and make **no network calls**. Only explicitly network-facing tools (Phase 2 `website_audit`, `website_tls_audit`) make network requests, and they are clearly labelled as network access in their tool descriptors.
- **Network guardrails (Phase 2 website tools):** read-only **`GET`/`HEAD` requests only**; a **mandatory scope allow-list** covering the target origin/host (default: target host only) — any out-of-scope URL/host is rejected with `TARGET_REJECTED` before a request is sent; redirects followed only within scope (bounded hop count, no silent downgrade off-scope); conservative **rate/request caps** and bounded response body/snippet capture; exposure checks use a **fixed curated path list** only — no exploitation, payload injection, brute force/fuzzing, credential/auth crawling, port scanning or DoS; TLS certificate verification stays on (certificate errors are recorded as findings, never disabled); sensitive values (`Set-Cookie` values, `Authorization`, tokens) are redacted from snippets/`extra`; network errors are reported, never masked. No new external dependencies are added for them (Node built-ins `fetch`/HTTP(S)/`tls` only).
- **Compliance boundary:** Ward is only for legal, authorized security research/testing, education, interoperability, CTF and debugging software you own. It must not be used to bypass DRM, license/authorization checks, anti-cheat, or to gain unauthorized access. Do not add features whose purpose is circumvention. Users are responsible for ensuring authorization; the skill instructs agents to confirm scope and refuse out-of-scope requests.
- **Third-party tools:** adapters that need external executables declare `externalTools` with `installHint` and `required`; Ward never silently falls back when one is missing, and never bundles or endorses third-party licenses — the user installs them under their own licenses.
- **No secret leakage:** error messages and hints never dump file contents or secrets; `details` carry paths, tool names, issue lists and non-sensitive metadata (e.g. invalid pattern string, offset). Evidence snippets are bounded (first 200 chars + `...` in `generic-strings`; bounded header/body excerpts or TLS summaries for `http`/`tls` evidence, with sensitive header/cookie values redacted).
- **Auditability:** every result is self-describing (target locator path/URL and, for file targets, size/sha256; tool, adapter, timestamp, wardVersion, arguments via data/summary, rule pack/rule ids for rule conclusions, limitations) and validatable offline.
