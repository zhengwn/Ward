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

**Phase 2 (Option A, shipped):** the owner-approved Phase 2 scope is the website audit minimum closed loop plus the reusable rule layer — additive contract extensions (`severity`, `remediation`, `rule`, `http`/`tls` evidence, target sources `file`/`directory`/`url`), the independent rule engine in `src/rules/`, and the `website` adapter (URL target kind; tools `website_audit`, `website_tls_audit`; rule pack `website` with 25 rules) plus the website audit workflow in `skills/ward/`. See [docs/phase2-analysis.md](docs/phase2-analysis.md) for the Phase 2 analysis and roadmap.

**Phase 3 (Option B, shipped):** local Web frontend and Electron audit — shared local guardrails (`src/adapters/shared/`: directory walker, secret detection/masking, text and argument helpers), the `frontend` adapter (target kinds `web-frontend` directory and `javascript-bundle` file; tools `frontend_audit`, `frontend_secret_scan`; rule pack `frontend` with 17 rules), the `electron` adapter (target kinds `electron-app` directory and `asar-archive` file; tool `electron_audit`; rule pack `electron` with 25 rules), and the frontend/Electron workflows in `skills/ward/`. Phase 3 is local-only and offline: no network requests, no JavaScript execution, no archive extraction to disk, no new dependencies and no external tools. Phase 4/later Option C (server-config baseline) and deferred mobile/native toolchains are not implemented yet.

## Status (Phase 1 + Phase 2 Option A + Phase 3 Option B)

- **Shipped (Phase 1):** core framework (types, errors, evidence serialization/validation, registry, runner, catalog), the zero-dependency `generic-strings` adapter (`generic-file`), a CLI (`ward`, `dist/cli/main.js`), an MCP stdio server (`dist/mcp/server.js`), the public evidence contract + JSON Schema (`schema/ward-result.schema.json`) and the agent skill skeleton (`skills/ward/`).
- **Shipped (Phase 2 Option A):** additive contract extensions (`severity`, `remediation`, `rule`; evidence kinds `http` and `tls`), target sources (`file`/`directory`/`url`) with `TargetKind.source`, the independent pure rule layer in `src/rules/` (`evaluateRules`, rule-pack/fact types, `FACT_KINDS`), the `website` adapter (target kind `website` with `source: "url"`; tools `website_audit` and `website_tls_audit`), the built-in rule pack `website` (version `1.0.0`, 25 rules) and the website audit workflow in `skills/ward/`.
- **Shipped (Phase 3 Option B):** local directory and single-file guardrails (`src/adapters/shared/`: directory walker with skip lists/symlink no-follow/caps, secret detection + masking, text and argument helpers), the `frontend` adapter (target kinds `web-frontend` with `source: "directory"` and `javascript-bundle` with `source: "file"`; tools `frontend_audit` and `frontend_secret_scan`), the `electron` adapter (target kinds `electron-app` with `source: "directory"` and `asar-archive` with `source: "file"`; tool `electron_audit`), the pure-TS bounded ASAR reader, the built-in rule packs `frontend` (version `1.0.0`, 17 rules) and `electron` (version `1.0.0`, 25 rules), and the frontend/Electron workflows in `skills/ward/`. Built-in rule packs total 67 rules (`website` 25 + `frontend` 17 + `electron` 25). The contract stays at `schemaVersion: 1`; local tools reuse the existing evidence kinds (`file`/`string`/`json`/`location`) and mask secrets before emitting any fact, evidence, data or limitation. Both new adapters use `detect: () => 0`, so pass `--kind web-frontend | javascript-bundle | electron-app | asar-archive` explicitly. All Phase 3 frontend/Electron tools are local, read-only and offline: no network requests, no JavaScript execution, no app launch, ASAR archives are parsed in memory and never extracted to disk, and no external tools or new npm dependencies are required.
- **Not yet implemented:** Phase 4/later Option C server-config baseline, deferred Go/native-binary/APK/.NET adapters (see [docs/design.md](docs/design.md) §6 and [docs/phase2-analysis.md](docs/phase2-analysis.md)), any GUI, and external-tool integrations (no Ghidra / jadx / ilspycmd support yet).
- **No npm publish.** Build from source and run `node dist/...` directly.

## Requirements

- **Node.js >= 22.19** (ESM, NodeNext resolution)
- **npm** (clean install from `package-lock.json`)
- Platform: macOS, Linux or Windows (all built-in adapters are pure Node.js; no external tools are required)

## Build, test and the local merge gate

```sh
npm ci            # clean install from package-lock.json
npm run build     # compile src/ to dist/ with tsc
npm test          # build (pretest) + run the vitest suite in test/
npm run check     # typecheck + lint + format:check + test
```

**The merge gate is local:** before finishing any change run `npm run build && npm run check` and report the exact commands and results. GitHub Actions CI (`.github/workflows/ci.yml`) runs **only** on a published release or manual `workflow_dispatch` — it is not triggered by push or pull requests. Ward does not publish to npm.

## CLI quickstart

After `npm run build`:

```sh
node dist/cli/main.js --help
node dist/cli/main.js --version          # 0.1.0
node dist/cli/main.js targets
node dist/cli/main.js tools generic-file
node dist/cli/main.js tools frontend
node dist/cli/main.js tools electron
```

`targets` lists target kinds (`KIND`, `ADAPTER`, `TOOLS`, `EXTERNAL TOOLS`, `DESCRIPTION`) including `generic-file`, `website`, `web-frontend`, `javascript-bundle`, `electron-app` and `asar-archive`. `tools [selector]` lists tools; the optional selector is a target kind id (e.g. `generic-file`, `web-frontend`, `javascript-bundle`, `electron-app`, `asar-archive`) or an adapter id (e.g. `generic-strings`, `website`, `frontend`, `electron`), and the human output shows each tool's name, description, `Returns`, `Arguments` (from its JSON Schema, including defaults and ranges) and `Limitations`. Registered tools: `generic_strings_extract`, `website_audit`, `website_tls_audit`, `frontend_audit`, `frontend_secret_scan`, `electron_audit`.

Run a tool against a local file:

```sh
node dist/cli/main.js run generic_strings_extract --target ./path/to/file --args '{"minLength":6,"maxResults":50}' --json
```

Filter with a JavaScript regular expression:

```sh
node dist/cli/main.js run generic_strings_extract --target ./file --args '{"pattern":"flag\\{[^}]+\\}"}'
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

Shared `rules` selection for rule-scan tools: omit or `"default"` runs the built-in rule packs; `"none"` returns observations only; a pack id (e.g. `"frontend"`, `"electron"`, `"website"`), a rule id or an array of pack/rule ids selects specific rules. Unknown selections fail with `INVALID_ARGUMENT` and a hint listing available pack/rule ids. Each local tool supplies only its own fact kinds, so rules from other packs evaluate but cannot match; `frontend_audit` / `frontend_secret_scan` defaults cap `maxFiles` (1000, 1..5000), `maxFileSizeBytes` (2097152, 1024..16777216) and `maxTotalBytes` (16777216, 1024..67108864); `electron_audit` adds `maxAsarEntries` (2000, 1..10000) and `maxAsarEntryBytes` (2097152, 1024..16777216); for `asar-archive`, `maxFiles` bounds scanned entries and `maxTotalBytes` bounds cumulative entry bytes (`maxFileSizeBytes` applies to directory targets only) and caps stop scanning before exceeding the limit.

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
- `--kind` optionally forces a target kind (e.g. `generic-file`, the URL kind `website`, or the Phase 3 kinds `web-frontend`, `javascript-bundle`, `electron-app`, `asar-archive`). Otherwise adapters are auto-detected via `detect()`; the `frontend` and `electron` adapters score 0 in `detect()`, so Phase 3 local targets require an explicit `--kind` (this also preserves `generic_strings_extract` auto-detection of regular files).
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

`tools/list` is generated from the registry at startup: **one MCP tool per registered tool**, using the tool's own name (currently `generic_strings_extract`, `website_audit`, `website_tls_audit`, `frontend_audit`, `frontend_secret_scan`, `electron_audit`). Each MCP tool:

- **description** = the tool's `description`, followed by `Returns: ...`, `Limitations: ...` and an explanation of the injected `target` / `kind` arguments;
- **inputSchema** = the tool's argument schema plus two injected properties:
  - `target` (string, **required**): path (file or directory) or URL of the target to analyze depending on the kind;
  - `kind` (string, optional): target kind override (otherwise auto-detected; required in practice for the Phase 3 kinds `web-frontend`, `javascript-bundle`, `electron-app`, `asar-archive` because their adapters score 0 in `detect()`);
  - the tool's `additionalProperties` setting is preserved (for local/website tools it is `false`, so unknown arguments are rejected);
- **annotations**: `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`; `openWorldHint` is `true` only for the network-using website tools (`website_audit`, `website_tls_audit`) and `false` for local-only tools (`generic_strings_extract`, `frontend_audit`, `frontend_secret_scan`, `electron_audit`).

`tools/call` arguments are `{ target, kind?, ...toolArgs }`. Example:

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

A successful `tools/call` returns a `CallToolResult` whose `content[0].text` is the canonical `ToolRunResult` JSON and whose `structuredContent` is the same result object. Expected failures (bad arguments, missing file, unknown tool, missing external tool, invalid ASAR archive, binary bundle, unknown `rules` selection) return `{ "isError": true, "content": [{ "type": "text", "text": <canonical ErrorPayload JSON> }] }` — the server does not crash.

Phase 3 local example (explicit `kind` required):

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

## Agent skill layer

`skills/ward/` is the portable methodology artifact for coding agents:

```text
skills/ward/
  SKILL.md                       # when to use Ward, 7-step workflow, citation rules, compliance
  references/evidence-contract.md  # field quick reference, observation vs conclusion, local evidence conventions, rule indexes, confidence guide
  references/workflows.md        # scenario playbooks (CTF triage, firmware audit, error recovery, §E website, §F Web frontend, §G Electron, planned/deferred adapters)
```

**`SKILL.md` is the portable artifact** — copy or symlink `skills/ward/` into your agent's skills directory, or reference it from your agent rules. Directory conventions vary by agent and agent version; the examples below are common conventions, not guarantees:

- **Claude Code:** personal skills `~/.claude/skills/ward/SKILL.md`, or project skills `.claude/skills/ward/SKILL.md` (copy the whole `skills/ward/` directory so the `references/` resolve).
- **Codex-compatible agents:** point `AGENTS.md` at `skills/ward/SKILL.md`, or copy `skills/ward/` to the agent's skills directory (for example `~/.codex/skills/ward/`).
- **Cursor:** add a project rule such as `.cursor/rules/ward.mdc` that points to `skills/ward/SKILL.md`, or reference `skills/ward/SKILL.md` from `.cursor/rules` / `AGENTS.md`.

Three lines to paste into an `AGENTS.md` or `CLAUDE.md`:

```markdown
For authorized security analysis of local files, read `skills/ward/SKILL.md` first and follow its workflow.
Use the Ward MCP tools (`tools/list`, e.g. `generic_strings_extract`) or `node dist/cli/main.js`.
Every conclusion must cite Ward finding ids and evidence; never use Ward for DRM, license, anti-cheat or unauthorized access.
```

## Evidence contract in brief

Every Ward tool returns a `ToolRunResult`:

```text
{ schemaVersion: 1, meta, findings[], limitations[], summary?, data? }
```

- **Observations vs conclusions:** collection tools emit `findingType: "observation"` — a verifiable fact (e.g. an ASCII string at byte offset 0x120, an HTTP response's status and headers, or a hardcoded secret pattern at file/line with a masked value, backed by `evidence` of kind `file`/`string`/`address`/`json`/`location`/`http`/`tls`). Optional rule-scan tools (`website_audit`, `website_tls_audit`, `frontend_audit`, `frontend_secret_scan`, `electron_audit`) may emit rule-backed `findingType: "conclusion"` findings via the pure rule layer (`src/rules/`), carrying `rule: { id, pack, version }`, `confidence`, non-empty `references` to same-result observations, `evidence`, `cwe`, `severity`, `remediation` and `verification`. Analyst/agent conclusions omit `rule` and must carry `confidence` (0..1), non-empty `references` and at least one `evidence` entry. Phase 3 local tools reuse the existing evidence kinds and never emit raw secrets: only masked values (`first 4 + … + last 2` for raw secrets of length >= 10, otherwise `<redacted>`) appear in findings, evidence, `data` or limitations; URL userinfo is stripped, sensitive query-parameter values become `<redacted>`, secret-like file/source labels are redacted, and `.env` observations carry key names only.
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

Or use the built library, which also enforces the semantic rules JSON Schema cannot express (unique finding ids, `meta.target.adapter === meta.adapter`, and every finding `meta` equal to the result `meta`) and checks timestamp validity:

```js
import { deserializeResult } from './dist/index.js';

const result = deserializeResult(resultText); // throws WardError RESULT_INVALID with issue details
```

## Repository layout

```text
src/
  core/            contracts + runtime: types, errors, evidence (canonical JSON + validation),
                   registry, args (Ajv validation), runner, catalog, version
  adapters/        built-in target adapters (generic-strings, website, frontend, electron)
    shared/        internal local-adapter helpers: directory walker (directory.ts), secret
                   detection/masking (secrets.ts), text helpers (text.ts), arg readers (args.ts)
  rules/           pure rule layer: types, fact payloads (facts.ts: website + frontend + electron
                   fact kinds), evaluateRules engine, builtin packs (packs/: website, frontend, electron)
  cli/             CLI entry (src/cli/main.ts -> dist/cli/main.js, bin "ward")
  mcp/             MCP stdio server (src/mcp/server.ts -> dist/mcp/server.js)
  index.ts         public library surface (core + adapters + rules)
schema/            public JSON Schema files (ward-result.schema.json = ToolRunResult contract)
skills/ward/       agent skill: SKILL.md + references/ (evidence contract quick ref, workflows)
docs/              design (three layers, roadmap), evidence contract (normative), phase2 analysis
test/              vitest specs (website/network tests use local 127.0.0.1 fixture servers; local
                   frontend/Electron fixtures are generated at test runtime in temp directories)
.github/           CI workflow (release published / manual dispatch only)
```

**Library exports:** the package root (`src/index.ts` → `dist/index.js`) re-exports core APIs (`runTool`, `listTargets`, `listTools`, `serializeResult`, `deserializeResult`, `validateToolRunResult`, ...), adapters (`genericStringsAdapter`, `websiteAdapter`, `frontendAdapter`, `electronAdapter`, `builtinAdapters`, `createBuiltinRegistry`, `getDefaultRegistry`) and rules (`evaluateRules`, `builtinRulePacks`, `getBuiltinRulePacks`, `FACT_KINDS` and the fact payload types).

## Development docs

- [AGENTS.md](AGENTS.md) — working agreement, merge gate and non-negotiable rules
- [docs/design.md](docs/design.md) — three-layer technical design, interfaces, adapter roadmap
- [docs/evidence-contract.md](docs/evidence-contract.md) — normative result contract
- [docs/phase2-analysis.md](docs/phase2-analysis.md) — Phase 2 analysis, rule-scan design and owner-approved Option A scope
- [schema/ward-result.schema.json](schema/ward-result.schema.json) — public JSON Schema (2020-12)
- [skills/ward/SKILL.md](skills/ward/SKILL.md) — agent methodology

## License

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

Ward is **source-available** under the [MIT + No Capture License (MITNC-1.1)](LICENSE) © 2026 zhengwn — **not OSI open source** (GitHub shows "Other"). The canonical text is [the-shop/mitnc v1.1](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE); the repository `LICENSE` is identical except for the copyright holder line.
