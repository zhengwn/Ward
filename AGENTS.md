# AGENTS.md — Ward

This file is the working agreement for every human, bot and worker changing this repository. Read it before touching code.

## What Ward is

Ward is "REA for security": an extensible, evidence-first security analysis toolkit for authorized security research, teaching, interoperability work, CTF challenges and debugging software you own. It is organized in three layers:

1. **MCP tool surface** — target adapters expose tools to coding agents and humans. Every tool declares a JSON Schema `inputSchema`, a `returns` description, agent-guiding `description`, static `limitations`, and returns the shared `ToolRunResult`. The CLI (`ward`) and the MCP server (`dist/mcp/server.js`, stdio) call the same core runner; never duplicate logic in CLI/MCP.
2. **Skill methodology** — `skills/ward/SKILL.md` plus `skills/ward/references/` teach an agent when to use Ward, the standard workflow (scope & authorization → identify target → select tool → collect evidence → cross-verify → grade/report → list limitations), compliance boundaries and the evidence citation rule (every conclusion cites finding id + evidence).
3. **Evidence contract** — `ToolRunResult` (`src/core/types.ts`, `src/core/evidence.ts`), the public JSON Schema `schema/ward-result.schema.json` and `docs/evidence-contract.md`. Every finding is independently verifiable: `evidence[]` + `limitations[]` + `meta` (target/tool/adapter/timestamp), plus security semantics: `findingType` (`observation` vs `conclusion`), `confidence`, `cwe`, `tags`, `verification`, `references`, and (Phase 2 additive) `severity`, `remediation`, `rule`. Evidence kinds: `file`, `string`, `address`, `json`, `location`, `http`, `tls`.

**Phase scope:** Phase 1 shipped the framework, the zero-dependency `generic-strings` adapter (`generic-file`), the skill skeleton and the evidence contract. **Phase 2 = Option A** (per the owner decision in `docs/phase2-analysis.md`): additive contract extensions, target sources (`file`/`directory`/`url`), an independent pure rule layer (`src/rules/`) and the `website` adapter (`website` URL target kind; tools `website_audit`, `website_tls_audit`; rule pack `website`) plus Skill/website workflow docs. **Phase 3 = Option B** (Web frontend + Electron): local directory target guardrails and shared helpers (`src/adapters/shared/`: directory walker, secret detection/masking, text and argument helpers), the `frontend` adapter (target kinds `web-frontend` directory and `javascript-bundle` file; tools `frontend_audit`, `frontend_secret_scan`; rule pack `frontend`), the `electron` adapter (target kinds `electron-app` directory and `asar-archive` file; tool `electron_audit`; rule pack `electron`), and Skill/frontend/Electron workflow docs. Later = Option C (server-config baseline); mobile and native-binary toolchains are deferred. Non-goals: GUI, npm publish, DRM/anti-cheat circumvention.

## Compliance

Ward is only for legal, authorized use: security research on systems you are allowed to test, education, interoperability, CTF, and debugging your own software. It must not be used to bypass DRM, license checks, anti-cheat or to gain unauthorized access. Do not add features whose purpose is circumvention.

## License

Ward is source-available under the MIT + No Capture License (MITNC-1.1), © 2026 zhengwn; it is not OSI open source. See `LICENSE` for the full text. New dependencies and third-party code must keep their original license notices and attribution; never strip or overwrite them.

## Commands

| Command                                   | What it does                                        |
| ----------------------------------------- | --------------------------------------------------- |
| `npm ci`                                  | Clean install from package-lock.json                |
| `npm run build`                           | Compile `src/` to `dist/` with tsc                  |
| `npm test`                                | Build (pretest) and run the vitest suite in `test/` |
| `npm run typecheck`                       | `tsc --noEmit`                                      |
| `npm run lint`                            | ESLint flat config                                  |
| `npm run format` / `npm run format:check` | Prettier write / check                              |
| `npm run check`                           | typecheck + lint + format:check + test              |
| `node dist/cli/main.js ...`               | Run the CLI after a build                           |
| `node dist/mcp/server.js`                 | Start the MCP server on stdio                       |

**Merge gate is local:** before finishing any change run `npm run build && npm run check` (or at minimum `npm run build && npm test` plus lint/format) and report the exact commands and results. GitHub Actions CI (`.github/workflows/ci.yml`) runs only on release published or manual `workflow_dispatch`; it is not triggered by push or pull requests. Ward does not publish to npm.

## Layout

```
src/
  core/        shared contracts and runtime: types, errors, evidence serialization/validation, registry, runner, catalog
  adapters/    built-in target adapters (generic-strings, website, frontend, electron)
    shared/    internal helpers for local adapters: directory walker (directory.ts), secret detection/masking (secrets.ts), text helpers (text.ts), argument readers (args.ts)
  rules/       pure rule layer: rule/fact/rule-pack types, fact payloads (facts.ts: website + frontend + electron fact kinds), evaluateRules engine, builtin packs (packs/: website, frontend, electron)
  cli/         CLI entry (src/cli/main.ts -> dist/cli/main.js, bin "ward")
  mcp/         MCP stdio server (src/mcp/server.ts -> dist/mcp/server.js)
  index.ts     public library surface (re-exports core, adapters and rules)
schema/        public JSON Schema files (ward-result.schema.json = ToolRunResult contract)
skills/ward/   agent skill: SKILL.md + references/ (methodology, evidence contract, workflows)
docs/          design (three layers), evidence contract, adapter roadmap, phase2 analysis
test/          vitest specs (test/**/*.test.ts)
```

## Non-negotiable rules

1. **Evidence-first.** Every finding carries at least one `Evidence` (source path plus offset/length/address/location/snippet as applicable), a non-empty `limitations` list, and `meta` (target, tool, adapter, timestamp). The runner and `validateToolRunResult` enforce this; never bypass them. `validateToolRunResult` also enforces the semantic rules JSON Schema cannot express: unique finding ids, `meta.target.adapter === meta.adapter`, and every finding `meta` matching the result `meta` (target/tool/adapter/timestamp).
2. **No silent degradation.** Missing targets, bad arguments, unknown tools/kinds and missing external tools (`jadx`, `ghidra`, `hopper`, ...) must raise a `WardError` with a `code`, an actionable `hint` and `details`. A tool must never return "best effort" results when a prerequisite is absent. Do not catch `WardError` and continue.
3. **Observation vs conclusion.** Tool output defaults to `findingType: "observation"` (a verifiable fact). `"conclusion"` is a vulnerability/risk claim: it must carry `confidence` (0..1), non-empty `references` to the observation finding ids it relies on, and at least one `evidence` entry. Raw collection tools emit observations only. Optional rule-scan tools may emit **rule-backed conclusions** produced by the pure rule layer (`evaluateRules` in `src/rules/`): they must also carry `rule: { id, pack, version }`, `cwe` (non-empty), `severity`, `remediation`, `verification`, and `references` pointing at observation ids in the same result (evidence copied from those observations). Analyst/agent conclusions omit `rule` (optional `severity`/`remediation` allowed). Every conclusion cites finding id + evidence.
4. **Read-only tools.** No tool modifies the target or the machine state. `ToolDescriptor.readOnly` stays `true`. File/directory tools stay local; Phase 2 website tools make **scoped, read-only `GET`/`HEAD` network requests only** against a **mandatory scope allow-list** (out-of-scope URL/host rejected with `TARGET_REJECTED` before any request), with rate/request caps, curated exposure paths, no exploitation/brute force/fuzzing/auth crawling, TLS verification kept on, and sensitive values redacted from evidence. Phase 3 frontend/Electron tools are pure local and offline: no network requests, no JavaScript execution and no archive extraction to disk. No new external dependencies.
5. **Stable, shared output.** CLI `--json` and MCP results serialize the same `ToolRunResult` through `serializeResult()` (canonical JSON, sorted keys). Human output is rendered from the same object.
6. **ESM + Node >= 22.19.** Relative imports in TypeScript must end in `.js` (NodeNext). No `require`, no default exports in `src/`.
7. **Strict TypeScript.** `strict`, `noUncheckedIndexedAccess`, `noUnusedLocals/Parameters`, `verbatimModuleSyntax` are on. Use `import type` for type-only imports. Avoid `any`; prefer `unknown` + narrowing.
8. **Tool names are MCP-safe**: `[a-z0-9_]+`, unique across adapters, e.g. `generic_strings_extract`. Tool descriptors must guide an agent: non-empty `description` (purpose + when to use), `returns` (returned fields), `inputSchema` property descriptions and non-empty `limitations`. `ToolDescriptor.inputSchema` is JSON Schema **draft 2020-12** (Ajv 2020-12): omit `"$schema"` or set the 2020-12 meta-schema; a different dialect such as draft-07 is rejected at registration with `INVALID_ARGUMENT`. Tool argument schemas must not declare properties named `target` or `kind` (reserved for the CLI/MCP target wrapper).
9. **Shared contract files change serially.** `package.json`, `package-lock.json`, `tsconfig.json`, lint/format config, `src/core/types.ts`, `src/core/errors.ts`, `src/core/evidence.ts`, `src/rules/types.ts`, `src/rules/facts.ts`, `schema/ward-result.schema.json`, `docs/evidence-contract.md` and this file are shared contracts. Any change to `Finding`/`ToolRunResult` (including additive fields such as `severity`, `remediation`, `rule`, new evidence kinds, or target source metadata) must update the types, the `validateToolRunResult` validator, the JSON Schema, `docs/evidence-contract.md`, the tests and this file together, and must be done serially. Keep `evaluateRules` pure (no I/O, network, filesystem or clock). Never let parallel workers edit shared contracts concurrently.
10. **Tests for every behaviour change.** Bug fixes get a regression test; every error path gets a test; adapter tools get unit tests plus CLI or MCP end-to-end coverage; the JSON Schema and the validator must be tested for agreement. Use `vitest` (`import { describe, expect, it } from 'vitest'`).
11. **Network guardrails and fixtures.** Website/network tests MUST use local fixture servers bound to `127.0.0.1` (HTTP fixture server; HTTPS with self-signed test certificates) — never real external targets or the internet. Every network adapter/rule pack needs scope-enforcement tests (out-of-scope hosts/redirects rejected before requests), request/rate-cap and GET/HEAD-only tests, redaction tests and rule unit tests. No new npm dependencies for network tooling (Node built-ins only).
12. **Directory and local-audit guardrails.** Directory targets (`web-frontend`, `electron-app`) are walked with `src/adapters/shared/directory.ts`: skip `.git`, `.hg`, `.svn`, `node_modules`, `.cache`, `.turbo`, `.parcel-cache`, `__pycache__` and `.venv`; never follow symbolic links (count and report them in a limitation); read only text-like extensions and `.env`/`.env.*` names; skip binary files (NUL byte in the first 8192 bytes) and over-size files without partial reads; enforce `maxFiles`, `maxFileSizeBytes` and `maxTotalBytes` caps. Every skip and truncation is counted and surfaced through `walkLimitations()` plus `data.truncated`; skipped symlinks/binary/non-text files do not set `truncated`, while oversize skips and cap stops do. Local frontend/Electron tools perform read-only disk access only: no network requests, no JavaScript execution, no archive extraction to disk or execution. The single-file `javascript-bundle` target uses `readTextFileCapped()` and binary bundles are rejected rather than parsed as garbage; the single-file `asar-archive` target uses `readAsarHeader()`/`readAsarEntry()` with header size (`<= min(archiveSize - 8, 4 MiB)`), entry bounds (`offset + size <= archiveSize`, `size <= maxAsarEntryBytes`), a 256-level directory nesting limit and cumulative caps (`maxAsarEntries`, `maxFiles` scanned entries, `maxTotalBytes` cumulative bytes) enforced before each read so retained entries never exceed the caps; ASAR parsing never writes to disk. Fixtures with bad formatting are generated at test runtime in temp directories, never committed as static source files.
13. **Secret masking.** Raw secret values MUST NEVER appear in any result field: not in evidence `data`/`snippet`/`note`/`extra`, finding `data`/`summary`/`limitations`, `result.data` or run limitations. Use `src/adapters/shared/secrets.ts` (`findSecretsInText`, `redactSecretsInText`, `maskSecret`): masked output is the first 4 characters + `…` (U+2026) + the last 2 characters when the raw value length is >= 10, otherwise `<redacted>`; private-key blocks collapse to their `-----BEGIN ... PRIVATE KEY-----` header + `<redacted>` with the body and END line scrubbed. Every snippet, note and fact built from file text passes through `redactSecretsInText()`; secret findings stay observations with rule-backed conclusions citing them and copying the masked evidence. URL credentials are redacted too: `redactUrlCredentials()` (also applied by `redactSecretsInText()`) strips URL userinfo and replaces sensitive query-parameter values (`token`, `access_token`, `api_key`, `key`, `secret`, `auth`, `password`, `signature`, `credential`, ...) with `<redacted>`, and the same redaction applies to file/source labels, titles, notes and ASAR `<archive>:<entry>` labels so secret-like filenames never appear raw; frontend/Electron tool output is recursively sanitized (`redactSecretsInJsonValue()`) before returning. Curated detectors only match text: they never validate or use secrets and never make network requests. Token-storage detection covers `setItem(key, "value")`, dot (`localStorage.token = "..."`) and bracket (`sessionStorage["token"] = "..."`) assignments (with optional `window.`/`globalThis.` prefixes) and masks stored literals of any length (short values become `<redacted>`); generic quote assignments skip obvious placeholders and benign identifier-like values (plain lowercase words, dotted identifiers such as `document.cookie`, lowercase hyphenated words). Secret scanning is linear (`scanSecretsInText()`): adjacent unterminated PEM headers separated only by whitespace merge into one finding and secret findings are capped at 1000 per run, with `data.truncated: true` plus an explicit run limitation whenever merging/capping changes the output. `snippet` fields are bounded to <= 200 characters after final redaction/masking, and local adapter `WardError` `message`/`hint`/`details` redact secret-like path/entry/file labels. Tests serialize the whole result and assert raw fixture secrets do not appear.

## Core contracts (short version)

- `TargetAdapter` (`src/core/types.ts`): `id`, `name`, `description`, `targetKinds`, `externalTools`, `tools`, optional `detect`, `validateTarget`, `execute`. See `docs/design.md`.
- `TargetKind`: `{ id, label, description, source? }`; `source` ∈ `file` (default/omitted) | `directory` | `url`. `TargetRef.path` is the locator: absolute path for file/directory targets, URL for url targets; `sizeBytes`/`sha256` are set for file targets only.
- `ToolDescriptor`: `{ name, description, returns, inputSchema, limitations[], readOnly }`.
- `Evidence`: `{ kind, source, offset?, length?, address?, location?, snippet?, note?, extra? }`; `kind` ∈ `file | string | address | json | location | http | tls`.
- `Finding`: `{ id, findingType, kind, title, summary?, data, evidence[], limitations[], confidence?, cwe?, tags?, verification?, references?, severity?, remediation?, rule?, meta }`.
- `Remediation`: `{ summary, steps?, links? }`; `RuleRef`: `{ id, pack, version }`; `Severity`: `info | low | medium | high | critical`.
- `ToolRunResult`: `{ schemaVersion: 1, meta, findings[], limitations[], summary?, data? }`.
- Rule layer (exported from `src/rules/index.ts` and the package root): `evaluateRules(input)`, `Rule`, `RulePack`, `RuleFact`, `RuleContext`, `RuleMatch`, `EvaluateRulesInput`, `EvaluateRulesOutput`, `FACT_KINDS`, `FactKind`, `builtinRulePacks`, `getBuiltinRulePacks` and the fact payload types in `src/rules/facts.ts`. `FACT_KINDS` holds the five Phase 2 website kinds plus the Phase 3 `FRONTEND_*` and `ELECTRON_*` kinds; fact payload interfaces are type-only and the module has no runtime logic beyond `FACT_KINDS`.
- `WardError` (`src/core/errors.ts`): `code`, `message`, optional `hint`, `details`; `exitCode` derived from `ERROR_EXIT_CODES`. Codes: INVALID_ARGUMENT (2), TARGET_NOT_FOUND (3), TARGET_NOT_A_FILE (3), TARGET_UNSUPPORTED (3), TARGET_REJECTED (3), TOOL_NOT_FOUND (4), MISSING_EXTERNAL_TOOL (5), TOOL_EXECUTION_FAILED (1), RESULT_INVALID (1), INTERNAL_ERROR (1).
- Core API (exported from `src/core/index.ts`): `runTool(request, options?)`, `listTargets(registry?)`, `listTools(registry?, selector?)`, `serializeResult`, `deserializeResult`, `canonicalJson`, `validateToolRunResult`, `createRegistry`, `validateToolArgs`, `getToolValidator`, `checkSchemaCompiles`, `hasExecutableOnPath`, `WardError`, `toErrorPayload`, `ERROR_EXIT_CODES`, `RESULT_SCHEMA_VERSION`, `WARD_VERSION` and the shared types.
- Adapter registry API (exported from `src/adapters/index.ts`): `builtinAdapters`, `createBuiltinRegistry()`, `getDefaultRegistry()`, `genericStringsAdapter`. `src/index.ts` (package root) re-exports `src/core/index.ts`, `src/adapters/index.ts` and `src/rules/index.ts`.

## Adding a target adapter

1. Create `src/adapters/<name>/` implementing `TargetAdapter`; declare `targetKinds` (with `source` when not a regular file), `externalTools` (with `installHint`), `tools` (agent-guiding `description`, `returns`, JSON Schema draft 2020-12 `inputSchema` with property descriptions, static `limitations`), `detect`, `validateTarget`, `execute`. `inputSchema` must omit `$schema` or set `https://json-schema.org/draft/2020-12/schema`; other dialects (e.g. draft-07) fail registration.
2. Register it in `src/adapters/index.ts` (`builtinAdapters`).
3. Keep tool-specific logic in the adapter; never in CLI/MCP. Collection stays in the adapter; judgment belongs in rule packs evaluated through `evaluateRules` (`src/rules/`). Raw collection tools emit observations only; rule-scan tools return observations + rule conclusions.
4. Add unit tests (`test/<name>.test.ts`), and CLI/MCP coverage through the existing end-to-end test helpers. Network adapters use only local `127.0.0.1` HTTP/HTTPS fixture servers and include scope-enforcement, request-cap and redaction tests. Local frontend/Electron adapters build fixtures at test runtime in temp directories (never committed as static bad-format files), reuse `src/adapters/shared/` helpers, and assert that no raw secret appears in serialized results.
5. Document the adapter in `docs/design.md` (status and roadmap) and update `skills/ward/` if the methodology changes.

## Skill layer

`skills/ward/SKILL.md` is the agent-facing methodology; keep it consistent with tool descriptors, `schema/ward-result.schema.json` and `docs/evidence-contract.md`. Reference material lives in `skills/ward/references/`. README explains how to register the skill with Claude Code, Codex, Cursor and other agents.

## Commit & PR conventions

- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), focused commits.
- PR descriptions are organized by the three layers (tool surface, skill methodology, evidence contract) and list the exact commands run and their results; PRs are reviewed by the QA bot before merge.
- Never commit `dist/`, `node_modules/`, logs or secrets. Feature work never lands by pushing directly to `main`; it lands through a PR.
