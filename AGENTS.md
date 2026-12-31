# AGENTS.md — Ward

This file is the working agreement for every human, bot and worker changing this repository. Read it before touching code.

## What Ward is

Ward is "REA for security": an extensible, evidence-first security analysis toolkit for authorized security research, teaching, interoperability work, CTF challenges and debugging software you own. It is organized in three layers:

1. **MCP tool surface** — target adapters expose tools to coding agents and humans. Every tool declares a JSON Schema `inputSchema`, a `returns` description, agent-guiding `description`, static `limitations`, and returns the shared `ToolRunResult`. The CLI (`ward`) and the MCP server (`dist/mcp/server.js`, stdio) call the same core runner; never duplicate logic in CLI/MCP.
2. **Skill methodology** — `skills/ward/SKILL.md` plus `skills/ward/references/` teach an agent when to use Ward, the standard workflow (scope & authorization → identify target → select tool → collect evidence → cross-verify → grade/report → list limitations), compliance boundaries and the evidence citation rule (every conclusion cites finding id + evidence).
3. **Evidence contract** — `ToolRunResult` (`src/core/types.ts`, `src/core/evidence.ts`), the public JSON Schema `schema/ward-result.schema.json` and `docs/evidence-contract.md`. Every finding is independently verifiable: `evidence[]` + `limitations[]` + `meta` (target/tool/adapter/timestamp), plus security semantics: `findingType` (`observation` vs `conclusion`), `confidence`, `cwe`, `tags`, `verification`, `references`.

Phase 1 ships the framework, one zero-dependency example adapter (`generic-strings`), the skill skeleton and the evidence contract. More adapters come later. Non-goals for Phase 1: native-binary/Ghidra integration, GUI, multiple concrete adapters, npm publish.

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

**Merge gate is local:** before finishing any change run `npm run build && npm run check` (or at minimum `npm run build && npm test` plus lint/format) and report the exact commands and results. GitHub Actions CI (`.github/workflows/ci.yml`) runs only on release published or manual `workflow_dispatch`; it is not triggered by push or pull requests. Phase 1 does not publish to npm.

## Layout

```
src/
  core/        shared contracts and runtime: types, errors, evidence serialization/validation, registry, runner, catalog
  adapters/    built-in target adapters (generic-strings first)
  cli/         CLI entry (src/cli/main.ts -> dist/cli/main.js, bin "ward")
  mcp/         MCP stdio server (src/mcp/server.ts -> dist/mcp/server.js)
  index.ts     public library surface
schema/        public JSON Schema files (ward-result.schema.json = ToolRunResult contract)
skills/ward/   agent skill: SKILL.md + references/ (methodology, evidence contract, workflows)
docs/          design (three layers), evidence contract, adapter roadmap
test/          vitest specs (test/**/*.test.ts)
```

## Non-negotiable rules

1. **Evidence-first.** Every finding carries at least one `Evidence` (source path plus offset/length/address/location/snippet as applicable), a non-empty `limitations` list, and `meta` (target, tool, adapter, timestamp). The runner and `validateToolRunResult` enforce this; never bypass them. `validateToolRunResult` also enforces the semantic rules JSON Schema cannot express: unique finding ids, `meta.target.adapter === meta.adapter`, and every finding `meta` matching the result `meta` (target/tool/adapter/timestamp).
2. **No silent degradation.** Missing targets, bad arguments, unknown tools/kinds and missing external tools (`jadx`, `ghidra`, `hopper`, ...) must raise a `WardError` with a `code`, an actionable `hint` and `details`. A tool must never return "best effort" results when a prerequisite is absent. Do not catch `WardError` and continue.
3. **Observation vs conclusion.** Tool output defaults to `findingType: "observation"` (a verifiable fact). `"conclusion"` is a vulnerability/risk claim derived by an analyst or agent: it must carry `confidence` (0..1), non-empty `references` to the observation finding ids it relies on, and at least one `evidence` entry. Every conclusion cites finding id + evidence.
4. **Read-only tools.** Phase 1 tools never modify the target or the machine state. `ToolDescriptor.readOnly` stays `true`.
5. **Stable, shared output.** CLI `--json` and MCP results serialize the same `ToolRunResult` through `serializeResult()` (canonical JSON, sorted keys). Human output is rendered from the same object.
6. **ESM + Node >= 22.19.** Relative imports in TypeScript must end in `.js` (NodeNext). No `require`, no default exports in `src/`.
7. **Strict TypeScript.** `strict`, `noUncheckedIndexedAccess`, `noUnusedLocals/Parameters`, `verbatimModuleSyntax` are on. Use `import type` for type-only imports. Avoid `any`; prefer `unknown` + narrowing.
8. **Tool names are MCP-safe**: `[a-z0-9_]+`, unique across adapters, e.g. `generic_strings_extract`. Tool descriptors must guide an agent: non-empty `description` (purpose + when to use), `returns` (returned fields), `inputSchema` property descriptions and non-empty `limitations`. `ToolDescriptor.inputSchema` is JSON Schema **draft 2020-12** (Ajv 2020-12): omit `"$schema"` or set the 2020-12 meta-schema; a different dialect such as draft-07 is rejected at registration with `INVALID_ARGUMENT`. Tool argument schemas must not declare properties named `target` or `kind` (reserved for the CLI/MCP target wrapper).
9. **Shared contract files change serially.** `package.json`, `package-lock.json`, `tsconfig.json`, lint/format config, `src/core/types.ts`, `src/core/errors.ts`, `src/core/evidence.ts`, `schema/ward-result.schema.json`, `docs/evidence-contract.md` and this file are shared contracts. Any change to `Finding`/`ToolRunResult` must update the types, the `validateToolRunResult` validator, the JSON Schema, `docs/evidence-contract.md` and this file together. Never let parallel workers edit shared contracts concurrently.
10. **Tests for every behaviour change.** Bug fixes get a regression test; every error path gets a test; adapter tools get unit tests plus CLI or MCP end-to-end coverage; the JSON Schema and the validator must be tested for agreement. Use `vitest` (`import { describe, expect, it } from 'vitest'`).

## Core contracts (short version)

- `TargetAdapter` (`src/core/types.ts`): `id`, `name`, `description`, `targetKinds`, `externalTools`, `tools`, optional `detect`, `validateTarget`, `execute`. See `docs/design.md`.
- `ToolDescriptor`: `{ name, description, returns, inputSchema, limitations[], readOnly }`.
- `Evidence`: `{ kind, source, offset?, length?, address?, location?, snippet?, note?, extra? }`.
- `Finding`: `{ id, findingType, kind, title, summary?, data, evidence[], limitations[], confidence?, cwe?, tags?, verification?, references?, meta }`.
- `ToolRunResult`: `{ schemaVersion: 1, meta, findings[], limitations[], summary?, data? }`.
- `WardError` (`src/core/errors.ts`): `code`, `message`, optional `hint`, `details`; `exitCode` derived from `ERROR_EXIT_CODES`. Codes: INVALID_ARGUMENT (2), TARGET_NOT_FOUND (3), TARGET_NOT_A_FILE (3), TARGET_UNSUPPORTED (3), TARGET_REJECTED (3), TOOL_NOT_FOUND (4), MISSING_EXTERNAL_TOOL (5), TOOL_EXECUTION_FAILED (1), RESULT_INVALID (1), INTERNAL_ERROR (1).
- Core API (exported from `src/core/index.ts`): `runTool(request, options?)`, `listTargets(registry?)`, `listTools(registry?, selector?)`, `serializeResult`, `deserializeResult`, `canonicalJson`, `validateToolRunResult`, `createRegistry`, `validateToolArgs`, `getToolValidator`, `checkSchemaCompiles`, `hasExecutableOnPath`, `WardError`, `toErrorPayload`, `ERROR_EXIT_CODES`, `RESULT_SCHEMA_VERSION`, `WARD_VERSION` and the shared types.
- Adapter registry API (exported from `src/adapters/index.ts`): `builtinAdapters`, `createBuiltinRegistry()`, `getDefaultRegistry()`, `genericStringsAdapter`. `src/index.ts` (package root) re-exports both `src/core/index.ts` and `src/adapters/index.ts`.

## Adding a target adapter

1. Create `src/adapters/<name>/` implementing `TargetAdapter`; declare `targetKinds`, `externalTools` (with `installHint`), `tools` (agent-guiding `description`, `returns`, JSON Schema draft 2020-12 `inputSchema` with property descriptions, static `limitations`), `detect`, `validateTarget`, `execute`. `inputSchema` must omit `$schema` or set `https://json-schema.org/draft/2020-12/schema`; other dialects (e.g. draft-07) fail registration.
2. Register it in `src/adapters/index.ts` (`builtinAdapters`).
3. Keep tool-specific logic in the adapter; never in CLI/MCP.
4. Add unit tests (`test/<name>.test.ts`), and CLI/MCP coverage through the existing end-to-end test helpers.
5. Document the adapter in `docs/design.md` (status and roadmap) and update `skills/ward/` if the methodology changes.

## Skill layer

`skills/ward/SKILL.md` is the agent-facing methodology; keep it consistent with tool descriptors, `schema/ward-result.schema.json` and `docs/evidence-contract.md`. Reference material lives in `skills/ward/references/`. README explains how to register the skill with Claude Code, Codex, Cursor and other agents.

## Commit & PR conventions

- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), focused commits.
- PR descriptions are organized by the three layers (tool surface, skill methodology, evidence contract) and list the exact commands run and their results; PRs are reviewed by the QA bot before merge.
- Never commit `dist/`, `node_modules/`, logs or secrets. Feature work never lands by pushing directly to `main`; it lands through a PR.
