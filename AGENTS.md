# AGENTS.md — Ward

This file is the working agreement for every human, bot and worker changing this repository. Read it before touching code.

## What Ward is

Ward is an extensible, evidence-first analysis toolkit for authorized security research, teaching, interoperability work, CTF challenges and debugging software you own. It ships as:

- a CLI (`ward`) for humans and scripts;
- an MCP server (`dist/mcp/server.js`, stdio) that exposes the same tools to MCP clients;
- a core library (`src/core`) plus pluggable target adapters (`src/adapters`).

Both entry points call the same core runner and share one result model (`ToolRunResult`). Never duplicate business logic in the CLI or MCP layer.

Phase 1 ships the framework and one zero-dependency example adapter (`generic-strings`). More adapters come later. Non-goals for Phase 1: native-binary/Ghidra integration, GUI, multiple concrete adapters, npm publish.

## Compliance

Ward is only for legal, authorized use: security research on systems you are allowed to test, education, interoperability, CTF, and debugging your own software. It must not be used to bypass DRM, license checks, anti-cheat or to gain unauthorized access. Do not add features whose purpose is circumvention.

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

Before finishing any change, run `npm run build && npm run check` (or at minimum `npm run build && npm test` plus lint/format) and report the exact commands and their results.

## Layout

```
src/
  core/        shared contracts and runtime: types, errors, evidence serialization, registry, validation/runner, catalog
  adapters/    built-in target adapters (generic-strings first)
  cli/         CLI entry (src/cli/main.ts -> dist/cli/main.js, bin "ward")
  mcp/         MCP stdio server (src/mcp/server.ts -> dist/mcp/server.js)
  index.ts     public library surface
test/          vitest specs (test/**/*.test.ts)
docs/          design and adapter roadmap
```

## Non-negotiable rules

1. **Evidence-first.** Every finding carries at least one `Evidence` (source path plus offset/length/address/location/snippet as applicable), a non-empty `limitations` list, and `meta` (target, tool, adapter, timestamp). The runner and `validateToolRunResult` enforce this; never bypass them.
2. **No silent degradation.** Missing targets, bad arguments, unknown tools/kinds and missing external tools (`jadx`, `ghidra`, `hopper`, ...) must raise a `WardError` with a `code`, an actionable `hint` and `details`. A tool must never return "best effort" results when a prerequisite is absent. Do not catch `WardError` and continue.
3. **Read-only tools.** Phase 1 tools never modify the target or the machine state. `ToolDescriptor.readOnly` stays `true`.
4. **Stable, shared output.** CLI `--json` and MCP results serialize the same `ToolRunResult` through `serializeResult()` (canonical JSON, sorted keys). Human output is rendered from the same object.
5. **ESM + Node >= 22.19.** Relative imports in TypeScript must end in `.js` (NodeNext). No `require`, no default exports in `src/`.
6. **Strict TypeScript.** `strict`, `noUncheckedIndexedAccess`, `noUnusedLocals/Parameters`, `verbatimModuleSyntax` are on. Use `import type` for type-only imports. Avoid `any`; prefer `unknown` + narrowing.
7. **Tool names are MCP-safe**: `[a-z0-9_]+ `, unique across adapters, e.g. `generic_strings_extract`.
8. **Shared files change serially.** `package.json`, `package-lock.json`, `tsconfig.json`, lint/format config, `src/core/types.ts`, `src/core/errors.ts`, `src/core/evidence.ts` are shared contracts. Coordinate before editing; never let parallel workers edit them concurrently.
9. **Tests for every behaviour change.** Bug fixes get a regression test; every error path gets a test; adapter tools get unit tests plus CLI or MCP end-to-end coverage. Use `vitest` (`import { describe, expect, it } from 'vitest'`).

## Core contracts (short version)

- `TargetAdapter` (`src/core/types.ts`): `id`, `name`, `description`, `targetKinds`, `externalTools`, `tools`, optional `detect`, `validateTarget`, `execute`. See `docs/design.md`.
- `Evidence`: `{ kind, source, offset?, length?, address?, location?, snippet?, note?, extra? }`.
- `Finding`: `{ id, kind, title, summary?, data, evidence[], limitations[], meta }`.
- `ToolRunResult`: `{ schemaVersion: 1, meta, findings[], limitations[], summary?, data? }`.
- `WardError` (`src/core/errors.ts`): `code`, `message`, optional `hint`, `details`; `exitCode` derived from `ERROR_EXIT_CODES`. Codes: INVALID_ARGUMENT (2), TARGET_NOT_FOUND (3), TARGET_NOT_A_FILE (3), TARGET_UNSUPPORTED (3), TARGET_REJECTED (3), TOOL_NOT_FOUND (4), MISSING_EXTERNAL_TOOL (5), TOOL_EXECUTION_FAILED (1), RESULT_INVALID (1), INTERNAL_ERROR (1).
- Runner API (exported from `src/core/index.ts`): `runTool(request, options?)`, `listTargets(registry?)`, `listTools(registry?, selector?)`, `serializeResult`, `deserializeResult`, `canonicalJson`, `createRegistry`, `getDefaultRegistry`, `WARD_VERSION`.

## Adding a target adapter

1. Create `src/adapters/<name>/` implementing `TargetAdapter`; declare `targetKinds`, `externalTools` (with `installHint`), `tools` (JSON Schema + static `limitations`), `detect`, `validateTarget`, `execute`.
2. Register it in `src/adapters/index.ts` (`builtinAdapters`).
3. Keep tool-specific logic in the adapter; never in CLI/MCP.
4. Add unit tests (`test/<name>.test.ts`), and CLI/MCP coverage through the existing end-to-end test helpers.
5. Document the adapter in `docs/design.md` (status and roadmap).

## Commit & PR conventions

- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), focused commits.
- PR descriptions list the exact commands run and their results; PRs are reviewed by the QA bot before merge.
- Never commit `dist/`, `node_modules/`, logs or secrets. Feature work never lands by pushing directly to `main`; it lands through a PR.
