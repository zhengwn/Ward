# Evidence Contract — Agent Quick Reference

Ward 的机器输出统一为 `ToolRunResult`（`schemaVersion: 1`，Ward 0.1.0）。规范全文：`docs/evidence-contract.md`；结构契约：`schema/ward-result.schema.json`（JSON Schema 2020-12）。本页是给 agent 的速查，任何冲突以规范文档 + schema 为准。

## 1. `ToolRunResult`

| 字段            | 必填 | 说明                                                                                        |
| --------------- | ---- | ------------------------------------------------------------------------------------------- |
| `schemaVersion` | 是   | 必须为 `1`。                                                                                |
| `meta`          | 是   | `ResultMeta`: `target`, `tool`, `adapter`, `timestamp`, `wardVersion`, `durationMs`（≥0）。 |
| `findings`      | 是   | `Finding[]`，可以为空数组。                                                                 |
| `limitations`   | 是   | 非空字符串数组（run 级限制）。                                                              |
| `summary`       | 否   | string。                                                                                    |
| `data`          | 否   | JSON object。                                                                               |

未知属性一律拒绝（`additionalProperties: false`）。

## 2. `TargetRef` / `FindingMeta` / `ResultMeta`

```text
TargetRef  { path, kind, adapter, sizeBytes?, sha256? }
FindingMeta { target, tool, adapter, timestamp }
ResultMeta  { target, tool, adapter, timestamp, wardVersion, durationMs }
```

- `timestamp`：ISO-8601 UTC，形如 `2026-12-31T01:25:00.000Z`（`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,3})?Z$` 且可被 `Date.parse` 解析）。
- `sha256`：64 位小写 hex；`sizeBytes`：非负整数。
- 文本字段要求"非空"时指至少包含一个非空白字符（`\S`）。
- `meta.target.adapter` 必须等于 `meta.adapter`（validator 语义规则，schema 无法表达）。
- 每个 finding 的 `meta` 必须与 result `meta` 一致：`target` 深比较相等，`tool`、`adapter`、`timestamp` 相同（validator 语义规则）。

## 3. `Finding`

| 字段           | 必填            | 规则                                                                                                           |
| -------------- | --------------- | -------------------------------------------------------------------------------------------------------------- |
| `id`           | 是              | 非空，**result 内唯一**（validator 语义规则）。                                                                |
| `findingType`  | 是              | `"observation"`（工具产出的可验证事实）或 `"conclusion"`（analyst/agent 的风险判断）。工具默认 `observation`。 |
| `kind`         | 是              | 非空，如 `string.match` / `credential.hardcoded`。                                                             |
| `title`        | 是              | 非空。                                                                                                         |
| `summary`      | 否              | string。                                                                                                       |
| `data`         | 是              | 任意 JSON 值，必须存在。                                                                                       |
| `evidence`     | 是              | 至少 1 条 `Evidence`。                                                                                         |
| `limitations`  | 是              | 至少 1 条非空字符串。                                                                                          |
| `confidence`   | conclusion 必填 | 0..1；observation 省略时视为确定性原始观测（按 1 处理）。                                                      |
| `cwe`          | 否              | 非空、不重复、`^CWE-[1-9][0-9]*$`，如 `["CWE-798"]`。                                                          |
| `tags`         | 否              | 非空字符串数组。                                                                                               |
| `verification` | 否              | `{ status: "unverified" \| "verified" \| "refuted", method?, notes? }`。                                       |
| `references`   | conclusion 必填 | 非空字符串数组：被引用的 observation finding id。                                                              |
| `meta`         | 是              | `FindingMeta`（`target`, `tool`, `adapter`, `timestamp`）。                                                    |

## 4. `Evidence`

| 字段       | 必填 | 规则                                                                |
| ---------- | ---- | ------------------------------------------------------------------- |
| `kind`     | 是   | `file`、`string`、`address`、`json`、`location` 之一。              |
| `source`   | 是   | 非空：目标路径或子来源。                                            |
| `offset`   | 否   | 非负整数：字节偏移（不是字符偏移）。                                |
| `length`   | 否   | 非负整数：字节长度。                                                |
| `address`  | 否   | `^0x[0-9a-fA-F]+$`，如 `"0x401000"`。                               |
| `location` | 否   | `{ line, column }`，两者必填，1-based 正整数。                      |
| `snippet`  | 否   | string：证据原文摘录（`generic-strings` 最多前 200 字符 + `...`）。 |
| `note`     | 否   | string：这条证据说明什么。                                          |
| `extra`    | 否   | JSON object：工具特定细节。                                         |

`generic_strings_extract` 的 evidence 形如：
`{ "kind": "string", "source": "<abs target path>", "offset": 288, "length": 30, "snippet": "api_key=EXAMPLE_NOT_A_REAL_KEY", "note": "Printable ascii string at byte offset 0x120 (length 30 bytes)." }`。

## 5. Observation vs Conclusion（硬规则）

- **Observation**：工具产出的可验证事实（例如"offset 0x120 处存在字符串 X"）。**不得**写成漏洞判断。
- **Conclusion**：analyst/agent 从 observation 推导出的漏洞/风险判断。**必须**同时有 `confidence`（0..1）与非空 `references`（observation 的 finding id），并且仍然必须有 `evidence`（≥1）与 `limitations`（≥1）。
- 不得把判断写进 `findingType: "observation"`；也不得把原始字符串直接称为"已确认漏洞"。
- Phase 1 的工具**只产出 observation**；conclusion 由你（agent/analyst）书写并放进同一契约的 envelope 中校验。

## 6. 引用规则（Citation）

1. 每个 conclusion 必须写 `references: ["<observation id>", ...]`，并附 `evidence`（`source` + `offset`/`length`/`snippet` 或 `address`）。
2. offset 用十进制字节数、length 用字节数；原样复制 Ward 返回值，不要改写或取整。
3. 无引用的结论无效；引用不存在的 id 视为不严谨（无法追溯）。
4. `generic_strings_extract` 生成的 id 形如 `generic_strings_extract:1`（按返回顺序 1-based）。

## 7. Confidence guide

| 情况                                                              | `confidence` | `verification.status`         |
| ----------------------------------------------------------------- | ------------ | ----------------------------- |
| 已独立验证/复现（如按 offset 重新读字节一致，或二次定向扫描一致） | `>= 0.9`     | `verified`                    |
| 强静态证据支持，但未端到端复现                                    | `0.6–0.9`    | `unverified`（写清 `method`） |
| 仅假设/推测                                                       | `< 0.6`      | `unverified`                  |
| 被证据反驳                                                        | —            | `refuted`（不要作为结论上报） |

## 8. 可校验的 conclusion 模板

下面的完整 `ToolRunResult` 可直接通过 `schema/ward-result.schema.json` 与 `deserializeResult` 校验（Phase 1 工具不产出 conclusion；由 analyst/agent 生成。result 与 finding 的 `meta` 必须一致：`meta.target.adapter === meta.adapter`，finding 的 `target`/`tool`/`adapter`/`timestamp` 与 result `meta` 相同，因此报告时间戳同时写入 result 与 finding meta）：

```json
{
  "schemaVersion": 1,
  "meta": {
    "target": {
      "path": "/abs/path/sample.bin",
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
          "source": "/abs/path/sample.bin",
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
          "path": "/abs/path/sample.bin",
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

## 9. 如何校验

- **JSON Schema 2020-12（Ajv）**：`import Ajv2020 from 'ajv/dist/2020.js'`，编译 `schema/ward-result.schema.json`，校验解析后的对象。
- **Built library**（推荐，额外检查 finding id 唯一性、`meta.target.adapter === meta.adapter`、finding `meta` 与 result `meta` 一致（target/tool/adapter/timestamp）以及 timestamp 可解析性）：
  - `import { deserializeResult, validateToolRunResult, serializeResult } from './dist/index.js'`
  - `deserializeResult(text)`：解析并校验 canonical JSON 文本（CLI `--json` stdout / MCP `content[0].text`）；失败抛 `WardError`（`RESULT_INVALID`，`details.issues`）。
  - `validateToolRunResult(obj)`：校验已解析对象。
  - `serializeResult(result)`：校验后输出 canonical 单行 JSON（key 排序、无空白、数组顺序保留）。
- **注意**：JSON Schema 只校验结构；validator 额外强制这些语义规则：finding id 在 result 内唯一、`meta.target.adapter === meta.adapter`、每个 finding 的 `meta`（target/tool/adapter/timestamp）与 result `meta` 完全一致，以及 timestamp 可被 `Date.parse` 解析。
- **错误输出**不是 `ToolRunResult`，而是 `ErrorPayload`：`{"error":{"code","message","hint?","details?"}}`；错误码与退出码：`INVALID_ARGUMENT` 2、`TARGET_*` 3、`TOOL_NOT_FOUND` 4、`MISSING_EXTERNAL_TOOL` 5、`TOOL_EXECUTION_FAILED`/`RESULT_INVALID`/`INTERNAL_ERROR` 1。
