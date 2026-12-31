---
name: ward
description: Ward 是一个面向 coding agents 的 evidence-first 安全分析工具包（MCP server + CLI）。当你需要对**已获授权**的本地目标文件做安全分析时加载本技能：未知二进制/样本 triage、CTF 题目、strings 与 offset 证据提取、端点/凭据线索排查、结构化 findings 报告。不适用于未授权访问、DRM/license/anti-cheat 绕过或任何缺乏授权的目标。
---

# Ward — Agent Skill

Ward 是 "REA for security"：Layer 1 是 MCP tool surface 与 CLI，Layer 2 是本技能（方法论），Layer 3 是 evidence contract（`ToolRunResult`）。你的工作不是"跑一个工具然后猜"，而是**先确认授权、再取证、再交叉验证、最后带引用地下结论**。

配套参考：

- `skills/ward/references/evidence-contract.md` — evidence contract 速查（字段表、observation vs conclusion、引用规则、confidence guide、可校验的 conclusion JSON 模板）。
- `skills/ward/references/workflows.md` — 常见场景 workflow（CTF/未知 binary triage、自有应用/firmware 审计、错误恢复表、planned adapters）。

## 1. 何时使用 / 何时不要使用

**使用 Ward 的前提（必须全部满足）：**

- 目标是**合法且已获授权**的安全测试/研究、教学、interoperability work、CTF 赛题，或调试你自己拥有的软件。
- 你清楚目标路径、授权范围（scope）和停止条件，并能向用户说明授权依据。

**绝对不要使用 Ward：**

- 绕过 DRM、license/authorization checks、anti-cheat，或获取未授权访问。
- 分析你或用户没有权限的目标；授权不明确时**立即停止并向用户确认**，不要"先跑再说"。
- 对任何工具返回的字符串/证据，在未验证前不要宣称"已确认漏洞"或"可被利用"。

在任何分析开始前，向用户确认并记录：目标路径、授权依据（为什么可以分析这个文件）、scope 边界、哪些不在范围内、遇到什么情况应停止。将范围外的请求明确拒绝，并引导用户回到已授权目标。

## 2. 前置条件

1. **工具可用**：Ward MCP server 的 tools 已出现在你的工具列表中（动态 `tools/list`），或 CLI 可达：`node dist/cli/main.js`（安装 bin 后为 `ward`）。
2. **先发现工具，再选工具**：通过 MCP `tools/list` 或 CLI 列出已注册工具：
   - `node dist/cli/main.js targets` — 列出 target kinds（`KIND`、`ADAPTER`、`TOOLS`、`EXTERNAL TOOLS`、`DESCRIPTION`）。
   - `node dist/cli/main.js tools generic-file` — 按 target kind id 或 adapter id（`generic-strings`）筛选工具。
   - `node dist/cli/main.js tools --json` — 机器可读的 `{"tools": [...]}`，含 `inputSchema`、`returns`、`limitations`。
3. **读描述再调用**：每个工具都有 `description`（用途 + 何时使用）、`returns`（返回字段）、`inputSchema`（参数 JSON Schema draft 2020-12 + 默认值）和 `limitations`（静态限制）。调用前必须读完这三项；不要猜测参数或返回结构。
4. **外部工具**：检查工具所需的外部 executable；缺失时 Ward 会返回 `MISSING_EXTERNAL_TOOL`（带 `installHint`），**绝不伪造结果**，应告知用户安装什么（Phase 1 的 `generic_strings_extract` 不需要外部工具）。

## 3. 标准流程

### Step 1 — 确认范围与授权

在调用任何工具前，向用户确认：

- 目标文件路径（target path）是什么；
- 授权依据（permission basis）是什么：CTF 赛题 / 自有软件 / 书面授权的评估 / 教学用途；
- scope 内与 scope 外分别是什么；
- 遇到什么情况停止（例如发现真实凭据、越权内容）。

把结果记录在你的分析记录里。若用户无法说明授权，拒绝执行并说明原因。

### Step 2 — 识别目标类型

- 列出 target kinds：`node dist/cli/main.js targets`（或 MCP `tools/list` 查看已有工具支持的 kind）。
- 记录目标路径、大小和 sha256 —— 这些来自之后任何一次成功调用的 `meta.target`（`path`、`sizeBytes`、`sha256`），不要手算或编造。
- 若没有任何 adapter 支持该目标（`TARGET_UNSUPPORTED`）或目标不可读/不是普通文件（`TARGET_REJECTED` / `TARGET_NOT_A_FILE`），**如实报告不支持**，不要猜测工具能处理它。
- 显式指定 kind 可用 `--kind <kind>`；省略时由 adapter 的 `detect()` 自动选择。

### Step 3 — 选择工具

- 从 `tools/list` 或 `ward tools <kind>` 读取候选工具的 `description`、`returns`、`limitations`。
- 选择**侵入性最小**且参数能满足目标的工具；确认所需外部工具是否可用。
- 规划参数：先广后窄——先用默认/宽范围扫描了解概况，再用 `pattern`、`minLength`、`offset`、`limit`、`maxResults` 收窄。
- 对 `generic_strings_extract`：默认参数为 `minLength: 4`、`encoding: "ascii"`、`offset: 0`、`maxResults: 500`、`limit` 省略（扫描到文件末尾）；`pattern` 为 JavaScript 正则（无 flags），只返回匹配的候选字符串；`encoding: "utf16le"` 时 `offset` 必须为偶数（否则 `INVALID_ARGUMENT`）。

CLI 调用示例：

```sh
node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"minLength":6,"maxResults":50}' --json
node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"pattern":"flag\\{[^}]+\\}"}' --json
```

MCP `tools/call` 参数示例（`target` 必填，`kind` 可选，其余为工具参数）：

```json
{
  "name": "generic_strings_extract",
  "arguments": {
    "target": "/abs/path/sample.bin",
    "minLength": 6,
    "pattern": "flag\\{[^}]+\\}"
  }
}
```

### Step 4 — 取证

- 用 `target` + 工具参数调用；**完整保留 `ToolRunResult` JSON**（CLI `--json` 的 stdout，或 MCP 的 `content[0].text` / `structuredContent`）。
- 记录：工具名、参数、`meta.timestamp`、`meta.target.sha256`、`meta.target.path`、`wardVersion`。
- 检查 `data.truncated` 和 `limitations`：
  - `generic_strings_extract` 的 `data = { scannedBytes, returned, truncated, encoding, minLength }`；`scannedBytes` 是**本次请求范围（`offset..offset+limit`）内**扫描的字节数，**不是**绝对文件位置；`truncated: true` 表示达到 `maxResults` 提前停止，`limitations` 会给出"additional matching strings may exist after byte offset 0x..."，其中的 `0x...` 是**绝对文件字节偏移**。
  - 后续跟进用 `offset`（设为该绝对偏移 + 1，或从该位置附近继续）和/或提高 `maxResults`、加 `pattern` 收窄；**不要假设已扫描全文件**。
  - `minLength`、`encoding` 或 `pattern` 可能导致漏掉内容；必要时换参数再扫（如 `utf16le`、较小 `minLength`）。
- 每条 finding 的 `data`（如 `{ value, offset, length, encoding }`）与 `evidence[0]`（`kind: "string"`、`source`、`offset`、`length`、`snippet`、`note`）互相印证。

### Step 5 — 交叉验证

在形成任何结论之前，先尝试**反驳**它：

- 按报告出的 `offset`/`length` 重新读取目标字节独立核对，例如 `xxd -s <offset> -l <length> ./sample.bin` 或 `dd`；确认 `value`、`offset`、`length` 一致。
- 或运行第二次定向扫描（如精确 `pattern`、不同 `encoding`、`offset`/`limit` 局部扫描）确认结果可复现。
- 设置 `verification`：`{ "status": "verified" | "refuted" | "unverified", "method": "...", "notes": "..." }`；`method` 写可复现的步骤。
- 严格区分**事实**（observation：某 offset 上有某个字符串）与**解释**（conclusion：这暗示硬编码凭据/某个漏洞）。无法验证的解释必须标为 `unverified` 并降低 `confidence`。

### Step 6 — 分级与报告

- 把 observation 原样保留为 `findingType: "observation"`（可直接引用 Ward 返回的 finding 对象，含其 `id`）。
- 需要给出风险/漏洞判断时，写成独立的 `findingType: "conclusion"` finding（字段见第 4 节模板）：必须有 `confidence`（0..1）、`references`（被引用的 observation finding id 数组）、至少一条 `evidence`、`limitations`，可选 `cwe`、`tags`、`verification`。
- **未经验证不得把 observation 表述为"已确认漏洞"**；定性分级严重性/可能性（如 high/medium/low）并说明依据。
- 向用户提交的报告结构建议：
  1. **Summary** — 一句话结论 + 关键 finding。
  2. **Scope & authorization** — 目标、授权依据、scope 边界。
  3. **Target metadata** — path、sizeBytes、sha256、tool、adapter、timestamp、wardVersion。
  4. **Observations** — 列 observation finding（id + 值 + offset/length + evidence 引用）。
  5. **Conclusions** — 列 conclusion finding（id + 判断 + confidence + references + cwe/tags + verification）。
  6. **Verification** — 做了哪些独立复核及结果。
  7. **Limitations** — run/finding limitations + 未测试的内容。
  8. **Next steps** — 建议的后续工具/人工验证（不夸大）。

### Step 7 — 列出 limitations

- 每次报告都必须列出：result 级 `limitations`、每个 finding 的 `limitations`、以及**未测试的内容**；不要宣称"已穷尽/全部覆盖"。
- 明确说明输出是否被截断（`truncated`）、编码覆盖缺口（`generic_strings_extract` 只识别 ASCII 0x20–0x7E 与 UTF-16LE ASCII，不解析 UTF-8 多字节）、以及没有 semantic/cross-reference/disassembly 分析。
- 若使用外部工具缺失或从未运行，也要写明。

## 4. 证据引用规则

1. **每个 conclusion 必须引用 observation finding id + evidence**：`references` 填 observation 的 `id`（可跨 result，例如 `"generic_strings_extract:1"`），`evidence` 给出 `source`（目标路径）+ `offset`/`length`/`snippet`（或 `address`）。**不允许无引用的结论**。
2. **精确引用 offset**：`offset` 是字节偏移（十进制），`length` 是字节长度；`snippet` 是原文截断（`generic_strings_extract` 取前 200 字符，超出追加 `...`）。引用时保留 Ward 原始数值，不要改写或四舍五入。
3. **observation 与 conclusion 不得混写**：一个 finding 要么是事实，要么是判断；不要把判断塞进 `findingType: "observation"`，也不要把原始字符串直接标为 "vulnerability"。
4. **confidence guide**：
   - 已独立验证/可复现（如字节复核一致、`verification.status: "verified"`）：`>= 0.9`；
   - 有较强静态证据支持但未端到端复现（`verification.status: "unverified"`，方法明确）：`0.6–0.9`；
   - 只是假设/推测：`< 0.6`，标 `verification.status: "unverified"`，并在 `limitations` 中明确说明。
5. **conclusion 模板**（完整的 `ToolRunResult` envelope，便于用 `deserializeResult` 或 `schema/ward-result.schema.json` 直接校验；Phase 1 工具本身只产出 observation，conclusion 由 analyst/agent 生成）：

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

说明：result 的 `meta` 沿用来源 observation result 的 `target`/`tool`/`adapter`/`wardVersion`，并在 result 与 finding 上使用同一个报告时间戳（validator 要求 `meta.target.adapter === meta.adapter`，且每个 finding 的 `meta` 与 result `meta` 的 `target`/`tool`/`adapter`/`timestamp` 完全一致）；`references` 必须是观测 finding 的 id；`confidence` 必须在 0..1。完整契约见 `skills/ward/references/evidence-contract.md` 与 `docs/evidence-contract.md`。

## 5. 输出与错误处理

- **给用户的报告**：按 Step 6 的结构（Summary / Scope & authorization / Target metadata / Observations / Conclusions / Verification / Limitations / Next steps）输出，所有结论带 finding id + evidence 引用。
- **机器结果**：始终是 `ToolRunResult`（`schemaVersion: 1`）；CLI `--json` 输出 canonical 单行 JSON（stdout），错误时 stdout 为空、错误在 stderr。
- **MCP 成功**：`content[0].text` 是 canonical `ToolRunResult` JSON，`structuredContent` 是同一对象。
- **MCP 预期失败**：返回 `{ isError: true, content: [{ type: "text", text: <canonical ErrorPayload JSON> }] }`；CLI `--json` 失败时 stderr 是 `{"error":{"code","message","hint?","details?"}}`，退出码即 `error.exitCode`。
- **遇到 ErrorPayload 时**：先读 `code` 与 `hint`：
  - `MISSING_EXTERNAL_TOOL` → 告诉用户缺少哪个工具及 `hint` 中的安装方式（`installHint`）；**绝不伪造结果或用其他方式假装成功**。
  - `INVALID_ARGUMENT` → 按 `ward tools <kind>` 的 `inputSchema` 修正参数（检查 `details.issues`，例如无效 `pattern`、`utf16le` 的奇数 `offset`）。
  - `TARGET_NOT_FOUND` / `TARGET_NOT_A_FILE` / `TARGET_REJECTED` → 核对路径、是否为普通文件、是否可读。
  - `TARGET_UNSUPPORTED` → 查看支持的 target kinds；不要猜测 adapter 能力，如实报告不支持或改用正确 `--kind`。
  - `TOOL_NOT_FOUND` → 该工具不存在或不属于当前 target kind；用 `ward tools <kind>` 查看可用工具。
  - `TOOL_EXECUTION_FAILED` / `RESULT_INVALID` / `INTERNAL_ERROR` → 视为工具/adapter 故障；向用户报告 `message` 与 `details`，不要静默降级或编造结果。
- **输出被截断**（`data.truncated: true`）→ `limitations` 给出的是**绝对文件字节偏移**，用 `offset = 该偏移 + 1`（配合 `limit`）继续，或提高 `maxResults` / 加 `pattern` 收窄后重新取证，并在报告中说明截断；注意 `data.scannedBytes` 只是本次请求范围内的扫描字节数，不能当作绝对位置。

## 6. 合规边界重申

- Ward 仅用于合法、已授权的安全研究/测试、教学、interoperability work、CTF 和调试自有软件。
- 不用于 DRM、license/authorization checks、anti-cheat 绕过，不用于获取未授权访问。
- 授权不清晰时：停止并询问用户；对范围外目标：拒绝并说明原因。
- 不要夸大结论；未验证的判断必须标注 `unverified` 与较低 `confidence`，并保留全部 `limitations`。
