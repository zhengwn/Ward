# Evidence Contract — Agent Quick Reference

Ward 的机器输出统一为 `ToolRunResult`（`schemaVersion: 1`，Ward 0.1.0）。规范全文：`docs/evidence-contract.md`；结构契约：`schema/ward-result.schema.json`（JSON Schema 2020-12）。本页是给 agent 的速查，任何冲突以规范文档 + schema 为准。

**版本说明（Phase 2）**：`schemaVersion` 仍为 `1`（尚未发布的契约）。Phase 2 以**加性（additive）**方式加入可选 finding 字段 `severity`、`remediation`、`rule`，两种 evidence kind `http`/`tls`，以及 target-kind `source`（`file`/`directory`/`url`）；所有 Phase 1 result 仍合法。任何契约变更必须按 `AGENTS.md` 作为 shared-contract change 串行同步 types、`validateToolRunResult`、JSON Schema、`docs/evidence-contract.md`、本页、相关 skill 与测试；未来破坏性变更才提升 `schemaVersion`。`http`/`tls` 等新字段/新 kind 会被旧版严格校验器拒绝（`additionalProperties: false`），在仓库内 schema/validator 已同步更新。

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

- `target.path` 是 **target locator**：file/directory target 为绝对解析路径；`source: "url"` 的 URL target（如 `website`）为 URL。
- `sizeBytes` / `sha256`：仅在 file target 上设置（`sha256` 为 64 位小写 hex；`sizeBytes` 为非负整数）；directory 与 URL target 省略它们。
- `timestamp`：ISO-8601 UTC，形如 `2026-12-31T01:25:00.000Z`（`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,3})?Z$` 且可被 `Date.parse` 解析）。
- 文本字段要求"非空"时指至少包含一个非空白字符（`\S`）。
- `meta.target.adapter` 必须等于 `meta.adapter`（validator 语义规则，schema 无法表达）。
- 每个 finding 的 `meta` 必须与 result `meta` 一致：`target` 深比较相等，`tool`、`adapter`、`timestamp` 相同（validator 语义规则）。

## 3. `Finding`

| 字段           | 必填                           | 规则                                                                                                                                                               |
| -------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `id`           | 是                             | 非空，**result 内唯一**（validator 语义规则）。                                                                                                                    |
| `findingType`  | 是                             | `"observation"`（工具产出的可验证事实）或 `"conclusion"`（风险/漏洞判断）。Collection 工具只产出 observation；可选的 rule-scan 工具可产出带 `rule` 的 conclusion。 |
| `kind`         | 是                             | 非空，如 `string.match` / `credential.hardcoded` / `web.header.missing`。                                                                                          |
| `title`        | 是                             | 非空。                                                                                                                                                             |
| `summary`      | 否                             | string。                                                                                                                                                           |
| `data`         | 是                             | 任意 JSON 值，必须存在。                                                                                                                                           |
| `evidence`     | 是                             | 至少 1 条 `Evidence`。                                                                                                                                             |
| `limitations`  | 是                             | 至少 1 条非空字符串。                                                                                                                                              |
| `confidence`   | conclusion 必填                | 0..1；observation 省略时视为确定性原始观测（按 1 处理）。                                                                                                          |
| `cwe`          | 否（rule conclusion 必填）     | 非空、不重复、`^CWE-[1-9][0-9]*$`，如 `["CWE-798"]`。                                                                                                              |
| `tags`         | 否                             | 非空字符串数组。                                                                                                                                                   |
| `verification` | 否（rule conclusion 必填）     | `{ status: "unverified" \| "verified" \| "refuted", method?, notes? }`。                                                                                           |
| `references`   | conclusion 必填                | 非空字符串数组：被引用的 observation finding id（rule conclusion 必须指向同一 result 的 observation；agent conclusion 可跨 result）。                              |
| `severity`     | rule conclusion 必填；否则可选 | `"info" \| "low" \| "medium" \| "high" \| "critical"`。                                                                                                            |
| `remediation`  | rule conclusion 必填；否则可选 | `{ summary, steps?, links? }`（见 §3.1）。                                                                                                                         |
| `rule`         | 仅 rule conclusion             | `{ id, pack, version }`（见 §3.2）；**只**出现在 rule-scan 工具产出的 rule-backed conclusion 上；agent/analyst conclusion **必须省略**，不得伪造。                 |
| `meta`         | 是                             | `FindingMeta`（`target`, `tool`, `adapter`, `timestamp`）。                                                                                                        |

### 3.1 `Remediation` / `RuleRef` 与 severity

```text
Remediation { summary, steps?, links? }
RuleRef     { id, pack, version }
```

- `Remediation.summary` 必填非空（说明改什么、为什么）；`steps` 与 `links` 存在时必须是非空数组、元素为非空字符串；不允许未知属性。
- `RuleRef.id` / `pack` / `version` 均必填非空（如 `{ "id": "web.headers.missing-hsts", "pack": "website", "version": "1.0.0" }`）。
- 当 `rule` 存在时：`findingType` 必须为 `"conclusion"`，且必须同时有 `confidence`、`references`、`cwe`（非空）、`severity`、`remediation`、`verification`；validator 报告 `rule conclusions require ...`，JSON Schema 用 `if/then` 镜像。
- `severity` 仅取 `info`/`low`/`medium`/`high`/`critical`；rule pack 按规则设定，agent conclusion 按影响选择并与 `confidence`/`verification` 保持一致。

### 3.2 核心语义（observation vs conclusion）

- **Observation**：工具产出的可验证事实（如"offset 0x120 处存在字符串 X"、"该 HTTPS 响应缺少 Strict-Transport-Security"）。**不得**写成漏洞判断。
- **Collection 工具**（如 `generic_strings_extract`）只产出 observations；**可选的 rule-scan 工具**（如 `website_audit`、`website_tls_audit`）同时产出 backing observations 与 rule-backed conclusions（可用 `rules: "none"` 只取 observations）。
- **Conclusion**：从 observation 推导出的风险判断。**必须**同时有 `confidence`（0..1）与非空 `references`，并且仍必须有 `evidence`（≥1）与 `limitations`（≥1）。
- **Rule-backed conclusion**：由规则层（`src/rules/`）依据同一 result 的 observations/facts 产生，额外必须带 `rule`、`cwe`、`severity`、`verification`、`remediation`；`references` 指向同 result 的 observation finding id，`evidence` 从该 observation 复制（或概括）。结论 id 形如 `<tool>:rule:<ruleId>`（重复匹配 `:2`、`:3`...）。
- **Agent conclusion**：你（agent/analyst）书写并放进同一契约的 envelope 校验；必须省略 `rule`，`severity`/`remediation` 可选；不得伪造 rule 元数据。
- 不得把判断写进 `findingType: "observation"`；也不得把原始字符串/响应头直接称为"已确认漏洞"。

## 4. `Evidence`

| 字段       | 必填 | 规则                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------- | ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `kind`     | 是   | `file`、`string`、`address`、`json`、`location`、`http`、`tls` 之一。                                                                                                                                                                                                                                                                                                                      |
| `source`   | 是   | 非空：目标路径或子来源；`http` evidence 为请求/最终 URL；`tls` evidence 为 `host:port`。                                                                                                                                                                                                                                                                                                   |
| `offset`   | 否   | 非负整数：字节偏移（不是字符偏移）；**不适用于 `http`/`tls`**（共享 shape 仍允许）。                                                                                                                                                                                                                                                                                                       |
| `length`   | 否   | 非负整数：字节长度；**不适用于 `http`/`tls`**。                                                                                                                                                                                                                                                                                                                                            |
| `address`  | 否   | `^0x[0-9a-fA-F]+$`，如 `"0x401000"`。                                                                                                                                                                                                                                                                                                                                                      |
| `location` | 否   | `{ line, column }`，两者必填，1-based 正整数；**不适用于 `http`/`tls`**。                                                                                                                                                                                                                                                                                                                  |
| `snippet`  | 否   | string：证据原文摘录（`generic-strings` 最多前 200 字符 + `...`）；`http` evidence 为有界 header/body 摘录（root 为 status + 选中 headers，仅 `directoryListing: true` 时追加最多 200 字符归一化正文；probe/cookie 各自为有界摘要）；`tls` evidence 为有界摘要。                                                                                                                           |
| `note`     | 否   | string：这条证据说明什么。                                                                                                                                                                                                                                                                                                                                                                 |
| `extra`    | 否   | JSON object：工具特定细节；`http`/`tls` 的结构化事实放这里（实际 website 输出：root `{ method, status, finalUrl, redirectChain, cors }`、cookie `{ url, cookie }`、probe `{ path, status, contentType, indicators }`；TLS handshake `{ protocol, cipher, authorized, authorizationError, hostnameValid, hostnameError, certificate }`、protocol probe `{ protocol, supported, error }`）。 |

旧有五种 kind（`file`/`string`/`address`/`json`/`location`）契约不变。`http`/`tls` 复用同一 base shape（`source` 必填；`snippet`/`note`/`extra` 可选），`offset`/`length`/`address`/`location` 不适用但仍被共享 shape 允许；`snippet` 保持有界且 redact 敏感值（如 `Set-Cookie` 值、`Authorization`）；`http` evidence 的 `source`/`extra` 中 URL/Location 不含 userinfo（含凭据的重定向被阻止并脱敏）；TLS certificate 的 `subject`/`issuer` 截断到 512 字符、每个 SAN 条目 255 字符、最多 64 条（截断值以 `...` 结尾并在 run `limitations` 标注）。

`generic_strings_extract` 的 evidence 形如：
`{ "kind": "string", "source": "<abs target path>", "offset": 288, "length": 30, "snippet": "api_key=EXAMPLE_NOT_A_REAL_KEY", "note": "Printable ascii string at byte offset 0x120 (length 30 bytes)." }`。

Website evidence 形如：
`{ "kind": "http", "source": "https://example.com/", "snippet": "HTTP/1.1 200 OK\ncontent-type: text/html", "note": "Root GET response headers for \"https://example.com/\"; selected header values are bounded and Set-Cookie values are never included.", "extra": { "method": "GET", "status": 200, "finalUrl": "https://example.com/", "redirectChain": [], "cors": { "allowOrigin": null, "allowCredentials": false, "probeOrigin": "https://ward-probe.invalid", "reflected": false } } }`；
`{ "kind": "tls", "source": "example.com:443", "snippet": "TLS TLSv1.3, cipher TLS_AES_256_GCM_SHA384, certificate subject=CN=example.com; authorized=true; hostnameValid=true", "note": "TLS handshake inspection; rejectUnauthorized is disabled only to read the certificate and record trust status, and no application data is sent.", "extra": { "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "authorized": true, "authorizationError": null, "hostnameValid": true, "hostnameError": null, "certificate": { "subject": "CN=example.com", "issuer": "CN=example.com", "san": ["DNS:example.com"], "validFrom": "2026-01-01T00:00:00.000Z", "validTo": "2026-04-01T00:00:00.000Z", "fingerprintSha256": "..." } } }`（`http`/`tls` 无 `offset`/`length`/`location`；headers 明细在 observation `data.headers`，不在 `extra`）。Website 工具的 `scope` allow-list 只支持 hostname 与 `*.domain` 通配，不支持 IPv6 字面量（如 `[::1]`：scope pattern 拒绝 → `INVALID_ARGUMENT`，IPv6 字面量目标 → `TARGET_REJECTED`）。

## 5. 引用规则（Citation）

1. 每个 conclusion 必须写 `references: ["<observation id>", ...]`，并附 `evidence`（本地 strings 用 `source` + `offset`/`length`/`snippet` 或 `address`；website 用 `http`/`tls` evidence 的 `source` + `snippet`/`extra`）。
2. offset 用十进制字节数、length 用字节数；原样复制 Ward 返回值，不要改写或取整。Website 的 `http`/`tls` evidence 不适用 offset/length，引用 URL 或 `host:port` + snippet/extra。
3. 无引用的结论无效；引用不存在的 id 视为不严谨（无法追溯）。Rule conclusion 的 `references` 必须指向**同一 result** 内存在的 observation finding id（由规则引擎与其测试强制）；agent conclusion 的引用可来自其他 result。
4. `generic_strings_extract` 生成的 id 形如 `generic_strings_extract:1`（按返回顺序 1-based）；website observations 为确定性 id：`website_audit:obs:http-root`、`website_audit:obs:cookie-<n>`、`website_audit:obs:probe-<i>`、`website_tls_audit:obs:handshake`、`website_tls_audit:obs:legacy-tlsv1`、`website_tls_audit:obs:legacy-tlsv1_1`；rule conclusions 为 `website_audit:rule:<ruleId>` / `website_tls_audit:rule:<ruleId>`（同一规则多次匹配追加 `:2`、`:3`...）。

## 6. Confidence / severity guide

| 情况                                                                                 | `confidence` | `verification.status`             |
| ------------------------------------------------------------------------------------ | ------------ | --------------------------------- |
| 已独立验证/复现（如按 offset 重新读字节一致、二次定向扫描一致、rule 确定性事实检查） | `>= 0.9`     | `verified`                        |
| 强静态证据支持，但未端到端复现（含 heuristic 规则）                                  | `0.6–0.9`    | `unverified`（写清 `method`）     |
| 仅假设/推测                                                                          | `< 0.6`      | `unverified`                      |
| 被证据反驳                                                                           | —            | `refuted`（不要作为有效结论上报） |

- `severity`：`info` / `low` / `medium` / `high` / `critical`；rule conclusions 由规则 pack 固定（`website` pack 含 CWE 与 severity），agent conclusions 按影响选择并说明依据。
- Rule conclusion 的确定性规则使用 `verification.status: "verified"` 并给出 method；heuristic 规则使用 `unverified`。不要把 rule conclusion 表述为"可利用"或"已确认入侵"。

## 7. 可校验的 conclusion 模板

### (a) Agent conclusion（analyst/agent 生成；无 `rule`）

下面的完整 `ToolRunResult` 可直接通过 `schema/ward-result.schema.json` 与 `deserializeResult` 校验（agent conclusion 省略 `rule`；`severity`/`remediation` 可选；result 与 finding 的 `meta` 必须一致：`meta.target.adapter === meta.adapter`，finding 的 `target`/`tool`/`adapter`/`timestamp` 与 result `meta` 相同，因此报告时间戳同时写入 result 与 finding meta）：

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

### (b) Rule-backed conclusion（紧凑合法示例，`http` evidence + `rule` + `remediation`）

Rule-scan 工具（如 `website_audit`）产出的 rule-backed conclusion 必须同时带 `rule`、`cwe`、`severity`、`confidence`、`verification`、`references`、`remediation`；URL target 的 `TargetRef` 无 `sizeBytes`/`sha256`。下面示例只展示 conclusion finding（真实工具输出在同一 result 中还包含并引用 `website_audit:obs:http-root` 等 observation findings；本块本身可独立通过 schema/validator）：

```json
{
  "schemaVersion": 1,
  "meta": {
    "target": {
      "path": "https://example.com/",
      "kind": "website",
      "adapter": "website"
    },
    "tool": "website_audit",
    "adapter": "website",
    "timestamp": "2026-12-31T01:30:00.000Z",
    "wardVersion": "0.1.0",
    "durationMs": 42
  },
  "findings": [
    {
      "id": "website_audit:rule:web.headers.missing-hsts",
      "findingType": "conclusion",
      "kind": "web.header.missing",
      "title": "Strict-Transport-Security header is missing",
      "summary": "The HTTPS response does not send Strict-Transport-Security, so browsers are not instructed to enforce HTTPS for future visits.",
      "data": {
        "header": "strict-transport-security",
        "url": "https://example.com/"
      },
      "evidence": [
        {
          "kind": "http",
          "source": "https://example.com/",
          "snippet": "HTTP/1.1 200 OK\ncontent-type: text/html",
          "note": "Response headers for the root document.",
          "extra": {
            "method": "GET",
            "status": 200,
            "finalUrl": "https://example.com/",
            "redirectChain": [],
            "cors": {
              "allowOrigin": null,
              "allowCredentials": false,
              "probeOrigin": "https://ward-probe.invalid",
              "reflected": false
            }
          }
        }
      ],
      "limitations": [
        "Checked only on the fetched HTTPS root response; HSTS has no effect over plain HTTP."
      ],
      "confidence": 0.95,
      "cwe": ["CWE-319"],
      "tags": ["web", "headers", "tls"],
      "verification": {
        "status": "verified",
        "method": "GET https://example.com/ response headers inspected directly."
      },
      "references": ["website_audit:obs:http-root"],
      "severity": "medium",
      "remediation": {
        "summary": "Send Strict-Transport-Security on every HTTPS response.",
        "steps": [
          "Emit Strict-Transport-Security: max-age=31536000; includeSubDomains after verifying all subdomains support HTTPS.",
          "Ensure the header is also sent on error responses."
        ],
        "links": [
          "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"
        ]
      },
      "rule": {
        "id": "web.headers.missing-hsts",
        "pack": "website",
        "version": "1.0.0"
      },
      "meta": {
        "target": {
          "path": "https://example.com/",
          "kind": "website",
          "adapter": "website"
        },
        "tool": "website_audit",
        "adapter": "website",
        "timestamp": "2026-12-31T01:30:00.000Z"
      }
    }
  ],
  "limitations": [
    "Rule conclusions are static rule-backed claims derived from the referenced observation findings; they are not exploitability proofs."
  ],
  "summary": "1 rule conclusion derived from observation website_audit:obs:http-root."
}
```

说明：示例中的 `snippet` 里的 `\n` 为 JSON 转义换行；`extra` 为结构化细节。Rule conclusions 的 `references` 必须指向同 result 的 observation ids（如 `website_audit:obs:http-root`、`website_audit:obs:cookie-<n>`、`website_audit:obs:probe-<i>`、`website_tls_audit:obs:handshake` 等），`evidence` 从对应 observation 复制。Schema/validator 不全局解析 reference 是否存在（agent conclusions 可跨 result 引用），但规则引擎与测试强制 rule conclusion 的同 result 引用；agent conclusion 必须省略 `rule`。

## 8. 如何校验

- **JSON Schema 2020-12（Ajv）**：`import Ajv2020 from 'ajv/dist/2020.js'`，编译 `schema/ward-result.schema.json`，校验解析后的对象。
- **Built library**（推荐，额外检查 finding id 唯一性、`meta.target.adapter === meta.adapter`、finding `meta` 与 result `meta` 一致（target/tool/adapter/timestamp）、timestamp 可解析性以及 rule conclusion 的必填字段）：
  - `import { deserializeResult, validateToolRunResult, serializeResult } from './dist/index.js'`
  - `deserializeResult(text)`：解析并校验 canonical JSON 文本（CLI `--json` stdout / MCP `content[0].text`）；失败抛 `WardError`（`RESULT_INVALID`，`details.issues`）。
  - `validateToolRunResult(obj)`：校验已解析对象。
  - `serializeResult(result)`：校验后输出 canonical 单行 JSON（key 排序、无空白、数组顺序保留）。
- **注意**：JSON Schema 只校验结构；validator 额外强制这些语义规则：finding id 在 result 内唯一、`meta.target.adapter === meta.adapter`、每个 finding 的 `meta`（target/tool/adapter/timestamp）与 result `meta` 完全一致、timestamp 可被 `Date.parse` 解析，以及带 `rule` 的 finding 必须同时是 conclusion 且具备 `cwe`/`severity`/`remediation`/`verification`。
- **错误输出**不是 `ToolRunResult`，而是 `ErrorPayload`：`{"error":{"code","message","hint?","details?"}}`；错误码与退出码：`INVALID_ARGUMENT` 2、`TARGET_*` 3、`TOOL_NOT_FOUND` 4、`MISSING_EXTERNAL_TOOL` 5、`TOOL_EXECUTION_FAILED`/`RESULT_INVALID`/`INTERNAL_ERROR` 1。
