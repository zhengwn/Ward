# Ward Workflows — Scenario Playbooks

配合 `skills/ward/SKILL.md` 使用。每个 workflow 都遵循同一顺序：**Goal → Prerequisites → Steps → Evidence expectations → Limitations to state**。所有示例中的 `sample.bin` / `app.asar` / `https://example.com/` 等均为占位路径或示例 URL，实际使用时替换为已授权目标路径/URL，并保持 `scope` 与授权 allow-list 一致。

## A. CTF / 未知 binary 的 strings triage

**Goal**：在授权的 CTF 题目或自有样本上，用最少的假设定位 flag 候选、URL、路径或关键提示字符串，并保留可复核的字节证据。

**Prerequisites**

- 已确认这是 CTF 赛题或你有权分析的样本（记录授权依据）。
- Ward 已 build（`npm run build`），MCP server 可用或 CLI 可达；`generic_strings_extract` 不需要外部工具。

**Steps**

1. 查看 target kinds 与工具（读 `description` / `returns` / `limitations`）：
   ```sh
   node dist/cli/main.js targets
   node dist/cli/main.js tools generic-file
   ```
2. **广谱扫描**（先看全局，保留完整 JSON）：
   ```sh
   node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"minLength":4,"maxResults":500}' --json
   ```
   对应 MCP `tools/call`：`{ "name": "generic_strings_extract", "arguments": { "target": "/abs/path/sample.bin", "minLength": 4, "maxResults": 500 } }`。
   记录 `meta.target.sha256`、`meta.timestamp`、`data.returned`、`data.truncated`。
3. **按 pattern 过滤** flag / URL / 路径 / 凭据线索（一次一个 pattern，先多跑几次再合并）：
   ```sh
   node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"pattern":"flag\\{[^}]+\\}"}' --json
   node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"pattern":"https?://[^\\s]+"}' --json
   node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"pattern":"(/|\\\\|[A-Za-z]:\\\\)[^\\s]+"}' --json
   ```
   MCP 示例：`{ "name": "generic_strings_extract", "arguments": { "target": "/abs/path/sample.bin", "pattern": "flag\\{[^}]+\\}" } }`。
4. **如果 `data.truncated: true` 或想覆盖非 ASCII 线索**：
   - 读取 `limitations` 中给出的提示（`additional matching strings may exist after byte offset 0x...`）：其中的 `0x...` 是**绝对文件字节偏移**，用 `offset = 该偏移 + 1` 配合 `limit` 继续（`data.scannedBytes` 只是本次请求范围内扫描的字节数，不是绝对位置）。例如提示为 `after byte offset 0xfff` 时从 `offset: 4096` 继续：
     ```sh
     node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"offset":4096,"limit":65536,"maxResults":500}' --json
     ```
   - 尝试 UTF-16LE：`--args '{"encoding":"utf16le","minLength":4,"offset":0}'`（`offset` 必须为偶数）。
   - 或用更窄的 `pattern` + 更高 `maxResults`（上限 10000）。
5. **人工核对 offset**：对候选 finding 的 `data.offset` / `data.length` 重新读字节：
   ```sh
   xxd -s 832 -l 28 ./sample.bin
   ```
   确认内容与 `finding.data.value` / `evidence[0].snippet` 一致。
6. **报告**：observations 原样列出（id、value、offset、length、encoding、evidence）；若判断某字符串是 flag 候选，写为 conclusion（`findingType: "conclusion"`、`confidence`、`references: ["generic_strings_extract:2"]`、`evidence`、`limitations`、`verification`）；未确认提交前不要断言"这就是 flag"。

**Evidence expectations**

- 每条 finding 有 `evidence[0] = { kind: "string", source: "<target>", offset, length, snippet, note }`；结论引用 observation id；offset 可被 `xxd`/`dd` 独立复核。

**Limitations to state**

- 只扫描 raw bytes，不解析压缩/加密/自定义编码；只识别 ASCII 0x20–0x7E 与 UTF-16LE ASCII；不解析 UTF-8 多字节；无 semantic/cross-reference/disassembly 分析；若 `truncated` 或使用 `pattern` 过滤，明确说明可能有漏项。

---

## B. 自有应用 / firmware 的 strings 审计（凭据、endpoint、错误信息、key）

**Goal**：对自有或明确授权的固件/应用镜像做 strings 审计，找出硬编码凭据线索、后端 endpoint、错误信息与密钥材料候选，并给出可复核证据与风险判断。

**Prerequisites**

- 用户明确拥有/获授权分析该固件或应用（记录授权与 scope；说明不会触及生产系统）。
- Ward 可用；目标为本地普通文件（`generic-file` 可读）。

**Steps**

1. 记录范围：目标路径、镜像来源、授权依据、是否允许访问其 endpoint（默认**不**发起网络请求；本地文件工具 `generic_strings_extract` 始终不联网，只有显式授权 `scope` 的 Phase 2 website 工具才会发起只读网络请求，本 workflow 不对 endpoint 发起任何网络验证）。
2. 列出工具并读取 `limitations`（确认只做 raw strings、不做解包/解密）：
   ```sh
   node dist/cli/main.js tools generic-file
   ```
3. 广谱扫描：
   ```sh
   node dist/cli/main.js run generic_strings_extract --target ./firmware.bin --args '{"minLength":5,"maxResults":2000}' --json
   ```
   MCP：`{ "name": "generic_strings_extract", "arguments": { "target": "/abs/path/firmware.bin", "minLength": 5, "maxResults": 2000 } }`。
4. 分类扫描（分别运行并保留 JSON）：
   - 凭据线索：`--args '{"pattern":"([Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Tt][Oo][Kk][Ee][Nn]|[Bb][Ee][Aa][Rr][Ee][Rr])[^\\s]{0,80}"}'`
   - endpoint：`--args '{"pattern":"https?://[^\\s]+"}'`（注意：这只是静态字符串，不要主动访问）
   - 错误信息/内部路径：`--args '{"pattern":"(error|exception|failed|panic).{0,120}"}'`
   - 私钥/证书标记：`--args '{"pattern":"-----BEGIN [A-Z ]+-----"}'`
   - 注意：`generic_strings_extract` 的 `pattern` 是 JavaScript 正则且不带 flags；如需大小写不敏感，使用等价字符类（如 `[Aa][Pp][Ii]`）而不是 `(?i)`。
5. 处理截断（`truncated: true`）：`limitations` 的字节提示是绝对文件偏移，把它 + 1 作为 `offset` 并用 `limit` 分段重扫，避免遗漏高 offset 区域；必要时用 `encoding: "utf16le"` 再扫一次。
6. 交叉验证：对每个凭据/endpoint 候选，按 `offset`/`length` 用 `xxd` 回读上下文（例如前后 256 字节）确认它确实是赋值/配置，而不是误报的随机字符串；记录 `verification.method`。
7. 生成 conclusion（每个风险点一条），引用对应 observation id，给出 `cwe`（如硬编码凭据 `CWE-798`）、`tags`、`confidence`（静态支持但未运行时确认通常 0.6–0.9）与 `verification: { status: "unverified", method: "..." }`；按模板报告（Summary / Scope & authorization / Target metadata / Observations / Conclusions / Verification / Limitations / Next steps）。

**Evidence expectations**

- 每条 finding 有字节级 `evidence`（source/offset/length/snippet/note）；结论必须 `references` 到 observation id 并附 `evidence`；记录 run 的 `meta.target.sha256` 以便复现同一镜像。

**Limitations to state**

- 未解包/解压/解密，压缩或加密区域中的 strings 不可见；只覆盖 ASCII/UTF-16LE ASCII；无调用图/语义分析；"发现凭据字符串"不等于"凭据有效"——需用户另行确认/轮换；未对 endpoint 发起任何网络验证。

---

## C. 错误恢复表（按 error code）

CLI 出错时：stdout 为空、stderr 输出错误（`--json` 时为 canonical `ErrorPayload`），退出码 = `error.exitCode`。MCP `tools/call` 预期失败返回 `{ isError: true, content: [{ type: "text", text: <ErrorPayload JSON> }] }`。Phase 2 起错误码与退出码保持不变（仍为 10 个 code）；CLI `--json` 的 canonical 输出与错误格式不变。

| Error code              | Exit | 含义                                                                                                                                             | 你该怎么做                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------------- | ---- | ------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INVALID_ARGUMENT`      | 2    | 命令/参数/selector 错误，或工具参数不合法（含无效 `rules` 选择、非法 `scope`）                                                                   | 读 `details.issues`（`path` + `message`）；用 `node dist/cli/main.js tools <kind>` 对照 `inputSchema` 修正；常见：无效 `pattern` 正则、`utf16le` 下奇数 `offset`、未知 `--args` 字段（`additionalProperties: false`）、缺失/非法 `scope`（需要 1..32 项精确 hostname 或 `*.example.com`，不含 scheme/port/path）、未知 `rules` 选择（读 `hint` / `details.availablePacks` / `details.availableRules` 中的可用 ids）。 |
| `TARGET_NOT_FOUND`      | 3    | file target 的路径不存在                                                                                                                         | 核对 `details.target` / `details.path`（相对路径已解析为绝对路径）；确认文件存在后重试。                                                                                                                                                                                                                                                                                                                              |
| `TARGET_NOT_A_FILE`     | 3    | file target 是目录或其他非普通文件（directory / URL target 由对应 source 的 adapter 处理）                                                       | 传入普通文件路径；不要尝试让 `generic-strings` 扫描目录。directory 或 URL 目标用正确的 `--kind` 与对应工具（如 website 用 `--kind website`）。                                                                                                                                                                                                                                                                        |
| `TARGET_UNSUPPORTED`    | 3    | 没有 adapter 能处理该目标，或 `--kind` 不存在                                                                                                    | 对照 `details.knownKinds` 与 `node dist/cli/main.js targets`；用合法 `--kind` 或如实报告当前没有 adapter 支持（Phase 2 已支持 `generic-file` 与 `website`；其他 adapter 仍在 roadmap 中）。                                                                                                                                                                                                                           |
| `TARGET_REJECTED`       | 3    | Adapter 拒绝目标：文件不可读/读取失败；或 website 目标 host 不在 `scope` allow-list、URL 非法/含凭据、`website_tls_audit` 目标不是 `https://` 等 | 本地目标检查文件权限与可读性；website 检查目标 URL 与 `scope`（目标 host 必须被覆盖，allow-list 只写 hostname 或 `*.example.com`）；`website_tls_audit` 遇到 `http://` 按 `hint` 改用 `website_audit`；scope 外/越权目标不要重试，先向用户确认授权与 scope（拒绝发生在发出任何请求之前）。                                                                                                                            |
| `TOOL_NOT_FOUND`        | 4    | 未知工具，或该工具不属于当前 target kind                                                                                                         | 用 `node dist/cli/main.js tools <kind>` 查看 `details.availableTools`；不要尝试未注册工具名（例如尚未实现的 Phase 3+ 工具）。                                                                                                                                                                                                                                                                                         |
| `MISSING_EXTERNAL_TOOL` | 5    | 缺少必需的外部 executable                                                                                                                        | 读 `hint`（即 `installHint`）与 `details.tool` / `details.purpose`；告诉用户安装哪个工具、怎么安装；**绝不伪造结果**。（Phase 2 内置的 `generic_strings_extract`、`website_audit`、`website_tls_audit` 不依赖外部工具。）                                                                                                                                                                                             |
| `TOOL_EXECUTION_FAILED` | 1    | 工具/adapter 执行失败，包括 website 网络失败（DNS、连接、TLS、超时）                                                                             | 读 `message` / `details` / `details.cause`；website 的 TLS 校验失败时 `hint` 会建议使用 `website_tls_audit` 记录证书事实；重试一次 `--json` 取完整错误；仍失败则向用户报告为工具/网络故障，不要降级猜测、不要关闭 TLS 校验。                                                                                                                                                                                          |
| `RESULT_INVALID`        | 1    | 结果不符合 evidence contract（含违规的 rule conclusion）                                                                                         | 读 `details.issues`；若来自自己构造的 conclusion envelope，按 `skills/ward/references/evidence-contract.md` 修正（缺 evidence/limitations/confidence/references；rule conclusion 缺 `cwe`/`severity`/`remediation`/`verification`/`rule` 或字段非法；agent conclusion 误带 `rule`；id 重复；`meta.target.adapter !== meta.adapter`；finding `meta` 与 result `meta` 不一致等）。                                      |
| `INTERNAL_ERROR`        | 1    | 非预期内部错误                                                                                                                                   | 收集 `message` 与 `details` 报告给用户；不要静默忽略。                                                                                                                                                                                                                                                                                                                                                                |

**其他需要处理的情况**

- **CLI `--target` 对 website kind 接受 URL**：`node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json`（MCP 中 `target` 同样传 URL，`kind` 可省略由 detect 选择或显式 `"website"`）。文件名/路径类逻辑不适用于 URL target。
- **`data.truncated: true`（generic-strings）**：不是错误，但结果不完整 → 用 `limitations` 给出的绝对字节偏移 + 1 作为 `offset`（配合 `limit`），或更高 `maxResults` / 更窄 `pattern` 跟进，并在报告中标注截断。
- **Website 覆盖受限（不是错误）**：`data.truncated`、`bodyTruncated`（响应正文仅捕获前 16 KiB）、`probesSkipped`（因 `maxRequests` / `rateLimitPerSecond` 跳过 probe）、run `limitations` 中 blocked redirect（scope 外或超过 5 跳）或 request cap → 在报告 Limitations 中写明，不要断言未探测路径/未跟随重定向没有问题。
- **无匹配（`returned: 0` / website 无 findings）**：结果仍合法（`findings: []` 或只有 observations），不能据此断言"文件/站点没有问题"——可能被 `minLength`/`pattern`/`encoding`/`limit` 过滤、文件被压缩/加密，或 website 的 probe 被跳过/响应被 CDN 改写；换个参数再扫或说明未覆盖的原因。

---

## D. Planned adapter workflows（计划中，尚未实现）

**Phase 2 Option A 已实现 `website` adapter**（`website_audit`、`website_tls_audit`、rule pack `website`），其实际 workflow 见 §E；`generic-strings` / `generic-file` / `generic_strings_extract` 仍是 Phase 1 参考 adapter。下面 **D.2–D.6 均尚未实现**（名字与 target kinds 仍为计划/提议，最终以实际发布为准）；不要假装这些工具存在。

路线图顺序以 `docs/design.md` §6 为准：**Phase 3 为 Web frontend + Electron**；随后是 **server-config baseline**；`go-binary`、native PE/ELF/Mach-O（`ghidra`/`objdump` 等可选外部工具）、`.NET` assembly、mobile APK/IPA（`jadx`/`apktool`）等 **deferred**（Phase 2 之外）。当用户需要尚未实现的 adapter 时，如实说明尚未实现，并可先用 `generic_strings_extract` 做基础 strings 证据采集。

### D.1 website（Phase 2 Option A，已实现）

- **Status**：已在 Phase 2 Option A 实现（target kind `website`，`source: "url"`；tools `website_audit`、`website_tls_audit`；rule pack `website` v1.0.0 含 25 条规则；evidence kinds `http`/`tls`）。
- **Workflow**：见本文 **§E. Website 安全基线审计**（授权与 scope、CLI/MCP 调用、observations 与 rule conclusions 解读、false-positive 处理、报告与 limitations）。

### D.2 javascript / Electron（Phase 3，计划中）

- **Goal**：分析 JS bundle、source map、`package.json` 与 Electron ASAR 内容，定位原始源码/配置/endpoint/硬编码值。
- **Prerequisites**：自有或授权的应用产物；未来 target kinds 计划为 `javascript-bundle` / `electron-app` / `asar-archive`（directory/file targets）；仅用 Node 内建能力（可选 source map 解析），无外部 binary。
- **Steps（计划）**：识别打包类型 → 列出文件（ASAR/archive）→ 解析 source map 还原原始文件与行号 → 检索配置/endpoint/密钥线索 → 用 `location` evidence（`{ line, column }`）交叉核对。
- **Evidence expectations（计划）**：`kind: "json"`（package.json 字段）、`kind: "string"` 或 `"location"`（源码位置），`extra` 记录原始文件/包内路径。
- **Limitations to state**：不执行 JS；混淆/压缩代码可能无法还原；source map 缺失时只能给 bundle 级位置。

### D.3 go-binary（deferred，计划中）

- **Goal**：从 Go binary 中解析 Go build info、module 列表与 build flags（如 `-trimpath`、VCS 信息），产出类似 SBOM 的可验证事实。
- **Prerequisites**：授权的 Go 可执行文件；未来 target kind 计划为 `go-binary`；纯 TypeScript 解析，无外部工具。
- **Steps（计划）**：识别 Go build info 节 → 提取模块/版本/build settings → 与 strings/符号交叉引用 → 每个条目附 `file` evidence（节内 offset/length，`extra` 带 section 名）。
- **Evidence expectations（计划）**：`kind: "file"`（带 `offset`/`length`/`snippet`）或 `kind: "json"`（结构化字段）。
- **Limitations to state**：只解析嵌入的构建元数据，不做反汇编或漏洞判定；被 strip/改写的 binary 可能缺少信息。

### D.4 native binary（deferred，计划中）

- **Goal**：分析 PE/ELF/Mach-O 的 headers、sections、imports/exports、strings，并在外部工具可用时提供可选反汇编证据（`address`）。
- **Prerequisites**：授权的目标文件；未来 target kinds 计划为 `pe-binary` / `elf-binary` / `macho-binary`；头/节/导入表用纯 TS 解析，反汇编等可选能力依赖外部工具（`ghidra` / `objdump` / `radare2` / `hopper`），缺失时按 `MISSING_EXTERNAL_TOOL` 处理并给出 `installHint`，**不降级伪造**。
- **Steps（计划）**：识别格式 → 解析 headers/sections/imports → strings 扫描 → 如外部工具就绪，执行反汇编并将指令映射为 `address` evidence → 交叉验证。
- **Evidence expectations（计划）**：header/section 用 `file` + `offset`/`length`；反汇编用 `address`（`0x...`）+ `extra`（函数/指令）；导入项用 `json`/`string`。
- **Limitations to state**：静态分析不能证明运行时可利用性；反汇编结果依赖外部工具版本；加壳（packed）或混淆 binary 覆盖有限。

### D.5 apk（deferred / mobile，计划中）

- **Goal**：解包 Android APK，分析 manifest、权限、dex/资源与反编译源码。
- **Prerequisites**：授权的 APK；未来 target kind 计划为 `apk`；外部依赖 `jadx`、`apktool`（缺失 → `MISSING_EXTERNAL_TOOL` + `installHint`）。
- **Steps（计划）**：探测外部工具 → 解包/反编译到只读临时工作区 → 解析 manifest 权限/组件 → 提取源码/资源证据（`location` / `string` / `json`）→ 人工验证。
- **Evidence expectations（计划）**：manifest 条目 `json`；源码位置 `location`；字符串 `string`。
- **Limitations to state**：依赖第三方工具及其许可证；混淆/加固 APK 可能无法反编译；不进行动态运行或网络验证。

### D.6 dotnet（deferred，计划中）

- **Goal**：分析 .NET assembly 的元数据、IL 与资源。
- **Prerequisites**：授权的 .NET 程序集；未来 target kind 计划为 `dotnet-assembly`；外部依赖 `ilspycmd` / `dnlib` 工具（缺失 → `MISSING_EXTERNAL_TOOL` + `installHint`）。
- **Steps（计划）**：探测外部工具 → 反编译/读取元数据 → 提取类型/成员/字符串/资源证据 → 交叉验证。
- **Evidence expectations（计划）**：元数据 `json`，IL/源码位置 `location`，字符串 `string`。
- **Limitations to state**：外部工具版本与许可证差异；混淆/加壳程序集覆盖有限；静态结果不等同于运行时行为。

当这些 adapter 实现后，`skills/ward/SKILL.md` 与本文件（以及 `docs/design.md` §6）会一起更新（每个 adapter 必须同时交付 descriptors、tests、skill workflow 与 evidence kinds）。**不要把本节的计划名称当作已发布工具**。

---

## E. Website 安全基线审计（`website_audit` + `website_tls_audit`，Phase 2 已实现）

**Goal**

对**已获授权**的站点 URL 做只读安全基线审计：采集 HTTP 响应头、CORS、cookies、固定 curated 暴露指标（`.git/HEAD`、`.env`、`backup.zip`、`server-status`、`robots.txt`）以及 TLS 证书/协议基线事实，产出 evidence-backed observations 与 rule-backed conclusions（带 `severity`、`cwe`、`confidence`、`verification`、`remediation`）；**不做漏洞利用**。

**Prerequisites**

- **授权与 scope**：记录站点所有权/授权依据、明确的目标 URL（`http://` 或 `https://`）、以及 in-scope host allow-list。每次调用都必须传 `scope`（`string[]`，1..32 项）：精确 hostname（如 `example.com`）或通配（如 `*.example.com`），**不含 scheme/port/path**；不支持 IPv6 字面量（如 `[::1]`：scope pattern 拒绝 → `INVALID_ARGUMENT`，IPv6 字面量目标 fail-closed → `TARGET_REJECTED`）；目标 host 必须被 scope 覆盖，否则在任何请求前以 `TARGET_REJECTED`（exit 3）拒绝。记录 scope 外的主机与停止条件。
- **网络边界**：网络访问仅通过该 scoped website adapter；本地文件工具不联网。只读 GET/TLS 探测；`website_audit` 的 TLS 证书校验保持开启，`website_tls_audit` 仅为读取证书/信任状态使用 `rejectUnauthorized=false`（不发送应用数据、不做漏洞利用）。
- **默认 guardrails**：`rateLimitPerSecond` 默认 2（1..10）；`website_audit` 的 `maxRequests` 默认 100（1..100，含根请求 + redirect 跳数 + probes）；`timeoutMs` 默认 10000（100..30000）；响应正文捕获上限 16 KiB；`website_audit` 仅探固定 5 条 curated 路径且 probe 不跟随 redirect；根请求发送 benign `Origin: https://ward-probe.invalid` 以检测 CORS reflection；redirect 手动跟随最多 5 跳且只在 scope 内，Location 含 userinfo 凭据的重定向绝不跟随、不发送且结果/limitation 中的 URL 已脱敏（所有输出 URL/Location 移除 userinfo）；cookie 值/Authorization 不记录；`.env`/`.git` 正文不记录；仅 `directoryListing: true` 时 root evidence snippet 追加最多 200 字符归一化正文摘录；TLS 证书 subject/issuer ≤512 字符、每个 SAN 条目 ≤255 字符、最多 64 条。
- Ward 已 build（`npm run build`）且 CLI 可用，或 MCP server 已连接；不需要外部工具。

**Steps**

1. **发现并读取工具描述**（`description`/`returns`/`inputSchema`/`limitations`）：
   ```sh
   node dist/cli/main.js targets
   node dist/cli/main.js tools website
   node dist/cli/main.js tools website --json
   ```
2. **确认并固定 scope**：把用户确认的授权 host allow-list 作为 `scope` 传入每次调用；若无法确认目标 host 在授权范围内或授权依据不明确，停止并询问用户。不要用 `scope` 覆盖未授权 host。
3. **运行 HTTP baseline**（`website_audit`；`target`/`kind` 是 CLI/MCP wrapper 参数）：
   ```sh
   node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
   ```
   MCP `tools/call` 示例：
   ```json
   {
     "name": "website_audit",
     "arguments": {
       "target": "https://example.com/",
       "kind": "website",
       "scope": ["example.com"],
       "rules": "default"
     }
   }
   ```
4. **理解参数与输出**：
   - `rules`：省略或 `"default"` → 运行默认 `website` rule pack；`"none"` → 只返回 observations；pack id（`"website"`）、单 rule id（如 `"web.headers.missing-hsts"`）或 pack/rule id 数组 → 只评估所选规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 ids。规则选择示例：`--args '{"scope":["example.com"],"rules":"none"}'`、`--args '{"scope":["example.com"],"rules":["web.headers.missing-hsts"]}'`。
   - **Observations（始终先出现）**：根响应 `website_audit:obs:http-root`（`kind: "http.response"`，`data` 含 `url`/`finalUrl`/`status`/`isHttps`/`headerNames`/`headers`/`cors`/`redirectChain`/`directoryListing`/`bodyBytesRead`/`bodyTruncated`）；每个 cookie 一条 `website_audit:obs:cookie-<n>`（`kind: "http.cookie"`，`data` 含 `url`/`name`/`secure`/`httpOnly`/`sameSite`）；每个 probe 一条 `website_audit:obs:probe-<i>`（`kind: "http.probe"`，`data` 含 `url`/`path`/`status`/`contentType`/`indicators { gitHead, envFile, backupFile, serverStatus }`；`.env`/`.git` 正文不记录，cookie 值 redacted）。
   - **Rule conclusions（默认，排在 observations 之后）**：id 为 `website_audit:rule:<ruleId>`（同一规则多次匹配追加 `:2`、`:3`...），`findingType: "conclusion"`，带 `rule: { id, pack: "website", version: "1.0.0" }`、`severity`、`cwe`、`confidence`、`verification`、`references`（同 result 的 backing observation id）、从 observation 复制的 `evidence`、`remediation: { summary, steps, links }` 与 `limitations`。
   - `data` 汇总：`requestedUrl`/`finalUrl`/`method`/`requestsMade`/`maxRequests`/`rateLimitPerSecond`/`timeoutMs`/`scope`/`probesPlanned`/`probesAttempted`/`probesSkipped`/`truncated`/`rulePacks`/`rulesEvaluated`/`rulesMatched`；`summary` 统计 observations/conclusions；run `limitations` 说明被阻止的 redirect 或 request cap。
5. **运行 TLS baseline**（`website_tls_audit`；仅 `https://`）：
   ```sh
   node dist/cli/main.js run website_tls_audit --target https://example.com/ --args '{"scope":["example.com"],"rules":"none"}' --json
   node dist/cli/main.js run website_tls_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
   ```
   MCP：`{ "name": "website_tls_audit", "arguments": { "target": "https://example.com/", "kind": "website", "scope": ["example.com"] } }`。
   - `args`：`scope` 必填（同上）；`rules` 可选（同选择语义）；`timeoutMs` 100..30000 默认 10000；`rateLimitPerSecond` 1..10 默认 2。目标必须是 `https://`（`http://` → `TARGET_REJECTED`，hint 提示改用 `website_audit`）；host 必须在 scope 内后才连接；port 为 URL port 或 443。
   - **Observations**：主握手 `website_tls_audit:obs:handshake`（`kind: "tls.handshake"`，evidence kind `tls`，`source` 为 `host:port`，`data` 含 `host`/`port`/`protocol`/`cipher`/`authorized`/`authorizationError`/`hostnameValid`/`hostnameError`/`certificate { subject, issuer, san, validFrom, validTo, fingerprintSha256 }`）；两个 legacy probe `website_tls_audit:obs:legacy-tlsv1` 与 `website_tls_audit:obs:legacy-tlsv1_1`（`kind: "tls.protocol-probe"`，`data` 含 `host`/`port`/`protocol`/`supported`/`error`）。**legacy probe 的失败可能取决于本地 Node/OpenSSL 策略，不证明服务器拒绝该协议**——引用时保留 `error` 并在报告中说明。
   - **Rule conclusions**：id 为 `website_tls_audit:rule:<ruleId>`；`data` 汇总 `host`/`port`/`protocol`/`cipher`/`authorized`/`hostnameValid`/`legacyProbes`/`requestsMade`/`rateLimitPerSecond`/`timeoutMs`/`scope`/`rulePacks`/`rulesEvaluated`/`rulesMatched`。
   - 可用规则（pack `website` v1.0.0，共 25 条）：HTTP 响应 `web.headers.missing-hsts`（CWE-319, medium）、`web.headers.missing-csp`（CWE-693, medium）、`web.headers.missing-nosniff`（CWE-693, low）、`web.headers.missing-frame-protection`（CWE-1021, medium）、`web.headers.missing-referrer-policy`（CWE-200, low）——其中 missing-csp/missing-nosniff/missing-frame-protection/missing-referrer-policy 仅对 HTML-like 响应（Content-Type 缺失或 `text/html`/`application/xhtml+xml`）评估——`web.headers.csp-unsafe-directives`（CWE-693, medium）、`web.headers.version-disclosure`（CWE-200, low）、`web.cors.wildcard-origin`（CWE-942, medium）、`web.cors.reflected-origin-with-credentials`（CWE-942/CWE-346, high）、`web.transport.https-redirect-missing`（CWE-319, medium）、`web.exposure.directory-listing`（CWE-548, medium）；Cookies `web.cookie.missing-secure`（CWE-614, medium）、`web.cookie.missing-httponly`（CWE-1004, medium）、`web.cookie.samesite-missing`（CWE-1275, low；缺失或无效的 SameSite 均报告）；暴露 probe `web.exposure.git-head`（CWE-538, high）、`web.exposure.env-file`（CWE-538, high）、`web.exposure.backup-file`（CWE-530, medium）、`web.exposure.server-status`（CWE-489, medium）；TLS `tls.certificate.untrusted`（CWE-295, high）、`tls.certificate.expired`（CWE-295, high）、`tls.certificate.not-yet-valid`（CWE-295, medium）、`tls.certificate.hostname-mismatch`（CWE-297, high）、`tls.cipher.weak`（CWE-327, high）、`tls.protocol.weak-negotiated`（CWE-327, high）、`tls.protocol.legacy-supported`（CWE-327, high）。
6. **交叉验证**：逐条复查 observation 的 `evidence.snippet`/`note`/`extra` 与 conclusion 的 `references`/`evidence` 是否对应同一 result；必要时用 `"rules": "none"` 或单独 rule id 重跑，区分"观察事实"与"规则判断"；TLS 可重跑对比 certificate fingerprint/protocol/cipher。**只做只读检查**：不运行 exploit/payload、不暴力破解、不做认证爬取、不提交凭据、不修改目标。
7. **False-positive / 冲突处理**：若规则结论被环境因素或进一步证据反驳（例如 CDN 在边缘添加/删除 header、被阻止的 scope 外 redirect、TLS legacy probe 受本地 Node/OpenSSL 策略影响），**不要编辑、删除或静默丢弃原始工具 result/finding**；保留原 finding 引用（rule id + 被引用 observation id），在报告中写 `verification: { status: "refuted", method/notes }` 的说明或独立 agent conclusion（省略 `rule`），并相应调整 remediation 建议。
8. **报告**：按以下结构输出：
   1. **Summary** — 一句话结论 + 关键 findings（突出 high/critical rule conclusions，如暴露的 `.git/HEAD`/`.env`、证书不受信任/主机名不匹配、CORS 反射带凭据）。
   2. **Scope & authorization** — 目标 URL、授权依据、`scope` host allow-list、未覆盖/被拒绝的范围。
   3. **Target metadata** — `meta.target.path`（URL）、`kind: "website"`、`adapter: "website"`、tool、timestamp、wardVersion；**URL target 没有 `sizeBytes`/`sha256`**；附 `data` 中的 `requestsMade`/`probesSkipped`/`truncated`/`rulePacks` 等。
   4. **Observations** — HTTP root（status/headers/CORS/redirectChain）、cookies、probes、TLS handshake/legacy probes 的 observation id 与 evidence 引用。
   5. **Rule-backed conclusions** — 每条列出 id、rule `{ id, pack, version }`、CWE、severity、confidence、verification、references、evidence 与 remediation。
   6. **Agent conclusions & verification** — 如有独立判断或 refutation，写为 `findingType: "conclusion"`（`confidence`、`references`、`evidence`、`limitations`；**省略 `rule`**；`severity`/`remediation` 可选）。
   7. **Remediation** — 按 severity 与 confidence（及 verification 状态）排序：先处理 high/critical 且 verified 的问题，再处理 medium/low；给出具体可执行步骤（可引用规则自带 `remediation`）；说明 **Ward 只给建议、不应用修复**。
   8. **Limitations** — result/finding limitations + 未测试内容（见下）。
   9. **Next steps** — 建议的后续人工/只读验证（不夸大，不提供 exploitation 步骤）。

**Evidence expectations**

- `http` evidence：`source` 为 URL（root/cookie 为最终 URL，probe 为 probe URL；所有输出 URL/Location 已移除 userinfo，含凭据的重定向不会被跟随）；`snippet` 为有界摘录（root 为 status + 选中 headers，仅 `directoryListing: true` 时追加 `body: ` 与最多 200 字符归一化正文摘录；cookie 为 `set-cookie: <name>=<redacted>; ...` 属性摘要，probe 为状态/Content-Type 摘要）；`note`；`extra` 结构化且随基础 observation 变化：root 为 `{ method, status, finalUrl, redirectChain, cors }`，cookie 为 `{ url, cookie: { name, secure, httpOnly, sameSite } }`，probe 为 `{ path, status, contentType, indicators }`；**cookie 值、`.env`/`.git` 正文绝不记录**；`offset`/`length`/`location` 不适用（headers 明细在 observation `data.headers` 中）。
- `tls` evidence：`source` 为 `host:port`，bounded `snippet`，`note`，`extra` 含 protocol/cipher/certificate 等结构化字段；`offset`/`length`/`location` 不适用。
- Conclusions（rule 与 agent）必须 `references` 对应 observation finding id；rule conclusions 指向**同一 result** 的 observation ids 并复制其 evidence。
- 确定性 ids：`website_audit:obs:http-root`、`website_audit:obs:cookie-<n>`、`website_audit:obs:probe-<i>`、`website_audit:rule:<ruleId>`（重复匹配 `:2`、`:3`...）；`website_tls_audit:obs:handshake`、`website_tls_audit:obs:legacy-tlsv1`、`website_tls_audit:obs:legacy-tlsv1_1`、`website_tls_audit:rule:<ruleId>`。Rule conclusions 始终带 `rule`、`cwe`、`severity`、`confidence`、`verification`、`references`、`remediation`；deterministic 规则使用 `verification.status: "verified"` + method，heuristic（如有）为 `unverified`。
- `meta.target.path` 是 URL，`kind` 为 `website`，`adapter` 为 `website`（无 `sizeBytes`/`sha256`）；每个 finding 的 `meta` 与 result `meta`（target/tool/adapter/timestamp）一致。
- 合法 rule-conclusion 完整 JSON 示例见 `skills/ward/references/evidence-contract.md` §7(b)。

**Limitations to state**

- Website 审计是**配置/暴露面基线检查**（时点快照），不是渗透测试，也不构成漏洞利用证明；不测试实际可利用性。
- 只做 GET/TLS 只读探测与固定 curated 路径（5 条），**没有** fuzzing/wordlist/auth crawl/CVE matching/port scanning/subdomain enumeration；登录后/动态 cookie-session 行为不在范围内。
- 响应与 snippet 捕获有上限（正文 16 KiB；`bodyTruncated`/`bodyBytesRead`；目录列表根 body 摘录 ≤200 字符；TLS 证书 subject/issuer ≤512 字符、SAN 条目 ≤255 字符且最多 64 条）；scope 只支持 hostname/`*.domain` 通配，不支持 IPv6 字面量；被阻止的含凭据 redirect 不会发送；CDN/反向代理可能添加、移除或改写 headers；未探测路径/被跳过 probe（`probesSkipped`）不代表不存在问题。
- TLS legacy probe（TLSv1/TLSv1.1）受本地 Node/OpenSSL 策略影响，`supported: false` 或 error 不证明服务器拒绝；`website_audit` 的 TLS 证书校验保持开启（校验失败返回 `TOOL_EXECUTION_FAILED`，hint 建议改用 `website_tls_audit`），`website_tls_audit` 仅为读取证书/信任状态关闭链路校验并记录 `authorized`/`authorizationError`/`hostnameValid`。
- 限速/请求上限（`rateLimitPerSecond`、`maxRequests`）可能截断探测；重定向只在 scope 内跟随（最多 5 跳），scope 外重定向被阻止并写入 run `limitations`。
- Rule conclusions 是静态 deterministic claims（带 `confidence` 与 `verification`）；heuristic 规则（如有）为 `unverified`；它们不等于可利用性/impact confirmation。
- 结论受采集时点影响；修复建议由规则/agent 给出，Ward 不修改目标，修复后需重新运行工具验证。
