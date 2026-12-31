# Ward Workflows — Scenario Playbooks

配合 `skills/ward/SKILL.md` 使用。每个 workflow 都遵循同一顺序：**Goal → Prerequisites → Steps → Evidence expectations → Limitations to state**。所有示例中的 `sample.bin` / `app.asar` 等均为占位路径，实际使用时替换为已授权目标路径。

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

1. 记录范围：目标路径、镜像来源、授权依据、是否允许访问其 endpoint（默认**不**发起网络请求，Ward Phase 1 工具本身不联网）。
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

CLI 出错时：stdout 为空、stderr 输出错误（`--json` 时为 canonical `ErrorPayload`），退出码 = `error.exitCode`。MCP `tools/call` 预期失败返回 `{ isError: true, content: [{ type: "text", text: <ErrorPayload JSON> }] }`。

| Error code              | Exit | 含义                                          | 你该怎么做                                                                                                                                                                                                              |
| ----------------------- | ---- | --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INVALID_ARGUMENT`      | 2    | 命令/参数/selector 错误，或工具参数不合法     | 读 `details.issues`（`path` + `message`）；用 `node dist/cli/main.js tools <kind>` 对照 `inputSchema` 修正；常见：无效 `pattern` 正则、`utf16le` 下奇数 `offset`、未知 `--args` 字段（`additionalProperties: false`）。 |
| `TARGET_NOT_FOUND`      | 3    | 目标路径不存在                                | 核对 `details.target` / `details.path`（相对路径已解析为绝对路径）；确认文件存在后重试。                                                                                                                                |
| `TARGET_NOT_A_FILE`     | 3    | 目标是目录或其他非普通文件                    | 传入普通文件路径；不要尝试让 Ward 扫描目录。                                                                                                                                                                            |
| `TARGET_UNSUPPORTED`    | 3    | 没有 adapter 能处理该目标，或 `--kind` 不存在 | 对照 `details.knownKinds` 与 `node dist/cli/main.js targets`；用合法 `--kind` 或如实报告当前没有 adapter 支持。                                                                                                         |
| `TARGET_REJECTED`       | 3    | Adapter 拒绝目标（如不可读）或文件读取失败    | 检查文件权限与可读性；确认目标是该 adapter 支持的普通文件。                                                                                                                                                             |
| `TOOL_NOT_FOUND`        | 4    | 未知工具，或该工具不属于当前 target kind      | 用 `node dist/cli/main.js tools <kind>` 查看 `details.availableTools`；不要尝试未注册工具名。                                                                                                                           |
| `MISSING_EXTERNAL_TOOL` | 5    | 缺少必需的外部 executable                     | 读 `hint`（即 `installHint`）与 `details.tool` / `details.purpose`；告诉用户安装哪个工具、怎么安装；**绝不伪造结果**。                                                                                                  |
| `TOOL_EXECUTION_FAILED` | 1    | 工具/adapter 执行失败                         | 读 `message` / `details.cause`；重试一次 `--json` 取完整错误；仍失败则向用户报告为工具缺陷，不要降级猜测。                                                                                                              |
| `RESULT_INVALID`        | 1    | 结果不符合 evidence contract                  | 读 `details.issues`；若来自自己构造的 conclusion envelope，按 `skills/ward/references/evidence-contract.md` 修正（缺 evidence/limitations/confidence/references、id 重复等）。                                          |
| `INTERNAL_ERROR`        | 1    | 非预期内部错误                                | 收集 `message` 与 `details` 报告给用户；不要静默忽略。                                                                                                                                                                  |

**其他需要处理的情况**

- **`data.truncated: true`**：不是错误，但结果不完整 → 用 `limitations` 给出的绝对字节偏移 + 1 作为 `offset`（配合 `limit`），或更高 `maxResults` / 更窄 `pattern` 跟进，并在报告中标注截断。
- **无匹配（`returned: 0`）**：结果仍合法（`findings: []`），不能据此断言"文件中没有相关字符串"——可能被 `minLength`/`pattern`/`encoding`/`limit` 过滤或文件被压缩/加密；换个参数再扫或说明未覆盖的原因。

---

## D. Planned adapter workflows（计划中，尚未实现）

以下 adapter 均在 `docs/design.md` §6 的 roadmap 中，**Phase 1 尚未提供**（当前只有 `generic-strings` / `generic-file` / `generic_strings_extract`）。不要假装这些工具存在；当用户需要它们时，如实说明尚未实现，并可先用 `generic_strings_extract` 做基础 strings 证据采集。名字与 target kinds 均为计划/提议，最终以实际发布为准。

### D.1 website（roadmap #1，计划中）

- **Goal**：对已获授权的站点做只读外部信息采集：HTTP 响应头、`robots.txt`、`.well-known` 文件、TLS 证书信息。
- **Prerequisites**：明确授权的主机/域名范围（书面或用户声明）；网络访问许可；未来 adapter 的 target kind 计划为 `website`，无需外部 binary（Node 级 fetch）。
- **Steps（计划）**：确认 scope 与允许的 host → 运行 HTTP 信息工具采集 headers/robots/well-known → 证书工具采集 TLS 事实 → 每个事实附 `location`/`json`/`file` evidence（URL 作为 `source`）→ 只对观察事实做结论。
- **Evidence expectations（计划）**：`kind: "json"` 或 `"file"`，`source` 为 URL/路径，附 `snippet`（响应头/正文片段）与 `note`。
- **Limitations to state**：只做授权范围内的被动/轻量请求；不进行漏洞利用或认证绕过；证书信息是采集时点的快照。

### D.2 javascript / Electron（roadmap #2，计划中）

- **Goal**：分析 JS bundle、source map、`package.json` 与 Electron ASAR 内容，定位原始源码/配置/endpoint/硬编码值。
- **Prerequisites**：自有或授权的应用产物；未来 target kinds 计划为 `javascript-bundle` / `electron-app` / `asar-archive`；仅用 Node 内建能力（可选 source map 解析），无外部 binary。
- **Steps（计划）**：识别打包类型 → 列出文件（ASAR/archive）→ 解析 source map 还原原始文件与行号 → 检索配置/endpoint/密钥线索 → 用 `location` evidence（`{ line, column }`）交叉核对。
- **Evidence expectations（计划）**：`kind: "json"`（package.json 字段）、`kind: "string"` 或 `"location"`（源码位置），`extra` 记录原始文件/包内路径。
- **Limitations to state**：不执行 JS；混淆/压缩代码可能无法还原；source map 缺失时只能给 bundle 级位置。

### D.3 go-binary（roadmap #3，计划中）

- **Goal**：从 Go binary 中解析 Go build info、module 列表与 build flags（如 `-trimpath`、VCS 信息），产出类似 SBOM 的可验证事实。
- **Prerequisites**：授权的 Go 可执行文件；未来 target kind 计划为 `go-binary`；纯 TypeScript 解析，无外部工具。
- **Steps（计划）**：识别 Go build info 节 → 提取模块/版本/build settings → 与 strings/符号交叉引用 → 每个条目附 `file` evidence（节内 offset/length，`extra` 带 section 名）。
- **Evidence expectations（计划）**：`kind: "file"`（带 `offset`/`length`/`snippet`）或 `kind: "json"`（结构化字段）。
- **Limitations to state**：只解析嵌入的构建元数据，不做反汇编或漏洞判定；被 strip/改写的 binary 可能缺少信息。

### D.4 native binary（roadmap #4，计划中）

- **Goal**：分析 PE/ELF/Mach-O 的 headers、sections、imports/exports、strings，并在外部工具可用时提供可选反汇编证据（`address`）。
- **Prerequisites**：授权的目标文件；未来 target kinds 计划为 `pe-binary` / `elf-binary` / `macho-binary`；头/节/导入表用纯 TS 解析，反汇编等可选能力依赖外部工具（`ghidra` / `objdump` / `radare2` / `hopper`），缺失时按 `MISSING_EXTERNAL_TOOL` 处理并给出 `installHint`，**不降级伪造**。
- **Steps（计划）**：识别格式 → 解析 headers/sections/imports → strings 扫描 → 如外部工具就绪，执行反汇编并将指令映射为 `address` evidence → 交叉验证。
- **Evidence expectations（计划）**：header/section 用 `file` + `offset`/`length`；反汇编用 `address`（`0x...`）+ `extra`（函数/指令）；导入项用 `json`/`string`。
- **Limitations to state**：静态分析不能证明运行时可利用性；反汇编结果依赖外部工具版本；不加壳/加壳（packed）或混淆 binary 覆盖有限。

### D.5 apk（roadmap #5，计划中）

- **Goal**：解包 Android APK，分析 manifest、权限、dex/资源与反编译源码。
- **Prerequisites**：授权的 APK；未来 target kind 计划为 `apk`；外部依赖 `jadx`、`apktool`（缺失 → `MISSING_EXTERNAL_TOOL` + `installHint`）。
- **Steps（计划）**：探测外部工具 → 解包/反编译到只读临时工作区 → 解析 manifest 权限/组件 → 提取源码/资源证据（`location` / `string` / `json`）→ 人工验证。
- **Evidence expectations（计划）**：manifest 条目 `json`；源码位置 `location`；字符串 `string`。
- **Limitations to state**：依赖第三方工具及其许可证；混淆/加固 APK 可能无法反编译；不进行动态运行或网络验证。

### D.6 dotnet（roadmap #6，计划中）

- **Goal**：分析 .NET assembly 的元数据、IL 与资源。
- **Prerequisites**：授权的 .NET 程序集；未来 target kind 计划为 `dotnet-assembly`；外部依赖 `ilspycmd` / `dnlib` 工具（缺失 → `MISSING_EXTERNAL_TOOL` + `installHint`）。
- **Steps（计划）**：探测外部工具 → 反编译/读取元数据 → 提取类型/成员/字符串/资源证据 → 交叉验证。
- **Evidence expectations（计划）**：元数据 `json`，IL/源码位置 `location`，字符串 `string`。
- **Limitations to state**：外部工具版本与许可证差异；混淆/加壳程序集覆盖有限；静态结果不等同于运行时行为。

当这些 adapter 实现后，`skills/ward/SKILL.md` 与本节会随 `docs/design.md` §6 一起更新（每个 adapter 必须同时交付 descriptors、tests、skill workflow 与 evidence kinds）。
