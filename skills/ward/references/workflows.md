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
   记录 `meta.target.sha256`、`meta.timestamp`、`data.returned`、`data.truncated`。普通非 secret 字符串原样返回；命中 secret 的字符串只返回共享掩码值（`data.redacted: true` + `data.secretPatternIds`；`value`/title/snippet/source label 均掩码，`offset`/`length` 仍指向原始字节；无返回原文开关）。
3. **按 pattern 过滤** flag / URL / 路径（一次一个 pattern，先多跑几次再合并）；**凭据线索不要用 `generic_strings_extract` 的正则扫描，改用 §I 的 `generic_secret_scan`**（`generic_strings_extract` 自 Phase 6A F1 起对命中 secret 的字符串默认掩码，只返回共享掩码值与 `data.redacted`/`data.secretPatternIds`，不返回原文；保守 redaction 会掩码 benign 敏感键值，转义/嵌套 JSON 与 offset>0 PEM body 也会掩码）：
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
   普通（未 `redacted`）字符串确认内容与 `finding.data.value` / `evidence[0].snippet` 一致；`data.redacted === true` 时 `value`/`snippet` 是共享掩码不是原文，只确认偏移处确为凭据形态，绝不把回读到的原始 secret 写入报告/日志/对话，只引用掩码值。
6. **报告**：observations 原样列出（id、value、offset、length、encoding、evidence；`redacted` 项引用掩码 `value` 与 `secretPatternIds`，不输出原文）；若判断某字符串是 flag 候选，写为 conclusion（`findingType: "conclusion"`、`confidence`、`references: ["generic_strings_extract:2"]`、`evidence`、`limitations`、`verification`）；未确认提交前不要断言"这就是 flag"。

**Evidence expectations**

- 每条 finding 有 `evidence[0] = { kind: "string", source: "<target>", offset, length, snippet, note }`；结论引用 observation id；offset 可被 `xxd`/`dd` 独立复核。

**Limitations to state**

- 只扫描 raw bytes，不解析压缩/加密/自定义编码；只识别 ASCII 0x20–0x7E 与 UTF-16LE ASCII；不解析 UTF-8 多字节；无 semantic/cross-reference/disassembly 分析；若 `truncated` 或使用 `pattern` 过滤，明确说明可能有漏项；`generic_strings_extract` 默认做 secret-aware 掩码（原始 secret 绝不进入结果，只有掩码值；保守 redaction 口径会掩码所有非占位符敏感键值，包括 `auth: "authentication"` 这类检测层 benign 值；转义 key/value JSON 与嵌套 JSON 赋值也会掩码；offset>0 的 PEM body 通过有界 64 KiB 前缀回看识别，BEGIN header 更远或跨非可打印分隔符/非 ASCII 编码的 secret 可能漏检；`offset`/`length` 仍指向原始字节）。

---

## B. 自有应用 / firmware 的 strings 审计（凭据、endpoint、错误信息、key）

**Goal**：对自有或明确授权的固件/应用镜像做 strings 审计，找出硬编码凭据线索、后端 endpoint、错误信息与密钥材料候选，并给出可复核证据与风险判断。

**Prerequisites**

- 用户明确拥有/获授权分析该固件或应用（记录授权与 scope；说明不会触及生产系统）。
- Ward 可用；目标为本地普通文件（`generic-file` 可读）。

**Steps**

1. 记录范围：目标路径、镜像来源、授权依据、是否允许访问其 endpoint（默认**不**发起网络请求；本地文件工具 `generic_strings_extract` 始终不联网，只有显式授权 `scope` 的 Phase 2 website 工具才会发起只读网络请求，本 workflow 不对 endpoint 发起任何网络验证）。
2. 列出工具并读取 `limitations`（确认 `generic_strings_extract` 只做 raw strings + 默认 secret-aware 掩码，`generic_secret_scan` 做分类 secret 扫描，均不做解包/解密）：
   ```sh
   node dist/cli/main.js tools generic-file
   ```
3. 广谱扫描（注意：自 Phase 6A F1 起 `generic_strings_extract` 对命中 secret 的字符串默认掩码，`data.value`/title/snippet/source label 仅返回共享掩码值并带 `data.redacted: true`/`secretPatternIds`，`offset`/`length` 仍指向原始字节；普通非 secret 字符串不变）：
   ```sh
   node dist/cli/main.js run generic_strings_extract --target ./firmware.bin --args '{"minLength":5,"maxResults":2000}' --json
   ```
   MCP：`{ "name": "generic_strings_extract", "arguments": { "target": "/abs/path/firmware.bin", "minLength": 5, "maxResults": 2000 } }`。
4. 分类扫描（分别运行并保留 JSON）：
   - **凭据线索（必须使用 `generic_secret_scan`，不要用 `generic_strings_extract` 的凭据正则）**：
     ```sh
     node dist/cli/main.js run generic_secret_scan --target ./firmware.bin --args '{"maxBytes":1048576,"maxResults":200}' --json
     ```
     它返回带分类 `patternId`/`category`、掩码 `maskedValue`、绝对字节 `offset`/`length`、可选 1-based `line`/`column`、脱敏有界 snippet 的 `secret.match` observation 与可选 `generic-secrets` 规则结论；需要更多覆盖时按 §I 的 continuation `offset` 分段续扫。不要试图从 `generic_strings_extract` 取回原始 secret：其输出默认 secret-aware 掩码且不存在原文开关。
   - endpoint：`generic_strings_extract --args '{"pattern":"https?://[^\\s]+"}'`（注意：这只是静态字符串，不要主动访问；URL userinfo/敏感 query 值会被脱敏）
   - 错误信息/内部路径：`generic_strings_extract --args '{"pattern":"(error|exception|failed|panic).{0,120}"}'`
   - 私钥/证书标记：`generic_strings_extract --args '{"pattern":"-----BEGIN [A-Z ]+-----"}'`（私钥块 header 输出为 `-----BEGIN ... PRIVATE KEY----- <redacted>`，其 body/END 行折叠为 `<redacted>`）
   - 注意：`generic_strings_extract` 的 `pattern` 是 JavaScript 正则且不带 flags；如需大小写不敏感，使用等价字符类（如 `[Aa][Pp][Ii]`）而不是 `(?i)`。
5. 处理截断（`truncated: true`）：`limitations` 的字节提示是绝对文件偏移，把它 + 1 作为 `offset` 并用 `limit` 分段重扫，避免遗漏高 offset 区域；必要时用 `encoding: "utf16le"` 再扫一次。
6. 交叉验证：对 credential（来自 `generic_secret_scan`）只引用 `maskedValue`/`label`/`keyName?`，按 `offset`/`length`（及文本 line/column）用 `xxd` 只读回看形态但绝不记录/回显原始 secret；对 endpoint 候选按 `offset`/`length` 用 `xxd` 回读上下文（例如前后 256 字节）确认它确实是配置/字符串而不是随机字节；记录 `verification.method`。
7. 生成 conclusion（每个风险点一条），引用对应 observation id（凭据引用 `generic_secret_scan:<n>` 或相关 rule conclusion，endpoint/路径引用 `generic_strings_extract:<n>`），给出 `cwe`（如硬编码凭据 `CWE-798`）、`tags`、`confidence`（静态支持但未运行时确认通常 0.6–0.9）与 `verification: { status: "unverified", method: "..." }`；按模板报告（Summary / Scope & authorization / Target metadata / Observations / Conclusions / Verification / Limitations / Next steps）。原始 secret 绝不进入报告、日志或对话。

**Evidence expectations**

- 每条 finding 有字节级 `evidence`（source/offset/length/snippet/note）；`generic_strings_extract` 命中 secret 时 `data.redacted: true`、`data.secretPatternIds` 与掩码 `value`/snippet 一并保留；`generic_secret_scan` 的 `maskedValue`/`label`/`keyName?` 与 `location`/`string` evidence 一并保留。结论必须 `references` 到 observation id 并附 `evidence`；记录 run 的 `meta.target.sha256` 以便复现同一镜像。

**Limitations to state**

- 未解包/解压/解密，压缩或加密区域中的 strings 不可见；只覆盖 ASCII/UTF-16LE ASCII；无调用图/语义分析；`generic_strings_extract` 与 `generic_secret_scan` 只做确定性静态模式检测（原始 secret 绝不输出，只有掩码值；可能误报/漏报；offset>0 的 PEM body 通过有界 64 KiB 回看识别，BEGIN header 更远时可能漏检；跨非可打印分隔符或非 ASCII 编码的 secret 可能漏检；`generic_strings_extract` 采用保守 redaction 口径且 `offset`/`length` 仍指向原始字节）；"发现凭据字符串"不等于"凭据有效"——需用户另行确认/轮换；未对 endpoint 发起任何网络验证。

---

## C. 错误恢复表（按 error code）

CLI 出错时：stdout 为空、stderr 输出错误（`--json` 时为 canonical `ErrorPayload`），退出码 = `error.exitCode`。MCP `tools/call` 预期失败返回 `{ isError: true, content: [{ type: "text", text: <ErrorPayload JSON> }] }`。Phase 2 起错误码与退出码保持不变（仍为 10 个 code；Phase 3/4 未新增错误码）；CLI `--json` 的 canonical 输出与错误格式不变。

| Error code              | Exit | 含义                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | 你该怎么做                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ----------------------- | ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INVALID_ARGUMENT`      | 2    | 命令/参数/selector 错误，工具参数不合法，或缺少必填的 `kind`（含无效 `rules` 选择、非法 `scope`、越界的本地审计参数；`go_binary_audit` 的 `maxModules` 1..5000）                                                                                                                                                                                                                                                                                                              | 读 `details.issues`（`path` + `message`；人类模式同样输出）；缺少 `kind` 时读 `details.field`/`details.allowedKinds` 与 `hint`：CLI 未传 `--kind` 时改用 `hint` 给出的 `--kind <kind>` 重试，MCP 补传 `kind`；用 `node dist/cli/main.js tools <kind>` 对照 `inputSchema` 修正；常见：无效 `pattern` 正则、`utf16le` 下奇数 `offset`、未知 `--args` 字段（`additionalProperties: false`）、缺失/非法 `scope`（需要 1..32 项精确 hostname 或 `*.example.com`，不含 scheme/port/path）、未知 `rules` 选择（`hint` 列出可用 pack 名称与规则数量并指向 `details.availablePacks`/`details.availableRules`）、本地参数越界/非整数（`maxFiles` 1..5000、`maxFileSizeBytes` 1024..16777216、`maxTotalBytes` 1024..67108864、`maxAsarEntries` 1..10000、`maxAsarEntryBytes` 1024..16777216、`go_binary_audit` 的 `maxModules` 1..5000、`generic_secret_scan` 的 `offset` >=0、`limit`/`maxBytes` 1..67108864、`maxResults` 1..1000、`minLength` 1..4096、`rules` string 或 1..50 项 string 数组）。 |
| `TARGET_NOT_FOUND`      | 3    | file target 的路径不存在                                                                                                                                                                                                                                                                                                                                                                                                                                                      | 核对 `details.target` / `details.path`（相对路径已解析为绝对路径）；确认文件存在后重试。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `TARGET_NOT_A_FILE`     | 3    | file target 是目录或其他非普通文件（directory / URL target 由对应 source 的 adapter 处理）                                                                                                                                                                                                                                                                                                                                                                                    | 传入普通文件路径；不要尝试让 `generic-strings` 扫描目录。directory 或 URL 目标用正确的 `--kind` 与对应工具（如 website 用 `--kind website`；本地前端目录用 `--kind web-frontend`，Electron 源码目录用 `--kind electron-app`）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `TARGET_UNSUPPORTED`    | 3    | 没有 adapter 能处理该目标，或 `--kind` 不存在                                                                                                                                                                                                                                                                                                                                                                                                                                 | 对照 `details.knownKinds` 与 `node dist/cli/main.js targets`；用合法 `--kind` 或如实报告当前没有 adapter 支持（当前已支持 `generic-file`、`website`、`web-frontend`、`javascript-bundle`、`electron-app`、`asar-archive`、`server-config`、`go-binary`；Phase 3 本地 kind、Phase 4 `server-config` 与 Phase 7 `go-binary` 必须显式传 `--kind`，因为 `frontend`/`electron`/`server-config`/`go-binary` 的 `detect()` 为 0；遗漏 `--kind` 属于 `INVALID_ARGUMENT`，按其 `hint`/`details.allowedKinds` 重试）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `TARGET_REJECTED`       | 3    | Adapter 拒绝目标：文件不可读/读取失败；website host 不在 `scope`、URL 非法/含凭据、`website_tls_audit` 非 `https://`；本地 `javascript-bundle` 是二进制文件或 `asar-archive` header 畸形/损坏；`server-config` 单文件 target 非普通文件、是二进制文件（前 8192 字节含 NUL）或不是支持的 7 种格式之一；`go-binary` 目标非 ELF/Mach-O/PE、wasm/Plan 9/XCOFF、pre-Go 1.18 指针布局、畸形/截断容器或 buildinfo、缺失 buildinfo 或 buildinfo 超过 4 MiB；directory target 不是目录 | 本地目标检查文件权限与可读性；website 检查目标 URL 与 `scope`（目标 host 必须被覆盖，allow-list 只写 hostname 或 `*.example.com`）；`website_tls_audit` 遇到 `http://` 按 `hint` 改用 `website_audit`；畸形/无效 ASAR 按 `hint` 改用 `--kind electron-app` 指向未打包源码目录（不要伪造或强行解析）；二进制 bundle 不可当文本扫描；`server-config` 单文件被拒时按 `hint` 传文本配置文件或改用支持的格式（nginx、sshd_config、systemd unit、Dockerfile、docker-compose、Kubernetes YAML/JSON、PEM TLS certificate/private key；目录 target 用 `--kind server-config` 传目录）；`go-binary` 被拒时按 `hint` 改用 Go 1.18+ 受支持的 ELF/Mach-O/PE 文件（或对同一文件用 `generic_strings_extract`/`generic_secret_scan` 做原始 strings/secret 扫描），核对文件完整性和是否被 strip/加壳；scope 外/越权目标不要重试，先向用户确认授权与 scope（拒绝发生在发出任何请求之前）。                                                                                                                  |
| `TOOL_NOT_FOUND`        | 4    | 未知工具，或该工具不属于当前 target kind                                                                                                                                                                                                                                                                                                                                                                                                                                      | 用 `node dist/cli/main.js tools <kind>` 查看 `details.availableTools`；不要尝试未注册工具名（例如 deferred 的 mobile/native 计划工具）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `MISSING_EXTERNAL_TOOL` | 5    | 缺少必需的外部 executable                                                                                                                                                                                                                                                                                                                                                                                                                                                     | 读 `hint`（即 `installHint`）与 `details.tool` / `details.purpose`；告诉用户安装哪个工具、怎么安装；**绝不伪造结果**。（所有当前内置工具 `generic_secret_scan`、`generic_strings_extract`、`website_audit`、`website_tls_audit`、`frontend_audit`、`frontend_secret_scan`、`electron_audit`、`server_config_audit`、`go_binary_audit` 均不依赖外部工具。）                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `TOOL_EXECUTION_FAILED` | 1    | 工具/adapter 执行失败，包括 website 网络失败（DNS、连接、TLS、超时）或本地扫描中遇到的畸形归档条目/解析异常                                                                                                                                                                                                                                                                                                                                                                   | 读 `message` / `details` / `details.cause`；website 的 TLS 校验失败时 `hint` 会建议使用 `website_tls_audit` 记录证书事实；本地目标若为 ASAR 解析异常，检查归档并在适当时改用 `electron-app`；重试一次 `--json` 取完整错误；仍失败则向用户报告为工具/网络故障，不要降级猜测、不要关闭 TLS 校验。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `RESULT_INVALID`        | 1    | 结果不符合 evidence contract（含违规的 rule conclusion）                                                                                                                                                                                                                                                                                                                                                                                                                      | 读 `details.issues`；若来自自己构造的 conclusion envelope，按 `skills/ward/references/evidence-contract.md` 修正（缺 evidence/limitations/confidence/references；rule conclusion 引用同一结果中不存在的 observation，或缺 `cwe`/`severity`/`remediation`/`verification`/`rule` 或字段非法；agent conclusion 误带 `rule`；id 重复；`meta.target.adapter !== meta.adapter`；finding `meta` 与 result `meta` 不一致等）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `INTERNAL_ERROR`        | 1    | 非预期内部错误                                                                                                                                                                                                                                                                                                                                                                                                                                                                | 收集 `message` 与 `details` 报告给用户；不要静默忽略。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

**其他需要处理的情况**

- **MCP / CLI 目标参数**。`frontend_audit`、`frontend_secret_scan`、`electron_audit` 和 `server_config_audit` 要求显式传 `kind`（CLI 用 `--kind <kind>`）。通用文件和网站工具可省略 `kind`。CLI 与 MCP 缺少必填的 `kind` 时都返回 `INVALID_ARGUMENT`（`details.field: "kind"`、`details.allowedKinds`、`hint` 给出所需 `--kind` 取值，且发生在读取目标之前），按 `hint` 和 `tools/list` 中的 `inputSchema` 修正；`--kind` 值不存在仍是 `TARGET_UNSUPPORTED`。
- **CLI `--target` 对 website kind 接受 URL**：`node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json`（MCP 中 `target` 同样传 URL，`kind` 可省略由 detect 选择或显式 `"website"`）。文件名/路径类逻辑不适用于 URL target。
- **`data.truncated: true`（generic-strings）**：不是错误，但结果不完整 → 用 `limitations` 给出的绝对字节偏移 + 1 作为 `offset`（配合 `limit`），或更高 `maxResults` / 更窄 `pattern` 跟进，并在报告中标注截断。
- **`data.truncated: true`（generic_secret_scan）**：不是错误，但结果不完整 → `maxBytes`/`limit` 截断的 limitation 给出 `Use offset=<next>`（直接作为下一次 `offset` 继续，可配合 `limit`/更高 `maxBytes`）；完整匹配恰在切口结束（`end <= rangeEnd`）时本轮已报告，跨过切口继续的未完整匹配延迟到续扫；续扫会向前回看最多 64 KiB，因此跨切分边界的 secret 会以真实绝对 offset + 完整长度命中一次，且结束于 offset 或之前的匹配不会重复；`maxResults` 上限（≤1000）的 limitation 同样给出 `Use offset=<next>` 并抑制已结束匹配；**当 `maxResults` 与 range 同时截断时 limitations 只给一个 `Use offset`（capped 的 `lastEmittedEnd`），range 消息不带冲突 offset 且提示不要跳到 range 末尾**——按唯一提示（可保持相同参数重复续扫）才不会跳过已扫描但未返回的匹配。相邻未闭合 PEM header 合并会写明确说明。分段跟进、保留旧 result，并在报告中说明覆盖范围；未扫描部分不代表没有 secret。
- **Website 覆盖受限（不是错误）**：`data.truncated`、`bodyTruncated`（响应正文仅捕获前 16 KiB）、`probesSkipped`（因 `maxRequests` / `rateLimitPerSecond` 跳过 probe）、run `limitations` 中 blocked redirect（HTTPS→HTTP 降级、scope 外、含凭据或超过 5 跳）或 request cap → 在报告 Limitations 中写明，不要断言未探测路径/未跟随重定向没有问题。
- **无匹配（`returned: 0` / website 无 findings）**：结果仍合法（`findings: []` 或只有 observations），不能据此断言"文件/站点没有问题"——可能被 `minLength`/`pattern`/`encoding`/`limit` 过滤、文件被压缩/加密，或 website 的 probe 被跳过/响应被 CDN 改写；换个参数再扫或说明未覆盖的原因。
- **本地前端/Electron 的 `data.truncated` / `filesSkipped` / `asarEntriesSkipped`（不是错误）**：目录扫描达到 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes`、跳过超大小文件、符号链接（绝不跟随）、二进制/非文本文件，或 ASAR 达到 `maxAsarEntries`、`maxFiles`（已扫描条目数）、`maxTotalBytes`（累计读取字节）、`maxAsarEntryBytes` 上限，或跳过 `node_modules/**` 条目时，run `limitations` 会列出原因；secret findings 达到每次运行 1000 条上限或相邻未闭合 PEM header 被合并且改变输出时，同样置 `data.truncated: true` 并写入明确 run limitation；不可读文件/目录只报告一条 `Skipped N unreadable file(s) or director(ies).`（计入 `filesSkipped`，不置 `truncated`）。在报告中说明覆盖缺口，必要时在授权范围内提高 cap 重跑。
- **本地前端/Electron 的 clean fixture 与误报**：干净的前端源码（无 secrets、仅 `.env.example`、无 sourceMappingURL/map、依赖固定、无 debug flag/unsafe pattern、外链带 integrity、严格 CSP meta）和加固后的 Electron 源码/ASAR 应产生 **零条 rule conclusions**；若出现 heuristic 结论，按 §F/§G 的 refutation 指南核对（占位符 key、dev-only 文件、服务端 CSP header、有意发布的 source map、第三方代码、扫描范围外 handler 等），**不要静默删除原始 finding**。
- **本地 server-config 的 `data.truncated` / `filesSkipped` / `parseErrors`（不是错误）**：目录 walk 达到 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes`、跳过超大小文件、符号链接（不跟随）、二进制文件，或单文件 target 超过 `min(maxFileSizeBytes, maxTotalBytes)` 被部分读取（`truncated: true` + limitation），或 observation 达到每次运行 2000 条上限（`Observation limit (2000) reached; remaining findings were not recorded.`）都会写入 run `limitations`；无法识别的候选文件被跳过并写 `Skipped N file(s) not recognized as a supported server-config format.`（计入 `filesSkipped`，不置 `truncated`）；分类后可解析性失败的 YAML/PEM/Dockerfile/systemd 文件计入 `parseErrors` 并写 limitation，不抛错也不崩溃。在报告中写明覆盖缺口，必要时在授权范围内调整参数重跑。
- **本地 server-config 的 clean fixture 与误报**：加固后的配置（nginx 仅 TLSv1.2/1.3 与现代 cipher 且含安全 header、`autoindex off`、`server_tokens off`、`proxy_pass https://`；sshd 禁用 root 登录/空密码/密码认证并使用现代 Kex/Ciphers/MACs；systemd 非 root + hardening；Dockerfile 最终 stage `USER` 非 root 且固定 tag/digest；compose 非 privileged/非 root/固定 tag/healthcheck；Kubernetes 非 privileged、禁用 privilege escalation、非 root、无 hostPath/host namespace、最小 RBAC、Ingress TLS、无明文 Secret；TLS 证书有效且算法/密钥强度足够）应产生 **零条 rule conclusions**；若出现 heuristic 结论（明文 secret、alias traversal、Kubernetes Secret 相关），按 §H 的 refutation 指南核对占位符、注入方式与集群策略，**不要静默删除原始 finding**。
- **本地 go-binary 的 `data.truncated` / `parseErrors`（不是错误）**：`go_binary_audit` 达到 `maxModules`、buildinfo 4 MiB/fallback 64 MiB/field 4096 上限、2000 条 observation 上限或 50 条 parseErrorDetails 上限时置 `data.truncated: true` 并写 run limitation；`parseErrors`/`parseErrorDetails` 汇总畸形/未知 modinfo 记录与 fat Mach-O 被跳过的 slice（错误消息不回显原始行/verb/节名）；跳过/截断部分不代表没有模块或问题，报告中列出覆盖缺口，不要编造缺失模块。
- **本地 secret 掩码**：`maskedValue` 形如 `AKIA…12`（前 4 字符 + `…` + 后 2 字符；原值长度 < 10 时为 `<redacted>`）；私钥块为 `-----BEGIN ... PRIVATE KEY----- <redacted>`（无论多长都完整清除 body 与 END 行）；`.env` 只有 key 名称。任何字段中的 URL 都移除 userinfo、敏感 query 参数值（`token`/`access_token`/`api_key`/`key`/`secret`/`auth`/`password`/`signature`/`credential` 等）替换为 `<redacted>`；文件名/ASAR 条目名等 source label 同样经 secret 掩码（如 `AKIA…VW.js`）。storage 赋值（`setItem(key, "value")`、点赋值 `localStorage.token = "..."`、方括号赋值 `sessionStorage["token"] = "..."`，可带 `window.`/`globalThis.` 前缀）对任意长度字面量都掩码（短值变 `<redacted>`）；generic 引号赋值会跳过明显占位符与 benign identifier-like 值（纯小写单词、`document.cookie` 这点分标识符、小写连字符单词）；frontend/Electron secret 扫描额外启用 `extendedAssignments`（检测 `VITE_SECRET_TOKEN=...`/`API_TOKEN=...` 等敏感 key 赋值，并跳过 `auth: "authentication"` 这类长 benign 语义词/同 key 值）且以 extended 脱敏处理内容 snippet/label/输出（保留结构化 `id`/`observationId`/`references`）；`.env` 的 env-file observation 只记录 key 名称，`.env` 文本同时作为普通文本参与 secret 扫描，命中值只报告掩码；连续仅以空白分隔的未闭合 PEM header 合并为一条 finding，secret findings 每次运行最多 1000 条（合并/cap 时 `data.truncated: true` + 明确 limitation）；`snippet` 在最终脱敏/掩码后统一截断到 ≤200 字符；本地 adapter 的 `WardError` message/hint/details（如畸形 ASAR 条目名/路径）同样做 secret label 脱敏。报告中只引用掩码值与 key 名称，**不要**索取或回显原始 secret；如用户需要轮换，只说明位置和类型。

---

## D. Shipped and planned adapter workflows

**Phase 1** `generic-strings` / `generic-file` / `generic_strings_extract` 是参考 adapter（§A/§B）。**Phase 2 Option A** 已实现 `website` adapter（`website_audit`、`website_tls_audit`，rule pack `website`，workflow 见 §E）；**Phase 6B-1** 增加共享 X.509 helper 与 additive website facts，**Phase 6B-2** 将 `website` rule pack 升级到 v1.1.0（43 条值级规则，无新增工具/target kind/fact kind/evidence kind）。**Phase 3 Option B** 已实现本地 Web frontend 与 Electron 审计：`frontend` adapter（`web-frontend` / `javascript-bundle`；`frontend_audit`、`frontend_secret_scan`；rule pack `frontend` 17 条，workflow 见 §F）与 `electron` adapter（`electron-app` / `asar-archive`；`electron_audit`；rule pack `electron` 25 条，workflow 见 §G）。**Phase 4 Option C** 已实现本地 server 配置静态基线审计：`server-config` adapter（`server-config` kind，`source: "path"` 单个普通文件或目录；`server_config_audit`；rule pack `server-config` 53 条，workflow 见 §H）。**Phase 5 item #26** 已实现 `generic-strings` / `generic-file` 上的 `generic_secret_scan`（现有 adapter/kind，workflow 见 §I）及 Phase 4.1 尾部标点语境收窄加固；**Phase 5 item #27** 为 `generic_secret_scan` 增加精简 `generic-secrets` rule pack（4 条规则，`generic.secret` fact kind）与 `rules` 选择；**Phase 5 item #28** 加深 server-config 静态解析（Compose 根内 `env_file`/`extends`、Kubernetes `kind: List`/JSON manifests，见 §H，当时契约/规则计数不变）。**Phase 7** 已实现本地 Go 二进制 buildinfo 静态审计：`go-binary` adapter（target kind `go-binary`，单个普通 ELF/Mach-O（含 fat）/PE 文件；tool `go_binary_audit`；rule pack `go-binary` 5 条，workflow 见 §J）。**D.5–D.7 仍尚未实现**（名字与 target kinds 仍为计划/提议，最终以实际发布为准）；不要假装这些工具存在。

路线图顺序以 `docs/design.md` §6 为准：Phase 4 Option C（server-config baseline，见 §H）、Phase 5 items #26/#27（`generic_secret_scan` + `generic-secrets` 规则包，见 §I）、item #28（server-config B-MVP，见 §H）与 Phase 7（`go-binary` adapter + `go_binary_audit` + `go-binary` 规则包，见 §J）已交付；native PE/ELF/Mach-O（`ghidra`/`objdump` 等可选外部工具）、`.NET` assembly、mobile APK/IPA（`jadx`/`apktool`）与 pre-1.18/wasm/目录批量扫描等 **deferred**。当用户需要尚未实现的 adapter 时，如实说明尚未实现，并可先用 `generic_strings_extract`/`generic_secret_scan` 做基础 strings/secret 证据采集（或对本地前端/Electron/本地 server 配置/Go 二进制使用已发布的对应工具）。

### D.1 website（Phase 2 Option A，已实现）

- **Status**：已在 Phase 2 Option A 实现（target kind `website`，`source: "url"`；tools `website_audit`、`website_tls_audit`；evidence kinds `http`/`tls`）。Phase 6B-1 增加 additive collection facts，Phase 6B-2 将 rule pack `website` 升级为 v1.1.0，含 43 条规则。
- **Workflow**：见本文 **§E. Website 安全基线审计**（授权与 scope、CLI/MCP 调用、observations 与 rule conclusions 解读、false-positive 处理、报告与 limitations）。

### D.2 Web frontend / Electron（Phase 3 Option B，已实现）

- **Status**：已在 Phase 3 Option B 实现。`frontend` adapter（target kinds `web-frontend` directory、`javascript-bundle` file；tools `frontend_audit`、`frontend_secret_scan`；rule pack `frontend` v1.0.0 含 17 条规则）与 `electron` adapter（target kinds `electron-app` directory、`asar-archive` file；tool `electron_audit`；rule pack `electron` v1.0.0 含 25 条规则）。本地只读、离线；无外部工具；无新增 npm 依赖；`detect()` 为 0，需显式 `--kind`。
- **Workflow**：前端见本文 **§F. Web frontend 审计**；Electron/ASAR 见本文 **§G. Electron 审计**（目标识别、授权边界、参数与 `--kind`、observations/rule conclusions 解读、误报反驳、remediation 模板与 limitations）。

### D.3 server-config（Phase 4 Option C，已实现）

- **Status**：已在 Phase 4 Option C 实现，并在 Phase 5 item #28（B-MVP）加深：根内 Compose `env_file`/`extends` 解析、Kubernetes `kind: List` 递归展开与严格 `.json` manifest。`server-config` adapter（target kind `server-config`，`source: "path"` 可为单个普通文件或目录；tool `server_config_audit`；rule pack `server-config` v1.0.0 含 53 条规则；契约仍 `schemaVersion: 1`、计数不变）。本地只读、离线、静态文本分析，无 host 连接/live 检查/配置执行/文件写入；Docker Compose 与 Kubernetes YAML 使用本地 `yaml` 包（ISC，纯 JS，safe defaults，无自定义 tag/代码执行，alias 展开有界）解析；`detect()` 为 0，需显式 `--kind server-config`。
- **Workflow**：见本文 **§H. Server configuration baseline audit**（授权与范围、7 种格式识别/分类优先级、CLI/MCP 调用、observations/rule conclusions 解读、按格式的误报反驳、remediation 模板与 limitations）。

### D.4 go-binary（Phase 7，已实现）

- **Status**：已在 Phase 7 实现本地只读、离线 Go 1.18+ 内联 buildinfo 静态审计：`go-binary` adapter（target kind `go-binary`，单个普通 ELF/Mach-O（含 fat/universal 逐 slice）/PE 文件；`source` 省略即 file；`requiresExplicitKind: true`、`detect: () => 0`、`externalTools: []`；tool `go_binary_audit`；rule pack `go-binary` v1.0.0，5 条 `unverified` 启发式规则；3 个 additive fact kinds；`schemaVersion: 1` 无新增 evidence kind）。
- **Workflow**：见本文 **§J. Go binary buildinfo audit（`go_binary_audit`，Phase 7 已实现）**（授权边界、调用示例、observations/证据/脱敏、规则解读与误报反驳、limits/truncation）。
- **Non-goals**：不做反汇编/符号表/DWARF/pclntab、不执行目标、不调用外部工具（`go version -m`/`strings`/`objdump`）、不做 CVE 匹配、不支持 pre-1.18 指针布局/wasm/Plan 9/XCOFF/加壳/目录批量扫描。

### D.5 native binary（deferred，计划中）

- **Goal**：分析 PE/ELF/Mach-O 的 headers、sections、imports/exports、strings，并在外部工具可用时提供可选反汇编证据（`address`）。
- **Prerequisites**：授权的目标文件；未来 target kinds 计划为 `pe-binary` / `elf-binary` / `macho-binary`；头/节/导入表用纯 TS 解析，反汇编等可选能力依赖外部工具（`ghidra` / `objdump` / `radare2` / `hopper`），缺失时按 `MISSING_EXTERNAL_TOOL` 处理并给出 `installHint`，**不降级伪造**。
- **Steps（计划）**：识别格式 → 解析 headers/sections/imports → strings 扫描 → 如外部工具就绪，执行反汇编并将指令映射为 `address` evidence → 交叉验证。
- **Evidence expectations（计划）**：header/section 用 `file` + `offset`/`length`；反汇编用 `address`（`0x...`）+ `extra`（函数/指令）；导入项用 `json`/`string`。
- **Limitations to state**：静态分析不能证明运行时可利用性；反汇编结果依赖外部工具版本；加壳（packed）或混淆 binary 覆盖有限。

### D.6 apk（deferred / mobile，计划中）

- **Goal**：解包 Android APK，分析 manifest、权限、dex/资源与反编译源码。
- **Prerequisites**：授权的 APK；未来 target kind 计划为 `apk`；外部依赖 `jadx`、`apktool`（缺失 → `MISSING_EXTERNAL_TOOL` + `installHint`）。
- **Steps（计划）**：探测外部工具 → 解包/反编译到只读临时工作区 → 解析 manifest 权限/组件 → 提取源码/资源证据（`location` / `string` / `json`）→ 人工验证。
- **Evidence expectations（计划）**：manifest 条目 `json`；源码位置 `location`；字符串 `string`。
- **Limitations to state**：依赖第三方工具及其许可证；混淆/加固 APK 可能无法反编译；不进行动态运行或网络验证。

### D.7 dotnet（deferred，计划中）

- **Goal**：分析 .NET assembly 的元数据、IL 与资源。
- **Prerequisites**：授权的 .NET 程序集；未来 target kind 计划为 `dotnet-assembly`；外部依赖 `ilspycmd` / `dnlib` 工具（缺失 → `MISSING_EXTERNAL_TOOL` + `installHint`）。
- **Steps（计划）**：探测外部工具 → 反编译/读取元数据 → 提取类型/成员/字符串/资源证据 → 交叉验证。
- **Evidence expectations（计划）**：元数据 `json`，IL/源码位置 `location`，字符串 `string`。
- **Limitations to state**：外部工具版本与许可证差异；混淆/加壳程序集覆盖有限；静态结果不等同于运行时行为。

当这些 deferred adapter 实现后，`skills/ward/SKILL.md` 与本文件（以及 `docs/design.md` §6）会一起更新（每个 adapter 必须同时交付 descriptors、tests、skill workflow 与 evidence kinds）。**不要把 D.5–D.7 的计划名称当作已发布工具**。

---

## E. Website 安全基线审计（`website_audit` + `website_tls_audit`，Phase 2 已实现）

**Goal**

对**已获授权**的站点 URL 做只读安全基线审计：采集 HTTP 响应头、CORS、cookies、固定 curated 暴露指标（`.git/HEAD`、`.env`、`backup.zip`、`server-status`、`robots.txt`）以及 TLS 证书/协议基线事实，产出 evidence-backed observations 与 rule-backed conclusions（带 `severity`、`cwe`、`confidence`、`verification`、`remediation`）；**不做漏洞利用**。

**Prerequisites**

- **授权与 scope**：记录站点所有权/授权依据、明确的目标 URL（`http://` 或 `https://`）、以及 in-scope host allow-list。每次调用都必须传 `scope`（`string[]`，1..32 项）：精确 hostname（如 `example.com`）或通配（如 `*.example.com`），**不含 scheme/port/path**；不支持 IPv6 字面量（如 `[::1]`：scope pattern 拒绝 → `INVALID_ARGUMENT`，IPv6 字面量目标 fail-closed → `TARGET_REJECTED`）；目标 host 必须被 scope 覆盖，否则在任何请求前以 `TARGET_REJECTED`（exit 3）拒绝。记录 scope 外的主机与停止条件。
- **网络边界**：网络访问仅通过该 scoped website adapter；本地文件工具不联网。只读 GET/TLS 探测；`website_audit` 的 TLS 证书校验保持开启，`website_tls_audit` 仅为读取证书/信任状态使用 `rejectUnauthorized=false`（不发送应用数据、不做漏洞利用）。
- **默认 guardrails**：`rateLimitPerSecond` 默认 2（1..10）；`website_audit` 的 `maxRequests` 默认 100（1..100，含根请求 + redirect 跳数 + probes）；`timeoutMs` 默认 10000（100..30000）；响应正文捕获上限 16 KiB；`website_audit` 仅探固定 5 条 curated 路径且 probe 不跟随 redirect；根请求发送 benign `Origin: https://ward-probe.invalid` 以检测 CORS reflection；redirect 手动跟随最多 5 跳且只在 scope 内，HTTPS→HTTP 降级重定向绝不跟随、不发送明文请求（记录在 root `blockedDowngrade` 与 limitation），Location 含 userinfo 凭据的重定向绝不跟随、不发送且结果/limitation 中的 URL 已脱敏（所有输出 URL/Location 移除 userinfo）；exposure probes 以根请求重定向后的最终 URL origin 为 base（仅当最终 URL 是仍在 scope 内的 http(s)，否则回退原 target origin 并写 limitation）；cookie 值/Authorization 不记录，cookie 只记录有界属性元数据（Secure/HttpOnly/SameSite 及 Domain ≤253 字符、Path ≤200 字符、Expires ISO-8601 或 null、Max-Age 安全整数或 null；Domain/Path 使用 `extendedAssignments` 脱敏，`Path=/token=...` 等敏感赋值不会原样输出）；选中 headers 额外包含 CSP-Report-Only、COOP、COEP、CORP（值 ≤512 字符）；`.env`/`.git` 正文不记录；仅 `directoryListing: true` 时 root evidence snippet 追加最多 200 字符归一化正文摘录；TLS 证书 subject/issuer ≤512 字符、每个 SAN 条目 ≤255 字符、最多 64 条，signatureAlgorithm ≤200 字符、namedCurve ≤100 字符，selfSigned 为 subject==issuer，chainLength 有界遍历最多 6 层（循环保护，超过时写 limitation，不输出证书/私钥正文）。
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
   - `rules`：省略或 `"default"` → 评估全部内置规则包，只有 `website` 规则匹配这些事实；`"none"` → 只返回 observations；pack id（`"website"`）、单 rule id（如 `"web.headers.missing-hsts"`）或 pack/rule id 数组 → 只评估所选规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量并指向 `details.availablePacks`/`details.availableRules`（完整 ids 在 `details`）。规则选择示例：`--args '{"scope":["example.com"],"rules":"none"}'`、`--args '{"scope":["example.com"],"rules":["web.headers.missing-hsts"]}'`。
   - **Observations（始终先出现）**：根响应 `website_audit:obs:http-root`（`kind: "http.response"`，`data` 含 `url`/`finalUrl`/`status`/`isHttps`/`headerNames`/`headers`/`cors`/`redirectChain`/`blockedDowngrade`/`directoryListing`/`bodyBytesRead`/`bodyTruncated`；`headers` 选中键含 HSTS、CSP、CSP-Report-Only、nosniff、X-Frame-Options、Referrer-Policy、Permissions-Policy、COOP/COEP/CORP、CORS、Server、X-Powered-By、Content-Type；`blockedDowngrade` 为 `{ url, status, location, targetUrl }` 或 `null`）；每个 cookie 一条 `website_audit:obs:cookie-<n>`（`kind: "http.cookie"`，`data` 含 `url`/`name`/`secure`/`httpOnly`/`sameSite`/`domain`/`path`/`expires`/`maxAge`）；每个 probe 一条 `website_audit:obs:probe-<i>`（`kind: "http.probe"`，`data` 含 `url`/`path`/`status`/`contentType`/`indicators { gitHead, envFile, backupFile, serverStatus }`；`.env`/`.git` 正文不记录，cookie 值 redacted）。
   - **Rule conclusions（默认，排在 observations 之后）**：id 为 `website_audit:rule:<ruleId>`（同一规则多次匹配追加 `:2`、`:3`...），`findingType: "conclusion"`，带 `rule: { id, pack: "website", version: "1.1.0" }`、`severity`、`cwe`、`confidence`、`verification`、`references`（同 result 的 backing observation id）、从 observation 复制的 `evidence`、`remediation: { summary, steps, links }` 与 `limitations`。`data` 为紧凑的 per-rule 投影（复制 match 相关字段 + 固定指标，如 `header`/`attribute`/`indicator`/`directives`；白名单见 `references/evidence-contract.md` §3.2）。
   - `data` 汇总：`requestedUrl`/`finalUrl`/`method`/`requestsMade`/`maxRequests`/`rateLimitPerSecond`/`timeoutMs`/`scope`/`probesPlanned`/`probesAttempted`/`probesSkipped`/`truncated`/`rulePacks`/`rulesEvaluated`/`rulesMatched`；`summary` 统计 observations/conclusions；run `limitations` 说明被阻止的 redirect（含 HTTPS→HTTP 降级）、probe origin 回退或 request cap。
5. **运行 TLS baseline**（`website_tls_audit`；仅 `https://`）：
   ```sh
   node dist/cli/main.js run website_tls_audit --target https://example.com/ --args '{"scope":["example.com"],"rules":"none"}' --json
   node dist/cli/main.js run website_tls_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
   ```
   MCP：`{ "name": "website_tls_audit", "arguments": { "target": "https://example.com/", "kind": "website", "scope": ["example.com"] } }`。
   - `args`：`scope` 必填（同上）；`rules` 可选（同选择语义）；`timeoutMs` 100..30000 默认 10000；`rateLimitPerSecond` 1..10 默认 2。目标必须是 `https://`（`http://` → `TARGET_REJECTED`，hint 提示改用 `website_audit`）；host 必须在 scope 内后才连接；port 为 URL port 或 443。
   - **Observations**：主握手 `website_tls_audit:obs:handshake`（`kind: "tls.handshake"`，evidence kind `tls`，`source` 为 `host:port`，`data` 含 `host`/`port`/`protocol`/`cipher`/`authorized`/`authorizationError`/`hostnameValid`/`hostnameError`/`certificate { subject, issuer, san, validFrom, validTo, fingerprintSha256, signatureAlgorithm, publicKeyType, publicKeyBits, namedCurve, selfSigned, chainLength }`）；两个 legacy probe `website_tls_audit:obs:legacy-tlsv1` 与 `website_tls_audit:obs:legacy-tlsv1_1`（`kind: "tls.protocol-probe"`，`data` 含 `host`/`port`/`protocol`/`supported`/`error`）。**legacy probe 的失败可能取决于本地 Node/OpenSSL 策略，不证明服务器拒绝该协议**——引用时保留 `error` 并在报告中说明。证书元数据由本地 `X509Certificate` 解析叶证书并沿 `issuerCertificate` 有界遍历（最多 6 层、循环保护）；`selfSigned` 表示 subject==issuer，`chainLength` 为 presented 链中检查的唯一证书数；解析失败时元数据字段为 null/false 并写 run limitation；绝不输出证书/私钥正文。
   - **Rule conclusions**：id 为 `website_tls_audit:rule:<ruleId>`；`data` 为该规则的紧凑投影（复制 match 相关字段 + 固定指标，如 `evaluatedAt`；字段白名单见 `references/evidence-contract.md`）。`output.data` 汇总 `host`/`port`/`protocol`/`cipher`/`authorized`/`hostnameValid`/`legacyProbes`/`requestsMade`/`rateLimitPerSecond`/`timeoutMs`/`scope`/`rulePacks`/`rulesEvaluated`/`rulesMatched`。
   - 可用规则（pack `website` v1.1.0，共 43 条；旧 25 条的缺失类语义保持不变，值级问题由新增规则报告）：HTTP 响应 `web.headers.missing-hsts`（CWE-319, medium，仅头缺失）、`web.headers.hsts-weak`（CWE-319, medium；HTTPS 且 `max-age` 缺失/无效、`max-age=0`、`max-age < 15552000`（180 天）或缺少 `includeSubDomains`）、`web.headers.missing-csp`（CWE-693, medium）、`web.headers.csp-unsafe-sources`（CWE-693, medium；script/default/object 源中的裸 `*` 或 script/default 中的 `http:`/`data:`）、`web.headers.csp-missing-baseline`（CWE-693, low；CSP 缺少 `default-src`/`object-src`/`base-uri`/`frame-ancestors`）、`web.headers.csp-report-only`（CWE-693, low；存在 CSP-Report-Only 且 data 标明是否同时有 enforcing CSP，Report-Only 不当作 enforcing）、`web.headers.missing-nosniff`（CWE-693, low）、`web.headers.missing-frame-protection`（CWE-1021, medium；XFO 仅接受 DENY/SAMEORIGIN，`frame-ancestors` 必须是真实 CSP directive 而非任意子串）、`web.headers.missing-referrer-policy`（CWE-200, low）、`web.headers.referrer-policy-weak`（CWE-200, low；`unsafe-url`/`no-referrer-when-downgrade`）、`web.headers.missing-permissions-policy`（CWE-693, low, confidence 0.5）、`web.headers.permissions-policy-wildcard`（CWE-693, low；allowlist 含 `*`）、`web.headers.cross-origin-policy-weak`（CWE-346, low；显式 COOP/COEP `unsafe-none` 或 CORP `cross-origin`，不要求普通站点全配）、`web.headers.csp-unsafe-directives`（CWE-693, medium；结构化 directive token 中的 `'unsafe-inline'`/`'unsafe-eval'`）、`web.headers.version-disclosure`（CWE-200, low）、`web.cors.wildcard-origin`（CWE-942, medium）、`web.cors.allow-origin-null`（CWE-942, medium）、`web.cors.wildcard-with-credentials`（CWE-942, medium, confidence 0.6；浏览器通常拒绝该组合）、`web.cors.reflected-origin-with-credentials`（CWE-942/CWE-346, high）、`web.transport.https-redirect-missing`（CWE-319, medium）、`web.transport.https-downgrade`（CWE-319, high；基于根响应 `blockedDowngrade` 记录）、`web.exposure.directory-listing`（CWE-548, medium）；其中 missing-csp/missing-nosniff/missing-frame-protection/missing-referrer-policy/missing-permissions-policy/csp-missing-baseline/csp-report-only/referrer-policy-weak/cross-origin-policy-weak 仅对 HTML-like 响应（Content-Type 缺失或 `text/html`/`application/xhtml+xml`）评估。Cookies `web.cookie.missing-secure`（CWE-614, medium）、`web.cookie.missing-httponly`（CWE-1004, medium）、`web.cookie.samesite-missing`（CWE-1275, low；缺失或无效的 SameSite 均报告）、`web.cookie.host-prefix-invalid`（CWE-614, medium；`__Host-` 需 Secure + Path=/ + 无 Domain）、`web.cookie.secure-prefix-invalid`（CWE-614, medium；`__Secure-` 需 Secure，与 missing-secure 可同时出现）、`web.cookie.samesite-none-without-secure`（CWE-1275, medium；SameSite=None 需 Secure，与 missing-secure 可同时出现）；暴露 probe `web.exposure.git-head`（CWE-538, high）、`web.exposure.env-file`（CWE-538, high）、`web.exposure.backup-file`（CWE-530, medium）、`web.exposure.server-status`（CWE-489, medium）；TLS `tls.certificate.untrusted`（CWE-295, high）、`tls.certificate.self-signed`（CWE-295, medium；仅当 `authorized !== false` 时报告以避免与 untrusted 重复）、`tls.certificate.expired`（CWE-295, high）、`tls.certificate.expiring-soon`（CWE-295, medium；`0 < validTo - timestamp <= 30 天`，使用注入的结果 timestamp，不含已过期）、`tls.certificate.not-yet-valid`（CWE-295, medium）、`tls.certificate.weak-signature-algorithm`（CWE-327/CWE-295, high；签名算法含 MD5/SHA-1）、`tls.certificate.weak-public-key`（CWE-326/CWE-327, high；RSA/rsa-pss < 2048 位或 EC < 256 位）、`tls.certificate.hostname-mismatch`（CWE-297, high）、`tls.cipher.weak`（CWE-327, high）、`tls.protocol.weak-negotiated`（CWE-327, high）、`tls.protocol.legacy-supported`（CWE-327, high）。注意：HTTPS 起始但返回 HTTPS→HTTP 降级重定向时，降级被阻止（最终 URL 仍为 HTTPS，记录在 `blockedDowngrade` 与 limitation），`web.transport.https-redirect-missing` 不会产生结论而 `web.transport.https-downgrade` 报告该 blocked hop；该规则仅在最终 URL 仍为明文 HTTP（例如 HTTP 起始且未升级到 HTTPS）时触发。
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

- `http` evidence：`source` 为 URL（root/cookie 为最终 URL，probe 为 probe URL；所有输出 URL/Location 已移除 userinfo，含凭据的重定向不会被跟随）；`snippet` 为有界摘录（root 为 status + 选中 headers，仅 `directoryListing: true` 时追加 `body: ` 与最多 200 字符归一化正文摘录；cookie 为 `set-cookie: <name>=<redacted>; ...` 属性摘要，probe 为状态/Content-Type 摘要）；`note`；`extra` 结构化且随基础 observation 变化：root 为 `{ method, status, finalUrl, redirectChain, blockedDowngrade, cors }`，cookie 为 `{ url, cookie: { name, secure, httpOnly, sameSite, domain, path, expires, maxAge } }`，probe 为 `{ path, status, contentType, indicators }`；**cookie 值、`.env`/`.git` 正文绝不记录**；`offset`/`length`/`location` 不适用（headers 明细在 observation `data.headers` 中）。
- `tls` evidence：`source` 为 `host:port`，bounded `snippet`，`note`，`extra` 含 protocol/cipher/certificate 等结构化字段；`offset`/`length`/`location` 不适用。
- Conclusions（rule 与 agent）必须 `references` 对应 observation finding id；rule conclusions 指向**同一 result** 的 observation ids 并复制其 evidence。
- 确定性 ids：`website_audit:obs:http-root`、`website_audit:obs:cookie-<n>`、`website_audit:obs:probe-<i>`、`website_audit:rule:<ruleId>`（重复匹配 `:2`、`:3`...）；`website_tls_audit:obs:handshake`、`website_tls_audit:obs:legacy-tlsv1`、`website_tls_audit:obs:legacy-tlsv1_1`、`website_tls_audit:rule:<ruleId>`。Rule conclusions 始终带 `rule`、`cwe`、`severity`、`confidence`、`verification`、`references`、`remediation`；deterministic 规则使用 `verification.status: "verified"` + method，heuristic（如有）为 `unverified`。
- `meta.target.path` 是 URL，`kind` 为 `website`，`adapter` 为 `website`（无 `sizeBytes`/`sha256`）；每个 finding 的 `meta` 与 result `meta`（target/tool/adapter/timestamp）一致。
- 合法 rule-conclusion 完整 JSON 示例见 `skills/ward/references/evidence-contract.md` §7(b)。

**Limitations to state**

- Website 审计是**配置/暴露面基线检查**（时点快照），不是渗透测试，也不构成漏洞利用证明；不测试实际可利用性。
- 只做 GET/TLS 只读探测与固定 curated 路径（5 条），**没有** fuzzing/wordlist/auth crawl/CVE matching/port scanning/subdomain enumeration；登录后/动态 cookie-session 行为不在范围内。
- 响应与 snippet 捕获有上限（正文 16 KiB；`bodyTruncated`/`bodyBytesRead`；目录列表根 body 摘录 ≤200 字符；cookie 元数据 domain ≤253/path ≤200 字符，值始终 redacted；TLS 证书 subject/issuer ≤512 字符、SAN 条目 ≤255 字符且最多 64 条、signatureAlgorithm ≤200 字符、namedCurve ≤100 字符、证书链最多检查 6 张证书且超过时写 limitation；元数据解析失败写 limitation 且字段为 null/false，不输出证书/私钥正文）；scope 只支持 hostname/`*.domain` 通配，不支持 IPv6 字面量；被阻止的含凭据 redirect 与 HTTPS→HTTP 降级 redirect 不会发送；CDN/反向代理可能添加、移除或改写 headers；未探测路径/被跳过 probe（`probesSkipped`）不代表不存在问题。
- TLS legacy probe（TLSv1/TLSv1.1）受本地 Node/OpenSSL 策略影响，`supported: false` 或 error 不证明服务器拒绝；`website_audit` 的 TLS 证书校验保持开启（校验失败返回 `TOOL_EXECUTION_FAILED`，hint 建议改用 `website_tls_audit`），`website_tls_audit` 仅为读取证书/信任状态关闭链路校验并记录 `authorized`/`authorizationError`/`hostnameValid`。
- 限速/请求上限（`rateLimitPerSecond`、`maxRequests`）可能截断探测；重定向只在 scope 内跟随（最多 5 跳），scope 外重定向与 HTTPS→HTTP 降级重定向被阻止并写入 run `limitations`；probes 使用最终 in-scope URL origin（不可用时回退原 target origin 并写 limitation）。
- Rule conclusions 是静态 deterministic claims（带 `confidence` 与 `verification`）；heuristic 规则（如有）为 `unverified`；它们不等于可利用性/impact confirmation。
- 结论受采集时点影响；修复建议由规则/agent 给出，Ward 不修改目标，修复后需重新运行工具验证。

---

## F. Web frontend 审计（`frontend_audit` + `frontend_secret_scan`，Phase 3 Option B 已实现）

**Goal**

对**已获授权**的本地 Web 前端目标（源码树、构建产物目录，或单个 JS/CSS bundle）做只读、离线的静态安全基线审计：采集硬编码 secret、source map 暴露/内嵌源码、提交的 `.env`、debug 配置、依赖版本范围、unsafe DOM/代码 patterns、外部资源 SRI、HTML CSP meta 等 observation 与 normalized facts，并产出 rule-backed conclusions（带 `severity`、`cwe`、`confidence`、`verification`、`remediation`）。**不执行 JavaScript、不发起网络请求、不修改目标。**

**Prerequisites**

- **授权与范围**：目标是你拥有或获授权的本地目录/文件。记录目标路径、授权依据、是否包含构建产物、scope 外内容与停止条件。仅做**本地只读文件**分析：不运行目标代码/构建命令、不安装依赖、不访问发现到的 URL/endpoint、不启动浏览器或应用；发现 secret 只报告掩码值，不在报告/对话中回显原始值。
- **目标类型与 `--kind`**：`frontend` adapter 的 `detect()` 恒为 `0`，调用时必须显式指定：
  - `--kind web-frontend`：目录 target（`source: "directory"`），web 前端项目源码树或构建输出。目录 walk 跳过 `.git`、`.hg`、`.svn`、`node_modules`、`.cache`、`.turbo`、`.parcel-cache`、`__pycache__`、`.venv`；隐藏文件/目录（以 `.` 开头）**不会**被自动跳过（除上述 skipDirs），所以 `.env`/`.env.*` 会被发现。二进制文件、非文本扩展名与符号链接被跳过（symlink 绝不跟随）；跳过/截断会计数并写入 run `limitations`，`data.truncated` 标明是否截断。
  - `--kind javascript-bundle`：单个 JS/CSS bundle 文件（`source: "file"`）；evidence `source` 使用文件 basename；文件按 cap 读取，二进制文件（前 8192 字节含 NUL）会被 `TARGET_REJECTED` 拒绝，绝不按文本乱解析。
  - `meta.target`：目录 target 为绝对路径且**无 `sizeBytes`/`sha256`**；`javascript-bundle` 为 file target，带 `sizeBytes`/`sha256`。
- Ward 已 build（`npm run build`），无需外部工具，无额外 npm 依赖；本地工具始终离线。

**Steps**

1. **发现并读取工具描述**（`description`/`returns`/`inputSchema`/`limitations`）：
   ```sh
   node dist/cli/main.js targets
   node dist/cli/main.js tools frontend
   node dist/cli/main.js tools web-frontend --json
   node dist/cli/main.js tools javascript-bundle --json
   ```
2. **区分源码树与构建产物**：确认目标是源码目录、构建输出目录（如 `dist/`）还是单个 bundle；构建产物中的 `.map`、`.env` 残留、minified patterns 与源码树的 debug 配置可能有不同含义（见 false-positive 部分）。只扫描授权范围内的路径。
3. **选择工具**：
   - `frontend_audit`：完整审计（secrets + source maps + env + debug config + dependencies + unsafe patterns + SRI/CSP meta），输出各类 observations 与 rule conclusions。
   - `frontend_secret_scan`：仅硬编码 secret 扫描（同样扫描 `.map` 的 `sourcesContent` 虚拟源文件；不产出 source map/env/pattern 等 observations），适合快速凭据排查或 CI 门禁。
   - 只想看原始事实时传 `"rules":"none"`；只想运行前端规则时传 `"rules":"frontend"` 或具体 rule id。
4. **理解参数与默认值**（两个工具相同；`target`/`kind` 是 CLI/MCP wrapper 参数）：
   - `rules`（可选，string 或 1..50 项 string 数组）：省略或 `"default"` 评估全部内置 packs（`website` 43 + `frontend` 17 + `electron` 25 + `server-config` 53 + `generic-secrets` 4 + `go-binary` 5 = 147 条；本工具只提供 `frontend.*` facts，其他 pack 规则不匹配）；`"none"` 只返回 observations；pack id（`"frontend"`）、rule id（如 `"frontend.sourcemap.exposed"`）或数组选择特定规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量并指向 `details.availablePacks`/`details.availableRules`（完整 ids 在 `details`）。
   - `maxFiles`：整数 1..5000，默认 **1000**；`maxFileSizeBytes`：整数 1024..16777216，默认 **2097152**（2 MiB）；`maxTotalBytes`：整数 1024..67108864，默认 **16777216**（16 MiB）。超 cap 停止扫描并置 `data.truncated: true`，同时写 run `limitations`；超过 `maxFileSizeBytes` 的文件跳过不部分读取并计入 `filesSkipped`。
5. **运行审计**（占位路径替换为已授权目标）：
   ```sh
   node dist/cli/main.js run frontend_audit --target ./my-web-app --kind web-frontend --json
   node dist/cli/main.js run frontend_audit --target ./my-web-app --kind web-frontend --args '{"rules":"none"}' --json
   node dist/cli/main.js run frontend_audit --target ./my-web-app --kind web-frontend --args '{"rules":["frontend.sourcemap.exposed","frontend.csp.missing-meta"]}' --json
   node dist/cli/main.js run frontend_audit --target ./dist/app.js --kind javascript-bundle --args '{"rules":"frontend"}' --json
   node dist/cli/main.js run frontend_secret_scan --target ./my-web-app --kind web-frontend --json
   ```
   MCP `tools/call` 示例：
   ```json
   {
     "name": "frontend_audit",
     "arguments": {
       "target": "/abs/path/my-web-app",
       "kind": "web-frontend",
       "rules": "frontend",
       "maxFiles": 1000
     }
   }
   ```
6. **读取输出**：
   - **`frontend_audit` observations（先于 rule conclusions）**：确定性 ids 为 `frontend_audit:obs:secret-<n>`、`frontend_audit:obs:sourcemap-<n>`、`frontend_audit:obs:env-<n>`、`frontend_audit:obs:debug-<n>`、`frontend_audit:obs:dependencies`、`frontend_audit:obs:pattern-<n>`、`frontend_audit:obs:sri-<n>`、`frontend_audit:obs:csp-<n>`。每个 fact 的 `observationId` 指向其 observation；多个 dependency facts 共享 `frontend_audit:obs:dependencies`。secret findings 保持 observations（`kind` 与 fact `frontend.secret`，含 `maskedValue` 但**绝无原始 secret**）；rule conclusions 引用这些 observation ids 并复制其掩码后的 evidence。
   - **`frontend_secret_scan`**：observation id `frontend_secret_scan:obs:secret-<n>`；干净 source map（`sourcesContent` 无 secret）不产生 secret finding。
   - **`data`**：`frontend_audit` = `{ targetKind, filesScanned, filesSkipped, bytesRead, truncated, observations: { secrets, sourceMaps, envFiles, debugConfigs, dependencies, patterns, sri, csp }, rulePacks, rulesEvaluated, rulesMatched }`（`dependencies` 为 dependency fact/条目数）；`frontend_secret_scan` = `{ targetKind, filesScanned, filesSkipped, bytesRead, truncated, secretsFound, rulePacks, rulesEvaluated, rulesMatched }`。`rulePacks` 为 `[{ id, version }]`。`summary` 是确定性的扫描文件/各类 observation/结论计数。
   - **Rule conclusions（默认，排在 observations 之后）**：id 为 `frontend_audit:rule:<ruleId>`（重复匹配追加 `:2`、`:3`...；`frontend_secret_scan:rule:<ruleId>`），带 `rule: { id, pack: "frontend", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`、`references`（同 result 的 backing observation id）、复制自 observation 的掩码 `evidence`、`remediation { summary, steps, links }` 与 `limitations`；`data` 与匹配 fact payload 深度相等（`frontend.dependency` 镜像合并 observation 中的单条依赖 payload）。
7. **解读前端规则（pack `frontend` v1.0.0，17 条）**：

   | Rule id                                 | Kind                                    | Severity | CWE      | Confidence | Verification | 检查内容 / 含义                                                                                                           |
   | --------------------------------------- | --------------------------------------- | -------- | -------- | ---------- | ------------ | ------------------------------------------------------------------------------------------------------------------------- |
   | `frontend.secret.private-key`           | `frontend.secret.private-key`           | high     | CWE-321  | 0.75       | unverified   | 检测到私钥块（header 掩码，body 不输出）                                                                                  |
   | `frontend.secret.cloud-key`             | `frontend.secret.cloud-key`             | high     | CWE-798  | 0.7        | unverified   | AWS access key / Google API key / Stripe live key 等云密钥模式                                                            |
   | `frontend.secret.token`                 | `frontend.secret.token`                 | high     | CWE-798  | 0.7        | unverified   | GitHub/Slack token 或 JWT 模式                                                                                            |
   | `frontend.secret.generic-assignment`    | `frontend.secret.generic-assignment`    | medium   | CWE-798  | 0.55       | unverified   | 引号赋值形式的 secret key（值长度 >= 12，跳过明显占位符）                                                                 |
   | `frontend.sourcemap.exposed`            | `frontend.sourcemap.exposed`            | medium   | CWE-540  | 0.9        | verified     | JS/CSS 有 `sourceMappingURL` 且对应 `.map` 存在（或树中存在裸 `.map`）                                                    |
   | `frontend.sourcemap.sources-content`    | `frontend.sourcemap.sources-content`    | high     | CWE-540  | 0.95       | verified     | 上述 map 可解析且含非空 `sourcesContent`（原始源码泄漏）                                                                  |
   | `frontend.env.committed`                | `frontend.env-file`                     | medium   | CWE-538  | 0.85       | verified     | 发现 `.env`/`.env.*` 文件（跳过 `.env.example`/`.sample`/`.template`/`.dist`；只记录 key 名称）                           |
   | `frontend.debug.config`                 | `frontend.debug-config`                 | low      | CWE-489  | 0.65       | unverified   | debug/development 配置指标（`node-env-development`、`debug-true`、`dev-flag-true`、`mode-development`）                   |
   | `frontend.dependency.unpinned`          | `frontend.dependency`                   | low      | CWE-1395 | 0.9        | verified     | `package.json` 依赖版本范围为 `*`、`latest`、`x`、`>=0`、`>=0.0.0` 或远程地址（`http://`、`https://`、`git+`、`github:`） |
   | `frontend.pattern.postmessage-wildcard` | `frontend.pattern.postmessage-wildcard` | medium   | CWE-346  | 0.7        | unverified   | `postMessage` 使用通配 `*` 目标源                                                                                         |
   | `frontend.pattern.eval`                 | `frontend.pattern.eval`                 | medium   | CWE-95   | 0.6        | unverified   | `eval(...)` 调用                                                                                                          |
   | `frontend.pattern.innerhtml`            | `frontend.pattern.innerhtml`            | medium   | CWE-79   | 0.55       | unverified   | `innerHTML` 赋值                                                                                                          |
   | `frontend.pattern.target-blank`         | `frontend.pattern.target-blank`         | low      | CWE-1022 | 0.85       | verified     | `<a target="_blank">` 且 `rel` 不含 `noopener`/`noreferrer`                                                               |
   | `frontend.pattern.token-storage`        | `frontend.pattern.token-storage`        | low      | CWE-922  | 0.55       | unverified   | token 写入浏览器存储（localStorage/sessionStorage 等）                                                                    |
   | `frontend.sri.missing`                  | `frontend.sri`                          | medium   | CWE-353  | 0.85       | verified     | 外部 `<script src>` / `<link rel="stylesheet" href>`（仅 `http(s)://` 或 `//`）缺少 `integrity`                           |
   | `frontend.csp.missing-meta`             | `frontend.csp-meta`                     | low      | CWE-693  | 0.8        | verified     | HTML/JSX 中没有 CSP meta（`hasMetaCsp === false`）                                                                        |
   | `frontend.csp.weak-meta`                | `frontend.csp-meta`                     | medium   | CWE-693  | 0.8        | verified     | 有 CSP meta 但含 `unsafe-inline` 或裸 `*` 源                                                                              |
   - **Verified vs unverified**：`verified` 是确定性直接检查（map 是否存在/含 `sourcesContent`、env 文件存在、依赖版本字符串、HTML 标签属性、CSP meta 内容）；`unverified` 是静态模式/启发式检查（secret 模式、debug 指标、unsafe patterns 等），存在不等于可利用或真实凭据。Secret 规则全部为 `unverified`（`confidence` 0.55–0.75）：只能说明匹配到该模式，不能证明 secret 有效、属于生产环境或被使用。
   - **Source-map 规则**：`frontend.sourcemap.exposed` 与 `frontend.sourcemap.sources-content` 均来自 `frontend.source-map` fact（`file`、`mappingUrl`、`mapFile`、`mapIsPresent`、`mapHasSourcesContent`、`mapSourcesCount`、`mapParseError`）；map 无效 JSON 时 `mapParseError` 记入 observation/limitation，不崩溃。内嵌源码中的 secret 会以 `<map 相对路径> → <sources[i]>` 作为 `source` 报告，且值已掩码。
   - **Secrets/env**：`.env` fact 只包含排序去重的 key 名称（最多 50 个）与 `keyCount`，绝不包含值。有 `frontend.secret` facts 时，`frontend_secret_scan` 与 `frontend_audit` 的 secret observations/结论只显示 `maskedValue`（长度 >= 10：前 4 字符 + `…` + 后 2 字符；否则 `<redacted>`；私钥块为 `-----BEGIN ... PRIVATE KEY----- <redacted>`）。不要尝试从掩码还原或向用户索取原始值。

8. **交叉验证与 false-positive / refutation**：逐条复查 observation 的 `source` + `location { line, column }`、`json` 的 `extra.keyPath` 与掩码 `snippet`，确认 rule conclusion 的 `references` 对应同 result 的 observation。只读复查（读文件/manual inspection），**不要**执行 JS、启动 dev server、访问发现到的 URL、安装依赖或修改目标。常见需要反驳/降级的场景：
   - **占位符/示例 key**：内置 detector 会跳过 `changeme`、`your_`、`example`、`placeholder`、`<...>`、`redacted`、`undefined`、`null`、`process.env`、`xxx`、`****` 等明显占位符，但自定义示例值（如文档/测试 fixture 中的假 key）仍可能触发；核对是否为测试/示例/已吊销/非生产值，必要时写 refuted 说明。
   - **Dev-only 文件**：`.env.development`、本地 debug 配置、开发专用 bundle 可能不在生产产物中；确认该文件是否随目标部署/分发，报告中说明上下文并调整 severity/confidence。
   - **服务端 CSP headers**：工具只检查 HTML/JSX 静态文件中的 `<meta http-equiv="Content-Security-Policy">`；缺少 meta **不证明**站点没有 CSP（可能由服务器 HTTP header 提供）。不要把 `frontend.csp.missing-meta` 直接升级为"无 CSP 防护"；标注还需检查部署层 headers。
   - **有意发布的 source map**：某些公开库/开源站点有意随产物发布 source map；仍会暴露源码（若含 `sourcesContent` 风险更高），但需结合项目政策判断是否 refute 或降级。
   - **SRI 不适用**：SRI 只对跨源/外部 `http(s)://` 或 `//` 的 `<script>`/`<link rel=stylesheet>` 有意义；同源相对路径、动态注入脚本或带 CORS 限制的资源可能无法加 `integrity`，应说明原因而非机械修复。
   - **第三方/vendor 代码**：`node_modules` 被跳过，但仓库内 vendored/minified 第三方 bundle 仍会被扫描；其中的 `eval`/`innerHTML`/`postMessage('*')`/token storage 可能不是你的代码。核对文件来源，报告中区分第一方代码与 vendored 代码，必要时 refute 或降级。
   - **Patterns 语境**：`innerHTML` 可能来自常量/已净化内容；`eval` 可能仅用于 dev tooling；`postMessage('*')` 可能不携带敏感数据或已校验 `event.origin`；`token-storage` 可能是非敏感 UI 状态或短的公开 token。核对上下文再定结论。
   - **未固定依赖**：`workspace:*`、内部 registry 或有意跟随主分支的远程依赖可能被标为 unpinned/remote；确认项目依赖策略，必要时 refute/降级。
   - **截断/跳过**：`data.truncated`、`filesSkipped` 与 run limitations（maxFiles/maxFileSizeBytes/maxTotalBytes、跳过 symlink/binary/非文本）意味着未覆盖全部文件；不要断言未扫描部分安全。
   - 处理原则：**不要编辑、删除或静默丢弃原始工具 result/finding**。保留原 finding 引用（id + rule id + 被引用 observation id），在报告中写带 `verification: { status: "refuted", method/notes }` 的说明或独立 agent conclusion（`findingType: "conclusion"`、`confidence`、`references`、`evidence`、`limitations`；**省略 `rule`**；`severity`/`remediation` 可选）。
9. **Remediation 报告模板**：按以下结构输出：
   1. **Summary** — 一句话结论 + 关键 findings（突出 high 且 verified 的 source map `sourcesContent`、私钥/云密钥/token 模式等；secret 只写掩码值）。
   2. **Scope & authorization** — 目标本地路径、授权依据、target kind（`web-frontend`/`javascript-bundle`）、范围边界与未覆盖内容（跳过目录/截断）。
   3. **Target metadata** — `meta.target`（path/kind/adapter；目录无 `sizeBytes`/`sha256`，单文件有）、tool、timestamp、wardVersion；`data` 中 `filesScanned`/`filesSkipped`/`bytesRead`/`truncated`/`observations` 计数/`rulePacks`/`rulesEvaluated`/`rulesMatched`。
   4. **Observations** — 按类别（secrets/source maps/env/debug/dependencies/patterns/SRI/CSP）列 observation id、关键事实（相对路径 + line/column、掩码值、key 名称列表）与 evidence 引用。
   5. **Rule-backed conclusions** — 每条列 id、rule `{ id, pack, version }`、CWE、severity、confidence、verification、references、evidence 与 remediation。
   6. **Agent conclusions & verification** — 独立判断或 refutation（`confidence`、`references`、`evidence`、`limitations`；省略 `rule`）。
   7. **Remediation** — 按 severity 与 confidence（及 verification 状态）排序：先处理 high 且 verified 的问题（`sourcesContent` 源码泄漏、私钥/云密钥/token 等），再处理 medium/low（未固定依赖、debug 配置、unsafe patterns、SRI、CSP meta）。具体建议：从源码/产物移除并**轮换**泄露的凭据（改为服务端/环境注入）；不要把含 `sourcesContent` 的 source map 随生产发布（或限制访问/关闭 `devtool`）；将 `.env` 移出仓库并加入 `.gitignore`、轮换其中凭据；关闭生产 debug flags；固定依赖版本；用 `textContent`/安全模板替代 `innerHTML`、避免 `eval`、给 `target="_blank"` 加 `rel="noopener noreferrer"`、避免把敏感 token 存入 `localStorage`；为外部脚本/样式加 `integrity`（配合 CORS）；部署严格 CSP（meta 或 header，避免 `unsafe-inline` 与裸 `*`）。说明 **Ward 只给建议、不修改目标**。
   8. **Limitations** — result/finding limitations + 未测试内容（见下）。
   9. **Next steps** — 建议的后续只读验证（人工复核、CI 重新运行、轮换凭据后复扫）；不提供 exploitation 步骤。

**Evidence expectations**

- 复用既有 evidence kinds（**无新增 kind**）：文本匹配用 `location`（`source` 为相对 target root 的正斜杠路径，单文件 target 为 basename；`location { line, column }` 为 1-based；`snippet` 最终长度 ≤200 字符（在脱敏/掩码之后截断，已对 secret 掩码）；`note` 说明检查项）；`package.json` 依赖用 `json`（`source: "package.json"`、`extra.keyPath`）；app 级事实用 `file`；source-map 内嵌源码用 `source: "<map 相对路径> → <sources[i]>"`（有界、绝不 dump map 正文）。所有 label（标题、`data.file`、evidence `source`/note、limitations、summary、source-map label）均做 secret 掩码；`package.json` 依赖 range/notes/extra、URL 等字段中的 userinfo 与敏感 query 参数值已脱敏。
- `env` observation 的 `data` 含 `{ file, keyNames, keyCount }`，绝不包含值；secret observation/fact 只含 `maskedValue` 与 label/category/keyName/file/line/column；任何 result 字段（evidence `data`/`snippet`/`note`/`extra`、finding `data`/`summary`/`limitations`、`result.data`、run limitations）都不得出现原始 secret；本地 adapter 的 `WardError` message/hint/details 也经过 secret label 脱敏。
- 确定性 ids 与 rule conclusions 引用规则同 §E 所述：observations 均有 `<tool>:obs:<group>-<n>`（`dependencies` 无 `-<n>`），rule conclusions 为 `<tool>:rule:<ruleId>`（重复匹配 `:2`、`:3`...），`references` 指向同 result 的 observation ids，`evidence` 复制自对应 observation；确认的 rule conclusion 必须带 `rule`/`cwe`/`severity`/`confidence`/`verification`/`references`/`remediation`。
- `meta.target.kind` 为 `web-frontend` 或 `javascript-bundle`，`adapter` 为 `frontend`；目录 target 无 `sizeBytes`/`sha256`，单文件 target 有；每个 finding 的 `meta` 与 result `meta`（target/tool/adapter/timestamp）一致。

**Limitations to state**

- 仅做静态、离线、只读的本地文件分析：**不执行 JavaScript**、不构建、不发起网络请求、不验证发现的 secret 是否有效/是否属于生产环境；`frontend_secret_scan` 只匹配 curated 模式，可能漏掉自定义格式的凭据。
- 目录 walk 只读取 text-like 扩展名与 `.env`/`.env.*`；跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/非文本文件与符号链接（symlink 不跟随）；`maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 可能截断扫描（`data.truncated`、`filesSkipped`、limitations）；未扫描部分不代表安全。
- Source map 解析仅针对 JSON 格式且有大小上限；无效/缺失 map 记录为 `mapParseError`/limitation，不还原混淆代码；源码树与构建产物可能不同步。secret findings 每次运行上限 1000 条，连续仅以空白分隔的未闭合 PEM header 会合并为一条；因合并/cap 改变输出时 `data.truncated: true` 且有明确 run limitation；`snippet` 在脱敏后保证 ≤200 字符。
- Patterns/debug/SRI/CSP meta 是静态文本/HTML 启发式（如 SRI 只检查外部 `http(s)://`/`//` 资源，CSP 只检查 HTML 中的 meta，不检查服务端 header）；minified/动态生成代码、框架运行时注入、服务端模板可能产生漏报或误报。
- Secret 检测是静态模式匹配（private key、AWS/Google/Stripe/GitHub/Slack/JWT、通用赋值），不验证/不使用 secret；只输出掩码值；`.env` 只报告 key 名称；`.map` 的 `sourcesContent` 作为虚拟源文件扫描。
- 结论基于扫描时点的本地文件快照；修复建议由规则/agent 给出，Ward 不修改目标，修复后需重新运行工具验证。

---

## G. Electron 审计（`electron_audit`，Phase 3 Option B 已实现）

**Goal**

对**已获授权**的本地 Electron 应用（未打包源码目录 `electron-app` 或打包归档 `asar-archive`）做只读、离线的静态安全基线审计：采集 `webPreferences`、CSP meta、`contextBridge`/`ipcRenderer` 暴露、导航/权限 handler、`shell.openExternal`、证书校验绕过、auto-update 配置与内嵌 secret 等 observations/normalized facts，并产出 rule-backed conclusions。**不执行目标代码、不启动应用、不发起网络请求、不把 ASAR 解包落盘。**

**Prerequisites**

- **授权与范围**：目标为你拥有或获授权的本地 Electron 源码目录或 `app.asar`；记录路径、授权依据、是否包含 unpacked 资源（`app.asar.unpacked` 不在扫描范围内）、停止条件。仅做本地只读磁盘访问；不启动 Electron 应用、不运行 `npm install`、不执行归档内代码、不联网；发现 secret 只报告掩码值。
- **目标类型与 `--kind`**：`electron` adapter 的 `detect()` 恒为 `0`，必须显式指定：
  - `--kind electron-app`：未打包 Electron 应用源码目录（`source: "directory"`），走与前端相同的目录 walk guardrails（跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/非文本、符号链接不跟随；`maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 上限；`data.truncated` + limitations）。`meta.target` 为绝对路径，无 `sizeBytes`/`sha256`。
  - `--kind asar-archive`：单个 Electron ASAR 归档（`source: "file"`）。`validateTarget` 先只解析 header 并做大小边界检查；畸形/损坏 header 或目录嵌套超过 256 层（超出/深嵌套 JSON 以迭代解析和深度上限处理，不会栈溢出）→ `TARGET_REJECTED`，`hint` 为 `Pass a valid Electron ASAR archive or use --kind electron-app for unpacked sources.`。`meta.target` 为绝对路径，带 `sizeBytes`/`sha256`。
- **ASAR 格式与边界（内存解析，纯 TS）**：前 8 字节为 `[uint32LE payloadSize=4][uint32LE headerBufLength]`；`headerBuf`（长度 `headerBufLength`）包含 Pickle `[uint32LE payloadSize][int32LE jsonByteLength][UTF-8 JSON header][4 字节对齐零填充]`；`headerSize = headerBufLength - payloadSize`，JSON 字符串长度 = `int32LE(headerSize)`，JSON 起始于 `headerSize + 4`。JSON header 形如 `{ files: { <name>: directory { files } | file { offset: "<decimal string>", size, executable?, unpacked? } | link { link } } }`，文件数据 offset 相对 `8 + headerBufLength`。**Guardrails**：`headerBufLength > 0` 且 `<= min(archiveSize - 8, 4 MiB)`；JSON 解析失败/缺少 `files`/offset 越界/不支持的 entry shape → 清晰错误（header 畸形在 `validateTarget` → `TARGET_REJECTED`；运行中发现 → `TOOL_EXECUTION_FAILED` 或跳过并记 limitation，绝不崩溃）；文件条目读取 bounds-check（`offset + size <= archiveSize` 且 `size <= maxAsarEntryBytes`，超限条目跳过、计数、`truncated: true` + limitation）；`maxAsarEntries` 限制检查的条目数；读取前先检查累计上限：`maxFiles` 限制已扫描条目数、`maxTotalBytes` 限制累计读取字节数（含重叠条目共享区间也按实际读取累计，绝不超限），命中任一 cap 时立即停止、把剩余条目计入 `asarEntriesSkipped`、置 `truncated: true` 并写入带 cap 名称/数值的 limitation；目录与 link 跳过；**跳过 `node_modules/**` 条目不进入**（计数 + limitation）；标记 `unpacked: true` 的条目跳过并计数 + limitation（`app.asar.unpacked` 内容不读取）；二进制（NUL 字节）与非文本扩展名/名称条目跳过并计数；越界/畸形单个条目跳过并记 limitation + `truncated`。**绝不写盘、不解包、不执行**。归档内条目的证据 `source` 为 `<archive basename>:<entry path>`（如 `app.asar:dist/main.js`），`location` 为条目内容内的 1-based 行/列，`snippet` 已对 secret 掩码。
- Ward 已 build（`npm run build`），无外部工具，无额外 npm 依赖；本地工具始终离线。

**Steps**

1. **发现并读取工具描述**：
   ```sh
   node dist/cli/main.js targets
   node dist/cli/main.js tools electron
   node dist/cli/main.js tools electron-app --json
   node dist/cli/main.js tools asar-archive --json
   ```
2. **区分源码目录与 ASAR**：未打包源码用 `--kind electron-app`（可看到 `preload.js`、多个 main 文件、构建脚本；若曾运行过打包工具也可能同时存在 `.map`/`package.json`）；发布产物用 `--kind asar-archive`（只扫描归档内文本条目；`node_modules/**` 被跳过）。不要解包 ASAR 到磁盘，也不要执行应用来"确认"。
3. **运行审计**：
   ```sh
   node dist/cli/main.js run electron_audit --target ./my-electron-app --kind electron-app --json
   node dist/cli/main.js run electron_audit --target ./my-electron-app --kind electron-app --args '{"rules":"none"}' --json
   node dist/cli/main.js run electron_audit --target ./my-electron-app --kind electron-app --args '{"rules":"electron","maxFiles":2000}' --json
   node dist/cli/main.js run electron_audit --target ./app.asar --kind asar-archive --json
   node dist/cli/main.js run electron_audit --target ./app.asar --kind asar-archive --args '{"maxAsarEntries":2000,"maxAsarEntryBytes":2097152,"rules":"electron"}' --json
   ```
   MCP `tools/call` 示例：
   ```json
   {
     "name": "electron_audit",
     "arguments": {
       "target": "/abs/path/app.asar",
       "kind": "asar-archive",
       "rules": "electron",
       "maxAsarEntries": 2000
     }
   }
   ```
4. **理解参数与默认值**（`target`/`kind` 为 wrapper 参数）：
   - `rules`：省略或 `"default"` 评估全部内置 packs（147 条；只提供 `electron.*` facts，其他 pack 规则不匹配）；`"none"` 只返回 observations；`"electron"`、rule id 或数组选择特定规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称/规则数量，完整 ids 在 `details.availablePacks`/`details.availableRules`。
   - `maxFiles` 整数 1..5000 默认 **1000**；`maxFileSizeBytes` 整数 1024..16777216 默认 **2097152**；`maxTotalBytes` 整数 1024..67108864 默认 **16777216**；`maxAsarEntries` 整数 1..10000 默认 **2000**；`maxAsarEntryBytes` 整数 1024..16777216 默认 **2097152**。目录 target（`electron-app`）由 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 约束目录 walk；ASAR target 由 `maxAsarEntries`（检查条目数）、`maxAsarEntryBytes`（单条目大小）、`maxFiles`（已扫描条目数）和 `maxTotalBytes`（累计读取字节）约束（`maxFileSizeBytes` 仅用于目录 target），读取前检查，超限前停止。超 cap/跳过条目/越界/超限都在 run `limitations` 说明并置 `data.truncated`（目录 walk 的跳过 symlink/二进制/非文本不会单独置 `truncated`，不可读文件/目录合并为一条 limitation，但都会在 limitations 报告）。
5. **读取输出**：
   - **Observations（先于 rule conclusions）**：确定性 ids `electron_audit:obs:web-preferences-<n>`、`electron_audit:obs:csp-<n>`、`electron_audit:obs:context-bridge-<n>`、`electron_audit:obs:navigation-<n>`、`electron_audit:obs:open-external-<n>`、`electron_audit:obs:cert-validation-<n>`、`electron_audit:obs:auto-update-<n>`、`electron_audit:obs:secret-<n>`，以及可选的 `electron_audit:obs:package`（解析到 `package.json` 时）。navigation 与 auto-update 为 app 级事实（同一 observation 可被多个 facts 引用）；可选 `package.json` observation 不是规则所必需。
   - **`data`**：`{ targetKind, filesScanned, filesSkipped, bytesRead, truncated, asarEntriesScanned, asarEntriesSkipped, observations: { webPreferences, csp, contextBridge, navigation, openExternal, certValidation, autoUpdate, secrets }, rulePacks, rulesEvaluated, rulesMatched }`；`electron-app` 时 `asarEntriesScanned` / `asarEntriesSkipped` 为 `null`；`asar-archive` 时为数字（`filesScanned` = 扫描的条目数）。ASAR 跳过/超限/越界会置 `truncated: true` 并写 limitations。`summary` 为确定性的文件/条目/observation/结论计数。
   - **Rule conclusions**：id `electron_audit:rule:<ruleId>`（重复匹配 `:2`、`:3`...），带 `rule: { id, pack: "electron", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`、`references`（同 result observation id）、复制的掩码 `evidence`、`remediation` 与 `limitations`；`data` 与匹配 fact payload 深度相等（包括完整 `webPreferences` 字段，不再投影成 `{ option, value, preload }`；navigation 不含派生 `mainFileCount`）。
   - **Facts 字段**（`src/rules/facts.ts`）：`electron.web-preferences`（`nodeIntegration`/`contextIsolation`/`sandbox`/`webSecurity`/`allowRunningInsecureContent`/`enableRemoteModule` 为 `true|false|null`，`preload` 为 literal 或 `null`）；`electron.html-csp`（`hasMetaCsp`/`content`/`hasUnsafeInline`/`hasWildcard`）；`electron.context-bridge`（`apiName`/`exposesIpcRenderer`/`genericIpcPassthrough`/`dangerousModules`）；`electron.navigation`（`mainFiles`/`hasWillNavigate`/`hasWindowOpenHandler`/`hasPermissionRequestHandler`/`loadsHttpUrl`）；`electron.open-external`（`argument`/`isLiteral`/`literalUrlScheme`）；`electron.cert-validation`（`indicator`）；`electron.auto-update`（`files`/`feedUrl`/`feedScheme`/`allowDowngrade`/`hasSignatureVerification`）；`electron.secret`（`patternId`/`category`/`label`/`file`/`line`/`column`/`maskedValue`）。
6. **解读 Electron 规则（pack `electron` v1.0.0，25 条）**：

   | Rule id                                                   | Kind                                 | Severity | CWE     | Confidence | Verification | 检查内容 / 含义                                                                             |
   | --------------------------------------------------------- | ------------------------------------ | -------- | ------- | ---------- | ------------ | ------------------------------------------------------------------------------------------- |
   | `electron.web-preferences.node-integration`               | `electron.web-preferences`           | high     | CWE-749 | 0.95       | verified     | `nodeIntegration === true`                                                                  |
   | `electron.web-preferences.context-isolation-disabled`     | `electron.web-preferences`           | high     | CWE-693 | 0.95       | verified     | `contextIsolation === false`                                                                |
   | `electron.web-preferences.sandbox-disabled`               | `electron.web-preferences`           | medium   | CWE-693 | 0.9        | verified     | `sandbox === false`                                                                         |
   | `electron.web-preferences.web-security-disabled`          | `electron.web-preferences`           | high     | CWE-942 | 0.95       | verified     | `webSecurity === false`                                                                     |
   | `electron.web-preferences.allow-running-insecure-content` | `electron.web-preferences`           | medium   | CWE-319 | 0.9        | verified     | `allowRunningInsecureContent === true`                                                      |
   | `electron.web-preferences.remote-module`                  | `electron.web-preferences`           | medium   | CWE-749 | 0.9        | verified     | `enableRemoteModule === true`                                                               |
   | `electron.csp.missing-meta`                               | `electron.csp-meta`                  | medium   | CWE-693 | 0.8        | verified     | HTML/JSX 模板中没有 CSP meta                                                                |
   | `electron.csp.weak-meta`                                  | `electron.csp-meta`                  | medium   | CWE-693 | 0.8        | verified     | 有 CSP meta 但含 `unsafe-inline` 或裸 `*`                                                   |
   | `electron.context-bridge.exposes-ipc-renderer`            | `electron.context-bridge`            | high     | CWE-749 | 0.85       | verified     | `exposeInMainWorld` 暴露对象直接包含 `ipcRenderer`                                          |
   | `electron.context-bridge.generic-ipc-passthrough`         | `electron.context-bridge`            | medium   | CWE-749 | 0.75       | unverified   | 暴露函数把任意 `channel` 传给 `ipcRenderer.send/invoke`                                     |
   | `electron.context-bridge.dangerous-modules`               | `electron.context-bridge`            | high     | CWE-749 | 0.8        | verified     | 暴露对象文本含 `shell`/`fs`/`child_process`/`require`/`exec` 等危险模块标识符               |
   | `electron.navigation.missing-will-navigate`               | `electron.navigation`                | medium   | CWE-693 | 0.65       | unverified   | 扫描到 `BrowserWindow` 主文件但未发现 `will-navigate` handler                               |
   | `electron.navigation.missing-window-open-handler`         | `electron.navigation`                | medium   | CWE-693 | 0.65       | unverified   | 未发现 `setWindowOpenHandler(`                                                              |
   | `electron.navigation.missing-permission-handler`          | `electron.navigation`                | medium   | CWE-862 | 0.6        | unverified   | 未发现 `setPermissionRequestHandler(`                                                       |
   | `electron.navigation.insecure-http-load`                  | `electron.navigation`                | medium   | CWE-319 | 0.85       | verified     | 字面 `loadURL('http://...')`（明文 HTTP）                                                   |
   | `electron.open-external.dynamic-url`                      | `electron.open-external`             | medium   | CWE-20  | 0.7        | unverified   | `shell.openExternal` 首参不是纯字符串字面量（动态/变量）                                    |
   | `electron.open-external.insecure-http`                    | `electron.open-external`             | low      | CWE-319 | 0.8        | verified     | 字面 `shell.openExternal('http://...')`                                                     |
   | `electron.cert.validation-disabled`                       | `electron.cert-validation`           | high     | CWE-295 | 0.9        | verified     | `certificate-error` allow / `setCertificateVerifyProc` 返回 0 / `rejectUnauthorized: false` |
   | `electron.auto-update.insecure-http-feed`                 | `electron.auto-update`               | high     | CWE-345 | 0.9        | verified     | 更新 feed 为 `http`                                                                         |
   | `electron.auto-update.downgrade-allowed`                  | `electron.auto-update`               | medium   | CWE-345 | 0.85       | verified     | `allowDowngrade === true`                                                                   |
   | `electron.auto-update.missing-signature-verification`     | `electron.auto-update`               | medium   | CWE-345 | 0.65       | unverified   | 引用 autoUpdater 但扫描源码未发现签名校验标记                                               |
   | `electron.secret.private-key`                             | `electron.secret.private-key`        | high     | CWE-321 | 0.75       | unverified   | 私钥块模式（掩码）                                                                          |
   | `electron.secret.cloud-key`                               | `electron.secret.cloud-key`          | high     | CWE-798 | 0.7        | unverified   | 云密钥模式（AWS/Google/Stripe）                                                             |
   | `electron.secret.token`                                   | `electron.secret.token`              | high     | CWE-798 | 0.7        | unverified   | token 模式（GitHub/Slack/JWT）                                                              |
   | `electron.secret.generic-assignment`                      | `electron.secret.generic-assignment` | medium   | CWE-798 | 0.55       | unverified   | 通用引号赋值 secret key 模式                                                                |
   - **Verified vs unverified**：`web-preferences`（literal 选项）、CSP meta、contextBridge 直接暴露 `ipcRenderer`/危险模块、导航 `loadsHttpUrl`、`openExternal` literal http、证书绕过指标、更新 feed/downgrade 是确定性结构检查（`verified`）；contextBridge 的通用 channel 透传、导航 handler 缺失（受扫描范围与写法影响）、动态 `openExternal`、updater 签名校验标记缺失、secret 模式均为 heuristic/静态模式检查（`unverified`，confidence 0.55–0.75）。`unverified` 结论绝不等于"可被利用"或"已确认漏洞"。
   - **Heuristic 解释要点**：`webPreferences` 检测使用单层对象正则，嵌套/计算属性/展开对象可能漏检；`contextBridge` 分析基于 `exposeInMainWorld` 后续有界文本与简单深度扫描，仅当暴露对象直接含 `ipcRenderer` 时 `exposesIpcRenderer` 为 true（在白名单包装函数内部引用 `ipcRenderer` 不会触发）；`genericIpcPassthrough` 匹配把 `channel` 直接传给 `ipcRenderer.send/invoke` 的写法；`dangerousModules` 在暴露对象文本中按词边界查找 `shell`/`fs`/`child_process`/`require`/`exec`；navigation 事实仅在扫描到引用 `BrowserWindow` 的文件时生成，`will-navigate`/`setWindowOpenHandler`/`setPermissionRequestHandler` 为全局扫描标记；`auto-update` 的 feed/downgrade 取扫描到字面量，签名校验是标记匹配。详见证据：`source` 相对路径 + `location { line, column }`，`file` 用于 app 级事实；ASAR 条目 `source` 为 `app.asar:dist/main.js`。

7. **交叉验证与 false-positive / refutation**：按 `source` + `location` 只读回看文件/ASAR 条目（不要解包落盘、不要运行应用）；核对 rule conclusion 的 `references` 与 evidence 复制自同 result observation。常见需要反驳/降级的场景：
   - **Handler 在其他文件或扫描范围外**：navigation 的 "missing handler" 是 `unverified`——handler 可能注册在未引用 `BrowserWindow` 的文件、被 `maxFiles`/`maxTotalBytes` 截断、位于 `node_modules` 或 `app.asar` 中未扫描的 `node_modules/**`、或以变量/封装方式注册（如 `const EVENT = 'will-navigate'`）而未匹配静态标记。先在完整源码中确认；若存在，保留原 finding 并写 refuted 说明。
   - **ContextBridge 白名单包装**：`preload` 通过 contextBridge 暴露的是具体函数（如 `loadProfile: () => ipcRenderer.invoke('profile:load')`）而不是 `ipcRenderer` 本身，不应触发 `exposes-ipc-renderer`；但若包装函数接受任意 `channel` 参数并透传给 `ipcRenderer.send/invoke`，仍是 `generic-ipc-passthrough` 风险（`unverified`，需结合主进程校验确认是否真正可被滥用）。
   - **动态 `openExternal` 已做校验**：`openExternal` 参数为变量会被标 `dynamic-url`（`unverified`）；若代码已用 URL 解析 + scheme allowlist（只允许 `https:`）校验，可在报告中说明并降级/refute，但仍建议显式限制 `https` 协议。
   - **导航 handler 写法差异**：`will-navigate`、`setWindowOpenHandler`、`setPermissionRequestHandler` 可能通过其他模块/封装注册；静态标记可能漏掉等价实现。核对后决定 refute/降级。
   - **更新器签名校验在别处**：`missing-signature-verification` 只检查扫描文本是否出现 `verifyUpdateCodeSignature`/`verifyUpdateSignature`/`verifySignature` 标记（`unverified`）；签名校验可能由平台代码签名/外部发布流程完成或在未扫描文件/其他写法中实现。确认实际发布流程；不要只因标记缺失就断言可被投毒。
   - **CSP 由 header 或运行时提供**：工具只检查 HTML/JSX 模板中的 CSP meta；缺少 meta 不证明应用没有 CSP（可能通过 `session.webRequest.onHeadersReceived` 注入响应头）。核对主进程 header 注入后再定结论。
   - **`webPreferences` 误报/漏报**：位于依赖/模板代码中的 `webPreferences` 片段、或单层正则未覆盖的嵌套配置可能有误报/漏报；`nodeIntegration`/`contextIsolation` 等缺失键在 fact 中为 `null`（不触发仅当明确为危险值的规则），需要人工判断默认值是否安全。
   - **Secret/pattern 语境**：占位符/示例 key、测试 fixture、dev-only 配置、vendored/minified 第三方代码、已吊销/非生产凭据按 §F 的原则处理；secret 规则全部 `unverified`，只表示模式匹配。
   - **扫描范围与截断**：`data.truncated`、`filesSkipped`、`asarEntriesSkipped`、limitations（跳过 `node_modules`、二进制/非文本、symlink 不跟随、ASAR cap/超限/越界条目、secret finding 1000 条上限或未闭合 PEM header 合并且改变输出）意味着未覆盖全部内容；不要把空白结论当作安全证明。
   - 处理原则同 §F：不编辑/删除原始 result；用 `verification: { status: "refuted", method/notes }` 的说明或独立 agent conclusion（省略 `rule`）表达分歧。
8. **Remediation 报告模板与代码示例**：按以下结构输出（示例为最小修复思路，**Ward 只给建议、不修改目标**）：
   1. **Summary** — 一句话结论 + 关键 findings（突出 high 且 verified 的 `webPreferences` 危险项、暴露 `ipcRenderer`/危险模块、证书校验绕过、http 更新源、私钥/云密钥/token 模式；secret 只写掩码值）。
   2. **Scope & authorization** — 目标是 `electron-app` 目录还是 `asar-archive`、授权依据、范围边界（未扫描 `node_modules/**`/unpacked 资源/截断）。
   3. **Target metadata** — `meta.target`（path/kind/adapter；目录无 `sizeBytes`/`sha256`，ASAR file target 有）、tool、timestamp、wardVersion；`data` 中 `filesScanned`/`filesSkipped`/`bytesRead`/`truncated`/`asarEntriesScanned`/`asarEntriesSkipped`/`observations` 计数/`rulePacks`/`rulesEvaluated`/`rulesMatched`。
   4. **Observations** — 按类别列 observation id（webPreferences/CSP/contextBridge/navigation/openExternal/certValidation/autoUpdate/secrets）与 evidence 引用（相对路径或 `app.asar:<entry>` + line/column；secret 仅掩码值）。
   5. **Rule-backed conclusions** — 每条列 id、rule `{ id, pack, version }`、CWE、severity、confidence、verification、references、evidence 与 remediation。
   6. **Agent conclusions & verification** — 独立判断或 refutation（`confidence`、`references`、`evidence`、`limitations`；省略 `rule`）。
   7. **Remediation** — 按 severity 与 confidence（及 verification 状态）排序；先处理 high 且 verified 的问题，再处理 medium/low（并标注哪些是 `unverified` heuristic 需人工复核）。给出具体可执行步骤与代码示例：
      - **安全的 `webPreferences` 默认值**（禁用 Node 集成、开启 contextIsolation/sandbox/webSecurity，禁用不安全内容与 remote 模块）：
        ```js
        const win = new BrowserWindow({
          webPreferences: {
            nodeIntegration: false,
            contextIsolation: true,
            sandbox: true,
            webSecurity: true,
            allowRunningInsecureContent: false,
            enableRemoteModule: false,
            preload: path.join(__dirname, 'preload.js'),
          },
        });
        ```
      - **contextBridge 白名单 API**（只暴露具体函数，不暴露 `ipcRenderer` 或任意 channel 透传；主进程仍需校验参数与 sender）：
        ```js
        // preload.js
        const { contextBridge, ipcRenderer } = require('electron');
        contextBridge.exposeInMainWorld('api', {
          loadProfile: () => ipcRenderer.invoke('profile:load'),
          saveNote: (text) => ipcRenderer.invoke('note:save', String(text)),
        });
        ```
      - **导航、新窗口与权限 handler**（限制导航 origin、拒绝未授权新窗口/权限，外部链接仅允许 `https:`）：
        ```js
        win.webContents.on('will-navigate', (event, url) => {
          if (new URL(url).origin !== 'https://app.example.com') event.preventDefault();
        });
        win.webContents.setWindowOpenHandler(({ url }) => {
          const parsed = new URL(url);
          if (parsed.protocol === 'https:') shell.openExternal(parsed.toString());
          return { action: 'deny' };
        });
        session.defaultSession.setPermissionRequestHandler(
          (_webContents, _permission, callback) => {
            callback(false);
          },
        );
        ```
      - **严格 CSP**（无 `unsafe-inline`、无裸 `*`；优先通过响应头下发，meta 作为兜底）：
        ```html
        <meta
          http-equiv="Content-Security-Policy"
          content="default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        />
        ```
      - **证书校验与更新器**（不要绕过 TLS 校验；更新 feed 使用 `https`、禁止降级、安装前做签名校验）：
        ```js
        // 不要写：certificate-error handler 中 callback(true)
        // 不要写：setCertificateVerifyProc 返回 0
        // 不要写：rejectUnauthorized: false
        autoUpdater.setFeedURL({ provider: 'generic', url: 'https://updates.example.com/desktop' });
        autoUpdater.allowDowngrade = false;
        // 安装前校验更新包签名（如 verifyUpdateSignature / 平台代码签名校验）
        ```
      - **Secret/配置**：轮换并移除源码/归档内嵌凭据，改为服务端或安全存储注入；不要把含 secret 的 `.env`/配置文件打包进 `app.asar`；source map 不随生产产物发布（见 §F）。
   8. **Limitations** — result/finding limitations + 未测试内容（见下）。
   9. **Next steps** — 后续只读验证（补齐 handler/签名校验后重跑 `electron_audit`、对比 ASAR 构建产物）；不提供 exploitation 步骤。

**Evidence expectations**

- 复用既有 evidence kinds（**无新增 kind**）：文本匹配用 `location`（`source` 为相对 target root 的正斜杠路径；ASAR 条目为 `<archive basename>:<entry path>`，如 `app.asar:dist/main.js`；`location { line, column }` 1-based；`snippet` 最终长度 ≤200 字符，在脱敏/掩码之后截断）；`package.json`（可选）用 `json`；navigation/auto-update 等 app 级事实用 `file`（每个相关文件一条或 main 文件，含相对路径）。所有 label（标题、`data.file`、evidence `source`/note、limitations、summary、ASAR `<archive>:<entry>` label）均做 secret 掩码；`package.json` 的 electron URL、auto-update `feedUrl`、`shell.openExternal` 参数等中的 URL userinfo 与敏感 query 参数值已脱敏。
- Secret observations/facts 只含 `maskedValue`（前 4 字符 + `…` + 后 2 字符或 `<redacted>`；私钥块为 header + `<redacted>`）与 label/category/keyName/file/line/column；任何 result 字段都不得出现原始 secret；ASAR 归档内容绝不以完整 dump 形式进入 evidence；本地 adapter 的 `WardError` message/hint/details（如畸形 ASAR 条目名/路径）同样做 secret label 脱敏。
- 确定性 ids 与 rule conclusions 引用规则同 §E/§F：`electron_audit:obs:<group>-<n>`（navigation/auto-update 等 app 级按 group 编号），rule conclusions 为 `electron_audit:rule:<ruleId>`（重复匹配 `:2`、`:3`...），`references` 指向同 result 的 observation ids，`evidence` 复制自对应 observation。
- `meta.target.kind` 为 `electron-app` 或 `asar-archive`，`adapter` 为 `electron`；目录 target 无 `sizeBytes`/`sha256`，ASAR file target 有；每个 finding 的 `meta` 与 result `meta`（target/tool/adapter/timestamp）一致。

**Limitations to state**

- 仅做静态、离线、只读的本地文件/ASAR 内存解析：**不执行 JavaScript/应用、不启动 Electron、不联网、不验证 secret 有效性**；`electron_audit` 的规则是静态基线检查，不等同于可利用性证明或完整沙箱逃逸评估。
- 目录 walk 跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/非文本文件与符号链接（不跟随）；`maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 可能截断。ASAR 跳过目录/link、`node_modules/**`、`unpacked: true` 条目、二进制/非文本、超过 `maxAsarEntries`/`maxAsarEntryBytes` 或 offset/size 越界的条目（计数并写 limitations，`truncated` 标记），并在读取前强制 `maxFiles`（扫描条目数）与 `maxTotalBytes`（累计读取字节）累计上限；命中后停止、剩余条目计入 `asarEntriesSkipped`、置 `truncated: true` 并写带 cap 的 limitation；`app.asar.unpacked` 不在扫描范围内。secret findings 每次运行上限 1000 条，连续仅以空白分隔的未闭合 PEM header 合并为一条，因合并/cap 改变输出时 `data.truncated: true` 并有明确 limitation；`snippet` 在脱敏后保证 ≤200 字符。
- 启发式检测有边界：`webPreferences` 单层正则、contextBridge 暴露对象的有界文本分析、navigation 全局标记、`openExternal` 首参提取、auto-update 标记匹配、secret 静态模式；动态代码、混淆/minified 代码、非常规注册写法、`node_modules` 内的实现可能造成漏报或误报。
- 缺少 handler/签名校验标记等 `unverified` 规则需人工在完整源码/发布流程中确认；CSP meta 检查不覆盖运行时 header 注入；ASAR 仅扫描 header 允许边界内的文本条目，不解析二进制/native 模块、不验证归档签名/完整性。
- Secret 只以掩码值报告（原始值绝不进入输出；URL userinfo/敏感 query 参数值同样脱敏，文件名/ASAR 条目 label 也做 secret 掩码）；`.env` 只报告 key 名称；`node_modules` 内容不扫描（即使打包进 ASAR）。结论基于扫描时点的本地文件快照；修复建议由规则/agent 给出，Ward 不修改目标，修复后需重新运行工具验证。

---

## H. Server configuration baseline audit（server_config_audit，Phase 4 Option C 已实现）

**Goal**

对**已获授权**的本地服务器配置目标（单个普通配置文件，或配置目录）做只读、离线、静态的基线审计：识别 nginx、sshd_config、systemd unit、Dockerfile、Docker Compose（目标根内 `env_file`/`extends` 解析）、Kubernetes YAML/JSON manifest（`kind: List` 递归展开）与 PEM TLS 证书/私钥，采集确定性配置 observation 与 normalized facts，并产出 rule-backed conclusions（`severity`、`cwe`、`confidence`、`verification`、`remediation`）。**不连接任何 host、不做端口扫描、不做 live/运行时配置检查、不执行配置内容或命令、不写文件、不重启服务、不修改目标。**

**Prerequisites**

- **授权与范围**：目标是你拥有或获授权的本地配置文件或配置目录。记录路径、授权依据、包含哪些服务/环境配置、是否含生产凭据、范围外内容与停止条件。仅做**本地只读静态文本**分析：不连接配置中出现的 host/endpoint、不运行 `nginx -t`/`sshd -t`/`systemd-analyze`/`docker compose config`/`kubectl` 等配置或集群测试、不重启/加载服务、不修改配置或 secret 文件。发现 secret 只报告 `keyName`/`maskedValue`（Kubernetes `Secret` `stringData` 只报告 key 名称列表），不在报告/对话/日志中回显原始值。
- **目标类型与 `--kind`**：`server-config` adapter 的 `detect()` 恒为 `0`，因此**必须显式传 `--kind server-config`**，MCP 同样要求传 `"kind": "server-config"`。
  - 单文件 target（`source: "path"` 指向普通文件）：`meta.target` 为绝对路径并带 `sizeBytes`/`sha256`；有效读取上限为 `min(maxFileSizeBytes, maxTotalBytes)`，超过时部分读取并置 `data.truncated: true` + limitation。二进制文件（前 8192 字节含 NUL）或无法识别的格式 → `TARGET_REJECTED`，按 `hint` 改为文本配置文件或支持的 7 种格式；非普通文件/目录 → `TARGET_REJECTED`（`hint`：`Pass a file or directory path.`）。
  - 目录 target（`source: "path"` 指向目录）：递归 walk，`meta.target` 为绝对路径且**无 `sizeBytes`/`sha256`**；只读取候选文件（扩展名 `.conf`/`.cfg`/`.cnf`/`.ini`/`.service`/`.socket`/`.timer`/`.mount`/`.path`/`.target`/`.slice`/`.scope`/`.yaml`/`.yml`/`.json`/`.pem`/`.crt`/`.cer`/`.key`/`.pub`/`.cert`（大小写不敏感），或 basename `sshd_config`/`sshd_config.*`/`*.sshd_config`/`nginx.conf`/`nginx*.conf`/`Dockerfile`/`Dockerfile.*`/`*.Dockerfile`、`(docker-)compose*.yml/.yaml`、`k8s*/kube*/kubernetes*.yaml/.yml`；`.env`/`.env.*` 不是独立候选，只在被 Compose `env_file` 引用时读取）；跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制文件与符号链接（不跟随），并对 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 执行上限控制。无法识别的候选文件跳过并写 `Skipped N file(s) not recognized as a supported server-config format.`（计入 `filesSkipped`，不置 `truncated`）；非目录路径不会进入目录流程。
- **支持的 7 种格式与分类优先级**（确定性，`src/adapters/server-config/common.ts` 与 `docs/evidence-contract.md` §15 一致）：TLS PEM cert/key、sshd_config、nginx、systemd unit、Dockerfile、Docker Compose YAML、Kubernetes YAML/JSON manifests。`.yaml`/`.yml` 按 YAML 解析；`.json` 候选严格 `JSON.parse` 为 Kubernetes manifest（对象根含非空字符串 `apiVersion`+`kind` → kubernetes；非 Kubernetes JSON 跳过；`k8s*/kube*/kubernetes*.json` 畸形 JSON 保持 kubernetes 分类并计 `parseErrors`+limitation；拒绝 YAML 注释/锚点/多文档等 YAML 专属特性）；含 JSON 内容的 YAML 文件仍按 YAML 解析。
- **Compose 引用解析（Phase 5 item #28）**：`env_file` 支持 string、数组（string/object）或单个 object（`path`、可选 `required`、`format: dotenv`）形态，读取目标根内 `.env` 文件并解析基本 dotenv 语法（注释、空行、`KEY=VALUE`、`export ` 前缀、单/双引号与简单未加引号值；不支持语法/选项写 line-number-only limitation，绝不回显原始内容；object `required: false` 缺失文件静默跳过，但 unsafe/根外/无效引用仍写 limitation）；Compose `environment`（map/list 形态）与 `env_file` 的值都同时按敏感 key 名和共享 curated 值模式检测（如 `STRIPE_KEY: sk_live_...` 或 `.env` 中 `STRIPE_KEY=sk_live_...` 产出 `keyName: stripe-live-key` + 掩码值，并触发既有 `server-config.compose.plaintext-secret` 结论）；仅产出 `keyName`+`maskedValue`（`value: null`），`data.file`/evidence `source` 为引用文件相对路径（或 Compose 文件本身）、`line`/`column` 指向该文件、`service` 为被审计 service。`extends` 支持同文件 service 名或 `{ service, file? }`，`file` 相对引用文件所在目录解析；有限合并语义：mapping 深合并（child 覆盖）、`environment` 按 key 合并（base 保留、child 覆盖/追加）、Additive 键（`volumes`/`ports`/`expose`/`env_file`/`cap_add`/`cap_drop` 等）将 scalar/object/sequence 所有形态规范化为 item 并按 base+child 合并（`env_file` scalar+scalar/object+object/seq+* 均保留双方）、其余 child 覆盖；来自 base 文件的 finding 保留被审计 service 名，但 `data.file`/evidence 指向 base 文件；多行 YAML scalar secret 的 snippet 掩码整个折叠值，无法对齐时回退 masked 占位、绝不回显原始行文本。安全边界：引用只在目标根内解析（relative to referencing file）；absolute path、URL/动态路径、词法 `..` 逃逸以及 realpath 解析到目标根 realpath 之外的符号链接在打开任何内容前拒绝；缺失/断链/目录/不可读/二进制（前 8192 字节含 NUL）/超限/畸形引用跳过并写 limitation（畸形 referenced YAML 计 `parseErrors`）；`extends` 循环检测、深度上限 `MAX_COMPOSE_EXTENDS_DEPTH=8`、引用文件/字节上限 `MAX_COMPOSE_REFERENCED_FILES=32`、`MAX_COMPOSE_REFERENCED_FILE_BYTES=262144`、`MAX_COMPOSE_REFERENCED_TOTAL_BYTES=1048576`（超限 `data.truncated: true` + limitation）；读取前重检 realpath、open 使用 `O_NOFOLLOW` 并确认 fstat dev/ino 与 pre-open stat 一致；Node.js 无 `openat`/dirfd 相对打开，并发父目录符号链接替换的残余 TOCTOU 风险已在 limitation 声明；单文件 target 的引用根是文件所在目录；引用文件读取不改变 `filesScanned`/`filesByFormat`/`bytesRead`。
- **Kubernetes `kind: List` / JSON（Phase 5 item #28）**：`kind: List` 递归展开，item 按各自 `apiVersion`/`kind` 审计并保留原 AST 位置/source，共享父文档 0-based `documentIndex`；`items: []` 合法无 limitation；嵌套 List 深度上限 `MAX_KUBERNETES_LIST_NESTING_DEPTH=4`、每文件展开项上限 `MAX_KUBERNETES_LIST_ITEMS=1000`（超限 `data.truncated: true` + limitation）；缺失/非序列 `items`、无字符串 `apiVersion`/`kind` 的 item、`null` item 跳过并写明确 limitation。admission/defaulting/webhook/CRD/controller 仍不评估。`.json` manifest 先严格 `JSON.parse` 再用 YAML AST 取位置，与 YAML 语义/检查一致。
- **依赖**：Docker Compose 与 Kubernetes YAML 用本地 `yaml` 包（ISC 许可，`^2.9.1`，纯 JS）解析，safe defaults、无自定义 tag/代码执行、alias 展开有界；JSON manifest 先严格 `JSON.parse` 再用 YAML AST 取位置；parse errors 计入 `parseErrors` 并写 limitation，绝不崩溃。无外部 executable；Ward 已 build（`npm run build`），本地工具始终离线。

**Steps**

1. **发现并读取工具描述**（权威来源：descriptor 的 `description`/`returns`/`inputSchema`/`limitations`）：
   ```sh
   node dist/cli/main.js targets
   node dist/cli/main.js tools server-config
   node dist/cli/main.js tools server-config --json
   ```
2. **识别目标与格式分类**（分类优先级如下，先命中者生效）：

   | 优先级 | 分类规则                                                                                                            | 说明                                                                                                                                                                                                                                                                                                                                                                                                                                           |
   | ------ | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | 1      | TLS 扩展名 `.pem`/`.crt`/`.cer`/`.key`/`.pub`/`.cert`                                                               | 只看扩展名，不看内容；畸形/无 PEM 块的 TLS 文件在解析阶段产生 `parseErrors`/limitations                                                                                                                                                                                                                                                                                                                                                        |
   | 2      | sshd 文件名/路径：`sshd_config`、`sshd_config.*`、`*.sshd_config`、`sshd_config.d/` 下文件                          | 文件名命中即归为 sshd                                                                                                                                                                                                                                                                                                                                                                                                                          |
   | 3      | nginx 文件名/路径：`nginx.conf`、`nginx*.conf`、`nginx/`/`conf.d/`/`sites-enabled/`/`sites-available/` 下的 `.conf` | 文件名/路径命中即归为 nginx                                                                                                                                                                                                                                                                                                                                                                                                                    |
   | 4      | systemd 扩展名 `.service`/`.socket`/`.timer`/`.mount`/`.path`/`.target`/`.slice`/`.scope`                           | 按扩展名归类                                                                                                                                                                                                                                                                                                                                                                                                                                   |
   | 5      | Dockerfile 文件名：`Dockerfile`、`Dockerfile.*`、`*.Dockerfile`                                                     | 按 basename 归类                                                                                                                                                                                                                                                                                                                                                                                                                               |
   | 6      | YAML/JSON：`.yaml`/`.yml`/`.json` 或 compose/k8s 文件名                                                             | YAML 内容含非空字符串 `apiVersion`+`kind` → Kubernetes；根有 `services` mapping → Compose；畸形 YAML 若文件名匹配 `(docker-)compose*.yml/.yaml` → compose、`k8s*/kube*/kubernetes*.yml/.yaml` → kubernetes；`.json` 严格 `JSON.parse`：对象根含非空字符串 `apiVersion`+`kind` → Kubernetes，畸形 JSON 若文件名为 `k8s*/kube*/kubernetes*.json` → kubernetes（计 parseErrors），其余 JSON 不支持；YAML 文件含 JSON 内容按 YAML 解析；其余不支持 |
   | 7      | 内容启发式                                                                                                          | sshd 指令（`PermitRootLogin`/`PasswordAuthentication`/`PermitEmptyPasswords`/`KexAlgorithms`/`MaxAuthTries`/`X11Forwarding` 等）→ sshd；`.conf` 含 nginx `server {` 或 `http`/`events`/`upstream`/`server_name`/`proxy_pass`/`ssl_protocols`/`listen` 指令 → nginx；`[Unit]`/`[Service]` section → systemd；首条非注释指令为 `FROM ` → Dockerfile；PEM 标记 → TLS                                                                              |

   无法分类：目录中的候选文件被跳过并计入 `filesSkipped`（不置 `truncated`，写上述 limitation）；单文件被 `TARGET_REJECTED` 拒绝，`hint` 为 `Pass a supported server-config format: nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON manifest, or PEM TLS certificate/private key.`。

3. **运行审计**（占位路径替换为已授权目标）：
   ```sh
   node dist/cli/main.js run server_config_audit --target ./nginx.conf --kind server-config --json
   node dist/cli/main.js run server_config_audit --target ./configs --kind server-config --json
   node dist/cli/main.js run server_config_audit --target ./nginx.conf --kind server-config --args '{"rules":"none"}' --json
   node dist/cli/main.js run server_config_audit --target ./configs --kind server-config --args '{"rules":"server-config"}' --json
   node dist/cli/main.js run server_config_audit --target ./sshd_config --kind server-config --args '{"rules":"server-config.sshd.permit-root-login"}' --json
   node dist/cli/main.js run server_config_audit --target ./configs --kind server-config --args '{"rules":["server-config.nginx.weak-ssl-protocols","server-config.tls.certificate-expired"]}' --json
   ```
   MCP `tools/call` 示例：
   ```json
   {
     "name": "server_config_audit",
     "arguments": {
       "target": "/abs/path/configs",
       "kind": "server-config",
       "rules": "server-config",
       "maxFiles": 1000
     }
   }
   ```
4. **理解参数与默认值**（`target`/`kind` 为 CLI/MCP wrapper 参数；`additionalProperties: false`）：
   - `rules`（可选，string 或 1..50 项 string 数组）：省略或 `"default"` 评估全部内置 packs（`website` 43 + `frontend` 17 + `electron` 25 + `server-config` 53 + `generic-secrets` 4 + `go-binary` 5 = 147 条；本工具只提供 `server-config.*` facts，所以只有 `server-config` pack 的 53 条规则能匹配）；`"none"` 只返回 observations（`rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`）；pack id（`"server-config"`）、rule id（如 `"server-config.nginx.weak-ssl-protocols"`）或数组只评估所选规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量并指向 `details.availablePacks`/`details.availableRules`（完整 ids 在 `details`）。
   - `maxFiles`：整数 1..5000，默认 **1000**。
   - `maxFileSizeBytes`：整数 1024..16777216，默认 **2097152**（2 MiB）。
   - `maxTotalBytes`：整数 1024..67108864，默认 **16777216**（16 MiB）。
   - 目录 target 的三个 cap 由共享 walker 执行（超 cap 停止/跳过并置 `data.truncated: true` + run limitations；超 `maxFileSizeBytes` 的文件跳过不部分读取并计入 `filesSkipped`；符号链接/二进制不置 `truncated`）；单文件 target 的有效读取上限为 `min(maxFileSizeBytes, maxTotalBytes)`，超过时部分读取并置 `truncated: true` + limitation。
   - 输出观测上限：每次运行最多 **2000** 条 observation；超过时停止记录后续 finding、`data.truncated: true` 并写 `Observation limit (2000) reached; remaining findings were not recorded.`。
5. **读取输出**：
   - **Observations（先于 rule conclusions）**：确定性 ids 为 `server_config_audit:obs:<format>-<n>`，`format` ∈ `nginx`/`sshd`/`systemd`/`dockerfile`/`compose`/`kubernetes`/`tls`，每个 format 独立从 1 开始计数；顺序 = walker 文件顺序 + 每个文件内的检查顺序。每条 observation 至少有 `location` evidence（`source` 为相对 target root 的正斜杠路径，单文件 target 为 basename；`location { line, column }` 为 1-based；`snippet` 为对应行文本，经 secret 脱敏/URL 凭据脱敏后截断到 ≤200 字符；`note` 说明检查项且 ≤200 字符）。
   - **Observation `data`（按 format 固定）**：`server-config.nginx` = `{ file, line, column, check, value, missing? }`；`server-config.sshd` = `{ file, line, column, check, directive, value, matched? }`；`server-config.systemd` = `{ file, line, column, check, unit, value, missing?, keyName?, maskedValue? }`；`server-config.dockerfile` = `{ file, line, column, check, instruction, stage, value, keyName?, maskedValue? }`；`server-config.compose` = `{ file, line, column, service, check, value, keyName?, maskedValue? }`；`server-config.kubernetes` = `{ file, line, column, documentIndex, kind, name, check, value, keyName?, maskedValue? }`；`server-config.tls` = `{ file, line, column, blockIndex, check, subject, issuer, validFrom, validTo, signatureAlgorithm, publicKeyType, publicKeyBits, value }`。`value` 均为脱敏/有界后的规范化值（如 weak protocols/ciphers 的命中 token、missing headers、`location <prefix> alias <aliasPath>`、`root (default: no User= directive)`；secret 检查 `value` 为 `null` 并带 `keyName`/`maskedValue`；Kubernetes `Secret` `stringData` 只列 sorted key 名称，绝不列值）。
   - **`data` 汇总**：`{ targetKind, filesScanned, filesSkipped, bytesRead, truncated, filesByFormat: { nginx, sshd, systemd, dockerfile, compose, kubernetes, tls }, observations: { nginx, sshd, systemd, dockerfile, compose, kubernetes, tls }, parseErrors, rulePacks, rulesEvaluated, rulesMatched }`；`filesByFormat` 是各格式已扫描文件数，`observations` 是各格式 observation 数；`filesSkipped` 含 walker 跳过的不可读/超限/符号链接/二进制等以及未识别候选文件；`parseErrors` 统计分类后解析失败的 YAML/JSON/PEM 等文件或解析错误数（含 malformed referenced Compose YAML 与 JSON/List 解析错误）；`truncated` 还包含 Compose 引用文件/深度 caps 或 Kubernetes List 嵌套/项数 caps 命中；Compose 引用文件读取不改 `filesScanned`/`filesByFormat`/`bytesRead`；`rules:"none"` 时为 `[]`）；`summary` 为确定性计数。
   - **Rule conclusions（默认，排在 observations 之后）**：id 为 `server_config_audit:rule:<ruleId>`（同一规则重复匹配追加 `:2`、`:3`...），带 `rule: { id, pack: "server-config", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`、`references`（指向同 result 的 backing observation id，如 `server_config_audit:obs:nginx-1`）、复制自 observation 的（已脱敏）`evidence`、`remediation { summary, steps, links }` 与 `limitations`；`data` 与匹配 fact payload 深度相等（可选 `keyName`/`maskedValue` 缺省即省略，无 `null` 占位）。Observation 的 `kind` 与 fact kind 相同（`server-config.nginx` 等 7 种）。
6. **解读 server-config 规则（pack `server-config` v1.0.0，53 条）**：

   | Rule id                                                  | Kind                                                     | Severity | CWE      | Confidence | Verification | 检查内容 / 含义                                                                                                                          |
   | -------------------------------------------------------- | -------------------------------------------------------- | -------- | -------- | ---------- | ------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
   | `server-config.nginx.weak-ssl-protocols`                 | `server-config.nginx.weak-ssl-protocols`                 | high     | CWE-327  | 0.95       | verified     | 仅启用 `ssl_protocols TLSv1.2 TLSv1.3;`                                                                                                  |
   | `server-config.nginx.ssl-protocols-missing`              | `server-config.nginx.ssl-protocols-missing`              | medium   | CWE-326  | 0.85       | verified     | 在 TLS server 块（或 http 块）显式设置 `ssl_protocols TLSv1.2 TLSv1.3;`                                                                  |
   | `server-config.nginx.weak-ssl-ciphers`                   | `server-config.nginx.weak-ssl-ciphers`                   | high     | CWE-327  | 0.9        | verified     | 配置现代强 `ssl_ciphers`（如 Mozilla intermediate 列表），避免 RC4/3DES/MD5/NULL/EXPORT/aNULL/SHA1                                       |
   | `server-config.nginx.missing-security-headers`           | `server-config.nginx.missing-security-headers`           | medium   | CWE-693  | 0.85       | verified     | 添加 `add_header X-Content-Type-Options nosniff always;`、`X-Frame-Options`、`Referrer-Policy`、`Content-Security-Policy`，TLS 块加 HSTS |
   | `server-config.nginx.autoindex-enabled`                  | `server-config.nginx.autoindex-enabled`                  | medium   | CWE-548  | 0.95       | verified     | `autoindex off;`                                                                                                                         |
   | `server-config.nginx.server-tokens-enabled`              | `server-config.nginx.server-tokens-enabled`              | low      | CWE-200  | 0.9        | verified     | `server_tokens off;`                                                                                                                     |
   | `server-config.nginx.cors-wildcard`                      | `server-config.nginx.cors-wildcard`                      | medium   | CWE-942  | 0.9        | verified     | 限制 `Access-Control-Allow-Origin` 为受信 origin，避免 `*`                                                                               |
   | `server-config.nginx.proxy-pass-http`                    | `server-config.nginx.proxy-pass-http`                    | medium   | CWE-319  | 0.85       | verified     | 上游改用 `https://`（`proxy_pass https://...`）                                                                                          |
   | `server-config.nginx.alias-traversal-risk`               | `server-config.nginx.alias-traversal-risk`               | high     | CWE-22   | 0.7        | unverified   | 为 `location`/`alias` 使用一致的尾部斜杠并将 alias 限制在 root 目录内，避免路径穿越                                                      |
   | `server-config.sshd.permit-root-login`                   | `server-config.sshd.permit-root-login`                   | high     | CWE-250  | 0.9        | verified     | `PermitRootLogin no`                                                                                                                     |
   | `server-config.sshd.permit-empty-passwords`              | `server-config.sshd.permit-empty-passwords`              | high     | CWE-258  | 0.95       | verified     | `PermitEmptyPasswords no`                                                                                                                |
   | `server-config.sshd.password-authentication`             | `server-config.sshd.password-authentication`             | medium   | CWE-308  | 0.75       | verified     | `PasswordAuthentication no` 并启用公钥认证                                                                                               |
   | `server-config.sshd.weak-kex`                            | `server-config.sshd.weak-kex`                            | medium   | CWE-327  | 0.9        | verified     | 使用现代 `KexAlgorithms` 列表（curve25519-sha256、diffie-hellman-group-exchange-sha256 等）                                              |
   | `server-config.sshd.weak-ciphers`                        | `server-config.sshd.weak-ciphers`                        | medium   | CWE-327  | 0.9        | verified     | 使用现代 `Ciphers` 列表（chacha20-poly1305@openssh.com、aes256-gcm@openssh.com 等）                                                      |
   | `server-config.sshd.weak-macs`                           | `server-config.sshd.weak-macs`                           | medium   | CWE-327  | 0.9        | verified     | 使用现代 `MACs` 列表（hmac-sha2-512-etm@openssh.com、hmac-sha2-256-etm@openssh.com 等）                                                  |
   | `server-config.sshd.max-auth-tries-high`                 | `server-config.sshd.max-auth-tries-high`                 | medium   | CWE-307  | 0.85       | verified     | `MaxAuthTries 4` 或更低                                                                                                                  |
   | `server-config.sshd.x11-forwarding`                      | `server-config.sshd.x11-forwarding`                      | low      | CWE-269  | 0.8        | verified     | `X11Forwarding no`                                                                                                                       |
   | `server-config.sshd.allow-tcp-forwarding`                | `server-config.sshd.allow-tcp-forwarding`                | medium   | CWE-923  | 0.75       | verified     | `AllowTcpForwarding no`                                                                                                                  |
   | `server-config.sshd.permit-user-environment`             | `server-config.sshd.permit-user-environment`             | low      | CWE-15   | 0.8        | verified     | `PermitUserEnvironment no`                                                                                                               |
   | `server-config.systemd.runs-as-root`                     | `server-config.systemd.runs-as-root`                     | medium   | CWE-250  | 0.85       | verified     | 设置非 root `User=`（及 `Group=`）                                                                                                       |
   | `server-config.systemd.missing-hardening`                | `server-config.systemd.missing-hardening`                | medium   | CWE-693  | 0.85       | verified     | 添加 `NoNewPrivileges=yes`、`ProtectSystem=strict`、`PrivateTmp=yes`、`ProtectHome=yes`                                                  |
   | `server-config.systemd.plaintext-secret`                 | `server-config.systemd.plaintext-secret`                 | high     | CWE-798  | 0.7        | unverified   | 将 secret 移到 `EnvironmentFile=`/credential manager 并轮换已暴露值                                                                      |
   | `server-config.systemd.dangerous-command`                | `server-config.systemd.dangerous-command`                | high     | CWE-732  | 0.85       | verified     | 移除 `--privileged`、避免 `chmod 777`，使用最小权限                                                                                      |
   | `server-config.dockerfile.non-root-user`                 | `server-config.dockerfile.non-root-user`                 | medium   | CWE-250  | 0.85       | verified     | 最终 stage 添加 `USER 10001`（非 root），不显式使用 root/0                                                                               |
   | `server-config.dockerfile.privileged`                    | `server-config.dockerfile.privileged`                    | high     | CWE-250  | 0.9        | verified     | 移除 `--privileged`                                                                                                                      |
   | `server-config.dockerfile.latest-tag`                    | `server-config.dockerfile.latest-tag`                    | low      | CWE-1395 | 0.85       | verified     | 固定基础镜像 tag/digest（避免 latest 或无 tag）                                                                                          |
   | `server-config.dockerfile.add-remote-url`                | `server-config.dockerfile.add-remote-url`                | medium   | CWE-494  | 0.85       | verified     | 用 `COPY` 替代远程 `ADD`，本地校验后复制                                                                                                 |
   | `server-config.dockerfile.curl-pipe-shell`               | `server-config.dockerfile.curl-pipe-shell`               | high     | CWE-494  | 0.85       | verified     | 改为下载并校验（sha256/签名）后再执行，避免 `curl \| sh`                                                                                 |
   | `server-config.dockerfile.plaintext-secret`              | `server-config.dockerfile.plaintext-secret`              | high     | CWE-798  | 0.7        | unverified   | 使用 build secrets 而非 `ENV`/`ARG` 明文凭据，并轮换已暴露值                                                                             |
   | `server-config.dockerfile.docker-sock`                   | `server-config.dockerfile.docker-sock`                   | high     | CWE-250  | 0.9        | verified     | 不要挂载/使用 `docker.sock`                                                                                                              |
   | `server-config.compose.privileged`                       | `server-config.compose.privileged`                       | high     | CWE-250  | 0.95       | verified     | `privileged: false`                                                                                                                      |
   | `server-config.compose.root-user`                        | `server-config.compose.root-user`                        | medium   | CWE-250  | 0.9        | verified     | 设置非 root `user: "10001:10001"`                                                                                                        |
   | `server-config.compose.docker-sock`                      | `server-config.compose.docker-sock`                      | high     | CWE-250  | 0.95       | verified     | 不要挂载 `docker.sock`                                                                                                                   |
   | `server-config.compose.dangerous-capability`             | `server-config.compose.dangerous-capability`             | high     | CWE-250  | 0.9        | verified     | 移除危险 capabilities，优先 `cap_drop: [ALL]` 并按需添加                                                                                 |
   | `server-config.compose.host-network`                     | `server-config.compose.host-network`                     | medium   | CWE-668  | 0.9        | verified     | 改为非 host 网络（桥接/自定义网络）                                                                                                      |
   | `server-config.compose.plaintext-secret`                 | `server-config.compose.plaintext-secret`                 | high     | CWE-798  | 0.7        | unverified   | 改用 `env_file`/secrets/external secret store 并轮换已暴露值                                                                             |
   | `server-config.compose.latest-image`                     | `server-config.compose.latest-image`                     | low      | CWE-1395 | 0.9        | verified     | 固定镜像 tag/digest                                                                                                                      |
   | `server-config.compose.missing-healthcheck`              | `server-config.compose.missing-healthcheck`              | low      | CWE-693  | 0.75       | verified     | 添加 `healthcheck`（test/interval/timeout/retries）                                                                                      |
   | `server-config.k8s.privileged`                           | `server-config.k8s.privileged`                           | critical | CWE-250  | 0.95       | verified     | `securityContext: { privileged: false }`                                                                                                 |
   | `server-config.k8s.allow-privilege-escalation`           | `server-config.k8s.allow-privilege-escalation`           | high     | CWE-250  | 0.9        | verified     | `allowPrivilegeEscalation: false`                                                                                                        |
   | `server-config.k8s.run-as-root`                          | `server-config.k8s.run-as-root`                          | high     | CWE-250  | 0.9        | verified     | 设置非 root `runAsUser: 10001` 与 `runAsNonRoot: true`                                                                                   |
   | `server-config.k8s.missing-run-as-non-root`              | `server-config.k8s.missing-run-as-non-root`              | medium   | CWE-250  | 0.85       | verified     | 设置 `runAsNonRoot: true`（pod 或 container securityContext）                                                                            |
   | `server-config.k8s.hostpath-mount`                       | `server-config.k8s.hostpath-mount`                       | high     | CWE-668  | 0.9        | verified     | 移除 `hostPath` 卷，改用 PVC/ConfigMap/Secret                                                                                            |
   | `server-config.k8s.host-namespace`                       | `server-config.k8s.host-namespace`                       | high     | CWE-668  | 0.9        | verified     | 禁用 `hostNetwork`/`hostPID`/`hostIPC`                                                                                                   |
   | `server-config.k8s.rbac-wildcard`                        | `server-config.k8s.rbac-wildcard`                        | high     | CWE-269  | 0.95       | verified     | 最小权限 RBAC：显式 verbs/resources/apiGroups，避免 `*`                                                                                  |
   | `server-config.k8s.ingress-missing-tls`                  | `server-config.k8s.ingress-missing-tls`                  | medium   | CWE-319  | 0.85       | verified     | 添加 `spec.tls`（hosts + `secretName`）                                                                                                  |
   | `server-config.k8s.secret-plaintext`                     | `server-config.k8s.secret-plaintext`                     | high     | CWE-798  | 0.75       | unverified   | 避免 `stringData`/env 明文 secret，改用 external secret store / Sealed Secrets                                                           |
   | `server-config.k8s.secret-missing-encryption-annotation` | `server-config.k8s.secret-missing-encryption-annotation` | medium   | CWE-311  | 0.75       | unverified   | 添加受认可的加密/Sealed-Secret 注解并启用静态加密                                                                                        |
   | `server-config.tls.certificate-expired`                  | `server-config.tls.certificate-expired`                  | medium   | CWE-295  | 0.95       | verified     | 续签/更换过期证书                                                                                                                        |
   | `server-config.tls.certificate-not-yet-valid`            | `server-config.tls.certificate-not-yet-valid`            | medium   | CWE-295  | 0.95       | verified     | 使用有效期内证书并校对时钟                                                                                                               |
   | `server-config.tls.weak-signature-algorithm`             | `server-config.tls.weak-signature-algorithm`             | high     | CWE-327  | 0.95       | verified     | 使用 SHA-256 或更强签名算法重新签发                                                                                                      |
   | `server-config.tls.weak-public-key`                      | `server-config.tls.weak-public-key`                      | high     | CWE-326  | 0.95       | verified     | 使用 RSA >= 2048 或 EC >= P-256（>=256-bit）密钥                                                                                         |
   | `server-config.tls.certificate-key-mismatch`             | `server-config.tls.certificate-key-mismatch`             | high     | CWE-295  | 0.95       | verified     | 部署匹配的证书与私钥（重新配对/签发）                                                                                                    |
   - **Verified vs unverified**：`verified` 是确定性静态检查（文件文本中是否存在/缺少某配置项、字面值、声明式字段、PEM 证书有效期/算法/密钥长度/配对）；`unverified` 是启发式检查：`server-config.nginx.alias-traversal-risk`（location/alias 尾部斜杠风险，需确认实际路径布局）、`server-config.systemd.plaintext-secret`、`server-config.dockerfile.plaintext-secret`、`server-config.compose.plaintext-secret`（明文 secret 启发式，可能命中占位符/测试值）、`server-config.k8s.secret-plaintext`（`stringData`/env 明文）、`server-config.k8s.secret-missing-encryption-annotation`（注解缺失启发式）。`unverified` 绝不等于"可被利用"或"已确认漏洞"。
   - **Payload 语义提示**：nginx 的 `missing-security-headers` 用 `missing` 列排序后的缺失 header 名，`weak-ssl-protocols`/`weak-ssl-ciphers` 的 `value` 为命中 token；sshd 的 `matched` 为弱 kex/cipher/MAC token 列表；systemd 的 `missing` 为缺失 hardening 项（`NoNewPrivileges`/`ProtectHome`/`ProtectSystem`/`PrivateTmp`）；Dockerfile 的 `stage` 为 stage alias 或 `stage <n>`，根用户/missing-user 分为两个 check；compose 的 `service` 为 service 名称；Kubernetes 的 `documentIndex` 为文件内 0-based 文档序号、`value` 可为 `missing`/`stringData keys: ...`/`env <NAME>`/`wildcards: ...`；TLS 的 `blockIndex` 为文件内 0-based PEM block 序号，证书相关字段有界且已脱敏，私钥正文绝不出现。

7. **交叉验证与 false-positive / refutation**：逐条按 evidence 的 `source` + `location { line, column }` 只读回看配置文件，核对 rule conclusion 的 `references` 对应该 result 中的 observation，以及 evidence 复制关系。**不要**连接 host、运行配置测试工具、重启服务、执行配置/命令或修改文件。按格式尝试反驳/降级静态发现（`unverified` 规则：`server-config.nginx.alias-traversal-risk`、`server-config.systemd.plaintext-secret`、`server-config.dockerfile.plaintext-secret`、`server-config.compose.plaintext-secret`、`server-config.k8s.secret-plaintext`、`server-config.k8s.secret-missing-encryption-annotation`）：
   - **nginx**：`include` 引入的配置未分析；外层 `http`/内层 `server` 的 context override、`add_header` 的继承/覆盖可能改变最终生效值；TLS server 判定基于字面 `listen ... ssl`/443/`ssl_certificate`；`alias-traversal-risk` 为 `unverified`，需结合 `location` 前缀、尾部斜杠与目录布局确认；缺失安全 header 可能由上游代理/应用注入；`ssl_protocols` 缺失可能继承自 `http` 块（规则已考虑部分继承，但仍需人工确认）。
   - **sshd**：`Match` 块与 `Include` 未解析，指令按字面评估；多个 `Match`/`Include` 或后续同名指令可能覆盖先前值；`PasswordAuthentication yes` 是否高风险需结合是否强制 key-only、网络暴露面与来源限制判断；弱算法列表可能被下方指令收窄。
   - **systemd**：drop-in/override（`*.service.d/*.conf`）未解析；`User=` 缺失按 root 默认（可能被 drop-in 覆盖，也可能由 unit 的 `DynamicUser=` 等改变）；hardening 指令可能由 drop-in 补齐；`Environment`/`ExecStart` 中的值可能是占位符、环境变量引用或由 `EnvironmentFile=` 注入；`dangerous-command` 可能是受控运维场景。
   - **Dockerfile**：仅检查文件文本，不检查 base image 内容、多阶段 `COPY` 语义与构建环境；最终 stage 的 `USER` 可能由 base image/entrypoint 处理，而 `root-user`/`missing-user` 默认按最终 stage 文本判定；`latest-tag` 可能由 digest/构建参数固定；`ADD` 远程 URL 与 `curl | sh` 可能发生在 builder stage；`ENV`/`ARG` 中的 secret 可能是占位符或注入值；`docker.sock` 不挂载则风险降低（但规则只按字面命中）。
   - **compose**：`environment`（map/list）与 `env_file` 的值按敏感 key 名与共享 curated 值模式检测（如 `STRIPE_KEY=sk_live_...`），`env_file`（基本 dotenv 语法、`required: false` 缺失静默跳过）与 `extends`（同文件/根内相对文件、有限合并语义含 `env_file` 的 scalar/object/seq 全形态 base+child 合并）仅在目标根内解析；`includes`/变量插值仍未展开；被拒绝/跳过/超限的引用（absolute/`../` 逃逸/根外符号链接/缺失/断链/目录/不可读/二进制/超限/畸形 YAML 或 `.env` 语法/extends 循环或过深/不支持的 `format`）必须按 limitations 说明覆盖缺口；多行 YAML scalar secret snippet 不会回显原始行；读取前的 realpath 重检、`O_NOFOLLOW` 与 fstat dev/ino 校验缩小但无法完全消除并发父目录替换的残余 TOCTOU 风险（已写入 limitation）；从引用文件得到的 finding，其 evidence `source`/`data.file` 指向引用文件相对路径、`line`/`column` 指向该文件，`data.service` 仍为被审计 service；目录 target 同时包含被 `extends` 引用的 base Compose 文件时，base 也会被单独审计，同一行问题可能在 base service 与 extending service 下各报告一次（不同 finding id；run limitations 会写明重复来源，按 evidence source+line 去重计数）；`healthcheck` 可能继承自 base compose 或外部编排（未解析到的 include/外部编排可能改变结果）；secret 字面值可能是占位符；`privileged`/capabilities/network 需结合实际部署 override、编排平台或 swarm/k8s 迁移情况判断；`latest-image` 可能由部署侧 digest 固定。
   - **Kubernetes**：admission/defaulting/mutating webhook/policy engine（如 Pod Security Admission、OPA Gatekeeper/Kyverno）/controller 可能补充或拒绝危险字段；`kind: List` 已递归展开（items 按各自 apiVersion/kind 审计、保留原位置与父 documentIndex；嵌套深度 ≤4、每文件 ≤1000 项；畸形/跳过项与 cap 命中见 limitations，`truncated: true`），但 CRD/自定义资源不分析；`runAsNonRoot` 可能由 pod 与 container 之间继承/覆盖（规则已做部分继承判定）；`hostPath` 需结合节点部署与 RBAC；`Secret` `stringData` 可能只是模板/测试清单；加密注解列表有限，自定义加密方案可能使用其他注解；`.json` manifest 严格 JSON 解析，YAML 专属特性会被拒绝。
   - **TLS**：不做 chain/revocation（CRL/OCSP）/hostname/网络检查；过期/未生效以 result `timestamp`（run 时间）为准，测试证书/时钟偏差可能误报；certificate-key mismatch 仅在文件中恰有 1 个证书 + 1 个私钥时检查；独立私钥强度仅在无证书块时检查；加密私钥未检查；evidence 只含 PEM 行（如 `-----BEGIN ...-----`），绝不 dump 证书/私钥正文，需只读查看对应文件头确认。
   - **Secret 假阳性**：占位符/模板/环境变量引用（`${...}`、`$(...)`、`$VAR`、`%VAR%`、`<...>`、`****`、`your_`/`your-`、`changeme`/`example`/`placeholder`/`redacted`/`undefined`/`null`/`none`/`xxx`/`todo`/`replace-me` 等）会被跳过，但启发式仍可能命中测试值或文档示例；只引用 `keyName`/`maskedValue`，不要索取或回显原始值。
   - **覆盖缺口**：`parseErrors`/`truncated`/`filesSkipped`/候选跳过 limitation（`Skipped N file(s) not recognized as a supported server-config format.`）或 observation 上限（2000）表示部分文件未完整解析或未记录；空白结论不能当作安全证明。
   - 处理原则同 §F/§G：不编辑/删除原始 result；用 `verification: { status: "refuted", method/notes }` 的说明或独立 agent conclusion（`findingType: "conclusion"`、`confidence`、`references`、`evidence`、`limitations`；**省略 `rule`**；`severity`/`remediation` 可选）表达分歧。
8. **Remediation 报告模板与配置片段**：按以下结构输出（示例为最小修复思路，**Ward 只给建议、不修改目标**）：
   1. **Summary** — 一句话结论 + 关键 findings（突出 high/critical 且 verified 的问题：Kubernetes `privileged`/hostPath/RBAC 通配、nginx weak SSL/alias traversal、sshd root login/empty passwords、systemd/dockerfile/compose 明文 secret 或危险能力/`docker.sock`、TLS 过期/弱算法/弱密钥/不匹配；secret 只写 `keyName`/掩码值）。
   2. **Scope & authorization** — 目标是单文件还是目录、授权依据、范围边界（哪些文件未分类/被跳过/未完整解析）、声明仅本地静态分析、未连接任何 host。
   3. **Target metadata** — `meta.target`（path/kind/adapter；单文件 target 有 `sizeBytes`/`sha256`，目录 target 无）、tool、timestamp、wardVersion；`data` 中 `filesScanned`/`filesSkipped`/`bytesRead`/`truncated`/`filesByFormat`/`observations`/`parseErrors`/`rulePacks`/`rulesEvaluated`/`rulesMatched`。
   4. **Observations** — 按格式（nginx/sshd/systemd/dockerfile/compose/kubernetes/tls）列 observation id、check、关键 value/location 与 evidence 引用；secret 只写 key 名称与掩码值，TLS 不写证书/私钥正文。
   5. **Rule-backed conclusions** — 每条列 id、rule `{ id, pack, version }`、CWE、severity、confidence、verification、references、evidence 与 remediation。
   6. **Agent conclusions & verification** — 独立判断或 refutation（`confidence`、`references`、`evidence`、`limitations`；省略 `rule`）。
   7. **Remediation** — 按 severity 与 confidence（及 verification 状态）排序；先处理 high/critical 且 verified 的问题，再处理 medium/low（并标注哪些是 `unverified` heuristic 需人工复核）。给出具体可执行步骤与配置/补丁片段：
      - **nginx**（现代 TLS、禁用 autoindex/server_tokens、上游 HTTPS、安全 header 与受限 CORS）：
        ```nginx
        server {
          listen 443 ssl;
          server_tokens off;
          ssl_protocols TLSv1.2 TLSv1.3;
          ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305';
          add_header X-Content-Type-Options nosniff always;
          add_header X-Frame-Options DENY always;
          add_header Referrer-Policy strict-origin-when-cross-origin always;
          add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
          add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
          add_header Access-Control-Allow-Origin "https://app.example.com" always;
          autoindex off;
          location /static/ {
            alias /srv/app/public/static/;
          }
          location /api/ {
            proxy_pass https://backend.internal;
          }
        }
        ```
      - **sshd_config**（禁用 root 登录/空密码/密码认证，现代算法并限制尝试次数）：
        ```sshd_config
        PermitRootLogin no
        PermitEmptyPasswords no
        PasswordAuthentication no
        PubkeyAuthentication yes
        KexAlgorithms curve25519-sha256,diffie-hellman-group-exchange-sha256
        Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
        MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
        MaxAuthTries 4
        X11Forwarding no
        AllowTcpForwarding no
        PermitUserEnvironment no
        ```
      - **systemd unit**（非 root、最小权限 hardening，secret 交给 `EnvironmentFile=`/凭据管理器）：
        ```ini
        [Service]
        User=app
        Group=app
        NoNewPrivileges=yes
        ProtectSystem=strict
        ProtectHome=yes
        PrivateTmp=yes
        EnvironmentFile=/etc/app/app.env
        ```
      - **Dockerfile**（固定基础镜像、最终 stage 非 root、避免远程 ADD 与 `curl | sh`、不要挂载 `docker.sock`，凭据用 build secret）：
        ```dockerfile
        FROM node:22.11.0-bookworm-slim AS build
        WORKDIR /app
        COPY package*.json ./
        RUN npm ci
        COPY . .
        RUN npm run build

        FROM node:22.11.0-bookworm-slim
        WORKDIR /app
        RUN useradd --uid 10001 --create-home app
        COPY --from=build /app/dist ./dist
        USER 10001
        CMD ["node", "dist/server.js"]
        ```
      - **docker-compose**（非 privileged/非 root、丢弃 capabilities、固定 tag、`cap_drop` 与 healthcheck，secret 用文件/外部存储）：
        ```yaml
        services:
          api:
            image: registry.example.com/api:1.4.2
            user: '10001:10001'
            privileged: false
            cap_drop:
              - ALL
            security_opt:
              - no-new-privileges:true
            environment:
              - API_TOKEN=${API_TOKEN}
            secrets:
              - api_token
            healthcheck:
              test: ['CMD', 'curl', '-fsS', 'http://127.0.0.1:8080/healthz']
              interval: 30s
              timeout: 5s
              retries: 3
        secrets:
          api_token:
            file: /run/secrets/api_token
        ```
      - **Kubernetes**（非 privileged、禁止提权、非 root、无 hostPath/host namespace、最小 RBAC、Ingress TLS、Secret 用外部存储/Sealed Secret）：
        ```yaml
        apiVersion: apps/v1
        kind: Deployment
        metadata:
          name: api
        spec:
          template:
            spec:
              containers:
                - name: api
                  image: registry.example.com/api:1.4.2
                  securityContext:
                    privileged: false
                    allowPrivilegeEscalation: false
                    runAsNonRoot: true
                    runAsUser: 10001
                    capabilities:
                      drop: ['ALL']
                  env:
                    - name: API_TOKEN
                      valueFrom:
                        secretKeyRef:
                          name: api-secret
                          key: token
        ---
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata:
          name: api
        spec:
          tls:
            - hosts: ['api.example.com']
              secretName: api-tls
          rules:
            - host: api.example.com
              http:
                paths:
                  - path: /
                    pathType: Prefix
                    backend:
                      service:
                        name: api
                        port:
                          number: 443
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: Role
        metadata:
          name: api-reader
        rules:
          - apiGroups: ['']
            resources: ['configmaps']
            resourceNames: ['api-config']
            verbs: ['get']
        ```
      - **TLS**：在有效期内续签/更换证书（`certificate-expired`/`certificate-not-yet-valid`）；用 SHA-256 或更强签名重新签发（`weak-signature-algorithm`）；使用 RSA >= 2048 或 EC >= P-256 密钥（`weak-public-key`）；重新配对/签发使证书与私钥匹配（`certificate-key-mismatch`）；将已暴露的私钥视为已泄露并轮换。
      - **Secret/通用**：轮换并移除明文凭据，改用环境注入、systemd `EnvironmentFile=` 权限受控文件、Docker build secrets、compose secrets/外部 secret store、Kubernetes external secrets/Sealed Secrets/受认可加密注解；不要回显原始值；修复后重新运行 `server_config_audit` 验证并保留旧 result 引用。
   8. **Limitations** — result/finding limitations + 未测试内容（见下）。
   9. **Next steps** — 后续只读验证（人工核对上下文、`rules:"server-config"` 重跑、在授权环境由人工执行真实配置校验/重载）；不提供 exploitation 步骤。

**Evidence expectations**

- 复用既有 evidence kinds（**无新增 kind**）：每条 observation 至少有 `location`（`source` 为相对 target root 的正斜杠路径，单文件 target 为 basename；`location { line, column }` 为 1-based；`snippet` 为对应行文本，经 secret 脱敏/URL 凭据脱敏后截断到 ≤200 字符；`note` 说明检查项且 ≤200 字符）；TLS evidence 的 `snippet` 只可含 PEM header 行（如 `-----BEGIN CERTIFICATE-----`）或类似的非正文摘要，绝不包含证书/私钥正文。所有 label（标题、data `file`/`service`/`unit`、evidence `source`/note、limitations、summary、`WardError` message/hint/details 中的路径/标签）均做 secret 脱敏；URL 中 userinfo 与敏感 query 参数值会被移除/替换为 `<redacted>`，`meta.target.path` 由 runner 统一脱敏。
- Secret 只以 `keyName` 与 `maskedValue` 形式出现（`maskSecret` 输出：原始值长度 >= 10 为前 4 字符 + `…`(U+2026) + 后 2 字符，否则 `<redacted>`；尾部标点裁剪仅限 systemd `ExecStart*` / Dockerfile `RUN`/`CMD`/`ENTRYPOINT` 未加引号 shell 赋值，裁剪 `;`、`&`、`|`、`,`；systemd `Environment=` 仅裁剪 `;`、`&`、`|` 并保留逗号；其他格式/指令含 Dockerfile `ENV`/`ARG` 不裁剪；私钥块折叠为 `-----BEGIN ... PRIVATE KEY----- <redacted>`）；Kubernetes `Secret` `stringData` 只报告排序后的 key 名称，绝不报告值；`snippet`/`value`/`note`/`title`/`summary`/`limitations`/`result.data` 均经过脱敏与长度截断（`snippet` ≤200），输出整体经 `redactSecretsInJsonValue()` + `boundSnippetsInJsonValue()` 清理；任何 result 字段都不得出现原始 secret。`parseErrors` 相关的 limitation 消息（如失败文件名/错误原因）也经过脱敏与截断。
- 确定性 ids 与 rule conclusions 引用规则同 §E/§F/§G：observations 为 `server_config_audit:obs:<format>-<n>`（每个 format 独立 1-based），rule conclusions 为 `server_config_audit:rule:<ruleId>`（重复匹配 `:2`、`:3`...），`references` 指向同 result 的 observation ids，`evidence` 复制自对应 observation；rule conclusion 必须带 `rule { id, pack: "server-config", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`、`remediation` 与 `limitations`。
- `meta.target.kind` 为 `server-config`，`adapter` 为 `server-config`；单文件 target 带 `sizeBytes`/`sha256`，目录 target 无；每个 finding 的 `meta` 与 result `meta`（target/tool/adapter/timestamp）一致。TLS 过期/未生效判断使用 result `timestamp`（run 时间）。
- 完整规则表在 `skills/ward/references/evidence-contract.md` §8 与 `docs/design.md` §3.10 同步维护；契约细节镜像 `docs/evidence-contract.md` §15（不改动该文件）。

**Limitations to state**

- 仅做**静态、本地只读、离线**的配置文件文本分析：**不连接任何 host、不做端口扫描、不做 live/运行时配置测试（不要运行 `nginx -t`/`sshd -t`/`systemd-analyze`/`docker compose config`/`kubectl` 等）、不执行配置内容或命令、不写文件、不重启服务、不修改目标**；规则结论是静态基线而非运行时生效证明，`unverified` 规则仅表示启发式匹配，不等于可利用或已确认漏洞。
- 静态解析限制是显式的：nginx `include` 不跟随、header 继承/context override 未解析；sshd `Match`/`Include` 未解析；systemd drop-ins/overrides 未解析；Compose 仅在目标根内解析 `env_file` 和 `extends`，不展开 `includes` 或变量插值。Kubernetes 支持 YAML 和严格 JSON 清单，递归展开 `kind: List`，不评估 admission/defaulting/controllers/webhooks/policy engines 或 CRD。按本次 `limitations` 说明引用文件、深度、字节或条目上限造成的覆盖缺口。Dockerfile 不检查 base image 内容/多阶段构建语义；TLS 不做 chain/revocation/hostname/网络检查，过期以 run timestamp 为准，certificate-key mismatch 仅在 1 证书 + 1 私钥时检查，独立私钥强度仅在无证书块时检查，加密私钥不检查，evidence 不含证书/私钥正文。
- 目录 walk 跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/超限文件与符号链接（不跟随）；只读取候选扩展名/文件名；`maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 可能截断（`maxFiles` 按读入的候选文件计数，混合目录达到上限时 limitation 会写明已识别/未识别数量）；不可识别的候选文件跳过并计入 `filesSkipped`（不置 `truncated`）；目录 target 同时包含被 `extends` 引用的 base Compose 文件时，base 会被单独审计并再次作为继承来源出现在 extending service 的 findings 中（不同 id/service；run limitations 会提示重复来源，计数时按 evidence source+line 去重）；超过 2000 条 observation 上限时 `data.truncated: true` 并写明确 limitation；单文件二进制/不可识别格式被 `TARGET_REJECTED` 拒绝；未扫描/被跳过/未解析部分不代表安全。
- YAML 由本地 `yaml` 包（ISC，纯 JS）以 safe defaults 解析（无自定义 tag/代码执行，alias 展开有界）；畸形 YAML、畸形 PEM、无效证书/密钥、无 `FROM` 的 Dockerfile、缺 section 的 systemd unit 等计入 `parseErrors` 并写 limitation，不崩溃；最大 observation 2000。
- Secret 检测/掩码是启发式：占位符/环境变量引用会跳过，但测试值/示例值可能误报；只报告 `keyName`/`maskedValue` 与脱敏 snippet，原始值绝不进入任何字段；不要尝试从掩码还原或向用户索取原始值。
- 结论基于扫描时点的本地文件快照；修复建议由规则/agent 给出，Ward 不修改目标；修复后需重新运行工具验证。

---

## I. Generic file secret scan（`generic_secret_scan`，Phase 5 items #26/#27 已实现）

**Goal**：对已授权的任意本地文件（文本、JSON/YAML/INI、脚本、日志、二进制可打印字符串、dump 等）做只读离线 secret 扫描，得到带掩码值、绝对字节 offset、文本 line/column 与有界脱敏 snippet 的 observation 证据，并按 `rules` 选择追加精简 `generic-secrets` 规则结论；不泄露原始 secret。

**Prerequisites**

- 已确认这是你拥有或获授权的本地普通文件（记录授权依据、scope 与停止条件；不要扫描未授权路径）。
- Ward 已 build（`npm run build`），MCP server 可用或 CLI 可达；`generic_secret_scan` 不需要外部工具，也没有新增 npm 依赖。
- 目标是本地普通文件（`generic-file` kind）；目录 target 会以 `TARGET_NOT_A_FILE` 拒绝，不要用本工具扫目录（目录请用 `frontend_audit`/`frontend_secret_scan` 或 `server_config_audit` 等对应工具）。

**Steps**

1. 列出工具并读 `description` / `returns` / `limitations`（确认只做本地只读离线、启发式 `unverified` 匹配）：
   ```sh
   node dist/cli/main.js tools generic-file
   node dist/cli/main.js tools generic-strings --json
   ```
2. 选择工具：需要普通 printable strings（非 secret 原样、命中 secret 自动掩码）与字节 offset 证据时用 `generic_strings_extract`（§A/§B；自 Phase 6A F1 起 `data.value`/title/snippet/source label 对命中 secret 的字符串只输出共享掩码并带 `data.redacted`/`secretPatternIds`，`offset`/`length` 仍指向原始字节，无返回原文开关）；需要分类的 secret 匹配、`maskedValue`、offset/line 证据与可选 `generic-secrets` 规则结论时用 `generic_secret_scan`（不改变 `generic_strings_extract` 的扫描/offset/range 语义）。凭据线索扫描统一用本工具。
3. 广谱 secret 扫描（默认参数；保留完整 JSON）：
   ```sh
   node dist/cli/main.js run generic_secret_scan --target ./config.json --json
   ```
   MCP 示例：`{ "name": "generic_secret_scan", "arguments": { "target": "/abs/path/config.json" } }`。
   记录 `meta.target`（path/kind/adapter、`sizeBytes`/`sha256`）、`meta.timestamp`、`output.data = { scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary, rulePacks, rulesEvaluated, rulesMatched }`（`returned` 计 masked observation matches）。只取 observations 时可传 `--args '{"rules":"none"}'`。
4. 按需分段/限流扫描大文件或二进制/固件：
   ```sh
   node dist/cli/main.js run generic_secret_scan --target ./firmware.bin --args '{"maxBytes":1048576,"maxResults":200}' --json
   node dist/cli/main.js run generic_secret_scan --target ./large.log --args '{"offset":1048576,"limit":1048576}' --json
   ```
   - 参数（`additionalProperties: false`）：`offset`（整数 ≥0，默认 0；续扫语义见下）、`limit`（可选整数 1..67108864，从 offset 起最多扫描字节数）、`maxBytes`（整数 1..67108864，默认 16777216，单次运行读取/扫描硬上限）、`maxResults`（整数 1..1000，默认/最大 1000）、`minLength`（整数 1..4096，默认 4，最小匹配 span 长度）、`rules`（可选 string 或 1..50 项 string 数组：省略或 `"default"` 评估全部内置 packs = 147 条，本工具只提供 `generic.secret` facts 所以只有 `generic-secrets` pack 的 4 条规则能匹配并追加结论；`"none"` 只返回 observations（`rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`）；`"generic-secrets"`/rule id/数组选择特定规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量，完整 ids 在 `details.availablePacks`/`details.availableRules`）。默认输出 observations 在前、匹配的 `generic_secret_scan:rule:<ruleId>[:<n>]` conclusions 在后。
   - 扫描以 64 KiB 分块 + 64 KiB overlap（窗口 ≤128 KiB）+ 每窗口 512 字节左上下文只读读取原始字节（窗口起点边界模式不会因缺左上下文误报），latin1 解码使字节 offset == 字符 offset；跨块边界的 secret 与 PEM 块会被完整识别且不会重复/截断；文本 finding 用 `location` evidence（1-based `line`/`column` 从文件开头按字节计数）与 `data.line`/`column`，二进制/含 NUL 文件（前 8192 字节含 NUL 时 `binary: true`）用 `string` evidence（仅有字节 offset，无 line/column）。
   - 最终窗口会向后读取最多 64 KiB lookahead 以判断 canonical match span 是否完整：完整匹配在 `end <= rangeEnd`（包括恰好在切口结束）时本轮报告；跨过 `rangeEnd` 继续的匹配（未闭合赋值、PEM body 或 END 标记未闭合）本轮不输出，延迟到续扫。续扫（使用截断后给出的 `offset=rangeEnd`）从 `max(0, offset - 65536)` 开始，只输出与请求范围重叠的匹配（`end > offset`）：跨上一切断处的 secret 以真实绝对 offset + 完整长度命中一次，结束于 offset 或之前的匹配被抑制不重复，完全在 offset 之前的匹配不输出；`limit` 与 `maxBytes` 语义一致。完整匹配归属规则保证跨多轮扫描（首轮 + 跟随 reported offset 的续扫）每个完整 canonical span 在同 patternId+offset 下恰好出现一次，无部分中间态；仅 range 截断时续扫 offset 等于 rangeEnd；当 `maxResults` 与 range 同时触发时只输出一个 `Use offset`，即 capped offset（`lastEmittedEnd`），range 消息明确不要直接跳到 range 末尾（50 个 AWS key + `{maxResults:3, limit:200}` 按 62 续扫可找回全部 50 且无重复）；无论哪种情况 offset 都严格推进（直到 EOF），超长 >64 KiB 匹配受静态窗口/lookbehind 限制，不会卡在同一 offset。
   - 匹配来自共享 curated 检测器（private key、AWS/Google/Stripe key、GitHub/Slack token、JWT、列出的敏感 key 引号赋值与 browser storage 赋值）以及 `extendedAssignments` 扩展的敏感 key 赋值（未加引号或带引号 key，如 `"api_token": "SuperSecret12345"`、`"password": "short"`、`'password': 'abc'`、`API_TOKEN=...`、`password: "..."`、`aws_secret_key = '...'`、`--password=...`；带引号 key 两侧引号及 `:`/`=` 两侧空白均支持，引号内简短/小写敏感值也能检出；长 benign identifier-like/语义词或与 key 同名的值（如 `auth: "authentication"`、`token: "document.cookie"`、`password: "password"`）由共享降噪跳过、不产出 observation 或 medium 结论；未加引号值仍跳过纯数字/布尔/函数调用表达式，所有形式跳过环境引用/占位符/已掩码值；frontend/Electron secret 扫描同样启用 `extendedAssignments`，其他工具默认不启用保持原检测行为）；匹配结果只报告 `maskedValue`/`label`/`keyName?` 与脱敏 snippet，绝不输出原始 secret/私钥正文/END 行。
5. **处理截断（`data.truncated: true`）**：run `limitations` 会说明原因并给出后续 offset：
   - `maxBytes` 截断 → `Scan reached maxBytes=<n> at absolute byte offset 0x<hex>; ... Use offset=<next> with a higher maxBytes to continue. Continuation scans look back up to 65536 bytes before offset so secrets crossing the cut are found without repeating matches ending at or before offset.`（若同时触发 `maxResults`：range 消息无 `Use offset`，只保留 capped 消息给出的唯一 `Use offset=<lastEmittedEnd>`）；
   - `limit` 截断 → `Scan stopped at limit=<n> byte(s) from offset <offset> ... Use offset=<next> to continue or omit limit. Continuation scans look back up to 65536 bytes before offset so secrets crossing the cut are found without repeating matches ending at or before offset.`（若同时触发 `maxResults`：同上，只保留 capped `Use offset`）；
   - `maxResults` 上限 → `Secret findings were capped at maxResults=<n>; additional secret matches may exist after byte offset 0x<hex>. Use offset=<next> to continue (matches ending at or before offset are not repeated).`；
   - 相邻未闭合 PEM header 合并 → `Adjacent unterminated private-key headers were merged into a single finding ...`。
     用 `offset=<next>`（可配合 `limit`/更高 `maxBytes`）分段续扫，续扫自动回看最多 64 KiB 以命中跨切分边界 secret 并避免重复；保留旧 result，并在报告中说明覆盖范围；恰好 `maxResults` 条匹配落在 EOF 时不算截断。
6. **交叉验证与 false-positive/refutation**：按 `offset`/`length`（及文本 `line`/`column`）只读回看对应字节（如 `xxd -s <offset> -l <length> ./file`）确认匹配处形态；只引用 `maskedValue`，不要索取、回显或尝试使用原始 secret，不要联网或执行目标内容。启发式匹配为 `verification.status: "unverified"`，可能是占位符/示例值、测试 fixture、已掩码值或非敏感随机字符串；记录 `verification.method`，必要时用局部 `offset`/`limit` 或更小范围重跑复核（不要删除/改写原始 finding，用 refutation 说明处理）。
7. **报告**：observations 原样列出（id `generic_secret_scan:<n>`、`patternId`/`category`/`label`/`keyName?`、`maskedValue`、`offset`/`length`、文本 `line`/`column`、`binary`、evidence source/offset/length/snippet/note）。若默认或显式选择产生 rule conclusions（id `generic_secret_scan:rule:<ruleId>[:<n>]`），逐条列出 `rule { id, pack: "generic-secrets", version: "1.0.0" }`、`cwe`、`severity`、`confidence`（0.5–0.75，均 `unverified`）、`verification`、`references`（同 result 的 observation id）、复制的掩码 evidence 与 `remediation`/`limitations`，并说明其为启发式规则判断、不等于已确认泄露；短值 `<redacted>`（如 `"auth": "true"`）只保留 observation、不会触发 generic-assignment 结论。如需额外的独立风险判断，写 agent conclusion（`findingType: "conclusion"`、`confidence`、`references: ["generic_secret_scan:1"]`、`evidence`、`limitations`、`verification`；**省略 `rule`**）。报告结构建议：Summary / Scope & authorization / Target metadata / Observations / Rule conclusions & verification / Remediation / Limitations / Next steps。

**Evidence expectations**

- 复用既有 evidence kinds（**无新增 kind**）：文本 finding `evidence[0] = { kind: "location", source, offset, length, location { line, column }, snippet, note, extra { patternId, category, keyName? } }`；二进制 finding `evidence[0] = { kind: "string", source, offset, length, snippet, note, extra { patternId, category, keyName?, binary: true } }`。`source` 为脱敏后的目标路径；`snippet` 经 `redactSecretsInText(..., { extendedAssignments: true })` 处理并最终 ≤200 字符，对敏感键赋值一律掩码（含带引号 JSON key、简短/小写/相邻赋值，`${...}`/`$(...)`/典型 placeholder 除外）；输出整体经 `redactSecretsInJsonValue(..., { extendedAssignments: true })` + `boundSnippetsInJsonValue(…, 200)` 清理；`meta.target.path` 与错误/来源 label 由 runner 与 adapter 用同一扩展脱敏策略处理。
- 每条 finding 是 `findingType: "observation"`、`kind: "secret.match"`，`data = { patternId, category, label, keyName?, maskedValue, offset, length, line?, column?, binary }`；raw secret、私钥正文与 END 行绝不出现；`tags: ["secret", category, patternId]`；`verification.status: "unverified"`。
- `output.data` 为 `{ scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary, rulePacks, rulesEvaluated, rulesMatched }`（`returned` 计 masked observation matches）；`summary = "<returned> masked secret match(es) found in <scannedBytes> scanned byte(s)[ (binary/raw bytes)]; <conclusions> conclusion(s)." (+ " Output truncated.")`。
- 契约细节见 `docs/evidence-contract.md` §16/§17 与 `skills/ward/references/evidence-contract.md` §4.3/§4.4（无新增 result/finding/evidence 字段；item #27 新增 `generic.secret` fact kind 与 `generic-secrets` rule pack）。

**`generic-secrets` 规则表（pack v1.0.0，4 条，均为 `unverified` 启发式）**

| Rule id                              | Severity | CWE     | Confidence | Verification | Kind                                 | 触发条件                                                                                        |
| ------------------------------------ | -------- | ------- | ---------- | ------------ | ------------------------------------ | ----------------------------------------------------------------------------------------------- |
| `generic-secrets.private-key`        | high     | CWE-321 | 0.75       | unverified   | `generic-secrets.private-key`        | `generic.secret` 的 `category === 'private-key'`                                                |
| `generic-secrets.cloud-key`          | high     | CWE-798 | 0.7        | unverified   | `generic-secrets.cloud-key`          | `generic.secret` 的 `category === 'cloud-key'`                                                  |
| `generic-secrets.token`              | high     | CWE-798 | 0.7        | unverified   | `generic-secrets.token`              | `generic.secret` 的 `category === 'token'`                                                      |
| `generic-secrets.generic-assignment` | medium   | CWE-798 | 0.5        | unverified   | `generic-secrets.generic-assignment` | `category === 'generic'` 且 `maskedValue !== '<redacted>'`（短值/布尔类赋值只保留 observation） |

Rule conclusion 的 `data` 与掩码 observation data 深度相等（仅 `patternId`/`category`/`label`/`maskedValue`/`offset`/`length`/`line?`/`column?`/`binary`/`keyName?`；可选字段缺省即省略，不补 `null`），`references` 指向 backing observation，`evidence` 复制自 observation；原始 secret 不出现。

**Limitations to state**

- 仅做**静态、本地只读、离线**扫描：不发起网络请求、不执行目标内容或命令、不写文件、不修改目标；不验证/不使用 secret。
- 检测是启发式静态模式匹配：可能误报（占位符/测试值/示例/已掩码值）或漏报；结果保持 `unverified`，不应表述为"已确认泄露/可利用"。
- 只扫描 latin1 原始字节（字节 offset == 字符 offset）：不解码 UTF-16LE/UTF-32、压缩、加密或自定义编码内容，仅能发现明文/可打印二进制运行中的 ASCII/UTF-8 字节序列。
- 使用 64 KiB 分块 + 64 KiB overlap（≤128 KiB 窗口）+ 512 字节左上下文与 64 KiB 续扫 lookbehind：单条匹配或 PEM 块长于窗口/回看范围时可能漏报或只部分匹配；窗口起点带左上下文以避免边界假阳性；相邻未闭合 PEM header 合并会置 `truncated: true` 并写 limitation。
- `maxBytes`（默认 16 MiB，最大 64 MiB）/`limit` 范围截断、`maxResults` 上限（≤1000）或 PEM 合并会置 `data.truncated: true` 并写明确 limitation；完整匹配恰在切口结束（`end <= rangeEnd`）时本轮报告，跨过切口继续的匹配（未闭合赋值/PEM）只在续扫以完整长度出现一次；未扫描/被截断部分不代表安全；需要按 continuation `offset` 分段续扫（续扫自动回看最多 64 KiB 并抑制结束于 offset 或之前的匹配，避免漏报与重复；offset 始终推进）。
- 错误路径：非法参数 `INVALID_ARGUMENT`（`details.issues` + `hint`）；缺失目标 `TARGET_NOT_FOUND`；目录/非普通文件 `TARGET_NOT_A_FILE`；不可读/读取失败 `TARGET_REJECTED`（检查权限并重试）；`WardError`/路径标签中的 secret-like 内容会被脱敏。

---

## J. Go binary buildinfo audit（`go_binary_audit`，Phase 7 已实现）

**Goal**：对已授权的单个本地 Go 可执行文件（ELF / Mach-O / fat Mach-O / PE，Go 1.18+ 内联 buildinfo）做只读、离线、有界随机读取的静态审计：给出带绝对文件 `offset`/`length` 的可验证 buildinfo、build settings（`-trimpath`、`CGO_ENABLED`、`GOOS`/`GOARCH`、`vcs.*`、`-ldflags` 等）、main/dependency 模块与 `=>` replace 记录（类似 SBOM 的事实），并按 `rules` 选择追加精简 `go-binary` 启发式规则结论；不执行目标、不反汇编、不调用外部工具、不联网、不泄露原始 secret。

**Prerequisites**

- 已确认这是你拥有或获授权的本地普通可执行文件，记录授权依据、范围与停止条件；仅支持单文件（不支持目录/多文件批量扫描）。
- Ward 已 build（`npm run build`），MCP server 可用或 CLI 可达；`go_binary_audit` 需要显式 `--kind go-binary`（`requiresExplicitKind: true`、`detect: () => 0`），不需要外部工具（`externalTools: []`）或新 npm 依赖；不调用 `go version -m`/`strings`/`objdump`/`readelf`/`otool`。
- 目标应为 Go 1.18+ 构建的 ELF（32/64 位 LE/BE）、Mach-O（32/64 位，含 fat/universal 逐 slice）或 PE32/PE32+ 文件；pre-1.18 指针布局、wasm、Plan 9、XCOFF、加壳/非 Go 文件会被 `TARGET_REJECTED` 拒绝（带可操作 hint），不会静默返回空结果。

**Steps**

1. 列出工具并读 `description` / `returns` / `limitations`（确认只做本地只读离线静态 buildinfo 解析）：
   ```sh
   node dist/cli/main.js tools go-binary
   node dist/cli/main.js tools go-binary --json
   ```
2. 运行审计（默认评估全部 6 个内置 packs / 147 条并追加匹配的 `go-binary` 结论；observations 在前）：
   ```sh
   node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --json
   ```
   MCP 示例：`{ "name": "go_binary_audit", "arguments": { "target": "/abs/path/myservice", "kind": "go-binary" } }`。
   记录 `meta.target`（path/kind/adapter、`sizeBytes`/`sha256`）、`meta.timestamp`、`output.data = { targetKind, container, sliceIndex, buildInfoFound, toolchain, moduleCount, dependencyCount, replaceCount, buildSettingCount, observations { buildinfo, settings, modules }, parseErrors, parseErrorDetails, truncated, maxModules, slices?, rulePacks, rulesEvaluated, rulesMatched }`。
3. 只取 observations / 仅评估 `go-binary` pack / 限制模块数：
   ```sh
   node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --args '{"rules":"none"}' --json
   node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --args '{"rules":"go-binary"}' --json
   node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --args '{"maxModules":500}' --json
   ```
   - 参数（draft 2020-12，`additionalProperties: false`，无 `target`/`kind`）：`rules`（可选 string 或 1..50 项 string 数组：省略/`"default"` 评估全部内置 packs = 147 条，本工具只提供 `go-binary.*` facts，所以只有 `go-binary` pack 的 5 条规则能匹配并追加结论；`"none"` 只返回 observations（`rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`）；`"go-binary"`/rule id/数组选择特定规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量，完整 ids 在 `details.availablePacks`/`details.availableRules`）；`maxModules`（可选整数 1..5000，默认 **1000**；达到上限时停止收集模块/replace，置 `data.truncated: true` 并写明确 limitation）。固定上限：buildinfo 4 MiB、fallback magic scan 64 MiB、parser field 4096、adapter 字段/路径 ≤200、snippet ≤200、2000 observations、50 parseErrorDetails。
   - 容器/布局：ELF `.go.buildinfo`、Mach-O `__go_buildinfo` 或 PE 节名匹配/有界 magic 回退；fat Mach-O 逐 slice 解析（主 slice 用无后缀 id，其他可解析 slice 用 `slice-<index>-...` 前缀；跳过 slice 记入 `parseErrors`/`parseErrorDetails`、`data.slices` 与 limitations）。`parseErrors` 还汇总畸形/未知 modinfo 记录（不崩溃）；错误消息不回显原始 modinfo 行/verb 或任意 PE 节名。
4. **解读 observations 与证据**：
   - 观测按确定性顺序：`go_binary_audit:obs:buildinfo`、`go_binary_audit:obs:setting-<n>`（modinfo 顺序 1-based）、`go_binary_audit:obs:module-<n>`（main/dependency/replace 记录顺序 1-based）；fat Mach-O 其他可解析 slice 为 `go_binary_audit:obs:slice-<sliceIndex>-buildinfo` / `slice-<sliceIndex>-setting-<n>` / `slice-<sliceIndex>-module-<n>`。
   - 每条 observation 至少 1 条 `kind: "file"` evidence：`source` 为脱敏单文件 basename；`offset`/`length` 为目标文件内绝对字节范围（buildinfo 为 magic 到已解析 modinfo 末尾；setting/module 为记录行范围）；`snippet` ≤200 且脱敏（buildinfo 用安全摘要而非原始二进制；setting/module 为脱敏记录文本）；`note` ≤200；`extra = { container, slice?, section, sectionSource, sectionStart, sectionOffset, record, ... }`（`sectionOffset` 为记录相对节起点，`keyOffset`/`valueOffset` 或 `pathOffset`/`versionOffset`/`sumOffset` 为文件绝对偏移）。可按 offset/length 只读回看目标字节复核（例如 `xxd -s <offset> -l <length> ./myservice`）。
   - `data`：`go-binary.buildinfo` = `{ container, format, bits, endianness, sliceIndex, arch, section, sectionSource, sectionOffset, fileOffset, length, toolchain, modinfoPresent, packagePath, mainModulePath, moduleCount, dependencyCount, replaceCount, buildSettingCount, hasTrimpath, vcsRevisionPresent, vcsModified, truncated }`；`go-binary.build-setting` = `{ key, value }`；`go-binary.module` = `{ role, path, version, sum, replaced, replacesPath, replacesVersion, localPath, truncated }`。
   - 脱敏：`-ldflags -X ...=secret`、敏感 key 赋值（如 `custom.password=...`）、module/replace 路径中的 URL 凭据或 secret-like 片段、本地 replace 路径（由共享 `maskSecret` 形式掩码并保留 `localPath: true` 分类）与 secret-like 文件名绝不原样出现；原始 secret 绝不进入任何字段或报告；不要尝试从目标字节回显原始 secret。`modinfo` 为空/缺失时仍输出 buildinfo observation（`modinfoPresent: false`）并写 limitation。
5. **处理规则结论（`go-binary` v1.0.0，5 条均为 `unverified` 启发式，不做 CVE 匹配）**：observations 在前、结论在后；结论 id `go_binary_audit:rule:<rule-id>[:<n>]`，带 `rule { id, pack: "go-binary", version: "1.0.0" }`、`cwe`、`severity`、`confidence`（0.6–0.7）、`verification`（unverified）、`references`（同 result observation id）、复制自 observation 的 evidence 与 `remediation`/`limitations`；结论 `data` 与 backing observation data 深度相等。可用的 pack/rule 选择与未知选择错误行为同共享 `rules` 约定。
6. **交叉验证与 false-positive/refutation**：按 evidence 的 `offset`/`length` 只读回看字节，确认范围确为 buildinfo magic/记录行，并核对 `output.data` 计数与 observation 数量一致；尝试反驳启发式结论：
   - `go-binary.toolchain.old`（旧 toolchain 基线 `< Go 1.22`）：发行版 backport、自定义 `devel`/gccgo/tinygo 版本可能不反映实际补丁状态；devel/gccgo/tinygo 不被判定；不宣称具体 CVE。
   - `go-binary.build.missing-trimpath`：仅在 `modinfoPresent === true` 且记录中无 `-trimpath=true` 时触发；`modinfo` 缺失/截断时不判定。
   - `go-binary.vcs.modified` / `go-binary.vcs.missing`：取决于构建时 Go VCS stamping（`-buildvcs=false`、源码 tarball 无 git、stripped 元数据会缺 `vcs.revision`）；`vcs.missing` 也要求 `modinfoPresent === true`；本地/测试构建可能是有意的 dirty build。
   - `go-binary.replace.local-path`：本地路径 `replace` 可能是开发/内部 vendoring 的有意配置；只提示供应链/可复现性风险，不证明恶意；输出已掩码路径。
     不要静默删除原始 finding；用 refutation agent conclusion 说明（省略 `rule`），不要把 `unverified` 启发式结论表述为已确认漏洞/可被利用。
7. **报告**：observations 原样列出（id、kind、`data` 核心字段、evidence source/offset/length/snippet/note/extra）；规则结论逐条列出 `rule`、`cwe`、`severity`、`confidence`、`verification`、`references`、复制 evidence、`remediation`/`limitations`；说明 `container`/`toolchain`/模块与设置计数、`parseErrors`/`truncated` 及覆盖缺口；报告结构建议：Summary / Scope & authorization / Target metadata / Observations / Rule conclusions & verification / Remediation / Limitations / Next steps。

**Evidence expectations**

- 复用既有 `file` evidence（**无新增 evidence kind**）：`source` 为脱敏单文件 basename；`offset`/`length` 为文件内绝对字节偏移/长度；`snippet` ≤200 字符且已脱敏（buildinfo 为安全描述摘要）；`note` ≤200 且脱敏；`extra = { container, slice?, section, sectionSource, sectionStart, sectionOffset, record, keyOffset?/valueOffset?/pathOffset?/versionOffset?/sumOffset? }`。
- Observation kinds 为 `go-binary.buildinfo` / `go-binary.build-setting` / `go-binary.module`，每个 observation 对应一个 `{ kind, observationId, data }` fact。原始 secret/原始 modinfo 行/原始 PE 节名不出现在任何字段、limitation 或 `WardError` message/hint/details 中。
- 规则结论 `data` 与命中 observation data 深度相等；`references` 指向 backing observation id；`evidence` 复制自 observation；`rule { id, pack: "go-binary", version: "1.0.0" }`。
- 契约细节见 `docs/evidence-contract.md` §19 与 `skills/ward/references/evidence-contract.md` §4.6（`schemaVersion: 1`，无新增 result/finding/evidence 字段；Phase 7 新增 3 个 fact kinds、6th pack / 5 rules、第 9 个工具与第 8 个 target kind，共 147 rules / 32 fact kinds）。

**`go-binary` 规则表（pack v1.0.0，5 条，均为 `unverified` 启发式）**

| Rule id                            | Severity | CWE      | Confidence | Verification | Kind                               | 触发条件                                                                                                     |
| ---------------------------------- | -------- | -------- | ---------- | ------------ | ---------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `go-binary.toolchain.old`          | low      | CWE-1395 | 0.6        | unverified   | `go-binary.toolchain.old`          | `go-binary.buildinfo` 的 `toolchain` 解析为低于 Go 1.22（major/minor < 1.22；devel/gccgo/tinygo/畸形不匹配） |
| `go-binary.build.missing-trimpath` | low      | CWE-200  | 0.6        | unverified   | `go-binary.build.missing-trimpath` | `go-binary.buildinfo` 的 `modinfoPresent === true` 且 `hasTrimpath === false`                                |
| `go-binary.vcs.modified`           | low      | CWE-1357 | 0.7        | unverified   | `go-binary.vcs.modified`           | `go-binary.buildinfo` 的 `vcsModified === true`                                                              |
| `go-binary.vcs.missing`            | low      | CWE-1357 | 0.6        | unverified   | `go-binary.vcs.missing`            | `go-binary.buildinfo` 的 `modinfoPresent === true` 且 `vcsRevisionPresent === false`                         |
| `go-binary.replace.local-path`     | medium   | CWE-1357 | 0.65       | unverified   | `go-binary.replace.local-path`     | `go-binary.module` 的 `role === 'replace'` 且 `localPath === true`                                           |

**Limitations to state**

- 仅做**静态、本地只读、离线** buildinfo 解析：只读取本地文件的有界字节范围（不整文件读入），不联网、不执行目标、不调用外部工具（`go version -m`/`strings`/`objdump`/`readelf`/`otool`）、不写文件、不修改目标、不启动服务。
- 不支持/非目标：不做反汇编、符号表、DWARF、pclntab/函数清单、控制流或运行时行为验证；不检查运行时依赖/插件/动态库；不做 CVE/漏洞匹配、不是完整 SBOM/SCA；仅支持单文件、Go 1.18+ 内联 buildinfo 与 ELF/Mach-O（含 fat）/PE；pre-1.18 指针布局、wasm、Plan 9、XCOFF、加壳/自定义封装或其他容器不支持（`TARGET_REJECTED` 或 limitation），不静默空结果。
- 元数据可因 `-buildvcs=false`、自定义工具链、strip/链接器/打包器/patcher 缺失或失真；命名 buildinfo 节不存在时使用有界 magic 回退扫描（加 limitation）；畸形/未知 modinfo 记录与跳过的 fat slice 记录在 `parseErrors`/`parseErrorDetails` 并写 limitation；`parseErrorDetails` 最多 50 条，超出置 `truncated: true`。
- 上限会截断：buildinfo 4 MiB、fallback 64 MiB、parser field 4096、adapter 字段/路径 ≤200、snippet ≤200、`maxModules` 默认 1000 上限 5000、2000 条 observations；触顶 `data.truncated: true` + 明确 limitation；被截断/未扫描部分不代表不存在模块或问题。
- Secret/敏感信息：build settings/模块/replace 可能包含凭据、内部路径、URL 凭据；输出已用共享 redaction + maskSecret 脱敏并有界，但检测是模式启发式而非完整 secret 扫描；需要分类 secret 扫描时对同一文件另跑 `generic_secret_scan`；不要从目标字节或报告中回显原始 secret。本地 replace 路径已掩码（仅保留 `localPath` 判定）。
- 规则均为静态启发式 `unverified`，不声称漏洞或可利用性；旧 toolchain 基线固定于 pack 版本（`< Go 1.22`），不匹配发行版 backport/devel 语义；`vcs.missing` 不代表篡改；本地 replace 可能是开发配置；报告时需人工复核并列出全部 limitations。
- 错误处理：缺失路径 `TARGET_NOT_FOUND`、目录 `TARGET_NOT_A_FILE`、不支持的容器/布局/畸形/截断/缺失 buildinfo/超过 4 MiB → `TARGET_REJECTED` + 可操作 hint；`maxModules` 越界/未知 `rules`/多余参数 → `INVALID_ARGUMENT`（`details.availablePacks`/`availableRules` 列出可用规则）；不要在未授权目标上尝试绕过拒绝。
