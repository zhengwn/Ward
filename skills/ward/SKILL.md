---
name: ward
description: Ward 是一个面向 coding agents 的 evidence-first 安全分析工具包（MCP server + CLI）。当你需要对**已获授权**的本地目标文件/目录、本地 Web frontend/Electron 产物或**已获授权的站点 URL** 做只读安全分析时加载本技能：未知二进制/样本 triage、CTF 题目、strings 与 offset 证据提取、任意本地文件 masked secret 扫描（`generic_secret_scan`）、端点/凭据线索排查、授权 website 安全基线审计（HTTP headers/CORS/cookies/暴露指标/TLS 基线）、本地 Web frontend 审计（secrets/source maps/.env/debug/依赖/unsafe patterns/SRI/CSP，`frontend_audit`/`frontend_secret_scan`）、本地 Electron 审计（webPreferences/CSP/contextBridge/navigation/openExternal/cert/autoUpdate/secrets，`electron_audit`）、本地 server 配置静态基线审计（nginx/sshd_config/systemd/Dockerfile/docker-compose/Kubernetes YAML/PEM TLS，`server_config_audit`）、本地 Go 二进制静态审计（ELF/Mach-O/fat Mach-O/PE 内联 buildinfo/模块/replace/构建设置，`go_binary_audit`）、规则结论解读与 remediation 报告。不适用于未授权访问、DRM/license/anti-cheat 绕过、漏洞利用或任何缺乏授权的目标。
---

# Ward — Agent Skill

Ward 是 "REA for security"：Layer 1 是 MCP tool surface 与 CLI，Layer 2 是本技能（方法论），Layer 3 是 evidence contract（`ToolRunResult`）。你的工作不是"跑一个工具然后猜"，而是**先确认授权、再取证、再交叉验证、最后带引用地下结论**。

Phase 2 起 Ward 包含独立的纯规则层（`src/rules/`）：collection 工具只产出 `findingType: "observation"`；可选的 rule-scan 工具（`website_audit` / `website_tls_audit` / `frontend_audit` / `frontend_secret_scan` / `electron_audit` / `server_config_audit` / `generic_secret_scan` / `go_binary_audit`）收集 observation 与 normalized facts 后，通过 `evaluateRules` 在同一 result 中追加带 `rule: { id, pack, version }` 的 rule-backed `findingType: "conclusion"`。内置规则包为 `website`（43 条，v1.1.0）、`frontend`（17 条）、`electron`（25 条）、`server-config`（53 条）、`generic-secrets`（4 条）与 `go-binary`（5 条），共 6 个 pack、147 条规则；fact kinds 共 32 种（`FACT_KINDS`）。Agent/analyst 自己写的 conclusion **必须省略 `rule`**，不得伪造 rule 元数据；conclusion 可带 `severity`（`info|low|medium|high|critical`）与 `remediation`（`{ summary, steps?, links? }`）。

Phase 3 Option B 起新增本地只读、离线的前端/Electron 工具（`frontend` adapter：`web-frontend` / `javascript-bundle`；`electron` adapter：`electron-app` / `asar-archive`）。它们只做本地磁盘只读访问：**不发起网络请求、不执行目标 JavaScript、不启动应用、不把 ASAR 解包落盘**；所有 secret 值仅以掩码形式出现（原始值绝不进入 evidence/data/summary/limitations）。

Phase 4 Option C 起新增本地只读、离线的 server 配置静态基线审计（`server-config` adapter：target kind `server-config`，`source: "path"` 可为单个普通文件或目录；tool `server_config_audit`；rule pack `server-config` 53 条规则；7 种格式 nginx / sshd_config / systemd unit / Dockerfile / docker-compose / Kubernetes YAML/JSON / PEM TLS cert/key）。它只做静态文件文本分析：**不连接任何 host、不做端口扫描、不做 live/运行时配置检查或配置测试、不写文件、不执行命令/配置内容**；配置 secret（密码/token/API key/私钥/环境变量值）仅以 `keyName` + `maskedValue` 形式出现，原始值绝不进入任何字段；Docker Compose / Kubernetes YAML 用本地 `yaml` 包（ISC，纯 JS，safe defaults，无自定义 tag 或代码执行，alias 展开有界）解析。契约仍为 `schemaVersion: 1`，不新增 evidence kind 或 finding/result 字段。

Phase 5 item #28 起 server-config B-MVP 在不改变当时的契约/计数（`schemaVersion: 1`、53 条 server-config 规则、当时 5 packs / 124 条规则、29 种 fact kind；Phase 6B-2 后 5 packs / 142 条，Phase 7 后 6 packs / 147 条）的前提下加深静态解析：Docker Compose 在**目标根内**解析 `env_file`（string/list/object 的 path 形态，基本 dotenv 语法：注释、空行、`KEY=VALUE`、`export ` 前缀、单/双引号与简单未加引号值；object `required: false` 缺失文件静默跳过，仅输出 `keyName`/`maskedValue`）与 `extends`（同文件 service 或相对 Compose 文件，有限合并语义：mapping 深合并、`environment` 按 key 合并、`env_file`/`volumes`/`ports` 等 Additive 键将 scalar/object/sequence 所有形态规范化为 item 并按 base+child 合并；保留引用文件 provenance：`data.file`/evidence source 为引用文件相对路径、`service` 仍为被审计 service；多行 YAML scalar secret 的 snippet 掩码整个折叠值，无法对齐时回退为 masked 占位、绝不回显原始行文本），安全边界为只读且严格限制在目标根内（absolute、`../` 逃逸、realpath 解析到根外的符号链接在读取内容前拒绝；缺失/断链/不可读/目录/二进制/超限/畸形引用跳过并写 limitation；`extends` 循环/深度上限 `MAX_COMPOSE_EXTENDS_DEPTH=8`；引用文件/字节上限 `MAX_COMPOSE_REFERENCED_FILES=32`、`MAX_COMPOSE_REFERENCED_FILE_BYTES=262144`、`MAX_COMPOSE_REFERENCED_TOTAL_BYTES=1048576`，超限 `data.truncated: true` + limitation；读取前重检 realpath、open 使用 `O_NOFOLLOW` 并校验 fstat dev/ino；因 Node.js 无 `openat`/dirfd 相对打开，并发父目录符号链接替换的残余 TOCTOU 风险已在 limitation 中声明；单文件 target 的引用根为所在目录）；Kubernetes 递归展开 `kind: List`（items 按各自 `apiVersion`/`kind` 审计、保留原位置与父 `documentIndex`，嵌套深度 ≤ `MAX_KUBERNETES_LIST_NESTING_DEPTH=4`、每文件最多 `MAX_KUBERNETES_LIST_ITEMS=1000` 项，畸形/跳过项写 limitation，超限 `data.truncated: true`），并支持严格 JSON 解析的 `.json` Kubernetes manifest（非 Kubernetes JSON 跳过；Kubernetes JSON 文件名畸形 JSON 保持 kubernetes 分类并计 `parseErrors`；拒绝 YAML 专属特性）。

Phase 5 item #26 起在现有 `generic-strings` adapter / `generic-file` target kind 上新增 `generic_secret_scan`（不新增 target kind；`generic_secret_scan` 不改变 `generic_strings_extract` 的扫描/offset/range 语义，而 `generic_strings_extract` 自 Phase 6A F1 起默认 secret-aware 掩码、原始 secret 绝不进入结果；item #27 起它同时是 rule-scan 工具，接受 `rules` 并可从 `generic-secrets` 规则包产出结论）：对任意本地文件（文本、JSON/YAML/INI、脚本、日志、二进制可打印字符串、dump）做只读离线 secret 扫描（共享 curated patterns + `extendedAssignments` 的引号/未加引号敏感 key 赋值，如 `API_TOKEN=...`），使用有界 64 KiB 分块 + 64 KiB overlap（窗口 ≤128 KiB，另加 512 字节左上下文防止窗口起点误报）以覆盖跨块边界的 secret/PEM 块；最终窗口会向后多看最多 64 KiB lookahead：完整 canonical 匹配恰好在切口结束（（end <= rangeEnd））时在本轮报告，跨过切口的未完整匹配（赋值中途/PEM body 或 END 标记未闭合）延迟到续扫，绝不输出部分中间态；续扫（仅 range 截断时 `offset=rangeEnd`；若 `maxResults` 与 range 同时触发，只给出唯一的 capped offset 即 `lastEmittedEnd`，range limitation 不带冲突的 `Use offset` 且提示不要直接跳到 range 末尾）会向前回看最多 64 KiB 以真实绝对 offset + 完整长度报告一次，并抑制结束位置 ≤ offset 的匹配以避免重复（扫描链上每个 patternId+offset 恰好一次；续扫 offset 始终推进，保证进展；超过 64 KiB 窗口/lookbehind 的超长 span 由静态 limitation 说明）。extended 敏感键赋值支持未加引号或带引号的 key（JSON/YAML/Python 风格 `"api_token": "..."`、`"password": "short"`、`'password': 'abc'`，`:`/`=` 两侧可有空白），引号内简短/小写敏感值也能检出，但长 benign identifier-like/语义枚举词或与 key 同名的值（如 `auth: "authentication"`、`token: "document.cookie"`、`password: "password"`）由共享降噪滤除（避免 `auth: "authentication"` 产生 medium 结论）。输出带掩码 `maskedValue`、绝对字节 `offset`/`length`、文本 1-based `line`/`column`、有界 ≤200 字符脱敏 snippet 的 `secret.match` observation（文本 `location` evidence、二进制 `string` evidence，`verification.status: "unverified"`）；snippet/输出/`source`/`meta.target.path`/错误路径的脱敏对所有敏感键赋值一律掩码（包括带引号 JSON key、简短/小写值/相邻赋值，`${...}`/`$(...)`/典型 placeholder 除外），原始 secret 绝不进入任何字段。`output.data = { scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary, rulePacks, rulesEvaluated, rulesMatched }`；`maxBytes`/`limit` 范围截断、`maxResults` 上限（≤1000）或相邻未闭合 PEM header 合并会置 `truncated: true` 并写 limitation（带后续 `offset` 及续扫 lookbehind/不重复语义）；参数 `offset`（默认 0，续扫语义同上）、`limit`（可选 1..67108864）、`maxBytes`（默认 16777216，1..67108864）、`maxResults`（默认/最大 1000）、`minLength`（默认 4，1..4096）、`rules`（可选 string 或 1..50 项 string 数组：省略/`default` 评估内置 packs 并追加匹配的 `generic-secrets` 结论，`none` 仅 observations，pack id/rule id/数组选择特定规则）。Phase 5 item #27 新增精简 `generic-secrets` 规则包（4 条：`generic-secrets.private-key` / `generic-secrets.cloud-key` / `generic-secrets.token` / `generic-secrets.generic-assignment`）与 `generic.secret` fact kind；规则为 `unverified` 启发式，引用同 result 的 `secret.match` observation 并复制掩码 evidence，短值掩码为 `<redacted>` 的赋值（如 `"auth": "true"`、`"password": "short"`）只保留 observation、不触发 generic-assignment 结论；长 benign 语义词/同 key 值（如 `auth: "authentication"`）由共享降噪跳过、不产出 observation 或 medium 结论。同一 item 的 Phase 4.1 加固：server-config 未加引号 shell 赋值仅在 systemd `ExecStart*` / Dockerfile `RUN`/`CMD`/`ENTRYPOINT` 语境裁剪尾部 `;`、`&`、`|`、`,`；systemd `Environment=` 保留尾部逗号（仅裁剪 `;`、`&`、`|`）；其他格式/指令（含 Dockerfile `ENV`/`ARG`）不裁剪。契约仍为 `schemaVersion: 1`，无新增 evidence kind 或 finding/result 字段；item #26/#27 时为 5 个 pack / 142 条、`FACT_KINDS` 29 种、8 个工具 / 7 个 target kind（Phase 7 后为 6 packs / 147 条 / 32 fact kinds / 9 工具 / 8 target kind）。
Phase 6A F1 起，`generic_strings_extract` 的输出默认做 secret-aware 掩码：复用共享 curated 模式、storage 检测、`extendedAssignments` 敏感键赋值、URL userinfo/敏感 query 参数脱敏与私钥块处理（补充分支覆盖 `\"key\"` 转义 key/value 与嵌套 JSON 字符串赋值，包含缺失闭合转义引号的 `password = \"...` 形式；offset>0 时用有界 64 KiB 前缀回看 + 256 字符 lookahead 判断是否位于 PEM block，ASCII 与 UTF-16LE 均支持）；命中项只输出共享掩码形式（如 `sk_l…90`、`<redacted>`），`data` 追加 `redacted: true` 与 `secretPatternIds`（去重共享 pattern ids；仅 URL 凭据或仅保守掩码了检测层 benign 赋值时可为空），`data.value`/title/`evidence.snippet`/`evidence.source` label 均已掩码，`offset`/`length` 仍指向原始字节；普通非 secret 字符串原样返回；snippet 先掩码再 ≤200 字符；**不存在任何 CLI/MCP 参数或环境变量可返回原始 secret**。注意 extract 采用共享 **redaction** 口径（保守）：所有非占位符敏感键值都会掩码，包括检测层列为 benign 的长 identifier-like/同 key 值（如 `auth: "authentication"` 会输出 `auth: "auth…on"` 并标 `redacted: true`），而 `generic_secret_scan` 的检测降噪仅跳过该类值的 observation/结论；凭据线索扫描统一改用 `generic_secret_scan`（不再用 `generic_strings_extract` 的凭据正则）。

Phase 7 起新增本地只读、离线的 Go 二进制 buildinfo 审计（`go-binary` adapter：target kind `go-binary`，单个普通 ELF/Mach-O（含 fat/universal 逐 slice）/PE 文件，`source` 省略即 file、`requiresExplicitKind: true`、`detect: () => 0`、`externalTools: []`；tool `go_binary_audit`；rule pack `go-binary` v1.0.0，5 条 `unverified` 启发式规则；新增 fact kinds `go-binary.buildinfo`、`go-binary.build-setting`、`go-binary.module`）。只解析 Go 1.18+ 内联 buildinfo（有界随机读取，不整文件读入）：**不反汇编/不读符号表/DWARF/pclntab、不执行目标、不调用外部工具（`go version -m`/`strings`/`objdump`/`readelf`/`otool`）、不联网、不写文件、不做 CVE/漏洞匹配、不支持目录批量扫描或 pre-1.18 指针布局/wasm/Plan 9/XCOFF/加壳**；不支持的容器/布局/畸形文件/超 4 MiB buildinfo 以 `TARGET_REJECTED` + 可操作 hint 拒绝，绝不静默返回空结果。参数：`rules`（共享规则选择）与 `maxModules`（可选整数 1..5000，默认 1000）；固定上限 buildinfo 4 MiB、fallback scan 64 MiB、2000 observations、snippet/字段/路径 ≤200、parseErrorDetails ≤50，触顶 `data.truncated: true` + 明确 limitation。观测按确定性顺序 `go_binary_audit:obs:buildinfo`、`setting-<n>`、`module-<n>`（fat Mach-O 额外可解析 slice 使用 `slice-<index>-...` 前缀），每条带至少一条 `file` evidence（`source` 为脱敏 basename、`offset`/`length` 为文件内绝对字节范围、`snippet`/`note` ≤200 且脱敏、`extra` 含 container/slice?/section/sectionSource/sectionStart/sectionOffset/record 等）；build setting（含 `-ldflags -X ...`/敏感 key 赋值）、module/replace 路径、URL 凭据、本地 replace 路径（用共享 `maskSecret` 形式掩码并保留 `localPath: true`）与 secret-like 文件名绝不出现原值；默认 `rules` 评估全部 6 个内置 packs（147 条），只有 `go-binary` pack 的 5 条规则匹配 `go-binary.*` facts（旧 toolchain `< Go 1.22`、缺 `-trimpath`、`vcs.modified=true`、缺 `vcs.revision`（均需 `modinfoPresent` 或按规则语义）、本地路径 replace）。详见 `references/workflows.md` §J 与 `references/evidence-contract.md` §4.6。

配套参考：

- `skills/ward/references/evidence-contract.md` — evidence contract 速查（字段表、observation vs conclusion / rule conclusion、`http`/`tls` evidence、Phase 3 本地 evidence 约定与掩码策略、Phase 4 server-config evidence 约定（含 item #28 的 Compose `env_file`/`extends` provenance、Kubernetes `kind: List` 展开与 JSON manifest）、Phase 5 generic secret scan evidence 约定与 generic-secrets rule pack 约定、Phase 7 go-binary evidence 约定与 go-binary rule pack 约定、内置 rule pack/规则索引（6 packs / 147 条）、引用规则、confidence/severity guide、可校验的 conclusion 与 rule-conclusion JSON 示例）。
- `skills/ward/references/workflows.md` — 常见场景 workflow（CTF/未知 binary triage §A、自有应用/firmware 审计 §B、错误恢复表 §C、已实现/计划中 adapter §D、Phase 2 website 安全基线审计 §E、Phase 3 Web frontend 审计 §F、Phase 3 Electron 审计 §G、Phase 4 server-config 基线审计 §H、Phase 5 generic file secret scan 与 generic-secrets 规则解读 §I、Phase 7 Go binary 审计 §J）。

## 1. 何时使用 / 何时不要使用

**使用 Ward 的前提（必须全部满足）：**

- 目标是**合法且已获授权**的安全测试/研究、教学、interoperability work、CTF 赛题、调试你自己拥有的软件/前端/Electron 应用，或对**你拥有/已获书面或明确授权**的站点做只读安全基线审计。
- 本地目标：你清楚目标路径、授权范围（scope）和停止条件，并能向用户说明授权依据。
- 本地前端 / Electron 目标（Phase 3）：目标是你拥有或获授权分析的本地目录/文件（`web-frontend` / `javascript-bundle` / `electron-app` / `asar-archive`）；你清楚分析范围仅限**本地只读文件**，不会执行目标代码、不联网、不启动应用、不把 ASAR 解包写入磁盘；发现 secret 时只报告掩码值，不在对话、报告或日志中回显原始 secret。
- 本地 server 配置目标（Phase 4 Option C）：目标是你拥有或获授权的本地配置文件或配置目录（`server-config` kind，`source: "path"`，单个普通文件或目录）；你清楚分析仅限**本地静态文本**：不连接配置中出现的 host、不做端口扫描或 live/运行时配置测试、不重启服务、不写文件、不执行配置内容或命令；发现 secret 只报告 `keyName` / `maskedValue`（或 Kubernetes `Secret` 的 key 名称列表），不在对话、报告或日志中回显原始 secret。
- 本地任意文件 secret 扫描目标（Phase 5 `generic_secret_scan`）：目标是你拥有或获授权的本地普通文件（`generic-file`，文本或二进制均可）；分析仅限**本地只读离线扫描**，不联网、不执行内容、不写文件、不修改目标；发现 secret 只报告掩码值（`maskedValue`）与脱敏 snippet，不在对话、报告或日志中回显原始 secret。`generic_strings_extract` 自 Phase 6A F1 起也对命中 secret 的字符串默认掩码（`data.redacted`/`secretPatternIds`，无返回原文开关），只引用掩码值。
- 本地 Go 二进制目标（Phase 7 `go_binary_audit`）：目标是你拥有或已获授权的单个本地普通可执行文件（`go-binary` kind，ELF/Mach-O/fat Mach-O/PE，Go 1.18+ 内联 buildinfo）；分析仅限**本地只读离线静态解析**：不执行目标、不反汇编、不调用外部工具、不联网、不写文件、不修改目标；build settings/模块/replace 中可能含敏感值，Ward 输出已脱敏（本地 replace 路径用掩码形式），报告中只引用脱敏值与已脱敏路径，不要索取原始值或尝试从目标字节回显原始 secret。
- 网络目标（`website`）：你清楚**明确的目标 URL**、授权依据（ownership/授权范围）、**in-scope host allow-list（`scope` 参数）**、scope 外的主机和停止条件；scope 必须包含目标 host，且只允许精确 hostname 或 `*.example.com` 这类通配项（不含 scheme/port/path）；不支持 IPv6 字面量（如 `[::1]`，会被拒绝）。

**绝对不要使用 Ward：**

- 绕过 DRM、license/authorization checks、anti-cheat，或获取未授权访问。
- 分析你或用户没有权限的目标；授权不明确时**立即停止并向用户确认**，不要"先跑再说"。
- 对站点做漏洞利用、payload 注入、暴力破解/fuzzing、认证绕过或凭据攻击、端口扫描、子域名枚举、DoS，或扫描 in-scope allow-list 之外的主机/URL；Ward 的 website 工具只做授权范围内的只读 GET/TLS 基线检查。
- 对任何工具返回的字符串/证据/规则结论，在未验证前不要宣称"已确认漏洞"或"可被利用"；heuristic 或 `verification.status: "unverified"` 的规则发现尤其不得表述为可利用。
- 本地前端/Electron 审计时：不要运行/执行目标代码，不要为了"验证"而启动 Electron 应用、发起网络请求、安装依赖或修改目标文件；不要要求或回显原始 secret 值（只引用 Ward 返回的掩码值 `maskedValue`）；不要绕过本地只读边界。
- 本地 server 配置审计时：不要为了"验证"而连接配置中的 host、探测端口、运行 `nginx -t`/`sshd -t`/`systemd-analyze`/`docker compose config`/`kubectl` 等 live 检查、重启/重载服务、执行配置内容或修改目标文件；不要要求或回显原始 secret；静态规则结论（尤其 `unverified`）不得表述为"当前线上可利用/配置已生效"。
- 本地 `generic_secret_scan` 时：只做已授权本地文件的只读离线扫描；不要尝试用原始值验证 secret 是否有效、不要连接任何 endpoint、不要回显或索取原始 secret；`unverified` 的启发式匹配（可能误报/漏报）不得表述为"已确认泄露/可利用"。
- 本地 Go 二进制审计时：不要执行目标二进制、不要调用 `go version -m`/`strings`/`objdump` 等外部工具或反汇编、不要联网下载缺失依赖或验证 CVE、不要把 `go-binary` 启发式规则（`unverified`）表述为已确认漏洞/可利用；仅在授权范围内对本地文件做只读静态解析。

在任何分析开始前，向用户确认并记录：目标（本地路径或站点 URL）、授权依据、scope 边界（website 必须记录 in-scope host allow-list）、哪些不在范围内、遇到什么情况应停止。将范围外的请求明确拒绝，并引导用户回到已授权目标。

## 2. 前置条件

1. **工具可用**：Ward MCP server 的 tools 已出现在你的工具列表中（动态 `tools/list`），或 CLI 可达：`node dist/cli/main.js`（安装 bin 后为 `ward`）。
2. **先发现工具，再选工具**：通过 MCP `tools/list` 或 CLI 列出已注册工具：
   - `node dist/cli/main.js targets` — 列出 target kinds（`generic-file`、`website`、`web-frontend`、`javascript-bundle`、`electron-app`、`asar-archive`、`server-config`、`go-binary`，共 8 个，含 `KIND`、`ADAPTER`、`TOOLS`、`EXTERNAL TOOLS`、`DESCRIPTION`）。
   - `node dist/cli/main.js tools generic-file` — 查看 `generic-strings` adapter 的 `generic_secret_scan` / `generic_strings_extract`（也可用 `tools generic-strings` / `tools generic-file`）。按 target kind id 或 adapter id（`generic-strings`、`website`、`frontend`、`electron`、`server-config`、`go-binary`）筛选工具。
   - `node dist/cli/main.js tools frontend` — 查看 Phase 3 frontend adapter 的 `frontend_audit` / `frontend_secret_scan`；也可用 `tools web-frontend` / `tools javascript-bundle` 按 target kind 筛选。
   - `node dist/cli/main.js tools electron` — 查看 Phase 3 electron adapter 的 `electron_audit`；也可用 `tools electron-app` / `tools asar-archive` 按 target kind 筛选。
   - `node dist/cli/main.js tools server-config` — 查看 Phase 4 server-config adapter 的 `server_config_audit`；也可用 `tools server-config` 按 target kind 筛选，`--json` 可读完整 `inputSchema`/`returns`/`limitations`。
   - `node dist/cli/main.js tools go-binary` — 查看 Phase 7 go-binary adapter 的 `go_binary_audit`；也可用 `tools go-binary` 按 target kind 筛选，`--json` 可读完整 `inputSchema`/`returns`/`limitations`。
   - `node dist/cli/main.js tools website --json` — 机器可读的 `{"tools": [...]}`（含 `website_audit` 与 `website_tls_audit`，字段有 `inputSchema`、`returns`、`limitations`）。
3. **读描述再调用**：每个工具都有 `description`（用途 + 何时使用）、`returns`（返回字段）、`inputSchema`（参数 JSON Schema draft 2020-12 + 默认值）和 `limitations`（静态限制）。MCP `tools/list` 返回精简摘要（有界用途 + Returns 摘要 + 前 2 条关键限制 + 指向 CLI `ward tools`/本 skill）；完整 `description`/`returns`/全部静态限制从 CLI `ward tools`（或 `--json`）与 `references/` 读取。调用前必须读完这些信息；不要猜测参数或返回结构。
4. **外部工具与依赖**：目前所有 9 个内置工具（`generic_secret_scan`、`generic_strings_extract`、`website_audit`、`website_tls_audit`、`frontend_audit`、`frontend_secret_scan`、`electron_audit`、`server_config_audit`、`go_binary_audit`）都不需要外部 executable。website 工具用 Node 内建网络能力；frontend/electron/generic_secret_scan/go_binary_audit 工具只用 Node 内建文件系统/归档解析能力；`server_config_audit` 额外使用本地 `yaml` 包（ISC，`^2.9.1`，纯 JS）仅解析 Docker Compose / Kubernetes YAML（safe defaults、无代码执行、alias 展开有界），不引入网络依赖。未来 adapter 若依赖外部 executable，缺失时 Ward 会返回 `MISSING_EXTERNAL_TOOL`（带 `installHint`），**绝不伪造结果**，应告知用户安装什么。
5. **本地前端 / Electron 边界（Phase 3，仅本地只读、离线）**：
   - 目标只能是已授权的本地目录或文件；`frontend`/`electron` adapter 的 `detect()` 恒为 `0`，因此必须显式传 `--kind web-frontend | javascript-bundle | electron-app | asar-archive`，MCP 同样要求传 `kind`。
   - 工具只做本地只读磁盘访问：**不发起任何网络请求、不执行 JavaScript/目标代码、不启动 Electron 应用、不把 ASAR 解包落盘或执行**。ASAR 在内存中解析并做边界检查；`javascript-bundle` 若为二进制会被 `TARGET_REJECTED` 拒绝，绝不按文本乱解析。
   - Secret 只以掩码值报告：`maskSecret` 对长度 >= 10 的原始值输出“前 4 字符 + `…`(U+2026) + 后 2 字符”，否则 `<redacted>`；私钥块折叠为 `-----BEGIN ... PRIVATE KEY----- <redacted>`（无论多长都完整清除 body）；URL 中的 userinfo 与敏感 query 参数值（`token`/`access_token`/`api_key`/`key`/`secret`/`auth`/`password`/`signature`/`credential` 等）替换为 `<redacted>`，文件名/ASAR 条目名等 label 也做 secret 掩码；本地 adapter 的 `WardError` message/hint/details 同样做 secret label 脱敏。storage 赋值（`setItem(key, "value")`、点赋值 `localStorage.token = "..."`、方括号赋值 `sessionStorage["token"] = "..."`，可带 `window.`/`globalThis.` 前缀）对任意长度字面量都掩码（短值变 `<redacted>`）；generic 引号赋值跳过明显占位符与 benign identifier-like 值（纯小写单词、`document.cookie` 这点分标识符、小写连字符单词）；frontend/Electron 的 secret 扫描另外启用共享 `extendedAssignments` 检测（如 `VITE_SECRET_TOKEN=...`、`API_TOKEN=...`；长 benign 语义词/同 key 值与 `auth: "authentication"` 等同样跳过）并用 extended 脱敏处理内容 snippet/label/输出（保留结构化 `id`/`observationId`/`references`）。连续仅以空白分隔的未闭合 PEM header 合并为一条 finding，secret findings 每次运行上限 1000 条（因合并/cap 改变输出时 `data.truncated: true` 并写入明确 run limitation）；`snippet` 在所有脱敏/掩码之后统一截断到 ≤200 字符。原始 secret 绝不出现在任何 result 字段、报告或对话中；`.env` 的 env-file observation 只报告 key 名称，同时 `.env` 文本像其他文件一样参与 secret 扫描、命中值只以掩码形式报告（绝不输出原值）；source map 的 `sourcesContent` 作为虚拟源文件扫描并同样掩码。
   - 目录 walk 会跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`；跳过二进制/非文本/符号链接（**绝不跟随 symlink**）；超过 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 时停止并在 `data.truncated` 与 `limitations` 中说明；不可读文件/目录计入 `filesSkipped` 并合并为一条 limitation。`asar-archive` 用 `readAsarHeader()`/`readAsarEntry()` 做边界检查（header <= 4 MiB、单条目 <= `maxAsarEntryBytes`、目录嵌套最多 256 层），并在每次读取前执行 `maxAsarEntries`/`maxFiles`（扫描条目数）/`maxTotalBytes`（累计读取字节）累计上限，命中即停止并置 `truncated: true`。
6. **本地 server-config 边界（Phase 4 Option C，仅本地只读、离线）**：
   - 目标只能是已授权的本地配置文件或配置目录（`server-config` kind，`source: "path"`）；`server-config` adapter 的 `detect()` 恒为 `0`，必须显式传 `--kind server-config`，MCP 同样要求传 `"kind": "server-config"`。
   - 只做本地静态文本分析：**不连接任何 host、不做端口扫描、不做 live/运行时检查或配置测试、不写文件、不执行命令或配置内容**。支持格式：nginx、sshd_config、systemd unit、Dockerfile、Docker Compose YAML、Kubernetes YAML/JSON manifests、PEM TLS certificate/private key。Kubernetes 清单按扩展名解析，`.yaml`/`.yml` 使用 YAML，`.json` 使用严格 JSON。
   - 参数与默认值：`rules`（选择语义同上）；`maxFiles` 可选整数 1..5000（默认 1000）；`maxFileSizeBytes` 可选整数 1024..16777216（默认 2097152）；`maxTotalBytes` 可选整数 1024..67108864（默认 16777216）。目录 target 由 `isCandidateFile` 谓词筛选候选文件（扩展名 `.conf`/`.cfg`/`.cnf`/`.ini`/`.service`/`.socket`/`.timer`/`.mount`/`.path`/`.target`/`.slice`/`.scope`/`.yaml`/`.yml`/`.json`/`.pem`/`.crt`/`.cer`/`.key`/`.pub`/`.cert`，或 `sshd_config`/`sshd_config.*`/`*.sshd_config`/`nginx.conf`/`nginx*.conf`/`Dockerfile`/`Dockerfile.*`/`*.Dockerfile`/`*.dockerfile`/`docker-compose*.yml|yaml`/`compose*.yml|yaml`/`k8s*`/`kube*`/`kubernetes*` YAML/JSON 名）。`.env`/`.env.*` 只在被 Compose `env_file` 引用时读取。单文件有效读取上限为 `min(maxFileSizeBytes, maxTotalBytes)`，超过时部分读取并置 `data.truncated: true` + limitation；二进制或无法识别的单文件 → `TARGET_REJECTED`（hint 分别提示传文本配置文件 / 列出支持格式）。
   - 目录 guardrails 与 Phase 3 相同（跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/超限文件、符号链接不跟随；超出 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 停止并置 `truncated: true` + limitations）；无法识别的候选文件跳过并写 `Skipped N file(s) not recognized as a supported server-config format.`（计入 `filesSkipped`，不置 `truncated`）。
   - 输出：observation ids `server_config_audit:obs:<format>-<n>`（`nginx`/`sshd`/`systemd`/`dockerfile`/`compose`/`kubernetes`/`tls` 各自独立 1-based 计数）；每条 observation 至少有 `location` evidence（相对路径或 basename、1-based `line`/`column`、最终 ≤200 字符的脱敏 snippet）；`output.data = { targetKind, filesScanned, filesSkipped, bytesRead, truncated, filesByFormat, observations, parseErrors, rulePacks, rulesEvaluated, rulesMatched }`；每次运行最多 **2000** 条 observation（超过时 `data.truncated: true` 并写 `Observation limit (2000) reached; remaining findings were not recorded.`）。格式分类优先级与静态限制见 `references/workflows.md` §H。
   - 解析安全：Docker Compose / Kubernetes YAML 由本地 `yaml` 包（ISC，纯 JS）解析，safe defaults、无自定义 tag/代码执行、alias 展开有界；已归类的 YAML/JSON 解析错误、畸形 PEM/cert/key、无 `FROM` 的 Dockerfile、无 section 的 systemd unit 等计入 `parseErrors` 并添加 limitation，绝不崩溃。
   - Secret 掩码（强制）：配置密码/token/API key/私钥/环境变量值绝不进入任何 result 字段——plaintext-secret fact 仅含 `keyName` + `maskedValue`（`maskSecret` 输出：长度 ≥ 10 为前 4 字符 + `…` + 后 2 字符，否则 `<redacted>`）；Compose `environment`（map/list）与 `env_file` 的值同时按敏感 key 名和共享 curated 值模式检测（如 `STRIPE_KEY=sk_live_...` 产出 `keyName: stripe-live-key` 与掩码值，并使用既有 `server-config.compose.plaintext-secret` 结论）；Kubernetes `Secret` `stringData` 仅报告排序后的 key 名称；TLS evidence 只含 header 行或脱敏占位符，**绝不包含证书/私钥正文**；`snippet` 在脱敏/掩码后统一 ≤200 字符。
   - 静态限制：不跟随 nginx `include`、不解析 context override/`add_header` 继承；不解析 sshd `Match`/`Include`；不解析 systemd drop-ins/override；不检查 Dockerfile base image 内容/多阶段语义/构建环境；compose 仅在目标根内解析 `env_file`（基本 dotenv 语法，`required: false` 缺失静默跳过，非 `dotenv` format/不支持语法/选项写 limitation）与 `extends`（同文件或根内相对文件、有限合并语义含 `env_file` 所有 scalar/object/sequence 形态、循环/深度与引用文件/字节 caps；读取前 realpath 重检 + `O_NOFOLLOW` + fstat dev/ino，残余 TOCTOU 已记录），不解析 compose `includes`/插值，拒绝绝对路径/根外路径/根外符号链接/缺失/不可读/二进制/畸形引用；Kubernetes 不评估 admission/defaulting/mutating webhook/CRD/controller，`kind: List` 递归展开但有嵌套深度 4/1000 项上限并报告跳过项，`.json` manifest 严格 JSON 解析（无 YAML 注释/锚点/多文档）；TLS 不做 chain/revocation（CRL/OCSP）/hostname/网络检查，过期按 result timestamp 计算，mismatch 仅在 1 证书 + 1 私钥时检查，独立私钥强度仅在无证书块时检查，加密私钥不检查；secret 检测仅基于文本模式。
7. **网络边界（仅 website 工具）**：
   - `scope` 是**必填**的授权 host allow-list（1..32 项，精确 hostname 或 `*.example.com` 通配，不含 scheme/port/path）；不支持 IPv6 字面量（`[::1]` 既不符合 scope pattern → `INVALID_ARGUMENT`，IPv6 字面量目标也会 fail-closed → `TARGET_REJECTED`）；目标 host 必须在 scope 内，缺失/非法 → `INVALID_ARGUMENT`（exit 2）；目标 host 在 scope 外 → 在任何请求发出前以 `TARGET_REJECTED`（exit 3）拒绝。
   - 只发只读 `GET`（website tools 只做 GET/TLS 握手探测）；重定向手动跟随、最多 5 跳且只在 scope 内；**HTTPS→HTTP 降级重定向绝不跟随**（不发出明文请求），降级事件记录在 root observation 的 `blockedDowngrade` 字段与 run limitations；**Location 含内嵌凭据（userinfo/username/password）的重定向绝不跟随**（不会发送，也不会产生 `Authorization` 头），并写入脱敏后的 blocked-redirect limitation；所有写入结果的 URL/Location 都移除 userinfo。`website_audit` 的 TLS 证书校验保持开启，`website_tls_audit` 仅为读取证书与信任事实使用 `rejectUnauthorized=false`（记录 `authorized`/`hostnameValid`，不发送应用数据、不做漏洞利用）。
   - `website_audit` 只探测固定的 curated 暴露路径（`/.git/HEAD`、`/.env`、`/backup.zip`、`/server-status`、`/robots.txt`），probes 以根请求重定向后的最终 URL origin 为 base（仅当最终 URL 是仍在 scope 内的 http(s)；否则回退原 target origin 并写 limitation），不跟随 probe 重定向；响应正文捕获上限 16 KiB；仅当根响应 `directoryListing: true`（正文含 `Index of /`）时，root evidence snippet 才包含最多 200 字符的归一化正文摘录，probe 正文（`.env`/`.git`/backup）绝不进入 snippet；不记录 cookie 值/Authorization，cookie 仅记录有界属性元数据（Secure/HttpOnly/SameSite 及 Domain/Path/Expires/Max-Age，值始终 `<redacted>`）；选中 headers 额外包含 COOP/COEP/CORP 与 CSP-Report-Only（值 ≤512 字符）；不做 payload/exploitation/auth crawl/fuzzing/CVE matching/port scanning/subdomain enumeration。
   - 限速/限流默认值：`rateLimitPerSecond: 2`（1..10）、`maxRequests: 100`（website_audit，1..100，含根请求+重定向+probe）、`timeoutMs: 10000`（100..30000）。
   - 本地文件工具（`generic_secret_scan`、`generic_strings_extract`、`frontend_audit`、`frontend_secret_scan`、`electron_audit`、`server_config_audit`、`go_binary_audit`）始终不联网；只有显式传入 scope 的 website 工具会发起网络请求。
   - **本地 generic secret scan（Phase 5 item #26，仅本地只读、离线）**：`generic_secret_scan` 复用 `generic-file` kind（`detect()` 为 0.1，与 `generic_strings_extract` 同一 adapter；不需要显式 kind，也不会改变 `generic_strings_extract` 的扫描/offset/range 语义；`generic_strings_extract` 自 Phase 6A F1 起默认 secret-aware 掩码）。参数：`offset` 可选整数 ≥0（默认 0；续扫 lookbehind 语义见下）、`limit` 可选整数 1..67108864（省略则扫描到 EOF 或 `maxBytes`）、`maxBytes` 整数 1..67108864（默认 16777216）、`maxResults` 整数 1..1000（默认/最大 1000）、`minLength` 整数 1..4096（默认 4）、`rules`（可选 string 或 1..50 项 string 数组：省略/`default` 评估内置 packs 并追加匹配的 `generic-secrets` 结论，`none` 仅 observations，pack id/rule id/数组选择特定规则）。扫描以 64 KiB 分块 + 64 KiB overlap（≤128 KiB 窗口）+ 每窗口 512 字节左上下文只读读取原始字节（窗口起点边界模式不会因缺左上下文误报），latin1 解码使字节 offset == 字符 offset；支持文本与二进制可打印字符串（前 8192 字节含 NUL 时 `binary: true`，用 `string` evidence；文本用 `location` evidence + 1-based `line`/`column`）。最终窗口向后读最多 64 KiB lookahead：完整匹配恰好在 `rangeEnd` 结束（`end <= rangeEnd`）时本轮就报告，跨过切口继续的匹配（未闭合赋值/PEM body 或 END 标记）延迟到续扫；续扫（仅 range 截断时 `offset=rangeEnd`；`maxResults` 与 range 同时触发时只给唯一 capped offset `lastEmittedEnd`，因为已扫描范围内仍有未返回匹配，range limitation 不含冲突 `Use offset`）向前回看最多 64 KiB，跨切口 secret 以真实绝对 offset + 完整长度报告一次，结束位置 ≤ offset 的匹配被抑制不重复，完全在 offset 之前的匹配不输出；扫描链上每个完整 canonical span（同 patternId+offset）恰好出现一次，续扫 offset 始终推进保证进展。extended 敏感键赋值支持带引号 key（JSON/YAML/Python 风格，如 `"password": "short"`）并检出简短/小写敏感值。所有 finding 为 `secret.match` observation（`generic_secret_scan:<n>`，`verification.status: "unverified"`），仅包含 `maskedValue`/`label`/`keyName?` 与脱敏有界 snippet（≤200），原始 secret/私钥正文/END 行绝不出现；snippet/输出/source/meta/errors 的脱敏对敏感键赋值一律掩码（含带引号 key、简短/小写/相邻赋值，占位符 `${...}`/`$(...)` 等除外）；`output.data = { scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary, rulePacks, rulesEvaluated, rulesMatched }`。`maxBytes`/`limit` 截断、`maxResults` 上限或相邻未闭合 PEM header 合并会置 `data.truncated: true` 并写 limitation（带 continuation offset 与续扫 lookbehind/不重复语义）；静态限制包括启发式误报/漏报、latin1 覆盖边界（不解码 UTF-16LE/UTF-32/压缩/加密）、≤128 KiB 窗口 + 512 字节左上下文与 64 KiB 续扫 lookbehind（更长匹配/PEM 块可能漏报或部分匹配）与本地只读离线边界。
8. **路线图**：Phase 1 `generic-strings`、Phase 2 Option A `website` adapter + `website` rule pack、Phase 3 Option B `frontend` adapter（`frontend_audit`、`frontend_secret_scan`，rule pack `frontend` 17 条）+ `electron` adapter（`electron_audit`，rule pack `electron` 25 条）、Phase 4 Option C `server-config` adapter（`server_config_audit`，rule pack `server-config` 53 条）、Phase 5 item #26 `generic_secret_scan`（现有 `generic-strings`/`generic-file`）、item #27 `generic-secrets` 规则包（4 条）、item #28 server-config B-MVP 解析深度（Compose 根内 `env_file`/`extends`、Kubernetes `kind: List` 展开与 JSON manifest）、Phase 6B-1 website 采集/契约基础（共享 X.509 helper 与 additive website facts）、Phase 6B-2 website 值级规则（`website` pack v1.1.0，43 条）与 Phase 7 `go-binary` adapter/`go_binary_audit`/`go-binary` rule pack（5 条，3 个 go-binary fact kinds）均已实现（当前 6 个 pack，内置共 147 条规则；9 个工具、8 个 target kind、32 种 fact kind）。deferred 的 native binary、`dotnet-assembly`、`apk` 与 pre-1.18/wasm/目录批量扫描尚未实现（见 `references/workflows.md` §D），不要把计划中的工具/参数当成可用。

## 3. 标准流程

### Step 1 — 确认范围与授权

在调用任何工具前，向用户确认并记录：

- **本地目标**：目标文件/目录路径；授权依据（permission basis）：CTF 赛题 / 自有软件 / 书面授权的评估 / 教学用途；scope 内与 scope 外；停止条件（例如发现真实凭据、越权内容）。
- **网络目标（website）**：目标 URL（`http://` 或 `https://`，TLS 审计必须 `https://`）；授权依据（站点所有权或书面授权）；明确的 in-scope host allow-list（写入 `scope`，目标 host 必须在内）；明确不在 scope 内的 host/path；停止条件；确认已获准进行只读基线检查（不是渗透测试）。

把结果记录在你的分析记录与最终报告的 Scope & authorization 部分。若用户无法说明授权或无法给出 scope，拒绝执行并说明原因。

### Step 2 — 识别目标类型

- 列出 target kinds：`node dist/cli/main.js targets`（或 MCP `tools/list` 查看已有工具支持的 kind）。当前提供 `generic-file`（file）、`website`（`source: "url"`）、`web-frontend`（`source: "directory"`）、`javascript-bundle`（`source: "file"`）、`electron-app`（`source: "directory"`）、`asar-archive`（`source: "file"`）、`server-config`（`source: "path"`：单个普通文件或目录）。
- 记录目标信息，且**只从成功调用的 `meta.target` 读取**，不要手算或编造：`path`（target locator：file/directory 为绝对路径，URL target 为 URL；secret-like 路径片段与 URL 凭据由 runner 统一脱敏，普通路径不变）、`kind`、`adapter`；`sizeBytes` 与 `sha256` **只在 file target 上出现**（`generic-file`、`javascript-bundle`、`asar-archive`，以及 `server-config` 的单文件 target），directory target（`web-frontend`、`electron-app`，以及 `server-config` 的目录 target）与 URL target 省略它们。
- 若没有任何 adapter 支持该目标（`TARGET_UNSUPPORTED`）或目标不可读/被拒绝（`TARGET_REJECTED` / `TARGET_NOT_A_FILE`），**如实报告不支持/拒绝**，不要猜测工具能处理它。
- 显式指定 kind 可用 `--kind <kind>`（website 目标用 `--kind website` 或由 detect 选择；**Phase 3 的 `web-frontend` / `javascript-bundle` / `electron-app` / `asar-archive` 与 Phase 4 的 `server-config` 必须显式传 `--kind`**，因为 `frontend`/`electron`/`server-config` 的 `detect()` 恒返回 `0`）。省略 `--kind` 时由 adapter 的 `detect()` 自动选择（`generic-strings` 以 0.1 分认领任意普通文件，`website` 以 0.6 分认领 http(s) URL）。CLI `--target` 对 website kind 接受 URL。

### Step 3 — 选择工具

- 从 `tools/list`（精简摘要）或 `ward tools <kind>`（完整 `description`、`returns`、`limitations`；`--json` 可读完整 schema）读取候选工具信息。
- 选择**侵入性最小**且参数能满足目标的工具；确认所需外部工具是否可用（目前所有内置工具均无外部依赖）。
- 本地 strings 工具：对 `generic_strings_extract`，默认参数为 `minLength: 4`、`encoding: "ascii"`、`offset: 0`、`maxResults: 500`、`limit` 省略（扫描到文件末尾）；`pattern` 为 JavaScript 正则（无 flags），只返回匹配的候选字符串；`encoding: "utf16le"` 时 `offset` 必须为偶数（否则 `INVALID_ARGUMENT`）。输出默认 secret-aware 掩码：普通字符串原样返回；命中 secret 的字符串 `data` 带 `redacted: true`/`secretPatternIds`，`value`/title/snippet/source label 仅含共享掩码值，`offset`/`length` 仍指向原始字节；没有返回原始 secret 的参数或环境变量开关。extract 的掩码为保守 redaction 口径（检测层 benign 的长敏感键值如 `auth: "authentication"` 也会掩码），`offset>0` 的 PEM body/footer 通过有界回看 mask。
- 本地 secret 扫描：`generic_secret_scan`（任意本地文件，只读离线）参数见上文；需要普通 printable strings 与 offset 证据时用 `generic_strings_extract`（命中 secret 自动掩码），需要分类模式、`maskedValue`、line/column 与可选 `generic-secrets` 规则结论的 secret 检查时用 `generic_secret_scan`（凭据线索统一用后者）。默认 `maxBytes: 16777216`、`maxResults: 1000`、`minLength: 4`；可用 `offset`/`limit` 分段扫描大文件（按 limitation 给出的 continuation offset 续扫；续扫自动回看最多 64 KiB 以覆盖跨切分边界的 secret，并抑制结束于 offset 或之前的匹配避免重复），不要假设默认扫描覆盖整个超大文件。
- `website_audit`（HTTP baseline，args 全在 `inputSchema`；`target`/`kind` 是 CLI/MCP wrapper 参数，不属于工具 args）：
  - `scope`（**必填** `string[]`，1..32）：授权 host allow-list；精确 hostname 或 `*.example.com` 通配（不含 scheme/port/path）；必须包含目标 host；对 scope 外 host 的请求/重定向绝不发送；不支持 IPv6 字面量（如 `[::1]`）。
  - `rules`（可选）：省略或 `"default"` 评估全部内置规则包，只有 `website` 规则匹配这些事实；`"none"` 只返回 observations（不产出结论）；pack id（`"website"`）、rule id（如 `"web.headers.missing-hsts"`）或 pack/rule id 数组可选择特定规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量并指向 `details.availablePacks`/`details.availableRules`（完整 ids 在 `details`）。
  - `timeoutMs` 可选整数 100..30000（默认 10000）；`rateLimitPerSecond` 可选 1..10（默认 2）；`maxRequests` 可选整数 1..100（默认 100，含根请求 + 重定向跳数 + 暴露 probe）。
- `website_tls_audit`（TLS baseline，仅 `https://`）：
  - `scope`（**必填**，同上 allow-list）；`rules` 可选（选择语义同上）；`timeoutMs` 可选 100..30000（默认 10000）；`rateLimitPerSecond` 可选 1..10（默认 2）。
  - 目标必须是 `https://`（`http://` → `TARGET_REJECTED`，hint 提示改用 `website_audit`）；host 必须在 scope 内后才建立连接；端口为 URL port 或 443。
- `frontend_audit`（本地 Web frontend 完整审计：secrets + source maps + `.env` + debug config + 依赖 + unsafe patterns + SRI/CSP meta）与 `frontend_secret_scan`（仅硬编码 secret 扫描；同样支持目录或单文件）：
  - `rules`（可选，string 或 1..50 项 string 数组）：省略或 `"default"` 运行全部内置规则包（147 条；本工具只提供 `frontend.*` facts，所以只有 `frontend` pack 的规则能匹配）；`"none"` 只返回 observations；pack id（如 `"frontend"`）、rule id（如 `"frontend.sourcemap.exposed"`）或数组只评估所选规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量并指向 `details.availablePacks`/`details.availableRules`（完整 ids 在 `details`）。
  - `maxFiles` 可选整数 1..5000（默认 1000）；`maxFileSizeBytes` 可选整数 1024..16777216（默认 2097152）；`maxTotalBytes` 可选整数 1024..67108864（默认 16777216）。超限/跳过文件会设置 `data.truncated` 并写入 run `limitations`。
  - 目标：目录用 `--kind web-frontend`（源码树或构建产物；跳过 `node_modules` 等目录，不跟随 symlink）；单个 JS/CSS bundle 用 `--kind javascript-bundle`（二进制文件 → `TARGET_REJECTED`）。
- `electron_audit`（本地 Electron 应用或 ASAR 审计）：
  - `rules` 同选择语义（默认全部内置 packs；只提供 `electron.*` facts）；`maxFiles`（1000，1..5000）、`maxFileSizeBytes`（2097152，1024..16777216）、`maxTotalBytes`（16777216，1024..67108864）；额外 `maxAsarEntries`（2000，1..10000）与 `maxAsarEntryBytes`（2097152，1024..16777216）。`electron-app` 由 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 约束目录 walk；`asar-archive` 用 `maxAsarEntries`（检查条目数）、`maxAsarEntryBytes`（单条目）、`maxFiles`（已扫描条目）和 `maxTotalBytes`（累计读取字节）在读取前检查上限（`maxFileSizeBytes` 仅用于目录）。
  - 目标：未打包源码目录用 `--kind electron-app`；打包归档用 `--kind asar-archive`（仅在内存中按边界解析，不落盘/不解包/不执行；malformed header 或嵌套超过 256 层 → `TARGET_REJECTED` 并提示改用 `--kind electron-app`）。
- `server_config_audit`（本地 server 配置静态基线审计，Phase 4 Option C）：
  - 目标：`--kind server-config`（`source: "path"`），可传**单个普通文件**（`meta.target` 带 `sizeBytes`/`sha256`）或**目录**（递归 walk，`meta.target` 无 `sizeBytes`/`sha256`）；`detect()` 恒为 `0`，必须显式 `--kind server-config`。支持 7 种格式：nginx、sshd_config、systemd unit、Dockerfile、Docker Compose YAML（根内 `env_file`/`extends` 解析）、Kubernetes YAML/JSON manifests（`kind: List` 递归展开）、PEM TLS certificate/private key。
  - `rules`（可选，string 或 1..50 项 string 数组）：省略或 `"default"` 运行全部内置 packs（147 条；本工具只提供 `server-config.*` facts，所以只有 `server-config` pack 的 53 条规则能匹配）；`"none"` 只返回 observations（`rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`）；pack id `"server-config"`、rule id（如 `"server-config.nginx.weak-ssl-protocols"`）或数组只评估所选规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量并指向 `details.availablePacks`/`details.availableRules`（完整 ids 在 `details`）。
  - `maxFiles` 可选整数 1..5000（默认 1000）；`maxFileSizeBytes` 可选整数 1024..16777216（默认 2097152）；`maxTotalBytes` 可选整数 1024..67108864（默认 16777216）。目录 target 的三个 cap 由共享 walker 执行（超 cap/oversize 跳过置 `data.truncated: true` 并写 run limitations）；单文件 target 的有效读取上限为 `min(maxFileSizeBytes, maxTotalBytes)`，超过时部分读取并置 `truncated: true` + limitation。
  - 格式分类（确定性优先级）：TLS 扩展名（`.pem`/`.crt`/`.cer`/`.key`/`.pub`/`.cert`）→ sshd 文件名/路径（`sshd_config`、`sshd_config.*`、`*.sshd_config`、`sshd_config.d/`）→ nginx 文件名/路径（`nginx.conf`、`nginx*.conf`、`nginx`/`conf.d`/`sites-enabled`/`sites-available` 下的 `.conf`）→ systemd 扩展名（`.service`/`.socket`/`.timer`/`.mount`/`.path`/`.target`/`.slice`/`.scope`）→ Dockerfile 名（`Dockerfile`、`Dockerfile.*`、`*.Dockerfile`、`*.dockerfile`）→ YAML/JSON 文件名/内容（`apiVersion`+`kind` → kubernetes；根 `services` mapping → compose；`docker-compose*.yml/.yaml`、`compose*.yml/.yaml`、`k8s*/kube*/kubernetes*.yaml|yml`、`k8s*/kube*/kubernetes*.json` 按文件名归类，畸形 YAML/JSON 保持文件名分类并计入 `parseErrors` + limitation；`.json` 候选严格 `JSON.parse`，对象根含非空字符串 `apiVersion`+`kind` → kubernetes，非 Kubernetes JSON/未命名畸形 JSON 不支持；含 JSON 内容的 YAML 文件仍按 YAML 解析）→ 内容启发式（sshd 指令、`.conf` 的 nginx `server {`/指令、`[Unit]`/`[Service]`、首条非注释 Dockerfile 指令 `FROM `、PEM 标记 fallback）。无法识别：目录中候选文件跳过并写 `Skipped N file(s) not recognized as a supported server-config format.`（计入 `filesSkipped`，不置 `truncated`）；单文件 → `TARGET_REJECTED`，`hint` 列出支持的格式。
  - 单文件错误行为：二进制文件（前 8192 字节含 NUL）→ `TARGET_REJECTED`，`hint` 提示传文本配置文件；不支持的格式 → `TARGET_REJECTED`，`hint` 为 `Pass a supported server-config format: nginx, sshd_config, systemd unit, Dockerfile, docker-compose, Kubernetes YAML/JSON manifest, or PEM TLS certificate/private key.`；非普通文件/目录 → `TARGET_REJECTED`（`Pass a file or directory path.`）；标签/路径中的 secret 在 `message`/`hint`/`details` 中被脱敏。
  - 输出：observations 先于 rule conclusions；observation ids 为 `server_config_audit:obs:<format>-<n>`（`format` ∈ `nginx`/`sshd`/`systemd`/`dockerfile`/`compose`/`kubernetes`/`tls`，每个 format 独立 1-based 计数，按 walker 文件顺序、文件内检查顺序）；每条 observation 至少有 `location` evidence（`source` 为相对路径或单文件 basename，1-based `{ line, column }`，脱敏后 ≤200 字符 snippet，短说明 note ≤200）；`data` 含 `targetKind`/`filesScanned`/`filesSkipped`/`bytesRead`/`truncated`/`filesByFormat`/`observations`/`parseErrors`/`rulePacks`/`rulesEvaluated`/`rulesMatched`。
  - 输出上限与 guardrails：每次运行最多 2000 条 observation（超过时丢弃后续 findings、`data.truncated: true` 并添加 `Observation limit (2000) reached; remaining findings were not recorded.`）；目录 walk 跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/超限文件与符号链接（不跟随）；malformed YAML/PEM/cert/key、无 `FROM` 的 Dockerfile、无 section 的 systemd unit 等计入 `parseErrors` 并写 limitation，绝不崩溃。
  - Secret 掩码：plaintext-secret fact 仅含 `keyName` + `maskedValue`（`maskSecret` 输出；`value: null`；尾部标点裁剪仅限 systemd `ExecStart*` / Dockerfile `RUN`/`CMD`/`ENTRYPOINT` 未加引号 shell 赋值，裁剪 `;`、`&`、`|`、`,`；systemd `Environment=` 仅裁剪 `;`、`&`、`|` 并保留逗号；其他格式/指令含 Dockerfile `ENV`/`ARG` 不裁剪）；Kubernetes `Secret` `stringData` 仅列排序后的 key 名称；TLS evidence 仅 header 行或脱敏占位符，**绝不包含证书/私钥正文**；title/summary/notes/limitations/labels/`data.file` 与 `meta.target.path` 均脱敏，输出经递归 sanitize 且 snippet ≤200。
  - 静态解析限制（必须写入报告 limitations）：不跟随 nginx `include`、不解析 context override/`add_header` 继承；不解析 sshd `Match`/`Include`；不解析 systemd drop-ins/override；不检查 Dockerfile base image 内容/多阶段 copy 语义/构建环境；compose `env_file`（string/list/object path 形态、基本 dotenv 语法、`required: false` 缺失静默跳过；值只以 `keyName`/`maskedValue` 出现且 provenance 指向引用文件）与 `extends`（同文件/根内相对文件、有限合并语义含 `env_file` scalar/object/seq 全形态、保留引用文件 provenance）仅在目标根内解析，absolute/`../`/根外符号链接在读取前拒绝，缺失/断链/不可读/目录/二进制/超限/畸形引用写 limitation，`extends` 循环/深度（上限 8）与引用文件（上限 32）/单文件（262144 字节）/总字节（1048576）caps 超限置 `data.truncated: true`；多行 YAML scalar secret snippet 掩码整个值（回退 masked 占位，绝不回显原始行）；读取前 realpath 重检、`O_NOFOLLOW` 与 fstat dev/ino 校验，残余 TOCTOU 已文档化；不解析 compose `includes`/插值；不评估 Kubernetes admission/defaulting/mutating webhook/policy engine/CRD/controller，`kind: List` 递归展开但受嵌套深度 4/每文件 1000 项上限约束（超限 `data.truncated: true`，畸形项写 limitation），`.json` manifest 严格 JSON 解析（拒绝 YAML 注释/锚点/多文档等 YAML 专属特性）；TLS 不做 chain/revocation（CRL/OCSP）/hostname/网络检查，过期按 result timestamp 判断，mismatch 仅在恰好 1 证书 + 1 私钥时检查，独立私钥强度仅在无证书块时检查，加密私钥不检查；secret 检测为启发式，可能漏报/误报。

- `go_binary_audit`（本地 Go 二进制 buildinfo 静态审计，Phase 7）：
  - 目标：单个本地普通文件，显式 `--kind go-binary`（`source` 省略即 file；`requiresExplicitKind: true`、`detect: () => 0`）；支持 Go 1.18+ 内联 buildinfo 的 ELF（32/64 位 LE/BE）、Mach-O（32/64 位与 fat/universal 逐 slice）与 PE32/PE32+；不支持的容器（wasm/Plan 9/XCOFF）、pre-1.18 指针布局、畸形/截断文件、缺失 buildinfo 或超过 4 MiB 的 buildinfo 一律 `TARGET_REJECTED` + 可操作 hint，绝不静默空结果。
  - 参数（`additionalProperties: false`）：`rules` 同共享规则选择；`maxModules` 可选整数 1..5000（默认 1000；触顶 `data.truncated: true` + 明确 limitation）。固定上限：buildinfo 4 MiB、fallback magic scan 64 MiB、parser 字段 4096、adapter 字段/路径 ≤200、snippet ≤200、2000 observations、50 parseErrorDetails。
  - 输出：observations 先于 rule conclusions。observation ids：`go_binary_audit:obs:buildinfo`、`go_binary_audit:obs:setting-<n>`、`go_binary_audit:obs:module-<n>`（按分组 1-based；fat Mach-O 额外可解析 slice 用 `go_binary_audit:obs:slice-<index>-...`，主 slice 无语缀）；observation kinds 为 `go-binary.buildinfo` / `go-binary.build-setting` / `go-binary.module`；每条 observation 至少有 1 条 `file` evidence（`source` 单文件 basename 且脱敏；`offset`/`length` 为文件内绝对字节范围；`snippet` ≤200 且脱敏（buildinfo 用安全摘要而非原始二进制）；`note` ≤200；`extra` 含 `container`、可选 `slice`、`section`、`sectionSource`、`sectionStart`、`sectionOffset`（节内相对）、`record` 等）。`data`：buildinfo 汇总（container/format/bits/endianness/sliceIndex/arch/section/sectionSource/sectionOffset/fileOffset/length/toolchain/modinfoPresent/packagePath/mainModulePath/moduleCount/dependencyCount/replaceCount/buildSettingCount/hasTrimpath/vcsRevisionPresent/vcsModified/truncated）；build-setting `{ key, value }`；module `{ role, path, version, sum, replaced, replacesPath, replacesVersion, localPath, truncated }`（全部 ≤200 且脱敏；本地 replace 路径用 `maskSecret` 形式掩码，`localPath: true` 保留分类）。
  - 敏感值：`-ldflags -X ...=secret`、敏感 key 赋值（如 `custom.password=...`）、module/replace 路径中的 URL 凭据或 secret-like 片段、本地 replace 路径与 secret-like 目标文件名绝不原样出现；输出经 `redactSecretsInJsonValue(..., { extendedAssignments: true })` + `boundSnippetsInJsonValue(..., 200)` 收尾；parser 的 parseErrors/错误消息不回显原始 modinfo 行/verb 或任意 PE 节名。
  - `output.data = { targetKind: "go-binary", container, sliceIndex, buildInfoFound, toolchain, moduleCount, dependencyCount, replaceCount, buildSettingCount, observations: { buildinfo, settings, modules }, parseErrors, parseErrorDetails, truncated, maxModules, slices?, rulePacks, rulesEvaluated, rulesMatched }`；`parseErrors` 计 record-level 解析问题 + 跳过 slice，`parseErrorDetails` 为有界脱敏摘要（≤50）；`summary` 为确定性计数；`rules:"none"` 仅 observations。
  - 规则：默认评估全部 6 个内置 packs（147 条），只有 `go-binary` pack 的 5 条规则匹配 `go-binary.*` facts：`go-binary.toolchain.old`（low/CWE-1395/0.6；toolchain `< Go 1.22`，devel/gccgo/tinygo 不判定）、`go-binary.build.missing-trimpath`（low/CWE-200/0.6；需 `modinfoPresent`）、`go-binary.vcs.modified`（low/CWE-1357/0.7）、`go-binary.vcs.missing`（low/CWE-1357/0.6；需 `modinfoPresent`）、`go-binary.replace.local-path`（medium/CWE-1357/0.65）；全部 `unverified` 启发式、不做 CVE 匹配，引用同 result observation 并复制 evidence，结论 `data` 与命中 observation data 深度相等。完整规则表与解读见 `references/workflows.md` §J；限制与证据约定见 §4.6。

CLI 调用示例：

```sh
node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"minLength":6,"maxResults":50}' --json
node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"pattern":"flag\\{[^}]+\\}"}' --json
node dist/cli/main.js run generic_secret_scan --target ./config.json --json
node dist/cli/main.js run generic_secret_scan --target ./sample.bin --args '{"maxBytes":1048576,"maxResults":200}' --json
node dist/cli/main.js run generic_secret_scan --target ./large.log --args '{"offset":1048576,"limit":1048576}' --json
node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"],"rules":"none"}' --json
node dist/cli/main.js run website_tls_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
node dist/cli/main.js run frontend_audit --target ./my-web-app --kind web-frontend --json
node dist/cli/main.js run frontend_audit --target ./dist/app.js --kind javascript-bundle --args '{"rules":"frontend"}' --json
node dist/cli/main.js run frontend_audit --target ./my-web-app --kind web-frontend --args '{"rules":"none","maxFiles":500}' --json
node dist/cli/main.js run frontend_secret_scan --target ./my-web-app --kind web-frontend --json
node dist/cli/main.js run electron_audit --target ./my-electron-app --kind electron-app --json
node dist/cli/main.js run electron_audit --target ./app.asar --kind asar-archive --args '{"maxAsarEntries":2000,"maxAsarEntryBytes":2097152}' --json
node dist/cli/main.js run server_config_audit --target ./nginx.conf --kind server-config --json
node dist/cli/main.js run server_config_audit --target ./configs --kind server-config --args '{"rules":"server-config"}' --json
node dist/cli/main.js run server_config_audit --target ./sshd_config --kind server-config --args '{"rules":"none"}' --json
node dist/cli/main.js run server_config_audit --target ./Dockerfile --kind server-config --args '{"rules":"server-config.dockerfile.non-root-user"}' --json
# Phase 7 Go binary audit (single regular file; explicit kind required)
node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --json
node dist/cli/main.js run go_binary_audit --target ./myservice --kind go-binary --args '{"rules":"none","maxModules":500}' --json
```

（`https://example.com/`、`./my-web-app`、`./dist/app.js`、`./my-electron-app`、`./app.asar`、`./nginx.conf`、`./sshd_config`、`./Dockerfile`、`./configs` 均为占位符；实际使用时替换为用户已授权的 URL/本地路径，并让 `scope` 与授权 allow-list 一致。）`generic_strings_extract` 自 Phase 6A F1 起对命中 secret 的字符串默认掩码（`data.redacted: true` / `secretPatternIds`，无原文开关），普通字符串保持原样；凭据线索与分类 secret 扫描使用 `generic_secret_scan`。

MCP `tools/call` 的 `arguments` 必须包含 `target`。按 `tools/list` 中各工具的 `inputSchema.required` 和 `properties.kind.enum` 选择 `kind`，其他参数也放在 `arguments` 中。

- `kind` 必填。`frontend_audit` 和 `frontend_secret_scan` 使用 `web-frontend` 或 `javascript-bundle`，`electron_audit` 使用 `electron-app` 或 `asar-archive`，`server_config_audit` 使用 `server-config`，`go_binary_audit` 使用 `go-binary`。
- `kind` 可省略。`generic_strings_extract` 和 `generic_secret_scan` 自动识别 `generic-file`，`website_audit` 和 `website_tls_audit` 自动识别 `website`，网站工具仍须传 `scope`。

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

```json
{
  "name": "electron_audit",
  "arguments": {
    "target": "/abs/path/app.asar",
    "kind": "asar-archive",
    "maxAsarEntries": 2000
  }
}
```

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

本地 strings 的 MCP 示例：`{ "name": "generic_strings_extract", "arguments": { "target": "/abs/path/sample.bin", "pattern": "flag\\{[^}]+\\}" } }`（命中 secret 的字符串会在结果中掩码，不存在返回原文的参数）。

本地 secret scan 的 MCP 示例：`{ "name": "generic_secret_scan", "arguments": { "target": "/abs/path/config.json", "maxResults": 200 } }`。

### Step 4 — 取证

分段读取同一文件时，尽量沿用同一 MCP 服务或库运行器。每段的 `meta.target.sha256` 都覆盖整个文件，正偏移续读可复用经文件元数据核对的摘要。独立 CLI 进程各自计算。合并各段结果前核对 `sizeBytes` 和 `sha256`，如果发生变化，改用稳定副本从 `offset=0` 重新开始。

- 用 `target` + 工具参数调用；**完整保留 `ToolRunResult` JSON**（CLI `--json` 的 stdout，或 MCP 的 `content[0].text` / `structuredContent`）。不要编辑、裁剪或重排原始工具结果。
- 记录：工具名、参数（含 `scope`/`rules`）、`meta.timestamp`、`meta.target`（`path`/`kind`/`adapter`，file target 的 `sizeBytes`/`sha256`）、`meta.wardVersion`。
- **Rule conclusion `data` 契约**：默认结论 `data` 与匹配 fact payload 深度相等（单 fact observation 即等于 backing observation 的 `data`；fact 中缺失的可选字段在结论中同样省略，不补 `null` 占位；规则不回显未知字段）；`frontend.dependency` 结论镜像合并 observation 里的单条依赖 payload；`website` pack 是唯一内置投影例外（紧凑 match 相关字段 + 固定指标，白名单见 `references/evidence-contract.md` §3.2 与 `test/rules-website.test.ts`）。
- **本地 `generic_strings_extract`**：`data = { scannedBytes, returned, truncated, encoding, minLength }`；`scannedBytes` 是**本次请求范围（`offset..offset+limit`）内**扫描的字节数，**不是**绝对文件位置；`truncated: true` 表示达到 `maxResults` 提前停止，`limitations` 会给出 "additional matching strings may exist after byte offset 0x..."，其中的 `0x...` 是**绝对文件字节偏移**。后续跟进用 `offset`（设为该绝对偏移 + 1）和/或提高 `maxResults`、加 `pattern` 收窄；**不要假设已扫描全文件**。每条 finding 的 `data`（普通非 secret 字符串为 `{ value, offset, length, encoding }`；命中 secret 时 `value` 为共享掩码值并带 `redacted: true` 与 `secretPatternIds`，`offset`/`length` 仍是原始字节定位）与 `evidence[0]`（`kind: "string"`、`source`（secret-like 路径已脱敏）、`offset`、`length`、掩码后 ≤200 字符 `snippet`、`note`）互相印证；原始 secret 绝不进入结果，只有掩码值可引用。
- **本地 `generic_secret_scan`**：`data = { scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary, rulePacks, rulesEvaluated, rulesMatched }`（`returned` 计 masked observation matches）；每条 finding 是 `findingType: "observation"`、`kind: "secret.match"`，`data = { patternId, category, label, keyName?, maskedValue, offset, length, line?, column?, binary }`（文本有 1-based `line`/`column`，按字节计数；二进制无 line/column），`verification.status: "unverified"`。`evidence[0]` 文本为 `kind: "location"`（`source`、`offset`、`length`、`location { line, column }`、掩码后 ≤200 字符 `snippet`、`note`、`extra`），二进制为 `kind: "string"`（`source`、`offset`、`length`、可打印掩码后 `snippet`、`note`、`extra`）；`source` 与 `meta.target.path` 中的 secret-like 路径标签（含 `API_TOKEN=...` 形式的敏感键赋值）会被掩码，snippet 对敏感键赋值一律掩码（短/小写/相邻值也掩码，占位符除外）。`data.truncated: true` 可能来自 `maxBytes`/`limit` 范围截断、`maxResults` 上限（≤1000）或相邻未闭合 PEM header 合并；完整匹配恰在切口结束（`end <= rangeEnd`）时本轮已报告，跨过切口继续的匹配只在续扫以完整长度出现一次且不重复；run `limitations` 会给出具体原因与唯一有效的后续 `offset`（`maxResults` 与 range 同时触发时以 capped `lastEmittedEnd` 为准且不输出冲突的 range offset；`maxBytes`/`limit` 续扫回看最多 64 KiB 以命中跨切分边界 secret 且不重复已结束于 offset 或之前的匹配；见 `references/workflows.md` §I），**不要假设已扫描全文件**。
- **`website_audit`**：findings 顺序为 observations 在前、rule conclusions 在后：
  - 根响应 observation `website_audit:obs:http-root`：`kind: "http.response"`，`evidence` 为 `http`；`data` 含 `url` / `finalUrl` / `status` / `isHttps` / `headerNames` / `headers` / `cors` / `redirectChain` / `blockedDowngrade` / `directoryListing` / `bodyBytesRead` / `bodyTruncated`。`headers` 选中键包含 HSTS、CSP、CSP-Report-Only、nosniff、X-Frame-Options、Referrer-Policy、Permissions-Policy、COOP/COEP/CORP、CORS、Server、X-Powered-By、Content-Type（值 ≤512 字符）；`redirectChain` 的 `url`/`location` 已脱敏（不含 userinfo）；`blockedDowngrade` 为被阻止的 HTTPS→HTTP 降级（`{ url, status, location, targetUrl }` 或 `null`）；root evidence `snippet` 为 status + 选中 headers，仅当 `directoryListing: true` 时追加 `body: ` 与最多 200 字符的正文摘录。
  - 每个 cookie 一条 observation `website_audit:obs:cookie-<n>`：`kind: "http.cookie"`，`data` 含 `url` / `name` / `secure` / `httpOnly` / `sameSite` / `domain` / `path` / `expires` / `maxAge`（后四项为 null 或有限元数据：domain 小写去前导点 ≤253 字符、path ≤200 字符、expires 为 ISO-8601 UTC 或 `null`、maxAge 为安全整数或 `null`；domain/path 使用 `extendedAssignments` 脱敏，`Path=/token=...` 等敏感赋值不会原样输出）；cookie value 始终 `<redacted>`，snippet 只保留属性摘要。
  - 每个暴露 probe 一条 observation `website_audit:obs:probe-<i>`：`kind: "http.probe"`，`data` 含 `url` / `path` / `status` / `contentType` / `indicators`（`gitHead`、`envFile`、`backupFile`、`serverStatus`）；`.env`/`.git` 正文绝不记录。
  - 默认规则结论 `website_audit:rule:<ruleId>`（同一规则多次匹配追加 `:2`、`:3`...）：`findingType: "conclusion"`，带 `rule: { id, pack: "website", version: "1.1.0" }`、`severity`、`cwe`、`confidence`、`verification`、`references`（即 backing observation id）、从 observation 复制的 `evidence`、`remediation: { summary, steps, links }`、`limitations`。
  - `data` 含 `requestedUrl` / `finalUrl` / `method` / `requestsMade` / `maxRequests` / `rateLimitPerSecond` / `timeoutMs` / `scope` / `probesPlanned` / `probesAttempted` / `probesSkipped` / `truncated` / `rulePacks` / `rulesEvaluated` / `rulesMatched`；`summary` 统计 observations/conclusions；run `limitations` 说明被阻止的 redirect（含 HTTPS→HTTP 降级）/ request cap。
- **`website_tls_audit`**：主握手 observation `website_tls_audit:obs:handshake`（`kind: "tls.handshake"`，`evidence` 为 `tls`，`source` 为 `host:port`；`data` 含 `host` / `port` / `protocol` / `cipher` / `authorized` / `authorizationError` / `hostnameValid` / `hostnameError` / `certificate { subject, issuer, san, validFrom, validTo, fingerprintSha256, signatureAlgorithm, publicKeyType, publicKeyBits, namedCurve, selfSigned, chainLength }`；证书字段有上限：subject/issuer 截断到 512 字符、每个 SAN 条目 255 字符、最多保留 64 个 SAN 条目，signatureAlgorithm ≤200 字符、namedCurve ≤100 字符，截断值以 `...` 结尾并在 run `limitations` 标注；selfSigned 表示 subject 等于 issuer；chainLength 为有界遍历 presented 链得到的唯一证书数（最多 6 层、循环保护，超过时写 run limitation；不输出证书/私钥正文）），加上两个 legacy probe observation `website_tls_audit:obs:legacy-tlsv1` 与 `website_tls_audit:obs:legacy-tlsv1_1`（`kind: "tls.protocol-probe"`，`data` 含 `host` / `port` / `protocol` / `supported` / `error`）。Rule conclusions id 为 `website_tls_audit:rule:<ruleId>`，其 `data` 为该规则的紧凑投影（见上）；`output.data` 含 `host` / `port` / `protocol` / `cipher` / `authorized` / `hostnameValid` / `legacyProbes` / `requestsMade` / `rateLimitPerSecond` / `timeoutMs` / `scope` / `rulePacks` / `rulesEvaluated` / `rulesMatched`。
  - Legacy probe 失败/不支持可能取决于本地 Node/OpenSSL 策略，**不证明**服务器拒绝该协议；引用时保留 observation 的 `error` 并在报告中说明该局限。证书链/信任不做 DNS/网络或信任库校验（`authorized` 仅反映握手时本地校验结果）；X.509 元数据解析失败时字段为 null/false 并写 run limitation。
- **`frontend_audit`**：observations 在前、rule conclusions 在后；确定性 observation ids：`frontend_audit:obs:secret-<n>`、`frontend_audit:obs:sourcemap-<n>`、`frontend_audit:obs:env-<n>`、`frontend_audit:obs:debug-<n>`、`frontend_audit:obs:dependencies`、`frontend_audit:obs:pattern-<n>`、`frontend_audit:obs:sri-<n>`、`frontend_audit:obs:csp-<n>`（每个 fact 的 `observationId` 指向其 observation；多个 dependency facts 共享 `frontend_audit:obs:dependencies`）。`data` 含 `targetKind` / `filesScanned` / `filesSkipped` / `bytesRead` / `truncated` / `observations { secrets, sourceMaps, envFiles, debugConfigs, dependencies, patterns, sri, csp }` / `rulePacks [{ id, version }]` / `rulesEvaluated` / `rulesMatched`；`summary` 为确定性的扫描文件数、各类 observation 数与结论数统计。Evidence 复用既有 kind：文本匹配用 `location`（`source` 为相对 target root 的正斜杠路径，单文件 target 为 basename；`location { line, column }` 1-based；`snippet` ≤200 字符且已对 secret 掩码（脱敏后再截断保证 ≤200）；`note` 说明检查项），`package.json` 用 `json`（`extra.keyPath`），app 级事实用 `file`，source-map 内嵌源码用 `source: "<map 相对路径> → <sources[i]>"`（绝不 dump map 正文）。Secret findings 保持 observation，rule conclusions 引用对应 observation id 并复制其**掩码后** evidence；secret findings 达到每次运行 1000 条上限或相邻未闭合 PEM header 合并改变输出时 `data.truncated: true` 并写入 run limitation；`kind`/rule ids 见 `references/workflows.md` §F 与 `references/evidence-contract.md`。
- **`frontend_secret_scan`**：仅做硬编码 secret 扫描（含 `.map` 的 `sourcesContent` 虚拟源文件）；observation ids `frontend_secret_scan:obs:secret-<n>`，clean source map 不产生 secret finding；`data` 含 `targetKind` / `filesScanned` / `filesSkipped` / `bytesRead` / `truncated` / `secretsFound` / `rulePacks` / `rulesEvaluated` / `rulesMatched`；secret findings 达到每次运行 1000 条上限或相邻未闭合 PEM header 合并改变输出时 `data.truncated: true` 并写入 run limitation，`snippet` 在脱敏后保证 ≤200 字符。
- **`electron_audit`**：observations 在前、rule conclusions 在后；observation ids：`electron_audit:obs:web-preferences-<n>`、`electron_audit:obs:csp-<n>`、`electron_audit:obs:context-bridge-<n>`、`electron_audit:obs:navigation-<n>`、`electron_audit:obs:open-external-<n>`、`electron_audit:obs:cert-validation-<n>`、`electron_audit:obs:auto-update-<n>`、`electron_audit:obs:secret-<n>`（navigation/auto-update 为 app 级事实，可被多个 facts 共享）。`data` 含 `targetKind` / `filesScanned` / `filesSkipped` / `bytesRead` / `truncated` / `asarEntriesScanned`（directory target 为 `null`）/ `asarEntriesSkipped`（directory target 为 `null`）/ `observations { webPreferences, csp, contextBridge, navigation, openExternal, certValidation, autoUpdate, secrets }` / `rulePacks` / `rulesEvaluated` / `rulesMatched`。ASAR 条目 evidence 的 `source` 为 `<archive basename>:<entry path>`（如 `app.asar:dist/main.js`），`location` 为条目内容内的 1-based 行/列，`snippet` 已掩码且在脱敏后保证 ≤200 字符；secret findings 达到每次运行 1000 条上限或相邻未闭合 PEM header 合并时 `data.truncated: true` 并有 run limitation。详见 `references/workflows.md` §G。
- **`server_config_audit`**：observations 在前、rule conclusions 在后；observation ids 为 `server_config_audit:obs:<format>-<n>`（`nginx`/`sshd`/`systemd`/`dockerfile`/`compose`/`kubernetes`/`tls`，每个 format 独立 1-based 计数；顺序 = walker 文件顺序 + 文件内检查顺序）。每条 observation 至少有 `location` evidence（`source` 为相对路径或单文件 basename，1-based `location { line, column }`，脱敏后 ≤200 字符 `snippet`，`note` 说明检查项）；`data` 字段按 format 固定（`server-config.nginx` 含 `file`/`line`/`column`/`check`/`value`/`missing?`；`server-config.sshd` 含 `directive`/`value`/`matched?`；`server-config.systemd` 含 `unit`/`value`/`missing?`/`keyName?`/`maskedValue?`；`server-config.dockerfile` 含 `instruction`/`stage`/`value`/`keyName?`/`maskedValue?`；`server-config.compose` 含 `service`/`value`/`keyName?`/`maskedValue?`；`server-config.kubernetes` 含 `documentIndex`/`kind`/`name`/`value`/`keyName?`/`maskedValue?`；`server-config.tls` 含 `blockIndex`/`subject`/`issuer`/`validFrom`/`validTo`/`signatureAlgorithm`/`publicKeyType`/`publicKeyBits`/`value`）。`output.data = { targetKind, filesScanned, filesSkipped, bytesRead, truncated, filesByFormat { nginx, sshd, systemd, dockerfile, compose, kubernetes, tls }, observations { ...同 7 keys... }, parseErrors, rulePacks, rulesEvaluated, rulesMatched }`；`summary` 为确定性计数。Rule conclusions id 为 `server_config_audit:rule:<ruleId>`（重复匹配 `:2`、`:3`...），带 `rule: { id, pack: "server-config", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`、`references`（同 result observation id）、复制自 observation 的 evidence、`remediation` 与 `limitations`。Secret 只出现掩码值/`keyName`（Kubernetes `Secret` `stringData` 仅 key 名称；TLS evidence 不含证书/私钥正文）；`parseErrors` 表示分类后解析失败的 YAML/PEM/Dockerfile/systemd 文件数；完整规则与解读见 `references/workflows.md` §H。
- **只看原始观测时**可传 `"rules": "none"` 重新运行（返回 observations only，`rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`）；默认规则结论则在同一 result 中与 observations 一起返回。对 `frontend_audit`/`frontend_secret_scan`/`electron_audit`/`server_config_audit`/`generic_secret_scan`/`go_binary_audit`，默认 `rules` 会评估内置 6 个 packs（147 条规则），但工具只提供自身 fact kinds（`frontend.*` / `electron.*` / `server-config.*` / `generic.secret` / `go-binary.*`），故其他 pack 的规则不会匹配；可用 `"rules":"frontend"` / `"rules":"electron"` / `"rules":"server-config"` / `"rules":"generic-secrets"` / `"rules":"go-binary"` 仅评估对应 pack。`generic_secret_scan` 的 `generic-secrets` 结论为 heuristic `unverified`，引用同 result 的 `secret.match` observation；短值 `<redacted>` 赋值不触发 generic-assignment 结论。

### Step 5 — 交叉验证与 false-positive / 冲突处理

在形成任何结论之前，先尝试**反驳**它：

- 本地 strings：按报告出的 `offset`/`length` 重新读取目标字节独立核对（例如 `xxd -s <offset> -l <length> ./sample.bin` 或 `dd`）；未 `redacted` 的普通字符串确认 `value`、`offset`、`length` 一致；`data.redacted === true` 时 `value` 是共享掩码而非原文，只回读确认偏移处确为凭据/赋值形态，**绝不把回读到的原始 secret 写入报告、日志或对话**，只引用掩码值；或运行第二次定向扫描（精确 `pattern`、不同 `encoding`、局部 `offset`/`limit`）确认可复现。
- 本地 generic secret scan：按 evidence 的 `offset`/`length`（和文本 `location { line, column }`）只读回看对应字节，确认该处确为所指模式；原始 secret 只以 `maskedValue` 形式引用，不要索取或回显原始值，不要验证/使用 secret、不联网；尝试反驳启发式误报（占位符/示例值/已掩码值/测试 fixture），必要时用相同 `offset`/`limit` 分段重跑；若存在 `generic-secrets` 规则结论（`generic_secret_scan:rule:<ruleId>`），引用其 observation id 与掩码 evidence 但不要表述为已确认泄露；未扫描/截断部分不代表没有 secret。
- Website：逐条复查 observation 的 `data`（headers、CORS、redirectChain、cookie 属性、probe indicators、TLS certificate/protocol）与 `evidence` 的 `snippet` / `note` / `extra`（CORS/redirectChain、cookie 属性、probe indicators、TLS protocol/cipher/certificate），确认规则结论引用的 observation id 确实存在于同一 result；需要时用特定 rule id 或 `"rules": "none"` 重新运行，对照 observation 事实与规则判断；TLS 可重跑 `website_tls_audit` 对比 certificate fingerprint / protocol / cipher。只允许只读复查：**不要**运行 exploits、payload、暴力破解、认证爬取，不要提交凭据或修改目标。
- 本地前端 / Electron：按 evidence 的 `source` + `location { line, column }`（或 `json` 的 `extra.keyPath`）只读回看对应文件行/`package.json` 字段/ASAR 条目内容复核；不执行代码、不启动应用、不联网、不安装依赖、不修改目标。重点尝试反驳 heuristic 结论（`verification.status: "unverified"`）：secret 可能是占位符/示例值；`.env` 可能是 dev-only 或已不在产物中；source map 可能是有意随产物发布；HTML 没有 CSP meta 可能由服务端 header 提供；`eval`/`innerHTML`/`target="_blank"`/token storage 可能出现在第三方或框架代码中（`node_modules` 已被跳过，但 vendored 代码仍会扫描）；中间件式跳转检查可能写在未扫描文件或超出 `maxFiles`/`maxTotalBytes` 截断范围；Electron navigation handler、updater 签名校验也可能位于未扫描文件或只以不同写法出现（见 `references/workflows.md` §F/§G）。**不要**为验证而运行目标应用或构造 exploit。
- 本地 server-config：按 evidence 的 `source` + `location { line, column }` 只读回看配置文件（不要连接 host、不要运行 `nginx -t` 等配置测试、不要重启服务或修改文件），核对 observation `data` 与 rule conclusion 引用。按格式尝试反驳/降级静态发现（`unverified` 规则包括 `server-config.nginx.alias-traversal-risk`、`server-config.systemd.plaintext-secret`、`server-config.dockerfile.plaintext-secret`、`server-config.compose.plaintext-secret`、`server-config.k8s.secret-plaintext`、`server-config.k8s.secret-missing-encryption-annotation`）：
  - nginx：`include` 引入的配置未分析、外层 `http`/内层 `server` 的 context override 与 `add_header` 继承/覆盖可能改变实际生效值；TLS server 判定基于字面 `listen ... ssl`/443/`ssl_certificate`；`alias` 风险标记为 `unverified`，需确认 `location` 前缀/尾部斜杠与文件布局；缺少安全 header 也可能由上游/应用注入。
  - sshd：`Match` 块与 `Include` 未解析，指令按字面评估；先出现/后出现的 `Match` 或 `Include` 可能改变实际生效值；`PasswordAuthentication yes` 需结合是否有强制 key-only 策略判断。
  - systemd：drop-in/override（`*.service.d/*.conf`）未解析；`User=` 缺失按 root 默认（可能由 drop-in 覆盖），hardening 指令可能由 drop-in 补齐；`Environment`/`ExecStart` 中的值可能是占位符或环境引用。
  - Dockerfile：仅检查文件文本，不检查 base image 内容、多阶段 `COPY` 语义与构建环境；`USER` 可能由 base image 或 entrypoint 处理；`latest-tag` 若无 tag 也可能由构建参数/镜像 digest 固定；secret 可能是占位符或 build arg 注入。
  - compose：`env_file`/`extends` 仅在目标根内解析（`includes`/变量插值仍未展开；`required: false` 缺失 env_file 静默跳过；`extends` 对 `env_file` 等 Additive 键按 scalar/object/seq 全形态 base+child 合并；多行 YAML scalar secret snippet 不会回显原始行）；被拒绝/跳过/超限的引用（根外/绝对路径/根外符号链接/缺失/不可读/二进制/超限/畸形 YAML 或 `.env` 语法/extends 循环或过深/不支持的 `format`）必须在报告 limitations 中说明，不能假装完整；从 `env_file` 或 extended base 文件得到的 finding，其 evidence `source`/`data.file` 指向引用文件相对路径、`data.service` 仍是被审计 service；`healthcheck` 可能继承自 base compose 或外部编排；secret 字面值可能是占位符；`privileged`/capabilities/network 需结合实际部署 override、编排平台或 swarm/k8s 迁移情况判断。
  - Kubernetes：admission/defaulting/mutating webhook/policy engine（如 Pod Security Admission/OPA）/controller 可能补充或拒绝危险字段；`kind: List` 已递归展开（嵌套深度 ≤4、每文件 ≤1000 项；畸形/跳过项与超限见 limitations），但 CRD/自定义资源不分析；`runAsNonRoot` 可能由 pod 与 container 之间继承/覆盖（规则已做部分继承判定）；`hostPath` 需结合节点部署与 RBAC；`Secret` `stringData` 可能只是模板/测试清单；加密注解列表有限，自定义加密方案可能使用其他注解。
  - TLS：不做 chain/revocation（CRL/OCSP）/hostname/网络检查；过期/未生效以 result `timestamp` 为准（测试证书/时钟偏差可能误报）；mismatch 仅在 1 证书 + 1 私钥时检查；独立私钥强度仅在无证书块时检查；加密私钥未检查；TLS evidence 不含正文，需只读查看对应文件头确认。
  - Secret 假阳性：占位符/环境引用会跳过，但启发式仍可能误报；只引用 `keyName`/`maskedValue`，不要索取或回显原始值。
  - `parseErrors`/`truncated`/`filesSkipped`/候选跳过 limitation 表示部分文件未完整解析或超过 2000 条 observation 上限；不要把空白结论当作安全证明。
- 本地 go-binary：按 evidence 的 `offset`/`length` 只读回看目标文件字节，确认该范围确为 buildinfo magic/记录行且 `source` 为正确 basename；核对模块/replace/设置计数与 `output.data` 一致；尝试反驳启发式规则（旧 toolchain 可能是发行版 backport/devel 版本、缺 `-trimpath` 可能因 modinfo 缺失而不判定、`vcs.missing` 可能是源码 tarball 构建、本地 replace 可能是有意的开发配置；`unverified` 规则不得表述为已确认漏洞/可利用）；不执行目标、不调用外部工具、不联网；只引用脱敏后的值/掩码路径，原始 secret 不回显。
- 设置 `verification`：`{ "status": "verified" | "refuted" | "unverified", "method": "...", "notes": "..." }`；`method` 写可复现的步骤。
- 严格区分**事实**（observation：某响应头缺失、TLS 证书不匹配、某 offset 上有某个字符串）与**解释**（conclusion：这构成某个风险/漏洞）。无法验证的解释必须标为 `unverified` 并降低 `confidence`。
- **规则结论解读**：规则结论是静态的 deterministic claim（`website` 规则通常 `verification.status: "verified"`；`frontend`/`electron` 中确定性配置/结构检查为 `verified`，secret/pattern/debug 与部分 heuristic 检查为 `unverified`；`server-config` 静态基线检查通常为 `verified`，其中 `server-config.nginx.alias-traversal-risk`、`server-config.systemd.plaintext-secret`、`server-config.dockerfile.plaintext-secret`、`server-config.compose.plaintext-secret`、`server-config.k8s.secret-plaintext`、`server-config.k8s.secret-missing-encryption-annotation` 为 `unverified`）；method 写清检查的事实/条件。`go-binary` 5 条规则全部为 heuristic `unverified`（旧 toolchain/缺 trimpath/脏构建/缺 VCS/本地 replace），需人工复核；不要把规则结论升级为"可利用"或"已入侵"；impact confirmation 需要另行验证并在 limitations 说明。
- **Agent 结论与规则结论冲突**：保留两者，不要为了"一致"而改写任一方；在 Agent conclusion 中说明分歧、给出复核证据与 `verification.notes`，或按证据将某条标为 `refuted`。
- **False positive / refutation**：如果规则结论被证据反驳（例如 CDN 在边缘添加/剥离 header、站点由 scope 外重定向、TLS 探测受本地策略影响），**不要静默删除或编辑原始工具 result/finding**；在报告中保留原 finding 引用，写一条带 `verification: { status: "refuted", method/notes }` 的说明或 agent conclusion，注明 rule id、被引用的 observation id 与反驳证据，并调整 remediation 建议。

### Step 6 — 分级与报告

- 把 observation 原样保留为 `findingType: "observation"`（可直接引用 Ward 返回的 finding 对象，含其 `id`）。
- **Rule-backed conclusions** 是工具输出的一部分：报告时保留其 `id`、`rule { id, pack, version }`、`cwe`、`severity`、`confidence`、`verification`、`references`、`evidence`、`remediation` 与 `limitations`。不要改写原始 rule finding；若要表达不同判断，写为独立的 agent conclusion。
- 需要给出自己的风险/漏洞判断时，写成独立的 `findingType: "conclusion"` finding（字段见第 4 节模板）：必须有 `confidence`（0..1）、`references`（仅填写作为依据的 observation finding id，可跨 result 引用）、至少一条 `evidence`、`limitations`；可选 `cwe`、`tags`、`verification`、`severity`、`remediation`；**必须省略 `rule`**（不得伪造 rule 元数据）。
- **未经验证不得把 observation 或 unverified rule finding 表述为"已确认漏洞"或"可被利用"**；定性分级严重性/可能性（如 high/medium/low）并说明依据。
- **Remediation 优先级**：按 `severity` 与 `confidence`（以及 `verification.status`）排序，先处理 high/critical 且 verified 的问题（如暴露的 `.git/HEAD`、`.env`、证书不受信任/主机名不匹配、CORS 反射带凭据；本地前端/Electron 的硬编码私钥/云密钥/token、source map `sourcesContent` 源码泄漏、`nodeIntegration: true`/禁用 `contextIsolation`/`webSecurity`、暴露 `ipcRenderer`/危险模块、证书校验关闭、http 更新源；server-config 的 Kubernetes `privileged`/hostPath/RBAC 通配、nginx weak SSL/alias traversal、sshd root login/empty passwords、systemd/dockerfile/compose 明文 secret/危险能力/`docker.sock`、TLS 过期/弱算法/弱密钥/不匹配）；再处理 medium/low（缺失 header、cookie 属性、version disclosure、未固定依赖、调试配置、unsafe patterns、缺失 navigation handler；server-config 的 TLS 协议缺失、安全 header 缺失、autoindex/server_tokens、密码认证/弱算法套件、systemd hardening 缺失、镜像 tag 未固定、K8s Ingress TLS 缺失等）。给出具体、可执行的修复步骤（引用规则自带的 `remediation`），说明 Ward **只提供建议、不修改目标**。
- 向用户提交的报告结构建议：
  1. **Summary** — 一句话结论 + 关键 finding（含最高 severity 的 rule conclusions；本地前端/Electron 报告需注明 secret 仅以掩码值呈现）。
  2. **Scope & authorization** — 目标（本地路径或 URL）、授权依据、scope 边界（website 的 host allow-list）、未覆盖/被拒绝的范围。
  3. **Target metadata** — `meta.target`（path/kind/adapter，file target 的 sizeBytes/sha256；URL 与 directory target 无 sizeBytes/sha256；secret-like 路径/URL 凭据已由 runner 脱敏）、tool、timestamp、wardVersion、`data` 中的请求/限流/截断字段（本地 strings/secret scan 列 `scannedBytes`/`returned`/`truncated`，secret scan 另列 `offset`/`maxResults`/`maxBytes`/`minLength`/`binary`；本地前端/Electron 列 `filesScanned`/`filesSkipped`/`bytesRead`/`truncated`、ASAR 的 `asarEntriesScanned`/`asarEntriesSkipped`、`rulePacks`/`rulesEvaluated`/`rulesMatched`；`server-config` 列 `filesScanned`/`filesSkipped`/`bytesRead`/`truncated`/`filesByFormat`/`observations`/`parseErrors`/`rulePacks`/`rulesEvaluated`/`rulesMatched`；`go-binary` 列 `container`/`sliceIndex`/`toolchain`/`moduleCount`/`dependencyCount`/`replaceCount`/`buildSettingCount`/`observations`/`parseErrors`/`truncated`/`maxModules`/`rulePacks`/`rulesEvaluated`/`rulesMatched`）。
  4. **Observations** — 列 observation finding（id + 关键事实 + evidence 引用；website 列 HTTP 状态/headers/cookies/probes/TLS 事实；本地 strings/secret scan 列 offset/length/maskedValue（文本含 line/column）；本地前端列 secrets/source maps/env/debug/dependencies/patterns/SRI/CSP；Electron 列 webPreferences/CSP/contextBridge/navigation/openExternal/cert/autoUpdate/secrets；server-config 列各格式 observation（nginx/sshd/systemd/dockerfile/compose/kubernetes/tls 的 check/value/location）；secret 仅写 key 名称与掩码值，TLS 不写证书/私钥正文）。
  5. **Rule-backed conclusions** — 列工具产出的结论（id + rule id/pack/version + CWE + severity + confidence + verification + references + remediation）。
  6. **Agent conclusions & verification** — 列自己的 conclusion（id + 判断 + confidence + references + cwe/tags + verification）与被 refute/存疑的规则发现及证据。
  7. **Remediation** — 按优先级排列的修复建议（来源 rule 或 agent；Ward 不执行修复）。
  8. **Limitations** — run/finding limitations + 未测试的内容（含 website 静态基线/探测受限等）。
  9. **Next steps** — 建议的后续人工/只读验证（不夸大，不包含 exploitation 步骤）。

### Step 7 — 列出 limitations

- 每次报告都必须列出：result 级 `limitations`、每个 finding 的 `limitations`、以及**未测试的内容**；不要宣称"已穷尽/全部覆盖"。
- 本地 strings：明确说明输出是否被截断（`truncated`）、编码覆盖缺口（`generic_strings_extract` 只识别 ASCII 0x20–0x7E 与 UTF-16LE ASCII，不解析 UTF-8 多字节）、没有 semantic/cross-reference/disassembly 分析，以及默认 secret-aware 掩码的边界（只做静态共享模式/敏感键赋值/URL/私钥检测，可能误报/漏报；PEM body 在 offset>0 时通过有界 64 KiB 前缀回看识别，BEGIN header 距离超过回看窗口、跨非可打印分隔符或非 ASCII 编码中的 secret 可能漏检；extract 采用保守 redaction 口径（含 benign 敏感键值）；`offset`/`length` 仍指向原始字节；原始 secret 绝不进入结果）。
- 本地 secret scan（`generic_secret_scan`）：明确说明仅做静态、本地只读、离线扫描；匹配是启发式（`verification.status: "unverified"`，可能误报/漏报），不验证/不使用 secret、不联网；只扫描 latin1 原始字节（不解码 UTF-16LE/UTF-32/压缩/加密内容）；使用 ≤128 KiB 窗口（64 KiB 分块 + 64 KiB overlap + 512 字节左上下文）+ 最终窗口 64 KiB lookahead 与 64 KiB 续扫 lookbehind，更长的单条匹配或 PEM 块可能漏报/部分匹配（不会在同一 offset 停滞）；完整匹配恰在切口结束时本轮报告，跨切口未完整匹配延迟到续扫；`maxBytes`（默认 16 MiB，最大 64 MiB）/`limit` 范围截断、`maxResults` 上限（≤1000）或相邻未闭合 PEM header 合并会置 `data.truncated: true` 并写 limitation（含 continuation offset；`maxBytes`/`limit` 续扫回看最多 64 KiB 以覆盖跨切分边界 secret 并以完整长度报告一次、不重复结束于 offset 或之前的匹配），未扫描/截断部分不代表安全；原始 secret/私钥正文与 END 行绝不输出。
- Website：明确说明这是配置/暴露面的**时点快照式基线检查**，不是渗透测试或漏洞利用证明；只做了 GET/TLS 只读探测与固定 curated 路径（无 fuzzing/wordlist/auth crawl/CVE matching/port scan/subdomain enum）；响应/snippet 捕获有上限（16 KiB；目录列表根 body 摘录最多 200 字符；TLS 证书 subject/issuer 512 字符、SAN 条目 255 字符且最多 64 条，signatureAlgorithm 200 字符、namedCurve 100 字符，证书链最多检查 6 张证书）；CDN/反向代理可能改变 headers；TLS legacy probe 受本地 Node/OpenSSL 策略影响，TLS 证书链/撤销/信任库不做在线验证且元数据解析失败会写 limitation；cookie 只记录有界属性元数据（值始终 redacted）；限速/请求上限可能导致 probe 被跳过（`probesSkipped`/`truncated`）或 redirect 被阻止（HTTPS→HTTP 降级、scope 外、非 http(s)、含凭据的 Location 等）；scope 仅支持 hostname/`*.domain` 通配，不支持 IPv6 字面量；动态行为、登录后 cookie/session 行为不在范围内。
- 本地前端 / Electron：明确说明仅做**静态、离线的本地只读分析**（不执行 JS、不启动应用、不联网、不验证 secret 有效性），规则结论是静态上下文判断而非可利用性证明；目录 walk 跳过 `node_modules`/`.git`/`.hg`/`.svn`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/非文本文件与符号链接（symlink 不跟随）；超过 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 会 `data.truncated: true` 并在 limitations 说明；`frontend`/`electron` 的启发式检测（secret/pattern/debug、contextBridge 暴露对象、单层 `webPreferences` 正则、导航/更新器标记匹配、openExternal 参数提取）有覆盖边界；ASAR 仅解析内存中的 header/条目（迭代解析、嵌套最多 256 层），跳过 `node_modules/**`、目录/链接、二进制/非文本/超 `maxAsarEntries`/`maxAsarEntryBytes` 的条目并计数，且读取前执行 `maxFiles`（扫描条目数）与 `maxTotalBytes`（累计读取字节）累计上限，命中即停止并写入剩余条目计数（`asarEntriesSkipped`、`truncated`、limitations）；`.env` 的 env-file observation 只报告 key 名称，`.env` 文本同时像其他文件一样参与 secret 扫描且命中值只报告掩码值；secret 只报告掩码值，不包含原始值或完整私钥；secret findings 每次运行上限 1000 条、相邻仅以空白分隔的未闭合 PEM header 合并为一条（合并/cap 改变输出时 `data.truncated: true` + 明确 limitation）；`snippet` 在最终脱敏/掩码后 ≤200 字符；本地 adapter 的 `WardError` message/hint/details（如畸形 ASAR 条目名/路径）经 secret label 脱敏。
- 本地 server-config：明确说明仅做**静态、本地只读、离线**分析（不连接 host、不探测端口、不做 live/运行时配置测试、不执行配置内容、不写文件），规则结论是静态基线而非运行时生效证明；不跟随 nginx `include`、不解析 context override/`add_header` 继承；不解析 sshd `Match`/`Include`；不解析 systemd drop-ins；不检查 Dockerfile base image/多阶段/构建环境；Compose 仅在目标根内解析 `env_file` 和 `extends`，不解析 `includes` 或变量插值。Kubernetes 支持 YAML 和严格 JSON 清单，递归展开 `kind: List`，不评估 admission/defaulting/webhook/policy engine/CRD/controller。按 Step 3 的上限和本次 `limitations` 报告未解析的引用、跳过的条目及截断情况。目录 target 同时包含被 `extends` 引用的 base Compose 文件时，base 也会作为独立文件再审计，继承 findings 可能在 base service 与 extending service 下重复出现（不同 id/service；run limitations 会写明，计数时按 evidence source+line 去重）；`maxFiles` 上限按读入的候选文件计数，混合目录达到上限时 limitation 会区分已识别与未识别候选。TLS 不做 chain/revocation/hostname/网络检查，过期以 run timestamp 为准，mismatch 仅 1 证书 + 1 私钥，独立私钥强度仅无证书块时检查，加密私钥不检查，evidence 不含证书/私钥正文；`parseErrors`/`filesSkipped`/`truncated` 与 2000 条 observation 上限说明覆盖缺口；目录跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/超限文件与符号链接（不跟随）；无法识别的候选文件被跳过并计数；单文件二进制/不支持格式被 `TARGET_REJECTED` 拒绝；YAML 由本地 `yaml` 包安全解析，parse errors 计入 `parseErrors`/limitations；secret 检测为启发式，只报告 `keyName`/`maskedValue`（K8s `Secret` `stringData` 仅 key 名称），原始值绝不输出。
- 若使用外部工具缺失或从未运行，也要写明。

## 4. 证据引用规则

1. **每个 conclusion 必须引用 observation finding id + evidence**。`references` 只填 observation 的 `id`（本地 strings 如 `"generic_strings_extract:1"`，本地 secret scan 如 `"generic_secret_scan:1"`，website observation 如 `"website_audit:obs:http-root"` / `"website_tls_audit:obs:handshake"`，本地前端 observation 如 `"frontend_audit:obs:sourcemap-1"` / `"frontend_secret_scan:obs:secret-1"`，Electron observation 如 `"electron_audit:obs:web-preferences-1"` / `"electron_audit:obs:secret-1"`，server-config observation 如 `"server_config_audit:obs:nginx-1"` / `"server_config_audit:obs:tls-1"` / `"server_config_audit:obs:kubernetes-2"`，go-binary observation 如 `"go_binary_audit:obs:buildinfo"` / `"go_binary_audit:obs:setting-1"` / `"go_binary_audit:obs:module-5"` / `"go_binary_audit:obs:slice-1-buildinfo"`），`evidence` 给出 `source` 与对应字段。Rule conclusions 必须引用**同一 result** 内的 observation，agent conclusions 可跨 result 引用 observation。规则 ID 和规则结论 ID 只用于注明出处，不能写入 `references`。
2. **精确引用证据字段**：本地 strings 的 `offset` 是字节偏移（十进制），`length` 是字节长度；`generic_strings_extract` 自 Phase 6A F1 起 `value`/`title`/`snippet`/source label 都经 secret-aware 掩码后再截断到 ≤200 字符（超出以 `...` 结尾），命中项带 `data.redacted: true` 与 `data.secretPatternIds`；原始 secret 不得复制到报告。本地 `generic_secret_scan` 的 `offset`/`length` 也是绝对字节偏移/长度；文本另有 1-based `line`/`column`（`location` evidence）且 `snippet` 为脱敏后 ≤200 字符，二进制为 `string` evidence（可打印脱敏 snippet ≤200），`data.maskedValue`/`label`/`keyName?` 与 `evidence.extra { patternId, category, keyName? }` 对应。Website 的 `http` evidence 以 URL 为 `source`，`tls` evidence 以 `host:port` 为 `source`，使用 bounded `snippet` 与结构化 `extra`；`offset`/`length`/`location` 不适用于 `http`/`tls`。本地前端/Electron evidence 复用既有 kinds：`location`（`source` 为相对 target root 的正斜杠路径，单文件 target 为 basename；`location { line, column }` 为 1-based；`snippet` 最终 ≤200 字符且已掩码，截断发生在脱敏/掩码之后）、`json`（`package.json` 事实，`extra.keyPath`）、`file`（app 级事实）；ASAR 条目 `source` 为 `<archive basename>:<entry path>`（如 `app.asar:dist/main.js`），source-map 内嵌源为 `<map 相对路径> → <sources[i]>`；文件名/条目名等 label、标题、data.file、notes、limitations 与 summary 均经 secret 掩码（如 `AKIA…VW.js`），URL 中 userinfo 与敏感 query 参数值被移除/替换为 `<redacted>`。引用时保留 Ward 原始数值与内容，不要改写或四舍五入；cookie 值、`.env`/`.git` 正文不记录；`.env` 的 env-file observation 只报告 key 名称，`.env` 文本参与 secret 扫描时只保留掩码值；secret 只报告掩码值（`maskSecret`：长度 >= 10 为前 4 字符 + `…` + 后 2 字符，否则 `<redacted>`；私钥块为 header + `<redacted>`），原始 secret 值绝不复制到报告/对话；URL/Location 中的 userinfo 凭据永不出现（重定向带凭据会被阻止并脱敏）；目录列表正文摘录有界（≤200 字符）。
3. **server-config evidence 约定**：复用既有 `location`（`source` 为相对 target root 的正斜杠路径，单文件 target 为 basename；`location { line, column }` 为 1-based；`snippet` 最终 ≤200 字符且已掩码）与 `json`/`file`（如需要）；`data` 按 format 固定（`server-config.nginx`/`server-config.sshd`/`server-config.systemd`/`server-config.dockerfile`/`server-config.compose`/`server-config.kubernetes`/`server-config.tls`）；secret 只报告 `keyName` 与 `maskedValue`（Kubernetes `Secret` `stringData` 只报告 sorted key 名称），TLS evidence 不含证书/私钥正文；URL 凭据与 secret-like 路径/label 会脱敏；每个 observation 有 `server_config_audit:obs:<format>-<n>` 唯一 id，rule conclusions 引用同一 result 的 observation ids 并复制其 evidence。
4. **observation 与 conclusion 不得混写**：一个 finding 要么是事实，要么是判断；不要把判断塞进 `findingType: "observation"`，也不要把原始字符串/响应头直接标为 "vulnerability"。
5. **Rule vs Agent conclusion**：`rule: { id, pack, version }` 只出现在 rule-scan 工具产出的 rule-backed conclusion 上（并且必须同时带 `cwe`、`severity`、`confidence`、`verification`、`references`、`remediation`）；agent/analyst 写的 conclusion **必须省略 `rule`**，不得伪造 rule 元数据；`severity`/`remediation` 对 agent conclusion 可选。
6. **confidence guide**：
   - 已独立验证/可复现（如字节复核一致、rule 的 deterministic fact 检查、`verification.status: "verified"`）：`>= 0.9`；
   - 有较强静态证据支持但未端到端复现（`verification.status: "unverified"`，方法明确）：`0.6–0.9`；
   - 只是假设/推测：`< 0.6`，标 `verification.status: "unverified"`，并在 `limitations` 中明确说明。
7. **conclusion 模板**（agent conclusion；完整 `ToolRunResult` envelope，便于用 `deserializeResult` 或 `schema/ward-result.schema.json` 直接校验；注意它**不含 `rule`**；rule-backed conclusion 的合法示例见 `skills/ward/references/evidence-contract.md` §7(b)）：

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

说明：result 的 `meta` 沿用来源 observation result 的 `target`/`tool`/`adapter`/`wardVersion`，并在 result 与 finding 上使用同一个报告时间戳（validator 要求 `meta.target.adapter === meta.adapter`，且每个 finding 的 `meta` 与 result `meta` 的 `target`/`tool`/`adapter`/`timestamp` 完全一致）；`references` 必须是观测 finding 的 id；`confidence` 必须在 0..1；agent conclusion 省略 `rule`，`severity`/`remediation` 为可选。URL target 的 `TargetRef` 中 `path` 为 URL 且省略 `sizeBytes`/`sha256`。完整契约见 `skills/ward/references/evidence-contract.md` 与 `docs/evidence-contract.md`。

## 5. 输出与错误处理

- **给用户的报告**：按 Step 6 的结构输出（Summary / Scope & authorization / Target metadata / Observations / Rule-backed conclusions / Agent conclusions & verification / Remediation / Limitations / Next steps），所有结论带 finding id + evidence 引用。
- **机器结果**：始终是 `ToolRunResult`（`schemaVersion: 1`）；CLI `--json` 输出 canonical 单行 JSON（stdout），错误时 stdout 为空、错误在 stderr。`--json` 输出与错误格式自 Phase 2 起保持不变（Phase 3/4 未改动契约，`schemaVersion` 仍为 1）。
- **MCP 成功**：`content[0].text` 是 canonical `ToolRunResult` JSON，`structuredContent` 是同一对象。
- **MCP 预期失败**：返回 `{ isError: true, content: [{ type: "text", text: <canonical ErrorPayload JSON> }] }`；CLI `--json` 失败时 stderr 是 `{"error":{"code","message","hint?","details?"}}`，退出码即 `error.exitCode`。
- **遇到 ErrorPayload 时**：先读 `code`、`hint` 与 `details`（完整表见 `references/workflows.md` §C）：
  - `INVALID_ARGUMENT`（exit 2）→ 按 `ward tools <kind>` 的 `inputSchema` 修正参数；检查 `details.issues`（人类模式同样打印 `details.issues` 的 path/message）；`kind` 缺失时检查 `details.field: "kind"` / `details.allowedKinds` 并按 `hint` 传入所需 `--kind`（或 MCP `kind`）。常见情况包括 CLI 未传必填的 `--kind`、MCP 缺少必填的 `kind` 或为此参数传入工具不支持的值、无效 `pattern`、`utf16le` 的奇数 `offset`、非法 `scope`（缺省/格式错误/未含目标 host 的格式问题）、未知 `rules` 选择（`hint` 列出可用 pack 名称与规则数量；完整 pack/rule ids 读 `details.availablePacks` / `details.availableRules`）、未知 `--args` 字段、超出范围的 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes`/`maxAsarEntries`/`maxAsarEntryBytes`/`maxModules`（或非整数）。
  - `TARGET_REJECTED`（exit 3）→ 核对目标：不可读文件、目标 URL 非法/含凭据、目标 host 不在 `scope` 内（发出任何请求前拒绝）、`website_tls_audit` 收到非 `https://` URL、directory target 不是目录、**本地前端/Electron 目标无效**（如损坏/畸形或嵌套过深的 ASAR header → 按 hint 改用 `--kind electron-app` 传入未打包源码目录；二进制 `javascript-bundle` 被拒绝，不要当作文本 bundle）、**server-config 单文件目标无效**（非普通文件/目录、二进制文件或无法识别的格式 → 按 hint 传文本配置文件或改用支持的 7 种格式）、**go-binary 目标无效**（非 ELF/Mach-O/PE、wasm/Plan 9/XCOFF、pre-Go 1.18 指针布局、畸形/截断容器或 buildinfo、缺失 buildinfo 或 buildinfo 超过 4 MiB → 按 hint 改用 Go 1.18+ 受支持容器、`generic_strings_extract`/`generic_secret_scan` 或核对文件完整性）；按 hint 调整或如实报告拒绝。
  - `TARGET_NOT_FOUND` / `TARGET_NOT_A_FILE`（exit 3）→ 仍为 file target 错误：核对路径、是否为普通文件、是否可读（directory target 请传目录并使用对应 `--kind`）。
  - `TARGET_UNSUPPORTED`（exit 3）→ 查看支持的 target kinds（`targets`）；不要猜测 adapter 能力，如实报告不支持或改用正确 `--kind`。**Phase 3 本地 kind（`web-frontend`/`javascript-bundle`/`electron-app`/`asar-archive`）、Phase 4 `server-config` 与 Phase 7 `go-binary` 必须显式传 `--kind`**（`detect()` 为 0）；遗漏 `--kind` 时按 `INVALID_ARGUMENT` 的 `hint`/`details.allowedKinds` 改用正确 `--kind` 重试（`--kind` 值不存在时才是 `TARGET_UNSUPPORTED`）。
  - `TOOL_NOT_FOUND`（exit 4）→ 该工具不存在或不属于当前 target kind；用 `ward tools <kind>` 查看可用工具。
  - `MISSING_EXTERNAL_TOOL`（exit 5）→ 告诉用户缺少哪个工具及 `hint` 中的安装方式（`installHint`）；**绝不伪造结果或用其他方式假装成功**。
  - `TOOL_EXECUTION_FAILED`（exit 1）→ 视为工具/adapter 执行失败，包括 website 的 DNS/连接/TLS/超时失败，或本地前端/Electron 扫描中发现的畸形 ASAR 条目/解析异常；读 `message`/`details`；若为 TLS 校验失败，`hint` 会建议使用 `website_tls_audit` 以记录证书事实；向用户报告，不要静默降级或编造结果。注意：`server_config_audit` 中分类后可解析性失败的 YAML/PEM/Dockerfile/systemd 文件不会抛错，而是计入 `parseErrors` 并写 limitation。
  - `RESULT_INVALID` / `INTERNAL_ERROR`（exit 1）→ 结果不符合契约或非预期内部错误。遇到规则结论的 `references` 错误时，核对每个 ID 是否都指向同一结果内的 observation。收集 `details.issues`/`message` 报告给用户，不要忽略。
- **输出被截断**：
  - 本地 strings（`data.truncated: true`）→ `limitations` 给出的是**绝对文件字节偏移**，用 `offset = 该偏移 + 1`（配合 `limit`）继续，或提高 `maxResults` / 加 `pattern` 收窄后重新取证，并在报告中说明截断；`data.scannedBytes` 只是本次请求范围内的扫描字节数，不能当作绝对位置。
  - 本地 secret scan（`data.truncated: true`）→ 读取 run limitations：`maxBytes`/`limit` 范围截断会给出 `Use offset=<next>`（可直接作为下一次 `offset` 继续），`maxResults` 上限会给出 `Use offset=<next>` 与绝对字节偏移；**当 `maxResults` 与 range 同时截断时只会出现一个 `Use offset`，即 capped offset（`lastEmittedEnd`），按它续扫（可重复使用相同参数）才不会跳过已扫描但未返回的匹配**；相邻未闭合 PEM header 合并会写明确说明；不要假设被截断/未扫描部分没有 secret，报告中列出覆盖范围与后续分段计划。
  - Website（`data.truncated`、`bodyTruncated`、`probesSkipped`、run limitations 中 blocked redirect / request cap）→ 响应正文只捕获前 16 KiB，probe 可能因 `maxRequests`/`rateLimitPerSecond` 被跳过，scope 外或 HTTPS→HTTP 降级 redirect 被阻止；在报告中如实说明覆盖缺口，不要假设未探测路径不存在问题。
  - 本地 server-config（`data.truncated`、`filesSkipped`、`parseErrors`、run limitations）→ 达到 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes`、单文件部分读取、跳过超大小/符号链接/二进制文件、无法识别的候选文件被跳过，或 observation 达到每次运行 2000 条上限（`Observation limit (2000) reached; remaining findings were not recorded.`）都会写入 run limitations；`parseErrors` 记录分类后解析失败的 YAML/PEM/Dockerfile/systemd 文件；在报告中列出覆盖缺口，可在授权范围内调整参数重跑，不要假设被跳过/截断部分没有问题。
  - 本地前端 / Electron（`data.truncated`、`filesSkipped`、`asarEntriesSkipped`、run limitations）→ 达到 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes`、跳过超大小文件、跳过符号链接/二进制/非文本文件、ASAR `maxAsarEntries`/`maxAsarEntryBytes`/`maxFiles`（扫描条目数）/`maxTotalBytes`（累计读取字节）上限或跳过 `node_modules/**`、secret findings 达到 1000 条上限或相邻未闭合 PEM header 合并改变输出等都会在 run limitations 说明（后两者同时置 `data.truncated: true`）；在报告中列出这些覆盖缺口，可在授权范围内提高上限后重跑（注意避免扫描巨量 `node_modules` 或超大归档），不要假设被跳过/截断部分没有问题。
  - 本地 go-binary（`data.truncated: true`、`parseErrors`、`parseErrorDetails`）→ 达到 `maxModules`、buildinfo 4 MiB/fallback 64 MiB/field 上限、2000 observation 上限或 parseErrorDetails 50 条上限都会置 `truncated: true` 并写 run limitations；`parseErrors`/`parseErrorDetails` 记录被跳过/畸形的 modinfo 行或 fat Mach-O slice；截断/跳过部分不代表没有记录或问题，可在授权范围内调整 `maxModules` 或拆分检查，不要编造缺失模块。

## 6. 合规边界重申

- Ward 仅用于合法、已授权的安全研究/测试、教学、interoperability work、CTF 和调试自有软件，以及对已授权站点做只读安全基线审计。
- 不用于 DRM、license/authorization checks、anti-cheat 绕过，不用于获取未授权访问；website 工具不用于漏洞利用、暴力破解、认证爬取、端口扫描或子域名枚举。
- 授权不清晰时：停止并询问用户；对范围外目标：拒绝并说明原因（website 必须在 `scope` 中明确 in-scope hosts）。
- 不要夸大结论；未验证/ heuristic 的判断必须标注 `unverified` 与较低 `confidence`，保留全部 `limitations`；不要编辑或静默删除工具返回的 finding，冲突/误报通过 verification 说明处理。
- 本地前端/Electron 边界：只做授权的本地只读文件分析（`web-frontend`/`javascript-bundle`/`electron-app`/`asar-archive`）；不执行目标代码、不发起网络请求、不启动应用、不把 ASAR 解包落盘；secret 只报告掩码值，原始值不回显；不要使用 Ward 做绕过 license/DRM/anti-cheat 或未授权目标分析。
- 本地 server-config 边界：只做授权的本地静态配置文件分析（`server-config` kind，`source: path` 单个普通文件或目录）；不连接配置中出现的 host、不做端口扫描、不做 live/运行时配置测试（不要运行 `nginx -t`、`sshd -t`、`systemd-analyze` 或重启/加载配置）、不写文件、不执行配置内容；secret 只报告 `keyName`/`maskedValue`（K8s `Secret` `stringData` 仅 key 名称）与脱敏 snippet，TLS evidence 不含证书/私钥正文；不要用 Ward 做凭据收集或未授权主机/配置测试。
- 本地 generic secret scan 边界：只做授权的本地普通文件只读离线扫描（`generic-file` / `generic_secret_scan`）；不联网、不执行目标内容、不写文件、不修改目标；secret 只报告 `maskedValue`/`label`/`keyName?` 与脱敏有界 snippet，原始 secret 与私钥正文绝不回显；不要把启发式 `unverified` 结果表述为已确认泄露或可利用。
- 本地 go-binary 边界：只做授权的本地单个 Go 可执行文件只读离线静态 buildinfo 审计（`go-binary` / `go_binary_audit`）；不执行目标、不反汇编/读符号表/DWARF、不调用外部工具、不联网、不写文件、不修改目标；不做 CVE/漏洞匹配或目录批量扫描；build settings/模块/replace 含敏感信息时仅引用已脱敏输出与掩码后的本地 replace 路径，原始 secret 不回显；5 条规则均为启发式 `unverified`，不得表述为已确认漏洞/可利用。`generic_strings_extract` 自 Phase 6A F1 起同样只输出掩码值（命中项 `data.redacted`/`secretPatternIds`），不要试图绕过或索取原始 secret。
- 路线图：Phase 1（generic-strings）、Phase 2 Option A（website adapter + `website` rule pack 43 条（v1.1.0））、Phase 3 Option B（frontend adapter `frontend_audit`/`frontend_secret_scan` + `frontend` rule pack 17 条；electron adapter `electron_audit` + `electron` rule pack 25 条）、Phase 4 Option C（server-config adapter `server_config_audit` + `server-config` rule pack 53 条）、Phase 5 item #26（`generic_secret_scan` + Phase 4.1 加固）、item #27（`generic-secrets` 规则包，4 条）、item #28（server-config B-MVP 解析深度：Compose 根内 `env_file`/`extends`、Kubernetes `kind: List` 展开与 JSON manifest）与 Phase 6A F1（`generic_strings_extract` 默认 secret-aware 掩码）均已实现（5 个 pack，内置共 142 条规则；8 个工具、7 个 target kind、29 种 fact kind）；Phase 6B-1 已实现 website 采集/契约基础（共享 X.509 helper、COOP/COEP/CORP/CSP-Report-Only 头、cookie Domain/Path/Expires/Max-Age 元数据与 TLS 证书 signature/key/curve/selfSigned/chainLength 元数据），Phase 6B-2 已将 website 规则包升级为 v1.1.0（43 条值级 HTTP/TLS 规则；无新增工具/target kind/fact kind/evidence kind，`schemaVersion` 仍为 1）。Phase 7（`go-binary` adapter `go_binary_audit` + `go-binary` rule pack 5 条、3 个 go-binary fact kinds、`schemaVersion: 1` 无新增 evidence kind）已实现（当前 6 个 pack、内置共 147 条规则；9 个工具、8 个 target kind、32 种 fact kind）；native binary、`dotnet-assembly`、`apk` 与 pre-1.18/wasm/目录批量扫描仍暂缓。
