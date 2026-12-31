---
name: ward
description: Ward 是一个面向 coding agents 的 evidence-first 安全分析工具包（MCP server + CLI）。当你需要对**已获授权**的本地目标文件/目录、本地 Web frontend/Electron 产物或**已获授权的站点 URL** 做只读安全分析时加载本技能：未知二进制/样本 triage、CTF 题目、strings 与 offset 证据提取、端点/凭据线索排查、授权 website 安全基线审计（HTTP headers/CORS/cookies/暴露指标/TLS 基线）、本地 Web frontend 审计（secrets/source maps/.env/debug/依赖/unsafe patterns/SRI/CSP，`frontend_audit`/`frontend_secret_scan`）、本地 Electron 审计（webPreferences/CSP/contextBridge/navigation/openExternal/cert/autoUpdate/secrets，`electron_audit`）、规则结论解读与 remediation 报告。不适用于未授权访问、DRM/license/anti-cheat 绕过、漏洞利用或任何缺乏授权的目标。
---

# Ward — Agent Skill

Ward 是 "REA for security"：Layer 1 是 MCP tool surface 与 CLI，Layer 2 是本技能（方法论），Layer 3 是 evidence contract（`ToolRunResult`）。你的工作不是"跑一个工具然后猜"，而是**先确认授权、再取证、再交叉验证、最后带引用地下结论**。

Phase 2 起 Ward 包含独立的纯规则层（`src/rules/`）：collection 工具只产出 `findingType: "observation"`；可选的 rule-scan 工具（`website_audit` / `website_tls_audit` / `frontend_audit` / `frontend_secret_scan` / `electron_audit`）收集 observation 与 normalized facts 后，通过 `evaluateRules` 在同一 result 中追加带 `rule: { id, pack, version }` 的 rule-backed `findingType: "conclusion"`。内置规则包为 `website`（25 条）、`frontend`（17 条）与 `electron`（25 条），共 67 条规则。Agent/analyst 自己写的 conclusion **必须省略 `rule`**，不得伪造 rule 元数据；conclusion 可带 `severity`（`info|low|medium|high|critical`）与 `remediation`（`{ summary, steps?, links? }`）。

Phase 3 Option B 起新增本地只读、离线的前端/Electron 工具（`frontend` adapter：`web-frontend` / `javascript-bundle`；`electron` adapter：`electron-app` / `asar-archive`）。它们只做本地磁盘只读访问：**不发起网络请求、不执行目标 JavaScript、不启动应用、不把 ASAR 解包落盘**；所有 secret 值仅以掩码形式出现（原始值绝不进入 evidence/data/summary/limitations）。

配套参考：

- `skills/ward/references/evidence-contract.md` — evidence contract 速查（字段表、observation vs conclusion / rule conclusion、`http`/`tls` evidence、Phase 3 本地 evidence 约定与掩码策略、内置 rule pack/规则索引、引用规则、confidence/severity guide、可校验的 conclusion 与 rule-conclusion JSON 示例）。
- `skills/ward/references/workflows.md` — 常见场景 workflow（CTF/未知 binary triage §A、自有应用/firmware 审计 §B、错误恢复表 §C、已实现/计划中 adapter §D、Phase 2 website 安全基线审计 §E、Phase 3 Web frontend 审计 §F、Phase 3 Electron 审计 §G）。

## 1. 何时使用 / 何时不要使用

**使用 Ward 的前提（必须全部满足）：**

- 目标是**合法且已获授权**的安全测试/研究、教学、interoperability work、CTF 赛题、调试你自己拥有的软件/前端/Electron 应用，或对**你拥有/已获书面或明确授权**的站点做只读安全基线审计。
- 本地目标：你清楚目标路径、授权范围（scope）和停止条件，并能向用户说明授权依据。
- 本地前端 / Electron 目标（Phase 3）：目标是你拥有或获授权分析的本地目录/文件（`web-frontend` / `javascript-bundle` / `electron-app` / `asar-archive`）；你清楚分析范围仅限**本地只读文件**，不会执行目标代码、不联网、不启动应用、不把 ASAR 解包写入磁盘；发现 secret 时只报告掩码值，不在对话、报告或日志中回显原始 secret。
- 网络目标（`website`）：你清楚**明确的目标 URL**、授权依据（ownership/授权范围）、**in-scope host allow-list（`scope` 参数）**、scope 外的主机和停止条件；scope 必须包含目标 host，且只允许精确 hostname 或 `*.example.com` 这类通配项（不含 scheme/port/path）；不支持 IPv6 字面量（如 `[::1]`，会被拒绝）。

**绝对不要使用 Ward：**

- 绕过 DRM、license/authorization checks、anti-cheat，或获取未授权访问。
- 分析你或用户没有权限的目标；授权不明确时**立即停止并向用户确认**，不要"先跑再说"。
- 对站点做漏洞利用、payload 注入、暴力破解/fuzzing、认证绕过或凭据攻击、端口扫描、子域名枚举、DoS，或扫描 in-scope allow-list 之外的主机/URL；Ward 的 website 工具只做授权范围内的只读 GET/TLS 基线检查。
- 对任何工具返回的字符串/证据/规则结论，在未验证前不要宣称"已确认漏洞"或"可被利用"；heuristic 或 `verification.status: "unverified"` 的规则发现尤其不得表述为可利用。
- 本地前端/Electron 审计时：不要运行/执行目标代码，不要为了"验证"而启动 Electron 应用、发起网络请求、安装依赖或修改目标文件；不要要求或回显原始 secret 值（只引用 Ward 返回的掩码值 `maskedValue`）；不要绕过本地只读边界。

在任何分析开始前，向用户确认并记录：目标（本地路径或站点 URL）、授权依据、scope 边界（website 必须记录 in-scope host allow-list）、哪些不在范围内、遇到什么情况应停止。将范围外的请求明确拒绝，并引导用户回到已授权目标。

## 2. 前置条件

1. **工具可用**：Ward MCP server 的 tools 已出现在你的工具列表中（动态 `tools/list`），或 CLI 可达：`node dist/cli/main.js`（安装 bin 后为 `ward`）。
2. **先发现工具，再选工具**：通过 MCP `tools/list` 或 CLI 列出已注册工具：
   - `node dist/cli/main.js targets` — 列出 target kinds（`generic-file`、`website`、`web-frontend`、`javascript-bundle`、`electron-app`、`asar-archive` 等，含 `KIND`、`ADAPTER`、`TOOLS`、`EXTERNAL TOOLS`、`DESCRIPTION`）。
   - `node dist/cli/main.js tools generic-file` — 按 target kind id 或 adapter id（`generic-strings`、`website`、`frontend`、`electron`）筛选工具。
   - `node dist/cli/main.js tools frontend` — 查看 Phase 3 frontend adapter 的 `frontend_audit` / `frontend_secret_scan`；也可用 `tools web-frontend` / `tools javascript-bundle` 按 target kind 筛选。
   - `node dist/cli/main.js tools electron` — 查看 Phase 3 electron adapter 的 `electron_audit`；也可用 `tools electron-app` / `tools asar-archive` 按 target kind 筛选。
   - `node dist/cli/main.js tools website --json` — 机器可读的 `{"tools": [...]}`（含 `website_audit` 与 `website_tls_audit`，字段有 `inputSchema`、`returns`、`limitations`）。
3. **读描述再调用**：每个工具都有 `description`（用途 + 何时使用）、`returns`（返回字段）、`inputSchema`（参数 JSON Schema draft 2020-12 + 默认值）和 `limitations`（静态限制）。调用前必须读完这三项；不要猜测参数或返回结构。
4. **外部工具**：目前所有内置工具（`generic_strings_extract`、`website_audit`、`website_tls_audit`、`frontend_audit`、`frontend_secret_scan`、`electron_audit`）都不需要外部 executable，也不需要额外 npm 依赖（website 工具用 Node 内建网络能力；frontend/electron 工具只用 Node 内建文件系统能力）。未来 adapter 若依赖外部 executable，缺失时 Ward 会返回 `MISSING_EXTERNAL_TOOL`（带 `installHint`），**绝不伪造结果**，应告知用户安装什么。
5. **本地前端 / Electron 边界（Phase 3，仅本地只读、离线）**：
   - 目标只能是已授权的本地目录或文件；`frontend`/`electron` adapter 的 `detect()` 恒为 `0`，因此必须显式传 `--kind web-frontend | javascript-bundle | electron-app | asar-archive`（不传会因无 adapter 认领而 `TARGET_UNSUPPORTED`，不要依赖自动识别）。
   - 工具只做本地只读磁盘访问：**不发起任何网络请求、不执行 JavaScript/目标代码、不启动 Electron 应用、不把 ASAR 解包落盘或执行**。ASAR 在内存中解析并做边界检查；`javascript-bundle` 若为二进制会被 `TARGET_REJECTED` 拒绝，绝不按文本乱解析。
   - Secret 只以掩码值报告：`maskSecret` 对长度 >= 10 的原始值输出“前 4 字符 + `…`(U+2026) + 后 2 字符”，否则 `<redacted>`；私钥块折叠为 `-----BEGIN ... PRIVATE KEY----- <redacted>`（无论多长都完整清除 body）；URL 中的 userinfo 与敏感 query 参数值（`token`/`access_token`/`api_key`/`key`/`secret`/`auth`/`password`/`signature`/`credential` 等）替换为 `<redacted>`，文件名/ASAR 条目名等 label 也做 secret 掩码；本地 adapter 的 `WardError` message/hint/details 同样做 secret label 脱敏。storage 赋值（`setItem(key, "value")`、点赋值 `localStorage.token = "..."`、方括号赋值 `sessionStorage["token"] = "..."`，可带 `window.`/`globalThis.` 前缀）对任意长度字面量都掩码（短值变 `<redacted>`）；generic 引号赋值跳过明显占位符与 benign identifier-like 值（纯小写单词、`document.cookie` 这点分标识符、小写连字符单词）。连续仅以空白分隔的未闭合 PEM header 合并为一条 finding，secret findings 每次运行上限 1000 条（因合并/cap 改变输出时 `data.truncated: true` 并写入明确 run limitation）；`snippet` 在所有脱敏/掩码之后统一截断到 ≤200 字符。原始 secret 绝不出现在任何 result 字段、报告或对话中；`.env` 只报告 key 名称，不报告值；source map 的 `sourcesContent` 作为虚拟源文件扫描并同样掩码。
   - 目录 walk 会跳过 `.git`/`.hg`/`.svn`/`node_modules`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`；跳过二进制/非文本/符号链接（**绝不跟随 symlink**）；超过 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 时停止并在 `data.truncated` 与 `limitations` 中说明；不可读文件/目录计入 `filesSkipped` 并合并为一条 limitation。`asar-archive` 用 `readAsarHeader()`/`readAsarEntry()` 做边界检查（header <= 4 MiB、单条目 <= `maxAsarEntryBytes`、目录嵌套最多 256 层），并在每次读取前执行 `maxAsarEntries`/`maxFiles`（扫描条目数）/`maxTotalBytes`（累计读取字节）累计上限，命中即停止并置 `truncated: true`。
6. **网络边界（仅 website 工具）**：
   - `scope` 是**必填**的授权 host allow-list（1..32 项，精确 hostname 或 `*.example.com` 通配，不含 scheme/port/path）；不支持 IPv6 字面量（`[::1]` 既不符合 scope pattern → `INVALID_ARGUMENT`，IPv6 字面量目标也会 fail-closed → `TARGET_REJECTED`）；目标 host 必须在 scope 内，缺失/非法 → `INVALID_ARGUMENT`（exit 2）；目标 host 在 scope 外 → 在任何请求发出前以 `TARGET_REJECTED`（exit 3）拒绝。
   - 只发只读 `GET`（website tools 只做 GET/TLS 握手探测）；重定向手动跟随、最多 5 跳且只在 scope 内；**Location 含内嵌凭据（userinfo/username/password）的重定向绝不跟随**（不会发送，也不会产生 `Authorization` 头），并写入脱敏后的 blocked-redirect limitation；所有写入结果的 URL/Location 都移除 userinfo。`website_audit` 的 TLS 证书校验保持开启，`website_tls_audit` 仅为读取证书与信任事实使用 `rejectUnauthorized=false`（记录 `authorized`/`hostnameValid`，不发送应用数据、不做漏洞利用）。
   - `website_audit` 只探测固定的 curated 暴露路径（`/.git/HEAD`、`/.env`、`/backup.zip`、`/server-status`、`/robots.txt`），不跟随 probe 重定向；响应正文捕获上限 16 KiB；仅当根响应 `directoryListing: true`（正文含 `Index of /`）时，root evidence snippet 才包含最多 200 字符的归一化正文摘录，probe 正文（`.env`/`.git`/backup）绝不进入 snippet；不记录 cookie 值/Authorization；不做 payload/exploitation/auth crawl/fuzzing/CVE matching/port scanning/subdomain enumeration。
   - 限速/限流默认值：`rateLimitPerSecond: 2`（1..10）、`maxRequests: 100`（website_audit，1..100，含根请求+重定向+probe）、`timeoutMs: 10000`（100..30000）。
   - 本地文件工具（`generic_strings_extract`、`frontend_audit`、`frontend_secret_scan`、`electron_audit`）始终不联网；只有显式传入 scope 的 website 工具会发起网络请求。
7. **路线图**：Phase 1 `generic-strings`、Phase 2 Option A `website` adapter + `website` rule pack、Phase 3 Option B `frontend` adapter（`frontend_audit`、`frontend_secret_scan`，rule pack `frontend` 17 条）+ `electron` adapter（`electron_audit`，rule pack `electron` 25 条）均已实现（内置共 67 条规则）。Phase 4/later Option C（server-config baseline）尚在计划中；mobile/native 等 adapter 暂缓（见 `references/workflows.md` §D）。不要把计划中的工具/参数当成可用。

## 3. 标准流程

### Step 1 — 确认范围与授权

在调用任何工具前，向用户确认并记录：

- **本地目标**：目标文件/目录路径；授权依据（permission basis）：CTF 赛题 / 自有软件 / 书面授权的评估 / 教学用途；scope 内与 scope 外；停止条件（例如发现真实凭据、越权内容）。
- **网络目标（website）**：目标 URL（`http://` 或 `https://`，TLS 审计必须 `https://`）；授权依据（站点所有权或书面授权）；明确的 in-scope host allow-list（写入 `scope`，目标 host 必须在内）；明确不在 scope 内的 host/path；停止条件；确认已获准进行只读基线检查（不是渗透测试）。

把结果记录在你的分析记录与最终报告的 Scope & authorization 部分。若用户无法说明授权或无法给出 scope，拒绝执行并说明原因。

### Step 2 — 识别目标类型

- 列出 target kinds：`node dist/cli/main.js targets`（或 MCP `tools/list` 查看已有工具支持的 kind）。当前提供 `generic-file`（file）、`website`（`source: "url"`）、`web-frontend`（`source: "directory"`）、`javascript-bundle`（`source: "file"`）、`electron-app`（`source: "directory"`）、`asar-archive`（`source: "file"`）。
- 记录目标信息，且**只从成功调用的 `meta.target` 读取**，不要手算或编造：`path`（target locator：file/directory 为绝对路径，URL target 为 URL）、`kind`、`adapter`；`sizeBytes` 与 `sha256` **只在 file target 上出现**（`generic-file`、`javascript-bundle`、`asar-archive`），directory target（`web-frontend`、`electron-app`）与 URL target 省略它们。
- 若没有任何 adapter 支持该目标（`TARGET_UNSUPPORTED`）或目标不可读/被拒绝（`TARGET_REJECTED` / `TARGET_NOT_A_FILE`），**如实报告不支持/拒绝**，不要猜测工具能处理它。
- 显式指定 kind 可用 `--kind <kind>`（website 目标用 `--kind website` 或由 detect 选择；**Phase 3 的 `web-frontend` / `javascript-bundle` / `electron-app` / `asar-archive` 必须显式传 `--kind`**，因为 `frontend`/`electron` 的 `detect()` 恒返回 `0`）。省略 `--kind` 时由 adapter 的 `detect()` 自动选择（`generic-strings` 以 0.1 分认领任意普通文件，`website` 以 0.6 分认领 http(s) URL）。CLI `--target` 对 website kind 接受 URL。

### Step 3 — 选择工具

- 从 `tools/list` 或 `ward tools <kind>` 读取候选工具的 `description`、`returns`、`limitations`。
- 选择**侵入性最小**且参数能满足目标的工具；确认所需外部工具是否可用（目前所有内置工具均无外部依赖）。
- 本地 strings 工具：对 `generic_strings_extract`，默认参数为 `minLength: 4`、`encoding: "ascii"`、`offset: 0`、`maxResults: 500`、`limit` 省略（扫描到文件末尾）；`pattern` 为 JavaScript 正则（无 flags），只返回匹配的候选字符串；`encoding: "utf16le"` 时 `offset` 必须为偶数（否则 `INVALID_ARGUMENT`）。
- `website_audit`（HTTP baseline，args 全在 `inputSchema`；`target`/`kind` 是 CLI/MCP wrapper 参数，不属于工具 args）：
  - `scope`（**必填** `string[]`，1..32）：授权 host allow-list；精确 hostname 或 `*.example.com` 通配（不含 scheme/port/path）；必须包含目标 host；对 scope 外 host 的请求/重定向绝不发送；不支持 IPv6 字面量（如 `[::1]`）。
  - `rules`（可选）：省略或 `"default"` 运行默认 `website` rule pack；`"none"` 只返回 observations（不产出结论）；pack id（`"website"`）、rule id（如 `"web.headers.missing-hsts"`）或 pack/rule id 数组可选择特定规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 ids。
  - `timeoutMs` 可选整数 100..30000（默认 10000）；`rateLimitPerSecond` 可选 1..10（默认 2）；`maxRequests` 可选整数 1..100（默认 100，含根请求 + 重定向跳数 + 暴露 probe）。
- `website_tls_audit`（TLS baseline，仅 `https://`）：
  - `scope`（**必填**，同上 allow-list）；`rules` 可选（选择语义同上）；`timeoutMs` 可选 100..30000（默认 10000）；`rateLimitPerSecond` 可选 1..10（默认 2）。
  - 目标必须是 `https://`（`http://` → `TARGET_REJECTED`，hint 提示改用 `website_audit`）；host 必须在 scope 内后才建立连接；端口为 URL port 或 443。
- `frontend_audit`（本地 Web frontend 完整审计：secrets + source maps + `.env` + debug config + 依赖 + unsafe patterns + SRI/CSP meta）与 `frontend_secret_scan`（仅硬编码 secret 扫描；同样支持目录或单文件）：
  - `rules`（可选，string 或 1..50 项 string 数组）：省略或 `"default"` 运行全部内置 rule packs（67 条；本工具只提供 `frontend.*` facts，所以只有 `frontend` pack 的规则能匹配）；`"none"` 只返回 observations；pack id（如 `"frontend"`）、rule id（如 `"frontend.sourcemap.exposed"`）或数组只评估所选规则；未知选择 → `INVALID_ARGUMENT`，`hint`/`details` 列出可用 ids。
  - `maxFiles` 可选整数 1..5000（默认 1000）；`maxFileSizeBytes` 可选整数 1024..16777216（默认 2097152）；`maxTotalBytes` 可选整数 1024..67108864（默认 16777216）。超限/跳过文件会设置 `data.truncated` 并写入 run `limitations`。
  - 目标：目录用 `--kind web-frontend`（源码树或构建产物；跳过 `node_modules` 等目录，不跟随 symlink）；单个 JS/CSS bundle 用 `--kind javascript-bundle`（二进制文件 → `TARGET_REJECTED`）。
- `electron_audit`（本地 Electron 应用或 ASAR 审计）：
  - `rules` 同选择语义（默认全部内置 packs；只提供 `electron.*` facts）；`maxFiles`（1000，1..5000）、`maxFileSizeBytes`（2097152，1024..16777216）、`maxTotalBytes`（16777216，1024..67108864）；额外 `maxAsarEntries`（2000，1..10000）与 `maxAsarEntryBytes`（2097152，1024..16777216）。`electron-app` 由 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 约束目录 walk；`asar-archive` 用 `maxAsarEntries`（检查条目数）、`maxAsarEntryBytes`（单条目）、`maxFiles`（已扫描条目）和 `maxTotalBytes`（累计读取字节）在读取前检查上限（`maxFileSizeBytes` 仅用于目录）。
  - 目标：未打包源码目录用 `--kind electron-app`；打包归档用 `--kind asar-archive`（仅在内存中按边界解析，不落盘/不解包/不执行；malformed header 或嵌套超过 256 层 → `TARGET_REJECTED` 并提示改用 `--kind electron-app`）。

CLI 调用示例：

```sh
node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"minLength":6,"maxResults":50}' --json
node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"pattern":"flag\\{[^}]+\\}"}' --json
node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"],"rules":"none"}' --json
node dist/cli/main.js run website_tls_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
node dist/cli/main.js run frontend_audit --target ./my-web-app --kind web-frontend --json
node dist/cli/main.js run frontend_audit --target ./dist/app.js --kind javascript-bundle --args '{"rules":"frontend"}' --json
node dist/cli/main.js run frontend_audit --target ./my-web-app --kind web-frontend --args '{"rules":"none","maxFiles":500}' --json
node dist/cli/main.js run frontend_secret_scan --target ./my-web-app --kind web-frontend --json
node dist/cli/main.js run electron_audit --target ./my-electron-app --kind electron-app --json
node dist/cli/main.js run electron_audit --target ./app.asar --kind asar-archive --args '{"maxAsarEntries":2000,"maxAsarEntryBytes":2097152}' --json
```

（`https://example.com/`、`./my-web-app`、`./dist/app.js`、`./my-electron-app`、`./app.asar` 均为占位符；实际使用时替换为用户已授权的 URL/本地路径，并让 `scope` 与授权 allow-list 一致。）

MCP `tools/call` 参数示例（`target` 必填，`kind` 可选但对 Phase 3 本地 kind 必须提供；其余为工具参数；`scope`/`rules` 等必须放在 `arguments` 里）：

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

本地 strings 的 MCP 示例：`{ "name": "generic_strings_extract", "arguments": { "target": "/abs/path/sample.bin", "pattern": "flag\\{[^}]+\\}" } }`。

### Step 4 — 取证

- 用 `target` + 工具参数调用；**完整保留 `ToolRunResult` JSON**（CLI `--json` 的 stdout，或 MCP 的 `content[0].text` / `structuredContent`）。不要编辑、裁剪或重排原始工具结果。
- 记录：工具名、参数（含 `scope`/`rules`）、`meta.timestamp`、`meta.target`（`path`/`kind`/`adapter`，file target 的 `sizeBytes`/`sha256`）、`meta.wardVersion`。
- **本地 `generic_strings_extract`**：`data = { scannedBytes, returned, truncated, encoding, minLength }`；`scannedBytes` 是**本次请求范围（`offset..offset+limit`）内**扫描的字节数，**不是**绝对文件位置；`truncated: true` 表示达到 `maxResults` 提前停止，`limitations` 会给出 "additional matching strings may exist after byte offset 0x..."，其中的 `0x...` 是**绝对文件字节偏移**。后续跟进用 `offset`（设为该绝对偏移 + 1）和/或提高 `maxResults`、加 `pattern` 收窄；**不要假设已扫描全文件**。每条 finding 的 `data`（如 `{ value, offset, length, encoding }`）与 `evidence[0]`（`kind: "string"`、`source`、`offset`、`length`、`snippet`、`note`）互相印证。
- **`website_audit`**：findings 顺序为 observations 在前、rule conclusions 在后：
  - 根响应 observation `website_audit:obs:http-root`：`kind: "http.response"`，`evidence` 为 `http`；`data` 含 `url` / `finalUrl` / `status` / `isHttps` / `headerNames` / `headers` / `cors` / `redirectChain` / `directoryListing` / `bodyBytesRead` / `bodyTruncated`。`redirectChain` 的 `url`/`location` 已脱敏（不含 userinfo）；root evidence `snippet` 为 status + 选中 headers，仅当 `directoryListing: true` 时追加 `body: ` 与最多 200 字符的正文摘录。
  - 每个 cookie 一条 observation `website_audit:obs:cookie-<n>`：`kind: "http.cookie"`，`data` 含 `url` / `name` / `secure` / `httpOnly` / `sameSite`；cookie value 在 snippet 中被 redact。
  - 每个暴露 probe 一条 observation `website_audit:obs:probe-<i>`：`kind: "http.probe"`，`data` 含 `url` / `path` / `status` / `contentType` / `indicators`（`gitHead`、`envFile`、`backupFile`、`serverStatus`）；`.env`/`.git` 正文绝不记录。
  - 默认规则结论 `website_audit:rule:<ruleId>`（同一规则多次匹配追加 `:2`、`:3`...）：`findingType: "conclusion"`，带 `rule: { id, pack: "website", version: "1.0.0" }`、`severity`、`cwe`、`confidence`、`verification`、`references`（即 backing observation id）、从 observation 复制的 `evidence`、`remediation: { summary, steps, links }`、`limitations`。
  - `data` 含 `requestedUrl` / `finalUrl` / `method` / `requestsMade` / `maxRequests` / `rateLimitPerSecond` / `timeoutMs` / `scope` / `probesPlanned` / `probesAttempted` / `probesSkipped` / `truncated` / `rulePacks` / `rulesEvaluated` / `rulesMatched`；`summary` 统计 observations/conclusions；run `limitations` 说明被阻止的 redirect / request cap。
- **`website_tls_audit`**：主握手 observation `website_tls_audit:obs:handshake`（`kind: "tls.handshake"`，`evidence` 为 `tls`，`source` 为 `host:port`；`data` 含 `host` / `port` / `protocol` / `cipher` / `authorized` / `authorizationError` / `hostnameValid` / `hostnameError` / `certificate { subject, issuer, san, validFrom, validTo, fingerprintSha256 }`；证书字段有上限：subject/issuer 截断到 512 字符、每个 SAN 条目 255 字符、最多保留 64 个 SAN 条目，截断值以 `...` 结尾并在 run `limitations` 标注），加上两个 legacy probe observation `website_tls_audit:obs:legacy-tlsv1` 与 `website_tls_audit:obs:legacy-tlsv1_1`（`kind: "tls.protocol-probe"`，`data` 含 `host` / `port` / `protocol` / `supported` / `error`）。Rule conclusions id 为 `website_tls_audit:rule:<ruleId>`；`data` 含 `host` / `port` / `protocol` / `cipher` / `authorized` / `hostnameValid` / `legacyProbes` / `requestsMade` / `rateLimitPerSecond` / `timeoutMs` / `scope` / `rulePacks` / `rulesEvaluated` / `rulesMatched`。
  - Legacy probe 失败/不支持可能取决于本地 Node/OpenSSL 策略，**不证明**服务器拒绝该协议；引用时保留 observation 的 `error` 并在报告中说明该局限。
- **`frontend_audit`**：observations 在前、rule conclusions 在后；确定性 observation ids：`frontend_audit:obs:secret-<n>`、`frontend_audit:obs:sourcemap-<n>`、`frontend_audit:obs:env-<n>`、`frontend_audit:obs:debug-<n>`、`frontend_audit:obs:dependencies`、`frontend_audit:obs:pattern-<n>`、`frontend_audit:obs:sri-<n>`、`frontend_audit:obs:csp-<n>`（每个 fact 的 `observationId` 指向其 observation；多个 dependency facts 共享 `frontend_audit:obs:dependencies`）。`data` 含 `targetKind` / `filesScanned` / `filesSkipped` / `bytesRead` / `truncated` / `observations { secrets, sourceMaps, envFiles, debugConfigs, dependencies, patterns, sri, csp }` / `rulePacks [{ id, version }]` / `rulesEvaluated` / `rulesMatched`；`summary` 为确定性的扫描文件数、各类 observation 数与结论数统计。Evidence 复用既有 kind：文本匹配用 `location`（`source` 为相对 target root 的正斜杠路径，单文件 target 为 basename；`location { line, column }` 1-based；`snippet` ≤200 字符且已对 secret 掩码（脱敏后再截断保证 ≤200）；`note` 说明检查项），`package.json` 用 `json`（`extra.keyPath`），app 级事实用 `file`，source-map 内嵌源码用 `source: "<map 相对路径> → <sources[i]>"`（绝不 dump map 正文）。Secret findings 保持 observation，rule conclusions 引用对应 observation id 并复制其**掩码后** evidence；secret findings 达到每次运行 1000 条上限或相邻未闭合 PEM header 合并改变输出时 `data.truncated: true` 并写入 run limitation；`kind`/rule ids 见 `references/workflows.md` §F 与 `references/evidence-contract.md`。
- **`frontend_secret_scan`**：仅做硬编码 secret 扫描（含 `.map` 的 `sourcesContent` 虚拟源文件）；observation ids `frontend_secret_scan:obs:secret-<n>`，clean source map 不产生 secret finding；`data` 含 `targetKind` / `filesScanned` / `filesSkipped` / `bytesRead` / `truncated` / `secretsFound` / `rulePacks` / `rulesEvaluated` / `rulesMatched`；secret findings 达到每次运行 1000 条上限或相邻未闭合 PEM header 合并改变输出时 `data.truncated: true` 并写入 run limitation，`snippet` 在脱敏后保证 ≤200 字符。
- **`electron_audit`**：observations 在前、rule conclusions 在后；observation ids：`electron_audit:obs:web-preferences-<n>`、`electron_audit:obs:csp-<n>`、`electron_audit:obs:context-bridge-<n>`、`electron_audit:obs:navigation-<n>`、`electron_audit:obs:open-external-<n>`、`electron_audit:obs:cert-validation-<n>`、`electron_audit:obs:auto-update-<n>`、`electron_audit:obs:secret-<n>`（navigation/auto-update 为 app 级事实，可被多个 facts 共享）。`data` 含 `targetKind` / `filesScanned` / `filesSkipped` / `bytesRead` / `truncated` / `asarEntriesScanned`（directory target 为 `null`）/ `asarEntriesSkipped`（directory target 为 `null`）/ `observations { webPreferences, csp, contextBridge, navigation, openExternal, certValidation, autoUpdate, secrets }` / `rulePacks` / `rulesEvaluated` / `rulesMatched`。ASAR 条目 evidence 的 `source` 为 `<archive basename>:<entry path>`（如 `app.asar:dist/main.js`），`location` 为条目内容内的 1-based 行/列，`snippet` 已掩码且在脱敏后保证 ≤200 字符；secret findings 达到每次运行 1000 条上限或相邻未闭合 PEM header 合并时 `data.truncated: true` 并有 run limitation。详见 `references/workflows.md` §G。
- **只看原始观测时**可传 `"rules": "none"` 重新运行（返回 observations only，`rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`）；默认规则结论则在同一 result 中与 observations 一起返回。对 `frontend_audit`/`frontend_secret_scan`/`electron_audit`，默认 `rules` 会评估内置 3 个 packs（67 条规则），但工具只提供自身 fact kinds，故其他 pack 的规则不会匹配；可用 `"rules":"frontend"` / `"rules":"electron"` 仅评估对应 pack。

### Step 5 — 交叉验证与 false-positive / 冲突处理

在形成任何结论之前，先尝试**反驳**它：

- 本地 strings：按报告出的 `offset`/`length` 重新读取目标字节独立核对（例如 `xxd -s <offset> -l <length> ./sample.bin` 或 `dd`），确认 `value`、`offset`、`length` 一致；或运行第二次定向扫描（精确 `pattern`、不同 `encoding`、局部 `offset`/`limit`）确认可复现。
- Website：逐条复查 observation 的 `data`（headers、CORS、redirectChain、cookie 属性、probe indicators、TLS certificate/protocol）与 `evidence` 的 `snippet` / `note` / `extra`（CORS/redirectChain、cookie 属性、probe indicators、TLS protocol/cipher/certificate），确认规则结论引用的 observation id 确实存在于同一 result；需要时用特定 rule id 或 `"rules": "none"` 重新运行，对照 observation 事实与规则判断；TLS 可重跑 `website_tls_audit` 对比 certificate fingerprint / protocol / cipher。只允许只读复查：**不要**运行 exploits、payload、暴力破解、认证爬取，不要提交凭据或修改目标。
- 本地前端 / Electron：按 evidence 的 `source` + `location { line, column }`（或 `json` 的 `extra.keyPath`）只读回看对应文件行/`package.json` 字段/ASAR 条目内容复核；不执行代码、不启动应用、不联网、不安装依赖、不修改目标。重点尝试反驳 heuristic 结论（`verification.status: "unverified"`）：secret 可能是占位符/示例值；`.env` 可能是 dev-only 或已不在产物中；source map 可能是有意随产物发布；HTML 没有 CSP meta 可能由服务端 header 提供；`eval`/`innerHTML`/`target="_blank"`/token storage 可能出现在第三方或框架代码中（`node_modules` 已被跳过，但 vendored 代码仍会扫描）；中间件式跳转检查可能写在未扫描文件或超出 `maxFiles`/`maxTotalBytes` 截断范围；Electron navigation handler、updater 签名校验也可能位于未扫描文件或只以不同写法出现（见 `references/workflows.md` §F/§G）。**不要**为验证而运行目标应用或构造 exploit。
- 设置 `verification`：`{ "status": "verified" | "refuted" | "unverified", "method": "...", "notes": "..." }`；`method` 写可复现的步骤。
- 严格区分**事实**（observation：某响应头缺失、TLS 证书不匹配、某 offset 上有某个字符串）与**解释**（conclusion：这构成某个风险/漏洞）。无法验证的解释必须标为 `unverified` 并降低 `confidence`。
- **规则结论解读**：规则结论是静态的 deterministic claim（`website` 规则通常 `verification.status: "verified"`；`frontend`/`electron` 中确定性配置/结构检查为 `verified`，secret/pattern/debug 与部分 heuristic 检查为 `unverified`）；method 写清检查的事实/条件。不要把规则结论升级为"可利用"或"已入侵"；impact confirmation 需要另行验证并在 limitations 说明。
- **Agent 结论与规则结论冲突**：保留两者，不要为了"一致"而改写任一方；在 Agent conclusion 中说明分歧、给出复核证据与 `verification.notes`，或按证据将某条标为 `refuted`。
- **False positive / refutation**：如果规则结论被证据反驳（例如 CDN 在边缘添加/剥离 header、站点由 scope 外重定向、TLS 探测受本地策略影响），**不要静默删除或编辑原始工具 result/finding**；在报告中保留原 finding 引用，写一条带 `verification: { status: "refuted", method/notes }` 的说明或 agent conclusion，注明 rule id、被引用的 observation id 与反驳证据，并调整 remediation 建议。

### Step 6 — 分级与报告

- 把 observation 原样保留为 `findingType: "observation"`（可直接引用 Ward 返回的 finding 对象，含其 `id`）。
- **Rule-backed conclusions** 是工具输出的一部分：报告时保留其 `id`、`rule { id, pack, version }`、`cwe`、`severity`、`confidence`、`verification`、`references`、`evidence`、`remediation` 与 `limitations`。不要改写原始 rule finding；若要表达不同判断，写为独立的 agent conclusion。
- 需要给出自己的风险/漏洞判断时，写成独立的 `findingType: "conclusion"` finding（字段见第 4 节模板）：必须有 `confidence`（0..1）、`references`（被引用的 observation/rule finding id 数组）、至少一条 `evidence`、`limitations`；可选 `cwe`、`tags`、`verification`、`severity`、`remediation`；**必须省略 `rule`**（不得伪造 rule 元数据）。
- **未经验证不得把 observation 或 unverified rule finding 表述为"已确认漏洞"或"可被利用"**；定性分级严重性/可能性（如 high/medium/low）并说明依据。
- **Remediation 优先级**：按 `severity` 与 `confidence`（以及 `verification.status`）排序，先处理 high/critical 且 verified 的问题（如暴露的 `.git/HEAD`、`.env`、证书不受信任/主机名不匹配、CORS 反射带凭据；本地前端/Electron 的硬编码私钥/云密钥/token、source map `sourcesContent` 源码泄漏、`nodeIntegration: true`/禁用 `contextIsolation`/`webSecurity`、暴露 `ipcRenderer`/危险模块、证书校验关闭、http 更新源）；再处理 medium/low（缺失 header、cookie 属性、version disclosure、未固定依赖、调试配置、unsafe patterns、缺失 navigation handler 等）。给出具体、可执行的修复步骤（引用规则自带的 `remediation`），说明 Ward **只提供建议、不修改目标**。
- 向用户提交的报告结构建议：
  1. **Summary** — 一句话结论 + 关键 finding（含最高 severity 的 rule conclusions；本地前端/Electron 报告需注明 secret 仅以掩码值呈现）。
  2. **Scope & authorization** — 目标（本地路径或 URL）、授权依据、scope 边界（website 的 host allow-list）、未覆盖/被拒绝的范围。
  3. **Target metadata** — `meta.target`（path/kind/adapter，file target 的 sizeBytes/sha256；URL 与 directory target 无 sizeBytes/sha256）、tool、timestamp、wardVersion、`data` 中的请求/限流/截断字段（本地前端/Electron 列 `filesScanned`/`filesSkipped`/`bytesRead`/`truncated`、ASAR 的 `asarEntriesScanned`/`asarEntriesSkipped`、`rulePacks`/`rulesEvaluated`/`rulesMatched`）。
  4. **Observations** — 列 observation finding（id + 关键事实 + evidence 引用；website 列 HTTP 状态/headers/cookies/probes/TLS 事实；本地前端列 secrets/source maps/env/debug/dependencies/patterns/SRI/CSP；Electron 列 webPreferences/CSP/contextBridge/navigation/openExternal/cert/autoUpdate/secrets；secret 仅写掩码值）。
  5. **Rule-backed conclusions** — 列工具产出的结论（id + rule id/pack/version + CWE + severity + confidence + verification + references + remediation）。
  6. **Agent conclusions & verification** — 列自己的 conclusion（id + 判断 + confidence + references + cwe/tags + verification）与被 refute/存疑的规则发现及证据。
  7. **Remediation** — 按优先级排列的修复建议（来源 rule 或 agent；Ward 不执行修复）。
  8. **Limitations** — run/finding limitations + 未测试的内容（含 website 静态基线/探测受限等）。
  9. **Next steps** — 建议的后续人工/只读验证（不夸大，不包含 exploitation 步骤）。

### Step 7 — 列出 limitations

- 每次报告都必须列出：result 级 `limitations`、每个 finding 的 `limitations`、以及**未测试的内容**；不要宣称"已穷尽/全部覆盖"。
- 本地 strings：明确说明输出是否被截断（`truncated`）、编码覆盖缺口（`generic_strings_extract` 只识别 ASCII 0x20–0x7E 与 UTF-16LE ASCII，不解析 UTF-8 多字节）、以及没有 semantic/cross-reference/disassembly 分析。
- Website：明确说明这是配置/暴露面的**时点快照式基线检查**，不是渗透测试或漏洞利用证明；只做了 GET/TLS 只读探测与固定 curated 路径（无 fuzzing/wordlist/auth crawl/CVE matching/port scan/subdomain enum）；响应/snippet 捕获有上限（16 KiB；目录列表根 body 摘录最多 200 字符；TLS 证书 subject/issuer 512 字符、SAN 条目 255 字符且最多 64 条）；CDN/反向代理可能改变 headers；TLS legacy probe 受本地 Node/OpenSSL 策略影响；限速/请求上限可能导致 probe 被跳过（`probesSkipped`/`truncated`）或 redirect 被阻止（scope 外、非 http(s)、含凭据的 Location 等）；scope 仅支持 hostname/`*.domain` 通配，不支持 IPv6 字面量；动态行为、登录后 cookie/session 行为不在范围内。
- 本地前端 / Electron：明确说明仅做**静态、离线的本地只读分析**（不执行 JS、不启动应用、不联网、不验证 secret 有效性），规则结论是静态上下文判断而非可利用性证明；目录 walk 跳过 `node_modules`/`.git`/`.hg`/`.svn`/`.cache`/`.turbo`/`.parcel-cache`/`__pycache__`/`.venv`、二进制/非文本文件与符号链接（symlink 不跟随）；超过 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes` 会 `data.truncated: true` 并在 limitations 说明；`frontend`/`electron` 的启发式检测（secret/pattern/debug、contextBridge 暴露对象、单层 `webPreferences` 正则、导航/更新器标记匹配、openExternal 参数提取）有覆盖边界；ASAR 仅解析内存中的 header/条目（迭代解析、嵌套最多 256 层），跳过 `node_modules/**`、目录/链接、二进制/非文本/超 `maxAsarEntries`/`maxAsarEntryBytes` 的条目并计数，且读取前执行 `maxFiles`（扫描条目数）与 `maxTotalBytes`（累计读取字节）累计上限，命中即停止并写入剩余条目计数（`asarEntriesSkipped`、`truncated`、limitations）；`.env` 只报告 key 名称；secret 只报告掩码值，不包含原始值或完整私钥；secret findings 每次运行上限 1000 条、相邻仅以空白分隔的未闭合 PEM header 合并为一条（合并/cap 改变输出时 `data.truncated: true` + 明确 limitation）；`snippet` 在最终脱敏/掩码后 ≤200 字符；本地 adapter 的 `WardError` message/hint/details（如畸形 ASAR 条目名/路径）经 secret label 脱敏。
- 若使用外部工具缺失或从未运行，也要写明。

## 4. 证据引用规则

1. **每个 conclusion 必须引用 observation（或 rule）finding id + evidence**：`references` 填被引用 finding 的 `id`（本地 strings 如 `"generic_strings_extract:1"`，website observation 如 `"website_audit:obs:http-root"` / `"website_tls_audit:obs:handshake"`，本地前端 observation 如 `"frontend_audit:obs:sourcemap-1"` / `"frontend_secret_scan:obs:secret-1"`，Electron observation 如 `"electron_audit:obs:web-preferences-1"` / `"electron_audit:obs:secret-1"`，规则结论如 `"website_audit:rule:web.headers.missing-hsts"` / `"frontend_audit:rule:frontend.sourcemap.exposed"` / `"electron_audit:rule:electron.web-preferences.node-integration"`），`evidence` 给出 `source` 与对应字段。**不允许无引用的结论**。Rule conclusions 的 `references` 指向**同一 result** 内的 observation ids，evidence 从这些 observation 复制；agent conclusions 可跨 result 引用。
2. **精确引用证据字段**：本地 strings 的 `offset` 是字节偏移（十进制），`length` 是字节长度；`snippet` 是原文截断（`generic_strings_extract` 取前 200 字符，超出追加 `...`）。Website 的 `http` evidence 以 URL 为 `source`，`tls` evidence 以 `host:port` 为 `source`，使用 bounded `snippet` 与结构化 `extra`；`offset`/`length`/`location` 不适用于 `http`/`tls`。本地前端/Electron evidence 复用既有 kinds：`location`（`source` 为相对 target root 的正斜杠路径，单文件 target 为 basename；`location { line, column }` 为 1-based；`snippet` 最终 ≤200 字符且已掩码，截断发生在脱敏/掩码之后）、`json`（`package.json` 事实，`extra.keyPath`）、`file`（app 级事实）；ASAR 条目 `source` 为 `<archive basename>:<entry path>`（如 `app.asar:dist/main.js`），source-map 内嵌源为 `<map 相对路径> → <sources[i]>`；文件名/条目名等 label、标题、data.file、notes、limitations 与 summary 均经 secret 掩码（如 `AKIA…VW.js`），URL 中 userinfo 与敏感 query 参数值被移除/替换为 `<redacted>`。引用时保留 Ward 原始数值与内容，不要改写或四舍五入；cookie 值、`.env`/`.git` 正文不记录；`.env` 只报告 key 名称；secret 只报告掩码值（`maskSecret`：长度 >= 10 为前 4 字符 + `…` + 后 2 字符，否则 `<redacted>`；私钥块为 header + `<redacted>`），原始 secret 值绝不复制到报告/对话；URL/Location 中的 userinfo 凭据永不出现（重定向带凭据会被阻止并脱敏）；目录列表正文摘录有界（≤200 字符）。
3. **observation 与 conclusion 不得混写**：一个 finding 要么是事实，要么是判断；不要把判断塞进 `findingType: "observation"`，也不要把原始字符串/响应头直接标为 "vulnerability"。
4. **Rule vs Agent conclusion**：`rule: { id, pack, version }` 只出现在 rule-scan 工具产出的 rule-backed conclusion 上（并且必须同时带 `cwe`、`severity`、`confidence`、`verification`、`references`、`remediation`）；agent/analyst 写的 conclusion **必须省略 `rule`**，不得伪造 rule 元数据；`severity`/`remediation` 对 agent conclusion 可选。
5. **confidence guide**：
   - 已独立验证/可复现（如字节复核一致、rule 的 deterministic fact 检查、`verification.status: "verified"`）：`>= 0.9`；
   - 有较强静态证据支持但未端到端复现（`verification.status: "unverified"`，方法明确）：`0.6–0.9`；
   - 只是假设/推测：`< 0.6`，标 `verification.status: "unverified"`，并在 `limitations` 中明确说明。
6. **conclusion 模板**（agent conclusion；完整 `ToolRunResult` envelope，便于用 `deserializeResult` 或 `schema/ward-result.schema.json` 直接校验；注意它**不含 `rule`**；rule-backed conclusion 的合法示例见 `skills/ward/references/evidence-contract.md` §7(b)）：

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
- **机器结果**：始终是 `ToolRunResult`（`schemaVersion: 1`）；CLI `--json` 输出 canonical 单行 JSON（stdout），错误时 stdout 为空、错误在 stderr。`--json` 输出与错误格式自 Phase 2 起保持不变（Phase 3 未改动契约）。
- **MCP 成功**：`content[0].text` 是 canonical `ToolRunResult` JSON，`structuredContent` 是同一对象。
- **MCP 预期失败**：返回 `{ isError: true, content: [{ type: "text", text: <canonical ErrorPayload JSON> }] }`；CLI `--json` 失败时 stderr 是 `{"error":{"code","message","hint?","details?"}}`，退出码即 `error.exitCode`。
- **遇到 ErrorPayload 时**：先读 `code`、`hint` 与 `details`（完整表见 `references/workflows.md` §C）：
  - `INVALID_ARGUMENT`（exit 2）→ 按 `ward tools <kind>` 的 `inputSchema` 修正参数；检查 `details.issues`。常见：无效 `pattern`、`utf16le` 的奇数 `offset`、非法 `scope`（缺省/格式错误/未含目标 host 的格式问题）、未知 `rules` 选择（`hint` / `details.availablePacks` / `details.availableRules` 列出可用 pack/rule ids）、未知 `--args` 字段、超出范围的 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes`/`maxAsarEntries`/`maxAsarEntryBytes`（或非整数）。
  - `TARGET_REJECTED`（exit 3）→ 核对目标：不可读文件、目标 URL 非法/含凭据、目标 host 不在 `scope` 内（发出任何请求前拒绝）、`website_tls_audit` 收到非 `https://` URL、directory target 不是目录、**本地前端/Electron 目标无效**（如损坏/畸形或嵌套过深的 ASAR header → 按 hint 改用 `--kind electron-app` 传入未打包源码目录；二进制 `javascript-bundle` 被拒绝，不要当作文本 bundle）；按 hint 调整或如实报告拒绝。
  - `TARGET_NOT_FOUND` / `TARGET_NOT_A_FILE`（exit 3）→ 仍为 file target 错误：核对路径、是否为普通文件、是否可读（directory target 请传目录并使用对应 `--kind`）。
  - `TARGET_UNSUPPORTED`（exit 3）→ 查看支持的 target kinds（`targets`）；不要猜测 adapter 能力，如实报告不支持或改用正确 `--kind`。**Phase 3 本地 kind（`web-frontend`/`javascript-bundle`/`electron-app`/`asar-archive`）必须显式传 `--kind`**（`detect()` 为 0）；遗漏时改用正确的 `--kind` 重试。
  - `TOOL_NOT_FOUND`（exit 4）→ 该工具不存在或不属于当前 target kind；用 `ward tools <kind>` 查看可用工具。
  - `MISSING_EXTERNAL_TOOL`（exit 5）→ 告诉用户缺少哪个工具及 `hint` 中的安装方式（`installHint`）；**绝不伪造结果或用其他方式假装成功**。
  - `TOOL_EXECUTION_FAILED`（exit 1）→ 视为工具/adapter 执行失败，包括 website 的 DNS/连接/TLS/超时失败，或本地前端/Electron 扫描中发现的畸形 ASAR 条目/解析异常；读 `message`/`details`；若为 TLS 校验失败，`hint` 会建议使用 `website_tls_audit` 以记录证书事实；向用户报告，不要静默降级或编造结果。
  - `RESULT_INVALID` / `INTERNAL_ERROR`（exit 1）→ 结果不符合契约或非预期内部错误；收集 `details.issues`/`message` 报告给用户，不要忽略。
- **输出被截断**：
  - 本地 strings（`data.truncated: true`）→ `limitations` 给出的是**绝对文件字节偏移**，用 `offset = 该偏移 + 1`（配合 `limit`）继续，或提高 `maxResults` / 加 `pattern` 收窄后重新取证，并在报告中说明截断；`data.scannedBytes` 只是本次请求范围内的扫描字节数，不能当作绝对位置。
  - Website（`data.truncated`、`bodyTruncated`、`probesSkipped`、run limitations 中 blocked redirect / request cap）→ 响应正文只捕获前 16 KiB，probe 可能因 `maxRequests`/`rateLimitPerSecond` 被跳过，scope 外 redirect 被阻止；在报告中如实说明覆盖缺口，不要假设未探测路径不存在问题。
  - 本地前端 / Electron（`data.truncated`、`filesSkipped`、`asarEntriesSkipped`、run limitations）→ 达到 `maxFiles`/`maxFileSizeBytes`/`maxTotalBytes`、跳过超大小文件、跳过符号链接/二进制/非文本文件、ASAR `maxAsarEntries`/`maxAsarEntryBytes`/`maxFiles`（扫描条目数）/`maxTotalBytes`（累计读取字节）上限或跳过 `node_modules/**`、secret findings 达到 1000 条上限或相邻未闭合 PEM header 合并改变输出等都会在 run limitations 说明（后两者同时置 `data.truncated: true`）；在报告中列出这些覆盖缺口，可在授权范围内提高上限后重跑（注意避免扫描巨量 `node_modules` 或超大归档），不要假设被跳过/截断部分没有问题。

## 6. 合规边界重申

- Ward 仅用于合法、已授权的安全研究/测试、教学、interoperability work、CTF 和调试自有软件，以及对已授权站点做只读安全基线审计。
- 不用于 DRM、license/authorization checks、anti-cheat 绕过，不用于获取未授权访问；website 工具不用于漏洞利用、暴力破解、认证爬取、端口扫描或子域名枚举。
- 授权不清晰时：停止并询问用户；对范围外目标：拒绝并说明原因（website 必须在 `scope` 中明确 in-scope hosts）。
- 不要夸大结论；未验证/ heuristic 的判断必须标注 `unverified` 与较低 `confidence`，保留全部 `limitations`；不要编辑或静默删除工具返回的 finding，冲突/误报通过 verification 说明处理。
- 本地前端/Electron 边界：只做授权的本地只读文件分析（`web-frontend`/`javascript-bundle`/`electron-app`/`asar-archive`）；不执行目标代码、不发起网络请求、不启动应用、不把 ASAR 解包落盘；secret 只报告掩码值，原始值不回显；不要使用 Ward 做绕过 license/DRM/anti-cheat 或未授权目标分析。
- 路线图：Phase 1（generic-strings）、Phase 2 Option A（website adapter + `website` rule pack 25 条）、Phase 3 Option B（frontend adapter `frontend_audit`/`frontend_secret_scan` + `frontend` rule pack 17 条；electron adapter `electron_audit` + `electron` rule pack 25 条；内置共 67 条规则）均已实现；Phase 4/later Option C 为 server-config baseline；mobile/native 等 adapter 暂缓，相关工具尚不存在，不要假装可用。
