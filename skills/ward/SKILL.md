---
name: ward
description: Ward 是一个面向 coding agents 的 evidence-first 安全分析工具包（MCP server + CLI）。当你需要对**已获授权**的本地目标文件或**已获授权的站点 URL** 做只读安全分析时加载本技能：未知二进制/样本 triage、CTF 题目、strings 与 offset 证据提取、端点/凭据线索排查、授权 website 安全基线审计（HTTP headers/CORS/cookies/暴露指标/TLS 基线）、规则结论解读与 remediation 报告。不适用于未授权访问、DRM/license/anti-cheat 绕过、漏洞利用或任何缺乏授权的目标。
---

# Ward — Agent Skill

Ward 是 "REA for security"：Layer 1 是 MCP tool surface 与 CLI，Layer 2 是本技能（方法论），Layer 3 是 evidence contract（`ToolRunResult`）。你的工作不是"跑一个工具然后猜"，而是**先确认授权、再取证、再交叉验证、最后带引用地下结论**。

Phase 2 起 Ward 包含独立的纯规则层（`src/rules/`）：collection 工具只产出 `findingType: "observation"`；可选的 rule-scan 工具（`website_audit` / `website_tls_audit`）收集 observation 与 normalized facts 后，通过 `evaluateRules` 在同一 result 中追加带 `rule: { id, pack, version }` 的 rule-backed `findingType: "conclusion"`。Agent/analyst 自己写的 conclusion **必须省略 `rule`**，不得伪造 rule 元数据；conclusion 可带 `severity`（`info|low|medium|high|critical`）与 `remediation`（`{ summary, steps?, links? }`）。

配套参考：

- `skills/ward/references/evidence-contract.md` — evidence contract 速查（字段表、observation vs conclusion / rule conclusion、`http`/`tls` evidence、引用规则、confidence/severity guide、可校验的 conclusion 与 rule-conclusion JSON 示例）。
- `skills/ward/references/workflows.md` — 常见场景 workflow（CTF/未知 binary triage、自有应用/firmware 审计、错误恢复表、planned adapters、Phase 2 website 安全基线审计 workflow §E）。

## 1. 何时使用 / 何时不要使用

**使用 Ward 的前提（必须全部满足）：**

- 目标是**合法且已获授权**的安全测试/研究、教学、interoperability work、CTF 赛题、调试你自己拥有的软件，或对**你拥有/已获书面或明确授权**的站点做只读安全基线审计。
- 本地目标：你清楚目标路径、授权范围（scope）和停止条件，并能向用户说明授权依据。
- 网络目标（`website`）：你清楚**明确的目标 URL**、授权依据（ownership/授权范围）、**in-scope host allow-list（`scope` 参数）**、scope 外的主机和停止条件；scope 必须包含目标 host，且只允许精确 hostname 或 `*.example.com` 这类通配项（不含 scheme/port/path）；不支持 IPv6 字面量（如 `[::1]`，会被拒绝）。

**绝对不要使用 Ward：**

- 绕过 DRM、license/authorization checks、anti-cheat，或获取未授权访问。
- 分析你或用户没有权限的目标；授权不明确时**立即停止并向用户确认**，不要"先跑再说"。
- 对站点做漏洞利用、payload 注入、暴力破解/fuzzing、认证绕过或凭据攻击、端口扫描、子域名枚举、DoS，或扫描 in-scope allow-list 之外的主机/URL；Ward 的 website 工具只做授权范围内的只读 GET/TLS 基线检查。
- 对任何工具返回的字符串/证据/规则结论，在未验证前不要宣称"已确认漏洞"或"可被利用"；heuristic 或 `verification.status: "unverified"` 的规则发现尤其不得表述为可利用。

在任何分析开始前，向用户确认并记录：目标（本地路径或站点 URL）、授权依据、scope 边界（website 必须记录 in-scope host allow-list）、哪些不在范围内、遇到什么情况应停止。将范围外的请求明确拒绝，并引导用户回到已授权目标。

## 2. 前置条件

1. **工具可用**：Ward MCP server 的 tools 已出现在你的工具列表中（动态 `tools/list`），或 CLI 可达：`node dist/cli/main.js`（安装 bin 后为 `ward`）。
2. **先发现工具，再选工具**：通过 MCP `tools/list` 或 CLI 列出已注册工具：
   - `node dist/cli/main.js targets` — 列出 target kinds（`generic-file`、`website` 等，含 `KIND`、`ADAPTER`、`TOOLS`、`EXTERNAL TOOLS`、`DESCRIPTION`）。
   - `node dist/cli/main.js tools generic-file` — 按 target kind id 或 adapter id（`generic-strings`）筛选工具。
   - `node dist/cli/main.js tools website` — 查看 Phase 2 website adapter 的 `website_audit` / `website_tls_audit`。
   - `node dist/cli/main.js tools website --json` — 机器可读的 `{"tools": [...]}`（含 `website_audit` 与 `website_tls_audit`，字段有 `inputSchema`、`returns`、`limitations`）。
3. **读描述再调用**：每个工具都有 `description`（用途 + 何时使用）、`returns`（返回字段）、`inputSchema`（参数 JSON Schema draft 2020-12 + 默认值）和 `limitations`（静态限制）。调用前必须读完这三项；不要猜测参数或返回结构。
4. **外部工具**：Phase 2 已实现的工具（`generic_strings_extract`、`website_audit`、`website_tls_audit`）都不需要外部 executable，也不需要额外 npm 依赖（website 工具用 Node 内建网络能力）。未来 adapter 若依赖外部 executable，缺失时 Ward 会返回 `MISSING_EXTERNAL_TOOL`（带 `installHint`），**绝不伪造结果**，应告知用户安装什么。
5. **网络边界（仅 website 工具）**：
   - `scope` 是**必填**的授权 host allow-list（1..32 项，精确 hostname 或 `*.example.com` 通配，不含 scheme/port/path）；不支持 IPv6 字面量（`[::1]` 既不符合 scope pattern → `INVALID_ARGUMENT`，IPv6 字面量目标也会 fail-closed → `TARGET_REJECTED`）；目标 host 必须在 scope 内，缺失/非法 → `INVALID_ARGUMENT`（exit 2）；目标 host 在 scope 外 → 在任何请求发出前以 `TARGET_REJECTED`（exit 3）拒绝。
   - 只发只读 `GET`（website tools 只做 GET/TLS 握手探测）；重定向手动跟随、最多 5 跳且只在 scope 内；**Location 含内嵌凭据（userinfo/username/password）的重定向绝不跟随**（不会发送，也不会产生 `Authorization` 头），并写入脱敏后的 blocked-redirect limitation；所有写入结果的 URL/Location 都移除 userinfo。`website_audit` 的 TLS 证书校验保持开启，`website_tls_audit` 仅为读取证书与信任事实使用 `rejectUnauthorized=false`（记录 `authorized`/`hostnameValid`，不发送应用数据、不做漏洞利用）。
   - `website_audit` 只探测固定的 curated 暴露路径（`/.git/HEAD`、`/.env`、`/backup.zip`、`/server-status`、`/robots.txt`），不跟随 probe 重定向；响应正文捕获上限 16 KiB；仅当根响应 `directoryListing: true`（正文含 `Index of /`）时，root evidence snippet 才包含最多 200 字符的归一化正文摘录，probe 正文（`.env`/`.git`/backup）绝不进入 snippet；不记录 cookie 值/Authorization；不做 payload/exploitation/auth crawl/fuzzing/CVE matching/port scanning/subdomain enumeration。
   - 限速/限流默认值：`rateLimitPerSecond: 2`（1..10）、`maxRequests: 100`（website_audit，1..100，含根请求+重定向+probe）、`timeoutMs: 10000`（100..30000）。
   - 本地文件工具（`generic_strings_extract`）始终不联网；只有显式传入 scope 的 website 工具会发起网络请求。
6. **路线图**：Phase 2 Option A 已实现 `website` adapter + `website` rule pack；Phase 3（Web frontend + Electron）、server-config baseline 及 mobile/native 等 adapter 尚未实现（见 `references/workflows.md` §D）。不要把计划中的工具/参数当成可用。

## 3. 标准流程

### Step 1 — 确认范围与授权

在调用任何工具前，向用户确认并记录：

- **本地目标**：目标文件/目录路径；授权依据（permission basis）：CTF 赛题 / 自有软件 / 书面授权的评估 / 教学用途；scope 内与 scope 外；停止条件（例如发现真实凭据、越权内容）。
- **网络目标（website）**：目标 URL（`http://` 或 `https://`，TLS 审计必须 `https://`）；授权依据（站点所有权或书面授权）；明确的 in-scope host allow-list（写入 `scope`，目标 host 必须在内）；明确不在 scope 内的 host/path；停止条件；确认已获准进行只读基线检查（不是渗透测试）。

把结果记录在你的分析记录与最终报告的 Scope & authorization 部分。若用户无法说明授权或无法给出 scope，拒绝执行并说明原因。

### Step 2 — 识别目标类型

- 列出 target kinds：`node dist/cli/main.js targets`（或 MCP `tools/list` 查看已有工具支持的 kind）。Phase 2 提供 `generic-file`（file target）与 `website`（`source: "url"` target）。
- 记录目标信息，且**只从成功调用的 `meta.target` 读取**，不要手算或编造：`path`（target locator：file/directory 为绝对路径，URL target 为 URL）、`kind`、`adapter`；`sizeBytes` 与 `sha256` **只在 file target 上出现**，URL target 省略它们。
- 若没有任何 adapter 支持该目标（`TARGET_UNSUPPORTED`）或目标不可读/被拒绝（`TARGET_REJECTED` / `TARGET_NOT_A_FILE`），**如实报告不支持/拒绝**，不要猜测工具能处理它。
- 显式指定 kind 可用 `--kind <kind>`（website 目标用 `--kind website` 或由 detect 选择）；省略时由 adapter 的 `detect()` 自动选择。CLI `--target` 对 website kind 接受 URL。

### Step 3 — 选择工具

- 从 `tools/list` 或 `ward tools <kind>` 读取候选工具的 `description`、`returns`、`limitations`。
- 选择**侵入性最小**且参数能满足目标的工具；确认所需外部工具是否可用（Phase 2 内置工具无外部依赖）。
- 本地 strings 工具：对 `generic_strings_extract`，默认参数为 `minLength: 4`、`encoding: "ascii"`、`offset: 0`、`maxResults: 500`、`limit` 省略（扫描到文件末尾）；`pattern` 为 JavaScript 正则（无 flags），只返回匹配的候选字符串；`encoding: "utf16le"` 时 `offset` 必须为偶数（否则 `INVALID_ARGUMENT`）。
- `website_audit`（HTTP baseline，args 全在 `inputSchema`；`target`/`kind` 是 CLI/MCP wrapper 参数，不属于工具 args）：
  - `scope`（**必填** `string[]`，1..32）：授权 host allow-list；精确 hostname 或 `*.example.com` 通配（不含 scheme/port/path）；必须包含目标 host；对 scope 外 host 的请求/重定向绝不发送；不支持 IPv6 字面量（如 `[::1]`）。
  - `rules`（可选）：省略或 `"default"` 运行默认 `website` rule pack；`"none"` 只返回 observations（不产出结论）；pack id（`"website"`）、rule id（如 `"web.headers.missing-hsts"`）或 pack/rule id 数组可选择特定规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 ids。
  - `timeoutMs` 可选整数 100..30000（默认 10000）；`rateLimitPerSecond` 可选 1..10（默认 2）；`maxRequests` 可选整数 1..100（默认 100，含根请求 + 重定向跳数 + 暴露 probe）。
- `website_tls_audit`（TLS baseline，仅 `https://`）：
  - `scope`（**必填**，同上 allow-list）；`rules` 可选（选择语义同上）；`timeoutMs` 可选 100..30000（默认 10000）；`rateLimitPerSecond` 可选 1..10（默认 2）。
  - 目标必须是 `https://`（`http://` → `TARGET_REJECTED`，hint 提示改用 `website_audit`）；host 必须在 scope 内后才建立连接；端口为 URL port 或 443。

CLI 调用示例：

```sh
node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"minLength":6,"maxResults":50}' --json
node dist/cli/main.js run generic_strings_extract --target ./sample.bin --args '{"pattern":"flag\\{[^}]+\\}"}' --json
node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
node dist/cli/main.js run website_audit --target https://example.com/ --args '{"scope":["example.com"],"rules":"none"}' --json
node dist/cli/main.js run website_tls_audit --target https://example.com/ --args '{"scope":["example.com"]}' --json
```

（`https://example.com/` 是占位符，实际使用时替换为用户已授权的 URL，并让 `scope` 与授权 allow-list 一致。）

MCP `tools/call` 参数示例（`target` 必填，`kind` 可选，其余为工具参数；`scope`/`rules` 等必须放在 `arguments` 里）：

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
- **只看原始观测时**可传 `"rules": "none"` 重新运行（返回 observations only，`rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`）；默认规则结论则在同一 result 中与 observations 一起返回。

### Step 5 — 交叉验证与 false-positive / 冲突处理

在形成任何结论之前，先尝试**反驳**它：

- 本地 strings：按报告出的 `offset`/`length` 重新读取目标字节独立核对（例如 `xxd -s <offset> -l <length> ./sample.bin` 或 `dd`），确认 `value`、`offset`、`length` 一致；或运行第二次定向扫描（精确 `pattern`、不同 `encoding`、局部 `offset`/`limit`）确认可复现。
- Website：逐条复查 observation 的 `data`（headers、CORS、redirectChain、cookie 属性、probe indicators、TLS certificate/protocol）与 `evidence` 的 `snippet` / `note` / `extra`（CORS/redirectChain、cookie 属性、probe indicators、TLS protocol/cipher/certificate），确认规则结论引用的 observation id 确实存在于同一 result；需要时用特定 rule id 或 `"rules": "none"` 重新运行，对照 observation 事实与规则判断；TLS 可重跑 `website_tls_audit` 对比 certificate fingerprint / protocol / cipher。只允许只读复查：**不要**运行 exploits、payload、暴力破解、认证爬取，不要提交凭据或修改目标。
- 设置 `verification`：`{ "status": "verified" | "refuted" | "unverified", "method": "...", "notes": "..." }`；`method` 写可复现的步骤。
- 严格区分**事实**（observation：某响应头缺失、TLS 证书不匹配、某 offset 上有某个字符串）与**解释**（conclusion：这构成某个风险/漏洞）。无法验证的解释必须标为 `unverified` 并降低 `confidence`。
- **规则结论解读**：规则结论是静态的 deterministic claim（通常 `verification.status: "verified"`，method 为检查的请求/事实）；如存在 heuristic 规则则可能为 `unverified`。不要把规则结论升级为"可利用"或"已入侵"；impact confirmation 需要另行验证并在 limitations 说明。
- **Agent 结论与规则结论冲突**：保留两者，不要为了"一致"而改写任一方；在 Agent conclusion 中说明分歧、给出复核证据与 `verification.notes`，或按证据将某条标为 `refuted`。
- **False positive / refutation**：如果规则结论被证据反驳（例如 CDN 在边缘添加/剥离 header、站点由 scope 外重定向、TLS 探测受本地策略影响），**不要静默删除或编辑原始工具 result/finding**；在报告中保留原 finding 引用，写一条带 `verification: { status: "refuted", method/notes }` 的说明或 agent conclusion，注明 rule id、被引用的 observation id 与反驳证据，并调整 remediation 建议。

### Step 6 — 分级与报告

- 把 observation 原样保留为 `findingType: "observation"`（可直接引用 Ward 返回的 finding 对象，含其 `id`）。
- **Rule-backed conclusions** 是工具输出的一部分：报告时保留其 `id`、`rule { id, pack, version }`、`cwe`、`severity`、`confidence`、`verification`、`references`、`evidence`、`remediation` 与 `limitations`。不要改写原始 rule finding；若要表达不同判断，写为独立的 agent conclusion。
- 需要给出自己的风险/漏洞判断时，写成独立的 `findingType: "conclusion"` finding（字段见第 4 节模板）：必须有 `confidence`（0..1）、`references`（被引用的 observation/rule finding id 数组）、至少一条 `evidence`、`limitations`；可选 `cwe`、`tags`、`verification`、`severity`、`remediation`；**必须省略 `rule`**（不得伪造 rule 元数据）。
- **未经验证不得把 observation 或 unverified rule finding 表述为"已确认漏洞"或"可被利用"**；定性分级严重性/可能性（如 high/medium/low）并说明依据。
- **Remediation 优先级**：按 `severity` 与 `confidence`（以及 `verification.status`）排序，先处理 high/critical 且 verified 的问题（如暴露的 `.git/HEAD`、`.env`、证书不受信任/主机名不匹配、CORS 反射带凭据）；再处理 medium/low（缺失 header、cookie 属性、version disclosure）。给出具体、可执行的修复步骤（引用规则自带的 `remediation`），说明 Ward **只提供建议、不修改目标**。
- 向用户提交的报告结构建议：
  1. **Summary** — 一句话结论 + 关键 finding（含最高 severity 的 rule conclusions）。
  2. **Scope & authorization** — 目标（本地路径或 URL）、授权依据、scope 边界（website 的 host allow-list）、未覆盖/被拒绝的范围。
  3. **Target metadata** — `meta.target`（path/kind/adapter，file target 的 sizeBytes/sha256；URL target 无 sizeBytes/sha256）、tool、timestamp、wardVersion、`data` 中的请求/限流/截断字段。
  4. **Observations** — 列 observation finding（id + 关键事实 + evidence 引用；website 列 HTTP 状态/headers/cookies/probes/TLS 事实）。
  5. **Rule-backed conclusions** — 列工具产出的结论（id + rule id/pack/version + CWE + severity + confidence + verification + references + remediation）。
  6. **Agent conclusions & verification** — 列自己的 conclusion（id + 判断 + confidence + references + cwe/tags + verification）与被 refute/存疑的规则发现及证据。
  7. **Remediation** — 按优先级排列的修复建议（来源 rule 或 agent；Ward 不执行修复）。
  8. **Limitations** — run/finding limitations + 未测试的内容（含 website 静态基线/探测受限等）。
  9. **Next steps** — 建议的后续人工/只读验证（不夸大，不包含 exploitation 步骤）。

### Step 7 — 列出 limitations

- 每次报告都必须列出：result 级 `limitations`、每个 finding 的 `limitations`、以及**未测试的内容**；不要宣称"已穷尽/全部覆盖"。
- 本地 strings：明确说明输出是否被截断（`truncated`）、编码覆盖缺口（`generic_strings_extract` 只识别 ASCII 0x20–0x7E 与 UTF-16LE ASCII，不解析 UTF-8 多字节）、以及没有 semantic/cross-reference/disassembly 分析。
- Website：明确说明这是配置/暴露面的**时点快照式基线检查**，不是渗透测试或漏洞利用证明；只做了 GET/TLS 只读探测与固定 curated 路径（无 fuzzing/wordlist/auth crawl/CVE matching/port scan/subdomain enum）；响应/snippet 捕获有上限（16 KiB；目录列表根 body 摘录最多 200 字符；TLS 证书 subject/issuer 512 字符、SAN 条目 255 字符且最多 64 条）；CDN/反向代理可能改变 headers；TLS legacy probe 受本地 Node/OpenSSL 策略影响；限速/请求上限可能导致 probe 被跳过（`probesSkipped`/`truncated`）或 redirect 被阻止（scope 外、非 http(s)、含凭据的 Location 等）；scope 仅支持 hostname/`*.domain` 通配，不支持 IPv6 字面量；动态行为、登录后 cookie/session 行为不在范围内。
- 若使用外部工具缺失或从未运行，也要写明。

## 4. 证据引用规则

1. **每个 conclusion 必须引用 observation（或 rule）finding id + evidence**：`references` 填被引用 finding 的 `id`（本地 strings 如 `"generic_strings_extract:1"`，website observation 如 `"website_audit:obs:http-root"` / `"website_tls_audit:obs:handshake"`，规则结论如 `"website_audit:rule:web.headers.missing-hsts"`），`evidence` 给出 `source` 与对应字段。**不允许无引用的结论**。Rule conclusions 的 `references` 指向**同一 result** 内的 observation ids，evidence 从这些 observation 复制；agent conclusions 可跨 result 引用。
2. **精确引用证据字段**：本地 strings 的 `offset` 是字节偏移（十进制），`length` 是字节长度；`snippet` 是原文截断（`generic_strings_extract` 取前 200 字符，超出追加 `...`）。Website 的 `http` evidence 以 URL 为 `source`，`tls` evidence 以 `host:port` 为 `source`，使用 bounded `snippet` 与结构化 `extra`；`offset`/`length`/`location` 不适用于 `http`/`tls`。引用时保留 Ward 原始数值与内容，不要改写或四舍五入；cookie 值、`.env`/`.git` 正文不记录；URL/Location 中的 userinfo 凭据永不出现（重定向带凭据会被阻止并脱敏）；目录列表正文摘录有界（≤200 字符）。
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
- **机器结果**：始终是 `ToolRunResult`（`schemaVersion: 1`）；CLI `--json` 输出 canonical 单行 JSON（stdout），错误时 stdout 为空、错误在 stderr。`--json` 输出与错误格式在 Phase 2 保持不变。
- **MCP 成功**：`content[0].text` 是 canonical `ToolRunResult` JSON，`structuredContent` 是同一对象。
- **MCP 预期失败**：返回 `{ isError: true, content: [{ type: "text", text: <canonical ErrorPayload JSON> }] }`；CLI `--json` 失败时 stderr 是 `{"error":{"code","message","hint?","details?"}}`，退出码即 `error.exitCode`。
- **遇到 ErrorPayload 时**：先读 `code`、`hint` 与 `details`（完整表见 `references/workflows.md` §C）：
  - `INVALID_ARGUMENT`（exit 2）→ 按 `ward tools <kind>` 的 `inputSchema` 修正参数；检查 `details.issues`。Phase 2 常见：无效 `pattern`、`utf16le` 的奇数 `offset`、非法 `scope`（缺省/格式错误/未含目标 host 的格式问题）、未知 `rules` 选择（`hint` 列出可用 pack/rule ids）、未知 `--args` 字段。
  - `TARGET_REJECTED`（exit 3）→ 核对目标：不可读文件、目标 URL 非法/含凭据、目标 host 不在 `scope` 内（发出任何请求前拒绝）、`website_tls_audit` 收到非 `https://` URL、或 directory target 不是目录；按 hint 调整（如 TLS 目标改用 `website_audit` 或加 https）。
  - `TARGET_NOT_FOUND` / `TARGET_NOT_A_FILE`（exit 3）→ 仍为 file target 错误：核对路径、是否为普通文件、是否可读。
  - `TARGET_UNSUPPORTED`（exit 3）→ 查看支持的 target kinds（`targets`）；不要猜测 adapter 能力，如实报告不支持或改用正确 `--kind`。
  - `TOOL_NOT_FOUND`（exit 4）→ 该工具不存在或不属于当前 target kind；用 `ward tools <kind>` 查看可用工具。
  - `MISSING_EXTERNAL_TOOL`（exit 5）→ 告诉用户缺少哪个工具及 `hint` 中的安装方式（`installHint`）；**绝不伪造结果或用其他方式假装成功**。
  - `TOOL_EXECUTION_FAILED`（exit 1）→ 视为工具/adapter 执行失败，包括 website 的 DNS/连接/TLS/超时失败；读 `message`/`details`；若为 TLS 校验失败，`hint` 会建议使用 `website_tls_audit` 以记录证书事实；向用户报告，不要静默降级或编造结果。
  - `RESULT_INVALID` / `INTERNAL_ERROR`（exit 1）→ 结果不符合契约或非预期内部错误；收集 `details.issues`/`message` 报告给用户，不要忽略。
- **输出被截断**：
  - 本地 strings（`data.truncated: true`）→ `limitations` 给出的是**绝对文件字节偏移**，用 `offset = 该偏移 + 1`（配合 `limit`）继续，或提高 `maxResults` / 加 `pattern` 收窄后重新取证，并在报告中说明截断；`data.scannedBytes` 只是本次请求范围内的扫描字节数，不能当作绝对位置。
  - Website（`data.truncated`、`bodyTruncated`、`probesSkipped`、run limitations 中 blocked redirect / request cap）→ 响应正文只捕获前 16 KiB，probe 可能因 `maxRequests`/`rateLimitPerSecond` 被跳过，scope 外 redirect 被阻止；在报告中如实说明覆盖缺口，不要假设未探测路径不存在问题。

## 6. 合规边界重申

- Ward 仅用于合法、已授权的安全研究/测试、教学、interoperability work、CTF 和调试自有软件，以及对已授权站点做只读安全基线审计。
- 不用于 DRM、license/authorization checks、anti-cheat 绕过，不用于获取未授权访问；website 工具不用于漏洞利用、暴力破解、认证爬取、端口扫描或子域名枚举。
- 授权不清晰时：停止并询问用户；对范围外目标：拒绝并说明原因（website 必须在 `scope` 中明确 in-scope hosts）。
- 不要夸大结论；未验证/ heuristic 的判断必须标注 `unverified` 与较低 `confidence`，保留全部 `limitations`；不要编辑或静默删除工具返回的 finding，冲突/误报通过 verification 说明处理。
- 路线图：Phase 2 Option A（website adapter + `website` rule pack）已实现；Phase 3 为 Web frontend + Electron，其后是 server-config baseline；mobile/native 等 adapter 暂缓，相关工具尚不存在，不要假装可用。
