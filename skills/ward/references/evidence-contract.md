# Evidence Contract — Agent Quick Reference

Ward 的机器输出统一为 `ToolRunResult`（`schemaVersion: 1`，Ward 0.1.0）。规范全文：`docs/evidence-contract.md`；结构契约：`schema/ward-result.schema.json`（JSON Schema 2020-12）。本页是给 agent 的速查，任何冲突以规范文档 + schema 为准。

**版本说明（Phase 2 + Phase 3 + Phase 4 + Phase 5 item #26 + Phase 5 item #27 + Phase 5 item #28）**：`schemaVersion` 仍为 `1`（尚未发布的契约）。Phase 2 以**加性（additive）**方式加入可选 finding 字段 `severity`、`remediation`、`rule`，两种 evidence kind `http`/`tls`，以及 target-kind `source`（`file`/`directory`/`url`）；所有 Phase 1 result 仍合法。**Phase 3 Option B 不修改 result contract**：没有新增 finding/result 字段、没有新增 evidence kind、没有提升 `schemaVersion`；它只新增本地前端/Electron 的 evidence 约定（相对路径、`app.asar:<entry>`、`<map> → <source>`；复用 `file`/`string`/`json`/`location`）、强制 secret 掩码策略，以及 `src/rules/facts.ts` 的 `FACT_KINDS.FRONTEND_*` / `ELECTRON_*` fact payload 类型；内置 rule packs 变为 `website`（25）+ `frontend`（17）+ `electron`（25）。**Phase 4 Option C 同样不修改 result contract**：无新增 finding/result 字段、无新增 evidence kind、`schemaVersion` 仍为 `1`；加性加入 `TargetKind.source: "path"`（本地 `server-config` target，可为普通文件或目录）、`FACT_KINDS.SERVER_CONFIG_*` 7 个 fact payload 类型，以及本地离线 `server-config` adapter（tool `server_config_audit`，rule pack `server-config` 53 条）；Phase 4 时内置 rule packs 共 4 个 / 120 条（`website` 25 + `frontend` 17 + `electron` 25 + `server-config` 53；item #27 后为 5 个 / 124 条），`FACT_KINDS` 当时共 28 种（5 + 8 + 8 + 7；item #27 后 29 种，增加 `generic.secret`）。**Phase 5 item #26 同样不修改 result contract 或规则层**：无新增 finding/result 字段、无新增 evidence kind、无新增 target kind/fact kind/rule pack，在现有 `generic-strings` / `generic-file` 上新增 `generic_secret_scan`（工具共 8 个、target kind 仍为 7 个），并加入 Phase 4.1 尾部标点语境加固；**Phase 5 item #27** 仍保持 `schemaVersion: 1`、无新增 evidence kind/finding/result 字段，只加性加入 `generic.secret` fact kind（`FACT_KINDS` 现共 29 种：5 + 8 + 8 + 7 + 1）、`generic-secrets` rule pack（4 条；内置 rule packs 共 5 个 / 124 条：`website` 25 + `frontend` 17 + `electron` 25 + `server-config` 53 + `generic-secrets` 4）以及 `generic_secret_scan` 的共享 `rules` 选择（默认评估内置 packs 并追加结论，`none` 仅 observations）；**Phase 5 item #28（server-config B-MVP）同样不修改 result contract 或规则层**：`schemaVersion` 仍为 `1`，无新增 evidence kind/fact kind/rule/finding/result 字段（53 条 server-config 规则、5 packs / 124 条、29 种 `FACT_KINDS` 不变）；只加深 Compose `env_file`/`extends` 根内解析与 provenance、Kubernetes `kind: List` 递归展开与严格 `.json` manifest 支持（详见 §4.2）。本页 §4.2 镜像 `docs/evidence-contract.md` §15 的 server-config evidence 约定，§4.3 镜像 §16 的 `generic_secret_scan` 约定，§4.4 镜像 §17 的 `generic-secrets` 规则约定。任何契约变更必须按 `AGENTS.md` 作为 shared-contract change 串行同步 types、`validateToolRunResult`、JSON Schema、`docs/evidence-contract.md`、本页、相关 skill 与测试；未来破坏性变更才提升 `schemaVersion`。`http`/`tls` 等新字段/新 kind 会被旧版严格校验器拒绝（`additionalProperties: false`），在仓库内 schema/validator 已同步更新。

**Phase 6B-1（website 采集/契约基础，additive）与 Phase 6B-2（website 值级规则，pack v1.1.0）**：`schemaVersion` 仍为 `1`，无新增 evidence kind/fact kind/tool/target kind。Phase 6B-1 时 5 packs / 124 rules / 29 `FACT_KINDS`、website 25 条 v1.0.0 不变：`website_audit` 新增采集响应头 `cross-origin-opener-policy`、`cross-origin-embedder-policy`、`cross-origin-resource-policy` 与 `content-security-policy-report-only`；`HttpCookieFactData` 加性加入可选 `domain`/`path`/`expires`/`maxAge`（仅元数据，值仍不记录；`domain`/`path` 用 `redactSecretsInText(..., { extendedAssignments: true })` 脱敏，未加引号的敏感赋值如 `Path=/token=...` 不会原样输出）；`TlsCertificateFactData` 加性加入可选 `signatureAlgorithm`/`publicKeyType`/`publicKeyBits`/`namedCurve`/`selfSigned`/`chainLength`（由 Node `X509Certificate` 解析叶证书 + 有界遍历 `issuerCertificate` 链，最多 6 层，不输出证书/私钥正文）；`server-config` TLS 解析改为复用共享纯 helper `src/adapters/shared/x509.ts`（行为不变）。Phase 6B-2 将 `website` pack 升级为 **v1.1.0 / 43 条规则**（新增 18 条值级规则：HSTS max-age/includeSubDomains 弱配置；CSP 结构化指令 unsafe sources/缺失基线/Report-Only 不当 enforcing；XFO 仅 DENY/SAMEORIGIN 与真实 `frame-ancestors` directive；弱 Referrer-Policy；Permissions-Policy 缺失/通配；低级别 COOP/COEP/CORP 宽松值；CORS `null` 与 `*`+credentials；Cookie `__Host-`/`__Secure-` 前缀与 SameSite=None 需 Secure；HTTPS 降级 `web.transport.https-downgrade`；TLS 弱签名 MD5/SHA-1、弱公钥 RSA<2048/EC<256、30 天内到期 `expiring-soon`（用注入 timestamp，不含已过期）与去重 self-signed）；当前内置规则总计 5 packs / 142 rules / 29 `FACT_KINDS`，工具仍 8 个、target kind 7 个。旧 fact payload 省略这些可选字段仍合法，规则 guards 对畸形/缺失字段返回 null。

**Phase 7（`go-binary` adapter + `go-binary` rule pack，additive）**：`schemaVersion` 仍为 `1`，无新增 evidence kind/finding/result 字段；新增 target kind `go-binary`（单普通文件、`source` 缺省 file、`requiresExplicitKind: true`、`detect: () => 0`）、第 9 个工具 `go_binary_audit`、3 个 additive fact kinds（`go-binary.buildinfo` / `go-binary.build-setting` / `go-binary.module`，`FACT_KINDS` 共 32 种：5 + 8 + 8 + 7 + 1 + 3）、第 6 个 pack `go-binary` v1.0.0（5 条 `unverified` 启发式规则；内置规则共 6 packs / 147 rules，工具 9 个、target kind 8 个）。`go_binary_audit` 只做本地只读离线有界随机读取的 Go 1.18+ 内联 buildinfo 静态解析（ELF/Mach-O 含 fat/PE；不反汇编/不执行/不调用外部工具/不联网/不做 CVE 匹配/不支持目录批量扫描），观测复用 `file` evidence（绝对 offset/length、脱敏 bounded snippet/note、`extra` 节/记录定位），所有 build settings/模块/replace/错误/路径值脱敏（本地 replace 路径以 `maskSecret` 形式掩码），细节见 §4.6。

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

- `target.path` 是 **target locator**：file/directory target 为绝对解析路径；`source: "url"` 的 URL target（如 `website`）为 URL。runner 在 adapter 执行后用 `redactSecretsInText()` 对 result meta 与每个 finding meta 的 `meta.target.path` 统一脱敏（secret-like 路径片段掩码、URL userinfo 移除、敏感 query 参数值替换为 `<redacted>`，普通路径/URL 不变）；adapter 仍收到原始 locator 以访问磁盘/网络。
- `sizeBytes` / `sha256`：仅在 file target 上设置（`sha256` 为 64 位小写 hex；`sizeBytes` 为非负整数）；directory 与 URL target 省略它们。Phase 3 的 directory kinds（`web-frontend`、`electron-app`）省略；single-file kinds（`javascript-bundle`、`asar-archive`）是普通 file target，包含 `sizeBytes`/`sha256`。Phase 4 `server-config` kind 的 `source` 为 `"path"`（runner 先 stat：普通文件走 file 流程并带 `sizeBytes`/`sha256`；目录走 directory 流程且省略它们；缺失 → `TARGET_NOT_FOUND`，非普通文件/目录 → `TARGET_REJECTED`）。
- `timestamp`：ISO-8601 UTC，形如 `2026-12-31T01:25:00.000Z`（`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,3})?Z$` 且可被 `Date.parse` 解析）。
- 文本字段要求"非空"时指至少包含一个非空白字符（`\S`）。
- `meta.target.adapter` 必须等于 `meta.adapter`（validator 语义规则，schema 无法表达）。
- 每个 finding 的 `meta` 必须与 result `meta` 一致：`target` 深比较相等，`tool`、`adapter`、`timestamp` 相同（validator 语义规则）。

## 3. `Finding`

| 字段           | 必填                           | 规则                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| -------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`           | 是                             | 非空，**result 内唯一**（validator 语义规则）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `findingType`  | 是                             | `"observation"`（工具产出的可验证事实）或 `"conclusion"`（风险/漏洞判断）。Collection 工具只产出 observation；可选的 rule-scan 工具可产出带 `rule` 的 conclusion。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `kind`         | 是                             | 非空，如 `string.match` / `secret.match` / `credential.hardcoded` / `web.header.missing`；Phase 3 本地 observation/rule 还使用 `frontend.*` / `electron.*` kinds（如 `frontend.source-map`、`electron.web-preferences`、`frontend.secret.private-key`）；Phase 4 本地 observation 使用 `server-config.nginx`/`server-config.sshd`/`server-config.systemd`/`server-config.dockerfile`/`server-config.compose`/`server-config.kubernetes`/`server-config.tls`，rule conclusion 的 `kind` 等于 rule id（如 `server-config.nginx.weak-ssl-protocols`）；Phase 5 `generic_secret_scan` 的 observation `kind` 为 `secret.match`，rule conclusion 的 `kind` 等于 rule id（如 `generic-secrets.private-key`）；Phase 7 `go_binary_audit` 的 observation `kind` 为 `go-binary.buildinfo`/`go-binary.build-setting`/`go-binary.module`，rule conclusion 的 `kind` 等于 rule id（如 `go-binary.replace.local-path`）。 |
| `title`        | 是                             | 非空。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `summary`      | 否                             | string。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `data`         | 是                             | 任意 JSON 值，必须存在。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `evidence`     | 是                             | 至少 1 条 `Evidence`。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `limitations`  | 是                             | 至少 1 条非空字符串。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `confidence`   | conclusion 必填                | 0..1；observation 省略时视为确定性原始观测（按 1 处理）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `cwe`          | 否（rule conclusion 必填）     | 非空、不重复、`^CWE-[1-9][0-9]*$`，如 `["CWE-798"]`。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `tags`         | 否                             | 非空字符串数组。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `verification` | 否（rule conclusion 必填）     | `{ status: "unverified" \| "verified" \| "refuted", method?, notes? }`。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `references`   | conclusion 必填                | 非空字符串数组：被引用的 observation finding id（rule conclusion 必须指向同一 result 的 observation；agent conclusion 可跨 result）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `severity`     | rule conclusion 必填；否则可选 | `"info" \| "low" \| "medium" \| "high" \| "critical"`。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `remediation`  | rule conclusion 必填；否则可选 | `{ summary, steps?, links? }`（见 §3.1）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `rule`         | 仅 rule conclusion             | `{ id, pack, version }`（见 §3.2）；**只**出现在 rule-scan 工具产出的 rule-backed conclusion 上；agent/analyst conclusion **必须省略**，不得伪造。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `meta`         | 是                             | `FindingMeta`（`target`, `tool`, `adapter`, `timestamp`）。                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |

### 3.1 `Remediation` / `RuleRef` 与 severity

```text
Remediation { summary, steps?, links? }
RuleRef     { id, pack, version }
```

- `Remediation.summary` 必填非空（说明改什么、为什么）；`steps` 与 `links` 存在时必须是非空数组、元素为非空字符串；不允许未知属性。
- `RuleRef.id` / `pack` / `version` 均必填非空（如 `{ "id": "web.headers.missing-hsts", "pack": "website", "version": "1.1.0" }`、`{ "id": "frontend.sourcemap.exposed", "pack": "frontend", "version": "1.0.0" }`、`{ "id": "electron.web-preferences.node-integration", "pack": "electron", "version": "1.0.0" }`、`{ "id": "server-config.nginx.weak-ssl-protocols", "pack": "server-config", "version": "1.0.0" }`）。
- 当 `rule` 存在时：`findingType` 必须为 `"conclusion"`，且必须同时有 `confidence`、`references`、`cwe`（非空）、`severity`、`remediation`、`verification`；validator 报告 `rule conclusions require ...`，JSON Schema 用 `if/then` 镜像。
- `severity` 仅取 `info`/`low`/`medium`/`high`/`critical`；rule pack 按规则设定，agent conclusion 按影响选择并与 `confidence`/`verification` 保持一致。

### 3.2 核心语义（observation vs conclusion）

- **Observation**：工具产出的可验证事实（如"offset 0x120 处存在字符串 X"、"该 HTTPS 响应缺少 Strict-Transport-Security"）。**不得**写成漏洞判断。
- **Collection 工具**（如 `generic_strings_extract`）只产出 observations；**可选的 rule-scan 工具**（`website_audit`、`website_tls_audit`、`frontend_audit`、`frontend_secret_scan`、`electron_audit`、`server_config_audit`、`generic_secret_scan`、`go_binary_audit`）同时产出 backing observations 与 rule-backed conclusions（可用 `rules: "none"` 只取 observations）。`generic_secret_scan` 从 Phase 5 item #27 起产出 `generic.secret` facts 与可选 `generic-secrets` 结论（仍保持全部 observation findings 为 `secret.match`）。
- **Conclusion**：从 observation 推导出的风险判断。**必须**同时有 `confidence`（0..1）与非空 `references`，并且仍必须有 `evidence`（≥1）与 `limitations`（≥1）。
- **Rule-backed conclusion**：由规则层（`src/rules/`）依据同一 result 的 observations/facts 产生，额外必须带 `rule`、`cwe`、`severity`、`verification`、`remediation`；`references` 指向同 result 的 observation finding id，`evidence` 从该 observation 复制（或概括）。结论 id 形如 `<tool>:rule:<ruleId>`（重复匹配 `:2`、`:3`...）。
- **Rule conclusion `data` 契约**：默认情况下 conclusion `data` 与匹配的 fact payload 严格深相等（对单 fact observation 即等于 backing observation 的 `data`）；fact payload 中不存在的可选字段在 conclusion 中也不存在（不生成 `null` 占位），显式 `null` 保留，规则只复制其文档化 payload 字段，不回显未知/未解析字段。唯一内置投影例外是 `website` pack：其规则返回紧凑的 rule-specific 投影（复制 match 相关字段 + 固定匹配指标，如 `header`/`attribute`/`indicator`/`directives`/`evaluatedAt`），每个规则的投影字段白名单固定并由 `test/rules-website.test.ts` 锁定，且绝不包含 secret 或未解析字段。`frontend.dependency` 是 fact payload 镜像说明而非投影：observation `data` 为合并结构 `{ files, dependencyCount, dependencies: [...] }`，匹配的 fact 与 conclusion 镜像其中单条依赖 payload `{ file, line, column, name, versionRange, scope }`。Phase 3 中 secret findings 始终是 observations（`frontend.secret` / `electron.secret`），rule conclusions 引用它们并复制**掩码后**的 evidence；Phase 4 中 server-config 的 observation 使用 `server-config.*` fact kind，rule conclusions 的 id 为 `server_config_audit:rule:<ruleId>[:<n>]`、`kind` 为 rule id，`references` 指向同 result 的 `server_config_audit:obs:<format>-<n>`；结论 `rule` 形如 `{ "id": "frontend.sourcemap.exposed", "pack": "frontend", "version": "1.0.0" }`、`{ "id": "electron.web-preferences.node-integration", "pack": "electron", "version": "1.0.0" }` 或 `{ "id": "server-config.nginx.weak-ssl-protocols", "pack": "server-config", "version": "1.0.0" }`。
- **Agent conclusion**：你（agent/analyst）书写并放进同一契约的 envelope 校验；必须省略 `rule`，`severity`/`remediation` 可选；不得伪造 rule 元数据。
- 不得把判断写进 `findingType: "observation"`；也不得把原始字符串/响应头直接称为"已确认漏洞"。

## 4. `Evidence`

| 字段       | 必填 | 规则                                                                                                                                                                                                                                                                                                                                                                                                         |
| ---------- | ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `kind`     | 是   | `file`、`string`、`address`、`json`、`location`、`http`、`tls` 之一。                                                                                                                                                                                                                                                                                                                                        |
| `source`   | 是   | 非空：目标路径或子来源；`http` evidence 为请求/最终 URL；`tls` evidence 为 `host:port`。                                                                                                                                                                                                                                                                                                                     |
| `offset`   | 否   | 非负整数：字节偏移（不是字符偏移）；**不适用于 `http`/`tls`**（共享 shape 仍允许）。                                                                                                                                                                                                                                                                                                                         |
| `length`   | 否   | 非负整数：字节长度；**不适用于 `http`/`tls`**。                                                                                                                                                                                                                                                                                                                                                              |
| `address`  | 否   | `^0x[0-9a-fA-F]+$`，如 `"0x401000"`。                                                                                                                                                                                                                                                                                                                                                                        |
| `location` | 否   | `{ line, column }`，两者必填，1-based 正整数；**不适用于 `http`/`tls`**。                                                                                                                                                                                                                                                                                                                                    |
| `snippet`  | 否   | string：证据摘录（`generic-strings` 先做 secret-aware 掩码再截断到 ≤200 字符，超出以 `...` 结尾；其他工具同样在脱敏/掩码后有界）；`http` evidence 为有界 header/body 摘录（root 为 status + 选中 headers，仅 `directoryListing: true` 时追加最多 200 字符归一化正文；probe/cookie 各自为有界摘要）；`tls` evidence 为有界摘要。                                                                              |
| `note`     | 否   | string：这条证据说明什么。                                                                                                                                                                                                                                                                                                                                                                                   |
| `extra`    | 否   | JSON object：工具特定细节；`http`/`tls` 的结构化事实放这里（实际 website 输出：root `{ method, status, finalUrl, redirectChain, blockedDowngrade, cors }`、cookie `{ url, cookie }`、probe `{ path, status, contentType, indicators }`；TLS handshake `{ protocol, cipher, authorized, authorizationError, hostnameValid, hostnameError, certificate }`、protocol probe `{ protocol, supported, error }`）。 |

旧有五种 kind（`file`/`string`/`address`/`json`/`location`）契约不变。`http`/`tls` 复用同一 base shape（`source` 必填；`snippet`/`note`/`extra` 可选），`offset`/`length`/`address`/`location` 不适用但仍被共享 shape 允许；`snippet` 保持有界且 redact 敏感值（如 `Set-Cookie` 值、`Authorization`）；`http` evidence 的 `source`/`extra` 中 URL/Location 不含 userinfo（含凭据的重定向被阻止并脱敏）；HTTPS→HTTP 降级重定向被阻止且不发出明文请求，记录为 root `blockedDowngrade`；probes 以重定向后的最终 in-scope URL origin 为 base；TLS certificate 的 `subject`/`issuer` 截断到 512 字符、每个 SAN 条目 255 字符、最多 64 条（截断值以 `...` 结尾并在 run `limitations` 标注）。

`generic_strings_extract` 的 evidence 形如：
`{ "kind": "string", "source": "<abs target path>", "offset": 288, "length": 30, "snippet": "api_key=EXAMPLE_NOT_A_REAL_KEY", "note": "Printable ascii string at byte offset 0x120 (length 30 bytes)." }`。
自 Phase 6A F1 起，`generic_strings_extract` 对每条提取字符串先做 secret-aware 掩码：命中共享 curated 模式/敏感键赋值/URL 凭据/私钥块时，`data.value`、title、snippet 与 evidence `source` label 都只输出共享掩码形式（如 `sk_l…90`、`<redacted>`），`data` 追加 `redacted: true` 与 `secretPatternIds`（共享 pattern ids 去重列表，仅 URL 凭据命中时可为空），`offset`/`length` 仍指向原始字节，非 secret 字符串原样返回，不存在返回原文的参数/环境变量开关；上述占位符示例因含 `example` 保持不变。详见 §4.5。

Website evidence 形如：
`{ "kind": "http", "source": "https://example.com/", "snippet": "HTTP/1.1 200 OK\ncontent-type: text/html", "note": "Root GET response headers for \"https://example.com/\"; selected header values are bounded and Set-Cookie values are never included.", "extra": { "method": "GET", "status": 200, "finalUrl": "https://example.com/", "redirectChain": [], "blockedDowngrade": null, "cors": { "allowOrigin": null, "allowCredentials": false, "probeOrigin": "https://ward-probe.invalid", "reflected": false } } }`；
`{ "kind": "http", "source": "https://example.com/", "snippet": "set-cookie: sid=<redacted>; Secure; HttpOnly; SameSite=Lax; Domain=example.com; Path=/; Expires=2037-10-21T07:28:00.000Z; Max-Age=3600", "note": "Set-Cookie attributes for cookie \"sid\"; the cookie value is redacted and never recorded.", "extra": { "url": "https://example.com/", "cookie": { "name": "sid", "secure": true, "httpOnly": true, "sameSite": "lax", "domain": "example.com", "path": "/", "expires": "2037-10-21T07:28:00.000Z", "maxAge": 3600 } } }`；
`{ "kind": "tls", "source": "example.com:443", "snippet": "TLS TLSv1.3, cipher TLS_AES_256_GCM_SHA384, certificate subject=CN=example.com; authorized=true; hostnameValid=true", "note": "TLS handshake inspection; rejectUnauthorized is disabled only to read the certificate and record trust status, and no application data is sent.", "extra": { "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "authorized": true, "authorizationError": null, "hostnameValid": true, "hostnameError": null, "certificate": { "subject": "CN=example.com", "issuer": "CN=example.com", "san": ["DNS:example.com"], "validFrom": "2026-01-01T00:00:00.000Z", "validTo": "2026-04-01T00:00:00.000Z", "fingerprintSha256": "...", "signatureAlgorithm": "sha256WithRSAEncryption", "publicKeyType": "rsa", "publicKeyBits": 2048, "namedCurve": null, "selfSigned": true, "chainLength": 1 } } }`（`http`/`tls` 无 `offset`/`length`/`location`；headers 明细在 observation `data.headers`，不在 `extra`）。Website 工具的 `scope` allow-list 只支持 hostname 与 `*.domain` 通配，不支持 IPv6 字面量（如 `[::1]`：scope pattern 拒绝 → `INVALID_ARGUMENT`，IPv6 字面量目标 → `TARGET_REJECTED`）。`http.response` headers 现额外包含 `content-security-policy-report-only`、`cross-origin-opener-policy`、`cross-origin-embedder-policy`、`cross-origin-resource-policy`（值 ≤512 字符）；`http.cookie` 的 `domain`（小写、去前导点、≤253 字符）、`path`（≤200 字符）、`expires`（ISO-8601 或 `null`）、`maxAge`（安全整数或 `null`）均为有界元数据，cookie 值始终 `<redacted>`；`tls` 证书元数据 `signatureAlgorithm`（≤200 字符）、`namedCurve`（≤100 字符）、`selfSigned`、`chainLength`（1..6，循环保护，超过 6 层写 run limitation）由 `X509Certificate` 本地解析叶证书并沿 `issuerCertificate` 有界遍历得到，绝不输出证书/私钥正文；解析失败时元数据为 `null`/`false` 并写明确 limitation。

### 4.1 Phase 3 本地前端 / Electron evidence 约定（复用既有 kinds，无新增 kind）

- **`source` 约定**：目录 target（`web-frontend`、`electron-app`）为相对 target root 的正斜杠路径（如 `src/main.js`、`config/.env.production`）；单文件 target（`javascript-bundle`、`asar-archive`）为文件 basename 或归档条目 `source` 的 `<archive basename>:<entry path>` 形式（如 `app.asar:dist/main.js`）；source-map 内嵌源码为 `<map relative path> → <sources[i]>`（有界）。`location` 为 1-based 的 `{ line, column }`，位于该 `source` 内容内。所有 label 位置（标题、`data.file`、evidence `source`/note、limitations、summary、ASAR/source-map label）都经 secret 掩码，如 `AKIAZ7Q2XK9MPL4RTUVW.js` 显示为 `AKIA…VW.js`。
- **`location`**：文本匹配/secret/pattern/SRI/CSP/debug/openExternal 等事实；`snippet` ≤200 字符且经 `redactSecretsInText()` 掩码（脱敏/掩码后再做最终长度截断，确保 ≤200 字符）；`note` 描述检查项；`extra` 极简。
- **`json`**：`package.json` 依赖等结构化字段，`source` 为相对 `package.json`，`extra` 含 `{ keyPath, ... }`（key 所在行/列已知时带 `location`）。
- **`file`**：app 级事实（如 Electron navigation/auto-update 姿态、`mainFiles`/`files` 中每个相关文件），`source` 为相对文件路径。
- **不 dump 正文**：不包含完整 source-map body、完整 ASAR 归档 dump 或完整文件内容。
- **Rule conclusion `data`**：与匹配 fact payload 深度相等（见 §3.2；`frontend.dependency` 结论镜像合并 observation 内对应的单条依赖 payload；secret/map/CSP 等不再添加 `keyName: null` 或丢弃 `mapParseError` 等字段）。

形如：

`{ "kind": "location", "source": "dist/app.js", "location": { "line": 1, "column": 143 }, "snippet": "//# sourceMappingURL=app.js.map", "note": "JS/CSS bundle references a source map via sourceMappingURL." }`；
`{ "kind": "json", "source": "package.json", "location": { "line": 12, "column": 5 }, "snippet": "\"left-pad\": \"latest\"", "note": "Dependency declaration in package.json.", "extra": { "keyPath": "dependencies.left-pad" } }`；
`{ "kind": "file", "source": "src/main.js", "snippet": "const win = new BrowserWindow({", "note": "File constructs a BrowserWindow and participates in navigation posture checks." }`；
`{ "kind": "location", "source": "app.asar:dist/main.js", "location": { "line": 3, "column": 9 }, "snippet": "nodeIntegration: true", "note": "WebPreferences option in ASAR entry." }`。

**Secret 掩码策略（强制）**：

- 原始 secret 值**绝不**出现在任何 result 字段：evidence 的 `data`/`snippet`/`note`/`extra`、finding 的 `data`/`summary`/`limitations`、`meta.target.path`、`result.data`、run `limitations` 都不得包含；`meta.target.path` 由 runner 统一脱敏（含 URL userinfo/敏感 query 参数）。本地 adapter 抛出的 `WardError` 的 `message`/`hint`/`details` 也经过 secret label 脱敏（畸形 ASAR 条目名/文件名/路径中的 secret 不原样出现）；`snippet` 在所有脱敏/掩码之后再做最终 ≤200 字符截断（截断值以 `...` 结尾）。
- 只报告 `maskSecret(raw)` 的结果：原始值长度 >= 10 时为**前 4 字符 + `…`（U+2026）+ 后 2 字符**，否则 `<redacted>`（空白值也是 `<redacted>`）；私钥块折叠为 `-----BEGIN ... PRIVATE KEY----- <redacted>`（body 与 END 行不输出，超长单行私钥也完整清除）。连续仅以空白分隔的未闭合 PEM header 合并为一条 finding；secret findings 每次运行最多 1000 条；合并/cap 改变输出时置 `data.truncated: true` 并写入明确 run limitation。
- 所有来自文件文本的 snippet/note/fact 都先经 `src/adapters/shared/secrets.ts` 的 `redactSecretsInText()`，它同时移除 URL userinfo 并把敏感 query 参数值（`token`/`access_token`/`api_key`/`apikey`/`key`/`secret`/`auth`/`password`/`signature`/`sig`/`credential` 等）替换为 `<redacted>`；`redactUrlCredentials()` 可单独使用；`redactSecretsInJsonValue()` 对输出对象做递归字符串脱敏（标题、`data.file`、evidence `source`/note、limitations、summary、ASAR/源码 map label 也都被脱敏）。frontend/Electron 的 secret 扫描额外启用 `extendedAssignments`（如 `VITE_SECRET_TOKEN=...`/`API_TOKEN=...`）并用 `extendedAssignments: true` 脱敏内容 snippet/label/输出（保留结构化 `id`/`observationId`/`references`）；`.env`/`.env.*` 的 env-file observation 只报告排序去重的 key 名称（最多 50）与 `keyCount`，绝不报告值，但 `.env` 文本同时像其他文件一样参与 secret 扫描、命中值只以掩码形式报告；source-map 的 `sourcesContent` 作为虚拟源文件扫描并同样掩码；ASAR 条目文本同样扫描/掩码。
- Curated 检测器（`SECRET_PATTERNS`）匹配 private key、AWS access key id、Google API key、Stripe live secret key、GitHub/Slack token、JWT、所列 key 名（含 `token`/`jwt`/`auth`/`credential`/`access_token`/`refresh_token`/`api_key` 等）的引号赋值（值长度 >= 12，跳过明显占位符以及 benign identifier-like 值如纯小写单词、`document.cookie` 这类点分标识符、小写连字符单词）以及 `localStorage`/`sessionStorage` 对敏感 key 的 `setItem(key, "value")`、点赋值（`localStorage.token = "..."`）与方括号赋值（`sessionStorage["token"] = "..."`）字面量（可带 `window.`/`globalThis.` 前缀）；storage 赋值对任意长度字面量都掩码（短值变 `<redacted>`）。只做文本匹配，不验证/不使用 secret，不发起网络请求。Secret findings 保持 `findingType: "observation"`。

### 4.2 Phase 4 本地 server-config evidence 约定（复用既有 kinds，无新增 kind）

镜像 `docs/evidence-contract.md` §15（Phase 4 Option C + Phase 5 item #28 server-config B-MVP，本地只读、离线 `server-config` adapter）：

- **target 与 `source`**：`server-config` kind 的 `source` 为 `"path"`（单个普通文件或目录）。目录 target 的 `TargetRef` 为绝对路径、`kind: "server-config"`、`adapter: "server-config"`，省略 `sizeBytes`/`sha256`；单文件 target 是普通 file target，包含 `sizeBytes`/`sha256`。每条 observation 至少有 `location` evidence：`source` 为相对 target root 的正斜杠路径（目录）或文件 basename（单文件），secret-like label 经 `redactSecretsInText()` 脱敏；`location { line, column }` 为 1-based（`column >= 1`），指向 directive/instruction/key/block 起始；`snippet` 为对应行文本，经脱敏/掩码后再截断到 ≤200 字符（截断值以 `...` 结尾）；`note` 为简短脱敏检查说明（≤200）。`data.file` 使用同一脱敏 label。**Compose 引用 provenance**：由 `env_file` 或 extended base 文件产生的 finding，`data.service` 仍为被审计 service 名，但 `data.file` 与 location evidence `source` 为引用文件的相对路径（目标根内），`line`/`column`/snippet 指向该引用文件；`env_file` 敏感值只产出 `keyName`+`maskedValue`（`value: null`）。
- **不 dump 正文**：不包含完整文件内容；TLS evidence 的 `snippet` 只可含 PEM header 行或脱敏占位，**绝不包含证书或私钥正文**；私钥材料绝不出现在任何字段；`env_file` 原始内容/值绝不出现（只出现 `keyName`/`maskedValue` 与脱敏 snippet）；`.env` 解析不支持语法只报告行号，不回显内容。
- **Compose `env_file`/`extends` 安全边界**：引用解析严格限制在目标根内（relative to referencing file；absolute、URL/动态路径、`..` 词法逃逸、realpath 解析到根 realpath 之外的符号链接在打开内容前拒绝；缺失/断链/目录/不可读/二进制/超限/畸形文件跳过并写 limitation，畸形 referenced YAML 计 `parseErrors`；`env_file` object `required: false` 缺失文件静默跳过；`extends` 循环检测与深度上限 8；引用文件/单文件/总字节上限 `MAX_COMPOSE_REFERENCED_FILES=32`、`MAX_COMPOSE_REFERENCED_FILE_BYTES=262144`、`MAX_COMPOSE_REFERENCED_TOTAL_BYTES=1048576`，超限 `data.truncated: true` + limitation）；读取前重检 realpath、open 使用 `O_NOFOLLOW` 并确认 fstat dev/ino 与 pre-open stat 一致，残余并发父目录符号链接替换 TOCTOU 风险已文档化（Node.js 无 `openat`/dirfd 相对打开）；`env_file` 支持 string/list/object path 形态与基本 dotenv 语法（注释、空行、`KEY=VALUE`、`export ` 前缀、单/双引号、简单未加引号值；不支持的语法/format 写 limitation）；`extends` 支持同文件/根内相对文件与有限合并语义（mapping 深合并、`environment` 按 key 合并、Additive 键如 `env_file`/`volumes`/`ports` 的 scalar/object/seq 全形态 base+child 合并、其他 child 覆盖）；多行 YAML scalar secret 的 snippet 掩码整个折叠值，回退时只输出 masked 占位、绝不回显原始行文本；`includes`/插值不解析；单文件 target 的引用根是文件所在目录；引用文件读取不改 `filesScanned`/`filesByFormat`/`bytesRead`。
- **Kubernetes `kind: List`/JSON**：`kind: List` 递归展开（item 按各自 `apiVersion`/`kind` 审计、保留原位置与父 `documentIndex`；空 `items: []` 合法无 limitation；嵌套深度上限 4、每文件项数上限 1000，超限 `data.truncated: true` + limitation；缺失/非序列 items、畸形/null items 跳过并写 limitation）；`.json` manifest 严格 `JSON.parse` 后用 YAML AST 取位置，YAML 专属特性（注释/锚点/多文档）被拒绝，畸形 JSON 在 Kubernetes JSON 文件名下计 `parseErrors`+limitation；admission/defaulting/webhook/CRD/controller 仍不评估。
- **Observation ids / facts**：deterministic ids `server_config_audit:obs:<format>-<n>`（`format` ∈ `nginx`/`sshd`/`systemd`/`dockerfile`/`compose`/`kubernetes`/`tls`，每个 format 独立 1-based 计数器；顺序 = 按相对路径排序的 walker 文件顺序，再按格式模块检查顺序）。Observation 的 `kind` = fact kind（`server-config.nginx` 等 7 种），`data` 按 format 固定为对应 payload 字段（`ServerNginxFactData`/`ServerSshdFactData`/`ServerSystemdFactData`/`ServerDockerfileFactData`/`ServerComposeFactData`/`ServerKubernetesFactData`/`ServerTlsFactData`；见 §8）。Rule conclusions 为 `server_config_audit:rule:<ruleId>[:<n>]`，`kind` 等于 rule id，带 `rule { id, pack: "server-config", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`、`remediation`、非空 `limitations`、指向同 result observation 的 `references` 与复制自 observation 的 evidence；`data` 与匹配的 fact payload 深度相等（字段与存在性一致；`keyName`/`maskedValue` 等可选字段在 fact 中缺失时 conclusion 中同样省略，不补 `null` 占位）。
- **`output.data`**：`{ targetKind: "server-config", filesScanned, filesSkipped, bytesRead, truncated, filesByFormat: { nginx, sshd, systemd, dockerfile, compose, kubernetes, tls }, observations: {...同 7 keys...}, parseErrors, rulePacks, rulesEvaluated, rulesMatched }`；目录 target 的 `filesSkipped` = walker 跳过数 + 未识别候选文件数；`bytesRead` 为已分析文件大小之和；单文件 target 的 `filesScanned: 1`、`filesSkipped: 0`、`bytesRead` 为实际读取字节数（截断时可能小于文件大小）；`parseErrors` 统计分类后解析/识别失败的文件（含 malformed referenced Compose YAML 与 JSON/List 解析错误）；`truncated` 为 walker 截断、observation 上限、单文件部分读取、Compose 引用文件/深度 caps 或 Kubernetes List 嵌套/项数 caps 命中。`output.summary` 为同样的确定性计数。Observation 上限：每次运行最多 **2000** 条（`MAX_SERVER_CONFIG_OBSERVATIONS = 2000`）；超过时不再产出后续 observation/fact，`data.truncated: true` 并加一条 `Observation limit (2000) reached; remaining findings were not recorded.`。
- **目录 guardrails**：共享 walker（`walkTextFiles` + `isCandidateFile: isServerConfigCandidate`）跳过 `.git`、`.hg`、`.svn`、`node_modules`、`.cache`、`.turbo`、`.parcel-cache`、`__pycache__`、`.venv`；`.json` 是候选（严格 Kubernetes JSON manifest；非 Kubernetes JSON 跳过），`.env`/`.env.*` 不是独立候选（仅被 Compose `env_file` 引用时读取）；绝不跟随符号链接（计数并写入 limitation）；跳过二进制文件（前 8192 字节含 NUL）与超限文件且不部分读取；强制 `maxFiles`（1000，1..5000）、`maxFileSizeBytes`（2097152，1024..16777216）、`maxTotalBytes`（16777216，1024..67108864）上限；`walkLimitations()` 合并进 run limitations。单文件 target 用 `readTextFileCapped(absPath, Math.min(maxFileSizeBytes, maxTotalBytes))`；二进制/不支持格式/非普通文件抛 `TARGET_REJECTED`（hint 可操作，路径/label 脱敏；hint 列出 `Kubernetes YAML/JSON manifest`）。
- **YAML/JSON parser**：Docker Compose 与 Kubernetes YAML 由本地 `yaml` 包（ISC，`^2.x`，纯 JS）解析，safe defaults、无自定义 tag/代码执行、alias 展开有界；JSON manifest 先严格 `JSON.parse` 再用 YAML AST 取位置；`parseAllDocuments` 收集错误，YAML/JSON parse errors 计入 `parseErrors` 并添加 limitation，不崩溃；无网络工具依赖。
- **Secret 掩码（强制）**：原始配置 secret（密码/私钥/token/API key/环境变量值）**绝不**出现在任何 result 字段（evidence `data`/`snippet`/`note`/`extra`、finding `data`/`summary`/`limitations`、`result.data`、`output.summary`、run limitations；`meta.target.path` 由 runner 统一脱敏）；secret fact 只携带 `keyName` 与 `maskedValue`（`maskSecret` 输出：长度 >= 10 为前 4 字符 + `…` + 后 2 字符，否则 `<redacted>`），`value` 为 `null`；尾部标点裁剪仅限 systemd `ExecStart*` 与 Dockerfile `RUN`/`CMD`/`ENTRYPOINT` 中未加引号的 shell 赋值（裁剪 `;`、`&`、`|`、`,`，尾部标点不进入 `maskedValue`）；systemd `Environment=` 仅裁剪 `;`、`&`、`|` 并保留尾部逗号 `,`；其他格式/指令（含 Dockerfile `ENV`/`ARG`）保留字面尾部标点；Kubernetes `Secret` `stringData` facts 只报告排序后的 key 名称（`stringData keys: <names>`），env-secret facts 报告 `env <NAME>` + keyName + maskedValue；所有 snippet/note/title/summary/limitation/label/error message/hint/details 经 `redactSecretsInText()`（含 URL userinfo 与敏感 query 参数脱敏）；输出返回前整体经 `redactSecretsInJsonValue()` + `boundSnippetsInJsonValue()` 清理；curated 检测器只做文本匹配，不验证/不使用 secret、不发网络请求。
- **静态限制（需在报告 limitations 中重申）**：只描述静态配置文本，无 live/host 验证、无网络连接、无端口扫描、无配置测试/重载、无文件写入、配置内容绝不执行；nginx `include` 不跟随、context override/`add_header` 继承未解析；sshd `Match`/`Include` 未解析；systemd drop-ins/overrides 未解析；Dockerfile 不检查 base image 内容/多阶段 COPY 语义/构建环境；compose `env_file`（基本 dotenv 语法、`required: false` 缺失静默跳过）与 `extends`（同文件/根内相对文件、有限合并语义含 Additive 键 scalar/object/seq 全形态 base+child 合并）仅在目标根内解析，拒绝/跳过的根外/绝对路径/根外符号链接/缺失/不可读/二进制/超限/畸形引用与不支持语法/选项、`extends` 循环/深度与引用文件/字节 caps 需在 limitations 中说明（读取前 realpath 重检 + `O_NOFOLLOW` + fstat dev/ino，残余 TOCTOU 已文档化；多行 YAML scalar secret snippet 绝不回显原始行），compose `includes` 与插值仍未解析；Kubernetes admission/defaulting/webhooks/policy engines/CRD/controller 未评估，`kind: List` 递归展开但受嵌套深度 4/1000 项 caps 约束（畸形/跳过项与超限见 limitations），`.json` manifest 严格 JSON 解析（YAML 注释/锚点/多文档等被拒绝）；TLS 无 chain/revocation/hostname/网络检查，过期按 result `timestamp` 评判，certificate-key mismatch 仅在 1 证书 + 1 私钥时检查，独立私钥强度仅在无证书块时检查，加密私钥不检查，TLS evidence 不含正文。

### 4.3 Phase 5 本地 generic secret scan evidence 约定（复用既有 kinds，无新增 kind）

镜像 `docs/evidence-contract.md` §16（Phase 5 item #26，`generic_secret_scan`，本地只读、离线，`generic-strings` adapter / `generic-file` kind）：

- **target / 参数**：普通 file target（`meta.target` 带 `sizeBytes`/`sha256`，`kind: "generic-file"`，`adapter: "generic-strings"`）；`generic_secret_scan` 不新增 target kind/evidence kind，也不改变 `generic_strings_extract` 的扫描/offset/range 语义（后者自 Phase 6A F1 起默认 secret-aware 掩码，见 §4.5）；Phase 5 item #27 为其新增 `generic.secret` fact kind 与 `generic-secrets` rule pack（见 §4.4）。参数（`additionalProperties: false`）：`offset`（整数 ≥0，默认 0；续扫语义见下）、`limit`（可选整数 1..67108864）、`maxBytes`（整数 1..67108864，默认 16777216）、`maxResults`（整数 1..1000，默认/最大 1000）、`minLength`（整数 1..4096，默认 4）、`rules`（可选 string 或 1..50 项 string 数组；省略/`default` 评估全部内置 packs 并追加匹配的 `generic-secrets` 结论，`none` 仅 observations，pack id/rule id/数组选择特定规则，未知选择 → `INVALID_ARGUMENT`）。
- **扫描**：64 KiB 分块 + 64 KiB overlap（窗口 ≤128 KiB）+ 每窗口 512 字节左上下文只读读取原始字节；左上下文中的匹配起点被忽略，窗口起点及其后的匹配能读到前导字节，避免窗口起点词边界/后顾误报；latin1 解码使字节 offset == 字符 offset；跨块边界的 secret/PEM 块被完整识别并按绝对 offset 去重/排序，不产生截断切片；文本 finding 用 1-based `line`/`column`（按字节计），前 8192 字节含 NUL 时 `binary: true` 且无 line/column。canonical match span 是共享检测器在完整文件中的 span；最终窗口向后读取最多 64 KiB lookahead：完整匹配 `end <= rangeEnd`（含恰好在切口结束）时本轮报告，跨过 `rangeEnd` 继续的匹配（未闭合赋值/PEM body/END 标记）本轮不输出并延迟到续扫；续扫（截断后的 `offset=rangeEnd`）从 `max(0, offset - 65536)` 开始，只输出与请求范围重叠的匹配（`end > offset`）：跨上一切断处的 secret 命中一次并带真实绝对 offset 与完整长度，结束于 offset 或之前的匹配被抑制不重复，完全在 offset 之前的匹配不输出。归属规则保证首轮 + 续扫链上每个完整 canonical span（同 patternId+offset）恰好出现一次、无部分中间态；仅 range 截断时续扫 offset 为 rangeEnd，`maxResults` 与 range 同时触发时只输出唯一 capped offset（`lastEmittedEnd`，range 消息不带冲突 `Use offset`），两者都始终推进（进展性保证）；超过 64 KiB 窗口/lookbehind 的超长 span 由静态 limitation 说明。检测器为共享 curated `SECRET_PATTERNS` + storage 检测器，并启用 `extendedAssignments` 以匹配未加引号或带引号 key 的敏感键赋值（JSON/YAML/Python 风格，如 `"api_token": "SuperSecret12345"`、`"password": "short"`、`'password': 'abc'`、`API_TOKEN=...`、`password: "..."`、`aws_secret_key = '...'`、`--password=...`；引号内简短/小写敏感值也能检出；长 benign identifier-like/语义词或与 key 同名的值（如 `auth: "authentication"`、`token: "document.cookie"`、`password: "password"`）由共享降噪跳过；未加引号值跳过纯数字/布尔/函数调用表达式，所有形式跳过环境引用/占位符/已掩码值；frontend/Electron secret 扫描同样启用 `extendedAssignments`，其他工具默认关闭保持原检测行为）。静态限制明确：启发式 `unverified` 匹配可能误报/漏报、不验证/不使用 secret、不解码 UTF-16LE/UTF-32/压缩/加密内容、窗口 ≤128 KiB + 512 字节左上下文与 64 KiB 续扫 lookbehind（更长匹配/PEM 块可能漏报或部分匹配）、带引号 key 仅匹配双引号/单引号直接形式（不含转义/嵌套语义解析）。
- **Observation / evidence**：`findingType: "observation"`、`kind: "secret.match"`，确定性 id `generic_secret_scan:<n>`（1-based，observation 先于 `generic_secret_scan:rule:<ruleId>[:<n>]` 结论）；`data = { patternId, category, label, keyName?, maskedValue, offset, length, line?, column?, binary }`；`verification: { status: "unverified", ... }`；`tags: ["secret", category, patternId]`。文本 evidence 为 `location`：`{ kind: "location", source, offset, length, location { line, column }, snippet, note, extra { patternId, category, keyName? } }`；二进制 evidence 为 `string`：`{ kind: "string", source, offset, length, snippet, note, extra { patternId, category, keyName?, binary: true } }`。`source` 为脱敏后的目标路径；`snippet` 经 `redactSecretsInText(..., { extendedAssignments: true })` 处理并最终 ≤200 字符：redaction 模式对敏感键赋值一律掩码（含短值 `abc`、小写/benign 值、引号值、相邻 `DB_PASSWORD=...`，`${...}`/`$(...)`/`$VAR`/`%VAR%`/`{{...}}`/典型 placeholder/已掩码值除外），不复用检测的长度/benign 过滤；输出整体经 `redactSecretsInJsonValue(..., { extendedAssignments: true })` + `boundSnippetsInJsonValue(…, 200)` 清理；runner 的 `meta.target.path`/目标错误 label 与 `genericStringsAdapter.validateTarget`/execute 错误使用同一扩展脱敏策略（其他工具默认不启用、行为不变）；原始 secret、私钥正文与 END 行绝不出现。
- **形如**：`{ "kind": "location", "source": "/abs/path/config.json", "offset": 7, "length": 20, "location": { "line": 1, "column": 8 }, "snippet": "aws = \"AKIA…UP\"", "note": "AWS access key id matched by static secret detector at byte offset 0x7 (length 20 bytes); the value is masked and was not validated.", "extra": { "patternId": "aws-access-key", "category": "cloud-key" } }`；二进制为 `{ "kind": "string", "source": "/abs/path/dump.bin", "offset": 3, "length": 20, "snippet": "...bin AKIA…UP ...", "note": "...", "extra": { "patternId": "aws-access-key", "category": "cloud-key", "binary": true } }`。
- **`output.data` / 截断**：`{ scannedBytes, returned, truncated, offset, maxResults, maxBytes, minLength, binary, rulePacks, rulesEvaluated, rulesMatched }`（`returned` 计 masked observation matches）；`summary = "<returned> masked secret match(es) found in <scannedBytes> scanned byte(s)[ (binary/raw bytes)]; <conclusions> conclusion(s)." (+ " Output truncated.")`。`maxBytes`/`limit` 截断、`maxResults` 上限（≤1000）或相邻未闭合 PEM header 合并会置 `truncated: true` 并写 run limitation（含绝对字节偏移与 `Use offset=<next>` 续扫提示；`maxBytes`/`limit` limitation 明确说明完整匹配恰在切口结束本轮报告、跨切口继续的匹配延迟到续扫（回看最多 65536 字节）并以完整长度命中一次且不重复结束于 offset 或之前的匹配，`maxResults` limitation 说明结束于 offset 或之前的匹配不重复；当 `maxResults` 与 range 同时触发时只输出唯一有效的 `Use offset`（capped `lastEmittedEnd`），range 消息保留 `limit=`/`maxBytes=` 信息但不含 `Use offset` 且提示不要跳到 range 末尾）；恰好 `maxResults` 条匹配落在 EOF 时不算截断。非法参数 → `INVALID_ARGUMENT`；缺失/非普通/不可读文件 → `TARGET_NOT_FOUND`/`TARGET_NOT_A_FILE`/`TARGET_REJECTED`（带可操作 hint，路径/label 用同一扩展脱敏策略）。

### 4.4 Phase 5 `generic-secrets` rule pack 约定（`generic.secret` fact，无新增 evidence kind）

镜像 `docs/evidence-contract.md` §17（Phase 5 item #27，pack `generic-secrets` v1.0.0，4 条规则）：

- **Fact**：`generic_secret_scan` 为每条 `secret.match` observation 产出一个 `RuleFact { kind: "generic.secret", observationId: "generic_secret_scan:<n>", data: observation.data }`；fact data 仅含掩码字段（`patternId`、`category`、`label`、`maskedValue`、`offset`、`length`、`line?`、`column?`、`binary`、`keyName?`）。
- **规则**：`generic-secrets.private-key`（category `private-key`，high，CWE-321，0.75，unverified）、`generic-secrets.cloud-key`（category `cloud-key`，high，CWE-798，0.7，unverified）、`generic-secrets.token`（category `token`，high，CWE-798，0.7，unverified）、`generic-secrets.generic-assignment`（category `generic`，medium，CWE-798，0.5，unverified；`maskedValue === '<redacted>'` 时返回 null）。
- **结论**：id `generic_secret_scan:rule:<ruleId>[:<n>]`，带 `rule { id, pack: "generic-secrets", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`（unverified heuristic）、`remediation`、`limitations`、`references`（指向 backing observation）与复制的掩码 evidence；`data` 与掩码 observation data 深度相等（仅含 `patternId`/`category`/`label`/`maskedValue`/`offset`/`length`/`line?`/`column?`/`binary`/`keyName?`；二进制无 `line`/`column`、非 generic 匹配无 `keyName` 时同样省略，不补 `null`）。
- **误报控制**：短值/引号内布尔或占位值（如 `"auth": "true"`、`"password": "short"`）被掩码为 `<redacted>`，只保留 observation，不触发 generic-assignment 结论；placeholder、环境引用（`${...}`/`$(...)`/`$VAR`）、已掩码值、未加引号数字/布尔/表达式以及长 benign identifier-like/同 key 值（如 `auth: "authentication"`、`token: "document.cookie"`、`password: "password"`）由检测器跳过；全部规则只做静态启发式匹配，不验证/不使用 secret。

### 4.5 Phase 6A F1 本地 generic strings extraction 约定（复用既有 kinds，无新增 kind）

镜像 `docs/evidence-contract.md` §18（`generic_strings_extract`，Phase 6A F1，`generic-strings` adapter / `generic-file` kind，本地只读离线）：

- **输出与默认掩码**：参数、字节扫描、`offset`/`length`、`pattern` 过滤、截断与 `output.data = { scannedBytes, returned, truncated, encoding, minLength }` 不变；仍为 observation-only（`kind: "string.match"`，id `generic_strings_extract:<n>`）。每条提取字符串在生成 `data.value`/title/snippet/evidence `source` 前先经 `redactSecretsInText(raw, { extendedAssignments: true })` 做 secret-aware 掩码（共享 curated `SECRET_PATTERNS` + storage + 扩展敏感键赋值 + URL userinfo/敏感 query 值 + 私钥块），并额外处理 JSON 转义引号/转义 key 赋值（如 `\"...\"`、`{\"password\":\"...\"}`）、嵌套 JSON 字符串与非敏感引号/未加引号值内嵌套的敏感赋值（如 `data: "{\"password\":...}"`、`Environment=API_TOKEN=...`）以及未闭合转义引号值（如 `password = \"secret`）；普通非 secret 字符串原样返回。extract 使用保守 redaction 口径：所有非占位符敏感键值都会掩码（含检测层 benign 的长 identifier-like/同 key 值，如 `auth: "authentication"` 输出 `auth: "auth…on"` 并标 `redacted: true`），与 `generic_secret_scan` 检测降噪口径不同。
- **结构化标记与边界**：命中并改变字符串时 `data` 追加 `redacted: true` 与 `secretPatternIds`（`findSecretsInText(raw, { extendedAssignments: true })` 的去重 pattern ids，按出现顺序，bounded；仅 URL 凭据被脱敏或仅保守掩码了检测层 benign 赋值时为空数组）。`offset`/`length` 仍指向原始字节；掩码形式为 `maskSecret`（长度 ≥10 为前 4 字符 + `…` + 后 2 字符，否则 `<redacted>`）或私钥 `-----BEGIN ... PRIVATE KEY----- <redacted>`；扫描范围内看到 BEGIN header 后其后的私钥 body/END 可打印 run 也折叠为 `<redacted>` 并标 `private-key`（跨 run 状态在 `minLength`/`pattern` 过滤前更新）；`offset>0` 时在扫描前读取最多 64 KiB 前缀（另加 256 字符 lookahead，ASCII 与 UTF-16LE）解析 BEGIN/END marker 以确定起始 block 状态，因此从 header/body/footer/body 中间起步以及 maxResults 续扫落入 body 都会掩码 body/footer，END 之后的普通文本保持原样；BEGIN header 距 offset 超过回看窗口时无法识别（静态限制）。`title` 使用掩码值截断 60 字符，`snippet` 先掩码再截断到 ≤200 字符（超出以 `...` 结尾并写 note），输出整体再以同一 secret-aware masker 递归重新掩码所有字符串字段 + `boundSnippetsInJsonValue(…, 200)`；evidence `source` 与 open/`validateTarget` 错误 label 用同一扩展脱敏策略。**没有任何 CLI/MCP 参数或环境变量可返回原始 secret**。
- **静态限制**：仅共享检测器的确定性静态文本匹配（不验证/不使用 secret、不联网）；可能误报/漏报；offset>0 的 PEM block 识别受 64 KiB 回看窗口限制（BEGIN header 更远时无法识别 body），被非可打印分隔符切开或非 ASCII 编码中的 secret 不会被识别；检测与掩码语义沿用共享 helper（不改扫描/offset 逻辑）。
- **测试**：文本/二进制/跨 64 KiB 块边界/UTF-16LE/分段读取/私钥/secret-like 路径等场景均做全结果序列化断言（CLI `--json`/human、MCP），确认原始植入密钥绝不出现在任何字段，仅出现掩码值与 `redacted`/`secretPatternIds`，`offset`/`length` 保持原始字节定位，非 secret 字符串原样返回。

### 4.6 Phase 7 `go-binary` evidence 约定（复用既有 `file` kind，无新增 kind）

镜像 `docs/evidence-contract.md` §19（`go-binary` adapter / target kind `go-binary`，tool `go_binary_audit`，pack `go-binary` v1.0.0，5 条规则；`schemaVersion: 1`、无新增 evidence kind/finding/result 字段）：

- **目标与参数**：单个普通本地 ELF（32/64 LE/BE）、Mach-O（32/64，含 fat/universal 逐 slice）或 PE32/PE32+ 文件；`source` 省略即 file，`requiresExplicitKind: true`、`detect: () => 0`、`externalTools: []`，必须显式 `--kind go-binary`。参数（`additionalProperties: false`）：`rules`（共享规则选择：默认评估 6 packs / 147 条，`"none"` 仅 observations，`"go-binary"`/rule id/数组选择特定规则，未知 → `INVALID_ARGUMENT` 且 `details.availablePacks`/`availableRules` 列可用项）；`maxModules`（可选整数 1..5000，默认 1000；触顶 `data.truncated: true` + 明确 limitation）。固定上限：buildinfo 4 MiB、fallback magic scan 64 MiB、parser field 4096、adapter 字段/路径 ≤200、snippet ≤200、2000 observations、50 parseErrorDetails。不支持容器（wasm/Plan 9/XCOFF）、pre-1.18 指针布局、畸形/截断、缺失 buildinfo 或超过 4 MiB → `TARGET_REJECTED` + 可操作 hint；缺失路径 `TARGET_NOT_FOUND`、目录 `TARGET_NOT_A_FILE`。
- **Observation / ids / data**：observations 先于 rule conclusions，确定性顺序 `go_binary_audit:obs:buildinfo`、`go_binary_audit:obs:setting-<n>`、`go_binary_audit:obs:module-<n>`（每 parseable slice 独立 1-based；fat Mach-O 额外可解析 slice 用 `go_binary_audit:obs:slice-<sliceIndex>-buildinfo` / `slice-<sliceIndex>-setting-<n>` / `slice-<sliceIndex>-module-<n>`，主 slice 无前缀）；`kind` 为 `go-binary.buildinfo` / `go-binary.build-setting` / `go-binary.module`，每个 observation 对应一个 `{ kind, observationId, data }` fact。`go-binary.buildinfo` data = `{ container, format, bits, endianness, sliceIndex, arch, section, sectionSource, sectionOffset, fileOffset, length, toolchain, modinfoPresent, packagePath, mainModulePath, moduleCount, dependencyCount, replaceCount, buildSettingCount, hasTrimpath, vcsRevisionPresent, vcsModified, truncated }`；`go-binary.build-setting` = `{ key, value }`；`go-binary.module` = `{ role, path, version, sum, replaced, replacesPath, replacesVersion, localPath, truncated }`（全部字符串 ≤200 且脱敏；本地 replace 路径用 `maskSecret` 形式掩码但保留 `localPath` 布尔）。
- **Evidence**：每条 observation 至少一条 `kind: "file"` evidence：`source` = 脱敏单文件 basename；`offset`/`length` = 目标文件内绝对字节范围（buildinfo 为 magic 到已解析 modinfo 末尾，setting/module 为记录行）；`snippet` ≤200 且脱敏（buildinfo 为安全描述摘要而非原始二进制，setting/module 为脱敏记录文本）；`note` ≤200 且脱敏；`extra = { container, slice?, section, sectionSource, sectionStart, sectionOffset, record, keyOffset?/valueOffset?/pathOffset?/versionOffset?/sumOffset? }`（`sectionOffset` 为记录相对节起点，`sectionStart` 为节绝对起点，`record` ∈ `buildinfo`/`build-setting`/`mod`/`dep`/`=>`）。
- **脱敏与错误**：build settings（`-ldflags -X ...=secret`、`custom.password=...` 等敏感 key 赋值）、module/replace 路径中的 URL 凭据/secret-like 片段、本地 replace 路径、secret-like 文件名绝不原样出现；输出经 `redactSecretsInText(..., { extendedAssignments: true })`/`redactSecretsInJsonValue(..., { extendedAssignments: true })` + `boundSnippetsInJsonValue(…, 200)` 收尾；runner 脱敏 `meta.target.path`；`WardError` message/hint/details 脱敏且不回显原始 modinfo 行/verb 或任意 PE 节名（parseErrors/errors 仅安全长度/索引/白名单名）。缺失 modinfo 仍发 buildinfo observation（`modinfoPresent: false`）并写 limitation；`parseErrors`/`parseErrorDetails`（≤50，脱敏）汇总畸形/未知记录与跳过 slice；`data.truncated: true` + limitations 覆盖 caps；输出/CLI/MCP 全序列化不得含原始 secret。
- **`output.data` / `summary`**：`{ targetKind: "go-binary", container, sliceIndex, buildInfoFound, toolchain, moduleCount, dependencyCount, replaceCount, buildSettingCount, observations: { buildinfo, settings, modules }, parseErrors, parseErrorDetails, truncated, maxModules, slices? (fat Mach-O), rulePacks, rulesEvaluated, rulesMatched }`；`summary` 为确定性计数；`rules: "none"` → `rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`。
- **规则结论**：id `go_binary_audit:rule:<rule-id>[:<n>]`，带 `rule { id, pack: "go-binary", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`（全部 `unverified` 启发式）、`remediation`、`limitations`、`references` 指向同 result observation id 并复制脱敏 evidence；结论 `data` 与命中 observation data 深度相等。`go-binary` 规则表见 §8。
- **示例（合法完整 result，rule conclusion 引用同 result observation）**：

```json
{
  "schemaVersion": 1,
  "meta": {
    "target": {
      "path": "/abs/path/myservice",
      "kind": "go-binary",
      "adapter": "go-binary",
      "sizeBytes": 1728,
      "sha256": "30825509da74c01b812cf54cce2c24dc5b08c85ccfb8c411f15dd3a461adfdd1"
    },
    "tool": "go_binary_audit",
    "adapter": "go-binary",
    "timestamp": "2026-12-31T01:35:00.000Z",
    "wardVersion": "0.1.0",
    "durationMs": 3
  },
  "findings": [
    {
      "id": "go_binary_audit:obs:module-5",
      "findingType": "observation",
      "kind": "go-binary.module",
      "title": "Go module (replace): ../l…ep",
      "data": {
        "role": "replace",
        "path": "../l…ep",
        "version": "",
        "sum": null,
        "replaced": false,
        "replacesPath": "github.com/example/local-dep",
        "replacesVersion": "v0.0.0",
        "localPath": true,
        "truncated": false
      },
      "evidence": [
        {
          "kind": "file",
          "source": "myservice",
          "offset": 871,
          "length": 17,
          "snippet": "=>\t../l…ep\t",
          "note": "Go module record (replace) in .go.buildinfo at section offset 359.",
          "extra": {
            "container": "elf",
            "section": ".go.buildinfo",
            "sectionSource": "named-section",
            "sectionStart": 512,
            "sectionOffset": 359,
            "record": "=>",
            "pathOffset": 874,
            "versionOffset": 887,
            "sumOffset": null
          }
        }
      ],
      "limitations": ["Local read-only offline static analysis only."],
      "tags": ["go-binary", "module", "replace"],
      "meta": {
        "target": {
          "path": "/abs/path/myservice",
          "kind": "go-binary",
          "adapter": "go-binary",
          "sizeBytes": 1728,
          "sha256": "30825509da74c01b812cf54cce2c24dc5b08c85ccfb8c411f15dd3a461adfdd1"
        },
        "tool": "go_binary_audit",
        "adapter": "go-binary",
        "timestamp": "2026-12-31T01:35:00.000Z"
      }
    },
    {
      "id": "go_binary_audit:rule:go-binary.replace.local-path",
      "findingType": "conclusion",
      "kind": "go-binary.replace.local-path",
      "title": "Go module replace targets a local filesystem path",
      "summary": "A dependency module in the recorded module list is replaced with a local filesystem path.",
      "data": {
        "role": "replace",
        "path": "../l…ep",
        "version": "",
        "sum": null,
        "replaced": false,
        "replacesPath": "github.com/example/local-dep",
        "replacesVersion": "v0.0.0",
        "localPath": true,
        "truncated": false
      },
      "evidence": [
        {
          "kind": "file",
          "source": "myservice",
          "offset": 871,
          "length": 17,
          "snippet": "=>\t../l…ep\t",
          "note": "Go module record (replace) in .go.buildinfo at section offset 359.",
          "extra": {
            "container": "elf",
            "section": ".go.buildinfo",
            "sectionSource": "named-section",
            "sectionStart": 512,
            "sectionOffset": 359,
            "record": "=>",
            "pathOffset": 874,
            "versionOffset": 887,
            "sumOffset": null
          }
        }
      ],
      "limitations": [
        "Heuristic supply-chain provenance signal: local replace directives may be intentional."
      ],
      "confidence": 0.65,
      "cwe": ["CWE-1357"],
      "tags": ["go-binary", "supply-chain", "replace"],
      "verification": {
        "status": "unverified",
        "method": "Parsed module replace records and matched localPath=true."
      },
      "references": ["go_binary_audit:obs:module-5"],
      "severity": "medium",
      "remediation": {
        "summary": "Replace local-path replace directives with versioned remote modules for release builds.",
        "steps": ["Publish the replacement module and reference it by module path and version."],
        "links": ["https://go.dev/ref/mod#go-mod-file-replace"]
      },
      "rule": {
        "id": "go-binary.replace.local-path",
        "pack": "go-binary",
        "version": "1.0.0"
      },
      "meta": {
        "target": {
          "path": "/abs/path/myservice",
          "kind": "go-binary",
          "adapter": "go-binary",
          "sizeBytes": 1728,
          "sha256": "30825509da74c01b812cf54cce2c24dc5b08c85ccfb8c411f15dd3a461adfdd1"
        },
        "tool": "go_binary_audit",
        "adapter": "go-binary",
        "timestamp": "2026-12-31T01:35:00.000Z"
      }
    }
  ],
  "limitations": [
    "Local read-only offline static analysis only: only local file bytes are read through bounded random-access ranges."
  ],
  "summary": "Audited Go binary (elf): toolchain go1.22.1; 1 conclusion(s)."
}
```

- **限制**：仅本地只读离线静态 buildinfo 解析（不执行/不反汇编/无外部工具/不联网/不做 CVE/不支持目录批量与 pre-1.18/wasm/Plan 9/XCOFF）；元数据可能因 `-buildvcs=false`、自定义工具链、strip/链接器/打包器缺失或失真；截断/跳过/未覆盖部分不代表安全；规则为启发式 `unverified`，需人工复核；详见 `docs/evidence-contract.md` §19 与 workflows §J。

## 5. 引用规则（Citation）

1. 每个 conclusion 必须写 `references: ["<observation id>", ...]`，并附 `evidence`（本地 strings 用 `source` + `offset`/`length`/`snippet` 或 `address`；本地 secret scan 用 `generic_secret_scan:<n>` + `location`/`string` evidence 的 `source` + `offset`/`length`/`snippet`/`location`；website 用 `http`/`tls` evidence 的 `source` + `snippet`/`extra`；本地前端/Electron 用 `location`/`json`/`file` evidence 的 `source` + `location`/`snippet`/`extra`；本地 server-config 用 `location` evidence 的 `source` + `location`/`snippet`/`note` 以及 observation `data` 字段）。
2. offset 用十进制字节数、length 用字节数；原样复制 Ward 返回值，不要改写或取整。Website 的 `http`/`tls` evidence 不适用 offset/length，引用 URL 或 `host:port` + snippet/extra。本地前端/Electron 的 `location` 为 1-based `{ line, column }`，`source` 用相对路径或 `app.asar:<entry>` / `<map> → <source>`；本地 server-config 的 `location` 同样为 1-based `{ line, column }`，`source` 为相对路径或单文件 basename（secret-like label 已脱敏；Compose 引用文件产生的 finding 为引用文件相对路径，`data.file` 同之）；本地 `generic_secret_scan` 的 offset/length 是绝对字节偏移/长度，文本另有 1-based `line`/`column`，二进制仅有 offset/length；secret 只引用掩码值 `maskedValue`/`keyName`（Kubernetes `Secret` `stringData` 只写 key 名称），原始 secret、`.env` 值与 TLS 证书/私钥正文绝不复制到报告。
3. 所有结论的 `references` 只填 observation finding id。规则 ID 和规则结论 ID 只用于注明出处。Rule conclusion 必须引用**同一 result** 内的 observation，规则引擎和 `validateToolRunResult` 都会校验。Agent conclusion 可跨 result 引用 observation，需核对原始结果中的 ID 和证据。
4. `generic_strings_extract` 生成的 id 形如 `generic_strings_extract:1`（按返回顺序 1-based）；`generic_secret_scan` observations 为 `generic_secret_scan:<n>`（1-based），其 rule conclusions 为 `generic_secret_scan:rule:<ruleId>[:<n>]`；website observations 为确定性 id：`website_audit:obs:http-root`、`website_audit:obs:cookie-<n>`、`website_audit:obs:probe-<i>`、`website_tls_audit:obs:handshake`、`website_tls_audit:obs:legacy-tlsv1`、`website_tls_audit:obs:legacy-tlsv1_1`；本地前端 observations：`frontend_audit:obs:secret-<n>`、`frontend_audit:obs:sourcemap-<n>`、`frontend_audit:obs:env-<n>`、`frontend_audit:obs:debug-<n>`、`frontend_audit:obs:dependencies`、`frontend_audit:obs:pattern-<n>`、`frontend_audit:obs:sri-<n>`、`frontend_audit:obs:csp-<n>`、`frontend_secret_scan:obs:secret-<n>`；Electron observations：`electron_audit:obs:web-preferences-<n>`、`electron_audit:obs:csp-<n>`、`electron_audit:obs:context-bridge-<n>`、`electron_audit:obs:navigation-<n>`、`electron_audit:obs:open-external-<n>`、`electron_audit:obs:cert-validation-<n>`、`electron_audit:obs:auto-update-<n>`、`electron_audit:obs:secret-<n>`；本地 server-config observations：`server_config_audit:obs:<format>-<n>`（`format` ∈ `nginx`/`sshd`/`systemd`/`dockerfile`/`compose`/`kubernetes`/`tls`，每个 format 独立 1-based 计数器）；go-binary observations 为 `go_binary_audit:obs:buildinfo`、`go_binary_audit:obs:setting-<n>`、`go_binary_audit:obs:module-<n>`（fat Mach-O 其他可解析 slice 另加 `slice-<index>-` 前缀）；rule conclusions 为 `<tool>:rule:<ruleId>`（`website_audit:rule:<ruleId>`、`website_tls_audit:rule:<ruleId>`、`frontend_audit:rule:<ruleId>`、`frontend_secret_scan:rule:<ruleId>`、`electron_audit:rule:<ruleId>`、`server_config_audit:rule:<ruleId>`、`generic_secret_scan:rule:<ruleId>`、`go_binary_audit:rule:<ruleId>`；同一规则多次匹配追加 `:2`、`:3`...）。
5. 本地前端/Electron 的 rule conclusions 必须引用对应 observation（如 `frontend_audit:obs:sourcemap-1`、`electron_audit:obs:web-preferences-1`），本地 server-config 的 rule conclusions 必须引用同 result 的 `server_config_audit:obs:<format>-<n>`（如 `server_config_audit:obs:nginx-1`、`server_config_audit:obs:tls-1`），并复制其**掩码后** evidence；`server_config_audit:rule:<ruleId>` 的 `kind` 等于 rule id，且必须带 `rule { id, pack: "server-config", version: "1.0.0" }`、`cwe`、`severity`、`confidence`、`verification`、`remediation`、`limitations`；本地 go-binary 的 rule conclusions 必须引用同 result 的 `go_binary_audit:obs:*` observation（如 `go_binary_audit:obs:buildinfo`、`go_binary_audit:obs:module-5`）并复制其脱敏 `file` evidence，`data` 与 observation data 深度相等，`rule { id, pack: "go-binary", version: "1.0.0" }`，全部 `verification: { status: "unverified", ... }`；agent conclusion 省略 `rule`，引用 observation id 并给出自己的 `confidence`/`verification`。

## 6. Confidence / severity guide

| 情况                                                                                 | `confidence` | `verification.status`             |
| ------------------------------------------------------------------------------------ | ------------ | --------------------------------- |
| 已独立验证/复现（如按 offset 重新读字节一致、二次定向扫描一致、rule 确定性事实检查） | `>= 0.9`     | `verified`                        |
| 强静态证据支持，但未端到端复现（含 heuristic 规则）                                  | `0.6–0.9`    | `unverified`（写清 `method`）     |
| 仅假设/推测                                                                          | `< 0.6`      | `unverified`                      |
| 被证据反驳                                                                           | —            | `refuted`（不要作为有效结论上报） |

- `severity`：`info` / `low` / `medium` / `high` / `critical`；rule conclusions 由规则 pack 固定（`website`、`frontend`、`electron`、`server-config` pack 均含 CWE、severity 与 confidence），agent conclusions 按影响选择并说明依据。
- Rule conclusion 的确定性规则使用 `verification.status: "verified"` 并给出 method；heuristic 规则使用 `unverified`。本地前端/Electron 中确定性配置/结构检查（source map 存在/含 `sourcesContent`、`.env` 存在、依赖版本范围、HTML 标签属性/CSP meta、`webPreferences` literal 选项、直接暴露 `ipcRenderer`/危险模块、literal http、证书绕过指标、更新 feed/downgrade）为 `verified`；secret 模式规则、debug 指标、unsafe patterns、contextBridge 通用透传、navigation handler 缺失、动态 `openExternal`、updater 签名标记缺失为 `unverified`（confidence 0.55–0.75）。本地 server-config 中确定性静态配置检查（协议/cipher/header/autoindex/server_tokens/CORS/上游 http、sshd 登录/认证/算法/限制、systemd root/hardening/危险命令、Dockerfile 用户/privileged/tag/ADD/curl-pipe/docker.sock、compose privileged/root/docker.sock/capability/host network/image tag/healthcheck、Kubernetes securityContext/hostPath/host namespace/RBAC/Ingress TLS、TLS 到期/未生效/签名算法/密钥强度/配对）为 `verified`；`server-config.nginx.alias-traversal-risk`、`server-config.systemd.plaintext-secret`、`server-config.dockerfile.plaintext-secret`、`server-config.compose.plaintext-secret`、`server-config.k8s.secret-plaintext`、`server-config.k8s.secret-missing-encryption-annotation` 为 `unverified`（confidence 0.7–0.75），需人工复核。`go-binary` 的 5 条规则全部为 `unverified` 启发式（confidence 0.6–0.7）。不要把 rule conclusion 表述为"可利用"或"已确认入侵"，尤其 `unverified` 项必须注明需人工复核。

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

Rule-scan 工具（如 `website_audit`）产出的 rule-backed conclusion 必须同时带 `rule`、`cwe`、`severity`、`confidence`、`verification`、`references`、`remediation`；URL target 的 `TargetRef` 无 `sizeBytes`/`sha256`。下面的示例在同一 result 中展示 observation 和引用它的规则结论。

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
      "id": "website_audit:obs:http-root",
      "findingType": "observation",
      "kind": "http.response",
      "title": "HTTP 200 response from https://example.com/",
      "data": {
        "url": "https://example.com/",
        "method": "GET",
        "status": 200,
        "isHttps": true,
        "headers": {
          "strict-transport-security": null
        }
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
            "blockedDowngrade": null,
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
    },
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
            "blockedDowngrade": null,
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
        "version": "1.1.0"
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

说明：示例中的 `snippet` 里的 `\n` 为 JSON 转义换行；`extra` 为结构化细节。Rule conclusions 的 `references` 必须指向同 result 的 observation ids（如 `website_audit:obs:http-root`、`website_audit:obs:cookie-<n>`、`website_audit:obs:probe-<i>`、`website_tls_audit:obs:handshake` 等），`evidence` 从对应 observation 复制。JSON Schema 只校验结构。`validateToolRunResult` 会核对规则结论的每个引用。Agent conclusion 必须省略 `rule`，可跨 result 引用 observation。

### (c) 本地 Web frontend rule-backed conclusion（`location` evidence，directory target）

下面的完整 `ToolRunResult` 可直接通过 `schema/ward-result.schema.json` 与 `deserializeResult` 校验（directory target 的 `TargetRef` 无 `sizeBytes`/`sha256`；`references` 指向同 result 的 observation id；secret/env 类结论同样只使用掩码值或 key 名称）：

```json
{
  "schemaVersion": 1,
  "meta": {
    "target": {
      "path": "/abs/path/my-web-app",
      "kind": "web-frontend",
      "adapter": "frontend"
    },
    "tool": "frontend_audit",
    "adapter": "frontend",
    "timestamp": "2026-12-31T01:30:00.000Z",
    "wardVersion": "0.1.0",
    "durationMs": 42
  },
  "findings": [
    {
      "id": "frontend_audit:obs:sourcemap-1",
      "findingType": "observation",
      "kind": "frontend.source-map",
      "title": "Source map referenced from dist/app.js",
      "data": {
        "file": "dist/app.js",
        "line": 1,
        "column": 143,
        "mappingUrl": "app.js.map",
        "mapFile": "dist/app.js.map",
        "mapIsPresent": true,
        "mapHasSourcesContent": false,
        "mapSourcesCount": 1,
        "mapParseError": null
      },
      "evidence": [
        {
          "kind": "location",
          "source": "dist/app.js",
          "location": {
            "line": 1,
            "column": 143
          },
          "snippet": "//# sourceMappingURL=app.js.map",
          "note": "JS/CSS bundle references a source map via sourceMappingURL."
        }
      ],
      "limitations": ["Static scan only; a public library may intentionally publish source maps."],
      "meta": {
        "target": {
          "path": "/abs/path/my-web-app",
          "kind": "web-frontend",
          "adapter": "frontend"
        },
        "tool": "frontend_audit",
        "adapter": "frontend",
        "timestamp": "2026-12-31T01:30:00.000Z"
      }
    },
    {
      "id": "frontend_audit:rule:frontend.sourcemap.exposed",
      "findingType": "conclusion",
      "kind": "frontend.sourcemap.exposed",
      "title": "Source map is published with the bundle",
      "summary": "dist/app.js references app.js.map and the map file is present in the scanned target, exposing original source structure.",
      "data": {
        "file": "dist/app.js",
        "line": 1,
        "column": 143,
        "mappingUrl": "app.js.map",
        "mapFile": "dist/app.js.map",
        "mapIsPresent": true,
        "mapHasSourcesContent": false,
        "mapSourcesCount": 1,
        "mapParseError": null
      },
      "evidence": [
        {
          "kind": "location",
          "source": "dist/app.js",
          "location": {
            "line": 1,
            "column": 143
          },
          "snippet": "//# sourceMappingURL=app.js.map",
          "note": "JS/CSS bundle references a source map via sourceMappingURL."
        }
      ],
      "limitations": ["Static scan only; a public library may intentionally publish source maps."],
      "confidence": 0.9,
      "cwe": ["CWE-540"],
      "tags": ["frontend", "source-map"],
      "verification": {
        "status": "verified",
        "method": "Checked the bundle sourceMappingURL comment and confirmed the referenced .map file exists in the scanned target."
      },
      "references": ["frontend_audit:obs:sourcemap-1"],
      "severity": "medium",
      "remediation": {
        "summary": "Do not ship source maps with embedded sourcesContent to production, or restrict access to them.",
        "steps": [
          "Disable source map emission or use a production devtool mode without sourcesContent.",
          "If maps are needed for error reporting, upload them to a private service and exclude them from deployed assets."
        ],
        "links": [
          "https://developer.mozilla.org/en-US/docs/Web/API/Source_Map",
          "https://cwe.mitre.org/data/definitions/540.html"
        ]
      },
      "rule": {
        "id": "frontend.sourcemap.exposed",
        "pack": "frontend",
        "version": "1.0.0"
      },
      "meta": {
        "target": {
          "path": "/abs/path/my-web-app",
          "kind": "web-frontend",
          "adapter": "frontend"
        },
        "tool": "frontend_audit",
        "adapter": "frontend",
        "timestamp": "2026-12-31T01:30:00.000Z"
      }
    }
  ],
  "limitations": [
    "Rule conclusions are static rule-backed claims derived from the referenced observation findings; they are not exploitability proofs."
  ],
  "summary": "1 rule conclusion derived from observation frontend_audit:obs:sourcemap-1."
}
```

### (d) Electron rule-backed conclusion（`location` evidence，`electron-app` directory target）

```json
{
  "schemaVersion": 1,
  "meta": {
    "target": {
      "path": "/abs/path/my-electron-app",
      "kind": "electron-app",
      "adapter": "electron"
    },
    "tool": "electron_audit",
    "adapter": "electron",
    "timestamp": "2026-12-31T01:30:00.000Z",
    "wardVersion": "0.1.0",
    "durationMs": 37
  },
  "findings": [
    {
      "id": "electron_audit:obs:web-preferences-1",
      "findingType": "observation",
      "kind": "electron.web-preferences",
      "title": "webPreferences block in src/main.js",
      "data": {
        "file": "src/main.js",
        "line": 4,
        "column": 5,
        "nodeIntegration": true,
        "contextIsolation": null,
        "sandbox": null,
        "webSecurity": null,
        "allowRunningInsecureContent": null,
        "enableRemoteModule": null,
        "preload": null
      },
      "evidence": [
        {
          "kind": "location",
          "source": "src/main.js",
          "location": {
            "line": 4,
            "column": 5
          },
          "snippet": "nodeIntegration: true,",
          "note": "webPreferences option in a BrowserWindow construction."
        }
      ],
      "limitations": ["Static scan only; the effective value may be overridden at runtime."],
      "meta": {
        "target": {
          "path": "/abs/path/my-electron-app",
          "kind": "electron-app",
          "adapter": "electron"
        },
        "tool": "electron_audit",
        "adapter": "electron",
        "timestamp": "2026-12-31T01:30:00.000Z"
      }
    },
    {
      "id": "electron_audit:rule:electron.web-preferences.node-integration",
      "findingType": "conclusion",
      "kind": "electron.web-preferences",
      "title": "BrowserWindow enables Node.js integration in the renderer",
      "summary": "src/main.js sets webPreferences.nodeIntegration to true, exposing Node.js APIs to renderer content.",
      "data": {
        "file": "src/main.js",
        "line": 4,
        "column": 5,
        "nodeIntegration": true,
        "contextIsolation": null,
        "sandbox": null,
        "webSecurity": null,
        "allowRunningInsecureContent": null,
        "enableRemoteModule": null,
        "preload": null
      },
      "evidence": [
        {
          "kind": "location",
          "source": "src/main.js",
          "location": {
            "line": 4,
            "column": 5
          },
          "snippet": "nodeIntegration: true,",
          "note": "webPreferences option in a BrowserWindow construction."
        }
      ],
      "limitations": ["Static scan only; the effective value may be overridden at runtime."],
      "confidence": 0.95,
      "cwe": ["CWE-749"],
      "tags": ["electron", "web-preferences"],
      "verification": {
        "status": "verified",
        "method": "Parsed literal webPreferences object options in the scanned source file."
      },
      "references": ["electron_audit:obs:web-preferences-1"],
      "severity": "high",
      "remediation": {
        "summary": "Disable nodeIntegration and keep contextIsolation and sandbox enabled.",
        "steps": [
          "Set nodeIntegration: false and contextIsolation: true in every BrowserWindow webPreferences object.",
          "Move privileged operations to the main process behind a minimal preload/contextBridge API."
        ],
        "links": [
          "https://www.electronjs.org/docs/latest/tutorial/security",
          "https://cwe.mitre.org/data/definitions/749.html"
        ]
      },
      "rule": {
        "id": "electron.web-preferences.node-integration",
        "pack": "electron",
        "version": "1.0.0"
      },
      "meta": {
        "target": {
          "path": "/abs/path/my-electron-app",
          "kind": "electron-app",
          "adapter": "electron"
        },
        "tool": "electron_audit",
        "adapter": "electron",
        "timestamp": "2026-12-31T01:30:00.000Z"
      }
    }
  ],
  "limitations": [
    "Rule conclusions are static rule-backed claims derived from the referenced observation findings; they are not exploitability proofs."
  ],
  "summary": "1 rule conclusion derived from observation electron_audit:obs:web-preferences-1."
}
```

说明：本地前端/Electron 示例只使用既有 evidence kinds；secret findings 始终是 observations，rule conclusions 引用它们并复制**掩码后** evidence；目录 target 无 `sizeBytes`/`sha256`。完整规则清单与解读见 workflows §F/§G 与下文 §8。

## 8. 内置 rule packs 与规则索引（147 条）

| Pack              | Version | Title                                  | Rules | Fact kinds                                                                                                                                                                                         | Workflow |
| ----------------- | ------- | -------------------------------------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| `website`         | `1.1.0` | Website security baseline              | 43    | `http.response`、`http.cookie`、`http.probe`、`tls.handshake`、`tls.protocol-probe`                                                                                                                | §E       |
| `frontend`        | `1.0.0` | Web frontend security baseline         | 17    | `frontend.source-map`、`frontend.env-file`、`frontend.debug-config`、`frontend.dependency`、`frontend.secret`、`frontend.pattern`、`frontend.sri`、`frontend.html-csp`                             | §F       |
| `electron`        | `1.0.0` | Electron security baseline             | 25    | `electron.web-preferences`、`electron.html-csp`、`electron.context-bridge`、`electron.navigation`、`electron.open-external`、`electron.cert-validation`、`electron.auto-update`、`electron.secret` | §G       |
| `server-config`   | `1.0.0` | Server configuration security baseline | 53    | `server-config.compose`、`server-config.dockerfile`、`server-config.kubernetes`、`server-config.nginx`、`server-config.sshd`、`server-config.systemd`、`server-config.tls`                         | §H       |
| `generic-secrets` | `1.0.0` | Generic file secret scan baseline      | 4     | `generic.secret`                                                                                                                                                                                   | §I       |
| `go-binary`       | `1.0.0` | Go binary build metadata baseline      | 5     | `go-binary.buildinfo`、`go-binary.module`                                                                                                                                                          | §J       |

`rules` 选择语义：省略或 `"default"` 评估全部 6 个内置 packs（147 条；每个本地工具只提供自身的 fact kinds，因此其他 pack 的规则评估但不会匹配）；`"none"` 只返回 observations（`rulePacks: []`、`rulesEvaluated: 0`、`rulesMatched: 0`）；pack id（`"website"`/`"frontend"`/`"electron"`/`"server-config"`/`"generic-secrets"`/`"go-binary"`）、rule id 或数组选择特定规则；未知选择 → `INVALID_ARGUMENT`，`hint` 列出可用 pack 名称与规则数量并指向 `details.availablePacks`/`details.availableRules`（完整 id 列表在 `details` 中，不重复塞进 `hint`）。`rule` findings 始终带 `rule { id, pack, version }`、`cwe`、`severity`、`confidence`、`verification`、`references`、`remediation`。

### `website` pack v1.1.0（43 条）

| Rule id                                      | Severity | CWE             | Confidence | Verification | Kind                             |
| -------------------------------------------- | -------- | --------------- | ---------- | ------------ | -------------------------------- |
| `web.headers.missing-hsts`                   | medium   | CWE-319         | 0.95       | verified     | `web.header.missing`             |
| `web.headers.hsts-weak`                      | medium   | CWE-319         | 0.9        | verified     | `web.header.weak`                |
| `web.headers.missing-csp`                    | medium   | CWE-693         | 0.95       | verified     | `web.header.missing`             |
| `web.headers.csp-unsafe-sources`             | medium   | CWE-693         | 0.85       | verified     | `web.header.weak`                |
| `web.headers.csp-missing-baseline`           | low      | CWE-693         | 0.8        | verified     | `web.header.weak`                |
| `web.headers.csp-report-only`                | low      | CWE-693         | 0.7        | verified     | `web.header.weak`                |
| `web.headers.missing-nosniff`                | low      | CWE-693         | 0.95       | verified     | `web.header.missing`             |
| `web.headers.missing-frame-protection`       | medium   | CWE-1021        | 0.95       | verified     | `web.header.missing`             |
| `web.headers.missing-referrer-policy`        | low      | CWE-200         | 0.95       | verified     | `web.header.missing`             |
| `web.headers.referrer-policy-weak`           | low      | CWE-200         | 0.85       | verified     | `web.header.weak`                |
| `web.headers.missing-permissions-policy`     | low      | CWE-693         | 0.5        | verified     | `web.header.missing`             |
| `web.headers.permissions-policy-wildcard`    | low      | CWE-693         | 0.7        | verified     | `web.header.weak`                |
| `web.headers.cross-origin-policy-weak`       | low      | CWE-346         | 0.7        | verified     | `web.header.weak`                |
| `web.headers.csp-unsafe-directives`          | medium   | CWE-693         | 0.9        | verified     | `web.header.weak`                |
| `web.headers.version-disclosure`             | low      | CWE-200         | 0.9        | verified     | `web.info-disclosure`            |
| `web.cors.wildcard-origin`                   | medium   | CWE-942         | 0.95       | verified     | `web.cors.misconfig`             |
| `web.cors.allow-origin-null`                 | medium   | CWE-942         | 0.8        | verified     | `web.cors.misconfig`             |
| `web.cors.wildcard-with-credentials`         | medium   | CWE-942         | 0.6        | verified     | `web.cors.misconfig`             |
| `web.cors.reflected-origin-with-credentials` | high     | CWE-942/CWE-346 | 0.9        | verified     | `web.cors.misconfig`             |
| `web.transport.https-redirect-missing`       | medium   | CWE-319         | 0.9        | verified     | `web.transport`                  |
| `web.transport.https-downgrade`              | high     | CWE-319         | 0.95       | verified     | `web.transport`                  |
| `web.exposure.directory-listing`             | medium   | CWE-548         | 0.9        | verified     | `web.exposure.directory-listing` |
| `web.cookie.missing-secure`                  | medium   | CWE-614         | 0.95       | verified     | `web.cookie.attribute`           |
| `web.cookie.missing-httponly`                | medium   | CWE-1004        | 0.95       | verified     | `web.cookie.attribute`           |
| `web.cookie.samesite-missing`                | low      | CWE-1275        | 0.9        | verified     | `web.cookie.attribute`           |
| `web.cookie.host-prefix-invalid`             | medium   | CWE-614         | 0.95       | verified     | `web.cookie.attribute`           |
| `web.cookie.secure-prefix-invalid`           | medium   | CWE-614         | 0.95       | verified     | `web.cookie.attribute`           |
| `web.cookie.samesite-none-without-secure`    | medium   | CWE-1275        | 0.95       | verified     | `web.cookie.attribute`           |
| `web.exposure.git-head`                      | high     | CWE-538         | 0.95       | verified     | `web.exposure.sensitive-file`    |
| `web.exposure.env-file`                      | high     | CWE-538         | 0.95       | verified     | `web.exposure.sensitive-file`    |
| `web.exposure.backup-file`                   | medium   | CWE-530         | 0.9        | verified     | `web.exposure.sensitive-file`    |
| `web.exposure.server-status`                 | medium   | CWE-489         | 0.9        | verified     | `web.exposure.debug-interface`   |
| `tls.certificate.untrusted`                  | high     | CWE-295         | 0.95       | verified     | `tls.certificate`                |
| `tls.certificate.self-signed`                | medium   | CWE-295         | 0.85       | verified     | `tls.certificate`                |
| `tls.certificate.expired`                    | high     | CWE-295         | 0.95       | verified     | `tls.certificate`                |
| `tls.certificate.expiring-soon`              | medium   | CWE-295         | 0.9        | verified     | `tls.certificate`                |
| `tls.certificate.not-yet-valid`              | medium   | CWE-295         | 0.95       | verified     | `tls.certificate`                |
| `tls.certificate.weak-signature-algorithm`   | high     | CWE-327/CWE-295 | 0.9        | verified     | `tls.certificate`                |
| `tls.certificate.weak-public-key`            | high     | CWE-326/CWE-327 | 0.9        | verified     | `tls.certificate`                |
| `tls.certificate.hostname-mismatch`          | high     | CWE-297         | 0.95       | verified     | `tls.certificate`                |
| `tls.cipher.weak`                            | high     | CWE-327         | 0.9        | verified     | `tls.cipher`                     |
| `tls.protocol.weak-negotiated`               | high     | CWE-327         | 0.95       | verified     | `tls.protocol`                   |
| `tls.protocol.legacy-supported`              | high     | CWE-327         | 0.9        | verified     | `tls.protocol`                   |

### `frontend` pack v1.0.0（17 条）

| Rule id                                 | Severity | CWE      | Confidence | Verification | Kind                                    |
| --------------------------------------- | -------- | -------- | ---------- | ------------ | --------------------------------------- |
| `frontend.secret.private-key`           | high     | CWE-321  | 0.75       | unverified   | `frontend.secret.private-key`           |
| `frontend.secret.cloud-key`             | high     | CWE-798  | 0.7        | unverified   | `frontend.secret.cloud-key`             |
| `frontend.secret.token`                 | high     | CWE-798  | 0.7        | unverified   | `frontend.secret.token`                 |
| `frontend.secret.generic-assignment`    | medium   | CWE-798  | 0.55       | unverified   | `frontend.secret.generic-assignment`    |
| `frontend.sourcemap.exposed`            | medium   | CWE-540  | 0.9        | verified     | `frontend.sourcemap.exposed`            |
| `frontend.sourcemap.sources-content`    | high     | CWE-540  | 0.95       | verified     | `frontend.sourcemap.sources-content`    |
| `frontend.env.committed`                | medium   | CWE-538  | 0.85       | verified     | `frontend.env-file`                     |
| `frontend.debug.config`                 | low      | CWE-489  | 0.65       | unverified   | `frontend.debug-config`                 |
| `frontend.dependency.unpinned`          | low      | CWE-1395 | 0.9        | verified     | `frontend.dependency`                   |
| `frontend.pattern.postmessage-wildcard` | medium   | CWE-346  | 0.7        | unverified   | `frontend.pattern.postmessage-wildcard` |
| `frontend.pattern.eval`                 | medium   | CWE-95   | 0.6        | unverified   | `frontend.pattern.eval`                 |
| `frontend.pattern.innerhtml`            | medium   | CWE-79   | 0.55       | unverified   | `frontend.pattern.innerhtml`            |
| `frontend.pattern.target-blank`         | low      | CWE-1022 | 0.85       | verified     | `frontend.pattern.target-blank`         |
| `frontend.pattern.token-storage`        | low      | CWE-922  | 0.55       | unverified   | `frontend.pattern.token-storage`        |
| `frontend.sri.missing`                  | medium   | CWE-353  | 0.85       | verified     | `frontend.sri`                          |
| `frontend.csp.missing-meta`             | low      | CWE-693  | 0.8        | verified     | `frontend.csp-meta`                     |
| `frontend.csp.weak-meta`                | medium   | CWE-693  | 0.8        | verified     | `frontend.csp-meta`                     |

### `electron` pack v1.0.0（25 条）

| Rule id                                                   | Severity | CWE     | Confidence | Verification | Kind                                 |
| --------------------------------------------------------- | -------- | ------- | ---------- | ------------ | ------------------------------------ |
| `electron.web-preferences.node-integration`               | high     | CWE-749 | 0.95       | verified     | `electron.web-preferences`           |
| `electron.web-preferences.context-isolation-disabled`     | high     | CWE-693 | 0.95       | verified     | `electron.web-preferences`           |
| `electron.web-preferences.sandbox-disabled`               | medium   | CWE-693 | 0.9        | verified     | `electron.web-preferences`           |
| `electron.web-preferences.web-security-disabled`          | high     | CWE-942 | 0.95       | verified     | `electron.web-preferences`           |
| `electron.web-preferences.allow-running-insecure-content` | medium   | CWE-319 | 0.9        | verified     | `electron.web-preferences`           |
| `electron.web-preferences.remote-module`                  | medium   | CWE-749 | 0.9        | verified     | `electron.web-preferences`           |
| `electron.csp.missing-meta`                               | medium   | CWE-693 | 0.8        | verified     | `electron.csp-meta`                  |
| `electron.csp.weak-meta`                                  | medium   | CWE-693 | 0.8        | verified     | `electron.csp-meta`                  |
| `electron.context-bridge.exposes-ipc-renderer`            | high     | CWE-749 | 0.85       | verified     | `electron.context-bridge`            |
| `electron.context-bridge.generic-ipc-passthrough`         | medium   | CWE-749 | 0.75       | unverified   | `electron.context-bridge`            |
| `electron.context-bridge.dangerous-modules`               | high     | CWE-749 | 0.8        | verified     | `electron.context-bridge`            |
| `electron.navigation.missing-will-navigate`               | medium   | CWE-693 | 0.65       | unverified   | `electron.navigation`                |
| `electron.navigation.missing-window-open-handler`         | medium   | CWE-693 | 0.65       | unverified   | `electron.navigation`                |
| `electron.navigation.missing-permission-handler`          | medium   | CWE-862 | 0.6        | unverified   | `electron.navigation`                |
| `electron.navigation.insecure-http-load`                  | medium   | CWE-319 | 0.85       | verified     | `electron.navigation`                |
| `electron.open-external.dynamic-url`                      | medium   | CWE-20  | 0.7        | unverified   | `electron.open-external`             |
| `electron.open-external.insecure-http`                    | low      | CWE-319 | 0.8        | verified     | `electron.open-external`             |
| `electron.cert.validation-disabled`                       | high     | CWE-295 | 0.9        | verified     | `electron.cert-validation`           |
| `electron.auto-update.insecure-http-feed`                 | high     | CWE-345 | 0.9        | verified     | `electron.auto-update`               |
| `electron.auto-update.downgrade-allowed`                  | medium   | CWE-345 | 0.85       | verified     | `electron.auto-update`               |
| `electron.auto-update.missing-signature-verification`     | medium   | CWE-345 | 0.65       | unverified   | `electron.auto-update`               |
| `electron.secret.private-key`                             | high     | CWE-321 | 0.75       | unverified   | `electron.secret.private-key`        |
| `electron.secret.cloud-key`                               | high     | CWE-798 | 0.7        | unverified   | `electron.secret.cloud-key`          |
| `electron.secret.token`                                   | high     | CWE-798 | 0.7        | unverified   | `electron.secret.token`              |
| `electron.secret.generic-assignment`                      | medium   | CWE-798 | 0.55       | unverified   | `electron.secret.generic-assignment` |

### `server-config` pack v1.0.0（53 条）

| Rule id                                                  | Severity | CWE      | Confidence | Verification | Kind                                                     |
| -------------------------------------------------------- | -------- | -------- | ---------- | ------------ | -------------------------------------------------------- |
| `server-config.nginx.weak-ssl-protocols`                 | high     | CWE-327  | 0.95       | verified     | `server-config.nginx.weak-ssl-protocols`                 |
| `server-config.nginx.ssl-protocols-missing`              | medium   | CWE-326  | 0.85       | verified     | `server-config.nginx.ssl-protocols-missing`              |
| `server-config.nginx.weak-ssl-ciphers`                   | high     | CWE-327  | 0.9        | verified     | `server-config.nginx.weak-ssl-ciphers`                   |
| `server-config.nginx.missing-security-headers`           | medium   | CWE-693  | 0.85       | verified     | `server-config.nginx.missing-security-headers`           |
| `server-config.nginx.autoindex-enabled`                  | medium   | CWE-548  | 0.95       | verified     | `server-config.nginx.autoindex-enabled`                  |
| `server-config.nginx.server-tokens-enabled`              | low      | CWE-200  | 0.9        | verified     | `server-config.nginx.server-tokens-enabled`              |
| `server-config.nginx.cors-wildcard`                      | medium   | CWE-942  | 0.9        | verified     | `server-config.nginx.cors-wildcard`                      |
| `server-config.nginx.proxy-pass-http`                    | medium   | CWE-319  | 0.85       | verified     | `server-config.nginx.proxy-pass-http`                    |
| `server-config.nginx.alias-traversal-risk`               | high     | CWE-22   | 0.7        | unverified   | `server-config.nginx.alias-traversal-risk`               |
| `server-config.sshd.permit-root-login`                   | high     | CWE-250  | 0.9        | verified     | `server-config.sshd.permit-root-login`                   |
| `server-config.sshd.permit-empty-passwords`              | high     | CWE-258  | 0.95       | verified     | `server-config.sshd.permit-empty-passwords`              |
| `server-config.sshd.password-authentication`             | medium   | CWE-308  | 0.75       | verified     | `server-config.sshd.password-authentication`             |
| `server-config.sshd.weak-kex`                            | medium   | CWE-327  | 0.9        | verified     | `server-config.sshd.weak-kex`                            |
| `server-config.sshd.weak-ciphers`                        | medium   | CWE-327  | 0.9        | verified     | `server-config.sshd.weak-ciphers`                        |
| `server-config.sshd.weak-macs`                           | medium   | CWE-327  | 0.9        | verified     | `server-config.sshd.weak-macs`                           |
| `server-config.sshd.max-auth-tries-high`                 | medium   | CWE-307  | 0.85       | verified     | `server-config.sshd.max-auth-tries-high`                 |
| `server-config.sshd.x11-forwarding`                      | low      | CWE-269  | 0.8        | verified     | `server-config.sshd.x11-forwarding`                      |
| `server-config.sshd.allow-tcp-forwarding`                | medium   | CWE-923  | 0.75       | verified     | `server-config.sshd.allow-tcp-forwarding`                |
| `server-config.sshd.permit-user-environment`             | low      | CWE-15   | 0.8        | verified     | `server-config.sshd.permit-user-environment`             |
| `server-config.systemd.runs-as-root`                     | medium   | CWE-250  | 0.85       | verified     | `server-config.systemd.runs-as-root`                     |
| `server-config.systemd.missing-hardening`                | medium   | CWE-693  | 0.85       | verified     | `server-config.systemd.missing-hardening`                |
| `server-config.systemd.plaintext-secret`                 | high     | CWE-798  | 0.7        | unverified   | `server-config.systemd.plaintext-secret`                 |
| `server-config.systemd.dangerous-command`                | high     | CWE-732  | 0.85       | verified     | `server-config.systemd.dangerous-command`                |
| `server-config.dockerfile.non-root-user`                 | medium   | CWE-250  | 0.85       | verified     | `server-config.dockerfile.non-root-user`                 |
| `server-config.dockerfile.privileged`                    | high     | CWE-250  | 0.9        | verified     | `server-config.dockerfile.privileged`                    |
| `server-config.dockerfile.latest-tag`                    | low      | CWE-1395 | 0.85       | verified     | `server-config.dockerfile.latest-tag`                    |
| `server-config.dockerfile.add-remote-url`                | medium   | CWE-494  | 0.85       | verified     | `server-config.dockerfile.add-remote-url`                |
| `server-config.dockerfile.curl-pipe-shell`               | high     | CWE-494  | 0.85       | verified     | `server-config.dockerfile.curl-pipe-shell`               |
| `server-config.dockerfile.plaintext-secret`              | high     | CWE-798  | 0.7        | unverified   | `server-config.dockerfile.plaintext-secret`              |
| `server-config.dockerfile.docker-sock`                   | high     | CWE-250  | 0.9        | verified     | `server-config.dockerfile.docker-sock`                   |
| `server-config.compose.privileged`                       | high     | CWE-250  | 0.95       | verified     | `server-config.compose.privileged`                       |
| `server-config.compose.root-user`                        | medium   | CWE-250  | 0.9        | verified     | `server-config.compose.root-user`                        |
| `server-config.compose.docker-sock`                      | high     | CWE-250  | 0.95       | verified     | `server-config.compose.docker-sock`                      |
| `server-config.compose.dangerous-capability`             | high     | CWE-250  | 0.9        | verified     | `server-config.compose.dangerous-capability`             |
| `server-config.compose.host-network`                     | medium   | CWE-668  | 0.9        | verified     | `server-config.compose.host-network`                     |
| `server-config.compose.plaintext-secret`                 | high     | CWE-798  | 0.7        | unverified   | `server-config.compose.plaintext-secret`                 |
| `server-config.compose.latest-image`                     | low      | CWE-1395 | 0.9        | verified     | `server-config.compose.latest-image`                     |
| `server-config.compose.missing-healthcheck`              | low      | CWE-693  | 0.75       | verified     | `server-config.compose.missing-healthcheck`              |
| `server-config.k8s.privileged`                           | critical | CWE-250  | 0.95       | verified     | `server-config.k8s.privileged`                           |
| `server-config.k8s.allow-privilege-escalation`           | high     | CWE-250  | 0.9        | verified     | `server-config.k8s.allow-privilege-escalation`           |
| `server-config.k8s.run-as-root`                          | high     | CWE-250  | 0.9        | verified     | `server-config.k8s.run-as-root`                          |
| `server-config.k8s.missing-run-as-non-root`              | medium   | CWE-250  | 0.85       | verified     | `server-config.k8s.missing-run-as-non-root`              |
| `server-config.k8s.hostpath-mount`                       | high     | CWE-668  | 0.9        | verified     | `server-config.k8s.hostpath-mount`                       |
| `server-config.k8s.host-namespace`                       | high     | CWE-668  | 0.9        | verified     | `server-config.k8s.host-namespace`                       |
| `server-config.k8s.rbac-wildcard`                        | high     | CWE-269  | 0.95       | verified     | `server-config.k8s.rbac-wildcard`                        |
| `server-config.k8s.ingress-missing-tls`                  | medium   | CWE-319  | 0.85       | verified     | `server-config.k8s.ingress-missing-tls`                  |
| `server-config.k8s.secret-plaintext`                     | high     | CWE-798  | 0.75       | unverified   | `server-config.k8s.secret-plaintext`                     |
| `server-config.k8s.secret-missing-encryption-annotation` | medium   | CWE-311  | 0.75       | unverified   | `server-config.k8s.secret-missing-encryption-annotation` |
| `server-config.tls.certificate-expired`                  | medium   | CWE-295  | 0.95       | verified     | `server-config.tls.certificate-expired`                  |
| `server-config.tls.certificate-not-yet-valid`            | medium   | CWE-295  | 0.95       | verified     | `server-config.tls.certificate-not-yet-valid`            |
| `server-config.tls.weak-signature-algorithm`             | high     | CWE-327  | 0.95       | verified     | `server-config.tls.weak-signature-algorithm`             |
| `server-config.tls.weak-public-key`                      | high     | CWE-326  | 0.95       | verified     | `server-config.tls.weak-public-key`                      |
| `server-config.tls.certificate-key-mismatch`             | high     | CWE-295  | 0.95       | verified     | `server-config.tls.certificate-key-mismatch`             |

### `generic-secrets` pack v1.0.0（4 条）

| Rule id                              | Severity | CWE     | Confidence | Verification | Kind                                 |
| ------------------------------------ | -------- | ------- | ---------- | ------------ | ------------------------------------ |
| `generic-secrets.private-key`        | high     | CWE-321 | 0.75       | unverified   | `generic-secrets.private-key`        |
| `generic-secrets.cloud-key`          | high     | CWE-798 | 0.7        | unverified   | `generic-secrets.cloud-key`          |
| `generic-secrets.token`              | high     | CWE-798 | 0.7        | unverified   | `generic-secrets.token`              |
| `generic-secrets.generic-assignment` | medium   | CWE-798 | 0.5        | unverified   | `generic-secrets.generic-assignment` |

### `go-binary` pack v1.0.0（5 条）

| Rule id                            | Severity | CWE      | Confidence | Verification | Kind                               |
| ---------------------------------- | -------- | -------- | ---------- | ------------ | ---------------------------------- |
| `go-binary.toolchain.old`          | low      | CWE-1395 | 0.6        | unverified   | `go-binary.toolchain.old`          |
| `go-binary.build.missing-trimpath` | low      | CWE-200  | 0.6        | unverified   | `go-binary.build.missing-trimpath` |
| `go-binary.vcs.modified`           | low      | CWE-1357 | 0.7        | unverified   | `go-binary.vcs.modified`           |
| `go-binary.vcs.missing`            | low      | CWE-1357 | 0.6        | unverified   | `go-binary.vcs.missing`            |
| `go-binary.replace.local-path`     | medium   | CWE-1357 | 0.65       | unverified   | `go-binary.replace.local-path`     |

`website` pack 的 43 条规则、匹配条件与解读见 workflows §E；`frontend` 见 §F；`electron` 见 §G；`server-config` 见 §H（规则排序 = format 顺序 nginx → sshd → systemd → dockerfile → compose → kubernetes → tls，再按表内顺序）；`generic-secrets` 见 §I；`go-binary` 见 §J（规则排序固定为 toolchain.old、build.missing-trimpath、vcs.modified、vcs.missing、replace.local-path）。各规则均带非空 `remediation`（summary + steps + https links）与 `limitations`；`verification.method` 为可复现检查描述。

## 9. 如何校验

- **JSON Schema 2020-12（Ajv）**：`import Ajv2020 from 'ajv/dist/2020.js'`，编译 `schema/ward-result.schema.json`，校验解析后的对象。
- **Built library**（推荐，额外检查 finding id 唯一性、`meta.target.adapter === meta.adapter`、finding `meta` 与 result `meta` 一致（target/tool/adapter/timestamp）、timestamp 可解析性以及 rule conclusion 的必填字段）：
  - `import { deserializeResult, validateToolRunResult, serializeResult } from './dist/index.js'`
  - `deserializeResult(text)`：解析并校验 canonical JSON 文本（CLI `--json` stdout / MCP `content[0].text`）；失败抛 `WardError`（`RESULT_INVALID`，`details.issues`）。
  - `validateToolRunResult(obj)`：校验已解析对象。
  - `serializeResult(result)`：校验后输出 canonical 单行 JSON（key 排序、无空白、数组顺序保留）。
- **注意**：JSON Schema 只校验结构；validator 额外强制这些语义规则：finding id 在 result 内唯一、`meta.target.adapter === meta.adapter`、每个 finding 的 `meta`（target/tool/adapter/timestamp）与 result `meta` 完全一致、timestamp 可被 `Date.parse` 解析，以及带 `rule` 的 finding 必须同时是 conclusion 且具备 `cwe`/`severity`/`remediation`/`verification`，每个 `references` 条目都必须指向同一 result 的 observation。
- **错误输出**不是 `ToolRunResult`，而是 `ErrorPayload`：`{"error":{"code","message","hint?","details?"}}`；错误码与退出码：`INVALID_ARGUMENT` 2、`TARGET_*` 3、`TOOL_NOT_FOUND` 4、`MISSING_EXTERNAL_TOOL` 5、`TOOL_EXECUTION_FAILED`/`RESULT_INVALID`/`INTERNAL_ERROR` 1。
