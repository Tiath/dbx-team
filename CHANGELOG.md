# Changelog / 版本更新日志

All notable changes to **DBX Team Edition** (`Tiath/dbx-team`) are documented in this file.
Versioning follows `v<upstream-baseline>-team.<revision>`, tracking the upstream [t8y2/dbx](https://github.com/t8y2/dbx) driver baseline alongside Team Edition multi-tenant releases.

## [v0.6.86-team.2] - 2026-12-31

- **Schema 级与表级纯白名单 RBAC 授权（Schema & Table-Level Whitelist RBAC, #18）**：在原有连接级与数据库级 RBAC 基础上扩展三层 `Database → Schema → Table` 纯白名单并集权限模型（双模兼容 SQLite 单机与 L2 PostgreSQL HA 集群，存量整库授权无缝升级），支持精确匹配与 `*` / `?` 通配符（如 `tmp_*`）、按表/Schema 独立配置 5 类操作许可（`query` / `dml` / `ddl` / `export` / `admin`）、`L1–L4` 敏感字段明文许可与限时到期时间（JIT TTL）。
- **方言感知 SQL AST 读写目标拆分与 PostgreSQL `search_path` 隔离（Dialect-Aware SQL AST Guard & PostgreSQL `search_path` Pinning, #18）**：基于 SQL AST 精细拆分混合语句中的读源表（`query`）与写目标表（`dml` / `ddl` / `export`），覆盖 `INSERT ... SELECT`、`UPDATE ... FROM / JOIN`、`DELETE ... USING`、`MERGE`、`CREATE TABLE AS SELECT / LIKE / PARTITION OF / INHERITS`、`CREATE [MATERIALIZED] VIEW`、`COPY`、数据修改 CTE 与 `COMMENT ON COLUMN`；针对 PostgreSQL 多 Schema 架构在受限成员会话中强制锁定单一目标 Schema 的 `search_path`，并阻断 `SET / RESET search_path`、`set_config('search_path', ...)`、动态/过程块（`DO` / `CALL` / `PREPARE` / `EXECUTE`）及系统目录（`pg_catalog` / `pg_*` / `information_schema`）枚举绕过。
- **元数据树、数据导入导出/迁移比对、MCP 与权限矩阵工作台联动（Metadata, Export/Import/Transfer, MCP & Matrix UI, #18）**：侧边栏 Schema/表/视图/集合枚举、Web Schema 缓存与 SQL 自动补全按有效白名单自动过滤；单表导出、查询结果流式导出、集合导入导出、单表导入、跨库数据传输、数据比对与 `/mcp` 工具网关统一接入表级权限校验；团队管理工作台新增目标库 Schema/表在线枚举接口与可展开的矩阵子规则配置面板。

## [v0.6.86-team.1] - 2026-12-30

- **MCP 有界查询游标租户级隔离与 SQL Server 绑定事务脱敏审计（MCP Cursor Tenant Isolation & SQL Server Transaction Audit/Masking）**：将上游新增的 MCP 查询快照有界游标分页及令牌代次失效机制与 Team 每用户 `dbx_mcp_*` 令牌深度整合，按 `user_id + token_session` 严格隔离内存查询游标（防止跨用户消费或枚举，并在个人令牌轮换/吊销后立即失效）；为新增的 MCP SQL Server 绑定事务会话接入统一执行审计网关、动态数据脱敏（强制遵循 AI/MCP L1 脱敏策略）与数据库报错信息脱敏。
- **PL/SQL 例程执行统一审计、敏感库明文分级门控与新增路由管控（PL/SQL Routine Audit, Clearance Gate & Route Security）**：为新增的 `/api/pl-routine/*` 存储过程/函数例程调用链路接入 Team 会话身份继承、库级权限校验、Fail-Closed 统一执行审计以及敏感库明文许可分级门控（`RequiresFullClearanceWhenSensitive`）；为 AI 联网搜索配置接口实施管理员写锁定与非管理员 API Key 自动脱敏回显。
- **L2 多副本集群异步查询结果导出状态轮询与原生只读门控整合（Cross-Pod Query Export Status & Native Read-Only Unlock Guard）**：打通解耦后的 `/api/export/query-result/status/{exportId}` 在 L2 Kubernetes 多副本集群（PostgreSQL + S3/MinIO）下的跨 Pod 归属校验与完成态发现；将 DuckDB 原生只读连接禁用保护与 Team 管理员专属临时写解锁门控合并，并在动态数据脱敏生效时同步清理新增的 `raw_blob_cells` 原始二进制元数据以防侧信道泄露。
- **上游驱动与工作台基线升级至 `v0.6.86`（Upstream `v0.6.86` Baseline Sync, 243 Commits）**：通过无历史三方合并平滑同步上游 `t8y2/dbx` 243 项改进，涵盖 AI 联网搜索工具、MySQL 开表与元数据连接复用及手动事务取消对账、Oracle/达梦表分区展示与统计信息兜底、SQLite BLOB 行标识保留、PostgreSQL 标识符引号偏好与生成列导出修复、IoTDB 按库与设备导出、Kyuubi/Trino catalog 与 schema 分离、StarRocks 外部目录补全、Redis 只读表格键值预览、SQL 命名区域执行及数据导入写入 SQL 预览等。

## [v0.6.85-team.2] - 2026-12-29

- **库级查询授权（#15）** 修复 JDBC 和 MySQL 会话将 `session` 误当作数据库名的问题。查询按所选库校验，手动事务按绑定库校验。仅获指定库权限的成员无需扩大授权范围。
- **临时解锁写入（#16）** Team 普通成员的解锁按钮现已禁用，写入时会提示仅管理员可解锁。管理员解锁失败时可看到错误信息并重试。
- **MCP 只读权限（#14）** 旧版 stdio 客户端可使用个人 MCP 令牌访问 Team 服务，数据传输也会遵守成员的 MCP 只读限制。

## [v0.6.85-team.1] - 2026-12-26

- **SQL 脚本库撤销删除/移动与双空间隔离融合（SQL Library Undo & Dual-Space Scope Guard）**：同步支持 SQL 脚本文件删除与跨目录移动的一键撤销恢复，并在服务端全链路绑定「我的 SQL（个人私有）」与「团队共享（仅管理员可写且自动写入 `IAM:SAVE_TEAM_SQL` / `IAM:DELETE_TEAM_SQL` 管理审计）」双空间所有权校验，防止越权恢复或跨空间序号串扰。
- **导出防截断代次校验与 L2 集群 S3 跨节点下载整合（Generation-Verified Complete Exports & Cross-Pod S3 Streaming）**：将表数据导出、查询结果导出与整库导出的一次性下载槽位升级为严格 `generation` 代次隔离并拒绝不完整/游标清理失败的残缺产物，同时无缝打通服务端动态数据脱敏流式写入（`QueryResultExportWriter`）与 L2 Kubernetes 多副本 S3/MinIO 跨 Pod 产物同步及跨节点取消广播。
- **L2 多副本并发冷启动与巨型导出任务稳定性加固（Cluster Cold-Start Serialization & Heap-Boxed Export Futures）**：通过 PostgreSQL 事务级 Advisory Lock 串行化多 Pod 同时冷启动时的集群元数据建表迁移，并在后台异步安全释放桥接运行时；将三类 Web 导出任务的深层异步状态机统一装箱至堆内存（`Box::pin`），彻底消除极端嵌套帧在工作线程栈上的体积膨胀风险。
- **上游驱动与工作台基线升级至 `v0.6.85`（Upstream `v0.6.85` Baseline Sync, 59 Commits）**：通过无历史三方合并平滑同步上游 `t8y2/dbx` 59 项驱动与工作台改进，涵盖 SQL Server 侧边栏数据库状态展示（按 Team 成员已获授权库范围自动过滤）、桌面端启动自动开启已勾选 SSH 转发、ClickHouse 服务端结果集过滤与 HTTP 写入失败检测、Amazon Redshift JDBC 方言识别、Vastbase 对象统计信息加载及 Windows 无 PowerShell MCP 安装更新等。

## [v0.6.84-team.6] - 2026-12-25

- **动态数据脱敏与 L1–L4 明文许可分级（Dynamic Data Masking & L1–L4 Plaintext Clearance）**：新增服务端透明动态脱敏引擎（全链路覆盖 Web 查询、表数据浏览、数据导出、表数据对比、AI 工具调用与 `/mcp` 网关），内置手机号、身份证/证件、电子邮箱、银行卡号、真实姓名、密钥/口令 6 类快捷规则模板，支持部分掩码、全遮蔽、SHA-256 哈希等算法及按指定成员范围精细化控制；用户与用户组权限矩阵新增库级 `L1 仅脱敏 | L2 内部明文 | L3 敏感明文 | L4 机密明文` 四级许可（可搭配临时有效期实现破冰排障到期秒级回落 `L1`），并提供「AI / MCP 查询强制按 L1 脱敏」与「管理员职责分离（SoD）」安全开关；固定权限矩阵列宽与行高消除切换开关时的布局抖动。
- **审计日志自动刷新与详情面板交互升级（Audit Stream Auto-Refresh & Resizable Detail Pane, #12）**：统一执行审计台支持 `5 秒` 自动轮询刷新，新增可一键折叠、支持拖拽调节高度的审计语句详情面板。
- **更新中心更新日志 Markdown 代码块渲染修复（Update Center Changelog Markdown Code Block Fix, #13）**：修复 Team 模式下更新日志解析将多行围栏代码块拆分为列表项及误删 `-n`、`--set` 等命令参数前缀的问题，统一块级代码与行内代码样式并支持原生选区复制。
- **构建分发瘦身与上游驱动基线同步（Content-Addressed Release Binaries, On-the-Fly Gzip & Upstream Sync）**：前端静态资源改为单份下发并由 `dbx-web` 按需实时 Gzip 压缩，发布流水线支持按后端指纹复用 ThinLTO 精简二进制，并平滑同步上游 `t8y2/dbx` 23 项驱动与工作台改进。

## [v0.6.84-team.5.2] - 2026-12-24

- **文档引擎与搜索引擎路由网关鉴权修复（Elasticsearch / Document Store Route Gate Fix, #10）**：修复 Team 模式下 `route_gate.rs` 将 `/api/document-store/*` 路由前缀误写为 `"document/"` 触发 Default-Deny、导致包括管理员 `admin` 在内打开 Elasticsearch、Easysearch、MongoDB、DynamoDB、Meilisearch、Solr、CouchDB 及向量数据库时误报 `TEAM_PERMISSION_DENIED`（403）的问题；同步修正会话临时凭据接口路由匹配与 Team 模式 `session_id` 凭据归属键，并新增编译期全量挂载路由分类回归校验防止后续漏配。

## [v0.6.84-team.5.1] - 2026-12-24

- **存量数据库无损升级迁移修复（Legacy SQLite & PostgreSQL Schema Upgrade Fix）**：修复旧版存量 `dbx.db` 升级时 `SCHEMA_STATEMENTS` 早于列迁移执行 `idx_task_runs_actor_created` 与 `idx_ai_conversations_owner_updated` 索引创建导致的启动报错，将新增索引统一延迟至补列完成后创建；为 PostgreSQL HA 集群模式 `team_users` / `team_groups` 补充 `mcp_mode` 幂等补列，并新增旧版存量库升级回归测试保障平滑升级。
- **权限矩阵交互与时间选择器体验优化（Permission Matrix & Custom Grant Deadline UX Polish）**：新增统一自研 `TeamGrantDeadlinePicker` 替代浏览器原生日期时间选择器并优化「我的权限与密码」有效授权列表排版；将用户与用户组权限矩阵的数据库自动枚举缓存、错误提示与加载状态改为按 `connectionId` 独立隔离并补充异步请求序号防竞态保护，从无效连接切回有效连接时自动隐藏枚举失败提示；修复 Team 模式下更新日志外链指向 `Tiath/dbx-team`。
- **正式版 `:latest` 与 CI `:edge` 镜像通道隔离（Release `:latest` vs. CI `:edge` Tag Isolation）**：`team-build.yml` 持续集成镜像统一发布至 `:edge` 与 `:sha-<commit>` 标签，确保 `ghcr.io/tiath/dbx-team:latest` 始终指向由 `team-release.yml` 构建的多架构（`linux/amd64` + `linux/arm64`）`--release` ThinLTO 精简正式版镜像。

## [v0.6.84-team.5] - 2026-12-24

- **临时时效授权（Temporary / Expiring JIT Grants）**：用户与用户组权限矩阵新增 `长期有效 | 1 小时 | 4 小时 | 24 小时 | 7 天 | 自定义截止时间` 一键快捷时效档位与单库独立时效设置，支持同一库上「长期只读 + 临时变更」多规则并集叠加；基于 SQLite 与 PostgreSQL 双引擎实现**到期零延迟自动阻断**（全链路覆盖 Web 查询、库表结构发现、数据导出、AI 工具调用与 `/mcp` 网关），全局授权表支持 `+2h` / `+24h` / `转长期` 一键续期与过期历史批量清理，成员侧工作台到期自动刷新连接树。
- **防截屏溯源明水印（Anti-Screenshot Screen Watermark）**：新增全屏 HiDPI Canvas 双行砖墙错位明水印（包含 `姓名 + 用户名 + 客户端来源 IP + 实时分钟时间戳 + 自定义安全警示文案`），默认采用极低视觉干扰透明度并自动适配浅色/深色主题与浏览器打印输出；内置 `MutationObserver` 自愈保护以抵抗 DevTools 节点删除与样式篡改，管理员可在「团队与审计 → 安全与防截屏水印」实时预览并跨 K8s Pod 热同步策略（写入 `IAM:UPDATE_WATERMARK` 审计链）。

## [v0.6.84-team.4] - 2026-12-23

- **个人 + 团队双空间 SQL 脚本库（Dual-Space Saved SQL Library）**：将原全局共用 SQL 库升级为 **「我的 SQL（服务端个人私有隔离）」+「团队共享（管理员统一维护、按成员已获授权连接与库范围自动过滤可见性）」** 双空间架构，成员可直接运行团队标准脚本或一键另存副本至个人收藏夹。
- **团队共享 AI + 个人自带模型双轨协同（Hybrid Team AI + Personal BYOK）**：支持成员直接使用管理员在服务端托管的 `[团队共享]` AI 模型（API Key 服务端零泄露脱敏，AI 发起的 SQL 与写操作二次确认严格受成员库级 5 动作 RBAC 与统一审计约束）；同时允许成员在浏览器本地配置 `[个人本地]` 专属模型与 API Key。
- **存储过程调试开放与个人工作区全隔离（PL Debug & Per-User Workspace Isolation）**：向已获授权成员开放 PL/pgSQL 等存储过程调试能力（按用户会话隔离调试上下文），并实现个人 AI 对话历史、侧边栏布局、对象树置顶节点及连接级后台传输/任务记录的多租户隔离与删号级联清理。
- **上游驱动与工作台基线同步（Upstream Baseline Sync）**：通过无历史三方合并平滑同步上游 `t8y2/dbx` 16 项驱动与工作台优化改进。

## [v0.6.84-team.3] - 2026-12-23

- **L2 企业级 Kubernetes 多副本双活高可用（Active-Active K8s HA Cluster Mode）**：新增双模存储架构，既保留零外部依赖的 L1 单机/单容器 SQLite 模式，也支持基于 `PostgreSQL + S3/MinIO` 的 L2 多活集群模式——包含全局串行 `audit_chain_head FOR UPDATE` 防篡改 SHA-256 审计哈希链与 Pod 级 `audit_inflight` 崩溃恢复、基于 `LISTEN / NOTIFY` 的跨 Pod 连接配置增量同步与连接池热驱逐、S3 跨节点导出与分布式租约选主定时备份、`/healthz` & `/readyz` 优雅摘流探针，以及生产级 Helm Chart（`deploy/helm/dbx-team`）与双副本高可用验证编排（`deploy/docker-compose.team-ha.yml`）。
- **上游无历史三方同步机制（Clean Upstream Vendor Merge）**：新增 `scripts/sync-upstream.sh` 与 `.upstream-baseline`，支持无损预检与同步上游驱动演进，保持 `main` 提交历史独立整洁。

## [v0.6.84-team.2] - 2026-12-22

- **多租户 IAM 与三权分立角色模型（Built-in Team IAM）**：首发内置用户与用户组（Team Group）管理体系，支持 `admin`（管理员）、`auditor`（独立只读审计员）、`member`（普通成员）角色划分、首次登录强制改密、在线会话巡检与一键强制下线，以及连接密码/SSH 密钥全链路服务端托管脱敏。
- **数据库级 5 动作 RBAC 矩阵与 Fail-Closed 审计网关（5-Action RBAC & SHA-256 Audit Chain）**：支持按「用户 / 用户组 × 数据库连接 × 指定库（或 `*`）」配置 `query / dml / ddl / export / admin` 精细化动作权限；内置 SQL / NoSQL 分类拦截器与独立 `audit.db` SHA-256 防篡改哈希链，审计落库失败自动 Fail-Closed 阻断执行，并提供在线哈希链完整性校验与审计报表导出。
- **多租户 MCP AI 接入网关（Multi-Tenant `/mcp` Gateway）**：支持按用户或用户组独立分配 MCP 权限档位（`禁用` / `仅只读` / `跟随用户权限`），提供个人专属 `dbx_mcp_*` Bearer Token 自助签发与 Claude Code、Cursor、VS Code、Windsurf、OpenCode、Antigravity 一键接入配置模板，所有 `/mcp` 语句与工具调用均纳入库级 RBAC 与统一审计链。
