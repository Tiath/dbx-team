<div align="center">
  <p>
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/brand/svg/dbx-team-lockup-badge-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/brand/svg/dbx-team-lockup-badge-light.svg" />
      <img alt="DBX Team Edition" src="docs/brand/svg/dbx-team-lockup-badge-light.svg" width="400" />
    </picture>
  </p>
  <p><strong>面向团队协作的多租户数据库 Web 工作台与统一执行审计网关</strong></p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="Apache-2.0 License" /></a>
    <img src="https://img.shields.io/badge/Upstream_Baseline-dbx_v0.6.86-0F172A" alt="Upstream Baseline v0.6.86" />
    <img src="https://img.shields.io/badge/Platform-linux%2Famd64_%7C_linux%2Farm64-2563EB" alt="Multi-arch Docker" />
    <img src="https://img.shields.io/badge/Audit_Gateway-SHA--256_Hash_Chain-059669" alt="SHA-256 Hash Chain" />
    <img src="https://img.shields.io/badge/MCP_Gateway-Per--User_Token_%26_RBAC-7C3AED" alt="Multi-Tenant MCP Gateway" />
  </p>

  <p>
    <img src="https://img.shields.io/badge/StarRocks-5C2D91?logoColor=white" alt="StarRocks" />
    <img src="https://img.shields.io/badge/MySQL-4479A1?logo=mysql&logoColor=white" alt="MySQL" />
    <img src="https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL" />
    <img src="https://img.shields.io/badge/Redis-DC382D?logo=redis&logoColor=white" alt="Redis" />
    <img src="https://img.shields.io/badge/MongoDB-47A248?logo=mongodb&logoColor=white" alt="MongoDB" />
    <img src="https://img.shields.io/badge/ClickHouse-FFCC01?logo=clickhouse&logoColor=black" alt="ClickHouse" />
    <img src="https://img.shields.io/badge/SQL_Server-CC2927?logo=microsoftsqlserver&logoColor=white" alt="SQL Server" />
    <img src="https://img.shields.io/badge/Oracle-F80000?logo=oracle&logoColor=white" alt="Oracle" />
    <img src="https://img.shields.io/badge/100%2B_Databases-4B5563?logoColor=white" alt="100+ Databases" />
  </p>

  <p>
    <a href="README.md">English</a> | <strong>简体中文</strong>
  </p>

  <p>
    <img src="docs/screenshots/01-audit-gateway.zh-CN.png" alt="DBX Team Edition — 统一执行审计网关与 SHA-256 防篡改哈希链" width="100%" />
  </p>
</div>

> **社区发行版声明**：`DBX Team Edition`（`Tiath/dbx-team`）是基于开源项目 **[t8y2/dbx](https://github.com/t8y2/dbx)**（Apache License 2.0）构建的**社区多租户与统一执行审计发行版**，由社区独立维护，非上游官方出品。桌面端单机版用户请直接访问上游项目 [t8y2/dbx](https://github.com/t8y2/dbx)。

---

## 核心定位与特性

原版 DBX 是一款轻量高效的跨平台单用户数据库客户端；**DBX Team Edition** 在完整保留其 100+ 数据库驱动与现代化 Web SQL 工作台体验的基础上，针对企业与研发团队共享访问数据库场景进行了多租户安全重构：

1. **内置团队账号与分组管理（IAM）**
   - 开箱即用的内置账号与用户组（Team Group）体系，无需额外部署外部身份源即可单容器交付。
   - **三权分立角色模型**：
     - `admin`（管理员）：负责团队成员与分组维护、数据库连接统一配置、库级与限时权限分配、防截屏水印策略、系统级设置与审计核查。
     - `auditor`（审计员）：只读访问「团队与审计」工作台，检索执行审计日志与校验防篡改哈希链，不接触业务数据库连接。
     - `member`（普通成员）：仅在被授权的数据库连接与库范围内工作，屏蔽驱动管理、插件中心、备份隧道、全局 MCP 监听配置等主机运维入口；获授 MCP 权限的成员可在个人权限页自助管理个人专属 MCP Token。
   - 支持首次登录强制修改初始密码、账号启停用、会话最大有效期（TTL）与空闲超时自动注销。

2. **连接凭据服务端托管与混合 AI 协同管控**
   - 数据库连接统一由管理员在服务端配置并加密托管；普通成员无法新建、编辑、导出或删除连接，所有下发至前端的响应自动抹除密码、SSH 私钥与服务端密钥（仅在执行时服务端动态注水）。
   - **团队共享 AI + 个人自带模型（BYOK）双轨机制**：管理员可在服务端统一配置团队共享 AI 模型（`[团队共享]`，API Key 严格留存服务端，AI 发起的 SQL / 工具调用完全受成员库级权限与写操作二次确认约束）；同时支持成员在浏览器本地配置个人专属模型与 Key（`[个人本地]`），兼顾开箱即用与研发自由度。

3. **数据库级 5 动作授权矩阵与临时时效授权（JIT Access）**
   - 按 **「用户 / 用户组 × 数据库连接 × 指定库（或全库 `*`）」** 授权，多条规则自动按并集叠加。
   - 内置 SQL / NoSQL 语法与命令分类器，实时校验以下 5 类操作许可，越权请求在网关层**直接拒绝执行**并记入拒绝审计：
     - `query`：只读查询（`SELECT` / `SHOW` / `EXPLAIN`、Redis 只读命令、MongoDB `find` / `aggregate` 等）
     - `dml`：数据写入与变更（`INSERT` / `UPDATE` / `DELETE` / `MERGE`、Redis 键值修改、MongoDB 文档增删改等）
     - `ddl`：结构定义变更（`CREATE` / `ALTER` / `DROP` / `TRUNCATE` 等）
     - `export`：查询结果导出、单表/整库导出与转储下载
     - `admin`：会话管理、权限/参数变更、高危实例级运维指令（如 `KILL`、`FLUSHALL`、`SHUTDOWN` 等）
   - **临时时效授权（按时效自动回收）**：权限矩阵内置 `长期有效 | 1 小时 | 4 小时 | 24 小时 | 7 天 | 自定义截止时间` 一键快捷档位及单库独立时效选择器，支持同一库上「长期只读 + 临时 2 小时变更」叠加授权；**到期的瞬间零延迟自动阻断**（覆盖 Web 查询、结构发现、导出、AI 与 `/mcp`），并在全局授权表提供 `+2h` / `+24h` / `转长期` 一键续期与过期历史一键清理。

4. **防截屏溯源明水印（防篡改砖墙排布）**
   - 在已登录成员的 SQL 编辑器、查询结果网格与弹窗之上叠加全屏 HiDPI Canvas 双行砖墙错位明水印（包含 `姓名 + 用户名 + 客户端来源 IP + 实时分钟时间戳 + 自定义企业安全警示语`）。
   - 默认采用极低视觉干扰透明度并自动适配浅色/深色主题（支持打印保留），同时内置 `MutationObserver` 自愈保护，抵抗通过浏览器 DevTools 删除节点或修改样式隐藏水印。

5. **个人 + 团队双空间 SQL 脚本库与多租户工作区隔离**
   - **双空间 SQL 库（`我的 SQL` + `团队共享`）**：每位成员拥有服务端独立隔离的个人脚本收藏夹；管理员可维护团队公共标准 SQL 脚本库，系统自动按成员已获授权的数据库连接与库范围过滤可见脚本，成员可一键运行或另存副本至个人空间。
   - **个人工作区状态全隔离**：PL/SQL 存储过程调试会话、AI 对话历史、侧边栏布局、对象树置顶节点及后台传输/任务记录均按用户与授权连接严格隔离，删除用户时自动级联清理个人私有数据。

6. **Fail-Closed 统一执行审计网关**
   - 深度覆盖 **StarRocks、MySQL / MariaDB / TiDB / Doris、PostgreSQL、Redis、MongoDB** 等核心引擎的所有登录认证、权限/水印策略变更、SQL 语句、NoSQL 命令、耗时、影响/返回行数与放行/拒绝状态。
   - **独立审计存储（`audit.db` / PostgreSQL）+ SHA-256 防篡改哈希链**：每条审计记录通过 `prev_hash -> entry_hash` 严密串联；若审计库不可写则触发 **Fail-Closed** 阻断业务语句执行，确保“无审计、不执行”。
   - 内置全页式「团队与审计」工作台，支持多维筛选、SQL 全文回溯、CSV 审计报表导出与在线一键哈希链完整性校验。

7. **多租户 MCP 网关（用户/用户组独立权限、个人专属 Token 与全链路审计）**
   - **用户与用户组独立 MCP 权限档位**：管理员可按用户或用户组分配独立的 MCP 访问档位（直授与多用户组权限自动取最高有效档位；独立审计员 `auditor` 永久锁定为禁用）：
     - `disabled`（禁用）：禁止访问 `/mcp` 端点，不可签发个人 MCP Token。
     - `read_only`（仅只读）：MCP 可见的数据库连接与指定库范围严格对齐该用户的有效授权，且通过 MCP 发起的所有工具调用与 SQL / NoSQL 语句**强制收敛为只读查询（`query`）**（即使该用户在 Web 页面拥有 `dml` / `ddl` 权限）。
     - `inherit`（跟随用户权限）：MCP 可见的连接、库范围及允许的操作动作（`query` / `dml` / `ddl` / `export` / `admin`）与该用户的有效数据库授权矩阵保持一致；通过 MCP 新建、修改或删除连接仍严格限制仅 `admin` 可执行。
   - **个人专属 Bearer Token（`dbx_mcp_*`）与客户端一键接入**：
     - 获授权成员可在 **「团队与审计 → 我的权限」** 自助签发个人专属 Token，内置 **Claude Code、Cursor、VS Code、Windsurf、OpenCode、Antigravity** 等主流 AI 客户端的一键配置模板；支持自助吊销与管理员强制吊销。
   - **凭据脱敏与 Fail-Closed 统一审计闭环**：
     - 所有 MCP 工具返回结果自动抹除连接密码与 SSH 私钥；通过 `/mcp` 执行的每一条语句与工具调用均归属至对应团队账号（`mcp:<token_id>`）并写入 SHA-256 防篡改审计链。

---

## 核心界面一览

### 1. 三权分立账号体系、库级 5 动作矩阵与临时时效授权（JIT）

左侧目录直观划分 `admin`（管理员）、`auditor`（独立审计员）与 `member`（普通成员）角色及个人/组 MCP 接入档位；右侧按连接展开**单库粒度 × 5 类操作行为（`查询 query` / `变更 dml` / `结构 ddl` / `导出 export` / `运维 admin`）**差异化开关，并支持按库配置**长期有效或限时自动回收（`1h` / `4h` / `24h` / `7d` / 自定义截止时间）**：

<p align="center">
  <img src="docs/screenshots/02-user-db-matrix.zh-CN.png" alt="主从式用户管理、库级 5 动作开关矩阵与 JIT 临时时效授权" width="100%" />
</p>

### 2. 普通成员 SQL 工作台、防截屏明水印与网关实时越权拦截

`member` 视角登录时，顶部工具栏自动收敛新建连接、驱动管理、插件中心、备份隧道等高危主机运维入口，全屏叠加低干扰**防篡改双行砖墙溯源明水印**；任何超出库级动作许可的 `DELETE` / `DROP` 请求均在统一执行审计网关层**实时阻断（Fail-Closed）**并写入防篡改审计链：

<p align="center">
  <img src="docs/screenshots/03-member-workbench.zh-CN.png" alt="普通成员视角 SQL 工作台、防截屏明水印与越权操作实时拦截" width="100%" />
</p>

### 3. 双空间 SQL 库、全局限时续期、水印策略与个人 MCP 接入

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/03b-member-workbench-grid.zh-CN.png" alt="多表联查数据网格与个人/团队双空间 SQL 脚本库" width="100%" /><br />
      <sub><b>数据网格与双空间 SQL 库</b> · 「我的 SQL + 团队共享（按权限过滤）」协同</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/04-global-grants.zh-CN.png" alt="全局授权台账、倒计时状态与一键续期清理" width="100%" /><br />
      <sub><b>全局授权台账与限时续期</b> · 倒计时巡检、<code>+2h</code> / <code>+24h</code> 续期与到期清理</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/06-security-watermark.zh-CN.png" alt="全局防截屏溯源明水印策略配置与实时砖墙预览" width="100%" /><br />
      <sub><b>防截屏溯源明水印策略</b> · 自定义警示文案、浓度档位与实时砖墙预览</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/07-profile-mcp.zh-CN.png" alt="个人有效数据库授权与专属 MCP Token 客户端一键配置" width="100%" /><br />
      <sub><b>个人有效权限与 MCP 接入</b> · 限时授权倒计时与 Claude Code / Cursor 一键配置</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/04b-active-sessions.zh-CN.png" alt="在线会话实时巡检与管理员强制下线" width="100%" /><br />
      <sub><b>在线会话实时管控</b> · 客户端来源 IP 巡检与管理员一键强制下线</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/05-login.zh-CN.png" alt="DBX Team 多租户内置账号登录页" width="100%" /><br />
      <sub><b>多租户内置账号登录门面</b> · 单容器开箱即用与社区版合规声明</sub>
    </td>
  </tr>
</table>

---

## 与上游原版 DBX 的定位对比

| 维度 | 上游原版 `t8y2/dbx` | `DBX Team Edition` (`Tiath/dbx-team`) |
| :--- | :--- | :--- |
| **核心场景** | 个人开发者桌面端 / 单用户自托管 Web | 研发团队共享数据库网关 / 企业内网多租户管控 |
| **账号体系** | 单全局访问密码（无用户身份区分） | 内置多用户 + 用户组（`admin` / `auditor` / `member`） |
| **连接与凭据** | 登录即可新建/修改/查看连接配置 | 仅管理员统一配库，成员端连接与 AI 密钥全链路脱敏 |
| **权限粒度** | 无多用户隔离 | 连接级 + 库 / Schema / 表级白名单 + 5 类操作行为（`query`/`dml`/`ddl`/`export`/`admin`） |
| **临时时效授权（JIT）** | 不支持 | 支持按库/按规则设定时效（`1h`/`4h`/`24h`/`7d`/自定义），到期零延迟阻断与一键续期 |
| **防截屏明水印** | 不支持 | 防篡改双行砖墙错位明水印（姓名/账号 + 来源 IP + 时间戳 + 自定义安全警示语） |
| **SQL 库与个人空间** | 全局共用单一工作空间 | 「我的 SQL + 团队共享（按库权限自动过滤）」双空间，AI 会话/调试/布局按用户隔离 |
| **AI 助手管控** | 单一全局 AI 配置 | 服务端托管团队共享模型（不泄密、遵循成员库权限）+ 成员本地自带 Key（BYOK）双轨协同 |
| **执行审计** | 本地历史记录（客户端可清理） | 服务端统一执行审计网关 + `audit.db` / PostgreSQL + SHA-256 哈希链 |
| **MCP AI 接入管控** | 单一全局共享 Token，拥有全部连接完整权限 | 用户/组独立档位（禁用 / 仅只读 / 跟随权限）+ 个人专属 `dbx_mcp_*` Token + 库级隔离与 SQL 审计 |
| **高可用与部署架构** | 单进程本地 SQLite | 双模架构：单容器零依赖 SQLite 或 L2 K8s 多副本双活高可用（`PostgreSQL` + `S3/MinIO` + Helm） |
| **系统安全边界** | 全部设置模块对当前用户开放 | 成员端自动锁定驱动/插件/备份/隧道及全局 `/mcp` 监听配置等主机级模块 |
| **版本命名** | `v0.6.86` | `v0.6.86-team.2`（清晰对齐上游驱动基线版本） |

---

## 30 秒快速部署（Docker Compose）

### 方式一：使用预编译多架构镜像（推荐，`linux/amd64` & `linux/arm64`）

下载仓库中的 [`deploy/docker-compose.team.yml`](deploy/docker-compose.team.yml) 或保存以下 `docker-compose.yml`：

```yaml
services:
  dbx-team:
    image: ghcr.io/tiath/dbx-team:latest
    container_name: dbx-team
    ports:
      - "4224:4224"
    environment:
      DBX_TEAM_MODE: "1"
      DBX_ADMIN_USER: "admin"
      DBX_ADMIN_PASSWORD: "ChangeMe-StrongPassword!"
      DBX_DATA_DIR: /app/data
      DBX_AUDIT_DIR: /app/audit
      DBX_BACKUP_ROOT: /app/backups
      DBX_AUDIT_LEVEL: "execution"
    volumes:
      - dbx-team-data:/app/data
      - dbx-team-audit:/app/audit
      - dbx-team-backups:/app/backups
    restart: unless-stopped

volumes:
  dbx-team-data:
  dbx-team-audit:
  dbx-team-backups:
```

启动服务：

```bash
docker compose up -d
```

浏览器访问 `http://<服务器IP>:4224`，使用 `admin` 与设定的密码登录，点击顶部工具栏 **「团队与审计」** 即可创建成员、用户组并配置数据库授权矩阵。

> 若未预设 `DBX_ADMIN_PASSWORD`，首次打开 Web 页面时将自动进入初始化引导页创建首个管理员账号。

### 方式二：Linux 裸机独立预编译包部署（无需 Docker）

从 [GitHub Releases](https://github.com/Tiath/dbx-team/releases) 下载对应架构的预编译包（已内嵌前端静态资源，单二进制即可运行）：

```bash
tar -xzf dbx-team-v0.6.86-team.2-linux-x86_64.tar.gz
cd dbx-team-v0.6.86-team.2-linux-x86_64
DBX_ADMIN_PASSWORD='ChangeMe-StrongPassword!' ./dbx-team
```

### 方式三：企业级 Kubernetes 多副本高可用集群部署（Helm，`PostgreSQL` + `S3 / MinIO`）

DBX Team Edition 原生支持**双模存储架构**：未配置 `DBX_CLUSTER_DATABASE_URL` 时保持零外部依赖的单二进制 / 单容器 SQLite 模式；配置 `DBX_CLUSTER_DATABASE_URL` 与 `DBX_S3_*` 后自动切换为 **L2 多副本双活/多活集群模式**：

- **强一致 IAM 与全局串行审计哈希链**：用户、权限矩阵、登录会话、个人 MCP Token、登录验证码及 `audit_chain_head FOR UPDATE` 防篡改 SHA-256 哈希链统一存储在高可用 PostgreSQL 中，Pod 级租约隔离 `audit_inflight` 崩溃恢复，杜绝多副本哈希链分叉或重启误杀。
- **跨 Pod 配置实时同步与连接池热驱逐**：基于行级增量复制 + PostgreSQL `LISTEN / NOTIFY` 事件总线，任一副本修改连接配置、加密凭据或全局 MCP 策略后，其余副本毫秒级同步并自动重建连接池（所有副本通过 K8s `Secret` 共享同一个 `DBX_SECRET_KEY`）。
- **S3 / MinIO 跨节点导出与主备定时备份**：数据导出产物与定时备份归档自动持久化至 S3 / MinIO，定时备份通过 PostgreSQL 分布式租约（兼容 PgBouncer 事务池模式）自动选主与故障接管。
- **云原生探针与零损滚动升级**：内置 `/healthz`（存活）与 `/readyz`（Fail-Closed 就绪探针 + `SIGTERM` 优雅摘流排空），配合 Helm Chart（[`deploy/helm/dbx-team`](deploy/helm/dbx-team)）开箱支持 Ingress Cookie 会话亲和与 `/mcp` 请求头一致性哈希。

```bash
helm upgrade --install dbx-team ./deploy/helm/dbx-team \
  --namespace dbx-system --create-namespace \
  --set replicaCount=2 \
  --set auth.secretKey="ReplaceWith-32Char-ClusterMasterSecretKey!" \
  --set auth.adminPassword="ChangeMe-StrongPassword!" \
  --set cluster.databaseUrl="postgres://dbx_team:StrongPass@pg-rw.db.svc:5432/dbx_team" \
  --set s3.endpoint="http://minio.minio.svc:9000" \
  --set s3.bucket="dbx-team" \
  --set s3.accessKeyId="minioadmin" \
  --set s3.secretAccessKey="minioadmin-secret" \
  --set ingress.host="dbx.example.com"
```

> 也可使用 [`deploy/docker-compose.team-ha.yml`](deploy/docker-compose.team-ha.yml) 在单机一键拉起 `PostgreSQL 16 + MinIO + 双副本 dbx-team` 验证集群高可用拓扑。

---

## 团队 MCP 网关接入指南（Claude Code / Cursor / VS Code）

DBX Team Edition 内置原生 Streamable HTTP MCP 服务端点（`/mcp`），让团队成员在严格遵循库级 RBAC 与统一审计的前提下，使用 AI 编程助手安全连接共享数据库：

1. **开启全局 `/mcp` HTTP 接入点（管理员 `admin`）**
   - 进入 **「设置 → MCP」**，开启 Web MCP HTTP 服务并配置允许访问的 `Host` 白名单（例如 `dbx.example.com, 127.0.0.1:4224`，用于防范 DNS 重绑定攻击）；也可通过环境变量 `DBX_WEB_MCP_ENABLED=1` 与 `DBX_WEB_MCP_ALLOWED_HOSTS` 声明式托管。
2. **为用户或用户组分配 MCP 权限档位（管理员 `admin`）**
   - 在 **「团队与审计 → 用户管理 / 用户组」** 中，将目标成员或用户组的 MCP 权限设为 **「仅只读（`read_only`）」** 或 **「跟随用户权限（`inherit`）」**。
3. **签发个人专属 Token 并接入 AI 客户端（成员 / 管理员）**
   - 登录账号后打开 **「团队与审计 → 我的权限」**，点击 **「生成个人 Token」** 获取 `dbx_mcp_...` 专属密钥（仅首次明文展示），点击 **「查看客户端接入配置」** 即可一键复制 **Claude Code、Cursor、VS Code、Windsurf、OpenCode、Antigravity** 配置片段：

```json
{
  "mcpServers": {
    "dbx": {
      "type": "http",
      "url": "http://<服务器IP>:4224/mcp",
      "headers": {
        "Authorization": "Bearer ${DBX_MCP_TOKEN}"
      }
    }
  }
}
```

---

## 环境变量说明

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `DBX_TEAM_MODE` | `1`（容器镜像默认开启） | 设为 `1` 启用多租户用户体系、连接隔离与统一执行审计网关 |
| `DBX_PORT` | `4224` | Web 服务监听端口 |
| `DBX_ADMIN_USER` | `admin` | 首次启动自动引导创建的初始管理员用户名 |
| `DBX_ADMIN_PASSWORD` | 空（走 Web 引导页创建） | 初始管理员密码；非空时在空库首次启动自动落库创建管理员 |
| `DBX_DATA_DIR` | `/app/data` | 应用配置库（`dbx.db`）与团队权限库（`team.db`）持久化目录 |
| `DBX_AUDIT_DIR` | `/app/audit` | 独立执行审计库（`audit.db`）持久化目录，建议挂载独立存储卷 |
| `DBX_BACKUP_ROOT` | `/app/backups` | 服务端定时数据库备份存放目录 |
| `DBX_AUDIT_LEVEL` | `execution` | 审计粒度：`execution`（记录登录认证、SQL/NoSQL 执行与数据导出）或 `full`（额外包含元数据探测） |
| `DBX_SESSION_TTL_HOURS` | `12` | 登录会话最长有效期（小时） |
| `DBX_SESSION_IDLE_MINUTES` | `60` | 会话无操作空闲自动过期时间（分钟） |
| `DBX_WEB_COOKIE_SECURE` | `0` | 部署在 HTTPS 反向代理后时建议设为 `1`，启用 `Secure` Cookie |
| `DBX_PUBLIC_BASE_PATH` | `/` | 反向代理子路径前缀（如 `/dbx`） |
| `DBX_WEB_MCP_ENABLED` | 未设置（由 Web 设置页管理） | 可选声明式开关（`1` / `0`），通过环境变量开启或锁定全局 `/mcp` HTTP 接入点 |
| `DBX_WEB_MCP_ALLOWED_HOSTS` | 空 | 当 `DBX_WEB_MCP_ENABLED=1` 时必填，允许访问 `/mcp` 的 `Host` 白名单（逗号分隔，如 `dbx.example.com,127.0.0.1:4224`） |
| `DBX_WEB_MCP_ALLOWED_ORIGINS` | 空 | 可选允许跨域访问 `/mcp` 的浏览器 `Origin` 白名单（逗号分隔） |
| `DBX_TEAM_UPDATE_REPO` | `Tiath/dbx-team` | 管理员在线检查更新时查询的 GitHub Release 仓库 |
| `DBX_CLUSTER_DATABASE_URL` | 未设置（默认 SQLite 模式） | PostgreSQL 连接串；设置后自动开启 L2 多副本高可用集群模式（如 `postgres://user:pass@host:5432/db`） |
| `DBX_SECRET_KEY` | 单机模式自动生成密钥文件 | **集群模式必填**：所有 Pod 共享的主加密密钥，用于统一加解密数据库连接凭据（`dbxenc1...`） |
| `DBX_POD_ID` | `$HOSTNAME` | 当前 Pod 节点标识前缀，用于分布式选主租约、跨节点事件总线与 `audit_inflight` 崩溃恢复隔离 |
| `DBX_S3_ENDPOINT` | 空（默认 AWS S3） | S3 兼容对象存储端点（例如 K8s 内网 MinIO：`http://minio.minio.svc:9000`） |
| `DBX_S3_BUCKET` | 空 | 存放跨 Pod 导出文件与定时数据库备份归档的 S3 / MinIO Bucket 名称 |
| `DBX_S3_ACCESS_KEY_ID` | 空 | S3 / MinIO Access Key（同时支持 `DBX_S3_ACCESS_KEY_ID_FILE`） |
| `DBX_S3_SECRET_ACCESS_KEY` | 空 | S3 / MinIO Secret Key（同时支持 `DBX_S3_SECRET_ACCESS_KEY_FILE`） |
| `DBX_S3_FORCE_PATH_STYLE` | 自定义 Endpoint 时默认 `1` | 启用 Path-Style 访问模式（`endpoint/bucket/key`，自建 MinIO 推荐开启） |
| `DBX_SHUTDOWN_TIMEOUT_SECS` | `30`（Team 模式） | 收到 `SIGTERM` 后等待在途查询与审计落库排空的最长秒数 |
| `DBX_READINESS_DRAIN_DELAY_MS` | `2000`（Cluster 模式） | 停机前 `/readyz` 切换为 `503` 的流量摘除等待毫秒数，确保滚动升级零 `502` |

---

## 版本命名与上游同步机制

- **版本规范**：采用 `v<上游基线版本>-team.<修订号>`（例如 `v0.6.86-team.2`），既清晰标识对齐的上游数据库驱动基线版本，又独立追踪 Team 多租户特性的演进版本。
- **版本更新记录**：各版本的增量功能亮点与升级说明详见 [`CHANGELOG.md`](CHANGELOG.md) 与 [GitHub Releases](https://github.com/Tiath/dbx-team/releases)。
- **分支模型**：
  - `main`：多租户与统一审计发行版主分支（仓库默认分支）。
  - `upstream-main`：只读跟踪上游 `https://github.com/t8y2/dbx.git` 的 `main` 分支；多租户核心实现解耦在 `crates/dbx-core/src/team/`、`crates/dbx-web/src/team/` 与 `apps/desktop/src/components/team/` 独立模块中，通过 `./scripts/sync-upstream.sh`（基于 `.upstream-baseline` 执行无历史三方合并，`--check` 可无损预检冲突）定期平滑同步上游新增数据库驱动与工作台特性，同时保持 `main` 发行版提交历史的独立整洁。

---

## 开源许可与致谢

本项目基于 **[Apache License 2.0](LICENSE)** 开源发布，完整保留上游许可证与 [`NOTICE`](NOTICE) 声明。

特别感谢 **[t8y2/dbx](https://github.com/t8y2/dbx)** 作者及所有上游贡献者打造的卓越跨数据库工作台底座。
