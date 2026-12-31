<div align="center">
  <p>
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/brand/svg/dbx-team-lockup-badge-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/brand/svg/dbx-team-lockup-badge-light.svg" />
      <img alt="DBX Team Edition" src="docs/brand/svg/dbx-team-lockup-badge-light.svg" width="400" />
    </picture>
  </p>
  <p><strong>Multi-Tenant Database Web Workbench &amp; Fail-Closed Unified Execution Audit Gateway</strong></p>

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
    <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
  </p>

  <p>
    <img src="docs/screenshots/01-audit-gateway.en.png" alt="DBX Team Edition — Unified Execution Audit Gateway &amp; SHA-256 Tamper-Evident Hash Chain" width="100%" />
  </p>
</div>

> **Community Distribution Notice**: `DBX Team Edition` (`Tiath/dbx-team`) is an independent, community-maintained multi-tenant and unified audit distribution built upon **[t8y2/dbx](https://github.com/t8y2/dbx)** under the Apache License 2.0. It is **not** an official upstream product. For the single-user desktop application, please visit [t8y2/dbx](https://github.com/t8y2/dbx).

---

## Overview & Key Capabilities

Upstream DBX provides a fast, modern workbench supporting 100+ databases. **DBX Team Edition** extends the self-hosted Web runtime (`DBX_TEAM_MODE=1`) into a secure multi-user database access and audit gateway for engineering teams:

1. **Built-in Team IAM (Users, Groups & Separation of Duties)**
   - Self-contained user and group directory shipped in a single container with zero external IdP dependencies required.
   - **Three-tier Role Model**:
     - `admin`: Manages users, groups, shared database connections, database-level grants, security watermark policy, server settings, and audit verification.
     - `auditor`: Read-only access to the **Team & Audit** workspace page to inspect execution logs and verify cryptographic hash chains without database access.
     - `member`: Scoped strictly to granted connections and databases; host-level admin modules (Driver Store, Plugin Center, Backups, SSH Tunnels, global MCP listener settings, Security) are locked down across both API routes and UI, while MCP-authorized members can self-manage their own personal MCP tokens.
   - Enforces mandatory password change on first login, account activation toggles, session max TTL, and idle timeout eviction.

2. **Server-Side Credential Custody & Hybrid Team AI Governance**
   - Only administrators can create, edit, or delete database connections. Passwords and SSH keys remain encrypted on the server and are redacted from all member API responses (hydrated server-side only at execution time).
   - **Shared Team AI + Personal BYOK**: Administrators can host shared team AI models (`[Team Shared]`) whose API keys stay strictly on the server while AI SQL/tool calls obey each member's database RBAC and write-confirmation gates; members can also configure private browser-local models (`[Personal Local]`) with their own API keys.

3. **Database-Scoped 5-Action RBAC Matrix & Temporary JIT Grants**
   - Fine-grained grants mapped across **User / Group × Connection × Database (`*` or specific database names)** with additive union semantics.
   - Built-in SQL and NoSQL command classifier enforces five action permissions before execution, rejecting unauthorized statements at the gateway:
     - `query`: Read-only queries (`SELECT`, `SHOW`, `EXPLAIN`, read-only Redis commands, MongoDB `find` / `aggregate`, etc.)
     - `dml`: Data manipulation (`INSERT`, `UPDATE`, `DELETE`, `MERGE`, Redis key mutations, MongoDB document writes, etc.)
     - `ddl`: Schema changes (`CREATE`, `ALTER`, `DROP`, `TRUNCATE`, etc.)
     - `export`: Query result exports, table exports, and database dumps
     - `admin`: Instance/session administration (`KILL`, `GRANT`, `SET GLOBAL`, `FLUSHALL`, `SHUTDOWN`, etc.)
   - **Temporary / Expiring Grants (JIT Access)**: Assign one-click time-bounded grants (`1h` / `4h` / `24h` / `7d` / custom deadline) or per-database mixed validities (e.g., permanent `query` + temporary 2-hour `dml` boost on the same database). Expired grants are cut off **instantaneously with zero cron lag** across Web queries, schema discovery, exports, AI tools, and `/mcp`, with one-click `+2h` / `+24h` renewal and batch expired-rule cleanup.

4. **Tamper-Resistant Anti-Screenshot Screen Watermark**
   - Overlays a full-viewport HiDPI Canvas brick-wall staggered diagonal watermark (`Display Name` + `Username` + `Client IP` + `Live Timestamp` + custom enterprise warning text) across SQL editors, result grids, and dialogs.
   - Tuned for ultra-low visual interference (`rgba(0, 0, 0, 0.05)` subtle default with automatic dark-mode contrast adaptation and `Ctrl+P` print preservation) while resisting DevTools node deletion or CSS hiding via `MutationObserver` self-healing.

5. **Dual-Space Saved SQL Library & Per-User Workspace Isolation**
   - **Personal + Team Shared SQL Library**: Combines a private per-user script & folder space (**My SQL**) with an admin-curated **Team Shared** script repository automatically filtered by each member's authorized connections and databases (members can run shared scripts directly or save personal copies).
   - **Strict Per-User State Isolation**: Isolates PL/pgSQL & stored-procedure debug sessions, AI chat conversations, sidebar layouts, pinned object-tree nodes, and connection-scoped transfer/task histories per user, with automatic cascade cleanup when a user account is deleted.

6. **Fail-Closed Unified Execution Audit Gateway**
   - Captures every user authentication event, IAM/security policy change, SQL statement, Redis command, MongoDB operation, and data export across **StarRocks, MySQL / MariaDB / TiDB / Doris, PostgreSQL, Redis, MongoDB**, and other supported engines.
   - **Dedicated `audit.db` + SHA-256 Tamper-Evident Hash Chain**: Every entry links `prev_hash -> entry_hash`. If the audit store fails to persist an entry, the gateway **fails closed** and aborts the database operation.
   - Includes a full-page **Team & Audit** workspace tab with multi-dimensional filtering, full statement inspection, CSV/JSONL export, and one-click hash-chain integrity verification.

7. **Multi-Tenant MCP Gateway (User/Group Modes, Personal Tokens & Audited AI Access)**
   - **Standalone User & Group MCP Modes**: Administrators grant MCP permissions independently to users or Team Groups (effective mode resolves to the highest tier across direct user settings and group memberships; `auditor` accounts are permanently locked to `disabled`):
     - `disabled`: Blocks `/mcp` access and personal token issuance.
     - `read_only`: Restricts visible connections and databases to the user's effective grants while capping **all** MCP tool calls and SQL/NoSQL statements at read-only `query` execution—even if the user holds `dml` or `ddl` permissions in the Web workbench.
     - `inherit` (*Follow User Perms*): Mirrors the user's effective connection, database, and 5-action authorization matrix (`query` / `dml` / `ddl` / `export` / `admin`); creating, editing, or deleting connections over MCP remains restricted to `admin`.
   - **Per-User Personal Bearer Tokens (`dbx_mcp_*`)**:
     - Replaces shared global MCP tokens with user-bound personal tokens (`Authorization: Bearer dbx_mcp_<secret>`) self-issued in **Team & Audit → My Access**, with one-click Streamable HTTP client configs for **Claude Code, Cursor, VS Code, Windsurf, OpenCode, and Antigravity**.
     - Stores only SHA-256 token hashes and prefixes in `team.db` with `last_used_at` tracking; supports user self-revocation and instant administrator force-revocation.
   - **Secret Redaction & Unified Fail-Closed MCP Auditing**:
     - Connection passwords and SSH keys remain redacted from all MCP tool responses; every tool call and SQL/NoSQL statement executed via `/mcp` is attributed to `mcp:<token_id>` and recorded in the Fail-Closed SHA-256 audit chain.

---

## Interface Tour

### 1. Separation-of-Duties Directory, 5-Action RBAC Matrix & Temporary JIT Grants

Manage `admin`, `auditor`, and `member` accounts alongside user/group MCP tiers on the left, while toggling differentiated **per-database × 5-action (`Query` / `DML` / `DDL` / `Export` / `Admin`)** switches and **time-bounded JIT deadlines (`Permanent` / `1h` / `4h` / `24h` / `7d` / `Custom`)** on the right:

<p align="center">
  <img src="docs/screenshots/02-user-db-matrix.en.png" alt="Master-detail user directory, per-database 5-action permission matrix, and expiring JIT grants" width="100%" />
</p>

### 2. Member SQL Workbench, Anti-Screenshot Watermark & Real-Time Gateway Interception

When signed in as a `member`, host-level administration entry points (New Connection, Driver Store, Plugin Center, Backups, Tunnels) are automatically hidden and a subtle **tamper-resistant brick-wall identity watermark** protects the viewport; unauthorized `DELETE` / `DROP` statements are **blocked fail-closed at the gateway** and recorded to the SHA-256 audit chain:

<p align="center">
  <img src="docs/screenshots/03-member-workbench.en.png" alt="Member SQL workbench with subtle screen watermark, converged toolbar, and real-time audit gateway interception" width="100%" />
</p>

### 3. Dual-Space SQL Library, JIT Renewal, Watermark Policy & Personal MCP Setup

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/03b-member-workbench-grid.en.png" alt="Modern data grid and dual-space personal/team SQL library" width="100%" /><br />
      <sub><b>Data Grid &amp; Dual-Space SQL Library</b> · Private <i>My SQL</i> + RBAC-filtered <i>Team Shared</i> scripts</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/04-global-grants.en.png" alt="Global grants registry with JIT countdowns and one-click renewal" width="100%" /><br />
      <sub><b>Global Grants &amp; JIT Renewal</b> · Live countdowns, <code>+2h</code> / <code>+24h</code> extension &amp; expired cleanup</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/06-security-watermark.en.png" alt="Anti-screenshot screen watermark policy and live brick-wall preview" width="100%" /><br />
      <sub><b>Screen Watermark Policy</b> · Custom warning presets, density tiers &amp; live brick-wall preview</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/07-profile-mcp.en.png" alt="Personal effective DB authorizations and one-click MCP client setup" width="100%" /><br />
      <sub><b>My Access &amp; Personal MCP Tokens</b> · Scoped validity view &amp; one-click Claude Code / Cursor config</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/04b-active-sessions.en.png" alt="Active team sessions inspection and instant revocation" width="100%" /><br />
      <sub><b>Active Session Control</b> · Live client IP inspection &amp; one-click session revocation</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/05-login.en.png" alt="DBX Team multi-tenant login page" width="100%" /><br />
      <sub><b>Multi-Tenant Team Login</b> · Self-contained auth &amp; Apache-2.0 community notice</sub>
    </td>
  </tr>
</table>

---

## Comparison with Upstream DBX

| Dimension | Upstream `t8y2/dbx` | `DBX Team Edition` (`Tiath/dbx-team`) |
| :--- | :--- | :--- |
| **Primary Use Case** | Individual desktop client / single-user Web container | Shared team database gateway / enterprise multi-user access control |
| **Identity Model** | Single shared Web password | Built-in Users & Team Groups (`admin` / `auditor` / `member`) |
| **Connection Secrets** | Editable by any logged-in session | Admin-configured only; secrets & AI keys redacted for members |
| **Authorization** | Full access once authenticated | Connection + Database / Schema / Table whitelist + 5 action permissions (`query`/`dml`/`ddl`/`export`/`admin`) |
| **Temporary Access (JIT)** | Not supported | Per-grant / per-DB expiring deadlines (`1h`/`4h`/`24h`/`7d`/custom), instant cutoff & one-click renewal |
| **Screen Watermark** | Not supported | Tamper-resistant brick-wall Canvas watermark (`User` + `Client IP` + `Time` + custom text) |
| **Saved SQL & Workspace** | Single global workspace | Dual-space SQL Library (`My SQL` + DB-filtered `Team Shared`) & per-user chat/debug/layout isolation |
| **AI Assistant** | Single global AI config | Server-custodied shared Team AI models (RBAC-gated) + optional personal local BYOK models |
| **Execution Auditing** | User-mutable query history | Fail-Closed unified audit gateway (`audit.db` / PostgreSQL) + SHA-256 hash chain |
| **MCP AI Gateway** | Single shared global token with full connection access | User/Group MCP modes (`disabled`/`read_only`/`inherit`), personal `dbx_mcp_*` tokens, DB-scoped RBAC & SQL audit |
| **High Availability** | Single local SQLite process | Dual-mode: zero-dependency L1 SQLite or L2 K8s Active-Active HA (`PostgreSQL` + `S3/MinIO` + Helm) |
| **Host Admin Boundary** | All settings tabs open | Non-admin users locked out of Drivers, Plugins, Backups, Tunnels & global MCP settings |
| **Versioning** | `v0.6.86` | `v0.6.86-team.2` (tracks upstream driver baseline explicitly) |

---

## 30-Second Quick Start (Docker Compose)

### Option 1: Multi-Arch Container (`linux/amd64` & `linux/arm64`)

Use [`deploy/docker-compose.team.yml`](deploy/docker-compose.team.yml) or save the following `docker-compose.yml`:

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

Start the service:

```bash
docker compose up -d
```

Open `http://<server-ip>:4224`, sign in as `admin`, and open **Team & Audit** from the top toolbar to create team members, groups, and database permission grants.

> If `DBX_ADMIN_PASSWORD` is omitted on a fresh volume, the Web UI will present a one-time bootstrap screen to create the initial administrator account.

### Option 2: Standalone Linux Binary (No Docker Required)

Download the prebuilt archive (with embedded frontend assets) for `x86_64` or `aarch64` from [GitHub Releases](https://github.com/Tiath/dbx-team/releases):

```bash
tar -xzf dbx-team-v0.6.86-team.2-linux-x86_64.tar.gz
cd dbx-team-v0.6.86-team.2-linux-x86_64
DBX_ADMIN_PASSWORD='ChangeMe-StrongPassword!' ./dbx-team
```

### Option 3: Enterprise Kubernetes Multi-Replica HA Cluster (Helm, `PostgreSQL` + `S3 / MinIO`)

DBX Team Edition features a **dual-mode storage architecture**: when `DBX_CLUSTER_DATABASE_URL` is unset, it runs in zero-dependency single-binary / single-container SQLite mode; when `DBX_CLUSTER_DATABASE_URL` and `DBX_S3_*` are configured, it upgrades into **L2 Active-Active Kubernetes Cluster Mode**:

- **Shared PostgreSQL IAM & Gapless Multi-Pod SHA-256 Audit Chain**: Users, RBAC grants, sessions, personal MCP tokens, pre-login captchas, and the `audit_chain_head FOR UPDATE` serialized tamper-evident hash chain run directly against PostgreSQL, with Pod-scoped `audit_inflight` lease recovery.
- **Row-Level Config Replication & Live Pool Eviction**: Shared connection configs, AES-256-GCM credentials (encrypted with a shared `DBX_SECRET_KEY`), and global MCP settings replicate incrementally across Pods via PostgreSQL `LISTEN / NOTIFY` + ordered event cursors.
- **S3 / MinIO Exports & Leader-Elected Backups**: Web export downloads and scheduled database backups persist to S3 / MinIO, with PgBouncer-safe transactional lease leader election for scheduled backup execution.
- **Cloud-Native Probes & Zero-Downtime Rolling Updates**: Exposes `/healthz` and `/readyz` (with Fail-Closed DB verification and `SIGTERM` readiness pre-drain) alongside a production Helm Chart ([`deploy/helm/dbx-team`](deploy/helm/dbx-team)) preconfigured with Ingress sticky cookie affinity and `/mcp` `Authorization` consistent hashing.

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

> For local HA topology testing, [`deploy/docker-compose.team-ha.yml`](deploy/docker-compose.team-ha.yml) launches `PostgreSQL 16 + MinIO + 2x dbx-team` replicas in one command.

---

## Team MCP Gateway Setup (Claude Code / Cursor / VS Code)

DBX Team Edition exposes a built-in Streamable HTTP MCP endpoint (`/mcp`) governed by Team IAM and the unified audit gateway:

1. **Enable the `/mcp` HTTP Listener (`admin`)**
   - In **Settings → MCP**, enable the Web MCP HTTP endpoint and configure the **Allowed Hosts** list (e.g., `dbx.example.com, 127.0.0.1:4224`) for DNS-rebinding protection; **or** configure it declaratively via `DBX_WEB_MCP_ENABLED=1` and `DBX_WEB_MCP_ALLOWED_HOSTS`.
2. **Assign User or Group MCP Permissions (`admin`)**
   - Open **Team & Audit → Users** (or **Groups**) and set the target user or group's MCP mode to **Read-only (`read_only`)** or **Follow User Perms (`inherit`)**.
3. **Generate a Personal Token & Connect Your AI Client (`member` / `admin`)**
   - Open **Team & Audit → My Access**, generate a labeled personal token (`dbx_mcp_...`, shown in plaintext once), and click **Client Setup Config** to copy ready-to-use snippets for **Claude Code**, **Cursor**, **VS Code**, **Windsurf**, **OpenCode**, or **Antigravity**:

```json
{
  "mcpServers": {
    "dbx": {
      "type": "http",
      "url": "http://<server-ip>:4224/mcp",
      "headers": {
        "Authorization": "Bearer ${DBX_MCP_TOKEN}"
      }
    }
  }
}
```

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DBX_TEAM_MODE` | `1` (in container) | Enables multi-tenant IAM, secret isolation, and the unified audit gateway |
| `DBX_PORT` | `4224` | HTTP listen port |
| `DBX_ADMIN_USER` | `admin` | Bootstrap administrator username on initial startup |
| `DBX_ADMIN_PASSWORD` | *(empty — interactive setup)* | Bootstrap administrator password when initializing a fresh data volume |
| `DBX_DATA_DIR` | `/app/data` | Directory storing application data (`dbx.db`) and IAM store (`team.db`) |
| `DBX_AUDIT_DIR` | `/app/audit` | Dedicated directory storing the hash-chained audit database (`audit.db`) |
| `DBX_BACKUP_ROOT` | `/app/backups` | Storage root for scheduled server-side database backups |
| `DBX_AUDIT_LEVEL` | `execution` | `execution` (auth, SQL/NoSQL executions, exports) or `full` (includes metadata probes) |
| `DBX_SESSION_TTL_HOURS` | `12` | Maximum session lifetime in hours |
| `DBX_SESSION_IDLE_MINUTES` | `60` | Session idle timeout in minutes |
| `DBX_WEB_COOKIE_SECURE` | `0` | Set to `1` behind an HTTPS reverse proxy to enforce `Secure` session cookies |
| `DBX_PUBLIC_BASE_PATH` | `/` | Optional URL path prefix when hosted under a reverse-proxy subpath |
| `DBX_WEB_MCP_ENABLED` | *(unset — Web UI managed)* | Optional declarative toggle (`1` / `0`) to manage and lock the `/mcp` HTTP endpoint via environment |
| `DBX_WEB_MCP_ALLOWED_HOSTS` | *(empty)* | Comma-separated `Host` allowlist required when `DBX_WEB_MCP_ENABLED=1` (e.g., `dbx.example.com,127.0.0.1:4224`) |
| `DBX_WEB_MCP_ALLOWED_ORIGINS` | *(empty)* | Optional comma-separated `Origin` allowlist for browser-based MCP clients |
| `DBX_TEAM_UPDATE_REPO` | `Tiath/dbx-team` | GitHub repository queried by administrators for Team Edition release checks |
| `DBX_CLUSTER_DATABASE_URL` | *(unset — SQLite mode)* | PostgreSQL URI enabling L2 multi-replica cluster mode (`postgres://user:pass@host:5432/db`) |
| `DBX_SECRET_KEY` | *(auto-file in SQLite mode)* | **Required in cluster mode**: shared master passphrase/key across all Pods for AES-256-GCM credentials |
| `DBX_POD_ID` | `$HOSTNAME` | Pod identity prefix for distributed leases, event bus, and `audit_inflight` crash recovery |
| `DBX_S3_ENDPOINT` | *(AWS S3 default)* | Custom S3-compatible endpoint URL (e.g., `http://minio.minio.svc:9000`) |
| `DBX_S3_BUCKET` | *(unset)* | S3 / MinIO bucket storing cross-Pod Web export downloads and scheduled backup archives |
| `DBX_S3_ACCESS_KEY_ID` | *(unset)* | S3 / MinIO Access Key ID (also supports `DBX_S3_ACCESS_KEY_ID_FILE`) |
| `DBX_S3_SECRET_ACCESS_KEY` | *(unset)* | S3 / MinIO Secret Access Key (also supports `DBX_S3_SECRET_ACCESS_KEY_FILE`) |
| `DBX_S3_FORCE_PATH_STYLE` | `1` (when endpoint set) | Force path-style S3 addressing (`endpoint/bucket/key`, recommended for MinIO) |
| `DBX_SHUTDOWN_TIMEOUT_SECS` | `30` (in Team mode) | Maximum graceful drain window in seconds on `SIGTERM` |
| `DBX_READINESS_DRAIN_DELAY_MS` | `2000` (in Cluster mode) | Pre-shutdown window where `/readyz` returns `503` so K8s Ingress drains traffic cleanly |

---

## Versioning & Upstream Synchronization

- **Version Scheme**: `v<upstream-baseline>-team.<revision>` (e.g., `v0.6.86-team.2`), making both the upstream database driver baseline and the Team Edition iteration immediately clear.
- **Release History**: See [`CHANGELOG.md`](CHANGELOG.md) and [GitHub Releases](https://github.com/Tiath/dbx-team/releases) for per-version feature highlights and upgrade notes.
- **Branch Strategy**:
  - `main`: Default primary branch for DBX Team Edition releases and continuous development.
  - `upstream-main`: Mirrors upstream `https://github.com/t8y2/dbx.git` (`main`). Because Team IAM and the audit gateway live in isolated `team/` modules (`crates/dbx-core/src/team/`, `crates/dbx-web/src/team/`, `apps/desktop/src/components/team/`), upstream driver and editor improvements are synchronized via `./scripts/sync-upstream.sh` (history-free 3-way vendor merge tracked by `.upstream-baseline`; pass `--check` for a non-destructive conflict preview), keeping `main`'s commit graph clean and self-contained.

---

## License & Acknowledgments

Distributed under the **[Apache License, Version 2.0](LICENSE)**. Upstream attribution notices are preserved in [`NOTICE`](NOTICE).

Special thanks to **[t8y2/dbx](https://github.com/t8y2/dbx)** and all upstream contributors for building the foundational cross-database workbench.
