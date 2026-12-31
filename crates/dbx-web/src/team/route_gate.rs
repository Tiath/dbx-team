// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use axum::http::Method;
use dbx_core::team::TeamRole;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteCapability {
    /// Unauthenticated bootstrap endpoints (`/api/auth/login`, `/api/auth/check`, `/api/auth/setup`, `/api/auth/captcha`, `/api/ping`).
    Public,
    /// Accessible by any authenticated user (`admin`, `auditor`, `member`).
    AuthenticatedAny,
    /// Accessible by `admin` and `auditor` (global audit verification & export).
    AuditViewer,
    /// Accessible by `admin` and `member` (actual DB/connection access is further enforced by `dbx-core` IAM + Audit).
    DatabaseMember,
    /// Data export & file download endpoints (`admin` or `member` with `export` permission enforced at handler/core).
    ExportMember,
    /// Strictly `admin` only (connection configuration, credentials, IAM management, plugins, JDBC, SSH, global settings).
    AdminOnly,
}

impl RouteCapability {
    pub fn allows_role(self, role: TeamRole) -> bool {
        match self {
            Self::Public | Self::AuthenticatedAny => true,
            Self::AuditViewer => role.can_view_all_audit(),
            Self::DatabaseMember | Self::ExportMember => role.can_access_databases(),
            Self::AdminOnly => role.is_admin(),
        }
    }
}

/// Classify an API suffix (without leading `/api/`) and HTTP method into a `RouteCapability`.
/// Uses a default-deny fallback (`AdminOnly` or `None` -> denied for non-admins, and unknown
/// paths return `None` -> rejected with 403 for all roles until explicitly registered).
pub fn classify_api_route(method: &Method, suffix: &str) -> Option<RouteCapability> {
    let path = suffix.trim_matches('/');
    if path.is_empty() {
        return None;
    }

    // 1. Bootstrap & public health endpoints
    if matches!(path, "auth/login" | "auth/setup" | "auth/check" | "auth/captcha" | "ping" | "healthz" | "readyz") {
        return Some(RouteCapability::Public);
    }

    // 2. Session self-service
    if matches!(path, "auth/logout" | "auth/change-password") {
        return Some(RouteCapability::AuthenticatedAny);
    }

    // 3. Team IAM & Unified Audit Gateway endpoints
    if path.starts_with("team/") || path == "team" {
        return match path {
            "team/me"
            | "team/my-grants"
            | "team/connections-summary"
            | "team/audit/events"
            | "team/audit/facets"
            | "team/mcp/my-tokens" => Some(RouteCapability::AuthenticatedAny),
            "team/watermark" => match *method {
                Method::GET => Some(RouteCapability::AuthenticatedAny),
                _ => Some(RouteCapability::AdminOnly),
            },
            _ if path.starts_with("team/mcp/my-tokens/") => Some(RouteCapability::AuthenticatedAny),
            "team/audit/verify" | "team/audit/export" => Some(RouteCapability::AuditViewer),
            _ if path.starts_with("team/users")
                || path.starts_with("team/groups")
                || path.starts_with("team/grants")
                || path.starts_with("team/masking/")
                || path.starts_with("team/sessions")
                || path.starts_with("team/mcp/tokens")
                || path.starts_with("team/connections/") =>
            {
                Some(RouteCapability::AdminOnly)
            }
            _ => None,
        };
    }

    // 4. Read-only shell bootstrap & personal UI/cache endpoints needed for App.vue to render for all roles (including Auditor)
    if path.starts_with("tab-runtime-cache")
        || path == "layout/sidebar"
        || path == "app-settings/pinned-tree-node-ids"
        || path.starts_with("state/")
    {
        return Some(RouteCapability::AuthenticatedAny);
    }
    if *method == Method::GET
        && (matches!(
            path,
            "version"
                | "changelog"
                | "changelog/index"
                | "system/fonts"
                | "migration/status"
                | "layout/table-vgroups"
                | "app-settings/web-capabilities"
                | "app-settings/appearance"
                | "app-settings/desktop"
                | "app-settings/security"
                | "app-settings/max-agent-turns"
                | "app-settings/history-retention-limit"
                | "app-settings/max-retries"
                | "app-settings/sql-file-upload-max-bytes"
                | "plugins"
                | "plugins/active"
                | "plugins/events"
                | "agents/installed"
                | "agents/installed-local"
                | "jdbc/drivers"
                | "jdbc/plugin/status"
                | "connection/list"
                | "connection/liveness-events"
                | "connection/idle-closed-events"
                | "ai/config"
                | "ai/configs"
                | "ai/provider-configs"
                | "ai/web-search-config"
                | "ai/web-search-status"
                | "ai/chat-selection"
                | "prompt-templates"
                | "prompt-templates/global-instructions"
                | "saved-sql"
                | "history"
                | "task-runs"
                | "events"
        ) || path.starts_with("changelog/releases/")
            || path.starts_with("events/")
            || path.starts_with("agents/installed/")
            || path.starts_with("saved-sql/")
            || path.starts_with("history/")
            || path.starts_with("task-runs/")
            || path.contains("/ui")
            || path.contains("/assets/"))
    {
        return Some(RouteCapability::AuthenticatedAny);
    }

    // Pure stateless SQL dialect / syntax / completion helpers
    if path.starts_with("dialect/") {
        return Some(RouteCapability::AuthenticatedAny);
    }

    // 5. High-risk server-level & connection-configuration endpoints -> AdminOnly
    // Ordinary members MUST NOT create/edit/delete/probe connections, decrypt credentials,
    // manage SSH tunnels, install plugins/JDBC/agents, configure AI keys, or alter global settings.
    if matches!(
        path,
        "connection/save"
            | "connection/test"
            | "connection/test-info"
            | "connection/parameters"
            | "connection/test-ssh-tunnel"
            | "connection/change-expired-password"
            | "connection/write-unlock"
            | "connection/write-unlock/lock"
            | "connection/mcp/add"
            | "connection/mcp/update"
            | "connection/mcp/duplicate"
            | "connection/mcp/remove"
            | "mq/test-connection"
            | "nacos/test-connection"
            | "app-settings/config/decrypt"
    ) || path.starts_with("connection/salesforce")
        || path.starts_with("salesforce/")
        || path.starts_with("tunnel-profiles")
        || path.starts_with("ssh/")
        || path.starts_with("plugins/")
        || path == "plugins"
        || path.starts_with("plugin/data/grant")
        || path.starts_with("jdbc/")
        || path.starts_with("agents/")
        || path.starts_with("cloud-sync/")
        || path.starts_with("update/")
        || path.starts_with("migration/")
        || path.starts_with("database-backups")
        || path.starts_with("native-jobs/")
        || path.starts_with("app-settings/")
        || path.starts_with("mcp-policy")
        || path.starts_with("prompt-templates")
        || path.starts_with("prompt-template")
        || path.starts_with("layout/table-vgroups")
    {
        return Some(RouteCapability::AdminOnly);
    }

    // AI provider configuration is AdminOnly; AI chat usage & tool approval (if configured by admin) is DatabaseMember
    if path.starts_with("ai/") {
        if matches!(
            path,
            "ai/conversation"
                | "ai/conversations"
                | "ai/complete"
                | "ai/stream"
                | "ai/agent-stream"
                | "ai/cancel-stream"
                | "ai/tool-approval"
                | "ai/models"
                | "ai/model-effort"
                | "ai/chat-selection"
        ) || path.starts_with("ai/conversation/")
            || path.starts_with("ai/runs")
        {
            return Some(RouteCapability::DatabaseMember);
        }
        return Some(RouteCapability::AdminOnly);
    }

    // 6. Export & file download endpoints -> ExportMember
    if path.starts_with("export/")
        || path.starts_with("table-export/")
        || path.starts_with("text-export/")
        || path.starts_with("database-export/")
        || path.starts_with("query-result-export/")
        || path.starts_with("query/export")
        || path.starts_with("query/snapshot-export")
        || path.starts_with("query/large-value/download")
        || path.starts_with("query/large-value/prepare-download")
        || path.starts_with("mongo/dump")
        || path.starts_with("mongo/export")
        || path == "document-store/download-gridfs-file"
    {
        return Some(RouteCapability::ExportMember);
    }

    // 7. Authorized database usage & personal workspace state -> DatabaseMember
    // (Further checked against connection/database/action grants and audited in `dbx-core`!)
    if matches!(
        path,
        "connection/connect"
            | "connection/connect-info"
            | "connection/disconnect"
            | "connection/close-database"
            | "connection/database-info"
            | "connection/database-info/save"
            | "connection/write-unlock/state"
            | "connection/final-proxy-port"
            | "connection/check-health"
            | "connection/is-open"
            | "connection/prewarm"
            | "connection/identifier-quote"
            | "connection/session-credential-status"
            | "connection/forget-session-credential"
            | "connection/replace-nacos-session-credential"
            | "connection/session-credential/forget"
            | "connection/session-credential/nacos"
    ) || path.starts_with("query/")
        || path.starts_with("schema/")
        || path.starts_with("schema-cache/")
        || path.starts_with("schema-diff/")
        || path.starts_with("data-compare/")
        || path.starts_with("redis/")
        || path.starts_with("mongo/")
        || path.starts_with("document-store/")
        || path.starts_with("document/")
        || path.starts_with("import/")
        || path.starts_with("table-import/")
        || path.starts_with("sql-file/")
        || path.starts_with("transfer/")
        || path.starts_with("history")
        || path.starts_with("saved-sql")
        || path.starts_with("tab-runtime-cache")
        || path.starts_with("task-runs")
        || path.starts_with("task-history")
        || path.starts_with("state/")
        || path.starts_with("events/")
        || path.starts_with("plugin/")
        || path.starts_with("consul/")
        || path.starts_with("etcd/")
        || path.starts_with("zookeeper/")
        || path.starts_with("hbase/")
        || path.starts_with("nacos/")
        || path.starts_with("mq/")
        || path.starts_with("vector/")
        || path.starts_with("pl-debug/")
        || path.starts_with("pl-routine/")
        || path.starts_with("docs/")
    {
        return Some(RouteCapability::DatabaseMember);
    }

    // Default-Deny for any unknown or unclassified route!
    None
}

/// Explicit Data-Masking Security Policy for every HTTP API route in `dbx-web`.
/// Any route returning `None` is rejected `403 Forbidden` Fail-Closed in Team Mode,
/// ensuring newly added future endpoints can never silently bypass dynamic data masking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDataPolicy {
    /// Route handles only auth, IAM, audit logs, schema DDL metadata, configuration, or task/session state (no business table/document values).
    NoBusinessData,
    /// Route reads or exports business rows, LOBs, or JSON documents that pass through `dbx-core` dynamic masking & AST lineage gates.
    MaskedAtCore,
    /// Route executes opaque native dumps, whole-table diff/transfer, or procedural debuggers that Fail-Closed when sensitive rules apply above clearance.
    RequiresFullClearanceWhenSensitive,
}

pub fn classify_route_data_policy(method: &Method, suffix: &str) -> Option<RouteDataPolicy> {
    let path = suffix.trim_matches('/');
    // First require a valid registered RouteCapability (unknown routes remain None -> Fail-Closed 403).
    let cap = classify_api_route(method, path)?;

    // 1. Opaque native dumps, whole-table transfers/diffs, and interactive procedural debuggers
    //    cannot perform SQL AST projection masking and MUST enforce Fail-Closed full clearance when sensitive rules apply.
    if path.starts_with("database-export/")
        || path.starts_with("mongo/dump")
        || path.starts_with("mongo/export")
        || path == "document-store/download-gridfs-file"
        || path.starts_with("data-compare/")
        || path.starts_with("transfer/")
        || path.starts_with("pl-debug/")
        || path.starts_with("pl-routine/")
    {
        return Some(RouteDataPolicy::RequiresFullClearanceWhenSensitive);
    }

    // 2. Business data read / query / export / AI tool / KV & MQ endpoints whose payloads
    //    funnel through `dbx-core` dynamic masking, LOB handle tracking, or JSON document masking.
    if path.starts_with("query/")
        || path.starts_with("table-export/")
        || path.starts_with("query-result-export/")
        || path.starts_with("export/")
        || path.starts_with("text-export/")
        || path.starts_with("mongo/")
        || path.starts_with("document-store/")
        || path.starts_with("document/")
        || path.starts_with("vector/")
        || path.starts_with("redis/")
        || path.starts_with("consul/")
        || path.starts_with("etcd/")
        || path.starts_with("zookeeper/")
        || path.starts_with("hbase/")
        || path.starts_with("nacos/")
        || path.starts_with("mq/")
        || path.starts_with("import/")
        || path.starts_with("table-import/")
        || path.starts_with("sql-file/")
        || path == "plugin/data/query"
        || path.starts_with("tab-runtime-cache")
        || (path.starts_with("ai/") && cap == RouteCapability::DatabaseMember)
    {
        return Some(RouteDataPolicy::MaskedAtCore);
    }

    // 3. Remaining authenticated/public/admin/schema/DDL/task-metadata endpoints carry no business table rows.
    Some(RouteDataPolicy::NoBusinessData)
}

#[cfg(test)]
mod tests {
    use super::{classify_api_route, classify_route_data_policy, RouteCapability, RouteDataPolicy};
    use axum::http::Method;
    use dbx_core::team::TeamRole;

    #[test]
    fn route_gate_denies_unknown_routes_by_default() {
        assert_eq!(classify_api_route(&Method::POST, "unregistered/secret-backdoor"), None);
        assert_eq!(classify_api_route(&Method::GET, ""), None);
    }

    #[test]
    fn route_gate_locks_connection_mutations_and_plugins_to_admin() {
        let admin_routes = [
            (Method::POST, "connection/save"),
            (Method::POST, "connection/test"),
            (Method::POST, "connection/test-ssh-tunnel"),
            (Method::POST, "app-settings/config/decrypt"),
            (Method::POST, "plugins/install"),
            (Method::POST, "jdbc/plugin/install"),
            (Method::POST, "agents/install"),
            (Method::GET, "ssh/config-hosts"),
            (Method::GET, "app-settings/mcp-http-status"),
            (Method::GET, "app-settings/mcp-policy"),
            (Method::GET, "app-settings/web-login-captcha"),
            (Method::GET, "plugins/repositories"),
            (Method::GET, "update/check"),
            (Method::POST, "team/users"),
            (Method::POST, "team/grants"),
            (Method::GET, "team/masking/policy"),
            (Method::PUT, "team/masking/policy"),
            (Method::GET, "team/masking/rules"),
            (Method::POST, "team/masking/rules"),
            (Method::DELETE, "team/masking/rules/rule-1"),
            (Method::GET, "team/mcp/tokens"),
            (Method::DELETE, "team/mcp/tokens/tok-1"),
            (Method::GET, "team/connections/conn-1/databases"),
            (Method::GET, "team/connections/conn-1/objects"),
            (Method::PUT, "prompt-templates/global-instructions"),
            (Method::POST, "prompt-templates"),
            (Method::DELETE, "prompt-templates/tpl-1"),
            (Method::POST, "layout/table-vgroups"),
            (Method::DELETE, "layout/table-vgroups/connection/conn-1"),
        ];
        for (method, path) in admin_routes {
            let cap = classify_api_route(&method, path).expect(path);
            assert_eq!(cap, RouteCapability::AdminOnly, "{method} {path}");
            assert!(cap.allows_role(TeamRole::Admin));
            assert!(!cap.allows_role(TeamRole::Member));
            assert!(!cap.allows_role(TeamRole::Auditor));
        }
    }

    #[test]
    fn route_gate_blocks_auditor_from_database_execution_while_allowing_audit_verification() {
        let exec_cap = classify_api_route(&Method::POST, "query/execute").unwrap();
        assert!(exec_cap.allows_role(TeamRole::Member));
        assert!(!exec_cap.allows_role(TeamRole::Auditor));

        let verify_cap = classify_api_route(&Method::GET, "team/audit/verify").unwrap();
        assert!(verify_cap.allows_role(TeamRole::Auditor));
        assert!(verify_cap.allows_role(TeamRole::Admin));
        assert!(!verify_cap.allows_role(TeamRole::Member));

        for path in [
            "team/connections-summary",
            "team/audit/facets",
            "team/mcp/my-tokens",
            "team/mcp/my-tokens/tok-1",
            "layout/sidebar",
            "layout/table-vgroups",
            "app-settings/pinned-tree-node-ids",
            "prompt-templates",
            "prompt-templates/global-instructions",
        ] {
            let cap = classify_api_route(&Method::GET, path).expect(path);
            assert_eq!(cap, RouteCapability::AuthenticatedAny, "GET {path}");
            assert!(cap.allows_role(TeamRole::Admin));
            assert!(cap.allows_role(TeamRole::Auditor));
            assert!(cap.allows_role(TeamRole::Member));
        }

        for path in ["layout/sidebar", "app-settings/pinned-tree-node-ids"] {
            let cap = classify_api_route(&Method::POST, path).expect(path);
            assert_eq!(cap, RouteCapability::AuthenticatedAny, "POST {path}");
        }

        for path in ["ai/tool-approval", "ai/models", "ai/model-effort"] {
            let cap = classify_api_route(&Method::POST, path).expect(path);
            assert_eq!(cap, RouteCapability::DatabaseMember, "POST {path}");
            assert!(cap.allows_role(TeamRole::Admin));
            assert!(cap.allows_role(TeamRole::Member));
            assert!(!cap.allows_role(TeamRole::Auditor));
        }

        for path in [
            "document-store/list-databases",
            "document-store/list-collections",
            "document-store/find-documents",
            "document-store/count-documents",
            "document-store/dynamodb-describe-table",
            "document-store/elasticsearch-count-documents",
            "document-store/elasticsearch/index-metadata",
            "document-store/elasticsearch/documents/delete-all",
            "document-store/insert-document",
            "document-store/update-document",
            "document-store/delete-document",
            "document-store/meilisearch/search",
            "connection/forget-session-credential",
            "connection/replace-nacos-session-credential",
        ] {
            let cap = classify_api_route(&Method::POST, path).expect(path);
            assert_eq!(cap, RouteCapability::DatabaseMember, "POST {path}");
            assert!(cap.allows_role(TeamRole::Admin));
            assert!(cap.allows_role(TeamRole::Member));
            assert!(!cap.allows_role(TeamRole::Auditor));
        }

        let gridfs_dl = classify_api_route(&Method::POST, "document-store/download-gridfs-file").unwrap();
        assert_eq!(gridfs_dl, RouteCapability::ExportMember);
        assert!(gridfs_dl.allows_role(TeamRole::Admin));
        assert!(gridfs_dl.allows_role(TeamRole::Member));
        assert!(!gridfs_dl.allows_role(TeamRole::Auditor));
    }

    fn sample_path_from_route_pattern(raw_path: &str) -> String {
        let mut out = String::new();
        let mut chars = raw_path.trim_matches('/').chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '{' {
                let is_wildcard = chars.peek() == Some(&'*');
                for c in chars.by_ref() {
                    if c == '}' {
                        break;
                    }
                }
                out.push_str(if is_wildcard { "sub/path" } else { "sample-id" });
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn extract_mounted_routes(source: &str) -> Vec<(Method, String)> {
        let test_mod_pos = source.find("#[cfg(test)]\nmod tests").or_else(|| source.find("#[cfg(test)]\r\nmod tests"));
        let prod_src = test_mod_pos.map_or(source, |idx| &source[..idx]);
        let needle = ".route(";
        let mut results = Vec::new();
        let mut search_from = 0;
        while let Some(rel) = prod_src[search_from..].find(needle) {
            let args_start = search_from + rel + needle.len();
            let rest = prod_src[args_start..].trim_start();
            search_from = args_start;
            let Some(after_quote) = rest.strip_prefix('"') else {
                continue;
            };
            let Some(end_quote) = after_quote.find('"') else {
                continue;
            };
            let raw_path = &after_quote[..end_quote];
            let after_path = &after_quote[end_quote + 1..];
            let Some(comma_idx) = after_path.find(',') else {
                continue;
            };
            let handler_start = &after_path[comma_idx + 1..];
            let mut depth: i32 = 1;
            let mut in_str = false;
            let mut escape = false;
            let mut end_idx = handler_start.len();
            for (idx, ch) in handler_start.char_indices() {
                if in_str {
                    if escape {
                        escape = false;
                    } else if ch == '\\' {
                        escape = true;
                    } else if ch == '"' {
                        in_str = false;
                    }
                    continue;
                }
                match ch {
                    '"' => in_str = true,
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = idx;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if !raw_path.starts_with('/') {
                continue;
            }
            let handler_expr = &handler_start[..end_idx];
            let mut found_any = false;
            for (kw, method) in [
                ("get(", Method::GET),
                ("post(", Method::POST),
                ("put(", Method::PUT),
                ("delete(", Method::DELETE),
                ("patch(", Method::PATCH),
            ] {
                let mut start = 0;
                while let Some(pos) = handler_expr[start..].find(kw) {
                    let abs = start + pos;
                    let prev_ok = abs == 0
                        || (!handler_expr.as_bytes()[abs - 1].is_ascii_alphanumeric()
                            && handler_expr.as_bytes()[abs - 1] != b'_');
                    if prev_ok {
                        results.push((method.clone(), raw_path.to_string()));
                        found_any = true;
                        break;
                    }
                    start = abs + kw.len();
                }
            }
            if !found_any {
                results.push((Method::GET, raw_path.to_string()));
            }
        }
        results
    }

    #[test]
    fn every_mounted_web_api_route_is_explicitly_classified() {
        let sources = [
            ("main.rs", include_str!("../main.rs")),
            ("routes/pl_debug.rs", include_str!("../routes/pl_debug.rs")),
            ("team/mod.rs", include_str!("mod.rs")),
        ];
        let mut checked = 0usize;
        let mut unclassified = Vec::new();
        let mut unclassified_data_policy = Vec::new();
        for (file, src) in sources {
            for (method, raw_path) in extract_mounted_routes(src) {
                let sample_path = sample_path_from_route_pattern(&raw_path);
                checked += 1;
                if classify_api_route(&method, &sample_path).is_none() {
                    unclassified.push(format!("[{file}] {method} {raw_path} (tested as '{sample_path}')"));
                }
                if classify_route_data_policy(&method, &sample_path).is_none() {
                    unclassified_data_policy.push(format!("[{file}] {method} {raw_path} (tested as '{sample_path}')"));
                }
            }
        }
        assert!(checked >= 850, "expected to scan all mounted web API routes, only found {checked}");
        assert!(
            unclassified.is_empty(),
            "Found {} mounted web API route(s) missing from classify_api_route (would 403 even for admin):\n{}",
            unclassified.len(),
            unclassified.join("\n")
        );
        assert!(
            unclassified_data_policy.is_empty(),
            "Found {} mounted web API route(s) missing from classify_route_data_policy:\n{}",
            unclassified_data_policy.len(),
            unclassified_data_policy.join("\n")
        );

        assert_eq!(classify_route_data_policy(&Method::POST, "query/execute"), Some(RouteDataPolicy::MaskedAtCore));
        assert_eq!(
            classify_route_data_policy(&Method::POST, "table-export/start"),
            Some(RouteDataPolicy::MaskedAtCore)
        );
        assert_eq!(
            classify_route_data_policy(&Method::POST, "database-export/start"),
            Some(RouteDataPolicy::RequiresFullClearanceWhenSensitive)
        );
        assert_eq!(
            classify_route_data_policy(&Method::POST, "transfer/start"),
            Some(RouteDataPolicy::RequiresFullClearanceWhenSensitive)
        );
        assert_eq!(
            classify_route_data_policy(&Method::POST, "data-compare/prepare-from-tables"),
            Some(RouteDataPolicy::RequiresFullClearanceWhenSensitive)
        );
        assert_eq!(
            classify_route_data_policy(&Method::GET, "team/masking/policy"),
            Some(RouteDataPolicy::NoBusinessData)
        );
        assert_eq!(classify_route_data_policy(&Method::POST, "unknown/unregistered"), None);
    }

    #[test]
    fn team_release_changelog_preserves_fenced_code_blocks_and_cli_flags() {
        let body = "\
## DBX Team Edition v0.6.84-team.5.2

Enterprise multi-tenant IAM built on `v0.6.84`.

### 本次更新亮点 / What's New

- **路由网关修复**：修正 `/api/document-store/*` 匹配规则。

### 1. Single-Node Quick Start

```bash
curl -fsSLO https://github.com/Tiath/dbx-team/releases/download/v0.6.84-team.5.2/docker-compose.yml
DBX_ADMIN_PASSWORD='ChangeMe!' docker compose up -d
```

### 2. Kubernetes HA

```bash
helm upgrade --install dbx-team ./deploy/helm/dbx-team \\
  -n dbx-team --create-namespace \\
  --set mode=cluster --set replicaCount=2
```

- **Multi-Arch Image**: `ghcr.io/tiath/dbx-team:0.6.84-team.5.2`
";

        let parsed = crate::routes::update::parse_team_release_changelog(
            "v0.6.84-team.5.2".to_string(),
            Some("DBX Team Edition v0.6.84-team.5.2".to_string()),
            Some("2026-12-24T07:41:01Z".to_string()),
            Some(body.to_string()),
        );

        assert_eq!(parsed.release.date, "2026-12-24");
        let md = parsed.markdown.expect("markdown should be populated");
        assert!(!md.starts_with("## DBX Team Edition"), "redundant top title should be stripped");
        assert!(md.contains("```bash\ncurl -fsSLO"));
        assert!(md.contains("  -n dbx-team --create-namespace \\\n  --set mode=cluster"));

        assert_eq!(parsed.release.sections.len(), 2);
        assert_eq!(parsed.release.sections[0].title, "本次更新亮点 / What's New");
        assert_eq!(parsed.release.sections[0].items.len(), 1);
        assert_eq!(parsed.release.sections[1].title, "2. Kubernetes HA");
        assert_eq!(parsed.release.sections[1].items.len(), 1);
        for sec in &parsed.release.sections {
            for item in &sec.items {
                assert!(!item.title.starts_with("```"), "fenced code markers must not leak into bullet items");
                assert!(!item.title.contains("set mode=cluster"), "CLI flags inside fences must not become bullets");
            }
        }
    }
}
