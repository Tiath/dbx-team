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
            | "connection/session-credential/forget"
            | "connection/session-credential/nacos"
    ) || path.starts_with("query/")
        || path.starts_with("schema/")
        || path.starts_with("schema-cache/")
        || path.starts_with("schema-diff/")
        || path.starts_with("data-compare/")
        || path.starts_with("redis/")
        || path.starts_with("mongo/")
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
        || path.starts_with("docs/")
    {
        return Some(RouteCapability::DatabaseMember);
    }

    // Default-Deny for any unknown or unclassified route!
    None
}

#[cfg(test)]
mod tests {
    use super::{classify_api_route, RouteCapability};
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
            (Method::GET, "team/mcp/tokens"),
            (Method::DELETE, "team/mcp/tokens/tok-1"),
            (Method::GET, "team/connections/conn-1/databases"),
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
    }
}
