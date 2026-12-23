// Modified by Tiath for DBX Team Edition
//! Service-layer functions for message queue admin operations. These `*_core`
//! functions are shared by both the desktop command layer
//! (`src-tauri/src/commands/mq_cmd.rs`) and the web route layer
//! (`crates/dbx-web/src/routes/mq.rs`), keeping the business logic unified.
//!
//! Mirrors the pattern used by `agent_kv::*_core`.

use crate::connection::AppState;
use crate::db::agent_driver::AgentLaunchSpec;
use crate::mq::config::MqAdminConfig;
use crate::mq::token::sign_pulsar_token;
use crate::mq::types::*;
use crate::team::{team_audit_op, OperationPerm};
use chrono::{TimeZone, Utc};
use uuid::Uuid;

const MAX_PEEK_MESSAGES: u32 = 100;

fn mq_ns_auth_and_display(ns: &NamespaceRef) -> (Option<String>, String) {
    let raw = ns.namespace.trim();
    if raw.is_empty() || raw.starts_with('_') {
        (None, "*".to_string())
    } else {
        let display =
            if ns.tenant.trim().is_empty() || ns.tenant.starts_with('_') { raw.to_string() } else { ns.path() };
        (Some(raw.to_string()), display)
    }
}

fn mq_topic_auth_and_display(topic: &TopicRef) -> (Option<String>, String) {
    let raw_ns = topic.namespace.trim();
    let auth = (!raw_ns.is_empty() && !raw_ns.starts_with('_')).then(|| raw_ns.to_string());
    let display = if !raw_ns.is_empty() && !raw_ns.starts_with('_') {
        if topic.tenant.trim().is_empty() || topic.tenant.starts_with('_') {
            raw_ns.to_string()
        } else {
            format!("{}/{}", topic.tenant, raw_ns)
        }
    } else {
        topic.topic.clone()
    };
    (auth, display)
}

fn mq_policy_auth_and_display(scope: &PolicyScope) -> (Option<String>, String) {
    match scope {
        PolicyScope::Namespace { tenant, namespace } => {
            mq_ns_auth_and_display(&NamespaceRef { tenant: tenant.clone(), namespace: namespace.clone() })
        }
        PolicyScope::Topic { tenant, namespace, topic, persistent } => mq_topic_auth_and_display(&TopicRef {
            tenant: tenant.clone(),
            namespace: namespace.clone(),
            topic: topic.clone(),
            persistent: *persistent,
            ..Default::default()
        }),
    }
}

/// Test connectivity to the message queue admin endpoint. Successful MQ
/// adapters are cached so agent-backed systems do not cold-start on every
/// repeated test. Failed builds are not cached by the registry.
pub async fn mq_test_connection_core(state: &AppState, conn_id: &str) -> Result<MqClusterInfo, String> {
    let cfg = state.configs.read().await.get(conn_id).cloned().ok_or("Connection not found")?;
    if let Some(team) = state.team_runtime() {
        team.check_connection_pool_access(conn_id, Some(&cfg), None)?;
    }
    let mqc = state.mq_admin_config_for_connection(conn_id, &cfg).await?;
    let agent_launch = resolve_mq_agent_launch_spec(&mqc, state);
    let build = match state.mq_registry.get_or_build_config(conn_id, mqc, agent_launch).await {
        Ok(build) => build,
        Err(err) => {
            state.mq_registry.drop_connection(conn_id).await;
            return Err(err);
        }
    };
    match build.adapter.test_connection().await {
        Ok(info) => Ok(info),
        Err(err) => {
            state.mq_registry.drop_connection(conn_id).await;
            Err(err)
        }
    }
}

/// Convert the adapter's cluster probe into the common connection metadata
/// shown by the desktop and web connection views.
pub async fn mq_database_connection_info(
    state: &AppState,
    conn_id: &str,
) -> Result<Option<crate::models::connection::DatabaseConnectionInfo>, String> {
    let info = mq_test_connection_core(state, conn_id).await?;
    let product_name = match info.system_kind {
        MqSystemKind::Pulsar => "Pulsar",
        MqSystemKind::Kafka => "Kafka",
        MqSystemKind::RocketMq => "RocketMQ",
        MqSystemKind::RabbitMq => "RabbitMQ",
    };
    Ok(Some(crate::models::connection::DatabaseConnectionInfo {
        product_name: Some(product_name.to_string()),
        product_version: info.server_version,
        driver_name: Some("Message Queue Admin API".to_string()),
        ..Default::default()
    }))
}

// ---- Tenants ----

pub async fn mq_list_tenants_core(state: &AppState, conn_id: &str) -> Result<Vec<TenantInfo>, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Query,
        "MQ:LIST_TENANTS",
        "mq.listTenants()",
        "mq",
        "system_metadata",
        |items: &Vec<TenantInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_tenants().await
        },
    )
    .await
}

pub async fn mq_get_tenant_core(state: &AppState, conn_id: &str, name: &str) -> Result<TenantInfo, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        Some(name),
        OperationPerm::Query,
        "MQ:GET_TENANT",
        &format!("mq.getTenant('{name}')"),
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_tenant(name).await
        },
    )
    .await
}

pub async fn mq_create_tenant_core(
    state: &AppState,
    conn_id: &str,
    name: &str,
    cfg: TenantConfig,
) -> Result<(), String> {
    team_audit_op(
        state,
        conn_id,
        None,
        Some(name),
        OperationPerm::Admin,
        "MQ:CREATE_TENANT",
        &format!("mq.createTenant('{name}')"),
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Create tenant").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.create_tenant(name, cfg).await
        },
    )
    .await
}

pub async fn mq_update_tenant_core(
    state: &AppState,
    conn_id: &str,
    name: &str,
    cfg: TenantConfig,
) -> Result<(), String> {
    team_audit_op(
        state,
        conn_id,
        None,
        Some(name),
        OperationPerm::Admin,
        "MQ:UPDATE_TENANT",
        &format!("mq.updateTenant('{name}')"),
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Update tenant").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.update_tenant(name, cfg).await
        },
    )
    .await
}

pub async fn mq_delete_tenant_core(state: &AppState, conn_id: &str, name: &str, force: bool) -> Result<(), String> {
    team_audit_op(
        state,
        conn_id,
        None,
        Some(name),
        OperationPerm::Admin,
        "MQ:DELETE_TENANT",
        &format!("mq.deleteTenant('{name}', force={force})"),
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Delete tenant").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.delete_tenant(name, force).await
        },
    )
    .await
}

// ---- Namespaces ----

pub async fn mq_list_namespaces_core(
    state: &AppState,
    conn_id: &str,
    tenant: &str,
) -> Result<Vec<NamespaceInfo>, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        Some(tenant),
        OperationPerm::Query,
        "MQ:LIST_NAMESPACES",
        &format!("mq.listNamespaces('{tenant}')"),
        "mq",
        "system_metadata",
        |items: &Vec<NamespaceInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            let mut list = adapter.list_namespaces(tenant).await?;
            if let (Some(team), Some(principal)) = (state.team_runtime(), crate::team::current_principal()) {
                if !principal.is_system && principal.role != crate::team::TeamRole::Admin {
                    let access = team.iam.effective_access(
                        &principal.user_id,
                        principal.role,
                        crate::team::base_connection_id(conn_id),
                    )?;
                    if !access.all_databases {
                        list.retain(|item| {
                            item.namespace.starts_with('_')
                                || access.allows_listed_database(&item.namespace)
                                || access.allows_listed_database(&format!("{}/{}", item.tenant, item.namespace))
                        });
                    }
                }
            }
            Ok(list)
        },
    )
    .await
}

pub async fn mq_create_namespace_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    cfg: NamespaceConfig,
) -> Result<(), String> {
    let (_, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.createNamespace('{disp}')");
    team_audit_op(
        state,
        conn_id,
        None,
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:CREATE_NAMESPACE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Create namespace").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.create_namespace(&ns, cfg).await
        },
    )
    .await
}

pub async fn mq_delete_namespace_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    force: bool,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.deleteNamespace('{disp}', force={force})");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:DELETE_NAMESPACE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Delete namespace").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.delete_namespace(&ns, force).await
        },
    )
    .await
}

pub async fn mq_get_namespace_policies_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
) -> Result<serde_json::Value, String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.getNamespacePolicies('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:GET_NAMESPACE_POLICIES",
        &stmt,
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_namespace_policies(&ns).await
        },
    )
    .await
}

// ---- Topics ----

pub async fn mq_list_topics_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    opts: ListTopicsOpts,
) -> Result<Vec<TopicInfo>, String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listTopics('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_TOPICS",
        &stmt,
        "mq",
        "user",
        |items: &Vec<TopicInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_topics(&ns, opts).await
        },
    )
    .await
}

pub async fn mq_list_topics_page_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    opts: ListTopicsOpts,
    pagination: MqListPageRequest,
) -> Result<MqListPage<TopicInfo>, String> {
    pagination.validate()?;
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listTopicsPage('{disp}', page={})", pagination.page);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_TOPICS",
        &stmt,
        "mq",
        "user",
        |p: &MqListPage<TopicInfo>| (None, Some(p.items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_topics_page(&ns, opts, pagination).await
        },
    )
    .await
}

pub async fn mq_create_topic_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    partitions: Option<u32>,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.createTopic('{}', partitions={:?})", topic.topic, partitions);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:CREATE_TOPIC",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Create topic").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.create_topic(&topic, partitions).await
        },
    )
    .await
}

pub async fn mq_delete_topic_core(state: &AppState, conn_id: &str, topic: TopicRef, force: bool) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.deleteTopic('{}', force={force})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:DELETE_TOPIC",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Delete topic").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.delete_topic(&topic, force).await
        },
    )
    .await
}

pub async fn mq_update_partitions_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    partitions: u32,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.updatePartitions('{}', partitions={partitions})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:UPDATE_PARTITIONS",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Update partitions").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.update_partitions(&topic, partitions).await
        },
    )
    .await
}

pub async fn mq_get_topic_stats_core(state: &AppState, conn_id: &str, topic: TopicRef) -> Result<TopicStats, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.getTopicStats('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:TOPIC_STATS",
        &stmt,
        "mq",
        "system_metadata",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_topic_stats(&topic).await
        },
    )
    .await
}

pub async fn mq_get_topic_message_counts_core(
    state: &AppState,
    conn_id: &str,
    topic_names: Vec<String>,
) -> Result<std::collections::HashMap<String, u64>, String> {
    if topic_names.is_empty() || topic_names.len() > 100 {
        return Err("Expected 1 to 100 topic names".to_string());
    }
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Query,
        "MQ:TOPIC_COUNTS",
        "mq.getTopicMessageCounts()",
        "mq",
        "system_metadata",
        |m| (None, Some(m.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_topic_message_counts(&topic_names).await
        },
    )
    .await
}

pub async fn mq_get_topic_internal_stats_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
) -> Result<serde_json::Value, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.getTopicInternalStats('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:TOPIC_INTERNAL_STATS",
        &stmt,
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_topic_internal_stats(&topic).await
        },
    )
    .await
}

// ---- Exchanges / bindings (RabbitMQ) ----

pub async fn mq_list_exchanges_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
) -> Result<Vec<MqExchangeInfo>, String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listExchanges('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_EXCHANGES",
        &stmt,
        "mq",
        "user",
        |items: &Vec<MqExchangeInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_exchanges(&ns).await
        },
    )
    .await
}

pub async fn mq_list_exchanges_page_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    pagination: MqListPageRequest,
) -> Result<MqListPage<MqExchangeInfo>, String> {
    pagination.validate()?;
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listExchangesPage('{disp}', page={})", pagination.page);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_EXCHANGES",
        &stmt,
        "mq",
        "user",
        |p: &MqListPage<MqExchangeInfo>| (None, Some(p.items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_exchanges_page(&ns, pagination).await
        },
    )
    .await
}

pub async fn mq_create_exchange_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    name: &str,
    exchange_type: &str,
    durable: bool,
    auto_delete: bool,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.createExchange(ns='{disp}', name='{name}', type='{exchange_type}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:CREATE_EXCHANGE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Create exchange").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.create_exchange(&ns, name, exchange_type, durable, auto_delete).await
        },
    )
    .await
}

pub async fn mq_delete_exchange_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    name: &str,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.deleteExchange(ns='{disp}', name='{name}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:DELETE_EXCHANGE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Delete exchange").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.delete_exchange(&ns, name).await
        },
    )
    .await
}

pub async fn mq_list_bindings_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    exchange: Option<String>,
    queue: Option<String>,
) -> Result<Vec<MqBindingInfo>, String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listBindings(ns='{disp}', exchange={:?}, queue={:?})", exchange, queue);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_BINDINGS",
        &stmt,
        "mq",
        "user",
        |items: &Vec<MqBindingInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_bindings(&ns, exchange.as_deref(), queue.as_deref()).await
        },
    )
    .await
}

pub async fn mq_bind_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    binding: MqBindingInfo,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.bind(ns='{disp}', src='{}', dst='{}')", binding.source, binding.destination);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:BIND_QUEUE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Create binding").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.bind_queue(&ns, &binding).await
        },
    )
    .await
}

pub async fn mq_unbind_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    binding: MqBindingInfo,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.unbind(ns='{disp}', src='{}', dst='{}')", binding.source, binding.destination);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:UNBIND_QUEUE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Delete binding").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.unbind_queue(&ns, &binding).await
        },
    )
    .await
}

// ---- Client connections / channels (RabbitMQ) ----

pub async fn mq_list_client_connections_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
) -> Result<Vec<MqClientConnectionInfo>, String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listClientConnections('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_CLIENTS",
        &stmt,
        "mq",
        "system_metadata",
        |items: &Vec<MqClientConnectionInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_client_connections(&ns).await
        },
    )
    .await
}

pub async fn mq_list_client_channels_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    connection: Option<String>,
) -> Result<Vec<MqChannelInfo>, String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listClientChannels('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_CHANNELS",
        &stmt,
        "mq",
        "system_metadata",
        |items: &Vec<MqChannelInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_client_channels(&ns, connection).await
        },
    )
    .await
}

pub async fn mq_close_client_connection_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    name: &str,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.closeClientConnection(ns='{disp}', conn='{name}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:CLOSE_CLIENT",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Close client connection").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.close_client_connection(&ns, name).await
        },
    )
    .await
}

// ---- Users & virtual-host permissions (RabbitMQ) ----

pub async fn mq_list_users_core(state: &AppState, conn_id: &str) -> Result<Vec<MqUserInfo>, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Admin,
        "MQ:LIST_USERS",
        "mq.listUsers()",
        "mq",
        "user",
        |items: &Vec<MqUserInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_users().await
        },
    )
    .await
}

pub async fn mq_create_user_core(
    state: &AppState,
    conn_id: &str,
    name: &str,
    password: &str,
    tags: Vec<String>,
) -> Result<(), String> {
    let stmt = format!("mq.createUser(username='{name}', tags={tags:?})");
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Admin,
        "MQ:CREATE_USER",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Create user").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.create_user(name, password, tags).await
        },
    )
    .await
}

pub async fn mq_delete_user_core(state: &AppState, conn_id: &str, name: &str) -> Result<(), String> {
    let stmt = format!("mq.deleteUser(username='{name}')");
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Admin,
        "MQ:DELETE_USER",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Delete user").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.delete_user(name).await
        },
    )
    .await
}

pub async fn mq_list_user_permissions_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
) -> Result<Vec<MqVhostPermission>, String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listUserPermissions('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:LIST_USER_PERMS",
        &stmt,
        "mq",
        "user",
        |items: &Vec<MqVhostPermission>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_user_permissions(&ns).await
        },
    )
    .await
}

pub async fn mq_grant_user_permission_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    user: &str,
    configure: &str,
    write: &str,
    read: &str,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt =
        format!("mq.grantUserPermission(ns='{disp}', user='{user}', cfg='{configure}', w='{write}', r='{read}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:GRANT_USER_PERM",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Grant user permission").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.grant_user_permission(&ns, user, configure, write, read).await
        },
    )
    .await
}

pub async fn mq_revoke_user_permission_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    user: &str,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.revokeUserPermission(ns='{disp}', user='{user}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:REVOKE_USER_PERM",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Revoke user permission").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.revoke_user_permission(&ns, user).await
        },
    )
    .await
}

// ---- Policies (RabbitMQ) ----

pub async fn mq_list_policies_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
) -> Result<Vec<MqPolicyInfo>, String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.listPolicies('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_POLICIES",
        &stmt,
        "mq",
        "user",
        |items: &Vec<MqPolicyInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_policies(&ns).await
        },
    )
    .await
}

pub async fn mq_set_policy_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    policy: MqPolicyInfo,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.setPolicy(ns='{disp}', name='{}')", policy.name);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:SET_POLICY",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Set policy").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.set_policy(&ns, &policy).await
        },
    )
    .await
}

pub async fn mq_delete_policy_core(
    state: &AppState,
    conn_id: &str,
    ns: NamespaceRef,
    name: &str,
) -> Result<(), String> {
    let (auth, disp) = mq_ns_auth_and_display(&ns);
    let stmt = format!("mq.deletePolicy(ns='{disp}', name='{name}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:DELETE_POLICY",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Delete policy").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.delete_policy(&ns, name).await
        },
    )
    .await
}

// ---- Cluster monitoring (RabbitMQ) ----

pub async fn mq_get_overview_core(state: &AppState, conn_id: &str) -> Result<MqOverviewInfo, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Query,
        "MQ:OVERVIEW",
        "mq.getOverview()",
        "mq",
        "system_metadata",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_overview().await
        },
    )
    .await
}

pub async fn mq_list_nodes_core(state: &AppState, conn_id: &str) -> Result<Vec<MqNodeInfo>, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Query,
        "MQ:LIST_NODES",
        "mq.listNodes()",
        "mq",
        "system_metadata",
        |items: &Vec<MqNodeInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_nodes().await
        },
    )
    .await
}

// ---- Subscriptions ----

pub async fn mq_list_subscriptions_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
) -> Result<Vec<SubscriptionInfo>, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.listSubscriptions('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_SUBSCRIPTIONS",
        &stmt,
        "mq",
        "user",
        |items: &Vec<SubscriptionInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_subscriptions(&topic).await
        },
    )
    .await
}

pub async fn mq_enrich_subscriptions_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
) -> Result<Vec<SubscriptionInfo>, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.enrichSubscriptions('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:ENRICH_SUBSCRIPTIONS",
        &stmt,
        "mq",
        "system_metadata",
        |items: &Vec<SubscriptionInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.enrich_subscriptions(&topic).await
        },
    )
    .await
}

pub async fn mq_get_kafka_consumer_group_snapshot_core(
    state: &AppState,
    conn_id: &str,
) -> Result<KafkaConsumerGroupSnapshot, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Query,
        "MQ:KAFKA_CONSUMER_GROUPS",
        "mq.getKafkaConsumerGroupSnapshot()",
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_kafka_consumer_group_snapshot().await
        },
    )
    .await
}

pub async fn mq_create_subscription_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: String,
    pos: ResetPosition,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.createSubscription(topic='{}', sub='{sub}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:CREATE_SUBSCRIPTION",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Create subscription").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.create_subscription(&topic, &sub, pos).await
        },
    )
    .await
}

pub async fn mq_delete_subscription_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: String,
    force: bool,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.deleteSubscription(topic='{}', sub='{sub}', force={force})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:DELETE_SUBSCRIPTION",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Delete subscription").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.delete_subscription(&topic, &sub, force).await
        },
    )
    .await
}

pub async fn mq_skip_messages_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: String,
    count: SkipCount,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.skipMessages(topic='{}', sub='{sub}', count={count:?})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Dml,
        "MQ:SKIP_MESSAGES",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Skip messages").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.skip_messages(&topic, &sub, count).await
        },
    )
    .await
}

pub async fn mq_reset_cursor_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: String,
    pos: ResetPosition,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.resetCursor(topic='{}', sub='{sub}', pos={pos:?})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Dml,
        "MQ:RESET_CURSOR",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Reset cursor").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.reset_cursor(&topic, &sub, pos).await
        },
    )
    .await
}

pub async fn mq_clear_backlog_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: String,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.clearBacklog(topic='{}', sub='{sub}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Dml,
        "MQ:CLEAR_BACKLOG",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Clear backlog").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.clear_backlog(&topic, &sub).await
        },
    )
    .await
}

pub async fn mq_get_consumer_group_config_core(
    state: &AppState,
    conn_id: &str,
    group_id: String,
) -> Result<serde_json::Value, String> {
    let stmt = format!("mq.getConsumerGroupConfig('{group_id}')");
    team_audit_op(
        state,
        conn_id,
        None,
        Some(&group_id),
        OperationPerm::Query,
        "MQ:GET_GROUP_CONFIG",
        &stmt,
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_consumer_group_config(&group_id).await
        },
    )
    .await
}

pub async fn mq_alter_consumer_group_config_core(
    state: &AppState,
    conn_id: &str,
    group_id: String,
    config: serde_json::Value,
) -> Result<(), String> {
    let stmt = format!("mq.alterConsumerGroupConfig('{group_id}')");
    team_audit_op(
        state,
        conn_id,
        None,
        Some(&group_id),
        OperationPerm::Ddl,
        "MQ:ALTER_GROUP_CONFIG",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Alter consumer group config").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.alter_consumer_group_config(&group_id, config).await
        },
    )
    .await
}

pub async fn mq_peek_messages_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: String,
    count: u32,
    options: Option<PeekMessagesOptions>,
) -> Result<PeekMessagesResult, String> {
    if count == 0 {
        return Ok(PeekMessagesResult::default());
    }
    if count > MAX_PEEK_MESSAGES {
        return Err(format!("Peek message count must be between 1 and {MAX_PEEK_MESSAGES}"));
    }
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.peekMessages(topic='{}', sub='{sub}', count={count})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:PEEK_MESSAGES",
        &stmt,
        "mq",
        "user",
        |res: &PeekMessagesResult| (None, Some(res.messages.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.peek_messages(&topic, &sub, count, options.unwrap_or_default()).await
        },
    )
    .await
}

pub async fn mq_expire_messages_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: String,
    expire_seconds: i64,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.expireMessages(topic='{}', sub='{sub}', secs={expire_seconds})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Dml,
        "MQ:EXPIRE_MESSAGES",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Expire messages").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.expire_messages(&topic, &sub, expire_seconds).await
        },
    )
    .await
}

// ---- Producers / consumers ----

pub async fn mq_list_producers_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
) -> Result<Vec<ProducerInfo>, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.listProducers('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_PRODUCERS",
        &stmt,
        "mq",
        "system_metadata",
        |items: &Vec<ProducerInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_producers(&topic).await
        },
    )
    .await
}

pub async fn mq_list_consumers_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: String,
) -> Result<Vec<ConsumerInfo>, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.listConsumers(topic='{}', sub='{sub}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:LIST_CONSUMERS",
        &stmt,
        "mq",
        "system_metadata",
        |items: &Vec<ConsumerInfo>| (None, Some(items.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_consumers(&topic, &sub).await
        },
    )
    .await
}

pub async fn mq_unload_topic_core(state: &AppState, conn_id: &str, topic: TopicRef) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.unloadTopic('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:UNLOAD_TOPIC",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Unload topic").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.unload_topic(&topic).await
        },
    )
    .await
}

// ---- Rate limits / quotas / retention ----

pub async fn mq_set_publish_rate_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
    rate: PublishRate,
) -> Result<(), String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.setPublishRate('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:SET_PUBLISH_RATE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Set publish rate").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.set_publish_rate(&scope, rate).await
        },
    )
    .await
}

pub async fn mq_set_dispatch_rate_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
    rate: DispatchRate,
) -> Result<(), String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.setDispatchRate('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:SET_DISPATCH_RATE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Set dispatch rate").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.set_dispatch_rate(&scope, rate).await
        },
    )
    .await
}

pub async fn mq_set_subscribe_rate_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
    rate: SubscribeRate,
) -> Result<(), String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.setSubscribeRate('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:SET_SUBSCRIBE_RATE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Set subscribe rate").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.set_subscribe_rate(&scope, rate).await
        },
    )
    .await
}

pub async fn mq_set_backlog_quota_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
    quota: BacklogQuota,
) -> Result<(), String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.setBacklogQuota('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:SET_BACKLOG_QUOTA",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Set backlog quota").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.set_backlog_quota(&scope, quota).await
        },
    )
    .await
}

pub async fn mq_set_retention_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
    retention: RetentionPolicy,
) -> Result<(), String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.setRetention('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:SET_RETENTION",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Set retention").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.set_retention(&scope, retention).await
        },
    )
    .await
}

pub async fn mq_get_effective_policies_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
) -> Result<serde_json::Value, String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.getEffectivePolicies('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:GET_POLICIES",
        &stmt,
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_effective_policies(&scope).await
        },
    )
    .await
}

// ---- Permissions ----

pub async fn mq_grant_permission_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
    role: String,
    actions: Vec<AuthAction>,
) -> Result<(), String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.grantPermission(scope='{disp}', role='{role}', actions={actions:?})");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:GRANT_PERM",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Grant permission").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.grant_permission(&scope, &role, actions).await
        },
    )
    .await
}

pub async fn mq_revoke_permission_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
    role: String,
) -> Result<(), String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.revokePermission(scope='{disp}', role='{role}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:REVOKE_PERM",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Revoke permission").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.revoke_permission(&scope, &role).await
        },
    )
    .await
}

pub async fn mq_list_permissions_core(
    state: &AppState,
    conn_id: &str,
    scope: PolicyScope,
) -> Result<PermissionMap, String> {
    let (auth, disp) = mq_policy_auth_and_display(&scope);
    let stmt = format!("mq.listPermissions('{disp}')");
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Admin,
        "MQ:LIST_PERMS",
        &stmt,
        "mq",
        "user",
        |m: &PermissionMap| (None, Some(m.len() as u64)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.list_permissions(&scope).await
        },
    )
    .await
}

// ---- Client tokens ----

pub async fn mq_issue_token_core(
    state: &AppState,
    conn_id: &str,
    req: MqTokenIssueRequest,
) -> Result<MqIssuedToken, String> {
    let stmt = format!("mq.issueToken(subject='{}')", req.subject.trim());
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Admin,
        "MQ:ISSUE_TOKEN",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Issue MQ token").await?;
            let cfg = state.configs.read().await.get(conn_id).cloned().ok_or("Connection not found")?;
            if let Some(team) = state.team_runtime() {
                team.check_connection_pool_access(conn_id, Some(&cfg), None)?;
            }
            let mqc = MqAdminConfig::from_connection(&cfg)?;
            let signing_config = mqc
                .token_signing
                .as_ref()
                .filter(|config| config.is_configured())
                .ok_or("Token signing is not configured for this MQ connection. Edit the connection and configure Broker Token signing with an HS256 secret or RS256 private key.")?;

            let now = Utc::now();
            let signed = sign_pulsar_token(signing_config, &req, now.timestamp())?;
            let expires_at = signed
                .expires_at_unix
                .and_then(|value| Utc.timestamp_opt(value, 0).single())
                .map(|value| value.to_rfc3339());
            let record = MqTokenRecord {
                id: Uuid::new_v4().to_string(),
                connection_id: conn_id.to_string(),
                subject: req.subject.trim().to_string(),
                algorithm: signing_config.algorithm,
                token_fingerprint: signed.fingerprint,
                scope: req.scope.clone(),
                actions: req.actions.clone(),
                expires_at,
                created_at: now.to_rfc3339(),
                note: req.note.as_deref().unwrap_or_default().trim().to_string(),
            };

            state.storage.save_mq_token_record(&record).await?;
            Ok(MqIssuedToken { token: signed.token, record })
        },
    )
    .await
}

pub async fn mq_list_token_records_core(
    state: &AppState,
    conn_id: &str,
    subject: Option<String>,
) -> Result<Vec<MqTokenRecord>, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Admin,
        "MQ:LIST_TOKENS",
        "mq.listTokenRecords()",
        "mq",
        "user",
        |items: &Vec<MqTokenRecord>| (None, Some(items.len() as u64)),
        async {
            let cfg = state.configs.read().await.get(conn_id).cloned().ok_or("Connection not found")?;
            if let Some(team) = state.team_runtime() {
                team.check_connection_pool_access(conn_id, Some(&cfg), None)?;
            }
            let subject = subject.as_deref().map(str::trim).filter(|value| !value.is_empty());
            state.storage.load_mq_token_records(conn_id, subject).await
        },
    )
    .await
}

// ---- Monitoring ----

pub async fn mq_get_backlog_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    sub: Option<String>,
) -> Result<BacklogStats, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.getBacklog('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:GET_BACKLOG",
        &stmt,
        "mq",
        "system_metadata",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_backlog(&topic, sub.as_deref()).await
        },
    )
    .await
}

pub async fn mq_get_cluster_info_core(state: &AppState, conn_id: &str) -> Result<ClusterInfo, String> {
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Query,
        "MQ:CLUSTER_INFO",
        "mq.getClusterInfo()",
        "mq",
        "system_metadata",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_cluster_info().await
        },
    )
    .await
}

pub async fn mq_get_broker_config_core(
    state: &AppState,
    conn_id: &str,
    broker_id: i32,
) -> Result<serde_json::Value, String> {
    if broker_id < 0 {
        return Err("Broker ID must be non-negative".to_string());
    }
    let stmt = format!("mq.getBrokerConfig(broker={broker_id})");
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Query,
        "MQ:BROKER_CONFIG",
        &stmt,
        "mq",
        "user",
        |_| (None, Some(1)),
        async { get_adapter(state, conn_id).await?.get_broker_config(broker_id).await },
    )
    .await
}

pub async fn mq_get_topic_route_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
) -> Result<serde_json::Value, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.getTopicRoute('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:TOPIC_ROUTE",
        &stmt,
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.get_topic_route(&topic).await
        },
    )
    .await
}

pub async fn mq_alter_topic_config_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    configs: serde_json::Value,
) -> Result<(), String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.alterTopicConfig('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Ddl,
        "MQ:ALTER_TOPIC_CONFIG",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Alter topic config").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.alter_topic_config(&topic, configs).await
        },
    )
    .await
}

pub async fn mq_skip_topic_accumulation_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
) -> Result<serde_json::Value, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.skipTopicAccumulation('{}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Dml,
        "MQ:SKIP_TOPIC_ACCUMULATION",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Skip topic accumulation").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.skip_topic_accumulation(&topic).await
        },
    )
    .await
}

pub async fn mq_view_message_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    msg_id: String,
) -> Result<serde_json::Value, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.viewMessage(topic='{}', msgId='{msg_id}')", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:VIEW_MESSAGE",
        &stmt,
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.view_message(&topic, &msg_id).await
        },
    )
    .await
}

pub async fn mq_query_messages_by_key_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    key: String,
    begin: i64,
    end: i64,
    max_num: u32,
) -> Result<serde_json::Value, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.queryMessagesByKey(topic='{}', key='{key}', limit={max_num})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:QUERY_MESSAGES_BY_KEY",
        &stmt,
        "mq",
        "user",
        |_| (None, None),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.query_messages_by_key(&topic, &key, begin, end, max_num).await
        },
    )
    .await
}

pub async fn mq_query_messages_by_topic_core(
    state: &AppState,
    conn_id: &str,
    topic: TopicRef,
    begin: i64,
    end: i64,
    max_num: u32,
) -> Result<serde_json::Value, String> {
    let (auth, disp) = mq_topic_auth_and_display(&topic);
    let stmt = format!("mq.queryMessagesByTopic(topic='{}', limit={max_num})", topic.topic);
    team_audit_op(
        state,
        conn_id,
        auth.as_deref(),
        Some(&disp),
        OperationPerm::Query,
        "MQ:QUERY_MESSAGES_BY_TOPIC",
        &stmt,
        "mq",
        "user",
        |_| (None, None),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.query_messages_by_topic(&topic, begin, end, max_num).await
        },
    )
    .await
}

pub async fn mq_query_message_trace_core(
    state: &AppState,
    conn_id: &str,
    msg_id: String,
    trace_topic: Option<String>,
) -> Result<serde_json::Value, String> {
    let stmt = format!("mq.queryMessageTrace(msgId='{msg_id}')");
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Query,
        "MQ:QUERY_MESSAGE_TRACE",
        &stmt,
        "mq",
        "user",
        |_| (None, Some(1)),
        async {
            let adapter = get_adapter(state, conn_id).await?;
            adapter.query_message_trace(&msg_id, trace_topic.as_deref()).await
        },
    )
    .await
}

// ---- Raw request (escape hatch) ----

pub async fn mq_raw_request_core(state: &AppState, conn_id: &str, req: MqRawRequest) -> Result<MqRawResponse, String> {
    let stmt = format!("mq.rawRequest({} {})", req.method, req.path);
    team_audit_op(
        state,
        conn_id,
        None,
        None,
        OperationPerm::Admin,
        "MQ:RAW_REQUEST",
        &stmt,
        "mq",
        "user",
        |_| (None, None),
        async {
            if req.is_mutating() {
                ensure_connection_writable(state, conn_id, "MQ admin write").await?;
            }
            let adapter = get_adapter(state, conn_id).await?;
            adapter.raw_request(req).await
        },
    )
    .await
}

// ---- Message production ----

/// Produce a message to a topic through the MQ adapter.
pub async fn mq_send_message_core(
    state: &AppState,
    conn_id: &str,
    req: SendMessageRequest,
) -> Result<SendMessageResponse, String> {
    let topic_name = req.topic.clone();
    let stmt =
        format!("mq.sendMessage(topic='{}', key={:?}, b64_len={})", topic_name, req.key, req.payload_base64.len());
    team_audit_op(
        state,
        conn_id,
        None,
        Some(&topic_name),
        OperationPerm::Dml,
        "MQ:SEND_MESSAGE",
        &stmt,
        "mq",
        "user",
        |_| (Some(1), None),
        async {
            ensure_connection_writable(state, conn_id, "Send message").await?;
            let adapter = get_adapter(state, conn_id).await?;
            adapter.send_message(req).await
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

async fn get_adapter(
    state: &AppState,
    conn_id: &str,
) -> Result<std::sync::Arc<dyn crate::mq::port::MessageQueueAdmin>, String> {
    let cfg = state.configs.read().await.get(conn_id).cloned().ok_or("Connection not found")?;
    if let Some(team) = state.team_runtime() {
        team.check_connection_pool_access(conn_id, Some(&cfg), None)?;
    }
    let mqc = state.mq_admin_config_for_connection(conn_id, &cfg).await?;
    let agent_launch = resolve_mq_agent_launch_spec(&mqc, state);
    state.mq_registry.get_or_build_config(conn_id, mqc, agent_launch).await.map(|build| build.adapter)
}

/// Resolve the MQ agent launch spec for agent-backed systems (Kafka, RocketMQ, RabbitMQ).
/// Returns `None` for native REST systems so the registry skips agent resolution.
pub fn resolve_mq_agent_launch_spec(mqc: &MqAdminConfig, state: &AppState) -> Option<AgentLaunchSpec> {
    let agent_key = match mqc.system_kind {
        MqSystemKind::Kafka => "kafka",
        MqSystemKind::RocketMq => "rocketmq",
        MqSystemKind::RabbitMq => "rabbitmq",
        _ => return None,
    };
    let agent_state = state.agent_manager.load_state();
    let jre_key = agent_state
        .installed_drivers
        .get(agent_key)
        .map(|driver| driver.jre.as_str())
        .unwrap_or(crate::agent_manager::DEFAULT_JRE_KEY);
    match state.agent_manager.resolve_agent_launch_spec(&agent_state, agent_key, jre_key) {
        Ok(launch) => Some(launch),
        Err(err) => {
            log::warn!("Failed to resolve {agent_key} agent launch spec: {err}");
            None
        }
    }
}

#[deprecated(note = "use resolve_mq_agent_launch_spec")]
pub fn resolve_kafka_launch_spec(mqc: &MqAdminConfig, state: &AppState) -> Option<AgentLaunchSpec> {
    resolve_mq_agent_launch_spec(mqc, state)
}

async fn ensure_connection_writable(state: &AppState, conn_id: &str, operation: &str) -> Result<(), String> {
    let (name, read_only) = {
        let configs = state.configs.read().await;
        match configs.get(conn_id) {
            Some(config) => (config.name.clone(), config.read_only),
            None => return Ok(()),
        }
    };
    if read_only && !state.write_unlock_windows.is_active(conn_id).await {
        return Err(format!(
            "Read-only mode: connection '{}' has read-only protection enabled. {} blocked.",
            name, operation
        ));
    }
    // Production protection for desktop MQ uses UI confirmation; MCP enforces
    // is_production separately. Do not hard-block confirmed desktop writes here.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::connection::{ConnectionConfig, DatabaseType};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn mq_connection(read_only: bool) -> ConnectionConfig {
        ConnectionConfig {
            oracle_oci_nls_lang: None,
            oracle_oci_tns_admin: None,
            docs_notes_path: None,
            id: "readonly-mq".to_string(),
            name: "Read only MQ".to_string(),
            note: String::new(),
            db_type: DatabaseType::MessageQueue,
            driver_profile: Some("pulsar".to_string()),
            driver_label: Some("Apache Pulsar".to_string()),
            url_params: None,
            agent_java_options: Vec::new(),
            host: "127.0.0.1".to_string(),
            port: 8080,
            username: String::new(),
            password: String::new(),
            database: None,
            default_schema: None,
            visible_databases: None,
            visible_database_patterns: None,
            visible_schemas: None,
            show_system_schemas: false,
            sidebar_auto_load_all_tables: false,
            show_database_links: None,
            show_native_jobs: None,
            show_user_admin: None,
            attached_databases: Vec::new(),
            init_script: None,
            color: None,
            transport_layers: Vec::new(),
            connect_timeout_secs: 5,
            query_timeout_secs: 30,
            write_timeout_secs: 0,
            idle_timeout_secs: 60,
            manual_transaction_timeout_secs: 300,
            mysql_connection_limit: 0,
            idle_disconnect_secs: 0,
            keepalive_interval_secs: crate::models::connection::default_keepalive_interval_secs(),
            ssl: false,
            ca_cert_path: String::new(),
            client_cert_path: String::new(),
            client_key_path: String::new(),
            sysdba: false,
            oracle_connection_type: None,
            connection_string: None,
            redis_connection_mode: None,
            redis_sentinel_master: String::new(),
            redis_sentinel_nodes: String::new(),
            redis_sentinel_username: String::new(),
            redis_sentinel_password: String::new(),
            redis_sentinel_tls: false,
            redis_cluster_nodes: String::new(),
            redis_key_separator: ":".to_string(),
            redis_scan_page_size: None,
            redis_database_aliases: Default::default(),
            redis_key_templates: Vec::new(),
            redis_key_filter: None,
            redis_key_grouping: None,
            etcd_endpoints: String::new(),
            gbase_server: String::new(),
            informix_server: String::new(),
            plugin_id: None,
            plugin_connection_provider: None,
            plugin_connection_type: None,
            connection_secrets: Default::default(),
            external_config: Some(serde_json::json!({
                "systemKind": "pulsar",
                "adminUrl": "http://127.0.0.1:8080",
                "auth": { "kind": "none" }
            })),
            jdbc_driver_class: None,
            jdbc_driver_paths: Vec::new(),
            one_time: false,
            save_password: true,
            read_only,
            is_production: false,
            production_databases: Vec::new(),
            production_badge_scope: None,
            watermark: None,
            database_info: None,
        }
    }

    fn mq_connection_with_token_signing() -> ConnectionConfig {
        let mut config = mq_connection(false);
        config.external_config = Some(serde_json::json!({
            "systemKind": "pulsar",
            "adminUrl": "http://127.0.0.1:8080",
            "auth": { "kind": "none" },
            "tokenSigning": {
                "algorithm": "hs256",
                "key": "broker-signing-secret"
            }
        }));
        config
    }

    async fn test_state_with(config: ConnectionConfig) -> (AppState, std::path::PathBuf) {
        let stamp =
            SystemTime::now().duration_since(UNIX_EPOCH).expect("system time should be after UNIX epoch").as_nanos();
        let dir = std::env::temp_dir().join(format!("dbx-mq-service-test-{stamp}"));
        std::fs::create_dir_all(&dir).expect("failed to create test directory");
        let storage =
            crate::persistence::test_storage::open(&dir.join("storage.db")).await.expect("failed to open test storage");
        let state = AppState::new_with_plugin_dir(storage, dir.join("plugins"));
        state.configs.write().await.insert(config.id.clone(), config);
        (state, dir)
    }

    #[tokio::test]
    async fn mutating_rocketmq_send_blocks_read_only_connections() {
        let (state, _dir) = test_state_with(mq_connection(true)).await;
        let err = mq_send_message_core(
            &state,
            "readonly-mq",
            SendMessageRequest {
                topic: "t".into(),
                key: None,
                payload_base64: "eA==".into(),
                payload_text: Some("x".into()),
                headers: Default::default(),
                properties: None,
                partition: None,
                exchange: None,
                routing_key: None,
                namespace: None,
            },
        )
        .await
        .expect_err("read-only must block send");
        assert!(err.contains("Read-only mode"), "{err}");
    }

    #[tokio::test]
    async fn mutating_service_calls_block_read_only_connections_before_adapter_build() {
        let (state, dir) = test_state_with(mq_connection(true)).await;
        let err = mq_create_topic_core(
            &state,
            "readonly-mq",
            TopicRef {
                tenant: "public".to_string(),
                namespace: "default".to_string(),
                topic: "orders".to_string(),
                persistent: true,
                partitioned: None,
                message_type: None,
                ..TopicRef::default()
            },
            None,
        )
        .await
        .expect_err("read-only write should fail");

        assert!(err.contains("Read-only mode"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn mutating_exchange_calls_block_read_only_connections_before_adapter_build() {
        let (state, dir) = test_state_with(mq_connection(true)).await;
        let ns = NamespaceRef { tenant: "_rabbitmq".to_string(), namespace: "_rabbitmq".to_string() };

        let err = mq_create_exchange_core(&state, "readonly-mq", ns, "dbx-events", "topic", true, false)
            .await
            .expect_err("read-only exchange create should fail");

        assert!(err.contains("Read-only mode"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn mutating_raw_requests_block_read_only_connections_before_adapter_build() {
        let (state, dir) = test_state_with(mq_connection(true)).await;
        let err = mq_raw_request_core(
            &state,
            "readonly-mq",
            MqRawRequest {
                method: "POST".to_string(),
                path: "/admin/v2/tenants".to_string(),
                query: None,
                body: Some(serde_json::json!({ "adminRoles": [] })),
            },
        )
        .await
        .expect_err("read-only raw write should fail");

        assert!(err.contains("Read-only mode"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn mutating_user_permission_calls_block_read_only_connections_before_adapter_build() {
        let (state, dir) = test_state_with(mq_connection(true)).await;
        let ns = NamespaceRef { tenant: "_rabbitmq".to_string(), namespace: "orders".to_string() };

        let err = mq_create_user_core(&state, "readonly-mq", "dbx-app", "secret", vec![])
            .await
            .expect_err("read-only user create should fail");
        assert!(err.contains("Read-only mode"));

        let err =
            mq_delete_user_core(&state, "readonly-mq", "dbx-app").await.expect_err("read-only user delete should fail");
        assert!(err.contains("Read-only mode"));

        let err = mq_grant_user_permission_core(&state, "readonly-mq", ns.clone(), "dbx-app", ".*", ".*", ".*")
            .await
            .expect_err("read-only permission grant should fail");
        assert!(err.contains("Read-only mode"));

        let err = mq_revoke_user_permission_core(&state, "readonly-mq", ns, "dbx-app")
            .await
            .expect_err("read-only permission revoke should fail");
        assert!(err.contains("Read-only mode"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn mutating_policy_calls_block_read_only_connections_before_adapter_build() {
        let (state, dir) = test_state_with(mq_connection(true)).await;
        let ns = NamespaceRef { tenant: "_rabbitmq".to_string(), namespace: "orders".to_string() };
        let policy =
            MqPolicyInfo { name: "dbx-ttl".to_string(), pattern: "^dbx-".to_string(), ..MqPolicyInfo::default() };

        let err = mq_set_policy_core(&state, "readonly-mq", ns.clone(), policy)
            .await
            .expect_err("read-only policy set should fail");
        assert!(err.contains("Read-only mode"));

        let err = mq_delete_policy_core(&state, "readonly-mq", ns, "dbx-ttl")
            .await
            .expect_err("read-only policy delete should fail");
        assert!(err.contains("Read-only mode"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn peek_messages_rejects_counts_above_service_limit_before_adapter_call() {
        let (state, dir) = test_state_with(mq_connection(false)).await;
        let err = mq_peek_messages_core(
            &state,
            "readonly-mq",
            TopicRef {
                tenant: "public".to_string(),
                namespace: "default".to_string(),
                topic: "orders".to_string(),
                persistent: true,
                partitioned: None,
                message_type: None,
                ..TopicRef::default()
            },
            "sub-a".to_string(),
            101,
            None,
        )
        .await
        .expect_err("peek count above the service limit should fail");

        assert!(err.contains("between 1 and 100"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn issue_token_saves_record_without_plaintext() {
        let (state, dir) = test_state_with(mq_connection_with_token_signing()).await;

        let issued = mq_issue_token_core(
            &state,
            "readonly-mq",
            MqTokenIssueRequest {
                subject: "rt-erp-server".to_string(),
                expires_in_seconds: Some(3600),
                scope: None,
                actions: vec![AuthAction::Consume],
                note: Some("integration test".to_string()),
            },
        )
        .await
        .expect("token issuance should succeed");

        assert!(!issued.token.is_empty());
        assert_eq!(issued.record.subject, "rt-erp-server");
        let records = mq_list_token_records_core(&state, "readonly-mq", Some("rt-erp-server".to_string()))
            .await
            .expect("listing token records should succeed");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0], issued.record);
        let record_json = serde_json::to_value(&records[0]).expect("record should serialize to JSON");
        assert!(record_json.get("token").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
