// Modified by Tiath for DBX Team Edition
use crate::connection::{AppState, PoolKind};
use crate::db::hbase_driver::{self, HBasePutRowInput, HBaseRow, HBaseScanResult, HBaseTableSchema};
use crate::team::{team_audit_op, OperationPerm};

fn hbase_ns_scope(namespace: &str) -> Option<&str> {
    let trimmed = namespace.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

async fn client(state: &AppState, connection_id: &str) -> Result<hbase_driver::HBaseClient, String> {
    let pool_key = state.get_or_create_pool(connection_id, None).await?;
    let pool_handle = state.pool_handle(&pool_key).await;
    match pool_handle.as_ref() {
        Some(PoolKind::HBase(client)) => Ok(client.clone()),
        _ => Err("Not an HBase connection".to_string()),
    }
}

pub async fn get_table_schema_core(
    state: &AppState,
    connection_id: &str,
    namespace: &str,
    table: &str,
) -> Result<HBaseTableSchema, String> {
    let ns = hbase_ns_scope(namespace);
    let stmt = format!("hbase.describe('{namespace}:{table}')");
    team_audit_op(
        state,
        connection_id,
        ns,
        ns,
        OperationPerm::Query,
        "HBASE:TABLE_SCHEMA",
        &stmt,
        "hbase",
        "system_metadata",
        |_| (None, Some(1)),
        async { hbase_driver::get_table_schema(&client(state, connection_id).await?, namespace, table).await },
    )
    .await
}

pub async fn scan_rows_core(
    state: &AppState,
    connection_id: &str,
    namespace: &str,
    table: &str,
    row_key_prefix: Option<&str>,
    limit: usize,
) -> Result<HBaseScanResult, String> {
    let ns = hbase_ns_scope(namespace);
    let stmt = format!("hbase.scan('{namespace}:{table}', prefix={row_key_prefix:?}, limit={limit})");
    team_audit_op(
        state,
        connection_id,
        ns,
        ns,
        OperationPerm::Query,
        "HBASE:SCAN",
        &stmt,
        "hbase",
        "user",
        |res: &HBaseScanResult| (None, Some(res.rows.len() as u64)),
        async {
            hbase_driver::scan_rows(&client(state, connection_id).await?, namespace, table, row_key_prefix, limit).await
        },
    )
    .await
}

pub async fn get_row_core(
    state: &AppState,
    connection_id: &str,
    namespace: &str,
    table: &str,
    row_key: &str,
    row_key_encoding: Option<&str>,
) -> Result<Option<HBaseRow>, String> {
    let ns = hbase_ns_scope(namespace);
    let stmt = format!("hbase.get('{namespace}:{table}', rowKey='{row_key}')");
    team_audit_op(
        state,
        connection_id,
        ns,
        ns,
        OperationPerm::Query,
        "HBASE:GET",
        &stmt,
        "hbase",
        "user",
        |res: &Option<HBaseRow>| (None, Some(u64::from(res.is_some()))),
        async {
            hbase_driver::get_row(&client(state, connection_id).await?, namespace, table, row_key, row_key_encoding)
                .await
        },
    )
    .await
}

pub async fn put_row_core(
    state: &AppState,
    connection_id: &str,
    namespace: &str,
    table: &str,
    input: &HBasePutRowInput,
) -> Result<(), String> {
    let ns = hbase_ns_scope(namespace);
    let stmt = format!("hbase.put('{namespace}:{table}', rowKey='{}', cells={})", input.row_key, input.cells.len());
    team_audit_op(
        state,
        connection_id,
        ns,
        ns,
        OperationPerm::Dml,
        "HBASE:PUT",
        &stmt,
        "hbase",
        "user",
        |_| (Some(1), None),
        async { hbase_driver::put_row(&client(state, connection_id).await?, namespace, table, input).await },
    )
    .await
}

pub async fn delete_row_core(
    state: &AppState,
    connection_id: &str,
    namespace: &str,
    table: &str,
    row_key: &str,
    row_key_encoding: Option<&str>,
) -> Result<(), String> {
    let ns = hbase_ns_scope(namespace);
    let stmt = format!("hbase.deleteAll('{namespace}:{table}', rowKey='{row_key}')");
    team_audit_op(
        state,
        connection_id,
        ns,
        ns,
        OperationPerm::Dml,
        "HBASE:DELETE",
        &stmt,
        "hbase",
        "user",
        |_| (Some(1), None),
        async {
            hbase_driver::delete_row(&client(state, connection_id).await?, namespace, table, row_key, row_key_encoding)
                .await
        },
    )
    .await
}

pub async fn create_table_core(
    state: &AppState,
    connection_id: &str,
    namespace: &str,
    table: &str,
    column_families: &[String],
) -> Result<(), String> {
    let ns = hbase_ns_scope(namespace);
    let stmt = format!("hbase.create('{namespace}:{table}', families={column_families:?})");
    team_audit_op(
        state,
        connection_id,
        ns,
        ns,
        OperationPerm::Ddl,
        "HBASE:CREATE_TABLE",
        &stmt,
        "hbase",
        "user",
        |_| (Some(1), None),
        async {
            hbase_driver::create_table(&client(state, connection_id).await?, namespace, table, column_families).await
        },
    )
    .await
}

pub async fn delete_table_core(
    state: &AppState,
    connection_id: &str,
    namespace: &str,
    table: &str,
) -> Result<(), String> {
    let ns = hbase_ns_scope(namespace);
    let stmt = format!("hbase.drop('{namespace}:{table}')");
    team_audit_op(
        state,
        connection_id,
        ns,
        ns,
        OperationPerm::Ddl,
        "HBASE:DELETE_TABLE",
        &stmt,
        "hbase",
        "user",
        |_| (Some(1), None),
        async { hbase_driver::delete_table(&client(state, connection_id).await?, namespace, table).await },
    )
    .await
}
