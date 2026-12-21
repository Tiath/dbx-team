// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
use crate::models::connection::DatabaseType;
use crate::query_execution_sql::{is_write_sql_for_database, strip_sql_comments_and_literals};

use super::principal::OperationPerm;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassifiedOperation {
    pub perm: OperationPerm,
    pub statement_type: &'static str,
}

impl ClassifiedOperation {
    pub const fn new(perm: OperationPerm, statement_type: &'static str) -> Self {
        Self { perm, statement_type }
    }
}

/// Classify a SQL statement for StarRocks, MySQL, PostgreSQL, and general SQL dialects
/// into one of the team operation permissions (`query`, `dml`, `ddl`, `export`, `admin`).
pub fn classify_sql(sql: &str, db_type: DatabaseType) -> ClassifiedOperation {
    let stripped = strip_sql_comments_and_literals(sql);
    let normalized = stripped.trim().trim_end_matches(';').trim();
    if normalized.is_empty() {
        return ClassifiedOperation::new(OperationPerm::Query, "EMPTY");
    }

    let tokens: Vec<String> = normalized
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'))
        .filter(|tok| !tok.is_empty())
        .map(|tok| tok.to_ascii_uppercase())
        .collect();

    if tokens.is_empty() {
        return ClassifiedOperation::new(OperationPerm::Query, "EMPTY");
    }

    let first = tokens[0].as_str();
    let second = tokens.get(1).map(String::as_str).unwrap_or("");
    let third = tokens.get(2).map(String::as_str).unwrap_or("");

    // 1. High-privilege / administrative / file-access SQL operations
    if matches!(first, "GRANT" | "REVOKE") {
        return ClassifiedOperation::new(OperationPerm::Admin, "DCL");
    }
    if matches!(first, "KILL" | "SHUTDOWN" | "ADMIN" | "INSTALL" | "UNINSTALL" | "FLUSH" | "RESET" | "PURGE") {
        return ClassifiedOperation::new(OperationPerm::Admin, "ADMIN");
    }
    if matches!(first, "CREATE" | "ALTER" | "DROP" | "RENAME")
        && matches!(second, "USER" | "ROLE" | "RESOURCE" | "STORAGE" | "REPOSITORY" | "BROKER")
    {
        return ClassifiedOperation::new(OperationPerm::Admin, "DCL");
    }
    if first == "SET" && matches!(second, "PASSWORD" | "GLOBAL" | "PERSIST" | "PERSIST_ONLY" | "ROLE") {
        return ClassifiedOperation::new(OperationPerm::Admin, "ADMIN");
    }
    if first == "LOAD" && matches!(second, "DATA" | "LABEL") {
        return ClassifiedOperation::new(OperationPerm::Admin, "LOAD");
    }
    if first == "EXPORT" && second == "TABLE" {
        return ClassifiedOperation::new(OperationPerm::Export, "EXPORT");
    }
    if has_token_pair(&tokens, "INTO", "OUTFILE") || has_token_pair(&tokens, "INTO", "DUMPFILE") {
        return ClassifiedOperation::new(OperationPerm::Admin, "OUTFILE");
    }
    if first == "COPY" {
        if tokens.iter().any(|t| t == "PROGRAM") {
            return ClassifiedOperation::new(OperationPerm::Admin, "COPY_PROGRAM");
        }
        if tokens.iter().any(|t| t == "TO") {
            return ClassifiedOperation::new(OperationPerm::Export, "COPY_TO");
        }
        if tokens.iter().any(|t| t == "FROM") {
            return ClassifiedOperation::new(OperationPerm::Dml, "COPY_FROM");
        }
    }
    if tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "PG_TERMINATE_BACKEND"
                | "PG_CANCEL_BACKEND"
                | "PG_RELOAD_CONF"
                | "PG_ROTATE_LOGFILE"
                | "PG_READ_FILE"
                | "PG_READ_BINARY_FILE"
                | "PG_LS_DIR"
                | "LO_IMPORT"
                | "LO_EXPORT"
                | "DBLINK_EXEC"
        )
    }) {
        return ClassifiedOperation::new(OperationPerm::Admin, "ADMIN_FN");
    }

    // 2. Schema / DDL operations
    if let Some(ddl_kw) = match first {
        "CREATE" => Some("CREATE"),
        "ALTER" => Some("ALTER"),
        "DROP" => Some("DROP"),
        "TRUNCATE" => Some("TRUNCATE"),
        "RENAME" => Some("RENAME"),
        "REINDEX" => Some("REINDEX"),
        "CLUSTER" => Some("CLUSTER"),
        _ => None,
    } {
        return ClassifiedOperation::new(OperationPerm::Ddl, ddl_kw);
    }
    if first == "COMMENT" && second == "ON" {
        return ClassifiedOperation::new(OperationPerm::Ddl, "COMMENT");
    }
    if first == "REFRESH" && second == "MATERIALIZED" && third == "VIEW" {
        return ClassifiedOperation::new(OperationPerm::Ddl, "REFRESH_MVIEW");
    }
    if first == "VACUUM" {
        return ClassifiedOperation::new(OperationPerm::Ddl, "VACUUM");
    }
    if first == "OPTIMIZE" {
        return ClassifiedOperation::new(OperationPerm::Ddl, "OPTIMIZE");
    }
    if first == "ANALYZE" && second == "TABLE" {
        return ClassifiedOperation::new(OperationPerm::Ddl, "ANALYZE");
    }

    // 3. Explicit DML / procedural execution
    if let Some(dml_kw) = match first {
        "INSERT" => Some("INSERT"),
        "UPDATE" => Some("UPDATE"),
        "DELETE" => Some("DELETE"),
        "REPLACE" => Some("REPLACE"),
        "MERGE" => Some("MERGE"),
        "UPSERT" => Some("UPSERT"),
        _ => None,
    } {
        if dml_kw == "INSERT" && has_token_pair(&tokens, "INTO", "FILES") {
            return ClassifiedOperation::new(OperationPerm::Export, "INSERT_FILES");
        }
        return ClassifiedOperation::new(OperationPerm::Dml, dml_kw);
    }
    if let Some(proc_kw) = match first {
        "CALL" => Some("CALL"),
        "DO" => Some("DO"),
        "EXEC" => Some("EXEC"),
        "EXECUTE" => Some("EXECUTE"),
        "SUBMIT" => Some("SUBMIT"),
        _ => None,
    } {
        return ClassifiedOperation::new(OperationPerm::Dml, proc_kw);
    }

    // 4. CTEs (`WITH ...`) may embed DML in PostgreSQL
    if first == "WITH" && tokens.iter().any(|t| matches!(t.as_str(), "INSERT" | "UPDATE" | "DELETE" | "MERGE")) {
        return ClassifiedOperation::new(OperationPerm::Dml, "CTE_DML");
    }

    // 5. Transaction / session statements that do not mutate data on their own
    if let Some(txn_kw) = match first {
        "BEGIN" => Some("BEGIN"),
        "START" => Some("START"),
        "COMMIT" => Some("COMMIT"),
        "END" => Some("END"),
        "ROLLBACK" => Some("ROLLBACK"),
        "SAVEPOINT" => Some("SAVEPOINT"),
        "RELEASE" => Some("RELEASE"),
        "USE" => Some("USE"),
        _ => None,
    } {
        return ClassifiedOperation::new(OperationPerm::Query, txn_kw);
    }
    if first == "SET" {
        return ClassifiedOperation::new(OperationPerm::Query, "SET");
    }

    // 6. Delegate to DBX's dialect-aware read-only verifier as a fail-closed backstop
    if is_write_sql_for_database(sql, db_type) {
        return ClassifiedOperation::new(OperationPerm::Dml, "WRITE");
    }

    let label = match first {
        "SELECT" => "SELECT",
        "SHOW" => "SHOW",
        "DESCRIBE" | "DESC" => "DESCRIBE",
        "EXPLAIN" => "EXPLAIN",
        "WITH" => "WITH_SELECT",
        "VALUES" => "VALUES",
        "TABLE" => "TABLE",
        _ => "QUERY",
    };
    ClassifiedOperation::new(OperationPerm::Query, label)
}

fn has_token_pair(tokens: &[String], first: &str, second: &str) -> bool {
    tokens.windows(2).any(|pair| pair[0] == first && pair[1] == second)
}

/// Classify a Redis command line or command name into `query`, `dml`, or `admin`.
pub fn classify_redis_command(command_line: &str) -> ClassifiedOperation {
    let parts = split_command_words(command_line);
    let Some(cmd_raw) = parts.first() else {
        return ClassifiedOperation::new(OperationPerm::Query, "REDIS:EMPTY");
    };
    let cmd = cmd_raw.to_ascii_uppercase();
    let sub = parts.get(1).map(|s| s.to_ascii_uppercase()).unwrap_or_default();

    // Multi-word Redis commands with mixed read/admin subcommands
    match cmd.as_str() {
        "CONFIG" => return ClassifiedOperation::new(OperationPerm::Admin, "REDIS:CONFIG"),
        "CLIENT" => {
            if matches!(sub.as_str(), "ID" | "GETNAME" | "INFO") {
                return ClassifiedOperation::new(OperationPerm::Query, "REDIS:CLIENT_RO");
            }
            return ClassifiedOperation::new(OperationPerm::Admin, "REDIS:CLIENT");
        }
        "SLOWLOG" => {
            if matches!(sub.as_str(), "GET" | "LEN") {
                return ClassifiedOperation::new(OperationPerm::Query, "REDIS:SLOWLOG_RO");
            }
            return ClassifiedOperation::new(OperationPerm::Admin, "REDIS:SLOWLOG");
        }
        "MEMORY" => {
            if matches!(sub.as_str(), "USAGE" | "STATS" | "DOCTOR" | "MALLOC-STATS") {
                return ClassifiedOperation::new(OperationPerm::Query, "REDIS:MEMORY_RO");
            }
            return ClassifiedOperation::new(OperationPerm::Admin, "REDIS:MEMORY");
        }
        "CLUSTER" | "SENTINEL" => {
            if matches!(
                sub.as_str(),
                "INFO" | "NODES" | "SLOTS" | "SHARDS" | "KEYSLOT" | "MYID" | "MASTERS" | "REPLICAS"
            ) {
                return ClassifiedOperation::new(OperationPerm::Query, "REDIS:TOPOLOGY_RO");
            }
            return ClassifiedOperation::new(OperationPerm::Admin, "REDIS:CLUSTER_ADMIN");
        }
        "XINFO" => return ClassifiedOperation::new(OperationPerm::Query, "REDIS:XINFO"),
        "OBJECT" => return ClassifiedOperation::new(OperationPerm::Query, "REDIS:OBJECT"),
        _ => {}
    }

    if matches!(
        cmd.as_str(),
        "FLUSHDB"
            | "FLUSHALL"
            | "SHUTDOWN"
            | "DEBUG"
            | "SAVE"
            | "BGSAVE"
            | "BGREWRITEAOF"
            | "SLAVEOF"
            | "REPLICAOF"
            | "FAILOVER"
            | "ACL"
            | "MODULE"
            | "SCRIPT"
            | "EVAL"
            | "EVALSHA"
            | "FUNCTION"
            | "FCALL"
            | "MIGRATE"
            | "RESTORE"
            | "KEYS"
            | "MONITOR"
            | "SYNC"
            | "PSYNC"
            | "SWAPDB"
            | "LATENCY"
    ) {
        return ClassifiedOperation::new(OperationPerm::Admin, "REDIS:ADMIN");
    }

    if matches!(
        cmd.as_str(),
        "PING"
            | "ECHO"
            | "SELECT"
            | "QUIT"
            | "RESET"
            | "HELLO"
            | "INFO"
            | "DBSIZE"
            | "TIME"
            | "ROLE"
            | "COMMAND"
            | "LASTSAVE"
            | "EXISTS"
            | "TYPE"
            | "TTL"
            | "PTTL"
            | "EXPIRETIME"
            | "PEXPIRETIME"
            | "SCAN"
            | "SSCAN"
            | "HSCAN"
            | "ZSCAN"
            | "RANDOMKEY"
            | "DUMP"
            | "GET"
            | "MGET"
            | "GETRANGE"
            | "SUBSTR"
            | "STRLEN"
            | "GETBIT"
            | "BITCOUNT"
            | "BITPOS"
            | "BITFIELD_RO"
            | "LCS"
            | "HGET"
            | "HMGET"
            | "HGETALL"
            | "HEXISTS"
            | "HLEN"
            | "HKEYS"
            | "HVALS"
            | "HSTRLEN"
            | "HRANDFIELD"
            | "HTTL"
            | "HPTTL"
            | "HEXPIRETIME"
            | "HPEXPIRETIME"
            | "LLEN"
            | "LINDEX"
            | "LRANGE"
            | "LPOS"
            | "SCARD"
            | "SMEMBERS"
            | "SISMEMBER"
            | "SMISMEMBER"
            | "SRANDMEMBER"
            | "SDIFF"
            | "SINTER"
            | "SINTERCARD"
            | "SUNION"
            | "ZCARD"
            | "ZCOUNT"
            | "ZLEXCOUNT"
            | "ZRANGE"
            | "ZRANGEBYSCORE"
            | "ZRANGEBYLEX"
            | "ZREVRANGE"
            | "ZREVRANGEBYSCORE"
            | "ZREVRANGEBYLEX"
            | "ZRANK"
            | "ZREVRANK"
            | "ZSCORE"
            | "ZMSCORE"
            | "ZRANDMEMBER"
            | "ZDIFF"
            | "ZINTER"
            | "ZINTERCARD"
            | "ZUNION"
            | "XLEN"
            | "XRANGE"
            | "XREVRANGE"
            | "XREAD"
            | "XPENDING"
            | "PFCOUNT"
            | "GEOPOS"
            | "GEODIST"
            | "GEOHASH"
            | "GEOSEARCH"
            | "GEORADIUS_RO"
            | "GEORADIUSBYMEMBER_RO"
            | "EVAL_RO"
            | "EVALSHA_RO"
            | "FCALL_RO"
            | "JSON.GET"
            | "JSON.MGET"
            | "JSON.TYPE"
            | "JSON.STRLEN"
            | "JSON.ARRLEN"
            | "JSON.OBJKEYS"
            | "JSON.OBJLEN"
            | "JSON.RESP"
    ) {
        return ClassifiedOperation::new(OperationPerm::Query, "REDIS:READ");
    }

    // Fail-safe: any mutating or unrecognized command requires DML permission
    ClassifiedOperation::new(OperationPerm::Dml, "REDIS:WRITE")
}

/// Extract target Redis DB index if a console command starts with `SELECT <n>`.
pub fn extract_redis_select_db(command_line: &str) -> Option<u32> {
    let parts = split_command_words(command_line);
    if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("SELECT") {
        parts[1].parse::<u32>().ok()
    } else {
        None
    }
}

/// Classify a MongoDB aggregation pipeline JSON string (`$out` / `$merge` mutate data).
pub fn classify_mongo_aggregate(pipeline_json: &str) -> ClassifiedOperation {
    if let Ok(serde_json::Value::Array(stages)) = serde_json::from_str::<serde_json::Value>(pipeline_json) {
        for stage in &stages {
            if let Some(obj) = stage.as_object() {
                if obj.contains_key("$out") || obj.contains_key("$merge") {
                    return ClassifiedOperation::new(OperationPerm::Dml, "MONGO:AGGREGATE_WRITE");
                }
            }
        }
    } else if pipeline_json.contains("\"$out\"")
        || pipeline_json.contains("'$out'")
        || pipeline_json.contains("$out")
        || pipeline_json.contains("\"$merge\"")
        || pipeline_json.contains("'$merge'")
        || pipeline_json.contains("$merge")
    {
        return ClassifiedOperation::new(OperationPerm::Dml, "MONGO:AGGREGATE_WRITE");
    }
    ClassifiedOperation::new(OperationPerm::Query, "MONGO:AGGREGATE")
}

/// Classify a MongoDB `runCommand` JSON payload.
pub fn classify_mongo_run_command(command_json: &str) -> ClassifiedOperation {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(command_json) else {
        return ClassifiedOperation::new(OperationPerm::Admin, "MONGO:RUN_COMMAND_UNKNOWN");
    };
    let Some(first_key) = map.keys().next() else {
        return ClassifiedOperation::new(OperationPerm::Query, "MONGO:RUN_COMMAND_EMPTY");
    };
    let key = first_key.as_str();
    if key.eq_ignore_ascii_case("aggregate") {
        if let Some(pipeline) = map.get(first_key).or_else(|| map.get("pipeline")) {
            let text = pipeline.to_string();
            if text.contains("\"$out\"") || text.contains("\"$merge\"") {
                return ClassifiedOperation::new(OperationPerm::Dml, "MONGO:RUN_AGGREGATE_WRITE");
            }
        }
        if map.get("pipeline").is_some_and(|p| {
            let s = p.to_string();
            s.contains("\"$out\"") || s.contains("\"$merge\"")
        }) {
            return ClassifiedOperation::new(OperationPerm::Dml, "MONGO:RUN_AGGREGATE_WRITE");
        }
        return ClassifiedOperation::new(OperationPerm::Query, "MONGO:RUN_AGGREGATE");
    }
    if matches!(
        key,
        "ping"
            | "hello"
            | "isMaster"
            | "ismaster"
            | "buildInfo"
            | "buildinfo"
            | "serverStatus"
            | "dbStats"
            | "collStats"
            | "listDatabases"
            | "listCollections"
            | "listIndexes"
            | "find"
            | "count"
            | "distinct"
            | "explain"
            | "connectionStatus"
            | "whatsmyuri"
            | "hostInfo"
    ) {
        return ClassifiedOperation::new(OperationPerm::Query, "MONGO:RUN_COMMAND_RO");
    }
    if matches!(key, "insert" | "update" | "delete" | "findAndModify" | "findandmodify") {
        return ClassifiedOperation::new(OperationPerm::Dml, "MONGO:RUN_COMMAND_DML");
    }
    if matches!(key, "create" | "drop" | "dropDatabase" | "renameCollection" | "createIndexes" | "dropIndexes") {
        return ClassifiedOperation::new(OperationPerm::Ddl, "MONGO:RUN_COMMAND_DDL");
    }
    ClassifiedOperation::new(OperationPerm::Admin, "MONGO:RUN_COMMAND_ADMIN")
}

/// Redact passwords, tokens, and secrets embedded inside SQL, Redis, MongoDB, or JSON/KV statements
/// before persisting them to `audit.db`.
pub fn redact_sensitive_statement(statement: &str) -> String {
    static SQL_SECRET_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static REDIS_AUTH_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static REDIS_CONFIG_PASS_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static JSON_SECRET_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static KV_SECRET_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();

    let sql_re = SQL_SECRET_RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)\b(IDENTIFIED\s+BY(?:\s+PASSWORD)?\s+|PASSWORD\s*=?\s*|SECRET_ACCESS_KEY\s*=?\s*|AWS_SECRET_KEY\s*=?\s*|ACCESS_KEY_SECRET\s*=?\s*)('(?:''|[^'])*'|"(?:""|[^"])*")"#,
        )
        .expect("valid sql secret regex")
    });
    let redis_auth_re = REDIS_AUTH_RE
        .get_or_init(|| regex::Regex::new(r#"(?i)^\s*(AUTH)(?:\s+\S+)?\s+(\S+)\s*$"#).expect("valid redis auth regex"));
    let redis_cfg_re = REDIS_CONFIG_PASS_RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)\b(CONFIG\s+SET\s+(?:requirepass|masterauth)\s+)(\S+|"[^"]*"|'[^']*')"#)
            .expect("valid redis config pass regex")
    });
    let json_secret_re = JSON_SECRET_RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)("(?:pwd|password|newPassword|oldPassword|secret|secretKey|accessKeySecret|token|accessToken|apiKey)"\s*:\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#,
        )
        .expect("valid json secret regex")
    });
    let kv_secret_re = KV_SECRET_RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)\b((?:password|new_password|secret_key|access_token|api_key|acl_token)\s*=\s*)([^\s,;)]+)"#,
        )
        .expect("valid kv secret regex")
    });

    let out = sql_re.replace_all(statement, "${1}'***'");
    let out = redis_auth_re.replace_all(&out, "${1} ***");
    let out = redis_cfg_re.replace_all(&out, "${1}***");
    let out = json_secret_re.replace_all(&out, "${1}\"***\"");
    let out = kv_secret_re.replace_all(&out, "${1}***");
    out.into_owned()
}

fn split_command_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.trim().chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch.is_whitespace() {
                    if !current.is_empty() {
                        words.push(std::mem::take(&mut current));
                    }
                } else {
                    current.push(ch);
                }
            }
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}
