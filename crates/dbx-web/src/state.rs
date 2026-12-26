// Modified by Tiath for DBX Team Edition
use dbx_core::connection::AppState;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::{broadcast, watch, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::sse::TransferProgressChannel;

pub struct LoginRateLimit {
    pub fail_count: u32,
    pub locked_until: Option<std::time::Instant>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebExportFile {
    pub file_path: String,
    pub download_filename: String,
    pub format: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NacosImportContext {
    pub owner_session: Option<String>,
    pub connection_id: String,
    pub target_namespace: String,
    pub plan_hash: String,
}

pub struct WebState {
    pub app: Arc<AppState>,
    pub data_dir: PathBuf,
    /// Extra absolute roots allowed for connection-level `docsNotesPath`
    /// beyond `data_dir/docs-notes` (`DBX_DOCS_NOTES_ROOTS`), resolved once at
    /// startup; injectable so notes containment is testable (see `docs`).
    pub notes_roots: Vec<PathBuf>,
    pub public_base_path: String,
    pub password_disabled: bool,
    /// Whether the web UI may reveal saved connection passwords.
    pub password_viewer_enabled: bool,
    /// `DBX_DEMO_MODE`：公网演示部署的封锁开关（见 `demo` 模块）。
    pub demo_mode: bool,
    pub password_hash: RwLock<Option<String>>,
    pub sessions: RwLock<HashSet<String>>,
    pub manual_transactions: RwLock<HashMap<String, String>>,
    pub sse_channels: RwLock<HashMap<String, broadcast::Sender<String>>>,
    pub transfer_progress_channels: RwLock<HashMap<String, Arc<TransferProgressChannel>>>,
    pub table_import_channels: RwLock<HashMap<String, watch::Sender<String>>>,
    pub sql_file_executions: RwLock<HashMap<String, CancellationToken>>,
    /// Failure logs of the executions this process ran, scoped to the session
    /// that started them (dbx#11619).
    pub sql_file_failure_logs: dbx_core::sql_file_import::SqlFileFailureLogRegistry,
    pub managed_sql_previews: crate::routes::sql_file::ManagedSqlPreviews,
    pub nacos_imports: RwLock<HashMap<String, NacosImportContext>>,
    pub login_rate_limit: Mutex<LoginRateLimit>,
    /// Single-use image challenges gating `auth::login`.
    pub captchas: crate::captcha::CaptchaStore,
    /// When `auth::login` demands a challenge. Editable from `设置 → 安全`
    /// unless `DBX_WEB_CAPTCHA` pinned it.
    pub captcha_mode: tokio::sync::RwLock<crate::captcha::CaptchaMode>,
    /// `DBX_WEB_CAPTCHA` was set, so the settings dialog must not offer to
    /// change it.
    pub captcha_env_locked: bool,
    /// Completed Web export temp files waiting for the browser download.
    pub export_files: RwLock<HashMap<String, WebExportFile>>,
    pub(crate) download_jobs: crate::routes::export_download::DownloadJobs,
    pub ssh_prompts: Arc<crate::ssh_prompt::SshPromptHub>,
    pub migration_ready: Arc<AtomicBool>,
    pub web_mcp: Arc<crate::web_mcp::WebMcpRuntime>,
}

impl WebState {
    pub fn is_team_mode(&self) -> bool {
        self.app.team_runtime().is_some()
    }

    pub fn team_cluster(&self) -> Option<Arc<dbx_core::team::TeamClusterCoordinator>> {
        self.app.team_runtime().and_then(|t| t.cluster.clone())
    }

    pub fn has_cluster_object_store(&self) -> bool {
        self.app.team_runtime().is_some_and(|t| t.cluster.is_some() && t.object_store.is_some())
    }

    /// Register an already-written export file locally and upload it to S3/MinIO when cluster object storage is active.
    pub async fn register_ready_export_file(&self, export_id: &str, file: WebExportFile) {
        if let Some(cluster) = self.team_cluster() {
            let owner = dbx_core::team::current_principal().map(|p| p.user_id.clone());
            if let Err(err) = cluster
                .publish_export_artifact(
                    export_id,
                    std::path::Path::new(&file.file_path),
                    &file.download_filename,
                    &file.format,
                    owner.as_deref(),
                )
                .await
            {
                log::warn!("[team-cluster] Failed to upload ready export artifact '{export_id}' to S3/MinIO: {err}");
            }
        }
        self.export_files.write().await.insert(export_id.to_string(), file);
    }

    /// Upload an in-place completed export file (already registered in `export_files`) to S3/MinIO before firing terminal SSE.
    pub async fn publish_existing_export_file(&self, export_id: &str) {
        let Some(cluster) = self.team_cluster() else {
            return;
        };
        let Some(file) = self.export_files.read().await.get(export_id).cloned() else {
            return;
        };
        let owner = dbx_core::team::current_principal().map(|p| p.user_id.clone());
        if let Err(err) = cluster
            .publish_export_artifact(
                export_id,
                std::path::Path::new(&file.file_path),
                &file.download_filename,
                &file.format,
                owner.as_deref(),
            )
            .await
        {
            log::warn!("[team-cluster] Failed to upload completed export artifact '{export_id}' to S3/MinIO: {err}");
        }
    }

    /// Remove an export file from both local state and cluster S3/MinIO registry.
    pub async fn remove_export_file(&self, export_id: &str) -> Option<WebExportFile> {
        let local = self.export_files.write().await.remove(export_id);
        if let Some(cluster) = self.team_cluster() {
            cluster.remove_export_artifact(export_id).await;
        }
        local
    }

    /// Consume an export file's bytes from local disk (fast path) or peer S3/MinIO storage (cross-Pod path).
    pub async fn take_export_file_bytes(
        &self,
        export_id: &str,
        not_found_msg: &str,
    ) -> Result<(String, String, Vec<u8>), String> {
        if let Some(export_file) = self.export_files.write().await.remove(export_id) {
            if let Some(cluster) = self.team_cluster() {
                cluster.remove_export_artifact(export_id).await;
            }
            let data = tokio::fs::read(&export_file.file_path).await.map_err(|e| e.to_string())?;
            let _ = tokio::fs::remove_file(&export_file.file_path).await;
            return Ok((export_file.download_filename, export_file.format, data));
        }
        if let Some(cluster) = self.team_cluster() {
            if let Some(found) = cluster.consume_export_artifact(export_id).await? {
                return Ok(found);
            }
        }
        Err(not_found_msg.to_string())
    }

    /// Consume an export file as a `WebExportFile` path (materializing a temp file from S3/MinIO if produced on a peer Pod).
    pub async fn take_export_file_for_stream(
        &self,
        export_id: &str,
        not_found_msg: &str,
    ) -> Result<WebExportFile, String> {
        if let Some(export_file) = self.export_files.write().await.remove(export_id) {
            if let Some(cluster) = self.team_cluster() {
                cluster.remove_export_artifact(export_id).await;
            }
            return Ok(export_file);
        }
        if let Some(cluster) = self.team_cluster() {
            if let Some((download_filename, format, bytes)) = cluster.consume_export_artifact(export_id).await? {
                let tmp = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
                let (mut file, path) = tmp.keep().map_err(|e| e.to_string())?;
                use std::io::Write as _;
                file.write_all(&bytes).map_err(|e| e.to_string())?;
                return Ok(WebExportFile { file_path: path.to_string_lossy().into_owned(), download_filename, format });
            }
        }
        Err(not_found_msg.to_string())
    }

    pub fn effective_password_viewer_enabled(&self) -> bool {
        if self.is_team_mode() {
            let is_admin = dbx_core::team::current_principal().is_some_and(|p| p.role.is_admin());
            return self.password_viewer_enabled && is_admin;
        }
        self.password_viewer_enabled
    }

    pub async fn remove_sse_channel(&self, id: &str) {
        self.sse_channels.write().await.remove(id);
    }

    /// Test helper: full field set so new WebState fields don't break scattered test fixtures.
    #[cfg(test)]
    pub fn for_tests(app: Arc<AppState>, data_dir: PathBuf) -> Self {
        let web_mcp = if let Some(team) = app.team_runtime().cloned() {
            Arc::new(crate::web_mcp::WebMcpRuntime::disabled_team(team))
        } else {
            Arc::new(crate::web_mcp::WebMcpRuntime::disabled())
        };
        Self {
            app,
            data_dir,
            notes_roots: Vec::new(),
            public_base_path: "/".to_string(),
            password_disabled: false,
            password_viewer_enabled: true,
            demo_mode: false,
            password_hash: RwLock::new(None),
            sessions: RwLock::new(HashSet::new()),
            manual_transactions: Default::default(),
            sse_channels: RwLock::new(HashMap::new()),
            transfer_progress_channels: RwLock::new(HashMap::new()),
            table_import_channels: RwLock::new(HashMap::new()),
            sql_file_failure_logs: Default::default(),
            sql_file_executions: RwLock::new(HashMap::new()),
            managed_sql_previews: Default::default(),
            nacos_imports: RwLock::new(HashMap::new()),
            login_rate_limit: Mutex::new(LoginRateLimit { fail_count: 0, locked_until: None }),
            captchas: crate::captcha::CaptchaStore::new(),
            captcha_mode: tokio::sync::RwLock::new(crate::captcha::CaptchaMode::Auto),
            captcha_env_locked: false,
            export_files: RwLock::new(HashMap::new()),
            download_jobs: Default::default(),
            ssh_prompts: Arc::new(crate::ssh_prompt::SshPromptHub::new()),
            migration_ready: Arc::new(AtomicBool::new(true)),
            web_mcp,
        }
    }
}
