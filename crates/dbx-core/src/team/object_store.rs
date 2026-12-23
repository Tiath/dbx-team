// Copyright 2026 Tiath — DBX Team Edition
// SPDX-License-Identifier: Apache-2.0
//! S3 / MinIO object storage adapter for L2 Kubernetes multi-replica cluster deployments.
//!
//! Stores Web export artifacts (`exports/<export_id>/<filename>`) and scheduled database
//! backup archives (`backups/<run_id>/<index>/<filename>`) in an S3-compatible bucket so
//! any replica Pod can serve downloads or restore previews regardless of which Pod generated
//! the file.

use std::path::Path;
use std::sync::Arc;

use crate::persistence::cloud_sync::{S3Client, S3Config};

#[derive(Debug, Clone)]
pub struct ClusterS3Settings {
    pub endpoint: Option<String>,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub key_prefix: String,
    pub force_path_style: bool,
}

impl ClusterS3Settings {
    pub fn from_env() -> Result<Option<Self>, String> {
        let bucket = read_env_or_file("DBX_S3_BUCKET")?;
        let endpoint = read_env_or_file("DBX_S3_ENDPOINT")?;
        let access_key_id = read_env_or_file("DBX_S3_ACCESS_KEY_ID")?;
        let secret_access_key = read_env_or_file("DBX_S3_SECRET_ACCESS_KEY")?;

        if bucket.is_none() && endpoint.is_none() && access_key_id.is_none() && secret_access_key.is_none() {
            return Ok(None);
        }

        let bucket = bucket.ok_or_else(|| "DBX_S3_BUCKET is required when configuring S3/MinIO storage".to_string())?;
        let access_key_id = access_key_id
            .ok_or_else(|| "DBX_S3_ACCESS_KEY_ID is required when DBX_S3_BUCKET is configured".to_string())?;
        let secret_access_key = secret_access_key
            .ok_or_else(|| "DBX_S3_SECRET_ACCESS_KEY is required when DBX_S3_BUCKET is configured".to_string())?;

        let region = read_env_or_file("DBX_S3_REGION")?.unwrap_or_else(|| "us-east-1".to_string());
        let key_prefix = read_env_or_file("DBX_S3_PREFIX")?
            .map(|p| p.trim_matches('/').to_string())
            .unwrap_or_else(|| "dbx-team".to_string());

        // Default to path-style addressing whenever a custom endpoint (e.g. MinIO in K8s) is configured.
        let default_path_style = endpoint.is_some();
        let force_path_style = std::env::var("DBX_S3_FORCE_PATH_STYLE")
            .ok()
            .map(|raw| matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(default_path_style);

        Ok(Some(Self { endpoint, region, bucket, access_key_id, secret_access_key, key_prefix, force_path_style }))
    }
}

fn read_env_or_file(var_name: &str) -> Result<Option<String>, String> {
    let file_var = format!("{var_name}_FILE");
    if let Ok(file_path) = std::env::var(&file_var) {
        let trimmed_path = file_path.trim();
        if !trimmed_path.is_empty() {
            let content = std::fs::read_to_string(trimmed_path)
                .map_err(|e| format!("Failed to read {file_var} from '{trimmed_path}': {e}"))?;
            let value = content.trim_end_matches(['\r', '\n']).trim().to_string();
            if !value.is_empty() {
                return Ok(Some(value));
            }
        }
    }
    Ok(std::env::var(var_name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
}

#[derive(Clone)]
pub struct ClusterObjectStore {
    client: Arc<S3Client>,
    bucket: String,
    key_prefix: String,
}

impl ClusterObjectStore {
    pub fn new(settings: ClusterS3Settings) -> Result<Self, String> {
        let s3_cfg = S3Config {
            endpoint: settings.endpoint,
            region: Some(settings.region),
            bucket: settings.bucket.clone(),
            access_key_id: settings.access_key_id,
            secret_access_key: Some(settings.secret_access_key),
            object_key: None,
            force_path_style: settings.force_path_style,
        };
        let client = S3Client::new(s3_cfg)?;
        Ok(Self {
            client: Arc::new(client),
            bucket: settings.bucket,
            key_prefix: settings.key_prefix.trim_matches('/').to_string(),
        })
    }

    pub fn from_env() -> Result<Option<Self>, String> {
        match ClusterS3Settings::from_env()? {
            Some(settings) => Self::new(settings).map(Some),
            None => Ok(None),
        }
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn scoped_key(&self, relative_key: &str) -> String {
        let rel = relative_key.trim_matches('/');
        if self.key_prefix.is_empty() {
            rel.to_string()
        } else {
            format!("{}/{rel}", self.key_prefix)
        }
    }

    pub async fn check_health(&self) -> Result<(), String> {
        self.client.test().await
    }

    pub async fn put_bytes(
        &self,
        relative_key: &str,
        bytes: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<String, String> {
        let full_key = self.scoped_key(relative_key);
        self.client.put_object_bytes(&full_key, bytes, content_type).await?;
        Ok(full_key)
    }

    pub async fn put_raw_key_bytes(
        &self,
        full_key: &str,
        bytes: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<(), String> {
        self.client.put_object_bytes(full_key, bytes, content_type).await
    }

    pub async fn get_raw_key_bytes(&self, full_key: &str) -> Result<Option<Vec<u8>>, String> {
        self.client.get_object_bytes(full_key).await
    }

    pub async fn get_bytes(&self, relative_key: &str) -> Result<Option<Vec<u8>>, String> {
        let full_key = self.scoped_key(relative_key);
        self.client.get_object_bytes(&full_key).await
    }

    pub async fn delete_raw_key(&self, full_key: &str) -> Result<(), String> {
        self.client.delete_object(full_key).await
    }

    pub async fn delete_relative(&self, relative_key: &str) -> Result<(), String> {
        let full_key = self.scoped_key(relative_key);
        self.client.delete_object(&full_key).await
    }

    pub async fn upload_file(
        &self,
        relative_key: &str,
        local_path: &Path,
        content_type: Option<&str>,
    ) -> Result<String, String> {
        let bytes = tokio::fs::read(local_path)
            .await
            .map_err(|e| format!("Failed to read local file '{}' for S3 upload: {e}", local_path.display()))?;
        self.put_bytes(relative_key, bytes, content_type).await
    }

    pub async fn download_to_file(&self, full_key: &str, local_path: &Path) -> Result<bool, String> {
        let Some(bytes) = self.get_raw_key_bytes(full_key).await? else {
            return Ok(false);
        };
        if let Some(parent) = local_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("Failed to create parent directory '{}': {e}", parent.display()))?;
        }
        let tmp_path = local_path.with_extension(format!("part-{}", uuid::Uuid::new_v4().simple()));
        tokio::fs::write(&tmp_path, &bytes)
            .await
            .map_err(|e| format!("Failed to write downloaded S3 artifact '{}': {e}", tmp_path.display()))?;
        tokio::fs::rename(&tmp_path, local_path)
            .await
            .map_err(|e| format!("Failed to commit downloaded S3 artifact '{}': {e}", local_path.display()))?;
        Ok(true)
    }
}
