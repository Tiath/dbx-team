// Modified by Tiath for DBX Team Edition
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
    Json,
};
use dbx_core::{changelog, update};
use serde::Deserialize;

use crate::error::AppError;
use crate::state::WebState;

const DEFAULT_TEAM_UPDATE_REPO: &str = "Tiath/dbx-team";
/// Fallback revision when no release version is injected at runtime.
///
/// Release binaries are version-agnostic: `team-release.yml` reuses a binary
/// across tags whose backend sources are unchanged, so the release version is
/// supplied at runtime (container `ENV DBX_TEAM_VERSION`, the standalone
/// `dbx-team` launcher, or the `VERSION` file shipped next to `bin/`). Do not
/// bump this per release: editing it changes the backend fingerprint and
/// forces a full Rust recompile of every release.
const DEFAULT_TEAM_REVISION: &str = "team";

fn team_update_repo() -> String {
    std::env::var("DBX_TEAM_UPDATE_REPO")
        .ok()
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| s.contains('/'))
        .unwrap_or_else(|| DEFAULT_TEAM_UPDATE_REPO.to_string())
}

pub fn current_app_version(team_mode: bool) -> String {
    if !team_mode {
        return env!("CARGO_PKG_VERSION").to_string();
    }
    if let Some(explicit) = std::env::var("DBX_TEAM_VERSION").ok().and_then(|raw| normalize_team_version(&raw)) {
        return explicit;
    }
    if let Some(bundled) = bundled_team_version() {
        return bundled;
    }
    if let Some(baked) = option_env!("DBX_TEAM_VERSION").and_then(normalize_team_version) {
        return baked;
    }
    format!("{}-{DEFAULT_TEAM_REVISION}", env!("CARGO_PKG_VERSION"))
}

fn normalize_team_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Reads the `VERSION` file that standalone release archives ship next to
/// `bin/dbx-web`, so running the binary directly still reports the release.
fn bundled_team_version() -> Option<String> {
    static BUNDLED: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    BUNDLED
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let bin_dir = exe.parent()?;
            let mut candidates = vec![bin_dir.join("VERSION")];
            if let Some(root) = bin_dir.parent() {
                candidates.push(root.join("VERSION"));
            }
            candidates
                .into_iter()
                .find_map(|path| std::fs::read_to_string(path).ok().and_then(|raw| normalize_team_version(&raw)))
        })
        .clone()
}

pub async fn get_version(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let team_mode = state.is_team_mode();
    Json(serde_json::json!({
        "version": current_app_version(team_mode),
        "demoMode": state.demo_mode,
        "teamMode": team_mode,
    }))
}

#[derive(serde::Deserialize)]
pub struct UpdateCheckParams {
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub source: Option<dbx_core::DownloadSource>,
    #[serde(default)]
    pub channel: Option<dbx_core::update::UpdateChannel>,
}

#[derive(Debug, Deserialize)]
struct GithubTeamRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

fn build_team_http_client() -> Result<reqwest::Client, AppError> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10)).user_agent("dbx-team-update-checker");
    if let Some(proxy_url) = update::system_proxy_url() {
        let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| AppError::from(format!("Invalid proxy URL: {e}")))?;
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(|e| AppError::from(format!("Failed to build HTTP client: {e}")))
}

fn build_team_up_to_date_info(repo: &str, current_version: &str) -> update::UpdateInfo {
    let release_tag = format!("v{}", update::normalize_version(current_version));
    update::UpdateInfo {
        current_version: current_version.to_string(),
        latest_version: update::normalize_version(current_version),
        update_available: false,
        portable_mode: false,
        manual_update_only: true,
        release_name: format!("DBX Team {release_tag}"),
        release_url: format!("https://github.com/{repo}/releases"),
        release_notes: String::new(),
        channel: update::UpdateChannel::Stable,
        release_tag,
        is_promoted: false,
        promoted_from: None,
    }
}

async fn check_team_updates() -> Result<update::UpdateInfo, AppError> {
    let repo = team_update_repo();
    let current_version = current_app_version(true);
    let client = build_team_http_client()?;
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let response = match client.get(&url).header(reqwest::header::ACCEPT, "application/vnd.github+json").send().await {
        Ok(resp) => resp,
        Err(err) => return Err(AppError::from(format!("Failed to query {repo} releases: {err}"))),
    };

    // Private repository or no published GitHub Release yet: report current build as up-to-date
    // while pointing release links to the Team repository instead of upstream single-user DBX.
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(build_team_up_to_date_info(&repo, &current_version));
    }
    let response = response.error_for_status().map_err(|e| AppError::from(format!("Update check failed: {e}")))?;
    let gh: GithubTeamRelease =
        response.json().await.map_err(|e| AppError::from(format!("Failed to parse GitHub release metadata: {e}")))?;

    let latest_version = update::normalize_version(&gh.tag_name);
    let normalized_current = update::normalize_version(&current_version);
    let update_available = update::is_newer_version(&latest_version, &normalized_current);
    let release_tag = if gh.tag_name.starts_with('v') || gh.tag_name.starts_with('V') {
        gh.tag_name
    } else {
        format!("v{}", gh.tag_name)
    };
    let release_name = gh.name.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| format!("DBX Team {release_tag}"));
    let release_url = gh
        .html_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases/tag/{release_tag}"));

    Ok(update::UpdateInfo {
        current_version,
        latest_version,
        update_available,
        portable_mode: false,
        manual_update_only: true,
        release_name,
        release_url,
        release_notes: gh.body.unwrap_or_default(),
        channel: if gh.prerelease { update::UpdateChannel::Beta } else { update::UpdateChannel::Stable },
        release_tag,
        is_promoted: false,
        promoted_from: None,
    })
}

async fn fetch_team_github_releases() -> Result<Vec<GithubTeamRelease>, AppError> {
    let repo = team_update_repo();
    let client = build_team_http_client()?;
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page=20");
    let response = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| AppError::from(format!("Failed to fetch {repo} releases: {e}")))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    let releases: Vec<GithubTeamRelease> = response
        .error_for_status()
        .map_err(|e| AppError::from(format!("Failed to fetch {repo} releases: {e}")))?
        .json()
        .await
        .map_err(|e| AppError::from(format!("Failed to parse {repo} releases: {e}")))?;
    Ok(releases.into_iter().filter(|r| !r.draft).collect())
}

fn github_release_to_changelog(release: GithubTeamRelease) -> changelog::ChangelogRelease {
    let date = release.published_at.as_deref().and_then(|ts| ts.split('T').next()).unwrap_or_default().to_string();
    let name = release.name.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| release.tag_name.clone());
    let mut items = Vec::new();
    if let Some(body) = release.body {
        for raw_line in body.lines() {
            let trimmed = raw_line.trim().trim_start_matches(['-', '*', '•']).trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            items.push(changelog::ChangelogItem { title: trimmed.to_string(), desc: String::new() });
        }
    }
    let sections = if items.is_empty() {
        Vec::new()
    } else {
        vec![changelog::ChangelogSection { r#type: "feat".to_string(), title: "DBX Team Edition".to_string(), items }]
    };
    changelog::ChangelogRelease { tag: release.tag_name, name, date, sections }
}

pub async fn check_for_updates(
    State(state): State<Arc<WebState>>,
    Query(params): Query<UpdateCheckParams>,
) -> Result<Json<serde_json::Value>, AppError> {
    if state.is_team_mode() {
        let info = check_team_updates().await?;
        return Ok(Json(serde_json::to_value(info).map_err(|e| AppError::from(e.to_string()))?));
    }
    let locale = params.locale.unwrap_or_else(|| "zh-CN".to_string());
    let release = update::fetch_latest_release_for_channel(
        &locale,
        params.source.unwrap_or_default(),
        params.channel.unwrap_or_default(),
    )
    .await
    .map_err(AppError::from)?;
    let info = update::build_update_info(release, env!("CARGO_PKG_VERSION"));
    Ok(Json(serde_json::to_value(info).map_err(|e| AppError::from(e.to_string()))?))
}

#[derive(serde::Deserialize)]
pub struct ChangelogParams {
    #[serde(default)]
    pub lang: Option<String>,
}

pub async fn fetch_changelog(
    State(state): State<Arc<WebState>>,
    Query(params): Query<ChangelogParams>,
) -> Result<Json<changelog::ChangelogData>, AppError> {
    if state.is_team_mode() {
        let gh_releases = fetch_team_github_releases().await?;
        let updated_at = gh_releases.first().and_then(|r| r.published_at.clone()).unwrap_or_default();
        let releases = gh_releases.into_iter().map(github_release_to_changelog).collect();
        return Ok(Json(changelog::ChangelogData { updated_at, releases }));
    }
    let lang = params.lang.unwrap_or_else(|| "en".to_string());
    let data = changelog::fetch_changelog(&lang).await.map_err(AppError::from)?;
    Ok(Json(data))
}

pub async fn fetch_changelog_index(
    State(state): State<Arc<WebState>>,
    Query(params): Query<ChangelogParams>,
) -> Result<Json<changelog::ChangelogIndex>, AppError> {
    if state.is_team_mode() {
        let gh_releases = fetch_team_github_releases().await?;
        let updated_at = gh_releases.first().and_then(|r| r.published_at.clone()).unwrap_or_default();
        let releases = gh_releases
            .into_iter()
            .map(|r| {
                let date =
                    r.published_at.as_deref().and_then(|ts| ts.split('T').next()).unwrap_or_default().to_string();
                let name = r.name.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| r.tag_name.clone());
                changelog::ChangelogReleaseSummary { tag: r.tag_name, name, date }
            })
            .collect();
        return Ok(Json(changelog::ChangelogIndex { updated_at, releases }));
    }
    let lang = params.lang.unwrap_or_else(|| "en".to_string());
    let index = changelog::fetch_changelog_index(&lang).await.map_err(AppError::from)?;
    Ok(Json(index))
}

pub async fn fetch_changelog_release(
    State(state): State<Arc<WebState>>,
    Path(tag): Path<String>,
    Query(params): Query<ChangelogParams>,
) -> Result<Json<changelog::ChangelogRelease>, AppError> {
    if state.is_team_mode() {
        let gh_releases = fetch_team_github_releases().await?;
        if let Some(found) = gh_releases.into_iter().find(|r| r.tag_name == tag) {
            return Ok(Json(github_release_to_changelog(found)));
        }
        return Ok(Json(changelog::ChangelogRelease {
            tag: tag.clone(),
            name: tag,
            date: String::new(),
            sections: Vec::new(),
        }));
    }
    let lang = params.lang.unwrap_or_else(|| "en".to_string());
    let release = changelog::fetch_changelog_release(&lang, &tag).await.map_err(AppError::from)?;
    Ok(Json(release))
}
