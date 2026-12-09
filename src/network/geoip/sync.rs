// Copyright 2025 Vladimir Souchet
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Background sync task: periodically fetches the encrypted IPDB archive,
//! decrypts it, and imports it into the local LMDB store.
//!
//! The task runs in a dedicated tokio task, checking the remote version
//! at the configured interval and only downloading if the version has
//! changed (or if the local store is empty).

use std::time::Duration;

use tracing::{error, info, warn};

use super::archive;
use crate::config::config::AppConfig;

/// Starts the background sync task if the `geoip` config section is enabled.
///
/// The task will:
/// 1. Check the remote database version at the configured interval
/// 2. If newer (or if local is empty), download the archive
/// 3. Decrypt and import it into the local LMDB store
///
/// Errors are logged but do not crash the application; the task will
/// retry at the next interval.
pub fn spawn_sync_task(config: &AppConfig) {
    let geoip = &config.geoip;
    if !geoip.enabled {
        return;
    }

    let interval_secs = geoip.refresh_interval_secs;
    if interval_secs == 0 {
        warn!("GeoIP: refresh_interval_secs is 0; sync disabled");
        return;
    }

    let url = geoip.url.clone();
    let key_hex = geoip.key.clone();
    let db_path = geoip.db_path.clone();
    let version_url = geoip.version_url.clone();

    tokio::spawn(async move {
        info!(interval_secs, url, "GeoIP: background sync task started");

        let mut last_version: Option<u64> = None;
        // No global `.timeout()` here: the archive download streams
        // ~1+ GiB and a total-time budget would abort large/slow
        // downloads mid-stream (the ipdb server then logs a truncated
        // stream). Instead: a short connect timeout, and a read timeout
        // that only fires when the connection goes *silent* — data
        // flowing keeps the download alive however long it takes.
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(120))
            .build()
            .expect("reqwest client build failed");

        loop {
            // Check the remote version.
            let version_url_ref = version_url.as_deref().unwrap_or("/");
            let remote_version = match fetch_version(&client, version_url_ref).await {
                Ok(v) => v,
                Err(e) => {
                    error!(error = %e, "GeoIP: version check failed");
                    continue;
                }
            };

            // Skip if the version hasn't changed.
            if let Some(local) = last_version
                && local == remote_version
            {
                tracing::debug!(
                    version = remote_version,
                    "GeoIP: version unchanged, skipping"
                );
                continue;
            }

            info!(
                version = remote_version,
                previous = last_version,
                "GeoIP: new version available, downloading"
            );

            // Download the archive.
            let url_ref = url.as_deref().unwrap_or("/");
            let key_ref = key_hex.as_deref().unwrap_or("");
            match download_and_import(&client, url_ref, key_ref, &db_path).await {
                Ok(imported_version) => {
                    last_version = Some(imported_version);
                    info!(version = imported_version, "GeoIP: import complete");
                    // Sleep AFTER the check so the first check runs promptly
                    // at startup (fresh installs populate their base right
                    // away), then at the configured interval thereafter.
                    tokio::time::sleep(Duration::from_secs(interval_secs)).await;
                }
                Err(e) => {
                    // Retry quickly instead of waiting the full refresh
                    // interval: failures are often transient (ipdb still
                    // syncing at boot, server restarting, network blip).
                    // A fixed short backoff picks the database up soon
                    // without hammering the server.
                    error!(
                        error = %e,
                        retry_in_secs = RETRY_DELAY_SECS,
                        "GeoIP: download/import failed"
                    );
                    tokio::time::sleep(Duration::from_secs(RETRY_DELAY_SECS)).await;
                }
            }
        }
    });
}

/// Fetches the remote database version via HTTP.
async fn fetch_version(client: &reqwest::Client, version_url: &str) -> Result<u64, String> {
    let resp = client
        .get(version_url)
        .send()
        .await
        .map_err(|e| format!("HTTP error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "HTTP {}: {}",
            resp.status(),
            resp.status().canonical_reason().unwrap_or("?")
        ));
    }

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("JSON decode error: {e}"))?;

    json.get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "missing or invalid 'version' field".to_string())
}

/// Delay between two download attempts after a failure (seconds).
const RETRY_DELAY_SECS: u64 = 60;

/// Downloads the encrypted archive and imports it into the local LMDB store.
///
/// The archive is streamed to a temporary file on disk rather than
/// buffered in RAM: archives are 1+ GiB and hosts may be memory
/// constrained. The temp file is removed after import, success or failure.
async fn download_and_import(
    client: &reqwest::Client,
    archive_url: &str,
    key_hex: &str,
    db_path: &str,
) -> Result<u64, String> {
    let key = archive::parse_key(key_hex).map_err(|e| format!("key parse error: {e}"))?;

    let mut resp = client
        .get(archive_url)
        .header("X-Ipdb-Export-Key", key_hex.trim())
        .send()
        .await
        .map_err(|e| format!("download error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "HTTP {}: {}",
            resp.status(),
            resp.status().canonical_reason().unwrap_or("?")
        ));
    }

    // Stream the body to a temp file next to the database directory,
    // chunk by chunk — constant, small memory footprint whatever the
    // archive size.
    let tmp_path = format!("{db_path}.download.tmp");
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp_path)
            .map_err(|e| format!("temp file error: {e}"))?;
        let mut downloaded: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("body read error: {e}"))?
        {
            file.write_all(&chunk)
                .map_err(|e| format!("temp write error: {e}"))?;
            downloaded += chunk.len() as u64;
        }
        file.flush()
            .map_err(|e| format!("temp flush error: {e}"))?;
        tracing::debug!(
            path = %tmp_path,
            bytes = downloaded,
            "GeoIP: archive streamed to temp file"
        );
    }

    // Import in a blocking task to avoid starving the async runtime.
    let db_path_owned = db_path.to_string();
    let tmp_path_owned = tmp_path.clone();
    let version = tokio::task::spawn_blocking(move || {
        let result = (|| -> Result<u64, archive::ArchiveError> {
            let file = std::fs::File::open(&tmp_path_owned)
                .map_err(|e| archive::ArchiveError::BadFormat(format!("temp file error: {e}")))?;
            let mut buf_reader = std::io::BufReader::new(file);
            archive::import_archive(&key, &db_path_owned, &mut buf_reader)
        })();
        // Le fichier temporaire est supprimé dans tous les cas.
        let _ = std::fs::remove_file(&tmp_path_owned);
        result
    })
    .await
    .map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("spawn_blocking join error: {e}")
    })?
    .map_err(|e| e.to_string())?;

    Ok(version)
}
