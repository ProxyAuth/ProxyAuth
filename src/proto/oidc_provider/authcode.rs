//! Local LMDB store for OIDC authorization codes — the short-lived,
//! single-use code `/authorize` hands the browser, which the backend
//! (the relying party) then exchanges at `/token` for an `id_token`.
//!
//! Its own LMDB environment, same reasoning as `reset::db`'s: kept
//! independent from every other LMDB use in the codebase so none of
//! them are coupled by initialization order.
//!
//! # Validate-and-consume is atomic from the start here
//!
//! `reset::db`'s original design split validation (read-only) and
//! consumption (delete) into two separate calls, which turned out to
//! leave a real race window — the same token could validate twice if
//! two requests landed close enough together (see
//! `reset::db::validate_and_consume_token`'s own doc comment for the
//! full incident). An authorization code is exactly the same category
//! of single-use secret, so this store only ever exposes one atomic
//! `validate_and_consume` operation — there's no separate read-only
//! `validate` at all, deliberately, so a future caller can't
//! accidentally reintroduce that same class of bug by reaching for a
//! two-step version that doesn't exist here.

use crate::encoders::hex::encode_hex;
use once_cell::sync::OnceCell;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use time::OffsetDateTime;

static AUTHCODE_ENV: OnceCell<lmdb::Environment> = OnceCell::new();
static AUTHCODE_MUTEX: Mutex<()> = Mutex::new(());

const DB_NAME: &str = "oidc_authcode";

/// Codes are deliberately very short-lived — unlike a password-reset
/// link (meant to survive the time it takes a human to check their
/// email), an authorization code is meant to survive one immediate
/// server-to-server redirect-and-exchange, typically well under a
/// second in practice. 120s leaves headroom for a slow network
/// without meaningfully widening the window an intercepted code stays
/// dangerous in.
pub const AUTHCODE_TTL_SECS: i64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthCodeEntry {
    pub client_id: String,
    pub redirect_uri: String,
    pub username: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String, // always "S256" — see authorize.rs
    pub expires_at: i64,
}

fn authcode_path() -> PathBuf {
    let base = std::env::var("PROXYAUTH_OIDC_AUTHCODE_PATH")
        .unwrap_or_else(|_| "/opt/proxyauth/db/oidc_authcode".to_string());
    PathBuf::from(base)
}

fn env() -> Result<&'static lmdb::Environment, String> {
    if let Some(env) = AUTHCODE_ENV.get() {
        return Ok(env);
    }

    let path = authcode_path();
    std::fs::create_dir_all(&path)
        .map_err(|e| format!("Failed to create OIDC authcode dir {}: {e}", path.display()))?;

    // SECURITY: same reasoning as reset::db's own directory — an
    // authorization code, however short-lived, is a genuine
    // single-use credential (it's what stands between "logged in with
    // ProxyAuth" and "the backend has an id_token"). Owner-only rather
    // than relying on the process umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
    }

    let env = lmdb::Environment::new()
        .set_max_dbs(1)
        .open(Path::new(&path))
        .map_err(|e| {
            format!(
                "Failed to open OIDC authcode LMDB at {}: {e}",
                path.display()
            )
        })?;

    env.create_db(Some(DB_NAME), lmdb::DatabaseFlags::empty())
        .map_err(|e| format!("Failed to create/open OIDC authcode LMDB db: {e}"))?;

    let _ = AUTHCODE_ENV.set(env);
    spawn_purger_once();
    AUTHCODE_ENV
        .get()
        .ok_or_else(|| "OIDC authcode LMDB environment failed to initialize".to_string())
}

/// Spawns the expired-code sweeper exactly once, on first store init.
///
/// Codes that are created but never exchanged (abandoned /authorize
/// redirects) would otherwise accumulate forever. Hourly is plenty for a
/// 120s-TTL store: the working set never grows beyond one hour of
/// unexchanged codes. Same fallback structure as `token::csrf`'s
/// purger: tokio ticker when a runtime is available, dedicated thread
/// otherwise (used by non-async callers / tests).
fn spawn_purger_once() {
    use std::sync::atomic::{AtomicBool, Ordering};

    static SPAWNED: AtomicBool = AtomicBool::new(false);
    if SPAWNED.swap(true, Ordering::Relaxed) {
        return;
    }

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(3600));
            loop {
                ticker.tick().await;
                let _ = tokio::task::spawn_blocking(|| match purge_expired() {
                    Ok(n) if n > 0 => {
                        tracing::info!(purged = n, "OIDC: swept expired authorization codes")
                    }
                    Ok(_) => {}
                    Err(e) => tracing::error!(error = %e, "OIDC: authcode purge failed"),
                })
                .await;
            }
        });
    } else {
        std::thread::spawn(|| {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
                let _ = purge_expired();
            }
        });
    }
}

/// Sweeps every stored authorization code and deletes the expired ones.
/// Meant to be called periodically by [`spawn_purger_once`] — codes
/// that were never exchanged would otherwise accumulate forever.
/// Returns the number purged. Same shape as `reset::db::purge_expired`.
pub fn purge_expired() -> Result<u64, String> {
    use lmdb::{Cursor, Transaction};

    let env = env()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();

    let _guard = AUTHCODE_MUTEX.lock().map_err(|e| e.to_string())?;
    let db = env
        .open_db(Some(DB_NAME))
        .map_err(|e| format!("Failed to open OIDC authcode LMDB db: {e}"))?;

    let expired_keys: Vec<Vec<u8>> = {
        let txn = env
            .begin_ro_txn()
            .map_err(|e| format!("Failed to begin OIDC authcode read txn: {e}"))?;
        let mut cursor = txn
            .open_ro_cursor(db)
            .map_err(|e| format!("Failed to open OIDC authcode cursor: {e}"))?;

        let mut keys = Vec::new();
        for item in cursor.iter() {
            let (key, value) = item.map_err(|e| format!("Failed to read authcode entry: {e}"))?;
            if let Ok(entry) = serde_json::from_slice::<AuthCodeEntry>(value)
                && entry.expires_at <= now
            {
                keys.push(key.to_vec());
            }
        }
        keys
    };

    if expired_keys.is_empty() {
        return Ok(0);
    }

    let mut txn = env
        .begin_rw_txn()
        .map_err(|e| format!("Failed to begin OIDC authcode write txn: {e}"))?;
    for key in &expired_keys {
        let _ = txn.del(db, key, None);
    }
    txn.commit()
        .map_err(|e| format!("Failed to commit OIDC authcode purge: {e}"))?;

    Ok(expired_keys.len() as u64)
}

/// Generates a new, single-use authorization code and stores it.
/// Returns the code string to redirect the browser back to the
/// relying party's `redirect_uri` with.
pub fn create_code(entry: AuthCodeEntry) -> Result<String, String> {
    use lmdb::{Transaction, WriteFlags};

    let env = env()?;
    let _guard = AUTHCODE_MUTEX.lock().map_err(|e| e.to_string())?;
    let db = env
        .open_db(Some(DB_NAME))
        .map_err(|e| format!("Failed to open OIDC authcode LMDB db: {e}"))?;

    // 256 bits straight from the OS CSPRNG, hex-encoded — plenty of entropy for a
    // 120-second-lived, single-use secret; no need for the heavier
    // shift+BLAKE3 construction `token::auth::generate_random_string`
    // uses for ProxyAuth's own longer-lived tokens.
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).expect("OS CSPRNG unavailable");
    let code = encode_hex(&raw);

    let serialized = serde_json::to_vec(&entry)
        .map_err(|e| format!("Failed to serialize authcode entry: {e}"))?;

    let mut txn = env
        .begin_rw_txn()
        .map_err(|e| format!("Failed to begin OIDC authcode write txn: {e}"))?;
    txn.put(db, &code.as_bytes(), &serialized, WriteFlags::empty())
        .map_err(|e| format!("Failed to store OIDC authcode: {e}"))?;
    txn.commit()
        .map_err(|e| format!("Failed to commit OIDC authcode: {e}"))?;

    Ok(code)
}

/// Validates and consumes an authorization code in one atomic step —
/// checks it exists and isn't expired, and deletes it, within a
/// single LMDB read-write transaction. See this module's own doc
/// comment for why there's no separate, non-atomic `validate` step.
///
/// Returns the stored entry on success. The caller (`token.rs`) is
/// responsible for checking `client_id`/`redirect_uri` against what
/// the token request actually presented, and for verifying
/// `code_challenge` against the presented `code_verifier` — this
/// function only proves the code itself is genuine, single-use, and
/// not expired; it doesn't know what the caller is allowed to do with
/// the entry it returns.
pub fn validate_and_consume_code(code: &str) -> Result<AuthCodeEntry, String> {
    use lmdb::Transaction;

    let env = env()?;
    let _guard = AUTHCODE_MUTEX.lock().map_err(|e| e.to_string())?;
    let db = env
        .open_db(Some(DB_NAME))
        .map_err(|e| format!("Failed to open OIDC authcode LMDB db: {e}"))?;

    let mut txn = env
        .begin_rw_txn()
        .map_err(|e| format!("Failed to begin OIDC authcode write txn: {e}"))?;

    let bytes = txn
        .get(db, &code.as_bytes())
        .map_err(|_| "Invalid or expired authorization code".to_string())?
        .to_vec();

    let entry: AuthCodeEntry = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Failed to deserialize OIDC authcode entry: {e}"))?;

    if entry.expires_at <= OffsetDateTime::now_utc().unix_timestamp() {
        // Same reasoning as reset::db::validate_and_consume_token: an
        // expired code is simply rejected here, not actively deleted —
        // the hourly background sweep ([`spawn_purger_once`] ->
        // [`purge_expired`]) removes unexchanged expired codes
        // separately. There's no race to close for a code that was
        // never going to validate for anyone.
        return Err("Invalid or expired authorization code".to_string());
    }

    // Delete within the SAME transaction as the read, before
    // committing — see reset::db::validate_and_consume_token's doc
    // comment for exactly why this ordering is what makes it atomic.
    txn.del(db, &code.as_bytes(), None)
        .map_err(|e| format!("Failed to delete OIDC authcode during validation: {e}"))?;

    txn.commit()
        .map_err(|e| format!("Failed to commit OIDC authcode validate-and-consume: {e}"))?;

    Ok(entry)
}
