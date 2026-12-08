use crate::adm::method_otp::generate_base32_secret;
use crate::token::auth::generate_random_string;
use argon2::{Argon2, PasswordHasher};
use regex::Regex;
use serde::Deserializer;
use serde::de::MapAccess;
use serde::de::Visitor;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;

// Re-exported here so the rest of the codebase keeps importing every
// config type from a single path (`crate::config::config::*`), as it
use super::app_config::AppConfig;
use super::defaults::*;
use super::route_rules::{CompiledAllow, RegexCond};
use super::users_db::AllowRegexCfg;
pub fn load_config(path: &str) -> Arc<AppConfig> {
    let config_str = fs::read_to_string(path).expect("Could not read config.json file");
    let mut config: AppConfig =
        serde_json::from_str(&config_str).expect("Invalid config format config.json");

    let mut updated = false;

    for user in &mut config.users {
        if !user.password.starts_with("$argon2") {
            let hash = match Argon2::default().hash_password(user.password.as_bytes()) {
                Ok(h) => h.to_string(),
                Err(_) => {
                    panic!("Password hashing failed for user {}", user.username);
                }
            };

            user.password = hash;
            updated = true;
        }
    }

    let original_order: Vec<String> = config.users.iter().map(|u| u.username.clone()).collect();
    config
        .users
        .sort_by(|a, b| a.username.to_lowercase().cmp(&b.username.to_lowercase()));

    let sorted_order: Vec<String> = config.users.iter().map(|u| u.username.clone()).collect();
    if original_order != sorted_order {
        updated = true;
    }

    if config.token_admin.trim().is_empty() {
        config.token_admin = generate_random_string(64);
        updated = true;
    }

    if updated {
        let updated_str = serde_json::to_string_pretty(&config).expect("Serialization failed");
        write_config_secure(path, &updated_str).expect("Failed to write updated config");
    }

    // Seed roles_index for file-based users once — `users` never changes
    // after this point, so this never needs to run again (unlike the
    // periodic refresh below, for database users).
    let app_config = Arc::new(config);
    for user in &app_config.users {
        app_config.index_roles(&user.username, &user.roles);
        app_config.index_groups(&user.username, &user.groups);
    }

    // Load users stored in the database (if `databases` is configured)
    // into `db_users`, refreshed periodically afterwards by a background
    // task (see main.rs). Done *after* the file write-back above so
    // DB-sourced users are never persisted into config.json.
    app_config.refresh_db_users();
    app_config
}

/// Clears a user's TOTP secret, so they can re-enroll via
/// `/adm/auth/totp/get`. This is the counterpart admins are told to use
/// (see the 409 response in `adm/registry_otp.rs::get_otpauth_uri`) when a
/// user is locked out of an already-provisioned OTP key (lost device,
/// botched enrollment, suspected compromise, etc.).
///
/// Returns `Ok(true)` if a key was cleared, `Ok(false)` if the user had no
/// key set (nothing to do), and `Err(_)` on I/O/parse failure or an
/// unknown username. Never panics — this is reachable from a network
/// request (`/adm/auth/totp/reset`), and a panic anywhere in a request
/// path is worth avoiding regardless of the release profile's panic
/// strategy.
pub fn clear_otpkey(config_path: &str, username: &str) -> Result<bool, String> {
    if !Path::new(config_path).exists() {
        return Err(format!("Config file not found: {}", config_path));
    }

    let config_str = fs::read_to_string(config_path)
        .map_err(|e| format!("Failed to read the configuration file: {e}"))?;
    let mut json: Value = serde_json::from_str(&config_str)
        .map_err(|e| format!("Invalid JSON format in configuration file: {e}"))?;

    let users = json
        .get_mut("users")
        .and_then(|u| u.as_array_mut())
        .ok_or_else(|| "Missing 'users' field in configuration file.".to_string())?;

    let mut found = false;
    let mut cleared = false;

    for user in users.iter_mut() {
        let name = user.get("username").and_then(|u| u.as_str());
        if name == Some(username) {
            found = true;
            if let Some(obj) = user.as_object_mut()
                && obj.remove("otpkey").is_some()
            {
                cleared = true;
            }
            break;
        }
    }

    if !found {
        return Err(format!(
            "User '{}' not found in the configuration file.",
            username
        ));
    }

    if cleared {
        let updated_str = serde_json::to_string_pretty(&json)
            .map_err(|e| format!("Failed to serialize the updated configuration: {e}"))?;
        write_config_secure(config_path, &updated_str)
            .map_err(|e| format!("Failed to write the updated configuration file: {e}"))?;
    }

    Ok(cleared)
}

/// Writes `config.json` back to disk with owner-only permissions (0600).
///
/// The file holds `token_admin`, password hashes, TOTP-adjacent state
/// and the GeoIP key — it must never be world/group-readable, even
/// under a permissive umask. Every write-back goes through here so the
/// hardening cannot be forgotten at a new call site (same intent as
/// the OIDC signing key's mode check in `proto/oidc_provider/jwt.rs`).
pub fn write_config_secure(path: &str, content: &str) -> std::io::Result<()> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[allow(dead_code)] // used by src/adm/registry_otp.rs
/// Generates and stores a new OTP key for `username` in `config.json`,
/// unless one is already set (returns `Ok(false)` in that case — not
/// an error, this endpoint's caller decides what "already enrolled"
/// means for its own flow).
///
/// Returns `Ok(true)` if a key was generated and written, `Ok(false)`
/// if the user already had one (nothing changed), and `Err(_)` on
/// I/O/parse failure or an unknown username — the same `Result`-based
/// pattern `clear_otpkey` already uses, and for the same reason: this
/// is reachable from a live HTTP route (`/adm/auth/totp/get`), and
/// this used to `.expect()` on every file read/parse/write step,
/// panicking the request on a transiently unreadable or malformed
/// config file. Also no longer prints the generated secret to stdout —
/// a raw TOTP secret ending up in a captured log (systemd/journald, a
/// redirected stdout, ...) is exactly the kind of exposure enrollment
/// is supposed to protect against in the first place; the caller
/// already gets the secret back through the normal `Ok(true)` /
/// re-read path, nothing needs it printed here too.
pub fn add_otpkey(config_path: &str, username: &str) -> Result<bool, String> {
    if !Path::new(config_path).exists() {
        return Err(format!("Config file not found: {}", config_path));
    }

    let config_str = fs::read_to_string(config_path)
        .map_err(|e| format!("Failed to read the configuration file: {e}"))?;
    let mut json: Value = serde_json::from_str(&config_str)
        .map_err(|e| format!("Invalid JSON format in configuration file: {e}"))?;

    let users = json
        .get_mut("users")
        .and_then(|u| u.as_array_mut())
        .ok_or_else(|| "Missing 'users' field in configuration file.".to_string())?;

    let mut found = false;
    let mut updated = false;

    for user in users.iter_mut() {
        let name = user.get("username").and_then(|u| u.as_str());
        if name == Some(username) {
            found = true;
            if user.get("otpkey").is_some() {
                // Already enrolled — not this function's job to decide
                // whether that's fine or not (see `allow_totp_reenroll`
                // for the vhost-level policy on that); just report
                // nothing changed.
            } else {
                let otpkey = generate_base32_secret(32);
                user.as_object_mut()
                    .ok_or_else(|| format!("User '{}' is not a JSON object.", username))?
                    .insert("otpkey".to_string(), Value::String(otpkey));
                updated = true;
            }
            break;
        }
    }

    if !found {
        return Err(format!(
            "User '{}' not found in the configuration file.",
            username
        ));
    }

    if updated {
        let updated_str = serde_json::to_string_pretty(&json)
            .map_err(|e| format!("Failed to serialize the updated configuration: {e}"))?;
        write_config_secure(config_path, &updated_str)
            .map_err(|e| format!("Failed to write the updated configuration file: {e}"))?;
    }

    Ok(updated)
}

pub fn deserialize_log_map<'de, D>(deserializer: D) -> Result<HashMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct LogMapVisitor;

    impl<'de> Visitor<'de> for LogMapVisitor {
        type Value = HashMap<String, String>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "a map with string keys and string/int/bool values")
        }

        fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
        where
            M: MapAccess<'de>,
        {
            let mut map = HashMap::new();
            while let Some((k, v)) = access.next_entry::<String, serde_json::Value>()? {
                let stringified = match v {
                    serde_json::Value::String(s) => s,
                    serde_json::Value::Bool(b) => b.to_string(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                map.insert(k, stringified);
            }
            Ok(map)
        }
    }

    let value = deserializer.deserialize_map(LogMapVisitor);
    match value {
        Ok(v) => Ok(v),
        Err(_) => Ok(default_log()),
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(tag = "field", rename_all = "snake_case")]
pub enum RegexCondCfg {
    Method { pattern: String },
    Path { pattern: String },
    Header { name: String, pattern: String },
    Query { name: String, pattern: String },
    BodyRaw { pattern: String },
    BodyJson { key: String, pattern: String },
}

impl AllowRegexCfg {
    pub fn compile(&self) -> Result<CompiledAllow, regex::Error> {
        pub fn conv(c: &RegexCondCfg) -> Result<RegexCond, regex::Error> {
            match c {
                RegexCondCfg::Method { pattern } => Ok(RegexCond::Method {
                    re: Regex::new(pattern)?,
                }),
                RegexCondCfg::Path { pattern } => Ok(RegexCond::Path {
                    re: Regex::new(pattern)?,
                }),
                RegexCondCfg::Header { name, pattern } => Ok(RegexCond::Header {
                    name_re: Regex::new(name)?,
                    re: Regex::new(pattern)?,
                }),
                RegexCondCfg::Query { name, pattern } => Ok(RegexCond::Query {
                    name_re: Regex::new(name)?,
                    re: Regex::new(pattern)?,
                }),
                RegexCondCfg::BodyRaw { pattern } => Ok(RegexCond::BodyRaw {
                    re: Regex::new(pattern)?,
                }),
                RegexCondCfg::BodyJson { key, pattern } => Ok(RegexCond::BodyJson {
                    key: key.clone(),
                    re: Regex::new(pattern)?,
                }),
            }
        }
        let mut allow = Vec::with_capacity(self.allow.len());
        for c in &self.allow {
            allow.push(conv(c)?);
        }
        Ok(CompiledAllow {
            default_allow: self.default_allow,
            allow,
        })
    }
}
