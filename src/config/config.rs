//! Config: route rules, users, database, app config, defaults, runtime.
//!
//! This module is split into submodules:
//! - `route_rules`: route matching, regex, redirect protect
//! - `users_db`: user management, database config, email
//! - `app_config`: AppConfig, AppState, session policy
//! - `defaults`: serde defaults, deprecated key checks, access decisions
//! - `runtime`: load_config, OTP key management, AllowRegexCfg

mod app_config;
mod defaults;
mod route_rules;
mod runtime;
mod users_db;

// Re-export everything for backward compatibility
pub use app_config::*;
pub use defaults::*;
pub use route_rules::*;
pub use runtime::*;
pub use users_db::*;
