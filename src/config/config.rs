//! Config: route rules, users, database, app config, defaults, runtime.
//!
//! This module is split into submodules:
//! - `route_rules`: route matching, regex, redirect protect
//! - `users_db`: user management, database config, email
//! - `app_config`: AppConfig, AppState, session policy
//! - `defaults`: serde defaults, deprecated key checks, access decisions
//! - `runtime`: load_config, OTP key management, AllowRegexCfg

mod route_rules;
mod users_db;
mod app_config;
mod defaults;
mod runtime;

// Re-export everything for backward compatibility
pub use route_rules::*;
pub use users_db::*;
pub use app_config::*;
pub use defaults::*;
pub use runtime::*;
