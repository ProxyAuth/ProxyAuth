//! Proxy logic: routes, headers, client, body, response.
//!
//! This module is split into submodules:
//! - `routes`: route compilation, matching, vhost
//! - `headers`: header manipulation, CSRF
//! - `client`: client building, trusted IPs
//! - `body`: body handling, streaming
//! - `response`: response building

mod routes;
mod headers;
mod client;
mod body;
mod response;

// Re-export everything for backward compatibility
pub use routes::*;
pub use headers::*;
pub use client::*;
pub use body::*;
pub use response::*;
