//! Proxy logic: routes, headers, client, body, response.
//!
//! This module is split into submodules:
//! - `routes`: route compilation, matching, vhost
//! - `headers`: header manipulation, CSRF
//! - `client`: client building, trusted IPs
//! - `body`: body handling, streaming
//! - `response`: response building

mod body;
mod client;
mod headers;
mod response;
pub mod routes;

// Re-exports globaux pour backward compatibility et pour les tests
#[allow(unused_imports)]
pub use body::*;
#[allow(unused_imports)]
pub use client::*;
#[allow(unused_imports)]
pub use headers::*;
#[allow(unused_imports)]
pub use response::*;
#[allow(unused_imports)]
pub use routes::*;
