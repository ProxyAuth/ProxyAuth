//! Per-vhost rate limiting — ProxyAuth-specific implementation.
//!
//! Replaces actix-governor (and the `governor` crate): same algorithm
//! (GCRA, "Generic Cell Rate Algorithm"), but configured per vhost in
//! `routes.yml` instead of `ratelimit_auth`/`ratelimit_proxy` in
//! `config.json`, and hooked as a middleware of the hyper layer
//! (`crate::hyper_web`).
//!
//! # Configuration (`routes.yml`)
//!
//! ```yaml
//! vhosts:
//!   - vhost: ["app.example.com"]
//!     ratelimit:
//!       limit_req_per_sec: 5   # sustained rate: 5 requests/second
//!       burst: 5               # tolerated burst (default: = rate)
//!       timeout: 10            # 10s block after exceeding (0 = none)
//!       key: ip                # ip (default) | user | user_ip | cookie | cookie_ip
//!       # cookie_name: "app_session"   # with key: cookie
//!       # ip_ceiling: { limit_req_per_sec: 50, burst: 100 }   # per-IP ceiling
//!       auth:                  # optional: stricter on /auth & co
//!         limit_request: 10    # 10 requests…
//!         period: 60           # …per 60s window
//!         timeout: 300
//!     routes:
//!       - prefix: /
//!         target: http://127.0.0.1:3000
//! ```
//!
//! Two ways to express the rate, exclusive:
//! * `limit_req_per_sec: N` — N requests per second;
//! * `limit_request: N` + `period: S` — N requests per S-second window
//!   (`period` defaults to 60).
//!
//! The block can be placed on a `vhosts:` group (inherited by all its
//! routes, with **a single shared counter** for the vhost) or on a specific
//! route (counter dedicated to that configuration).
//!
//! # How it works
//!
//! Each key (client IP, or token user then IP) has a
//! "theoretical arrival time" (TAT). A request advances the TAT by one
//! emission interval `T = period / N`; it is accepted as long as
//! the TAT does not exceed "now + burst × T". This is exactly the
//! `governor` model: `burst` requests at once, then one every
//! `T`. With `timeout`, a key that exceeds is additionally blocked for
//! `timeout` seconds — each request refused during the block does not
//! extend it.
//!
//! The IP used is from `proxy::client_ip`, which does not trust
//! `X-Forwarded-For` unless behind a declared proxy
//! (`trust_proxy_forward_for`): a client cannot forge a new key
//! on every request.

mod adaptive;
mod cap;
mod config;
mod gcra;
mod keys;
mod middleware;

// Global re-exports for backward compatibility and for tests
#[allow(unused_imports)]
pub use adaptive::cpu_percent;
#[allow(unused_imports)]
pub use cap::{Cap, CapPage, parse_net};
#[allow(unused_imports)]
pub use config::{
    AdaptiveConfig, BandwidthMax, CostRule, IMPLICIT_CEILING_FACTOR, PenaltyConfig, Quota,
    RateLimitConfig, RateLimitKey,
};
#[allow(unused_imports)]
pub use gcra::{Decision, Limiter};
#[allow(unused_imports)]
pub use keys::{Entry, RateLimiters, RouteLimits, too_many_requests};
#[allow(unused_imports)]
pub use middleware::VhostRateLimit;

/// Paths served by ProxyAuth itself where authentication happens:
/// those that the old `ratelimit_auth` protected.
pub const AUTH_PATHS: &[&str] = &[
    "/auth",
    "/refresh_token",
    "/reset-password",
    "/auth/registry",
    "/adm/auth/totp/get",
];
