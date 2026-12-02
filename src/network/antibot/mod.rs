//! Proof-of-work anti-bot (`antibot:`).
//!
//! ```yaml
//! vhosts:
//!   - vhost: ["git.example.com"]
//!     antibot:
//!       random_difficulty: [3, 4]            # or difficulty: 4
//!       random_algorithm: ["slow", "fast", "sha512"]   # or algorithm: fast
//!       min_start: 2s                        # wait before computing…
//!       max_start: 5s                        # …drawn between 2 and 5 s
//!       webgl: true                          # WebGL render required
//!       reject_software_gl: false            # reject SwiftShader / llvmpipe
//!       reject_headless: true                # webdriver, 0×0 window
//!       static_page: "/var/www/abuse.html"   # custom page, with {{ script }}
//!       load_levels:                         # more traffic, more work
//!         - { request: 1000, period: 10, difficulty: 5 }
//!         - { request: 5000, period: 10, difficulty: 6 }
//!       cookie_ttl: 604800
//!       only_browsers: true
//!       exclude: ['\.(css|js|png|svg|woff2)$']
//!       ip_nofiltered: ["192.168.0.0/24"]
//! ```
//!
//! # Flow
//!
//! A browser without a pass receives a page that:
//! 1. checks the environment: secure context, `navigator.webdriver`,
//!    window size (a 0×0 window betrays a driven browser) ;
//! 2. waits the delay drawn between `min_start` and `max_start` (a
//!    countdown is shown) — the server rejects any solution arriving before ;
//! 3. performs a WebGL render: four passes of a shader whose color
//!    depends on the challenge, read back pixel by pixel ;
//! 4. searches for a `nonce` such that `hash(challenge + nonce)` starts with
//!    `difficulty` hexadecimal zeros, with a progress bar ;
//! 5. sends everything to `/.proxyauth/antibot/pass`, which sets a signed cookie.
//!
//! # Algorithms
//!
//! | `algorithm` | Hash | Browser-side computation |
//! |---|---|---|
//! | `fast` | SHA-256 | all cores (up to 8) |
//! | `slow` | SHA-256 | a single core: longer, for the same `difficulty` |
//! | `sha256` | SHA-256 | all cores |
//! | `sha512` | SHA-512 | all cores |
//!
//! # What WebGL proves, and what it does not
//!
//! It proves that a WebGL engine actually executed a shader: a script
//! without a graphics engine cannot produce the answer without re-implementing
//! the computation. It does **not** prove that a physical graphics card is
//! present: headless Chrome uses software rendering (SwiftShader).
//! `reject_software_gl` rejects these renders based on the name announced by the
//! browser — a clue, forgeable by a determined bot. Same goes
//! for window size and `webdriver`. The computation cost, however, cannot
//! be bypassed.
//!
//! # Server-side stateless
//!
//! The challenge is a MAC of all its parameters (timestamp, difficulty,
//! algorithm, delay, options, IP, browser): neither forged, nor replayed
//! elsewhere, nor loosened. The pass is `expiration . MAC`.

use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hyper::header::{self, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize};

use crate::AppState;
use crate::config::config::RouteRule;
use crate::hyper_web::HttpResponse;
use crate::hyper_web::dev::{Middleware, Next, ServiceFuture, ServiceRequest};
use crate::hyper_web::web;
use crate::network::proxy::{client_ip, find_vhost_route, match_route_idx, request_host};

/// Path where the browser sends its solution.
pub const PASS_PATH: &str = "/.proxyauth/antibot/pass";
const COOKIE: &str = "proxyauth_antibot";
/// Maximum difficulty: 20 hexadecimal zeros (80 bits).
pub const MAX_DIFFICULTY: u8 = 20;

/// Average hashes to compute for a difficulty: 16^d.
pub fn expected_hashes(d: u8) -> f64 {
    16f64.powi(i32::from(d))
}
const CHALLENGE_MAX_AGE_MS: u64 = 30 * 60 * 1000;

pub const FLAG_WEBGL: u8 = 1;
pub const FLAG_REJECT_SOFTWARE_GL: u8 = 2;
pub const FLAG_REJECT_HEADLESS: u8 = 4;
pub const FLAG_SCALE_WORKERS: u8 = 8;

/// Bits added for `w` workers: log2(w) rounded by default, at most 8.
/// Each bit doubles the work: a client with 8 workers has 3 more bits
/// than a client with 1 worker, and thus takes about the same time.
pub fn worker_bits(w: u32) -> u32 {
    (31 - w.max(1).leading_zeros()).min(8)
}

/// Does the hash start with `bits` zero bits?
pub fn meets_bits(hash: &[u8], bits: u32) -> bool {
    let full = (bits / 8) as usize;
    let rem = bits % 8;
    hash.len() > full
        && hash[..full].iter().all(|b| *b == 0)
        && (rem == 0 || hash[full] >> (8 - rem) == 0)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    #[default]
    Fast,
    Slow,
    Sha256,
    Sha512,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Algorithm::Fast => "fast",
            Algorithm::Slow => "slow",
            Algorithm::Sha256 => "sha256",
            Algorithm::Sha512 => "sha512",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "fast" => Some(Algorithm::Fast),
            "slow" => Some(Algorithm::Slow),
            "sha256" => Some(Algorithm::Sha256),
            "sha512" => Some(Algorithm::Sha512),
            _ => None,
        }
    }
    fn webcrypto(self) -> &'static str {
        match self {
            Algorithm::Sha512 => "SHA-512",
            _ => "SHA-256",
        }
    }
    /// `slow`: a single core on the browser side.
    fn single_thread(self) -> bool {
        self == Algorithm::Slow
    }
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Algorithm::Sha512 => &ring::digest::SHA512,
            _ => &ring::digest::SHA256,
        };
        ring::digest::digest(alg, data).as_ref().to_vec()
    }
}

pub mod challenge;
pub mod config;
pub mod detector;
pub mod middleware;
pub mod pages;
pub mod rule;
pub mod store;

// Global re-exports for backward compatibility and for tests
#[allow(unused_imports)]
pub use challenge::*;
#[allow(unused_imports)]
pub use config::*;
#[allow(unused_imports)]
pub use detector::*;
#[allow(unused_imports)]
pub use middleware::*;
#[allow(unused_imports)]
pub use pages::*;
#[allow(unused_imports)]
pub use rule::*;
#[allow(unused_imports)]
pub use store::*;
