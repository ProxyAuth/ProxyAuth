//! Anti-bot par preuve de travail (`antibot:`).
//!
//! ```yaml
//! vhosts:
//!   - vhost: ["git.example.com"]
//!     antibot:
//!       random_difficulty: [3, 4]            # ou difficulty: 4
//!       random_algorithm: ["slow", "fast", "sha512"]   # ou algorithm: fast
//!       min_start: 2s                        # attente avant le calcul…
//!       max_start: 5s                        # …tirée entre 2 et 5 s
//!       webgl: true                          # rendu WebGL exigé
//!       reject_software_gl: false            # refuser SwiftShader / llvmpipe
//!       reject_headless: true                # webdriver, fenêtre 0×0
//!       static_page: "/var/www/abuse.html"   # page à soi, avec {{ script }}
//!       load_levels:                         # plus de trafic, plus de travail
//!         - { request: 1000, period: 10, difficulty: 5 }
//!         - { request: 5000, period: 10, difficulty: 6 }
//!       cookie_ttl: 604800
//!       only_browsers: true
//!       exclude: ['\.(css|js|png|svg|woff2)$']
//!       ip_nofiltered: ["192.168.0.0/24"]
//! ```
//!
//! # Déroulement
//!
//! Un navigateur sans laissez-passer reçoit une page qui :
//! 1. vérifie l'environnement : contexte sécurisé, `navigator.webdriver`,
//!    taille de la fenêtre (une fenêtre 0×0 trahit un navigateur piloté) ;
//! 2. attend le délai tiré entre `min_start` et `max_start` (un compte à
//!    rebours s'affiche) — le serveur refuse toute solution arrivée avant ;
//! 3. effectue un rendu WebGL : quatre passes d'un shader dont la couleur
//!    dépend du challenge, relues pixel par pixel ;
//! 4. cherche un `nonce` tel que `hash(challenge + nonce)` commence par
//!    `difficulty` zéros hexadécimaux, avec une barre de progression ;
//! 5. envoie le tout à `/.proxyauth/antibot/pass`, qui pose un cookie signé.
//!
//! # Algorithmes
//!
//! | `algorithm` | Hash | Calcul côté navigateur |
//! |---|---|---|
//! | `fast` | SHA-256 | tous les cœurs (jusqu'à 8) |
//! | `slow` | SHA-256 | un seul cœur : plus long, pour un même `difficulty` |
//! | `sha256` | SHA-256 | tous les cœurs |
//! | `sha512` | SHA-512 | tous les cœurs |
//!
//! # Ce que le WebGL prouve, et ce qu'il ne prouve pas
//!
//! Il prouve qu'un moteur WebGL a réellement exécuté un shader : un script
//! sans moteur graphique ne peut pas produire la réponse sans réimplémenter
//! le calcul. Il ne prouve **pas** qu'une carte graphique physique est
//! présente : Chrome sans interface utilise un rendu logiciel (SwiftShader).
//! `reject_software_gl` refuse ces rendus d'après le nom annoncé par le
//! navigateur — un indice, falsifiable par un robot déterminé. Même chose
//! pour la taille de fenêtre et `webdriver`. Le coût du calcul, lui, ne se
//! contourne pas.
//!
//! # Sans état côté serveur
//!
//! Le challenge est un MAC de tous ses paramètres (horodatage, difficulté,
//! algorithme, délai, options, IP, navigateur) : ni forgé, ni rejoué
//! ailleurs, ni assoupli. Le laissez-passer est `expiration . MAC`.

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

/// Chemin où le navigateur envoie sa solution.
pub const PASS_PATH: &str = "/.proxyauth/antibot/pass";
const COOKIE: &str = "proxyauth_antibot";
/// Difficulté maximale : 20 zéros hexadécimaux (80 bits).
pub const MAX_DIFFICULTY: u8 = 20;

/// Hashes à calculer en moyenne pour une difficulté : 16^d.
pub fn expected_hashes(d: u8) -> f64 {
    16f64.powi(i32::from(d))
}
const CHALLENGE_MAX_AGE_MS: u64 = 30 * 60 * 1000;

pub const FLAG_WEBGL: u8 = 1;
pub const FLAG_REJECT_SOFTWARE_GL: u8 = 2;
pub const FLAG_REJECT_HEADLESS: u8 = 4;
pub const FLAG_SCALE_WORKERS: u8 = 8;

/// Bits ajoutés pour `w` workers : log2(w) arrondi par défaut, au plus 8.
/// Chaque bit double le travail : un client à 8 workers a 3 bits de plus
/// qu'un client à 1 worker, et met donc à peu près le même temps.
pub fn worker_bits(w: u32) -> u32 {
    (31 - w.max(1).leading_zeros()).min(8)
}

/// Le hash commence-t-il par `bits` bits nuls ?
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
    /// `slow` : un seul cœur côté navigateur.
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

// Re-exports globaux pour backward compatibility et pour les tests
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


