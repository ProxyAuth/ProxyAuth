//! Limitation de débit par vhost — implémentation propre à ProxyAuth.
//!
//! Remplace actix-governor (et le crate `governor`) : même algorithme
//! (GCRA, « Generic Cell Rate Algorithm »), mais configuré par vhost dans
//! `routes.yml` au lieu de `ratelimit_auth`/`ratelimit_proxy` dans
//! `config.json`, et branché comme middleware de la couche hyper
//! (`crate::hyper_web`).
//!
//! # Configuration (`routes.yml`)
//!
//! ```yaml
//! vhosts:
//!   - vhost: ["app.example.com"]
//!     ratelimit:
//!       limit_req_per_sec: 5   # débit soutenu : 5 requêtes / seconde
//!       burst: 5               # rafale tolérée (défaut : = débit)
//!       timeout: 10            # blocage de 10 s après un dépassement (0 = aucun)
//!       key: ip                # ip (défaut) | user | user_ip | cookie | cookie_ip
//!       # cookie_name: "app_session"   # avec key: cookie
//!       # ip_ceiling: { limit_req_per_sec: 50, burst: 100 }   # plafond par IP
//!       auth:                  # facultatif : plus strict sur /auth & co
//!         limit_request: 10    # 10 requêtes…
//!         period: 60           # …par fenêtre de 60 s
//!         timeout: 300
//!     routes:
//!       - prefix: /
//!         target: http://127.0.0.1:3000
//! ```
//!
//! Deux façons d'exprimer le débit, exclusives :
//! * `limit_req_per_sec: N` — N requêtes par seconde ;
//! * `limit_request: N` + `period: S` — N requêtes par fenêtre de S
//!   secondes (`period` vaut 60 par défaut).
//!
//! Le bloc peut être posé sur un groupe `vhosts:` (hérité par toutes ses
//! routes, avec **un seul compteur partagé** pour le vhost) ou sur une
//! route précise (compteur propre à cette configuration).
//!
//! # Fonctionnement
//!
//! Chaque clé (IP du client, ou utilisateur du jeton puis IP) a une
//! « heure d'arrivée théorique » (TAT). Une requête avance la TAT d'un
//! intervalle d'émission `T = période / N` ; elle est acceptée tant que
//! la TAT ne dépasse pas « maintenant + burst × T ». C'est exactement le
//! modèle de `governor` : `burst` requêtes d'un coup, puis une toutes les
//! `T`. Avec `timeout`, une clé qui dépasse est en plus bloquée pendant
//! `timeout` secondes — chaque requête refusée pendant le blocage ne le
//! prolonge pas.
//!
//! L'IP utilisée est celle de `proxy::client_ip`, qui ne fait confiance à
//! `X-Forwarded-For` que derrière un proxy déclaré
//! (`trust_proxy_forward_for`) : un client ne peut pas se fabriquer une
//! clé neuve à chaque requête.

mod adaptive;
mod cap;
mod config;
mod gcra;
mod keys;
mod middleware;

// Re-exports globaux pour backward compatibility et pour les tests
#[allow(unused_imports)]
pub use adaptive::cpu_percent;
#[allow(unused_imports)]
pub use cap::{Cap, CapPage, parse_net};
#[allow(unused_imports)]
pub use config::{
    AdaptiveConfig, BandwidthMax, CostRule, IMPLICIT_CEILING_FACTOR, PenaltyConfig,
    Quota, RateLimitConfig, RateLimitKey,
};
#[allow(unused_imports)]
pub use gcra::{Decision, Limiter};
#[allow(unused_imports)]
pub use keys::{Entry, RateLimiters, RouteLimits, too_many_requests};
#[allow(unused_imports)]
pub use middleware::VhostRateLimit;

/// Chemins servis par ProxyAuth lui-même où se joue l'authentification :
/// ceux que l'ancien `ratelimit_auth` protégeait.
pub const AUTH_PATHS: &[&str] = &[
    "/auth",
    "/refresh_token",
    "/reset-password",
    "/auth/registry",
    "/adm/auth/totp/get",
];


