//! `ratelimit:` / `bandwidth_max:` block — configuration types and
//! validation (`Quota`).

use std::time::Duration;

use serde::{Deserialize, Serialize};

// ─── Counter key ──────────────────────────────────────────────────

/// What identifies "a client" for the counter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKey {
    /// Client's IP address (default).
    #[default]
    Ip,
    /// Token user (Bearer or session cookie) if valid,
    /// else the IP — like the old "proxy" limiter.
    User,
    /// User **and** IP: one counter per (user, IP) pair
    /// for authenticated requests, IP alone for others.
    ///
    /// Behind a single IP (corporate NAT, mobile carrier, proxy),
    /// each logged-in user has their own counter: a noisy client
    /// does not block their neighbors. And the same account used from
    /// multiple places does not have a single shared counter — a stolen token
    /// and replayed elsewhere does not drain the legitimate holder's quota.
    /// Also accepted: `ip_user`.
    #[serde(alias = "ip_user")]
    UserIp,
    /// Value of a chosen cookie (`cookie_name`), for example an application's
    /// session cookie: one counter per session. Without this
    /// cookie, the IP.
    ///
    /// The value comes from the client: a client that changes it on every
    /// request gets a fresh counter each time. Pair it with
    /// `ip_ceiling`, which caps the address regardless of values.
    /// The value is never stored as-is: only its fingerprint
    /// (BLAKE3) serves as key and appears in logs.
    Cookie,
    /// Cookie **and** IP, with an integrated per-IP ceiling: the simple
    /// and safe form of `cookie`.
    ///
    /// * One counter per (cookie value, IP) pair: each session has
    ///   its own, and a stolen cookie replayed from another IP does not drain
    ///   the real session's quota.
    /// * A per-IP ceiling, always present: `ip_ceiling` if written,
    ///   else [`IMPLICIT_CEILING_FACTOR`] times the block's limit. A client
    ///   that changes cookie on every request is stopped by this ceiling.
    ///
    /// Also accepted: `ip_cookie`.
    #[serde(alias = "ip_cookie")]
    CookieIp,
}

/// Implicit per-IP ceiling for `key: cookie_ip`, as a multiple of the
/// block's limit. A limit identical to a session's would make all
/// sessions behind a single IP share one quota — exactly `key: ip`.
/// Ten times leaves about ten active sessions behind a NAT before
/// the ceiling kicks in; `ip_ceiling` allows adjusting otherwise.
pub const IMPLICIT_CEILING_FACTOR: u32 = 10;

// ─── `ratelimit:` block ────────────────────────────────────────────────

/// `ratelimit:` block of a vhost or route.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// N requests per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_req_per_sec: Option<u32>,

    /// N requests per `period`-second window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_request: Option<u32>,

    /// Window for `limit_request`, in seconds (default 60).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<u64>,

    /// Tolerated burst; by default equal to the number of requests in the
    /// window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,

    /// Block duration (seconds) after exceeding; 0 = no
    /// additional blocking.
    #[serde(default)]
    pub timeout: u64,

    #[serde(default)]
    pub key: RateLimitKey,

    /// Limit specific to authentication paths.
    /// Absent: these paths follow the general limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Box<RateLimitConfig>>,

    /// Name of the cookie whose value serves as key, with `key: cookie`.
    /// Also accepted: `custom_cookie`.
    #[serde(
        default,
        alias = "custom_cookie",
        skip_serializing_if = "Option::is_none"
    )]
    pub cookie_name: Option<String>,

    /// Per-IP ceiling, checked in addition to the key: all requests
    /// from an address, whatever their cookies or users, never
    /// exceed this rate. Same rate fields as the block
    /// (`limit_req_per_sec` or `limit_request` + `period`, `burst`,
    /// `timeout`); it always counts per IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_ceiling: Option<Box<RateLimitConfig>>,

    /// Progressive penalty: each recurrence multiplies `timeout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub penalty: Option<PenaltyConfig>,

    /// Request cost: an archive may count as 10 simple requests.
    /// The first matching rule applies; otherwise 1.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub costs: Vec<CostRule>,

    /// Tightened limits when the processor saturates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive: Option<AdaptiveConfig>,

    /// Filled by `expand_vhost_groups` when a route inherits the block from
    /// its `vhosts:` group (group index). Routes of the same group
    /// then share a counter; a route that writes its own block
    /// (`None`) always has its own, even with identical values.
    #[serde(skip)]
    pub inherited_from_group: Option<usize>,
}

/// `penalty:` — the block for a recurrence lasts `timeout × factor^n`
/// (n = previous recurrences), capped at `max`. Recurrences are
/// forgotten after `forget_after` seconds without exceeding.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PenaltyConfig {
    #[serde(default = "default_penalty_factor")]
    pub factor: u32,
    /// Block ceiling, in seconds.
    #[serde(default = "default_penalty_max")]
    pub max: u64,
    /// Forgetting of recurrences, in seconds.
    #[serde(default = "default_penalty_forget")]
    pub forget_after: u64,
}
fn default_penalty_factor() -> u32 {
    2
}
fn default_penalty_max() -> u64 {
    3600
}
fn default_penalty_forget() -> u64 {
    600
}

/// A `costs:` rule: `regex` (on the path) and/or `methods`.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CostRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    pub cost: u32,
}

/// `adaptive:` — beyond `cpu_threshold` % CPU usage, the
/// cost of each request increases, up to `1 / min_factor` at 100%.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptiveConfig {
    #[serde(default = "default_cpu_threshold")]
    pub cpu_threshold: u32,
    #[serde(default = "default_min_factor")]
    pub min_factor: f64,
    /// Intervalle de mesure du processeur (`/proc/stat`), en secondes :
    /// `2`, `"2s"`, `"500ms"`. Une seule mesure tourne pour tout le
    /// serveur ; si plusieurs blocs en donnent un, le plus court l'emporte.
    #[serde(
        default = "default_sample_interval",
        alias = "interval",
        deserialize_with = "de_interval"
    )]
    pub sample_interval: f64,
}
fn default_cpu_threshold() -> u32 {
    75
}
fn default_min_factor() -> f64 {
    0.25
}
fn default_sample_interval() -> f64 {
    2.0
}

fn de_interval<'de, D: serde::Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        N(f64),
        S(String),
    }
    match V::deserialize(d)? {
        V::N(n) => Ok(n),
        V::S(s) => {
            let t = s.trim();
            let (num, mult) = if let Some(v) = t.strip_suffix("ms") {
                (v, 0.001)
            } else if let Some(v) = t.strip_suffix('s') {
                (v, 1.0)
            } else {
                (t, 1.0)
            };
            num.trim().parse::<f64>().map(|n| n * mult).map_err(|_| {
                serde::de::Error::custom(format!("{s:?} is not a duration (e.g. 2s, 500ms)"))
            })
        }
    }
}

impl AdaptiveConfig {
    /// Facteur de débit (1 = normal) pour une occupation `cpu` en %.
    pub fn factor(&self, cpu: u32) -> f64 {
        let thr = self.cpu_threshold.min(99) as f64;
        let cpu = (cpu.min(100)) as f64;
        if cpu <= thr {
            return 1.0;
        }
        let over = (cpu - thr) / (100.0 - thr);
        (1.0 - over * (1.0 - self.min_factor)).clamp(self.min_factor, 1.0)
    }
}

// ─── Bloc `bandwidth_max:` ────────────────────────────────────────────

/// `bandwidth_max:` — plafond **global** d'un vhost ou d'une route : tous
/// clients confondus, au plus `request_per_second` requêtes par seconde.
/// Le surplus reçoit `static_page` (statut 503, `Retry-After: 1`) au lieu
/// d'atteindre le backend.
///
/// ```yaml
/// bandwidth_max:                 # aussi accepté : bandwith_max
///   request_per_second: 500      # ou requests_per_second
///   burst: 1000                  # facultatif, défaut = request_per_second
///   static_page: "/var/www/busy.html"
/// ```
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BandwidthMax {
    #[serde(alias = "requests_per_second", alias = "limit_req_per_sec")]
    pub request_per_second: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
    #[serde(alias = "page")]
    pub static_page: String,
    /// Adresses soumises au plafond (IP ou réseau CIDR). Vide : toutes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_filtered: Vec<String>,
    /// Adresses jamais soumises au plafond, ni comptées : réseau interne,
    /// supervision… Prioritaire sur `ip_filtered`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_nofiltered: Vec<String>,
    /// Chemins jamais soumis au plafond, ni comptés (regex sur le chemin) :
    /// fichiers statiques, page de surplus elle-même, sondes de santé…
    /// Aussi accepté : `excludes`, `exclude_regex`.
    #[serde(
        default,
        alias = "excludes",
        alias = "exclude_regex",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exclude: Vec<String>,
    /// Rempli par `expand_vhost_groups` quand la route hérite le bloc de
    /// son groupe : tout le vhost partage alors un seul plafond.
    #[serde(skip)]
    pub inherited_from_group: Option<usize>,
}

// ─── Quota validé ─────────────────────────────────────────────────────

/// Paramètres validés, prêts pour [`super::Limiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    /// Requêtes autorisées par fenêtre.
    pub count: u32,
    pub period: Duration,
    pub burst: u32,
    pub block: Duration,
    /// Pénalité progressive : 1 = sans (le blocage dure toujours `block`).
    pub penalty_factor: u32,
    pub penalty_max: Duration,
    pub penalty_forget: Duration,
}

impl RateLimitConfig {
    /// Valide et normalise. `Err` décrit le problème en clair.
    pub fn quota(&self) -> Result<Quota, String> {
        let (count, period) = match (self.limit_req_per_sec, self.limit_request) {
            (Some(_), Some(_)) => {
                return Err(
                    "`limit_req_per_sec` and `limit_request` are mutually exclusive — pick one"
                        .into(),
                );
            }
            (Some(n), None) => {
                if self.period.is_some() {
                    return Err("`period` only applies to `limit_request`".into());
                }
                (n, Duration::from_secs(1))
            }
            (None, Some(n)) => (n, Duration::from_secs(self.period.unwrap_or(60))),
            (None, None) => {
                return Err("set either `limit_req_per_sec` or `limit_request`".into());
            }
        };
        if count == 0 {
            return Err(
                "the request count must be at least 1 (remove the block to disable rate limiting)"
                    .into(),
            );
        }
        if period.is_zero() {
            return Err("`period` must be at least 1 second".into());
        }
        let burst = self.burst.unwrap_or(count);
        if burst == 0 {
            return Err("`burst` must be at least 1".into());
        }
        let (penalty_factor, penalty_max, penalty_forget) = match &self.penalty {
            None => (1, Duration::ZERO, Duration::ZERO),
            Some(p) => {
                if self.timeout == 0 {
                    return Err(
                        "`penalty` multiplies `timeout`: set a `timeout` (seconds) first".into(),
                    );
                }
                if p.factor < 2 {
                    return Err("`penalty.factor` must be at least 2".into());
                }
                if p.max < self.timeout {
                    return Err("`penalty.max` must be at least `timeout`".into());
                }
                if p.forget_after == 0 {
                    return Err("`penalty.forget_after` must be at least 1 second".into());
                }
                (
                    p.factor,
                    Duration::from_secs(p.max),
                    Duration::from_secs(p.forget_after),
                )
            }
        };
        for c in &self.costs {
            if c.cost == 0 {
                return Err("a `costs` entry must have `cost` of at least 1".into());
            }
            if c.cost > burst {
                return Err(format!(
                    "a `costs` entry costs {} but `burst` is {burst}: such a request could never pass — raise `burst`",
                    c.cost
                ));
            }
            if c.regex.is_none() && c.methods.is_empty() {
                return Err("a `costs` entry needs a `regex`, `methods`, or both".into());
            }
            if let Some(r) = &c.regex {
                regex::Regex::new(r).map_err(|e| format!("invalid `costs` regex {r:?}: {e}"))?;
            }
        }
        if let Some(a) = &self.adaptive {
            if !(1..=99).contains(&a.cpu_threshold) {
                return Err("`adaptive.cpu_threshold` must be between 1 and 99 (%)".into());
            }
            if !(a.min_factor > 0.0 && a.min_factor <= 1.0) {
                return Err("`adaptive.min_factor` must be in (0, 1]".into());
            }
            if !(0.5..=60.0).contains(&a.sample_interval) {
                return Err("`adaptive.sample_interval` must be between 0.5 and 60 seconds".into());
            }
        }
        Ok(Quota {
            count,
            period,
            burst,
            block: Duration::from_secs(self.timeout),
            penalty_factor,
            penalty_max,
            penalty_forget,
        })
    }

    /// Le bloc fixe-t-il une limite générale (hors bloc `auth`) ?
    pub fn has_general_limit(&self) -> bool {
        self.limit_req_per_sec.is_some() || self.limit_request.is_some()
    }

    /// Description d'une ligne pour le démarrage.
    /// Le bloc ne fixe aucune limite générale (ni `limit_req_per_sec` ni
    /// `limit_request`) : seulement, peut-être, un bloc `auth`.
    pub fn describe(&self) -> String {
        if !self.has_general_limit() {
            return "routes unlimited".into();
        }
        match self.quota() {
            Ok(q) => {
                let rate = if self.limit_req_per_sec.is_some() {
                    format!("{}/s", q.count)
                } else {
                    format!("{}/{}s", q.count, q.period.as_secs())
                };
                let mut s = format!("{rate} burst {}", q.burst);
                if !q.block.is_zero() {
                    s.push_str(&format!(" timeout {}s", q.block.as_secs()));
                }
                if q.penalty_factor > 1 {
                    s.push_str(&format!(
                        " penalty x{} up to {}s",
                        q.penalty_factor,
                        q.penalty_max.as_secs()
                    ));
                }
                if !self.costs.is_empty() {
                    s.push_str(&format!(" costs {}", self.costs.len()));
                }
                if let Some(a) = &self.adaptive {
                    s.push_str(&format!(
                        " adaptive >{}% cpu (sampled every {}s)",
                        a.cpu_threshold, a.sample_interval
                    ));
                }
                match self.key {
                    RateLimitKey::Ip => {}
                    RateLimitKey::User => s.push_str(" key=user"),
                    RateLimitKey::UserIp => s.push_str(" key=user_ip"),
                    RateLimitKey::Cookie => s.push_str(&format!(
                        " key=cookie({})",
                        self.cookie_name.as_deref().unwrap_or("?")
                    )),
                    RateLimitKey::CookieIp => s.push_str(&format!(
                        " key=cookie_ip({})",
                        self.cookie_name.as_deref().unwrap_or("?")
                    )),
                }
                if let Some(c) = &self.ip_ceiling {
                    s.push_str(&format!(" ip_ceiling {}", c.describe()));
                } else if self.key == RateLimitKey::CookieIp {
                    let rate = if self.limit_req_per_sec.is_some() {
                        format!("{}/s", q.count.saturating_mul(IMPLICIT_CEILING_FACTOR))
                    } else {
                        format!(
                            "{}/{}s",
                            q.count.saturating_mul(IMPLICIT_CEILING_FACTOR),
                            q.period.as_secs()
                        )
                    };
                    s.push_str(&format!(
                        " ip_ceiling {rate} burst {} (implicit, x{IMPLICIT_CEILING_FACTOR})",
                        q.burst.saturating_mul(IMPLICIT_CEILING_FACTOR)
                    ));
                } else if self.key == RateLimitKey::Cookie {
                    s.push_str(" — WARNING: no ip_ceiling, a client can send a new cookie value per request to get a fresh counter");
                }
                s
            }
            Err(e) => format!("invalid ({e})"),
        }
    }
}
