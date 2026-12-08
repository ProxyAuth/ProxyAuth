//! Building the limiter table (resolved once at startup)
//! and the counting keys (IP, user, cookie).

use crate::hyper_web::http::header::ContentType;
use crate::network::ipnet::IpNet;
use crate::network::ratelimit::config::AdaptiveConfig;
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::Duration,
};

use crate::AppState;
use crate::config::config::RouteRule;
use crate::hyper_web::dev::ServiceRequest;
use crate::hyper_web::http::header;
use crate::network::proxy::{find_vhost_route, match_route_idx};
use crate::token::security::extract_token_user;

use super::adaptive::start_cpu_sampler;
use super::gcra::Limiter;
use super::{Cap, CapPage, IMPLICIT_CEILING_FACTOR, Quota, RateLimitConfig, RateLimitKey};
use crate::hyper_web::HttpResponse;

// ─── Limiter table (built at startup) ───────────────────

/// Compiled cost rules: (regex, methods, cost).
type CostRules = Arc<Vec<(Option<regex::Regex>, Vec<String>, u32)>>;

#[derive(Debug, Clone)]
pub struct Entry {
    pub limiter: Arc<Limiter>,
    pub key: RateLimitKey,
    pub costs: CostRules,
    /// `adaptive` mode.
    pub adaptive: Option<AdaptiveConfig>,
    /// Cookie name, for `key: cookie`.
    pub cookie: Option<Arc<str>>,
    /// Per-IP ceiling (`ip_ceiling`), checked before the key.
    pub ceiling: Option<Arc<Limiter>>,
}

impl Entry {
    /// Request cost (first matching `costs` rule, otherwise
    /// 1), divided by the load factor (`adaptive`).
    pub fn weight(&self, method: &str, path: &str) -> (f64, u32, f64) {
        let cost = self
            .costs
            .iter()
            .find(|(re, methods, _)| {
                re.as_ref().is_none_or(|re| re.is_match(path))
                    && (methods.is_empty() || methods.iter().any(|m| m == method))
            })
            .map(|(_, _, c)| *c)
            .unwrap_or(1);
        let factor = self
            .adaptive
            .as_ref()
            .map(|a| {
                let cpu = super::adaptive::cpu_percent();
                a.factor(cpu)
            })
            .unwrap_or(1.0);
        (f64::from(cost) / factor, cost, factor)
    }
}

#[derive(Debug, Clone)]
pub struct RouteLimits {
    /// `None`: block limited to the login paths (`auth` only).
    pub general: Option<Entry>,
    pub auth: Option<Entry>,
}

/// Limiters per route, resolved once from `routes.yml`.
///
/// Routes of the same `vhosts:` group carry the same inherited
/// configuration: they therefore share the same [`Limiter`] — a single counter
/// for the whole vhost. A route that defines its own configuration has
/// its own.
#[derive(Debug, Default)]
pub struct RateLimiters {
    /// Route index → limits.
    by_route: Vec<Option<RouteLimits>>,
    /// Route index → global ceiling (`bandwidth_max`).
    caps_by_route: Vec<Option<Arc<Cap>>>,
    /// All the distinct counters (for the purge and the summary).
    all: Vec<Arc<Limiter>>,
}

impl RateLimiters {
    /// Builds the table. An invalid configuration is refused with a
    /// message citing the route: better not to start than to serve
    /// a vhost we believe protected and which is not.
    pub fn from_routes(routes: &[RouteRule]) -> Result<Self, String> {
        let mut shared: HashMap<(Vec<String>, String), Arc<Limiter>> = HashMap::new();
        let mut all = Vec::new();
        let mut by_route = Vec::with_capacity(routes.len());

        let mut make = |index: usize,
                        rule: &RouteRule,
                        cfg: &RateLimitConfig,
                        group: Option<usize>,
                        what: &str|
         -> Result<Entry, String> {
            let quota = cfg.quota().map_err(|e| {
                format!(
                    "routes.yml: route `{}` (vhost {:?}): ratelimit{what}: {e}",
                    rule.prefix, rule.vhost
                )
            })?;
            // Counter scope: the `vhosts:` group the block is
            // inherited from (counter shared by its routes), or the route
            // itself when it wrote its own block.
            let scope = match group {
                Some(g) => format!("group#{g}"),
                None => format!("route#{index}"),
            };
            let id = (
                rule.vhost.clone(),
                format!(
                    "{scope}|{what}|{quota:?}|{:?}|{:?}",
                    cfg.key, cfg.cookie_name
                ),
            );
            let where_ = || {
                format!(
                    "routes.yml: route `{}` (vhost {:?}): ratelimit{what}",
                    rule.prefix, rule.vhost
                )
            };
            let cookie_kind = matches!(cfg.key, RateLimitKey::Cookie | RateLimitKey::CookieIp);
            let cookie = match (cookie_kind, cfg.cookie_name.as_deref()) {
                (true, Some(name)) if valid_cookie_name(name) => Some(Arc::<str>::from(name)),
                (true, Some(name)) => {
                    return Err(format!(
                        "{}: `cookie_name` {name:?} is not a valid cookie name",
                        where_()
                    ));
                }
                (true, None) => {
                    return Err(format!(
                        "{}: `key: {}` needs `cookie_name`",
                        where_(),
                        if cfg.key == RateLimitKey::Cookie {
                            "cookie"
                        } else {
                            "cookie_ip"
                        }
                    ));
                }
                (false, Some(_)) => {
                    return Err(format!(
                        "{}: `cookie_name` only applies to `key: cookie` and `key: cookie_ip`",
                        where_()
                    ));
                }
                (false, None) => None,
            };
            let ceiling = match cfg.ip_ceiling.as_deref() {
                // `cookie_ip` without a written ceiling: implicit ceiling.
                None if cfg.key == RateLimitKey::CookieIp => {
                    let q = Quota {
                        count: quota.count.saturating_mul(IMPLICIT_CEILING_FACTOR),
                        burst: quota.burst.saturating_mul(IMPLICIT_CEILING_FACTOR),
                        ..quota
                    };
                    let cid = (id.0.clone(), format!("{}|ceiling|{q:?}", id.1));
                    Some(
                        shared
                            .entry(cid)
                            .or_insert_with(|| {
                                let l = Arc::new(Limiter::new(q));
                                all.push(l.clone());
                                l
                            })
                            .clone(),
                    )
                }
                None => None,
                Some(c) => {
                    if c.auth.is_some()
                        || c.ip_ceiling.is_some()
                        || c.cookie_name.is_some()
                        || c.key != RateLimitKey::Ip
                    {
                        return Err(format!(
                            "{}: `ip_ceiling` takes only rate fields (limit_req_per_sec / limit_request, period, burst, timeout): it always counts per IP",
                            where_()
                        ));
                    }
                    let q = c
                        .quota()
                        .map_err(|e| format!("{}.ip_ceiling: {e}", where_()))?;
                    let cid = (id.0.clone(), format!("{}|ceiling|{q:?}", id.1));
                    Some(
                        shared
                            .entry(cid)
                            .or_insert_with(|| {
                                let l = Arc::new(Limiter::new(q));
                                all.push(l.clone());
                                l
                            })
                            .clone(),
                    )
                }
            };
            let limiter = shared
                .entry(id)
                .or_insert_with(|| {
                    let l = Arc::new(Limiter::new(quota));
                    all.push(l.clone());
                    l
                })
                .clone();
            let costs = cfg
                .costs
                .iter()
                .map(|c| {
                    let re = c.regex.as_deref().map(regex::Regex::new).transpose();
                    re.map(|re| {
                        (
                            re,
                            c.methods
                                .iter()
                                .map(|m| m.to_ascii_uppercase())
                                .collect::<Vec<_>>(),
                            c.cost,
                        )
                    })
                    .map_err(|e| format!("{}: invalid `costs` regex: {e}", where_()))
                })
                .collect::<Result<Vec<_>, String>>()?;
            if cfg.adaptive.is_some() {
                start_cpu_sampler(
                    cfg.adaptive
                        .as_ref()
                        .map(|a| a.sample_interval)
                        .unwrap_or(2.0),
                );
            }
            Ok(Entry {
                limiter,
                key: cfg.key,
                costs: Arc::new(costs),
                adaptive: cfg.adaptive.clone(),
                cookie,
                ceiling,
            })
        };

        for (index, rule) in routes.iter().enumerate() {
            let Some(cfg) = rule.ratelimit.as_ref() else {
                by_route.push(None);
                continue;
            };
            let group = cfg.inherited_from_group;
            // A block containing only `auth:` limits the login
            // paths without limiting the routes themselves. An empty block
            // (neither a general limit nor `auth`) remains an error: it would not
            // protect anything, which is surely not the intention.
            let general = if cfg.has_general_limit() {
                Some(make(index, rule, cfg, group, "")?)
            } else if cfg.auth.is_some() {
                if cfg.burst.is_some() || cfg.timeout != 0 || cfg.period.is_some() {
                    return Err(format!(
                        "routes.yml: route `{}` (vhost {:?}): ratelimit: `burst`, `period` and `timeout` need `limit_req_per_sec` or `limit_request` — put them inside `auth:` to limit only the login paths",
                        rule.prefix, rule.vhost
                    ));
                }
                None
            } else {
                return Err(format!(
                    "routes.yml: route `{}` (vhost {:?}): ratelimit: set `limit_req_per_sec` or `limit_request`, or an `auth:` block",
                    rule.prefix, rule.vhost
                ));
            };
            let auth = match cfg.auth.as_deref() {
                Some(a) => {
                    if a.auth.is_some() {
                        return Err(format!(
                            "routes.yml: route `{}`: `ratelimit.auth` cannot contain another `auth`",
                            rule.prefix
                        ));
                    }
                    Some(make(index, rule, a, group, ".auth")?)
                }
                None => None,
            };
            by_route.push(Some(RouteLimits { general, auth }));
        }

        // Global ceilings: one per `vhosts:` group (routes that inherit),
        // or per route that writes its own.
        let mut caps: HashMap<String, Arc<Cap>> = HashMap::new();
        let mut caps_by_route = Vec::with_capacity(routes.len());
        for (index, rule) in routes.iter().enumerate() {
            let Some(bw) = rule.bandwidth_max.as_ref() else {
                caps_by_route.push(None);
                continue;
            };
            let place = format!(
                "routes.yml: route `{}` (vhost {:?}): bandwidth_max",
                rule.prefix, rule.vhost
            );
            if bw.request_per_second == 0 {
                return Err(format!("{place}: `request_per_second` must be at least 1"));
            }
            let scope = match bw.inherited_from_group {
                Some(g) => format!("group#{g}"),
                None => format!("route#{index}"),
            };
            let cap = match caps.get(&scope) {
                Some(c) => c.clone(),
                None => {
                    let quota = Quota {
                        count: bw.request_per_second,
                        period: Duration::from_secs(1),
                        burst: bw.burst.unwrap_or(bw.request_per_second).max(1),
                        block: Duration::ZERO,
                        penalty_factor: 1,
                        penalty_max: Duration::ZERO,
                        penalty_forget: Duration::ZERO,
                    };
                    let page = Arc::new(
                        CapPage::load(&bw.static_page).map_err(|e| format!("{place}: {e}"))?,
                    );
                    let limiter = Arc::new(Limiter::new(quota));
                    all.push(limiter.clone());
                    let nets = |list: &[String], field: &str| -> Result<Vec<IpNet>, String> {
                        list.iter()
                            .map(|e| {
                                super::cap::parse_net(e)
                                    .map_err(|err| format!("{place}.{field}: {err}"))
                            })
                            .collect()
                    };
                    let exclude = bw
                        .exclude
                        .iter()
                        .map(|r| {
                            regex::Regex::new(r)
                                .map_err(|e| format!("{place}.exclude: invalid regex {r:?}: {e}"))
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    let c = super::cap::build_cap_with_limiter(
                        limiter,
                        page,
                        bw.request_per_second,
                        nets(&bw.ip_filtered, "ip_filtered")?,
                        nets(&bw.ip_nofiltered, "ip_nofiltered")?,
                        exclude,
                    );
                    caps.insert(scope, c.clone());
                    c
                }
            };
            caps_by_route.push(Some(cap));
        }

        Ok(RateLimiters {
            by_route,
            caps_by_route,
            all,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// Applicable global ceiling: the route's one, otherwise (a path
    /// that no route serves) the vhost's one. ACME challenges are never
    /// submitted to it: a certificate renewal must not fail
    /// because the site is saturated.
    pub fn resolve_cap(
        &self,
        routes: &[RouteRule],
        path: &str,
        host: Option<&str>,
    ) -> Option<&Arc<Cap>> {
        if path.starts_with("/.well-known/acme-challenge/") {
            return None;
        }
        let idx = match_route_idx(path, host, routes).or_else(|| {
            let r = find_vhost_route(host, routes)?;
            routes.iter().position(|x| {
                x.vhost == r.vhost
                    && x.bandwidth_max
                        .as_ref()
                        .is_some_and(|b| b.inherited_from_group.is_some())
            })
        })?;
        self.caps_by_route
            .get(idx)?
            .as_ref()
            // Excluded path: neither capped nor counted.
            .filter(|c| !c.excludes(path))
    }

    /// Starts the periodic purge of inactive keys (on the current
    /// runtime). Without it, every IP never seen again would remain in memory.
    pub fn spawn_purge(self: &Arc<Self>, every: Duration) {
        let weak: Weak<Self> = Arc::downgrade(self);
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let Some(this) = weak.upgrade() else { break };
                    for l in &this.all {
                        l.purge();
                    }
                }
            });
        }
    }

    /// Summary lines for the startup.
    pub fn describe(routes: &[RouteRule]) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for r in routes {
            let label = if r.vhost.is_empty() {
                "(catch-all)".to_string()
            } else {
                r.vhost.join(", ")
            };
            if let Some(bw) = &r.bandwidth_max {
                let line = format!(
                    "bandwidth_max {label}{}: {} req/s{} → {} (503){}{}",
                    if bw.inherited_from_group.is_some() {
                        String::new()
                    } else {
                        format!(" {}", r.prefix)
                    },
                    bw.request_per_second,
                    bw.burst.map(|b| format!(" burst {b}")).unwrap_or_default(),
                    bw.static_page,
                    if bw.ip_filtered.is_empty() {
                        String::new()
                    } else {
                        format!(", only {}", bw.ip_filtered.join(" "))
                    },
                    if bw.ip_nofiltered.is_empty() {
                        String::new()
                    } else {
                        format!(", never {}", bw.ip_nofiltered.join(" "))
                    }
                ) + &if bw.exclude.is_empty() {
                    String::new()
                } else {
                    format!(", paths excluded: {}", bw.exclude.join(" "))
                };
                if seen.insert(line.clone()) {
                    out.push(line);
                }
            }
            let Some(cfg) = &r.ratelimit else { continue };
            let mut line = format!("ratelimit {label}: {}", cfg.describe());
            if let Some(a) = &cfg.auth {
                line.push_str(&format!(" | auth: {}", a.describe()));
            }
            if seen.insert(line.clone()) {
                out.push(line);
            }
        }
        out
    }

    /// Limit applicable to this request: the one of the route that will serve it,
    /// otherwise (ProxyAuth-specific paths like `/auth`) the
    /// vhost's one.
    pub fn resolve(&self, routes: &[RouteRule], path: &str, host: Option<&str>) -> Option<&Entry> {
        let idx = match_route_idx(path, host, routes)
            // Path that no route serves on this vhost (`/auth`…): the
            // vhost's limit, i.e. the one inherited from its
            // `vhosts:` group — not the one a route set for its own path only.
            .or_else(|| {
                let r = find_vhost_route(host, routes)?;
                routes
                    .iter()
                    .position(|x| {
                        x.vhost == r.vhost
                            && x.ratelimit
                                .as_ref()
                                .is_some_and(|c| c.inherited_from_group.is_some())
                    })
                    .or_else(|| routes.iter().position(|x| std::ptr::eq(x, r)))
            })
            // Host without a dedicated vhost, ProxyAuth-specific path (`/auth`…):
            // first "catch-all" limited route. Another path that no
            // route serves (probe on `/`, 404) consumes no one's quota
            // — a route without a `vhost` only limits its own prefix.
            .or_else(|| {
                super::AUTH_PATHS.contains(&path).then_some(())?;
                routes
                    .iter()
                    .position(|r| r.vhost.is_empty() && r.ratelimit.is_some())
            })?;
        let limits = self.by_route.get(idx)?.as_ref()?;
        if super::AUTH_PATHS.contains(&path) {
            limits.auth.as_ref().or(limits.general.as_ref())
        } else {
            limits.general.as_ref()
        }
    }
}

// ─── Counting keys ─────────────────────────────────────────────────

/// User of the presented token (Bearer, else session cookie), if
/// it is valid.
fn token_user(req: &ServiceRequest, state: &AppState, ip: &str) -> Option<String> {
    let from_bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .and_then(|t| extract_token_user(t, &state.config, ip.to_string()).ok());
    from_bearer.or_else(|| {
        let cookie = req.cookie("session_token")?;
        extract_token_user(cookie.value(), &state.config, ip.to_string()).ok()
    })
}

pub fn key_for(req: &ServiceRequest, state: &AppState, entry: &Entry, ip: &str) -> String {
    let user = match entry.key {
        RateLimitKey::Ip => return ip.to_string(),
        RateLimitKey::Cookie | RateLimitKey::CookieIp => {
            let value = entry
                .cookie
                .as_deref()
                .and_then(|name| req.cookie(name))
                .map(|c| c.value().to_string());
            let key = cookie_key(value.as_deref(), ip);
            // cookie_ip: the same session from another IP is a different
            // counter. Without a cookie, `cookie_key` already returned the IP alone.
            return if entry.key == RateLimitKey::CookieIp && key != ip {
                format!("{key}|ip:{ip}")
            } else {
                key
            };
        }
        RateLimitKey::User | RateLimitKey::UserIp => token_user(req, state, ip),
    };
    compose_key(entry.key, user.as_deref(), ip)
}

/// Key for `key: cookie`: the fingerprint of the value (never the value
/// itself, which may be a session identifier), otherwise the IP.
fn cookie_key(value: Option<&str>, ip: &str) -> String {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => {
            let hash = blake3::hash(v.as_bytes());
            format!("cookie:{}", &hash.to_hex()[..32])
        }
        None => ip.to_string(),
    }
}

/// Acceptable cookie name (RFC 6265: an HTTP "token").
fn valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The counter key, from the user (if there is one) and the
/// IP. The prefixes separate the key spaces: a username
/// can never fall on an IP's key, nor the reverse.
fn compose_key(kind: RateLimitKey, user: Option<&str>, ip: &str) -> String {
    match (kind, user) {
        (RateLimitKey::Ip | RateLimitKey::Cookie | RateLimitKey::CookieIp, _) | (_, None) => {
            ip.to_string()
        }
        (RateLimitKey::User, Some(u)) => format!("user:{u}"),
        (RateLimitKey::UserIp, Some(u)) => format!("user:{u}|ip:{ip}"),
    }
}

/// 429 response (same JSON body as the old limiter).
pub fn too_many_requests(retry_after: Duration, quota: Quota) -> HttpResponse {
    let secs = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
    HttpResponse::TooManyRequests()
        .content_type(ContentType::json())
        .insert_header((header::RETRY_AFTER, secs))
        .insert_header(("x-ratelimit-limit", quota.burst))
        .insert_header(("x-ratelimit-remaining", 0u32))
        .insert_header(("x-ratelimit-after", secs))
        .body(format!(
            r#"{{"code":429, "error": "TooManyRequests", "message": "Too Many Requests", "after": {secs}}}"#
        ))
}

// ─── Tests (keys, composition, ceiling) ──────────────────────────────

#[cfg(test)]
mod keys_tests {
    use super::*;
    use crate::config::config::RouteConfig;

    fn build(yaml: &str) -> Option<(RateLimiters, Vec<RouteRule>)> {
        let r: RouteConfig = serde_yaml::from_str(yaml).ok()?;
        let r = r.expand_vhost_groups().routes;
        RateLimiters::from_routes(&r).ok().map(|rl| (rl, r))
    }

    #[test]
    fn cookie_key_and_ip_ceiling() {
        let ip = "203.0.113.7";
        // Same value, same counter; different values, different counters.
        assert_eq!(
            cookie_key(Some("abc"), ip),
            cookie_key(Some("abc"), "198.51.100.1")
        );
        assert_ne!(cookie_key(Some("abc"), ip), cookie_key(Some("abd"), ip));
        // No cookie, or an empty one: the IP.
        assert_eq!(cookie_key(None, ip), ip);
        assert_eq!(cookie_key(Some("  "), ip), ip);
        // The raw value never appears in the key (it may be a session id).
        assert!(!cookie_key(Some("secret-session-123"), ip).contains("secret"));

        let ok = build(
            r#"
routes:
  - prefix: "/"
    target: "http://127.0.0.1:1"
    ratelimit:
      limit_req_per_sec: 1
      burst: 2
      key: cookie
      custom_cookie: "app_session"
      ip_ceiling: { limit_req_per_sec: 5, burst: 10 }
"#,
        );
        let (rl, routes) = ok.expect("valid cookie block");
        let e = rl.resolve(&routes, "/x", None).expect("limited");
        assert_eq!(e.key, RateLimitKey::Cookie);
        assert_eq!(e.cookie.as_deref(), Some("app_session"));
        let ceiling = e.ceiling.as_ref().expect("ceiling built");
        // Rotating cookie values cannot get past the ceiling: 10 then refused.
        let allowed = (0..30)
            .filter(|_| {
                matches!(
                    ceiling.check(ip),
                    super::super::gcra::Decision::Allow { .. }
                )
            })
            .count();
        assert_eq!(allowed, 10);

        for bad in [
            "{ limit_req_per_sec: 1, key: cookie }", // no cookie_name
            "{ limit_req_per_sec: 1, cookie_name: \"a\" }", // cookie_name without key: cookie
            "{ limit_req_per_sec: 1, key: cookie, cookie_name: \"a b\" }", // invalid name
            "{ limit_req_per_sec: 1, ip_ceiling: { limit_req_per_sec: 1, key: user } }", // ceiling is per IP
            "{ limit_req_per_sec: 1, ip_ceiling: { burst: 3 } }", // ceiling without a rate
        ] {
            let yaml = format!(
                "routes:\n  - {{ prefix: \"/\", target: \"http://127.0.0.1:1\", ratelimit: {bad} }}\n"
            );
            assert!(build(&yaml).is_none(), "{bad} must be refused");
        }
    }

    #[test]
    fn cookie_ip_has_a_ceiling_built_in() {
        let (rl, routes) = build(
            r#"
routes:
  - prefix: "/"
    target: "http://127.0.0.1:1"
    ratelimit: { limit_req_per_sec: 1, burst: 3, key: cookie_ip, cookie_name: "sid" }
"#,
        )
        .expect("valid");
        let e = rl.resolve(&routes, "/", None).unwrap();
        assert_eq!(e.key, RateLimitKey::CookieIp);
        let ceiling = e.ceiling.as_ref().expect("implicit ceiling");
        assert_eq!(ceiling.quota().burst, 3 * IMPLICIT_CEILING_FACTOR);
        assert_eq!(ceiling.quota().count, IMPLICIT_CEILING_FACTOR);
        // An explicit ip_ceiling replaces the implicit one.
        let (rl, routes) = build(
            r#"
routes:
  - prefix: "/"
    target: "http://127.0.0.1:1"
    ratelimit:
          limit_req_per_sec: 1
          burst: 3
          key: ip_cookie
          cookie_name: "sid"
          ip_ceiling: { limit_req_per_sec: 7, burst: 9 }
"#,
        )
        .expect("valid");
        assert_eq!(
            rl.resolve(&routes, "/", None)
                .unwrap()
                .ceiling
                .as_ref()
                .unwrap()
                .quota()
                .burst,
            9
        );
        // cookie_name is required.
        assert!(build("routes:\n  - { prefix: \"/\", target: \"http://127.0.0.1:1\", ratelimit: { limit_req_per_sec: 1, key: cookie_ip } }\n").is_none());
    }

    #[test]
    fn key_kinds() {
        let parse = |k: &str| -> RateLimitConfig {
            serde_yaml::from_str(&format!("limit_req_per_sec: 1\nkey: {k}")).unwrap()
        };
        assert_eq!(parse("ip").key, RateLimitKey::Ip);
        assert_eq!(parse("user").key, RateLimitKey::User);
        assert_eq!(parse("user_ip").key, RateLimitKey::UserIp);
        assert_eq!(parse("ip_user").key, RateLimitKey::UserIp);

        let ip = "203.0.113.7";
        // Anonymous: the IP, whatever the kind.
        for k in [RateLimitKey::Ip, RateLimitKey::User, RateLimitKey::UserIp] {
            assert_eq!(compose_key(k, None, ip), ip);
        }
        // Two users behind one IP: separate counters with user and user_ip.
        assert_ne!(
            compose_key(RateLimitKey::UserIp, Some("alice"), ip),
            compose_key(RateLimitKey::UserIp, Some("bob"), ip)
        );
        // One user from two IPs: one counter with user, two with user_ip.
        assert_eq!(
            compose_key(RateLimitKey::User, Some("alice"), ip),
            compose_key(RateLimitKey::User, Some("alice"), "198.51.100.9")
        );
        assert_ne!(
            compose_key(RateLimitKey::UserIp, Some("alice"), ip),
            compose_key(RateLimitKey::UserIp, Some("alice"), "198.51.100.9")
        );
        // A username that looks like an IP never shares the IP's counter.
        assert_ne!(compose_key(RateLimitKey::UserIp, Some(ip), ip), ip);
        assert_eq!(compose_key(RateLimitKey::Ip, Some("alice"), ip), ip);
    }
}
