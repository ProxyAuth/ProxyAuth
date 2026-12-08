use crate::config::internal_cache::InternalCacheConfig;
use crate::network::antibot::AntiBotConfig;
use crate::network::backend_cache::BackendCacheConfig;
use crate::network::proxy::{normalize_host, vhost_entry_matches};
use crate::network::ratelimit::{BandwidthMax, RateLimitConfig};
use crate::network::security_headers::DiscoveryCsp;
use crate::network::vhost_listen::HttpProtocol;
use crate::proto::oidc_provider::config::OidcProviderConfig;
use crate::smtp::smtp::SmtpConfig;
use crate::token::registry::RegistryConfig;
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};
use std::collections::HashMap;

// Re-exported here so the rest of the codebase keeps importing every
// config type from a single path (`crate::config::config::*`), as it
use super::defaults::*;
use super::route_rules::RouteRule;
use super::route_rules::{CompressionConfig, RedirectProtectConfig};
use super::runtime::RegexCondCfg;
#[derive(Default, Debug, Deserialize)]
pub struct RouteConfig {
    #[serde(default)]
    pub routes: Vec<RouteRule>,

    /// Alternative, less repetitive way to write `routes.yml`: group
    /// routes under a shared `vhost`/`vhost_cert` declared once, instead
    /// of repeating them on every single route. Purely an authoring
    /// convenience — `expand_vhost_groups` flattens every group into
    /// `routes` right after parsing, so nothing downstream (routing, TLS
    /// SNI resolution, the CLI audit tools) needs to know this form
    /// exists. Mixing both styles in one file is fine; a route inside a
    /// group can still set its own `vhost`/`vhost_cert` to override the
    /// group's.
    #[serde(default)]
    pub vhosts: Vec<VhostGroup>,
}

/// One `vhosts:` entry in `routes.yml` — a `vhost`/`vhost_cert` applied
/// to every route listed under it. See `RouteConfig::vhosts` and
/// `RouteConfig::expand_vhost_groups`.
#[derive(Debug, Default, Deserialize)]
pub struct VhostGroup {
    #[serde(default = "default_vhost")]
    pub vhost: Vec<String>,

    #[serde(default = "default_vhost_cert")]
    pub vhost_cert: HashMap<String, String>,

    /// Extra response headers applied to every route in this group —
    /// see `RouteRule.headers` for the format and full semantics.
    /// Merged with (not replaced by) each route's own `headers`; the
    /// route's own value wins on a key both define.
    #[serde(default = "default_headers")]
    pub headers: HashMap<String, String>,

    /// CSRF requirement applied to every route in this group that
    /// doesn't set its own `need_csrf` — same override rules as
    /// `RouteRule::need_csrf`/`requires_csrf`. `None` (not set at the
    /// group level either) leaves each route to fall back to the
    /// global default.
    #[serde(default)]
    pub need_csrf: Option<bool>,

    /// Whether CSRF protection — injection and validation alike — is
    /// enabled at all for every route in this group that doesn't set
    /// its own `tag_csrf_token`. Same override rules as
    /// `RouteRule::tag_csrf_token`. Independent of `need_csrf` above:
    /// this controls whether CSRF applies to the vhost at all,
    /// `need_csrf` controls whether one specific route within it
    /// participates once it's on.
    #[serde(default, alias = "csrf_token")]
    pub tag_csrf_token: Option<bool>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::session_cookie`.
    #[serde(default)]
    pub session_cookie: Option<bool>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::max_age_session_cookie`.
    #[serde(default, alias = "session_cookie_age")]
    pub max_age_session_cookie: Option<i64>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::redirect_login_url`.
    #[serde(default, alias = "login_page_url")]
    pub redirect_login_url: Option<String>,

    /// Per-vhost override of `AppConfig.session_refresh_interval_secs`.
    #[serde(default)]
    pub session_refresh_interval_secs: Option<u64>,

    /// Per-vhost override of `AppConfig.session_refresh_grace_secs`.
    #[serde(default)]
    pub session_refresh_grace_secs: Option<u64>,

    /// Per-vhost override of `AppConfig.session_max_lifetime_secs`.
    #[serde(default)]
    pub session_max_lifetime_secs: Option<u64>,

    /// Per-vhost override of `AppConfig.refresh_token_expiry_seconds`.
    #[serde(default)]
    pub refresh_token_expiry_seconds: Option<u64>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::login_redirect_url`.
    #[serde(default)]
    pub login_redirect_url: Option<String>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::logout_redirect_url`.
    #[serde(default)]
    pub logout_redirect_url: Option<String>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::login_via_otp`.
    #[serde(default)]
    pub login_via_otp: Option<bool>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::page_change_password`.
    #[serde(default)]
    pub page_change_password: Option<String>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::cors_origins`.
    #[serde(default)]
    pub cors_origins: Option<Vec<String>>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::smtp`.
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::oidc`. In practice this is where it belongs:
    /// OIDC provider identity is a vhost-wide decision, not something
    /// that makes sense to vary route-by-route within the same vhost.
    #[serde(default)]
    pub oidc: Option<OidcProviderConfig>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::tag_proxyauth`.
    #[serde(default)]
    pub tag_proxyauth: Option<bool>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::cache`. This is the field a group-level
    /// `cache: false` actually needs to exist on to have any effect at
    /// all — see `RouteRule::cache`'s own doc comment for the bug this
    /// fixes.
    #[serde(default)]
    pub cache: Option<bool>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::streaming`.
    #[serde(default)]
    pub streaming: Option<bool>,

    /// `discovery-csp` du vhost (voir `RouteRule::discovery_csp`).
    #[serde(default, rename = "discovery-csp", alias = "discovery_csp")]
    pub discovery_csp: Option<DiscoveryCsp>,

    /// `internal_cache` settings of the vhost (see
    /// `RouteRule::internal_cache`).
    #[serde(default)]
    pub internal_cache: Option<InternalCacheConfig>,

    /// Backend response cache (see `network::backend_cache`).
    /// `true`, `false` or a block. Inherited from the `vhosts:` group.
    #[serde(default)]
    pub cache_backend: Option<BackendCacheConfig>,

    /// Global ceiling of requests per second, all clients combined; the
    /// surplus receives a static page (see `network::ratelimit`). Also
    /// accepted: `bandwith_max`.
    #[serde(default, alias = "bandwith_max")]
    pub bandwidth_max: Option<BandwidthMax>,

    /// Anti-bot by proof of work (see `network::antibot`). Inherited
    /// from the `vhosts:` group.
    #[serde(default)]
    pub antibot: Option<AntiBotConfig>,

    /// WebSocket relay for the vhost's routes (see
    /// `RouteRule::forward_websocket`).
    #[serde(default)]
    pub forward_websocket: Option<bool>,

    /// Rate limiting of the vhost (see `RouteRule::ratelimit`).
    #[serde(default)]
    pub ratelimit: Option<RateLimitConfig>,

    /// Listen port of the vhost (see `RouteRule::port`).
    #[serde(default)]
    pub port: Option<u16>,

    /// HTTP protocol of the vhost (see `RouteRule::protocol`).
    #[serde(default)]
    pub protocol: Option<HttpProtocol>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::redirect_protect`. Setting this directly on a
    /// `vhosts:` group (rather than on each individual route) is the
    /// normal way to use it: a maintenance-mode gate almost always
    /// needs to cover an entire vhost, not one specific route prefix
    /// within it.
    #[serde(default)]
    pub redirect_protect: Option<RedirectProtectConfig>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::forward_proxy_headers`.
    #[serde(default)]
    pub forward_proxy_headers: Option<bool>,

    /// The vhost-wide login authorization lists — see
    /// `RouteRule::allow_users` for the full semantics (OR-combined
    /// with `allow_groups`/`allow_roles`, empty-means-denied default,
    /// `exclude_users` always wins). This is genuinely the intended
    /// place to set these, not the per-route fields: login happens
    /// once for the whole vhost, not per route, so setting these here
    /// (rather than repeating them on every route under `routes:`) is
    /// both less error-prone and more clearly expresses "this is a
    /// vhost-wide policy".
    #[serde(default)]
    pub allow_users: Vec<String>,
    #[serde(default)]
    pub allow_groups: Vec<String>,
    #[serde(default)]
    pub allow_roles: Vec<String>,
    #[serde(default)]
    pub exclude_users: Vec<String>,

    /// ⚠️ Applied to every route in this group that doesn't set its
    /// own — see `RouteRule::allow_totp_reenroll` for the full
    /// security trade-off this opts into. Same as everywhere else on
    /// this group: usually the right place to set it, since TOTP
    /// enrollment is a vhost-wide concern, not a per-route one.
    #[serde(default)]
    pub allow_totp_reenroll: Option<bool>,

    /// Applied to every route in this group that doesn't set its own —
    /// see `RouteRule::registry`. Whole-block replacement, not merged
    /// field by field.
    #[serde(default)]
    pub registry: Option<RegistryConfig>,

    /// Access logging applied to every route in this group that doesn't
    /// set its own `log` — same override rules as `need_csrf`.
    #[serde(default)]
    pub log: Option<bool>,

    /// Log file applied to every route in this group that doesn't set
    /// its own `log_file`.  Written into `/var/log/proxyauth/`
    /// automatically — only the filename should be provided.
    #[serde(default)]
    pub log_file: Option<String>,

    /// Compression applied to every route in this group that doesn't
    /// set its own `compression` — same override rules as `need_csrf`.
    #[serde(default)]
    pub compression: Option<CompressionConfig>,

    /// Per-route cache duration override.  `None` means "use the
    /// global `cache_duration_secs` from `config.json`".
    #[serde(default)]
    pub cache_duration_secs: Option<u64>,

    /// Automatic Let's Encrypt renewal applied to every route in this
    /// group that doesn't explicitly set its own `certbot_renew` —
    /// same override rules as `need_csrf`/`log`, except this is a
    /// plain `bool` (not `Option<bool>`) matching `RouteRule`'s own
    /// field, so "inherit unless overridden" here specifically means
    /// "unless the route itself is `true`, not group vs. individually
    /// disabling within a group. `certbot_rew` also still accepted as
    /// an alias, matching `RouteRule.certbot_renew`.
    #[serde(default, alias = "certbot_rew")]
    pub certbot_renew: bool,

    #[serde(default)]
    pub routes: Vec<RouteRule>,
}

impl RouteConfig {
    /// Moves every route out of `vhosts` groups and into `routes`,
    /// stamping each one with its group's `vhost`/`vhost_cert`/
    /// `need_csrf` unless the route already set its own (individual
    /// routes can still override a group's default this way). Called
    /// once, right after parsing `routes.yml`, so every other piece of
    /// code — matching, the SNI certificate resolver, `proxyauth
    /// routes-audit`/`check-access` — only ever sees the flat `routes`
    /// list it already understands.
    pub fn expand_vhost_groups(mut self) -> Self {
        // Verifie avant d'aplatir: a ce stade `self.routes` ne contient
        // que les routes de premier niveau, celles ecrites hors de tout
        // groupe. Une fois la boucle passee, les routes issues des
        // groupes y sont melees et on ne peut plus distinguer les deux
        // origines autrement que par une heuristique.
        //
        // Une route de premier niveau n'a pas de groupe, donc rien a
        // filtrer. Signale plutot qu'ignore: un operateur qui ecrit
        // `if_vhost` ici attend une restriction qui n'aurait pas lieu.
        for route in &self.routes {
            if !route.if_vhost.is_empty() {
                panic!(
                    "routes.yml: route \"{}\": `if_vhost` is only meaningful inside a `vhosts:` group, where it narrows the route to some of the hosts that group declares. A top-level route has nothing to narrow — use `vhost` to declare the hosts it serves.",
                    route.prefix
                );
            }
        }

        for (group_index, group) in self.vhosts.drain(..).enumerate() {
            for mut route in group.routes {
                if !route.if_vhost.is_empty() {
                    // Every entry must be covered by the group's own
                    // list, literally or through one of its patterns.
                    // Fatal rather than ignored: an uncovered entry
                    // would have this route serve a host the group's
                    // `vhost_cert` does not name, and the browser would
                    // refuse the connection before routing even ran.
                    for entry in &route.if_vhost {
                        let entry_norm = normalize_host(entry);
                        let covered = group.vhost.iter().any(|g| {
                            let g_norm = normalize_host(g);
                            g_norm == entry_norm || vhost_entry_matches(&g_norm, &entry_norm)
                        });
                        if !covered {
                            panic!(
                                "routes.yml: route \"{}\": `if_vhost` entry \"{entry}\" is not covered by its group's `vhost` list ({:?}). `if_vhost` narrows a route to some of the hosts the group already declares — it cannot add one. Either add \"{entry}\" to the group's `vhost`, or use `vhost` on the route to declare an unrelated host outright.",
                                route.prefix, group.vhost
                            );
                        }
                    }
                    route.vhost = route.if_vhost.clone();
                } else if route.vhost.is_empty() {
                    route.vhost = group.vhost.clone();
                }
                if route.vhost_cert.is_empty() {
                    route.vhost_cert = group.vhost_cert.clone();
                }
                // Merged, not "only if empty" like the fields above —
                // a route commonly wants the group's baseline headers
                // (e.g. HSTS set once for the whole vhost) *plus* one
                // or two of its own on top, not a strict either/or.
                // The route's own entries are inserted last, so they
                // win on a key both define.
                for (k, v) in &group.headers {
                    route.headers.entry(k.clone()).or_insert_with(|| v.clone());
                }
                if !route.certbot_renew {
                    route.certbot_renew = group.certbot_renew;
                }
                if route.need_csrf.is_none() {
                    route.need_csrf = group.need_csrf;
                }
                if route.tag_csrf_token.is_none() {
                    route.tag_csrf_token = group.tag_csrf_token;
                }
                if route.session_cookie.is_none() {
                    route.session_cookie = group.session_cookie;
                }
                if route.max_age_session_cookie.is_none() {
                    route.max_age_session_cookie = group.max_age_session_cookie;
                }
                if route.login_redirect_url.is_none() {
                    route.login_redirect_url = group.login_redirect_url.clone();
                }
                if route.redirect_login_url.is_none() {
                    route.redirect_login_url = group.redirect_login_url.clone();
                }
                if route.session_refresh_interval_secs.is_none() {
                    route.session_refresh_interval_secs = group.session_refresh_interval_secs;
                }
                if route.session_refresh_grace_secs.is_none() {
                    route.session_refresh_grace_secs = group.session_refresh_grace_secs;
                }
                if route.session_max_lifetime_secs.is_none() {
                    route.session_max_lifetime_secs = group.session_max_lifetime_secs;
                }
                if route.refresh_token_expiry_seconds.is_none() {
                    route.refresh_token_expiry_seconds = group.refresh_token_expiry_seconds;
                }
                if route.logout_redirect_url.is_none() {
                    route.logout_redirect_url = group.logout_redirect_url.clone();
                }
                if route.login_via_otp.is_none() {
                    route.login_via_otp = group.login_via_otp;
                }
                if route.page_change_password.is_none() {
                    route.page_change_password = group.page_change_password.clone();
                }
                if route.cors_origins.is_none() {
                    route.cors_origins = group.cors_origins.clone();
                }
                if route.smtp.is_none() {
                    route.smtp = group.smtp.clone();
                }
                if route.oidc.is_none() {
                    route.oidc = group.oidc.clone();
                }
                if route.tag_proxyauth.is_none() {
                    route.tag_proxyauth = group.tag_proxyauth;
                }
                if route.cache.is_none() {
                    route.cache = group.cache;
                }
                if route.streaming.is_none() {
                    route.streaming = group.streaming;
                }
                if route.ratelimit.is_none() {
                    // Inherited: the counter is shared by the routes of
                    // the group. A block written on the route keeps its own.
                    route.ratelimit = group.ratelimit.clone().map(|mut c| {
                        c.inherited_from_group = Some(group_index);
                        c
                    });
                }
                if route.forward_websocket.is_none() {
                    route.forward_websocket = group.forward_websocket;
                }
                if route.internal_cache.is_none() {
                    route.internal_cache = group.internal_cache.clone();
                }
                if route.discovery_csp.is_none() {
                    route.discovery_csp = group.discovery_csp;
                }
                if route.antibot.is_none() {
                    route.antibot = group.antibot.clone();
                }
                if route.bandwidth_max.is_none() {
                    route.bandwidth_max = group.bandwidth_max.clone().map(|mut b| {
                        b.inherited_from_group = Some(group_index);
                        b
                    });
                }
                if route.cache_backend.is_none() {
                    route.cache_backend = group.cache_backend.clone().map(|mut c| {
                        c.inherited_from_group = Some(group_index);
                        c
                    });
                }
                if route.port.is_none() {
                    route.port = group.port;
                }
                if route.protocol.is_none() {
                    route.protocol = group.protocol;
                }
                if route.redirect_protect.is_none() {
                    route.redirect_protect = group.redirect_protect.clone();
                }
                if route.forward_proxy_headers.is_none() {
                    route.forward_proxy_headers = group.forward_proxy_headers;
                }
                if route.allow_users.is_empty() {
                    route.allow_users = group.allow_users.clone();
                }
                if route.allow_groups.is_empty() {
                    route.allow_groups = group.allow_groups.clone();
                }
                if route.allow_roles.is_empty() {
                    route.allow_roles = group.allow_roles.clone();
                }
                if route.exclude_users.is_empty() {
                    route.exclude_users = group.exclude_users.clone();
                }
                if route.allow_totp_reenroll.is_none() {
                    route.allow_totp_reenroll = group.allow_totp_reenroll;
                }
                if route.registry.is_none() {
                    route.registry = group.registry.clone();
                }
                if route.log.is_none() {
                    route.log = group.log;
                }
                if route.log_file.is_none() {
                    route.log_file = group.log_file.clone();
                }
                if route.compression.is_none() {
                    // Cloned, not moved: the group applies to every
                    // route under it, not just the first.
                    route.compression = group.compression.clone();
                }
                if route.cache_duration_secs.is_none() {
                    route.cache_duration_secs = group.cache_duration_secs;
                }
                self.routes.push(route);
            }
        }

        // A redirect target is written straight into a `Location`
        // header, so only a same-site path or an explicit http(s) URL is
        // accepted. `//host` would be read by browsers as another site.
        for route in &self.routes {
            if let Some(url) = route.resolved_redirect_login_url() {
                let same_site_path = url.starts_with('/') && !url.starts_with("//");
                let absolute = url.starts_with("https://") || url.starts_with("http://");
                let clean = !url.chars().any(|c| c.is_control() || c.is_whitespace());
                if !(same_site_path || absolute) || !clean {
                    panic!(
                        "routes.yml: route \"{}\": `redirect_login_url` \"{url}\" must be a path starting with `/` (for example \"/login\") or an absolute http(s):// URL, without spaces.",
                        route.prefix
                    );
                }
            }
        }

        self
    }
}

/// One email address on file for a user, with an explicit `primary`
/// flag — rather than relying on "whichever one happens to be first in
/// the list", which is fragile (flips depending on argument/insertion
/// order, easy to get wrong on an update). Exactly one entry should be
/// `primary: true` per user; if more than one is (or none is), the
/// first one marked primary wins — see `find_user_email`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct EmailEntry {
    pub address: String,
    #[serde(default)]
    pub primary: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct User {
    pub username: String,
    pub password: String,
    pub otpkey: Option<String>,
    pub allow: Option<Vec<String>>,
    pub roles: Option<Vec<String>>,

    /// Group memberships for this account — an alternative to
    /// `roles` specifically for route access control (`roles` is
    /// only ever forwarded to the backend as the `X-User-Roles`
    /// header; it never gates access by itself). A route lists
    /// allowed groups via `RouteRule.groups` in `routes.yml`; a user
    /// gets in if they're in at least one of them, without needing
    /// their username individually added to every such route — see
    /// `AppConfig::groups_for_username`.
    #[serde(default)]
    pub groups: Option<Vec<String>>,

    pub email: Option<Vec<EmailEntry>>,

    /// If true, the next successful login redirects to
    /// `page_change_password` instead of issuing a normal session —
    /// used for a temporary password an admin just set (first login)
    /// as well as right after `proxyauth reset-password`. Cleared
    /// automatically once the user successfully sets a new password.
    #[serde(default)]
    pub must_change_password: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AllowRegexCfg {
    #[serde(default = "default_allow_true")]
    pub default_allow: bool,

    #[serde(default)]
    pub allow: Vec<RegexCondCfg>,
}

pub fn default_allow_true() -> bool {
    true
}

impl Serialize for User {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Length hint was wrong (2, should match the actual field count)
        // and `roles` was serializing `self.allow`'s value instead of
        // `self.roles`'s — meaning every config.json rewrite (e.g. on
        // first-run password hashing) silently duplicated `allow` into
        // `roles` and dropped the real roles. Fixed here; also now
        // includes `email` for completeness.
        let mut state = serializer.serialize_struct("User", 8)?;
        state.serialize_field("username", &self.username)?;
        state.serialize_field("password", &self.password)?;
        state.serialize_field("otpkey", &self.otpkey)?;
        state.serialize_field("allow", &self.allow)?;
        state.serialize_field("roles", &self.roles)?;
        state.serialize_field("groups", &self.groups)?;
        state.serialize_field("email", &self.email)?;
        state.serialize_field("must_change_password", &self.must_change_password)?;
        state.end()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DatabaseConfig {
    /// "postgres" or "mysql"
    #[serde(rename = "type")]
    pub db_type: String,
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    pub db_name: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: String,

    /// How long (in seconds) a connection attempt is allowed to take
    /// before giving up. Bounds the worst case for every blocking
    /// database call in the process — without this, a database that
    /// accepts a TCP connection but never responds (or is behind a
    /// firewall silently dropping packets) can hang for the OS's
    /// default TCP timeout, which is often 30s-130s+. That worst case
    /// matters beyond just "logins are slow": it's also how long a
    /// `service proxyauth restart` can appear to hang, since a
    /// connection attempt already in flight when SIGTERM arrives keeps
    /// running (see `connect`'s implementation for why). Defaults to 5.
    #[serde(default = "default_db_connect_timeout")]
    pub connect_timeout_secs: u64,

    /// How often (in seconds) the *incremental* scan runs — a cheap,
    /// indexed query that only reads users changed within
    /// `incremental_window_secs`. This is what keeps freshly
    /// created/edited DB users usable quickly, without the cost of a
    /// full table read on every tick. Defaults to 30s. Set to 0 to
    /// disable it (falls back to relying solely on the slower full
    /// scan below).
    #[serde(default = "default_db_refresh_interval")]
    pub refresh_interval_secs: u64,

    /// The lookback window (in seconds) used by the incremental scan —
    /// i.e. "users changed in the last N seconds". Must be at least as
    /// long as `refresh_interval_secs` (ideally longer, with some
    /// overlap) so a change can never fall in the gap between two scans
    /// and be missed entirely. Defaults to 300 (5 minutes).
    #[serde(default = "default_db_incremental_window")]
    pub incremental_window_secs: i64,

    /// How often (in seconds) the *full* scan runs — reads the entire
    /// `users` table. Slower and more expensive at scale than the
    /// incremental scan above, but it's the only way to detect a user
    /// that was hard-deleted from the database without going through
    /// `deleted_users_log` (e.g. a `TRUNCATE TABLE users`, which
    /// bypasses row-level `DELETE` triggers entirely). Defaults to 300
    /// (5 minutes). Set to 0 to disable (deletions then only take
    /// effect on the next restart).
    #[serde(default = "default_db_full_refresh_interval")]
    pub full_refresh_interval_secs: u64,

    /// How long (in seconds) a soft-deleted user (`deleted = TRUE`,
    /// see `db-delete-user`) — and its `deleted_users_log` entry, for a
    /// hard-deleted one — stays in the database before being
    /// permanently purged. Keeping the row/log entry around for a while
    /// gives every instance's incremental scan a chance to see and
    /// revoke it, and leaves an audit trail. Defaults to 86400 (24
    /// hours). Set to 0 to disable automatic purging (rows/log entries
    /// are kept forever, until removed manually).
    #[serde(default = "default_db_deleted_retention")]
    pub deleted_retention_secs: i64,

    /// How often (in seconds) to run the purge of soft-deleted users
    /// past `deleted_retention_secs`. Any single connected instance
    /// running this is enough — deleting already-purged rows on another
    /// instance is a harmless no-op, so this is safe to leave enabled
    /// on every instance. Defaults to 3600 (hourly). Set to 0 to
    /// disable.
    #[serde(default = "default_db_purge_interval")]
    pub purge_interval_secs: u64,
}

pub fn default_db_refresh_interval() -> u64 {
    30
}

pub fn default_db_connect_timeout() -> u64 {
    5
}

pub fn default_db_incremental_window() -> i64 {
    300
}

pub fn default_db_full_refresh_interval() -> u64 {
    300
}

pub fn default_db_deleted_retention() -> i64 {
    86400
}

pub fn default_db_purge_interval() -> u64 {
    3600
}

impl DatabaseConfig {
    /// Returns the configured port, or the standard default port for
    /// `type` (3306 for mysql/mariadb, 5432 otherwise/postgres) when
    /// `port` wasn't set.
    pub fn effective_port(&self) -> u16 {
        self.port
            .unwrap_or_else(|| match self.db_type.to_lowercase().as_str() {
                "mysql" | "mariadb" => 3306,
                _ => 5432,
            })
    }
}
