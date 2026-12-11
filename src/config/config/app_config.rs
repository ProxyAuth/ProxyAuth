use crate::config::config::runtime::write_config_secure;
use crate::config::internal_cache::InternalCacheConfig;
use crate::network::ipnet::IpNet;
use crate::network::security_headers::DiscoveryCsp;
use crate::network::stats::RequestStats;
use crate::revoke::db::RevokedTokenMap;
use crate::smtp::smtp::SmtpConfig;
use crate::stats::tokencount::CounterToken;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::Arc;

// Re-exported here so the rest of the codebase keeps importing every
// config type from a single path (`crate::config::config::*`), as it
use super::defaults::deserialize_host;
use super::defaults::*;
use super::route_rules::RouteRule;
use super::route_rules::default_session_refresh_grace_secs;
use super::route_rules::{AcmeConfig, CompressionConfig, LoggingConfig};
use super::route_rules::{BlakegateEndpoint, IpBlocklistSource};
use super::runtime::deserialize_log_map;
use super::users_db::{DatabaseConfig, RouteConfig, User};

/// Per-URL IP allow/deny lists used by redirect protection.
pub type UrlIpLists = Arc<DashMap<String, (Vec<IpNet>, Vec<IpNet>)>>;

#[derive(Debug, Deserialize, Default)]
pub struct AppConfig {
    pub token_expiry_seconds: i64,
    pub secret: String,
    pub users: Vec<User>,

    #[serde(default)]
    pub token_admin: String,

    /// Address(es) to listen on. Accepts either a single string
    /// (`"host": "0.0.0.0"`, the pre-existing format — still fully
    /// supported) or an array (`"host": ["0.0.0.0", "::1"]`) to bind
    /// more than one at once, e.g. IPv4 + IPv6 together. Every entry
    /// is bound with its own listening socket, all served by the same
    /// HttpServer instance — one shared worker pool, not a
    /// separate server per address.
    #[serde(default = "default_hosts", deserialize_with = "deserialize_host")]
    pub host: Vec<String>,

    #[serde(default = "default_port")]
    pub port: u16,

    #[serde(default = "default_worker")]
    pub worker: u8,

    #[serde(deserialize_with = "deserialize_log_map")]
    pub log: HashMap<String, String>,

    /// Access log: line format plus the global / per-vhost / per-route
    /// on-off switches. Deliberately separate from `log` above, which
    /// configures the `tracing` *transport* (`local`/`loki`/`http`/
    /// `disabled`) for every log line, access and diagnostic alike.
    ///
    /// The practical consequence of keeping them apart: setting
    /// `logging.enabled` to false drops the per-request access lines
    /// while leaving `warn!`/`error!` intact — almost always what
    /// "turn off logging on this endpoint" is meant to achieve.
    /// `log.type: "disabled"` remains the way to silence everything.
    #[serde(default)]
    pub logging: LoggingConfig,

    /// Response compression, global defaults. Overridden per route or
    /// per `vhosts:` group in `routes.yml`; see `CompressionConfig`.
    #[serde(default)]
    pub compression: CompressionConfig,

    /// In-memory cache of static files, error pages and compressed
    /// responses. See `config::internal_cache`.
    #[serde(default)]
    pub internal_cache: InternalCacheConfig,

    /// Delay (in seconds, decimals accepted: `0.5`) before the allocator
    /// returns freed memory to the system. `0`: immediately (lower RSS,
    /// a few more system calls under load). Absent: mimalloc's setting
    /// (1 s). See `main::apply_purge_delay`.
    #[serde(default)]
    pub purge_delay: Option<f64>,

    /// Delay (seconds, decimals accepted) given to in-flight requests
    /// when ProxyAuth stops or restarts; connections still open after
    /// that (downloads, WebSocket, streaming) are cut. `0`: immediate cut.
    /// Default: 2 s.
    #[serde(default)]
    pub shutdown_timeout: Option<f64>,

    /// `"discovery-csp": "auto"`: basic security headers (CSP
    /// anti-clickjacking, nosniff, HSTS…) on all HTTPS responses of all
    /// vhosts. See `network::security_headers`.
    #[serde(default, rename = "discovery-csp", alias = "discovery_csp")]
    pub discovery_csp: Option<DiscoveryCsp>,

    /// Settings for automatic Let's Encrypt certificate renewal (see
    /// `RouteRule.certbot_renew`). Global — every ACME-managed vhost
    /// shares the same check interval, renewal threshold, and ACME
    /// account. The JSON key is `letsencrypt` (not `acme`) — this
    /// still uses `AcmeConfig`/`acme` internally since the underlying
    /// protocol is ACME (Let's Encrypt is just its most common
    /// provider), but the user-facing config key names the thing
    /// operators actually care about. `acme` is still accepted as an
    /// alias, matching this feature's original key name.
    #[serde(default, rename = "letsencrypt", alias = "acme")]
    pub acme: AcmeConfig,

    /// Default `Cache-Control: public, max-age=<N>` duration (in
    /// seconds) applied to every response whose route has `cache: true`
    /// and no per-route `cache_duration_secs` override.  `0` disables
    /// caching at the HTTP layer even when `cache` is `true` (the
    /// header becomes `max-age=0`).  Defaults to 300 (5 minutes).
    #[serde(default = "default_cache_duration_secs")]
    pub cache_duration_secs: u64,

    #[serde(default = "default_stats")]
    pub stats: bool,

    #[serde(default)]
    pub trust_proxy_forward_for: Option<Vec<String>>,

    /// System user the server process runs as, once startup's
    /// privileged phase (binding low ports, reading root-only TLS
    /// certs) is done — see `main.rs`'s startup ordering. Defaults to
    /// `"proxyauth"`, the account `proxyauth prepare` sets up
    /// automatically. Setting this to an existing user instead (e.g.
    /// `"www-data"`/`"nginx"`) is a way to let ProxyAuth read that
    /// user's files (a `static` route's directory, say) without
    /// touching those files' permissions at all — it just runs as
    /// whoever already has access. `prepare` only *verifies* a
    /// non-default `run_user` exists rather than creating it, since an
    /// account like `www-data` belongs to some other package.
    #[serde(default = "default_run_user")]
    pub run_user: String,

    /// Group to run as instead of `run_user`'s own primary group.
    /// `None` (the default) just uses that primary group.
    #[serde(default)]
    pub run_group: Option<String>,

    /// External IP/CIDR abuse-blocklists (Spamhaus DROP, FireHOL,
    /// AbuseIPDB exports, ...) checked against every request's
    /// resolved client IP — reject on match, before any route
    /// matching or auth work. Each source is a plain-text or CSV
    /// list, gzip-compressed or not (auto-detected). Refreshed on the
    /// interval below; empty means the feature is off, same as
    /// before it existed.
    #[serde(default)]
    pub ip_blocklists: Vec<IpBlocklistSource>,

    /// How often every `ip_blocklists` source is re-fetched, in
    /// seconds. `0` fetches once at startup and never refreshes
    /// again. Ignored when `ip_blocklists` is empty.
    #[serde(default = "default_ip_blocklist_refresh_interval")]
    pub ip_blocklist_refresh_interval_secs: u64,

    /// Block server-wide, before any route, the addresses the anti-bot has
    /// banned: ProxyAuth re-reads every 15 s the `ban.export` files of
    /// `routes.yml` and adds them to `ip_blocklists`. An expired or
    /// lifted ban disappears from the file, thus from the block.
    #[serde(default)]
    pub antibots_auto: bool,

    /// How often every `redirect_protect.allow_url_ips`/`deny_url_ips`
    /// source, across every route, is re-fetched — same shape and
    /// same default as `ip_blocklist_refresh_interval_secs`, kept as
    /// its own separate setting rather than reusing that one directly
    /// since an operator may reasonably want a maintenance-mode allow
    /// list refreshed on a different cadence than a general abuse
    /// feed. `0` fetches once at startup and never refreshes again.
    /// Ignored when no route has either field configured.
    #[serde(default = "default_ip_blocklist_refresh_interval")]
    pub redirect_protect_refresh_interval_secs: u64,

    #[serde(default = "default_max_body_size")]
    pub max_body_size: usize,

    /// How long a proxied request may take before it is abandoned, in
    /// milliseconds.
    ///
    /// With `streaming` off this bounds the whole exchange, since the
    /// response is collected before anything is sent on. With
    /// `streaming` on it bounds only the arrival of the response
    /// *headers* — the body then flows for as long as it takes, which
    /// is the point of streaming a large transfer in the first place.
    ///
    /// Replaces a value that used to be hardcoded at both upstream
    /// call sites, so a slow backend no longer requires a rebuild to
    /// accommodate.
    #[serde(default = "default_backend_timeout")]
    pub backend_timeout: u64,

    /// Idle timeout for established WebSocket tunnels, in milliseconds.
    /// Once the upgrade completes, a tunnel with no bytes flowing in
    /// either direction for this long is closed: abandoned sockets no
    /// longer pin a task and two connections forever. `0` falls back
    /// to the default (same guard as `backend_timeout` — a zero idle
    /// timeout would close every tunnel instantly).
    #[serde(default = "default_ws_idle_timeout")]
    pub ws_idle_timeout: u64,

    #[serde(default = "default_max_idle_per_host")]
    pub max_idle_per_host: u16,

    /// GeoIP configuration for IP-to-geography lookups in the access log.
    /// When enabled, ProxyAuth periodically fetches an encrypted IPDB archive
    /// from the configured URL, decrypts it, and stores it in a local LMDB
    /// database. The `[geo_asn]`, `[geo_asn_name]`, `[geo_city]`,
    /// `[geo_country]`, and `[geoip_hostname]` log format fields then
    /// resolve client IPs to their ASN, ASN/organization name, city,
    /// country, and reverse-DNS hostname.
    #[serde(default)]
    pub geoip: GeoIpConfig,

    #[serde(default = "default_timezone")]
    pub timezone: String,

    #[serde(default = "default_login_via_otp")]
    pub login_via_otp: bool,

    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    #[serde(default = "default_pending_connections_limit")]
    pub pending_connections_limit: u32,

    #[serde(default = "default_socket_listen")]
    pub socket_listen: u32,

    #[serde(default = "default_client_timeout")]
    pub client_timeout: u64,

    #[serde(default = "default_keep_alive")]
    pub keep_alive: u64,

    #[serde(default = "default_num_instances")]
    pub num_instances: u8,

    #[serde(default)]
    pub redis: Option<String>,

    #[serde(default)]
    pub cors_origins: Option<Vec<String>>,

    #[serde(default)]
    pub databases: Option<DatabaseConfig>,

    #[serde(default = "default_session_cookie")]
    pub session_cookie: bool,

    #[serde(default = "default_max_age_session_cookie")]
    pub max_age_session_cookie: i64,

    /// Renews a session token once it is older than this, without asking
    /// the user to sign in again. The next request carrying the session
    /// cookie gets a fresh token in a new `Set-Cookie` (full
    /// `token_expiry_seconds` lifetime, new token id), and the replaced
    /// token stops working `session_refresh_grace_secs` later.
    ///
    /// `0` (the default) disables renewal: a session ends when its token
    /// expires, as before. Must be shorter than `token_expiry_seconds`
    /// to have any effect.
    #[serde(default)]
    pub session_refresh_interval_secs: u64,

    /// How long a token replaced by a renewal keeps being accepted.
    /// Covers requests that were already in flight, and other tabs that
    /// have not seen the new cookie yet. Default 30 seconds.
    #[serde(default = "default_session_refresh_grace_secs")]
    pub session_refresh_grace_secs: u64,

    /// Absolute limit on a session, counted from the original login and
    /// not reset by renewals: past it, the visitor has to sign in again.
    /// `0` (the default) means no limit beyond renewals stopping when
    /// the visitor stops using the site.
    #[serde(default)]
    pub session_max_lifetime_secs: u64,

    /// Lifetime of the refresh token returned by `/auth` in JSON mode
    /// (`session_cookie: false`), in seconds. The refresh token shares
    /// the access token's id — revoking that id ends both — and is
    /// exchanged for a new pair at `POST /refresh_token`.
    ///
    /// `0` (the default) disables the feature: `/auth` returns no
    /// `refresh_token`, and `/refresh_token` answers `400`.
    #[serde(default)]
    pub refresh_token_expiry_seconds: u64,

    #[serde(default)]
    pub login_redirect_url: Option<String>,

    #[serde(default)]
    pub logout_redirect_url: Option<String>,

    #[serde(default = "default_tls")]
    pub tls: bool,

    /// Whether a route configured with a client certificate (`cert:`
    /// in `routes.yml`, for mTLS to a backend) must actually use it.
    ///
    /// `false` (default, unchanged from prior behavior): if the
    /// configured cert/key can't be read or fails to pair, the backend
    /// connection silently falls back to no client authentication at
    /// all — logged (`tracing::warn!`) but otherwise invisible from
    /// ProxyAuth's own external behavior. A backend that relies on
    /// mTLS to authenticate ProxyAuth as a legitimate caller has no
    /// way to tell "mTLS is working" from "mTLS silently isn't" in
    /// that case.
    ///
    /// `true`: the same failures instead fail the request outright
    /// (502 Bad Gateway) rather than connecting without client
    /// authentication. A broken certificate path becomes a loud,
    /// visible failure instead of a quiet downgrade.
    #[serde(default)]
    pub strict_mtls: bool,

    #[serde(default = "default_csrf_token")]
    pub csrf_token: bool,

    #[serde(default = "default_fast")]
    pub fast: bool,

    /// External "Blakegate" endpoints ProxyAuth pushes its live
    /// in-memory configuration to over WebSocket, near real-time —
    /// every time something in this in-memory state actually changes
    /// (a database user/role/group refresh, a revocation, ...), an
    /// updated snapshot is pushed to every connected endpoint. See
    /// `proto::blakegate::spawn_clients` for the client itself and
    /// exactly what gets sent (a *redacted* snapshot — `secret` and
    /// every user's `password`/`otpkey`/`anti_replay_secret` are
    /// stripped before anything leaves this process; see that
    /// module's doc comment for why).
    ///
    /// Two accepted shapes, matching `backends`' own `BackendInput`
    /// convention — a plain URL string, or an object when you need
    /// `selfcert`:
    ///
    /// ```json
    /// "blakegate": [
    ///   "https://blakegate-1.example.com",
    ///   { "url": "https://blakegate-2.internal.test", "selfcert": true }
    /// ]
    /// ```
    ///
    /// Entries are accepted as `https://`/`http://` for convenience
    /// (easier to type/paste than a raw `wss://` URL) but are always
    /// connected to as `wss://`/`ws://` — the scheme is rewritten, not
    /// read literally. ProxyAuth never speaks plain HTTP to these
    /// endpoints.
    #[serde(default)]
    pub blakegate: Vec<BlakegateEndpoint>,

    pub smtp: Option<SmtpConfig>,

    /// URL the user's browser is redirected to (303, when
    /// `session_cookie` is true) to set a new password — after
    /// `proxyauth reset-password` sends them a link, or automatically
    /// on their first login with a temporary password
    /// (`must_change_password: true`). When `session_cookie` is false
    /// (API/JSON client, no browser cookie flow), the same information
    /// is returned as JSON instead of a redirect — see
    /// `token::auth::maybe_force_password_change`. ProxyAuth appends
    /// `?token=<reset_token>` itself; the page there is expected to
    /// submit `token`, `password`, and `verif_password` as a POST to
    /// `/reset-password` on this instance. Required for the
    /// `reset-password` CLI command and the `must_change_password`
    /// gate — both are refused with a clear error if this isn't set.
    #[serde(default)]
    pub page_change_password: Option<String>,

    /// Users loaded from `databases` (if configured), refreshed
    /// periodically by a background task so DB-side changes (users
    /// added/edited directly in the database) eventually take effect
    /// without a restart. Not deserialized from config.json — populated
    /// at startup and kept in sync afterwards. Combine with `users` via
    /// `combined_users()` rather than reading either list alone.
    #[serde(skip)]
    pub db_users: std::sync::RwLock<Vec<User>>,

    /// Raw indices (positions within `db_users`) that were removed from
    /// the database on the last refresh. The slot itself is never
    /// deleted/reordered (that would shift the index of every entry
    /// after it, embedded in already-issued tokens) — instead its
    /// password is poisoned (see `refresh_db_users`) so it can never
    /// log in again, and `user_by_index` rejects any token pointing at
    /// a revoked index outright, invalidating it immediately.
    #[serde(skip)]
    pub db_revoked: std::sync::RwLock<std::collections::HashSet<usize>>,

    /// username -> roles fast index, kept in sync with `users`/`db_users`
    /// (populated once at startup for `users`, since it's immutable
    /// after load, and updated on every `refresh_db_users()` for
    /// database users). Exists purely so `roles_for_username` — called
    /// on every proxied request via `inject_header` — is an O(1)
    /// average-case HashMap lookup instead of an O(n) scan over every
    /// user.
    #[serde(skip)]
    pub roles_index: std::sync::RwLock<HashMap<String, Vec<String>>>,

    /// username -> groups fast index — same purpose and lifecycle as
    /// `roles_index`, kept separate rather than reusing it because
    /// `groups` and `roles` mean different things: `roles` is purely
    /// informational (forwarded to the backend as `X-User-Roles`,
    /// never checked by ProxyAuth itself), while `groups` is what
    /// `RouteRule.groups` actually gates access against.
    #[serde(skip)]
    pub groups_index: std::sync::RwLock<HashMap<String, Vec<String>>>,

    /// Bumped by every function that mutates this instance's in-memory
    /// state (`refresh_db_users`, `refresh_db_users_incremental`,
    /// `revoke_username_now`, ...) — the signal the Blakegate client
    /// task polls to know a fresh snapshot needs pushing, without
    /// threading a broadcast channel through every one of those call
    /// sites individually. `Relaxed` ordering is enough: this is a
    /// "did *anything* change since I last looked" counter, not a
    /// value anything is read alongside for consistency.
    #[serde(skip)]
    pub generation: std::sync::atomic::AtomicU64,

    /// How many `blakegate` connections are currently established —
    /// incremented/decremented by `proto::blakegate::run_client` for
    /// the lifetime of each live connection. Used purely to answer
    /// "is Blakegate backup mode actually in effect right now" — see
    /// `should_use_database_as_fallback`.
    #[serde(skip)]
    pub blakegate_connected: std::sync::atomic::AtomicUsize,
}

impl Serialize for AppConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("AppConfig", 8)?;
        state.serialize_field("blakegate", &self.blakegate)?;
        state.serialize_field("client_timeout", &self.client_timeout)?;
        state.serialize_field("compression", &self.compression)?;
        state.serialize_field("internal_cache", &self.internal_cache)?;
        state.serialize_field("purge_delay", &self.purge_delay)?;
        state.serialize_field("shutdown_timeout", &self.shutdown_timeout)?;
        state.serialize_field("discovery-csp", &self.discovery_csp)?;
        state.serialize_field("cors_origins", &self.cors_origins)?;
        state.serialize_field("databases", &self.databases)?;
        state.serialize_field("fast", &self.fast)?;
        state.serialize_field("host", &self.host)?;
        state.serialize_field("keep_alive", &self.keep_alive)?;
        state.serialize_field("letsencrypt", &self.acme)?;
        state.serialize_field("log", &self.log)?;
        state.serialize_field("logging", &self.logging)?;
        state.serialize_field("max_age_session_cookie", &self.max_age_session_cookie)?;
        state.serialize_field("max_connections", &self.max_connections)?;
        state.serialize_field("max_idle_per_host", &self.max_idle_per_host)?;
        state.serialize_field("num_instances", &self.num_instances)?;
        state.serialize_field("pending_connections_limit", &self.pending_connections_limit)?;
        state.serialize_field("port", &self.port)?;
        state.serialize_field("redis", &self.redis)?;
        state.serialize_field("secret", &self.secret)?;
        state.serialize_field("session_cookie", &self.session_cookie)?;
        state.serialize_field("socket_listen", &self.socket_listen)?;
        state.serialize_field("stats", &self.stats)?;
        state.serialize_field("tls", &self.tls)?;
        state.serialize_field("timezone", &self.timezone)?;
        state.serialize_field("token_admin", &self.token_admin)?;
        state.serialize_field("token_expiry_seconds", &self.token_expiry_seconds)?;
        state.serialize_field("login_redirect_url", &self.login_redirect_url)?;
        state.serialize_field("login_via_otp", &self.login_via_otp)?;
        state.serialize_field("logout_redirect_url", &self.logout_redirect_url)?;
        state.serialize_field("users", &self.users)?;
        state.serialize_field("worker", &self.worker)?;
        // Every setting has to be written back: `load_config` rewrites
        // config.json (after hashing a plaintext password, sorting
        // users, generating `token_admin`), and a field missing here was
        // silently deleted from the file at that point.
        state.serialize_field("backend_timeout", &self.backend_timeout)?;
        state.serialize_field("ws_idle_timeout", &self.ws_idle_timeout)?;
        state.serialize_field("cache_duration_secs", &self.cache_duration_secs)?;
        state.serialize_field("csrf_token", &self.csrf_token)?;
        state.serialize_field("ip_blocklists", &self.ip_blocklists)?;
        state.serialize_field(
            "ip_blocklist_refresh_interval_secs",
            &self.ip_blocklist_refresh_interval_secs,
        )?;
        state.serialize_field("antibots_auto", &self.antibots_auto)?;
        state.serialize_field("max_body_size", &self.max_body_size)?;
        state.serialize_field("page_change_password", &self.page_change_password)?;
        state.serialize_field(
            "redirect_protect_refresh_interval_secs",
            &self.redirect_protect_refresh_interval_secs,
        )?;
        state.serialize_field("geoip", &self.geoip)?;
        state.serialize_field("run_group", &self.run_group)?;
        state.serialize_field("run_user", &self.run_user)?;
        state.serialize_field("smtp", &self.smtp)?;
        state.serialize_field("strict_mtls", &self.strict_mtls)?;
        state.serialize_field("trust_proxy_forward_for", &self.trust_proxy_forward_for)?;
        state.serialize_field(
            "session_refresh_interval_secs",
            &self.session_refresh_interval_secs,
        )?;
        state.serialize_field(
            "session_refresh_grace_secs",
            &self.session_refresh_grace_secs,
        )?;
        state.serialize_field("session_max_lifetime_secs", &self.session_max_lifetime_secs)?;
        state.serialize_field(
            "refresh_token_expiry_seconds",
            &self.refresh_token_expiry_seconds,
        )?;
        state.end()
    }
}

/// How a session is renewed while it is being used.
///
/// Every value is in seconds, and `0` disables that part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionRefreshPolicy {
    /// Age after which the next request gets a fresh token.
    pub interval_secs: u64,
    /// How long the replaced token keeps working after a renewal.
    pub grace_secs: u64,
    /// Longest a session may last from the original login, renewals
    /// included.
    pub max_lifetime_secs: u64,
}

/// The longest any token issued by this instance can live: access
/// tokens, and refresh tokens wherever they are enabled. A revocation
/// kept this long outlives every token it could refer to.
pub fn max_token_lifetime(config: &AppConfig, routes: &[RouteRule]) -> u64 {
    let access = config.token_expiry_seconds.max(0) as u64;
    routes
        .iter()
        .map(|r| r.resolved_refresh_token_expiry(config))
        .chain(std::iter::once(config.refresh_token_expiry_seconds))
        .fold(access, u64::max)
}

impl SessionRefreshPolicy {
    pub fn enabled(&self) -> bool {
        self.interval_secs > 0
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub routes: Arc<RouteConfig>,
    pub counter: Arc<CounterToken>,
    pub revoked_tokens: RevokedTokenMap,
    pub stats: Arc<RequestStats>,

    /// Merged, deduplicated set of every `ip_blocklists` source,
    /// hot-swapped by a background task on
    /// `ip_blocklist_refresh_interval_secs` — see
    /// `network::ipblocklist`. Empty (the default, no allocation of
    /// note) when `ip_blocklists` isn't configured, so the per-request
    /// check is just an empty-slice scan.
    pub ip_blocklist: Arc<ArcSwap<Vec<IpNet>>>,

    /// Fetched `redirect_protect.allow_url_ips`/`deny_url_ips` results,
    /// per route — `(allow_compiled, deny_compiled)`, hot-updated by a
    /// background task on `redirect_protect_refresh_interval_secs`.
    /// Keyed by `redirect_protect_route_key` rather than swapped as one
    /// whole map (unlike `ip_blocklist`, which has exactly one global
    /// list): a `DashMap`, matching `otp_overrides`/`password_overrides`'
    /// own per-key-update shape, lets one route's refresh land without
    /// waiting on or blocking every other route's. A route with neither
    /// field configured simply never gets an entry here at all.
    pub redirect_protect_url_ips: UrlIpLists,

    /// Hot-reloadable overlay for per-user TOTP secrets. `AppState.config`
    /// is an immutable `Arc<AppConfig>` snapshot loaded once at startup —
    /// writing a new/cleared `otpkey` to config.json on disk (via
    /// `add_otpkey`/`clear_otpkey`, used by `/adm/auth/totp/get` and
    /// `/adm/auth/totp/reset`) does NOT update that snapshot in any
    /// already-running worker. Without this overlay: a freshly enrolled
    /// user couldn't log in, and — worse — a freshly *reset* (e.g.
    /// compromised) OTP key would keep working, until every worker
    /// process was restarted. `None` means "explicitly cleared"; a
    /// missing entry means "use whatever config.json said at startup".
    /// See `resolve_otpkey`.
    pub otp_overrides: Arc<DashMap<String, Option<String>>>,

    /// Same idea as `otp_overrides`, for a password just set via
    /// `/reset-password`: the new Argon2 hash for a file-based user, so
    /// it's usable immediately without a restart. (Database-backed
    /// users don't need this — the change goes through
    /// `databases::db::update_password`, and the in-memory `db_users`
    /// snapshot is updated directly at the same time.) See
    /// `resolve_password_override`.
    pub password_overrides: Arc<DashMap<String, String>>,

    /// Same idea again, for `must_change_password`: true when set by
    /// an admin (temporary password) and cleared the moment the user
    /// successfully sets a real one — without waiting for a restart to
    /// stop redirecting them to `page_change_password` on every login.
    /// A missing entry means "use whatever config.json/the database
    /// said". See `resolve_must_change_password`.
    pub must_change_overrides: Arc<DashMap<String, bool>>,
}

/// Resolves the OTP secret to actually use for `username`, checking the
/// live `otp_overrides` overlay before falling back to whatever
/// `AppConfig` loaded from disk at startup. See `AppState::otp_overrides`
/// for why this indirection exists.
pub fn resolve_otpkey(
    state: &AppState,
    username: &str,
    config_otpkey: Option<&str>,
) -> Option<String> {
    if let Some(entry) = state.otp_overrides.get(username) {
        return entry.clone();
    }
    config_otpkey.map(|s| s.to_string())
}

/// Resolves the password hash to actually use for a file-based
/// `username`, checking `password_overrides` before falling back to
/// `config_password`. See `AppState::password_overrides`.
pub fn resolve_password_override(
    state: &AppState,
    username: &str,
    config_password: &str,
) -> String {
    state
        .password_overrides
        .get(username)
        .map(|entry| entry.clone())
        .unwrap_or_else(|| config_password.to_string())
}

/// Resolves whether `username` currently must change their password,
/// checking `must_change_overrides` before falling back to whatever
/// `config_value` (from config.json/the database) said. See
/// `AppState::must_change_overrides`.
pub fn resolve_must_change_password(state: &AppState, username: &str, config_value: bool) -> bool {
    state
        .must_change_overrides
        .get(username)
        .map(|entry| *entry)
        .unwrap_or(config_value)
}

/// Writes a new Argon2 password hash for a file-based user directly
/// into `config.json`, and clears `must_change_password` for them at
/// the same time (a completed password change always satisfies it,
/// whichever flow triggered it). Mirrors `clear_otpkey`'s approach —
/// raw JSON manipulation, since `AppConfig`'s own (de)serialization
/// isn't in scope for a single-field update. Returns `Ok(true)` if the
/// user was found and updated, `Ok(false)` if not found (so this can
/// be tried against file-based storage first, then database storage,
/// without erroring out just because the user lives in the other one).
pub fn set_user_password(
    config_path: &str,
    username: &str,
    new_password_hash: &str,
) -> Result<bool, String> {
    if !Path::new(config_path).exists() {
        return Err(format!("Config file not found: {}", config_path));
    }

    let config_str = fs::read_to_string(config_path)
        .map_err(|e| format!("Failed to read the configuration file: {e}"))?;
    let mut json: Value = serde_json::from_str(&config_str)
        .map_err(|e| format!("Invalid JSON format in configuration file: {e}"))?;

    let users = json
        .get_mut("users")
        .and_then(|u| u.as_array_mut())
        .ok_or_else(|| "Missing 'users' field in configuration file.".to_string())?;

    let mut found = false;

    for user in users.iter_mut() {
        let name = user.get("username").and_then(|u| u.as_str());
        if name == Some(username) {
            found = true;
            if let Some(obj) = user.as_object_mut() {
                obj.insert(
                    "password".to_string(),
                    Value::String(new_password_hash.to_string()),
                );
                obj.insert("must_change_password".to_string(), Value::Bool(false));
            }
            break;
        }
    }

    if !found {
        return Ok(false);
    }

    let updated_str = serde_json::to_string_pretty(&json)
        .map_err(|e| format!("Failed to serialize the updated configuration: {e}"))?;
    write_config_secure(config_path, &updated_str)
        .map_err(|e| format!("Failed to write the updated configuration file: {e}"))?;

    Ok(true)
}

#[derive(Deserialize)]
pub struct AuthRequest {
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
    pub csrf_token: Option<String>,
}

/// GeoIP configuration for IP-to-geography lookups in the access log.
///
/// When `enabled` is true, ProxyAuth periodically fetches an encrypted
/// IPDB archive from `url`, decrypts it with `key`, and stores it in the
/// local LMDB database at `db_path`. The log format fields `[geo_asn]`,
/// `[geo_asn_name]`, `[geo_city]`, `[geo_country]`, and
/// `[geoip_hostname]` then resolve client IPs to their ASN, ASN name,
/// city, country, and reverse-DNS hostname.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GeoIpConfig {
    /// Master switch. When false (the default), all geo lookups return `"-"`
    /// and no background sync task is started.
    #[serde(default)]
    pub enabled: bool,

    /// HTTP(S) URL of the encrypted IPDB archive (the `/v1/db/archive`
    /// endpoint of the ipdb project). Required when `enabled` is true.
    #[serde(default)]
    pub url: Option<String>,

    /// HTTP(S) URL of the version-check endpoint (the `/v1/version` endpoint
    /// of the ipdb project). If absent, derived from `url` by replacing the
    /// last path segment with `version`.
    #[serde(default)]
    pub version_url: Option<String>,

    /// 64-character hex string (32 bytes) used to decrypt the archive.
    /// Required when `enabled` is true.
    #[serde(default)]
    pub key: Option<String>,

    /// How often to check the remote version and re-import if changed, in
    /// seconds. `0` disables the background sync (the archive is fetched
    /// once at startup if the local store is empty). Default: 21600 (6 h).
    #[serde(default = "default_geoip_refresh_interval")]
    pub refresh_interval_secs: u64,

    /// Filesystem path of the local LMDB database. Default: `"data/geoip"`
    /// (relative to the working directory).
    #[serde(default = "default_geoip_db_path")]
    pub db_path: String,

    /// Maximum number of sources listed per record in `proxyauth lookup`
    /// output (the same idea as ipdb's `LOOKUP_MAX_SOURCES`). Default: 5.
    /// `0` means no limit. The `seen_by` field of each record always shows
    /// the real total, even when the list is truncated. The CLI
    /// `--max-sources` flag overrides this value.
    #[serde(default = "default_geoip_lookup_max_sources")]
    pub lookup_max_sources: usize,

    /// Resolve client hostnames through reverse DNS (PTR records) and
    /// render them in the `[geoip_hostname]` log field. Applies to all
    /// addresses: public IPs keep their full database record (ASN,
    /// organization, city, country) with the hostname added on top;
    /// private/local addresses that did not match any `custom_ranges`
    /// entry show the hostname only (custom-range matches with
    /// `resolve_hostname: true` are handled per range). Resolution is
    /// asynchronous and cached — including a negative cache for addresses
    /// without a PTR record — so request handling never blocks on DNS;
    /// the first request for a given IP may still render `"-"` while the
    /// lookup is in flight. Default: false.
    #[serde(default)]
    pub resolve_hostname: bool,

    /// Custom names (and optional locations) for internal IP ranges —
    /// entries take precedence over the GeoIP database and over the
    /// private-address filtering (private IPs render `"-"` everywhere
    /// unless a custom range names them).
    ///
    /// ```json
    /// "custom_ranges": {
    ///   "192.168.0.0/24": "Poste Office IT",
    ///   "10.10.0.0/16": { "name": "Datacenter", "city": "Lyon", "country": "FR" },
    ///   "192.168.50.0/24": { "resolve_hostname": true }
    /// }
    /// ```
    ///
    /// A plain string is the shorthand for `{ "name": "..." }`.
    /// Invalid CIDRs are skipped with a warning at startup.
    #[serde(default)]
    pub custom_ranges: BTreeMap<String, CustomGeoRange>,
}

/// One `geoip.custom_ranges` entry: either a plain name (shorthand) or an
/// object with an optional name, optional location fields, and an optional
/// per-range reverse-DNS switch.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum CustomGeoRange {
    /// Shorthand — `"192.168.0.0/24": "Poste Office IT"`.
    Name(String),
    /// Full form — name plus optional location and PTR switch.
    Full {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        city: Option<String>,
        #[serde(default)]
        country: Option<String>,
        #[serde(default)]
        region: Option<String>,
        /// Resolve the hostname (PTR) for addresses in this range and use
        /// it as the display name, falling back to `name` when the PTR
        /// record is missing or not resolved yet.
        #[serde(default)]
        resolve_hostname: bool,
    },
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: None,
            version_url: None,
            key: None,
            refresh_interval_secs: default_geoip_refresh_interval(),
            db_path: default_geoip_db_path(),
            lookup_max_sources: default_geoip_lookup_max_sources(),
            resolve_hostname: false,
            custom_ranges: BTreeMap::new(),
        }
    }
}

fn default_geoip_refresh_interval() -> u64 {
    21600 // 6 hours
}

fn default_geoip_lookup_max_sources() -> usize {
    5
}

fn default_geoip_db_path() -> String {
    "data/geoip".to_string()
}
