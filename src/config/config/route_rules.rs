use crate::config::internal_cache::InternalCacheConfig;
use crate::network::antibot::AntiBotConfig;
use crate::network::backend_cache::BackendCacheConfig;
use crate::network::ipnet::IpNet;
use crate::network::ratelimit::{BandwidthMax, RateLimitConfig};
use crate::network::security_headers::DiscoveryCsp;
use crate::network::vhost_listen::HttpProtocol;
use crate::proto::oidc_provider::config::OidcProviderConfig;
use crate::smtp::smtp::SmtpConfig;
use crate::token::registry::RegistryConfig;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// Re-exported here so the rest of the codebase keeps importing every
// config type from a single path (`crate::config::config::*`), as it
// already did before these two blocks were split into their own
// modules to keep this file from growing further.
use super::app_config::{AppConfig, SessionRefreshPolicy};
use super::defaults::*;
use super::users_db::AllowRegexCfg;
pub use crate::config::acme::AcmeConfig;
pub use crate::config::compression::CompressionConfig;
pub use crate::config::logging::LoggingConfig;

#[derive(Debug, Clone)]
pub struct CompiledAllow {
    pub default_allow: bool,
    pub allow: Vec<RegexCond>,
}

#[derive(Debug, Clone)]
pub enum RegexCond {
    Method { re: Regex },
    Path { re: Regex },
    Header { name_re: Regex, re: Regex },
    Query { name_re: Regex, re: Regex },
    BodyRaw { re: Regex },
    BodyJson { key: String, re: Regex },
}

/// Maintenance-mode style gate: every visitor whose IP is *not* on
/// `allow_ip` gets served the static file at `path` — whatever it is,
/// HTML page, image, anything `guess_content_type` can identify —
/// instead of this route's normal content, with a `503 Service
/// Unavailable` status (the correct HTTP semantics for "temporarily
/// unavailable," as opposed to `200`, which would tell caches/crawlers
/// this *is* the real content). A visitor whose IP *is* on `allow_ip`
/// is completely unaffected — normal routing, proxying, and auth all
/// continue exactly as configured. Leaving `allow_ip` empty (the
/// default) is genuine "maintenance mode for everyone," rather than
/// needing to spell out a `"0.0.0.0/0"`-style catch-all.
///
/// Checked as early as possible in `network::proxy::global_proxy` —
/// after IP blocklisting and ACME challenge handling (a certificate
/// renewal must never be blocked by this), but before everything else,
/// including OIDC discovery and normal routing — so nothing else this
/// route would otherwise do (auth, CSRF, proxying) gets a chance to
/// run for a visitor this gate turns away.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RedirectProtectConfig {
    /// The only IPs/CIDR ranges allowed normal access to this route —
    /// every visitor whose IP isn't in here gets `path` instead, with
    /// a `503 Service Unavailable` status. Empty (the default) allows
    /// nobody through, meaning every visitor is redirected — the
    /// simplest way to write "maintenance mode for everyone" is just
    /// leaving this empty, rather than having to spell out a
    /// `"0.0.0.0/0"`-style catch-all. Same `IpNet`-based matching
    /// `User::allow`/`is_ip_allowed` already uses elsewhere in this
    /// codebase, not a separate implementation.
    pub allow_ip: Vec<String>,

    /// A remote/local source — same shape as `AppConfig.ip_blocklists`'
    /// own entries (plain text or CSV, gzip or not, auto-detected) —
    /// fetched and merged into the effective allow-list alongside
    /// `allow_ip`. Refetched on `redirect_protect_refresh_interval_secs`
    /// (in `AppConfig`), the same "cache the last good fetch, degrade
    /// rather than fail on a transient outage" behavior
    /// `network::ipblocklist` already has for the abuse-blocklist
    /// feature — reused here rather than reimplemented, since the
    /// operational shape (a third-party feed an admin doesn't control)
    /// is identical.
    #[serde(default)]
    pub allow_url_ips: Option<IpBlocklistSource>,

    /// Same source shape as `allow_url_ips`, but the opposite
    /// direction: an IP matching this list is redirected even if
    /// `allow_ip`/`allow_url_ips` would otherwise have let it through
    /// — checked first, deny always wins. Useful for "allow this whole
    /// office CIDR range except the one machine that's separately
    /// known-compromised," published as its own feed.
    #[serde(default)]
    pub deny_url_ips: Option<IpBlocklistSource>,

    /// Extra, path-scoped gates layered on top of the `allow_ip`/
    /// `allow_url_ips` check above — not a replacement for it. A
    /// visitor already on the allow-list still has to satisfy every
    /// `ProtectedPathRule` whose `regex` matches the request path, on
    /// top of being IP-allowed in the first place. Meant for a
    /// sensitive sub-path (an admin panel, an internal dashboard)
    /// living under an otherwise-normal route: the rest of the route
    /// only needs the IP check, this one path also needs a genuine,
    /// currently-valid ProxyAuth login.
    #[serde(default)]
    pub paths: Vec<ProtectedPathRule>,

    /// A URL to send a visitor to with a real `303 See Other` — not a
    /// proxied response, an actual `Location` header the browser
    /// itself navigates to — when any `paths` rule's
    /// session check fails. Shared across every rule in
    /// `paths`; there's one place a blocked visitor gets
    /// sent, not a different one per rule. Distinct from `target`
    /// below, which is a genuinely different mechanism used for the
    /// `allow_ip`/`allow_url_ips` check instead: that one forwards
    /// the *entire* request through to another backend and returns
    /// its response directly, this one just says "go here instead,"
    /// the same as pointing someone at a login page. Optional — when
    /// unset, a failed `paths` check falls through to
    /// `target`/`path` below instead, exactly as before this field
    /// existed.
    #[serde(default)]
    pub redirect_url: Option<String>,

    /// Absolute path to the static file to serve for a visitor not on
    /// `allow_ip`. Read fresh on every matching request rather than
    /// cached — a maintenance page is exactly the kind of content an
    /// operator expects to be able to edit and see reflected
    /// immediately, without restarting ProxyAuth. Optional; the
    /// fallback if `target` below is either unset or unreachable. If
    /// neither `path` nor `target` resolves to anything usable — both
    /// unset, `target` failing with no `path` configured to fall back
    /// to, or `path` itself unreadable — the visitor gets a bare
    /// `503` with no body, rather than this gate silently letting the
    /// request through to the route's real content.
    #[serde(default)]
    pub path: Option<String>,

    /// Backend URL to proxy a blocked request to instead of serving
    /// `path` — the original method, headers, and body all forwarded,
    /// same as a normal proxied route would. Optional; when set, this
    /// is tried first, and only falls back to `path` (if that's also
    /// set) if reaching `target` itself fails (connection error,
    /// timeout, or an invalid URL). Useful for pointing a blocked
    /// visitor at a real maintenance-page service or status page
    /// hosted somewhere else entirely, rather than a file that has to
    /// live on this exact machine. At least one of `path`/`target`
    /// should normally be set — see `path`'s own doc comment for what
    /// happens if neither is.
    #[serde(default)]
    pub target: Option<String>,

    /// `allow_ip` parsed into `IpNet` once at startup — see
    /// `compile_ip_lists_on_routes`'s own doc comment for why (a fatal
    /// error on a bad entry, and no re-parsing on every request).
    #[serde(skip)]
    pub allow_ip_compiled: Vec<IpNet>,
}

/// One path-scoped session gate under `RedirectProtectConfig.paths`
/// — a request whose path matches `regex` must prove its session is
/// genuinely valid, on top of the `allow_ip`/`allow_url_ips` check
/// above, or it's redirected the same way an IP not on the allow-list
/// would be. Verified by asking the backend itself (see `check_path`
/// below) rather than checking ProxyAuth's own `session_token` — this
/// is genuine authentication, delegated to whatever the backend's own
/// auth scheme actually is, not a hidden bypass value.
impl ProtectedPathRule {
    /// The rule covers `path`: `regex` matches it, and none of `exclude`
    /// does.
    pub fn applies_to(&self, path: &str) -> bool {
        self.regex_compiled
            .as_ref()
            .is_some_and(|re| re.is_match(path))
            && !self.exclude_compiled.iter().any(|re| re.is_match(path))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ProtectedPathRule {
    /// Matched against the request path the same way `RouteRule.regex`
    /// is — searched anywhere in the path by default; add `^`/`$`
    /// yourself for an exact match.
    pub regex: String,

    #[serde(skip)]
    pub regex_compiled: Option<Regex>,

    /// Paths the rule must **not** apply to, even though `regex` matches
    /// them: any one of these regexes matching the request path takes it
    /// out of this rule. The Rust regex engine has no look-ahead, so
    /// `src(/(?!.*\.png$).*)?` cannot be written; instead:
    ///
    /// ```yaml
    /// - regex: '^/ProxyAuth/[^/]+/src(/.*)?$'
    ///   exclude: ['\.png$', '\.svg$', '^/ProxyAuth/[^/]+/src/branch/main/docs/']
    /// ```
    ///
    /// Also accepted as `excludes` or `exclude_regex`.
    #[serde(
        default,
        alias = "excludes",
        alias = "exclude_regex",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exclude: Vec<String>,

    #[serde(skip)]
    pub exclude_compiled: Vec<Regex>,

    /// A path on this route's own backend to probe, e.g. `"/api/user"`
    /// — appended to `target` (the leading `/` is expected as part of
    /// this value). ProxyAuth issues a real request there, forwarding
    /// the original request's `Cookie` header unchanged, and checks
    /// the response the way `type_return` says to. This is
    /// deliberately not tied to `session_token` or any
    /// ProxyAuth-specific mechanism: the backend decides what
    /// "authenticated" means for its own session, the same as it
    /// always does for every normal request that actually reaches it
    /// — including on an `oidc:`-enabled vhost, where ProxyAuth's own
    /// session cookie isn't the authority to begin with. A short
    /// timeout applies (see where this is used in `network/proxy.rs`)
    /// — a slow or unreachable backend fails the check rather than
    /// holding the request open.
    pub check_path: String,

    /// How to decide whether `check_path`'s response means "session
    /// valid" — `"status_code"` (the default) or `"json"`. Most
    /// backends already answer this question in their status code
    /// alone: a session-protected endpoint typically already returns
    /// `401`, or redirects to a login page (`302`/`303`) — neither is
    /// `2xx`, so status-code checking already gets the right answer
    /// with nothing further to configure. Reach for `"json"` only
    /// when a `2xx` alone isn't precise enough — e.g. `check_path`
    /// might land on something that returns success for reasons
    /// unrelated to this specific session being valid, and a known
    /// field's value is what actually proves it.
    #[serde(default)]
    pub type_return: CheckReturnType,

    /// Only used when `type_return` is `"status_code"`. The exact
    /// status this response must have to count as "valid" — `None`
    /// (the default) accepts any `2xx`. Set this when the success
    /// case is a specific code (e.g. exactly `200`, not `204`), or
    /// when being explicit is simply preferred over "any success
    /// code" — either way, anything else, including a redirect to a
    /// login page, fails the check.
    #[serde(default)]
    pub expected_status: Option<u16>,

    /// Only used when `type_return` is `"json"`. A field to look up
    /// in `check_path`'s response body, parsed as JSON — top-level
    /// only, e.g. `"authenticated"` for a body like
    /// `{"authenticated": true}`. Required in `"json"` mode; a rule
    /// set to `"json"` with no `expected_field` never passes, since
    /// there'd be nothing left to actually check.
    #[serde(default)]
    pub expected_field: Option<String>,

    /// Only used when `type_return` is `"json"`, alongside
    /// `expected_field`. The value that field must equal — compared
    /// against the JSON value's natural string form (a JSON string
    /// compares by its own content with no added quotes, a
    /// bool/number by its usual display form, e.g. `"true"`/`"200"`).
    /// Left unset, the field's mere presence with a scalar value is
    /// enough on its own.
    #[serde(default)]
    pub expected_value: Option<String>,

    /// Elements to conditionally strip from this section's own HTML
    /// output — using the exact same check result as this `paths`
    /// entry's own `check_path`/`type_return` above, not a separate
    /// check per element. Setting `hidden_blocks` changes what that
    /// check actually does, though: a `paths` entry with at least one
    /// `hidden_blocks` rule no longer redirects or blocks the path at
    /// all on a failed check — the request goes through normally, and
    /// the check result is applied to the response HTML instead,
    /// hiding or replacing the targeted element(s). A `paths` entry
    /// with no `hidden_blocks` keeps its original job of gating the
    /// whole path. Runs independently of `tag_proxyauth` — this and
    /// `{{ }}` tag substitution happen to share the same
    /// response-scanning pass for efficiency, but a route with
    /// `hidden_blocks` configured gets that pass regardless of
    /// whether `tag_proxyauth` is set at all (see
    /// `RouteRule::has_hidden_blocks`). Each rule targets one element
    /// by pasting its exact opening tag verbatim — see
    /// `HiddenBlockRule::html_tag` — and removes the whole element,
    /// opening tag through its matching closing tag, nesting handled.
    /// Empty by default: no content is ever removed, and the path
    /// keeps gating normally, unless explicitly configured here.
    #[serde(default)]
    pub hidden_blocks: Vec<HiddenBlockRule>,
}

/// One conditional HTML block under `ProtectedPathRule.hidden_blocks`
/// — see that field's own doc comment for how it's applied. Carries
/// no check of its own on purpose: the session check already ran
/// once for the enclosing `paths` entry (its own `check_path`/
/// `type_return`/etc.), and that single result is reused for every
/// `hidden_blocks` rule under it, rather than triggering a separate
/// backend request per element.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct HiddenBlockRule {
    /// The exact opening tag to search for, copied verbatim from the
    /// page's own HTML — e.g. `<div id="toto" class="admin-only">`.
    /// ProxyAuth searches for this literal text, works out the tag
    /// name from it (`div` here, but any tag name works — `<section
    /// id="panel">`, `<span class="warn">`, anything), and finds the
    /// matching closing tag itself, nesting of the same tag name
    /// handled correctly along the way. No need to separately specify
    /// which attribute identifies the element — whatever's pasted
    /// here, attributes and all, is searched for as-is. If this exact
    /// text isn't found in the response, the rule is a silent no-op —
    /// the page simply doesn't have anything for it to act on, not a
    /// configuration error.
    pub html_tag: String,

    /// HTML to put in the element's place when the enclosing `paths`
    /// entry's check fails, instead of removing it outright — e.g. a
    /// "you don't have permission to view this" message. Left unset,
    /// a failed check simply removes the whole element with nothing
    /// left behind.
    #[serde(default)]
    pub fallback_html: Option<String>,
}

/// How `ProtectedPathRule.check_path`'s response is interpreted.
/// `StatusCode` (the default) is the common case and needs nothing
/// further configured; `Json` is the narrower, more precise
/// alternative for the routes where a bare `2xx` genuinely isn't
/// enough to trust. See `ProtectedPathRule::type_return`'s own doc
/// comment for when to reach for which.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CheckReturnType {
    #[default]
    StatusCode,
    Json,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RouteRule {
    /// Virtual hosts this route answers on, matched against the
    /// incoming request's `Host` header (port stripped, compared
    /// case-insensitively) — e.g. `["app.example.com"]`.
    ///
    /// Left empty (the default), the route is a catch-all: it matches
    /// on *any* host, exactly like before `vhost` existed. This keeps
    /// every pre-existing `routes.yml` working unchanged.
    ///
    /// Several routes can share the same `prefix` as long as they list
    /// different `vhost`s — the request's `Host` header picks which
    /// one applies before the usual longest-prefix matching happens.
    /// This is what lets one ProxyAuth instance front several
    /// frontend domains, each proxying its own set of prefixes to its
    /// own backend(s).
    #[serde(default = "default_vhost")]
    pub vhost: Vec<String>,

    /// Optional TLS certificate/key ProxyAuth should present when a
    /// client connects for one of the hostnames listed in `vhost`
    /// (Server Name Indication) — lets each vhost serve its own
    /// certificate instead of the single global one configured for
    /// the server. Two keys are recognized:
    ///   - `cert`: path to the PEM certificate (chain)
    ///   - `key`:  path to the PEM private key
    ///
    /// Left empty (the default), connections for these hostnames fall
    /// back to the server's global TLS certificate — exactly as if
    /// `vhost_cert` had never been set. Ignored entirely when `vhost`
    /// is empty, and when the server isn't running with `tls: true`.
    /// Like the global certificate, files listed here are watched and
    /// hot-reloaded without restarting the server.
    #[serde(default = "default_vhost_cert")]
    pub vhost_cert: HashMap<String, String>,

    /// Extra response headers to add for this route — CSP
    /// (`Content-Security-Policy`), HSTS, `X-Frame-Options`,
    /// `Referrer-Policy`, `Permissions-Policy`, or any other header
    /// you want set. Each entry is `"Header-Name": "value"`; the
    /// value is used verbatim (a CSP policy's semicolon-separated
    /// directives all go in the one string, exactly as the header
    /// itself is written on the wire — ProxyAuth doesn't parse or
    /// validate CSP syntax, just sets what you give it). Applied to
    /// every response this route produces — proxied, static, and
    /// error/redirect responses alike. If this route belongs to a
    /// `vhosts:` group that also sets `headers`, the two are merged;
    /// this route's own value wins on a key both define.
    #[serde(default = "default_headers")]
    pub headers: HashMap<String, String>,

    /// Enables automatic Let's Encrypt certificate renewal for this
    /// vhost — see the `acme` module and `AppConfig.acme` for the
    /// full mechanism. Requires `vhost` to be set (the certificate is
    /// issued for those hostnames) and `vhost_cert` to already point
    /// at `/etc/proxyauth/cert/{vhost}/fullchain.pem` and
    /// `.../privkey.pem` — ACME writes to those exact paths, and the
    /// *existing* `vhost_cert` file-watcher (the same one that
    /// already hot-reloads a manually-replaced certificate) is what
    /// actually picks up the renewed certificate; nothing new is
    /// introduced for that part. If more than one route shares a
    /// `vhost`, setting this on any one of them is enough — it's
    /// treated as a per-vhost switch, not a per-route one.
    ///
    /// `certbot_rew` is also still accepted as an alias for this key,
    /// matching this feature's original (misspelled) name.
    #[serde(default, alias = "certbot_rew")]
    pub certbot_renew: bool,

    /// IP/CIDR allow-list for this route (e.g. `["192.168.1.0/24",
    /// "10.0.0.5"]`) — when non-empty, only clients whose resolved IP
    /// (same trusted-proxy-aware resolution the rate limiter and
    /// `X-Forwarded-For` handling already use) falls inside one of these
    /// networks may reach this route; everyone else gets a 403, before
    /// any auth/CSRF/backend work happens. Empty (the default) means no
    /// restriction — identical to every route's behavior before this
    /// field existed.
    #[serde(default)]
    pub allow_ips: Vec<String>,

    /// IP/CIDR deny-list, checked before `allow_ips` — a client matching
    /// an entry here is always rejected, even if `allow_ips` would
    /// otherwise let them through. Useful for "everyone in this range
    /// except this one host". Empty (the default) denies nobody.
    #[serde(default)]
    pub deny_ips: Vec<String>,

    #[serde(skip)]
    pub allow_ips_compiled: Vec<IpNet>,

    #[serde(skip)]
    pub deny_ips_compiled: Vec<IpNet>,

    /// Serves file(s) straight from disk instead of proxying to
    /// `target` — ProxyAuth's equivalent of nginx's `root`/`alias`.
    /// Point it at a **directory** to serve everything under it (the
    /// remainder of the request path, after this route's `prefix`, is
    /// resolved inside it — `..`/symlink escapes are rejected, and a
    /// directory-shaped request falls back to `static_index`); or at a
    /// single **file** to have this route always serve that one file
    /// regardless of the request path (handy for a fixed endpoint like
    /// `/robots.txt` or `/favicon.ico`). Which one it is is detected
    /// from what's actually on disk — no separate mode to configure.
    /// When set, `target`/`proxy`/`backends`/`cert` are simply ignored
    /// for this route; only `required_login`/`username`/`groups`/`roles`,
    /// `allow_ips`/`deny_ips` and `vhost` still apply, and only
    /// `GET`/`HEAD` are served. The YAML key is `static` (the Rust field
    /// is named `static_path` since `static` is a reserved word).
    #[serde(default, rename = "static")]
    pub static_path: Option<String>,

    /// File served when `static` points at a directory and a request
    /// resolves to a directory-shaped path within it (e.g. the route's
    /// own prefix, or any path ending in `/`). Ignored when `static`
    /// points at a single file, or isn't set at all.
    #[serde(default = "default_static_index")]
    pub static_index: String,

    /// Full regex the request path must match for this route to apply,
    /// instead of the plain-prefix matching every other route uses —
    /// ProxyAuth's equivalent of nginx's `location ~ pattern { ... }`.
    /// Searched anywhere in the path by default (add `^`/`$` yourself
    /// for an exact match, same convention as nginx/PCRE). Regex routes
    /// are always tried before every plain-prefix route; among several,
    /// the first one in `routes.yml` that matches wins.
    ///
    /// Use named capture groups (`(?<name>...)`) and reference them as
    /// `{name}` in `target` (proxy routes) or `static_rewrite` (static
    /// routes) to rewrite the upstream/file path from what was
    /// captured — nginx's `$name` equivalent. A proxy route's `target`
    /// with no `{...}` placeholder just gets the full original request
    /// path appended, unchanged (nginx's behavior for a `proxy_pass`
    /// with no URI part).
    #[serde(default)]
    pub regex: Option<String>,

    #[serde(skip)]
    pub regex_compiled: Option<Regex>,

    /// For a regex route whose `static` points at a directory: since
    /// there's no `prefix` to strip off to get a file path, this
    /// template (filled in from the regex's named captures, e.g.
    /// `"{major}.{minor}.x/{file}"`) supplies the path *under* `static`
    /// instead — same traversal protection as plain directory mode
    /// still applies to the result. Ignored for non-regex routes, and
    /// when `static` points at a single file.
    #[serde(default)]
    pub static_rewrite: Option<String>,

    pub prefix: String,

    /// Backend URL for proxied routes. Not required when `static` is
    /// set (a purely static route can omit it, or leave it empty).
    #[serde(default)]
    pub target: String,

    /// Usernames allowed to access this route (when `required_login`
    /// is `true`) — one of three ways in, alongside `groups`/`roles`
    /// below; see the doc comment on `roles` for how the three combine,
    /// including what an empty list means here.
    #[serde(default = "default_username")]
    pub username: Vec<String>,

    /// Groups allowed to access this route — checked against each
    /// user's `User.groups` via `AppConfig::groups_for_username`; see
    /// `roles` below for how `username`/`groups`/`roles` combine.
    /// Meant to avoid maintaining a per-route username list by hand —
    /// add/remove a user from a group in one place instead of editing
    /// every route they should reach.
    #[serde(default)]
    pub groups: Vec<String>,

    /// Roles allowed to access this route, checked against `User.roles`
    /// via `AppConfig::roles_for_username` — the same lookup that
    /// already feeds the `X-User-Roles` header, now also usable to
    /// gate access rather than being purely informational.
    ///
    /// `username`, `groups`, and `roles` combine as an OR: a request
    /// gets through if it matches *any* of the three — an explicitly
    /// listed username, membership in an allowed group, or possession
    /// of an allowed role.
    ///
    /// If all three are left empty, that's read as a deliberate
    /// choice — "any authenticated account may use this route" — not
    /// a misconfiguration to fail closed on; `required_login` (a
    /// valid session in the first place) still applies regardless.
    /// The moment even one of the three is non-empty, this route goes
    /// back to being allow-listed: only requests matching
    /// username/groups/roles get through.
    #[serde(default)]
    pub roles: Vec<String>,

    #[serde(default = "default_required_login")]
    pub required_login: bool,

    #[serde(default = "default_proxy")]
    pub proxy: bool,

    #[serde(default = "default_proxy_config")]
    pub proxy_config: String,

    #[serde(default = "default_cert")]
    pub cert: HashMap<String, String>,

    #[serde(default = "default_backends")]
    pub backends: Vec<BackendInput>,

    /// Whether this route requires a valid CSRF token — `None` (the
    /// default: not specified) means "inherit from the vhost group
    /// this route belongs to (if any), otherwise the global default
    /// (`true`)". An explicit `true`/`false` here always wins over the
    /// group's own `need_csrf`. Use `RouteRule::requires_csrf` to
    /// resolve the final value rather than reading this field
    /// directly — it still needs `AppConfig.csrf_token` and
    /// `session_cookie` to actually be enforced either way.
    #[serde(default)]
    pub need_csrf: Option<bool>,

    /// Whether CSRF protection is enabled *at all* for this vhost — both
    /// the server-side check on `/auth` submissions and every automatic
    /// token injection (the older `inject_csrf_token` mechanism on
    /// proxied responses, and the `tag_proxyauth` mechanism's own
    /// `{{ csrf_token }}` substitution alike) — independent of the
    /// global `AppConfig.csrf_token` default, and unlike `need_csrf`
    /// (which only decides whether *this specific route* participates
    /// once CSRF is already enabled somewhere).
    ///
    /// Named `tag_csrf_token` rather than reusing `csrf_token` (which
    /// the global `AppConfig` field is already called) specifically to
    /// avoid the two being confused for each other — this one is the
    /// full on/off switch for CSRF on this route, not just a
    /// tag-substitution detail despite the name's `tag_` prefix
    /// (kept for consistency with `tag_proxyauth`, since setting this
    /// to `false` is most often done alongside `tag_proxyauth: false`
    /// on the same static/proxied route).
    ///
    /// `None` (the default) inherits from the `vhosts:` group, then
    /// the global `csrf_token`. An explicit `true`/`false` here always
    /// wins, in either direction — this can turn CSRF ON for one vhost
    /// even while the global default is off, or OFF for one vhost
    /// while every other vhost keeps it on. Use
    /// `RouteRule::csrf_enabled` to resolve the final value.
    #[serde(default, alias = "csrf_token")]
    pub tag_csrf_token: Option<bool>,

    /// Per-vhost override of `AppConfig.session_cookie` (whether
    /// ProxyAuth issues/checks a `session_token` cookie at all, vs.
    /// bearer-token-only auth). `None` inherits from the `vhosts:`
    /// group, then the global default. Same override rules as
    /// `need_csrf`.
    #[serde(default)]
    pub session_cookie: Option<bool>,

    /// Per-vhost override of `AppConfig.max_age_session_cookie` (the
    /// session cookie's `Max-Age`, in seconds). `None` inherits from
    /// the `vhosts:` group, then the global default.
    ///
    /// `session_cookie_age` is accepted as an alias: it is the name
    /// people naturally reach for, and without the alias serde silently
    /// ignored it, leaving the global default in force with no warning.
    #[serde(default, alias = "session_cookie_age")]
    pub max_age_session_cookie: Option<i64>,

    /// Where a browser without a valid session is sent when it opens a
    /// `required_login` route: a `302 Found` to this page instead of a
    /// bare `401`. Typically the vhost's login page (`"/login"`), or an
    /// absolute `https://` URL.
    ///
    /// Different job from `login_redirect_url`, which is where a visitor
    /// lands *after* a successful login. `None` inherits from the
    /// `vhosts:` group, then falls back to `logout_redirect_url` — the
    /// page ProxyAuth already treats as the login page. With neither
    /// set, the historical `401` is kept.
    ///
    /// Only `GET`/`HEAD` requests are redirected, and API calls
    /// (`Authorization` header, `fetch()`/XHR, `Accept: application/json`)
    /// keep getting a `401` they can act on instead of an HTML page.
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

    /// Per-vhost override of `AppConfig.login_redirect_url` — where an
    /// already-authenticated visitor (a still-valid `session_token`
    /// cookie) gets sent instead of the login form, and where a fresh
    /// login redirects to on success. `None` inherits from the
    /// `vhosts:` group, then the global default (`"/"` if that's also
    /// unset).
    #[serde(default)]
    pub login_redirect_url: Option<String>,

    /// Per-vhost override of `AppConfig.logout_redirect_url` — where
    /// `/logout` sends the visitor afterward. `None` inherits from the
    /// `vhosts:` group, then the global default.
    #[serde(default)]
    pub logout_redirect_url: Option<String>,

    /// Per-vhost override of `AppConfig.login_via_otp` (whether a TOTP
    /// code is required at login, in addition to username/password).
    /// `None` inherits from the `vhosts:` group, then the global
    /// default.
    #[serde(default)]
    pub login_via_otp: Option<bool>,

    /// Per-vhost override of `AppConfig.page_change_password` — the
    /// external page a password-reset link points visitors at. `None`
    /// inherits from the `vhosts:` group, then the global default (and
    /// if that's also unset, `proxyauth reset-password`/the
    /// `/reset-password` flow is unavailable for this vhost, same as
    /// today when it's unset globally).
    #[serde(default)]
    pub page_change_password: Option<String>,

    /// Per-vhost override of `AppConfig.cors_origins` — the list of
    /// origins allowed to make cross-origin requests to this vhost.
    /// `None` inherits from the `vhosts:` group, then the global
    /// default. Whole-list replacement, not merged with the global
    /// list — set every origin this vhost should allow here if you
    /// override it at all.
    #[serde(default)]
    pub cors_origins: Option<Vec<String>>,

    /// Per-vhost override of `AppConfig.smtp` — lets different
    /// domains send password-reset emails through different SMTP
    /// servers. `None` inherits from the `vhosts:` group, then the
    /// global default. Whole-object replacement (a vhost's own `smtp`
    /// block must be complete on its own — host, port, credentials,
    /// `from`, timeout — not merged field-by-field with the global
    /// block). Only read by `proxyauth reset-password --vhost
    /// <hostname>` today — see that command's own docs for why the
    /// CLI needs the vhost named explicitly rather than resolving it
    /// automatically the way a live HTTP request can.
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,

    /// Turns this vhost into a genuine OIDC provider for the backend
    /// sitting behind it — the backend (Grafana, Nextcloud, or
    /// anything else that natively speaks OIDC as a relying party)
    /// receives a real, independently-verifiable `id_token` via the
    /// standard authorization code flow, instead of relying on
    /// ProxyAuth's own header injection (`X-User`, `X-User-Roles`,
    /// ...) or session cookie.
    ///
    /// **When this is set, ProxyAuth's own `required_login`/session
    /// enforcement is bypassed for this vhost's proxied routes** — the
    /// backend is responsible for its own auth decision via OIDC now,
    /// the same way it would be if it sat behind any other OIDC
    /// provider. What ProxyAuth *does* still do on this vhost: serve
    /// `/.well-known/openid-configuration`, `/jwks.json`,
    /// `/authorize`, `/token`, and `/userinfo` — intercepted ahead of
    /// normal routing (see `global_proxy`) — using this vhost's own
    /// `oidc.client_id`/`redirect_uris` to decide which requests are
    /// legitimate. The rest of the vhost's traffic proxies straight
    /// through, unauthenticated by ProxyAuth itself, exactly as if
    /// `required_login` were never set.
    ///
    /// A user still authenticates against ProxyAuth's own account
    /// store (file or database, same credential/TOTP verification as
    /// everywhere else) — that happens *at* `/authorize`, packaged as
    /// the OIDC login step, not via a separate mechanism. This field
    /// changes how the *backend* receives proof of that login, not
    /// how ProxyAuth itself verifies who's logging in.
    ///
    /// No global fallback, no per-route override — this is a
    /// vhost-wide identity decision, set once on the `vhosts:` group.
    #[serde(default)]
    pub oidc: Option<OidcProviderConfig>,

    /// Enables `{{ username }}`/`{{ csrf_token }}` tag substitution in
    /// this route's static files (and the shared error/logout page —
    /// see `network::error::render_error_page`). `None`/unset means
    /// `false` — deliberately conservative, not inherited-then-on:
    /// scanning every response for tags has a real cost (reading the
    /// whole body as text, running the substitution pass) that a
    /// route with no ProxyAuth tags in its content shouldn't pay for
    /// nothing. Turn it on explicitly per route or per `vhosts:`
    /// group for exactly the content that actually uses these tags.
    #[serde(default)]
    pub tag_proxyauth: Option<bool>,

    /// Adds `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`,
    /// `X-Real-IP`, and `X-Forwarded-For` to every request this route
    /// forwards to its backend — the standard reverse-proxy headers a
    /// backend needs to know the original client's real host/scheme/IP,
    /// the same information `proxy_set_header` directives provide in
    /// an nginx config. `Host` is rewritten to the original vhost's
    /// hostname (matching `proxy_set_header Host $host;`), not left as
    /// whatever the backend's own address happens to be — real
    /// end-to-end testing (a raw TCP listener on the receiving end, no
    /// HTTP library involved to introduce ambiguity about what's
    /// really on the wire) confirmed the underlying HTTP client
    /// genuinely respects an explicitly-set `Host` header rather than
    /// silently overriding it with the connection target.
    ///
    /// `X-Real-IP`/`X-Forwarded-For` are always built from ProxyAuth's
    /// own already-resolved, trusted client IP (`network::proxy::client_ip`,
    /// which itself respects `trust_proxy_forward_for`) — never a
    /// blind copy of whatever a client sent, which would let any
    /// visitor simply claim to be a different IP. More generally: a
    /// client-supplied version of any of these five headers is always
    /// excluded from the ordinary header copy-through, regardless of
    /// this setting — see `network::proxy`'s own comment on exactly
    /// why (`http::request::Builder::header` appends rather than
    /// replaces, so leaving a client's own copy in place would have
    /// sent the backend two values for the same header instead of
    /// substituting ProxyAuth's trusted one).
    ///
    /// `None`/unset means `false` — off by default, the same
    /// conservative reasoning as `tag_proxyauth`: a backend that
    /// doesn't care about these headers shouldn't have them added
    /// unconditionally, and a backend that already receives correct
    /// values some other way (e.g. from a TLS-terminating load
    /// balancer in front of ProxyAuth itself) shouldn't have this
    /// silently override that.
    #[serde(default)]
    pub forward_proxy_headers: Option<bool>,

    /// Usernames allowed to *log in* via this vhost's `/auth` — a
    /// different, earlier gate than `RouteRule::username`/`groups`/
    /// `roles` above, which only govern access to *this specific
    /// route's content* for someone already logged in. This one
    /// decides whether a login attempt on this vhost succeeds in the
    /// first place, before any session or route access even enters
    /// the picture.
    ///
    /// `allow_users`, `allow_groups`, and `allow_roles` combine as an
    /// OR, same as the route-level fields — but **the default is the
    /// opposite**: when all three are empty, login is **denied** for
    /// this vhost, not allowed. A vhost grants no login access at all
    /// until at least one of the three names someone in. This is
    /// deliberate — an operator who forgets to set any of these on a
    /// new vhost gets a vhost nobody can log into (safe, if
    /// inconvenient) rather than one anyone with valid credentials
    /// anywhere in the system can suddenly reach (unsafe by omission).
    /// See `RouteRule::login_authorized` to resolve the final
    /// decision rather than reading these fields directly.
    #[serde(default)]
    pub allow_users: Vec<String>,

    /// See `allow_users` just above for how this combines with
    /// `allow_users`/`allow_roles` and why the empty-means-denied
    /// default is intentional here specifically, unlike the
    /// route-level `groups` field.
    #[serde(default)]
    pub allow_groups: Vec<String>,

    /// See `allow_users` above for how this combines with
    /// `allow_users`/`allow_groups` and why the empty-means-denied
    /// default is intentional here specifically, unlike the
    /// route-level `roles` field.
    #[serde(default)]
    pub allow_roles: Vec<String>,

    /// Usernames explicitly denied login on this vhost, regardless of
    /// `allow_users`/`allow_groups`/`allow_roles` — an exclusion
    /// always wins over an allow rule, even if the same username is
    /// also separately allow-listed or belongs to an allowed group or
    /// role. For carving out an exception without having to restructure
    /// the allow lists themselves — e.g. every member of an allowed
    /// group *except* one specific account.
    #[serde(default)]
    pub exclude_users: Vec<String>,

    /// ⚠️ **Security trade-off, opt-in and off by default.** When
    /// `true`, a user who already has a TOTP secret enrolled can
    /// re-enroll — getting a brand-new secret and QR/URI, silently
    /// replacing the old one — via `/adm/auth/totp/get` using nothing
    /// but their username and password, the same way first-time
    /// enrollment already works. Normally that endpoint refuses with
    /// `409 Conflict` once a secret already exists specifically to
    /// prevent this: without this flag, only an admin can clear an
    /// existing secret (`proxyauth reset-otp` /
    /// `/adm/auth/totp/reset`, gated by `token_admin`) before
    /// re-enrollment is possible again.
    ///
    /// Turning this on means **anyone who obtains a user's password
    /// can also take over their TOTP factor** — no admin, no
    /// possession of the old authenticator app, no separate approval
    /// step. For an account this is true for, TOTP no longer protects
    /// against a stolen/guessed password the way two-factor
    /// authentication is meant to; it only continues to protect
    /// against an attacker who has the password but doesn't yet want
    /// to be noticed replacing the victim's TOTP device. Understand
    /// that trade-off for the specific accounts/vhost this applies to
    /// before enabling it — this is not a general-purpose
    /// self-service convenience toggle, it's a deliberate, narrow
    /// exception to how ProxyAuth's TOTP re-enrollment is designed to
    /// require admin involvement.
    ///
    /// No global fallback — like `tag_proxyauth`, unset means `false`
    /// with nothing to inherit from beyond this route's own
    /// `vhosts:` group. See `RouteRule::totp_reenroll_allowed`.
    #[serde(default)]
    pub allow_totp_reenroll: Option<bool>,

    /// Self-service account creation via `POST /auth/registry` on this
    /// vhost — see `token::registry::RegistryConfig` for every field
    /// (`enabled`, `default_groups`, `default_roles`, `redirect_url`).
    /// `None`/unset means registration is unavailable here (the
    /// endpoint answers `404`), same as `enabled: false`.
    ///
    /// The groups/roles a new account receives come **only** from this
    /// block — never from the request body — so a visitor can't grant
    /// themselves anything beyond what the operator configured. Usually
    /// set on the `vhosts:` group (propagated to every route under it,
    /// like `allow_groups`); a route's own block wins over the group's.
    #[serde(default)]
    pub registry: Option<RegistryConfig>,

    /// Access logging for this route. `None` means "inherit from the
    /// `vhosts:` group this route belongs to (if any), otherwise the
    /// global `logging.enabled`" — same override rules as `need_csrf`.
    /// `false` silences the per-request access-log line for this route
    /// only; `warn!`/`error!` diagnostics are unaffected, which is
    /// usually what "disable logging on this noisy endpoint" actually
    /// means — drop one line per request, without going blind to real
    /// failures.
    ///
    /// `None` vs `Some(_)` is load-bearing, so this field is read
    /// directly rather than through an accessor: the resolution order
    /// is route `log` → `logging.routes[prefix]` → `logging.enabled`,
    /// and only an unset route can fall through to the next level. See
    /// `network::accesslog::route_logging_enabled`.
    #[serde(default)]
    pub log: Option<bool>,

    /// Per-route log file override.  When set, access-log lines for
    /// this route are written to `/var/log/proxyauth/<log_file>` in
    /// addition to the global access log.  `None` means "inherit from
    /// the vhost group or the global `logging.log_file`".  Path-
    /// traversal and absolute paths are rejected at startup.
    #[serde(default)]
    pub log_file: Option<String>,

    /// Response compression for this route. `None` inherits from the
    /// group, then from the global `compression` block in
    /// `config.json`. Every field inside is itself optional, so a route
    /// can override just `enabled: false` (or just `algorithm`) and
    /// inherit the rest — see `CompressionConfig::merged_over`.
    #[serde(default)]
    pub compression: Option<CompressionConfig>,

    /// Whether responses from this route may be cached at all
    /// (`Cache-Control: public, max-age=<N>` is only ever added when
    /// this resolves to `true` — see `cache_enabled`). `None`/unset
    /// means `true` — deliberately the opposite default from
    /// `tag_proxyauth`: caching being *on* unless a route explicitly
    /// opts out matches what most proxied content actually wants,
    /// where scanning for ProxyAuth's own tags does not.
    ///
    /// No global fallback (`AppConfig` has no equivalent toggle, only
    /// `cache_duration_secs`) — this is a per-vhost-group/per-route
    /// decision, same shape as `tag_proxyauth`. Previously a plain
    /// `bool` rather than `Option<bool>`, which meant a `cache: false`
    /// set on a `vhosts:` group had no field to propagate *from* on
    /// `VhostGroup` at all (it didn't exist there) and silently had no
    /// effect on any route in that group — every route just kept
    /// deserializing its own default. `Option<bool>` here, matched by
    /// `VhostGroup::cache` and the same `is_none()`-gated propagation
    /// every other per-vhost setting already uses, fixes that.
    #[serde(default)]
    pub cache: Option<bool>,

    /// Relays the backend's response as a stream instead of loading it
    /// entirely into memory first. Needed for large transfers — git
    /// packfiles, downloads, SSE — where buffering pins as much RAM as
    /// the response weighs, per concurrent request, and delays the
    /// first byte until the last one has arrived.
    ///
    /// Incompatible by construction with `tag_proxyauth`,
    /// `hidden_blocks` and CSRF injection: all three rewrite the whole
    /// body and therefore need to see it in full. When one of them is
    /// active on this route it wins and the response is buffered as
    /// before; `validate_streaming_on_routes` logs that at startup
    /// rather than silently disabling a rewrite the operator
    /// explicitly configured.
    ///
    /// `None`/unset means inherit from the vhost group, then `false` —
    /// so no existing route changes behaviour.
    #[serde(default)]
    pub streaming: Option<bool>,

    /// `discovery-csp` for this vhost: `auto` or `off`, takes priority
    /// over config.json. Inherited from the `vhosts:` group.
    #[serde(default, rename = "discovery-csp", alias = "discovery_csp")]
    pub discovery_csp: Option<DiscoveryCsp>,

    /// `internal_cache` settings specific to this route (inherited from
    /// the `vhosts:` group, then config.json, field by field).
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

    /// Relays WebSocket connections (`Upgrade: websocket`) to `target`,
    /// which can then be `ws://` or `wss://`. See `network::websocket`.
    /// Inherited from the `vhosts:` group; default: off.
    #[serde(default)]
    pub forward_websocket: Option<bool>,

    /// Rate limiting of this route (or, set on a `vhosts:` group, of the
    /// whole vhost — a single shared counter). See `network::ratelimit`
    /// for the format. `None`: no limit.
    #[serde(default)]
    pub ratelimit: Option<RateLimitConfig>,

    /// Listen port of this vhost. `None`: the `port` from config.json.
    /// See `network::vhost_listen`.
    #[serde(default)]
    pub port: Option<u16>,

    /// HTTP protocol served for this vhost: `h1`, `h2` or `auto`
    /// (default). See `network::vhost_listen`.
    #[serde(default)]
    pub protocol: Option<HttpProtocol>,

    /// Narrows this route to a subset of the hosts its `vhosts:` group
    /// declares.
    ///
    /// Lets one group hold several routes at the same prefix, each
    /// serving a different host — typically a `/` for the apex and a
    /// `/` for the subdomains — without duplicating the certificate,
    /// the session policy and everything else the group sets.
    ///
    /// Deliberately distinct from `vhost`. `vhost` on a route
    /// *declares* the hosts it serves: that is the historical form, the
    /// one top-level routes outside any group use, and nothing checks
    /// it against anything. `if_vhost` *filters* among what the group
    /// already declared, and every entry is validated against that list
    /// at startup — an uncovered value would name a host the group's
    /// `vhost_cert` does not, which only ever surfaces in production.
    ///
    /// Meaningless outside a group, since there is nothing to narrow.
    /// That case is refused at startup rather than silently ignored.
    #[serde(default)]
    pub if_vhost: Vec<String>,

    /// Maintenance-mode gate for this route — see
    /// `RedirectProtectConfig`'s own doc comment for the full
    /// semantics. `None`/unset (the default) means no gate at all,
    /// every visitor gets this route's normal content.
    #[serde(default)]
    pub redirect_protect: Option<RedirectProtectConfig>,

    /// Per-route cache duration override.  When `Some(N)`, the
    /// response will carry `Cache-Control: public, max-age=<N>` (if
    /// `cache` is `true`).  `None` means "inherit from the vhost
    /// group or the global `cache_duration_secs`".
    #[serde(default)]
    pub cache_duration_secs: Option<u64>,

    #[serde(default = "default_secure_path")]
    pub secure_path: bool,

    #[serde(default = "default_preserve_prefix")]
    pub preserve_prefix: bool,

    #[serde(default)]
    pub allow_methods: Option<Vec<String>>,

    #[serde(default)]
    pub filters: Option<AllowRegexCfg>,

    #[serde(skip)]
    pub filters_compiled: Option<CompiledAllow>,
}

impl RouteRule {
    /// Resolves the final CSRF requirement for this route: its own
    /// explicit `need_csrf` if set (whether inherited from a `vhosts:`
    /// group by `expand_vhost_groups` or set directly on the route —
    /// both look the same by the time this runs), otherwise `true`,
    /// matching this field's behavior before per-route/per-group
    /// override existed. Callers should use this instead of reading
    /// `need_csrf` directly. Combine with `csrf_enabled` — this only
    /// decides whether *this specific route* participates once CSRF is
    /// enabled for the vhost at all.
    pub fn requires_csrf(&self) -> bool {
        self.need_csrf.unwrap_or(true)
    }

    /// Resolves whether CSRF is enabled *at all* for this vhost: its
    /// own `csrf_token` if set, otherwise `global.csrf_token`. Unlike
    /// `requires_csrf`, this is genuinely independent per vhost — an
    /// explicit `true`/`false` here overrides the global default in
    /// either direction, not just opts out of an already-enabled
    /// default.
    pub fn csrf_enabled(&self, global: &AppConfig) -> bool {
        self.tag_csrf_token.unwrap_or(global.csrf_token)
    }

    /// Resolves `AppConfig.session_cookie` for this vhost: its own
    /// `session_cookie` if set, otherwise the global default.
    pub fn session_cookie_enabled(&self, global: &AppConfig) -> bool {
        self.session_cookie.unwrap_or(global.session_cookie)
    }

    /// Resolves `AppConfig.max_age_session_cookie` for this vhost: its
    /// own value if set, otherwise the global default.
    /// Resolved session-refresh policy for this vhost — see
    /// `AppConfig::session_refresh_interval_secs`.
    pub fn resolved_session_refresh(&self, global: &AppConfig) -> SessionRefreshPolicy {
        SessionRefreshPolicy {
            interval_secs: self
                .session_refresh_interval_secs
                .unwrap_or(global.session_refresh_interval_secs),
            grace_secs: self
                .session_refresh_grace_secs
                .unwrap_or(global.session_refresh_grace_secs),
            max_lifetime_secs: self
                .session_max_lifetime_secs
                .unwrap_or(global.session_max_lifetime_secs),
        }
    }

    /// Lifetime of the refresh token `/auth` issues on this vhost in JSON
    /// mode; `0` means no refresh token. See
    /// `AppConfig::refresh_token_expiry_seconds`.
    pub fn resolved_refresh_token_expiry(&self, global: &AppConfig) -> u64 {
        self.refresh_token_expiry_seconds
            .unwrap_or(global.refresh_token_expiry_seconds)
    }

    pub fn resolved_max_age_session_cookie(&self, global: &AppConfig) -> i64 {
        self.max_age_session_cookie
            .unwrap_or(global.max_age_session_cookie)
    }

    /// Resolves `AppConfig.login_redirect_url` for this vhost: its own
    /// value if set, otherwise the global default (which may itself be
    /// unset — callers already handle that with their own
    /// `.unwrap_or("/")`-style fallback).
    pub fn resolved_login_redirect_url<'a>(&'a self, global: &'a AppConfig) -> Option<&'a str> {
        self.login_redirect_url
            .as_deref()
            .or(global.login_redirect_url.as_deref())
    }

    /// The page an unauthenticated browser is sent to on this route, if
    /// any — see `RouteRule::redirect_login_url`. Blank values count as
    /// unset.
    pub fn resolved_redirect_login_url(&self) -> Option<&str> {
        self.redirect_login_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
    }

    /// Resolves `AppConfig.logout_redirect_url` for this vhost: its
    /// own value if set, otherwise the global default.
    pub fn resolved_logout_redirect_url<'a>(&'a self, global: &'a AppConfig) -> Option<&'a str> {
        self.logout_redirect_url
            .as_deref()
            .or(global.logout_redirect_url.as_deref())
    }

    /// Resolves `AppConfig.login_via_otp` for this vhost: its own
    /// value if set, otherwise the global default.
    pub fn resolved_login_via_otp(&self, global: &AppConfig) -> bool {
        self.login_via_otp.unwrap_or(global.login_via_otp)
    }

    /// Resolves `AppConfig.page_change_password` for this vhost: its
    /// own value if set, otherwise the global default.
    pub fn resolved_page_change_password<'a>(&'a self, global: &'a AppConfig) -> Option<&'a str> {
        self.page_change_password
            .as_deref()
            .or(global.page_change_password.as_deref())
    }

    /// Resolves `AppConfig.cors_origins` for this vhost: its own list
    /// if set, otherwise the global default. Whole-list — see the
    /// field's own doc comment for why this doesn't merge the two.
    pub fn resolved_cors_origins<'a>(&'a self, global: &'a AppConfig) -> Option<&'a Vec<String>> {
        self.cors_origins.as_ref().or(global.cors_origins.as_ref())
    }

    /// Resolves `AppConfig.smtp` for this vhost: its own block if set,
    /// otherwise the global default. Whole-object — see the field's
    /// own doc comment for why this doesn't merge the two.
    pub fn resolved_smtp<'a>(&'a self, global: &'a AppConfig) -> Option<&'a SmtpConfig> {
        self.smtp.as_ref().or(global.smtp.as_ref())
    }

    /// Resolves whether `{{ username }}`/`{{ csrf_token }}` tag
    /// substitution is enabled for this route. No global fallback —
    /// unlike every other resolver here, this has no
    /// `AppConfig`-level default to inherit from at all; unset means
    /// `false`, full stop. See the field's own doc comment for why
    /// that's the deliberately conservative choice.
    pub fn tag_proxyauth_enabled(&self) -> bool {
        self.tag_proxyauth.unwrap_or(false)
    }

    /// Whether this route has at least one `redirect_protect.paths`
    /// entry with a non-empty `hidden_blocks` list — independent of
    /// `tag_proxyauth_enabled`, on purpose. The two features happen
    /// to share the same "scan this HTML response" pass for
    /// efficiency, but they're unrelated otherwise: a route can want
    /// `hidden_blocks` without wanting `{{ }}` tag substitution at
    /// all, so this is checked on its own rather than folded into
    /// `tag_proxyauth`'s own flag.
    pub fn has_hidden_blocks(&self) -> bool {
        self.redirect_protect
            .as_ref()
            .is_some_and(|rp| rp.paths.iter().any(|pp| !pp.hidden_blocks.is_empty()))
    }

    /// Resolves `RouteRule.cache` — no global fallback (same shape as
    /// `tag_proxyauth_enabled`), but the opposite default: unset means
    /// `true`, matching what this field always defaulted to back when
    /// it was a plain, always-`true`-unless-set `bool`.
    pub fn cache_enabled(&self) -> bool {
        self.cache.unwrap_or(true)
    }

    /// Resolves `RouteRule.streaming` — route value, else the vhost
    /// group's (already propagated above), else `false`. Defaulting to
    /// `false` keeps every pre-existing route on the buffering path it
    /// has always used.
    pub fn forward_websocket_enabled(&self) -> bool {
        self.forward_websocket.unwrap_or(false)
    }

    pub fn streaming_enabled(&self) -> bool {
        self.streaming.unwrap_or(false)
    }

    /// A stable-enough identifier for this route, used only as a
    /// `redirect_protect_url_ips` DashMap key — not persisted, not
    /// exposed anywhere a person would see it. `vhost` (joined) plus
    /// `prefix` distinguishes routes the same way actual request
    /// routing already does; two routes sharing both would already be
    /// ambiguous to route to in the first place, so collisions here
    /// aren't a new concern this introduces.
    pub fn redirect_protect_route_key(&self) -> String {
        format!("{}|{}", self.vhost.join(","), self.prefix)
    }

    /// Resolves `RouteRule.forward_proxy_headers` — same
    /// no-global-fallback shape as `tag_proxyauth_enabled` just above,
    /// for the same reason: unset means `false`, not inherited-then-on.
    pub fn forward_proxy_headers_enabled(&self) -> bool {
        self.forward_proxy_headers.unwrap_or(false)
    }

    /// Resolves whether `username` is allowed to log in via this
    /// vhost — see `allow_users`'s own doc comment for the full
    /// semantics. Checked once, at login time in `token::auth::auth`,
    /// before any session gets issued; unrelated to
    /// `requires_csrf`/`csrf_enabled`/etc. above, which all govern
    /// what happens to an *already-authenticated* session, not
    /// whether logging in succeeds in the first place.
    pub fn login_authorized(&self, username: &str, config: &AppConfig) -> bool {
        if self.exclude_users.iter().any(|u| u == username) {
            return false;
        }

        if self.allow_users.is_empty()
            && self.allow_groups.is_empty()
            && self.allow_roles.is_empty()
        {
            return false;
        }

        if self.allow_users.iter().any(|u| u == username) {
            return true;
        }

        if !self.allow_groups.is_empty()
            && let Some(user_groups) = config.groups_for_username(username)
            && user_groups.iter().any(|g| self.allow_groups.contains(g))
        {
            return true;
        }

        if !self.allow_roles.is_empty()
            && let Some(user_roles) = config.roles_for_username(username)
            && user_roles.iter().any(|r| self.allow_roles.contains(r))
        {
            return true;
        }

        false
    }

    /// Resolves whether self-service TOTP re-enrollment (username +
    /// password alone, no admin, no clearing the old secret first) is
    /// allowed for this vhost — see `allow_totp_reenroll`'s own doc
    /// comment for the full security trade-off before turning this
    /// on. No global fallback, same reasoning as
    /// `tag_proxyauth_enabled`: unset means `false`, full stop.
    pub fn totp_reenroll_allowed(&self) -> bool {
        self.allow_totp_reenroll.unwrap_or(false)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendConfig {
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: i16,
}

pub fn default_session_refresh_grace_secs() -> u64 {
    30
}

pub fn default_weight() -> i16 {
    1
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BackendInput {
    Simple(String),
    Detailed(BackendConfig),
}

/// One `blakegate` entry — see `AppConfig.blakegate`'s doc comment for
/// the accepted JSON shapes.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BlakegateEndpoint {
    Simple(String),
    Detailed {
        url: String,

        /// If `true`, this connection accepts **any** TLS
        /// certificate the endpoint presents — including self-signed
        /// or otherwise untrusted ones — instead of the normal
        /// trusted-CA verification every other connection ProxyAuth
        /// makes uses. Meant for pointing at a local/internal test
        /// Blakegate endpoint that doesn't have a certificate from a
        /// trusted CA, not for production use: with this on, a
        /// network attacker able to intercept the connection can
        /// present *any* certificate and be accepted, defeating TLS's
        /// whole purpose for that connection. `false` (verify
        /// normally) unless explicitly set. A loud warning is logged
        /// on startup for every endpoint using it, precisely so this
        /// can't end up silently enabled in a production config
        /// nobody's looked at closely.
        #[serde(default)]
        selfcert: bool,
    },
}

impl BlakegateEndpoint {
    pub fn url(&self) -> &str {
        match self {
            BlakegateEndpoint::Simple(url) => url,
            BlakegateEndpoint::Detailed { url, .. } => url,
        }
    }

    pub fn accept_self_signed(&self) -> bool {
        match self {
            BlakegateEndpoint::Simple(_) => false,
            BlakegateEndpoint::Detailed { selfcert, .. } => *selfcert,
        }
    }
}

/// One entry in `AppConfig.ip_blocklists` — see that field's doc
/// comment. `source` is either an `http(s)://` URL or a local file
/// path; format (plain text vs CSV, gzip or not) is handled the same
/// way regardless of which.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IpBlocklistSource {
    pub source: String,

    /// Friendly name used for this source's local cache file
    /// (`/etc/proxyauth/abuse/<name>.txt`) instead of one derived from
    /// `source` itself. Purely cosmetic — doesn't affect matching.
    #[serde(default)]
    pub name: Option<String>,

    /// Treat each non-comment line as CSV and take the IP/CIDR from
    /// `csv_column` (0-indexed) instead of the first
    /// whitespace-separated token on the line.
    #[serde(default)]
    pub csv: bool,

    #[serde(default)]
    pub csv_column: usize,
}
