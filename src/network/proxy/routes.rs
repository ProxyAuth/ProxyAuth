use super::headers::{check_backend_session, is_secure_request};
use crate::config::config::RouteRule;
use crate::hyper_web::{HttpRequest, HttpResponse, http::header, web};
use crate::network::canonical_url::canonicalize_path_for_match;
use crate::{AppConfig, AppState};

use crate::network::ipnet::IpNet;
use hyper::Uri;
use once_cell::sync::Lazy;
use regex::Regex;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use tracing::warn;

/// Valeur du cookie `name`, cherchée dans TOUTES les lignes `Cookie` de la
/// requête. En HTTP/2, les navigateurs envoient une ligne par cookie
/// (RFC 9113, § 8.2.3) : `headers().get(COOKIE)` ne lit que la première, et
/// la session était perdue dès qu'un autre cookie (consentement d'une régie,
/// statistiques…) arrivait avant `session_token`. Les autres cookies ne sont
/// ni lus ni modifiés ici.
pub fn request_cookie<'a>(req: &'a crate::hyper_web::HttpRequest, name: &str) -> Option<&'a str> {
    req.headers()
        .get_all(crate::hyper_web::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|line| line.split(';'))
        .find_map(|cookie| {
            let (key, value) = cookie.trim().split_once('=')?;
            (key.trim() == name).then(|| value.trim())
        })
}

/// Toutes les lignes `Cookie` réunies en une seule (`a=1; b=2`), telle qu'il
/// faut la recopier sur une requête sortante en HTTP/1.1. None sans cookie.
pub fn joined_cookie_header(req: &crate::hyper_web::HttpRequest) -> Option<String> {
    let parts: Vec<&str> = req
        .headers()
        .get_all(crate::hyper_web::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// Ordre de recherche des routes, calculé au chargement.
///
/// PERF : lu à chaque requête par tous les workers. Un `RwLock` fait,
/// même en lecture seule, une opération atomique sur un compteur partagé
/// : à des centaines de milliers de requêtes/s sur des dizaines de cœurs,
/// cette ligne de cache fait la navette entre eux. `ArcSwapOption` se lit
/// sans écriture partagée.
pub static ORDERED_ROUTE_IDX: Lazy<arc_swap::ArcSwapOption<Vec<usize>>> =
    Lazy::new(|| arc_swap::ArcSwapOption::from(None));

/// Allocation address of the `Vec` that `ORDERED_ROUTE_IDX` was built
/// from, so a lookup can verify it is the *same* table (not just the
/// same length) before trusting the cached order. `0` = no table
/// registered. Stored alongside the order, updated atomically with it.
pub static ORDERED_ROUTE_IDX_SRC: Lazy<std::sync::atomic::AtomicUsize> =
    Lazy::new(|| std::sync::atomic::AtomicUsize::new(0));

/// Réinitialise le cache `ORDERED_ROUTE_IDX` — à appeler avant chaque
/// test qui change les routes, pour éviter qu'un test ne pollue la
/// visibilité des suivants (les tests s'exécutent en parallèle dans le
/// même processus et partagent ce `static`).
///
/// Utilisée par tests/helpers/routes.rs.
#[allow(dead_code)]
pub fn reset_routes_order_impl() {
    ORDERED_ROUTE_IDX.store(None);
    ORDERED_ROUTE_IDX_SRC.store(0, std::sync::atomic::Ordering::SeqCst);
}

pub fn to_actix_status(s: hyper::StatusCode) -> crate::hyper_web::http::StatusCode {
    crate::hyper_web::http::StatusCode::from_u16(s.as_u16())
        .unwrap_or(crate::hyper_web::http::StatusCode::INTERNAL_SERVER_ERROR)
}

pub fn norm_len(prefix: &str) -> usize {
    if prefix == "/" {
        0
    } else {
        prefix.trim_end_matches('/').len()
    }
}

pub fn is_method_allowed(allowed: Option<&[String]>, method: &str) -> bool {
    match allowed {
        None => true,
        Some(list) => list.iter().any(|s| {
            let t = s.trim();
            t == "*" || t.eq_ignore_ascii_case(method)
        }),
    }
}

// Localhost is always trusted, regardless of config — this covers the
// common case where nginx runs on the same host as proxyauth, and avoids
// a misconfiguration (empty/missing trust_proxy_forward_for) from silently
// breaking local setups.
pub static ALWAYS_TRUSTED: Lazy<Vec<IpNet>> = Lazy::new(|| {
    vec![
        "127.0.0.0/8".parse().unwrap(), // IPv4 loopback range
        "::1/128".parse().unwrap(),     // IPv6 loopback
    ]
});

pub fn build_allow_header(allowed: Option<&[String]>) -> String {
    pub const ALL: &str = "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS";
    match allowed {
        None => ALL.to_string(),
        Some(list) => {
            if list.iter().any(|s| s.trim() == "*") {
                return ALL.to_string();
            }
            let mut v: Vec<String> = list
                .iter()
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect();
            v.sort();
            v.dedup();
            if !v.iter().any(|s| s == "OPTIONS") {
                v.push("OPTIONS".into());
                v.sort();
                v.dedup();
            }
            v.join(", ")
        }
    }
}

pub fn canonicalize_prefix(prefix: &str) -> String {
    let p = if prefix.is_empty() { "/" } else { prefix };
    let p = p.trim_end_matches('/');
    if p.is_empty() {
        "/".to_string()
    } else {
        canonicalize_path_for_match(p)
    }
}

pub fn compile_filters_on_routes(routes: &mut [RouteRule]) {
    for r in routes.iter_mut() {
        r.filters_compiled = match &r.filters {
            Some(cfg) => cfg.compile().ok(),
            None => None,
        };
    }
}

/// Parses `allow_ips`/`deny_ips` into `IpNet`s once at startup, so the
/// hot request path just does a `.contains()` check instead of
/// re-parsing strings on every proxied request.
///
/// An entry that fails to parse is a **fatal** config error (panics
/// with the offending route/field/value) rather than a warning the
/// entry gets silently dropped for: a `routes.yml` typo in a CIDR
/// should never boot up with that restriction quietly not applied —
/// that would expose a route its author explicitly meant to lock down,
/// which is worse than refusing to start.
pub fn compile_ip_lists_on_routes(routes: &mut [RouteRule]) {
    pub fn parse_all(prefix: &str, field: &str, entries: &[String]) -> Vec<IpNet> {
        entries
            .iter()
            .map(|entry| {
                entry
                    .parse::<IpNet>()
                    .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                    .unwrap_or_else(|_| {
                        panic!(
                            "routes.yml: route \"{prefix}\": invalid entry \"{entry}\" in `{field}` — expected an IP address (e.g. \"10.0.0.5\") or a CIDR network (e.g. \"192.168.1.0/24\")"
                        )
                    })
            })
            .collect()
    }

    for r in routes.iter_mut() {
        r.allow_ips_compiled = parse_all(&r.prefix, "allow_ips", &r.allow_ips);
        r.deny_ips_compiled = parse_all(&r.prefix, "deny_ips", &r.deny_ips);
        if let Some(rp) = r.redirect_protect.as_mut() {
            rp.allow_ip_compiled = parse_all(&r.prefix, "redirect_protect.allow_ip", &rp.allow_ip);
        }
    }
}

/// `deny_ips` wins over `allow_ips`: a client matching a deny entry is
/// always rejected, even if it would also match an allow entry. An
/// empty `allow_ips` means "no allow-list restriction" — everyone not
/// denied gets through, exactly like every route behaved before these
/// fields existed. If the route configured either list but the
/// client's IP couldn't be determined at all, this fails closed
/// (rejects) rather than silently letting an unidentifiable client in.
pub fn ip_allowed(ip: Option<IpAddr>, rule: &RouteRule) -> bool {
    if rule.allow_ips_compiled.is_empty() && rule.deny_ips_compiled.is_empty() {
        return true;
    }
    let Some(ip) = ip else {
        return false;
    };
    if rule.deny_ips_compiled.iter().any(|net| net.contains(&ip)) {
        return false;
    }
    if rule.allow_ips_compiled.is_empty() {
        return true;
    }
    rule.allow_ips_compiled.iter().any(|net| net.contains(&ip))
}

pub fn init_routes_order(routes: &[RouteRule]) {
    ORDERED_ROUTE_IDX.store(Some(Arc::new(build_route_order(routes))));
    ORDERED_ROUTE_IDX_SRC.store(
        routes.as_ptr() as usize,
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// Validates every `log_file` in routes: must be a simple filename
/// (no `../`, no absolute path).  Panics on the first invalid entry
/// so a typo is caught at startup rather than silently ignored.
pub fn validate_route_log_files(routes: &[RouteRule]) {
    for rule in routes {
        if let Some(ref lf) = rule.log_file {
            if lf.is_empty() {
                continue;
            }
            let p = std::path::Path::new(lf);
            if p.is_absolute() {
                panic!(
                    "routes.yml: route \"{}\": log_file must be a relative filename, not an absolute path (got \"{}\")",
                    rule.prefix, lf
                );
            }
            if lf.contains("..") {
                panic!(
                    "routes.yml: route \"{}\": log_file must not contain path traversal (got \"{}\")",
                    rule.prefix, lf
                );
            }
            if p.components().count() > 1 {
                panic!(
                    "routes.yml: route \"{}\": log_file must be a single filename, not a path (got \"{}\")",
                    rule.prefix, lf
                );
            }
        }
    }
}

/// Warns for every route asking for `streaming` while a body rewrite
/// is active on it — the rewrite wins and streaming is ignored. A
/// warning rather than a panic: the combination is contradictory but
/// not dangerous, and refusing to boot over it would be out of
/// proportion.
pub fn validate_streaming_on_routes(routes: &[RouteRule]) {
    for r in routes {
        if r.streaming_enabled() && (r.tag_proxyauth_enabled() || r.has_hidden_blocks()) {
            warn!(
                "routes.yml: route \"{}\": `streaming` is ignored — `tag_proxyauth` or `hidden_blocks` rewrites the response body, which requires buffering it",
                r.prefix
            );
        }
    }
}

pub fn init_routes(routes: &mut [RouteRule]) {
    compile_filters_on_routes(routes);
    compile_ip_lists_on_routes(routes);
    compile_regex_on_routes(routes);
    validate_route_log_files(routes);
    validate_streaming_on_routes(routes);
    init_routes_order(routes);
}

pub fn matches_prefix(path: &str, prefix: &str) -> bool {
    let path_norm = canonicalize_path_for_match(path);
    let pref_norm = canonicalize_prefix(prefix);
    if pref_norm == "/" {
        return true;
    }
    path_norm == pref_norm || path_norm.starts_with(&(pref_norm.clone() + "/"))
}

/// Parses `regex` (when set) into a compiled `Regex`, so the hot
/// request path just matches against it instead of recompiling the
/// pattern on every request — ProxyAuth's equivalent of nginx's
/// `location ~ pattern { ... }`. Like `allow_ips`/`deny_ips`, an
/// invalid pattern is a fatal startup error rather than a silently
/// disabled route.
pub fn compile_regex_on_routes(routes: &mut [RouteRule]) {
    for r in routes.iter_mut() {
        r.regex_compiled = r.regex.as_deref().map(|pattern| {
            Regex::new(pattern).unwrap_or_else(|e| {
                panic!(
                    "routes.yml: route \"{}\": invalid `regex` \"{pattern}\": {e}",
                    r.prefix
                )
            })
        });

        if let Some(rp) = r.redirect_protect.as_mut() {
            for pp in rp.paths.iter_mut() {
                pp.regex_compiled = Some(Regex::new(&pp.regex).unwrap_or_else(|e| {
                    panic!(
                        "routes.yml: route \"{}\": invalid `redirect_protect.paths` regex \"{}\": {e}",
                        r.prefix, pp.regex
                    )
                }));
                pp.exclude_compiled = pp
                    .exclude
                    .iter()
                    .map(|x| {
                        Regex::new(x).unwrap_or_else(|e| {
                            panic!(
                                "routes.yml: route \"{}\": invalid `redirect_protect.paths` exclude regex \"{}\": {e}",
                                r.prefix, x
                            )
                        })
                    })
                    .collect();
            }
        }
    }
}

/// Whether `rule` matches `path` — a compiled `regex` takes over
/// entirely for a regex route (searched anywhere in the path, same as
/// nginx's PCRE locations; anchor with `^`/`$` yourself for an exact
/// match), otherwise the usual longest-prefix rule applies.
/// Substitutes `{name}` placeholders in `template` with `re`'s named
/// capture groups matched against `path`. A placeholder whose group
/// didn't participate in the match (or isn't a named group at all) is
/// left as literal text — makes a misconfigured template obvious in
/// the resulting URL/path instead of silently vanishing.
pub fn build_regex_target(re: &Regex, template: &str, path: &str) -> String {
    let Some(caps) = re.captures(path) else {
        return template.to_string();
    };
    let mut result = template.to_string();
    for name in re.capture_names().flatten() {
        if let Some(m) = caps.name(name) {
            result = result.replace(&format!("{{{name}}}"), m.as_str());
        }
    }
    result
}

/// The scheme+host+port `s` would resolve to, applying the same
/// "assume http:// if no scheme was given" normalization the rest of
/// the target-building code uses. `None` if `s` doesn't parse as a URI
/// at all.
pub fn authority_of(s: &str) -> Option<String> {
    let normalized = crate::network::websocket::normalize_target_url(s.to_string());
    Uri::from_str(&normalized)
        .ok()
        .and_then(|u| u.authority().map(|a| a.to_string()))
}

/// Guards against a regex capture smuggling a *different host* into a
/// rewritten `target` — e.g. a capture containing `@evil.com` landing
/// right after the authority turns `http://backend/{x}` into
/// `http://backend@evil.com/...`, which a URI parser reads as
/// "userinfo=backend, host=evil.com": a captured value from the
/// client's own request path ends up choosing where the request is
/// sent. Comparing the rewritten URL's authority against the
/// template's own literal authority catches this regardless of which
/// special character (`@`, a stray `:port`, ...) did it — a capture is
/// only ever allowed to affect the *path*, never the host.
pub fn target_authority_tampered(original_target: &str, rewritten: &str) -> bool {
    authority_of(rewritten) != authority_of(original_target)
}

pub fn matches_route(path: &str, rule: &RouteRule) -> bool {
    match &rule.regex_compiled {
        Some(re) => re.is_match(path),
        None => matches_prefix(path, &rule.prefix),
    }
}

/// Route evaluation order: every `regex` route is tried first, in the
/// order it appears in `routes.yml` (first match wins, like nginx
/// tries regex locations in file order and takes the first that
/// matches) — then every plain-prefix route, longest prefix first,
/// exactly as before `regex` existed. Shared by `init_routes_order`
/// (the common case, precomputed once) and `match_route_idx`'s
/// fallback for when that cache isn't ready yet.
pub fn build_route_order(routes: &[RouteRule]) -> Vec<usize> {
    // NOTE: wildcard vhosts are deliberately NOT demoted here.
    //
    // An earlier version sorted routes whose `vhost` list was entirely
    // wildcards after every other route. That was wrong in two ways.
    // A mixed list — `["*.example.com", "example.com"]` — is not
    // *entirely* wildcards, so it escaped the demotion completely and
    // went on competing with a route naming a host exactly. And more
    // fundamentally, whether a route matched a host exactly or through
    // a pattern depends on the host being asked for: that same mixed
    // list is an exact match for `example.com` and a wildcard match for
    // `a.example.com`. A comparator run once at startup cannot express
    // a per-request distinction.
    //
    // `match_route_idx` resolves it in two passes over this order
    // instead — see there.
    let mut idx: Vec<usize> = (0..routes.len()).collect();
    idx.sort_by(|&i, &j| {
        let ri = routes[i].regex_compiled.is_some();
        let rj = routes[j].regex_compiled.is_some();
        match (ri, rj) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => i.cmp(&j),
            (false, false) => {
                let pi = routes[i].prefix.as_str();
                let pj = routes[j].prefix.as_str();
                let root_i = pi == "/";
                let root_j = pj == "/";
                match (root_i, root_j) {
                    (true, false) => std::cmp::Ordering::Greater,
                    (false, true) => std::cmp::Ordering::Less,
                    _ => {
                        let li = norm_len(pi);
                        let lj = norm_len(pj);
                        if li != lj { lj.cmp(&li) } else { pi.cmp(pj) }
                    }
                }
            }
        }
    });
    idx
}

/// Strips a trailing `:port` from a `Host` header value and lowercases
/// the result, so `App.Example.com:8443` and `app.example.com` compare
/// equal. IPv6 literals (`[::1]:8443`) are left as-is except for the
/// trailing port, since hostnames in `vhost` are never expected to be
/// bracketed IPv6 addresses.
pub fn normalize_host(host: &str) -> String {
    let without_port = if host.starts_with('[') {
        match host.rfind(']') {
            Some(end) => &host[..=end],
            None => host,
        }
    } else {
        match host.rfind(':') {
            Some(pos) => &host[..pos],
            None => host,
        }
    };
    without_port.trim().to_ascii_lowercase()
}

/// Adds every entry in `rule.headers` to a response still being built
/// (the two proxy response paths below, which build via
/// `HttpResponse::build(...)` and only finalize with `.body(...)` at
/// the very end) — CSP, HSTS, or any other custom header an operator
/// configured for this route in `routes.yml`. Deliberately the very
/// last thing set before the response goes out, so a custom header
/// here always wins over anything the backend itself might have sent
/// for the same header name (`insert_header` replaces rather than
/// appending a duplicate).
pub fn apply_custom_headers_builder(
    builder: &mut crate::hyper_web::HttpResponseBuilder,
    rule: &RouteRule,
) {
    for (name, value) in &rule.headers {
        // Validated explicitly rather than handed straight to
        // `insert_header`: actix doesn't panic on a malformed
        // name/value, but it does record the failure as the
        // builder's stored error, which turns the *entire* response
        // into a 500 once `.body()`/`.finish()` runs — far worse than
        // a single bad header (e.g. a routes.yml typo) getting
        // skipped on its own with a warning logged, which is what
        // this achieves instead.
        if let (Ok(header_name), Ok(header_value)) = (
            crate::hyper_web::http::header::HeaderName::from_bytes(name.as_bytes()),
            crate::hyper_web::http::header::HeaderValue::from_str(value),
        ) {
            builder.insert_header((header_name, header_value));
        } else {
            warn!(
                "route \"{}\": custom header \"{name}\" or its value isn't valid for an HTTP header, skipping it",
                rule.prefix
            );
        }
    }
}

/// Same as `apply_custom_headers_builder`, for a response that's
/// already been finalized into a concrete `HttpResponse` (the static
/// file path, whose many internal early-returns make applying headers
/// once at its single call site simpler than touching every one of
/// them).
/// Whether an authenticated visit to "/" has somewhere meaningful to
/// redirect to — i.e., whether `login_redirect_url` resolves to
/// anything other than "/" itself. See the two call sites' own
/// comments for why this guard exists: `login_redirect_url` defaults
/// to "/" when unconfigured, and without this check, that default
/// turns a visit to "/" into a redirect to "/", forever
/// (`NS_ERROR_REDIRECT_LOOP` in the browser) — discovered on an
/// oidc-enabled vhost specifically, but the underlying bug applies to
/// any vhost with `required_login: true` on "/" and no
/// `login_redirect_url` configured, oidc or not.
pub fn redirect_target_is_meaningful(target: &str) -> bool {
    target != "/"
}

/// Where a visitor that reached a `required_login` route without a
/// usable session should be sent, or `None` to keep answering `401`.
///
/// The target is the route's `redirect_login_url`, falling back to its
/// `logout_redirect_url` (vhost, then global) — the page ProxyAuth
/// already treats as the login page, since that is where a failed login
/// displays its error.
///
/// Only `GET`/`HEAD` requests are redirected, and never one that is
/// clearly an API call: an `Authorization` header, an
/// `X-Requested-With` header, a `Sec-Fetch-Mode` other than `navigate`
/// (`fetch()`, XHR, images, scripts), or an `Accept` asking for JSON or
/// XML rather than HTML. Those keep the `401` they can act on. A plain
/// `curl` or a browser navigation is redirected.
///
/// A page is never redirected to itself.
pub fn login_page_redirect_target<'a>(
    req: &HttpRequest,
    rule: &'a RouteRule,
    config: &'a AppConfig,
) -> Option<&'a str> {
    let target = rule.resolved_redirect_login_url().or_else(|| {
        rule.resolved_logout_redirect_url(config)
            .map(str::trim)
            .filter(|url| !url.is_empty())
    })?;

    let method = req.method().as_str();
    if method != "GET" && method != "HEAD" {
        return None;
    }

    if looks_like_api_call(req) {
        return None;
    }

    if target.starts_with('/') {
        let target_path = target.split(['?', '#']).next().unwrap_or(target);
        if target_path.trim_end_matches('/') == req.path().trim_end_matches('/') {
            warn!(
                "route \"{}\": login page \"{target}\" is the protected page itself; answering 401 instead of looping",
                rule.prefix
            );
            return None;
        }
    }

    // Not a reason to refuse the redirect — the visitor still needs the
    // login page — but the likely reason they keep landing on it.
    let has_session_cookie = request_cookie(req, "session_token").is_some();
    if has_session_cookie && !is_secure_request(req, config) {
        warn!(
            "route \"{}\": a session cookie was sent but is ignored because the connection is not considered secure (enable tls, or list the TLS-terminating proxy in trust_proxy_forward_for); sending the visitor to the login page again",
            rule.prefix
        );
    }

    Some(target)
}

/// Requests a program makes, as opposed to a page someone opens.
pub fn looks_like_api_call(req: &HttpRequest) -> bool {
    let headers = req.headers();

    if headers.contains_key(header::AUTHORIZATION) || headers.contains_key("x-requested-with") {
        return true;
    }

    if let Some(mode) = headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()) {
        if !mode.eq_ignore_ascii_case("navigate") {
            return true;
        }
    }

    if let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        let accept = accept.to_ascii_lowercase();
        if !accept.contains("text/html")
            && (accept.contains("json")
                || accept.contains("xml")
                || accept.contains("text/event-stream"))
        {
            return true;
        }
    }

    false
}

/// Path of the page visitors sign in on, for this vhost: its
/// `redirect_login_url`, else its `logout_redirect_url` (vhost, then
/// global), else `/` — the historical layout where the login form is the
/// site root. Query string and fragment are dropped; for an absolute URL,
/// only its path is kept.
pub fn login_page_path<'a>(route: Option<&'a RouteRule>, config: &'a AppConfig) -> &'a str {
    let configured = route
        .and_then(|r| {
            r.resolved_redirect_login_url()
                .or_else(|| r.resolved_logout_redirect_url(config))
        })
        .or(config.logout_redirect_url.as_deref())
        .map(str::trim)
        .filter(|url| !url.is_empty());

    let Some(url) = configured else {
        return "/";
    };

    let path = match url.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => url,
    };
    let path = path.split(['?', '#']).next().unwrap_or(path);
    if path.is_empty() { "/" } else { path }
}

/// Whether `path` is this vhost's login page — the only page where a
/// visitor who is already signed in is sent on to `login_redirect_url`.
/// Every other page, public ones included, is served normally to a
/// signed-in visitor.
pub fn is_login_page(path: &str, route: Option<&RouteRule>, config: &AppConfig) -> bool {
    let login = login_page_path(route, config);
    let normalize = |p: &str| {
        let trimmed = p.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    };
    normalize(path) == normalize(login)
}

/// `302 Found` to the login page. `clear_session` also expires a
/// `session_token` cookie that was sent but is no longer valid, so the
/// login page starts from a clean state.
pub fn login_page_redirect(target: &str, clear_session: bool) -> HttpResponse {
    let mut resp = HttpResponse::Found();
    resp.insert_header(("server", "ProxyAuth"));
    resp.insert_header((header::LOCATION, target));
    resp.insert_header((
        header::CACHE_CONTROL,
        "no-store, no-cache, must-revalidate, max-age=0",
    ));
    if clear_session {
        resp.append_header((
            header::SET_COOKIE,
            "session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
        ));
    }
    resp.finish()
}

pub fn apply_custom_headers(resp: &mut HttpResponse, rule: &RouteRule) {
    for (name, value) in &rule.headers {
        if let (Ok(header_name), Ok(header_value)) = (
            crate::hyper_web::http::header::HeaderName::from_bytes(name.as_bytes()),
            crate::hyper_web::http::header::HeaderValue::from_str(value),
        ) {
            resp.headers_mut().insert(header_name, header_value);
        } else {
            warn!(
                "route \"{}\": custom header \"{name}\" or its value isn't valid for an HTTP header, skipping it",
                rule.prefix
            );
        }
    }
}

/// Best-effort session lookup for `{{ username }}` tag substitution —
/// deliberately independent of `check_static_auth`'s own token
/// extraction/validation (which *gates access* to a route when
/// `required_login: true`): this looks for a valid session
/// regardless of whether the current route requires one at all, since
/// a *public* static page can still reasonably want to show "signed
/// in as X" if the visitor happens to already have a valid session
/// from elsewhere on the same vhost. Returns `None` — silently, no
/// error response — for anything short of a fully valid session
/// (missing, malformed, expired token): this is a display nicety, not
/// a security gate, so there's nothing to reject here.
pub async fn extract_username_for_tags(
    req: &HttpRequest,
    data: &web::Data<AppState>,
    ip: &str,
) -> Option<String> {
    let token = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::to_string)
        .or_else(|| {
            if !is_secure_request(req, &data.config) {
                return None;
            }
            crate::network::proxy::request_cookie(&req, "session_token").map(str::to_string)
        })?;

    match crate::token::security::validate_token(&token, data, &data.config, ip).await {
        Ok((username, _token_id, time_expire)) if time_expire > 0 => Some(username),
        _ => None,
    }
}

/// Substitutes `{{ username }}`, `{{ csrf_token }}`,
/// `{{ proxyauth_version }}`, and `{{ proxyauth_id }}` (each spelled
/// with or without the inner spaces, matching the existing
/// `inject_csrf_token`'s own convention for `csrf_token`) in `content`
/// with `username`/`csrf_token`/the running build's version and
/// instance ID, when present. A tag with no available value (e.g.
/// `{{ username }}` on a page nobody is signed into) is left exactly
/// as-is in the output, unreplaced — showing the literal tag text is
/// a more honest, debuggable outcome for a misconfigured page than
/// silently replacing it with an empty string, which would look like
/// a blank rendering bug rather than a missing value. Unlike
/// `username`/`csrf_token` (genuinely request-specific, so callers
/// pass them in), `proxyauth_version`/`proxyauth_id` are the same for
/// every call in this process — read directly from `crate::VERSION`/
/// `crate::ID` rather than needing to be threaded through as
/// parameters too.
/// Échappe `& < > " '` pour insérer une donnée dans du HTML (texte ou
/// valeur d'attribut entre guillemets).
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn substitute_proxyauth_tags(
    content: &str,
    username: Option<&str>,
    csrf_token: Option<&str>,
) -> String {
    let mut out = content.to_string();
    if let Some(u) = username {
        // Échappé : un nom de compte est une donnée, pas du HTML. Sans
        // cela, un compte nommé `<script>…` exécutait du code dans toutes
        // les pages qui affichent `{{ username }}` (XSS stockée).
        let u = html_escape(u);
        out = out
            .replace("{{ username }}", &u)
            .replace("{{username}}", &u);
    }
    if let Some(t) = csrf_token {
        out = out
            .replace("{{ csrf_token }}", t)
            .replace("{{csrf_token}}", t);
    }
    out = out
        .replace("{{ proxyauth_version }}", crate::VERSION)
        .replace("{{proxyauth_version}}", crate::VERSION);
    out = out
        .replace("{{ proxyauth_id }}", crate::ID)
        .replace("{{proxyauth_id}}", crate::ID);
    out
}

/// Pulls the tag name out of an opening tag string — `"div"` from
/// `<div id="toto" class="admin-only">`, `"section"` from `<section
/// id="panel">`, and so on for any tag name at all. Used so
/// `find_matching_tag` can track nesting of whatever element the
/// configured `html_tag` actually is, not just `<div>` specifically.
pub fn extract_tag_name(html_tag: &str) -> Option<String> {
    let trimmed = html_tag.trim();
    let re = regex::Regex::new(r"^<\s*([a-zA-Z][a-zA-Z0-9-]*)").ok()?;
    re.captures(trimmed).map(|c| c[1].to_string())
}

/// Finds `html_tag` — the exact opening tag text a `HiddenBlockRule`
/// was configured with — searched for verbatim in `html`, and the
/// byte range its element spans, opening tag through its matching
/// closing tag. The tag name (`div`, `section`, whatever) is worked
/// out from `html_tag` itself, so this works for any element, not
/// just `<div>`. Nested elements of the *same* tag name in between are
/// tracked by depth, so an element with its own nested same-name
/// children isn't cut short at the first closing tag encountered.
/// Returns `None` if `html_tag`'s literal text isn't found in `html`
/// at all, or (rare, malformed HTML) no matching close tag exists.
pub fn find_matching_tag(html: &str, html_tag: &str) -> Option<(usize, usize)> {
    let html_tag = html_tag.trim();
    let tag_name = extract_tag_name(html_tag)?;

    let start = html.find(html_tag)?;
    let scan_pos = start + html_tag.len();

    let tag_pattern = regex::RegexBuilder::new(&format!(
        r"<{0}\b[^>]*>|</{0}\s*>",
        regex::escape(&tag_name)
    ))
    .case_insensitive(true)
    .build()
    .ok()?;

    let close_prefix = format!("</{}", tag_name.to_lowercase());
    let mut depth: i32 = 1;
    for tm in tag_pattern.find_iter(&html[scan_pos..]) {
        if tm.as_str().to_lowercase().starts_with(&close_prefix) {
            depth -= 1;
            if depth == 0 {
                return Some((start, scan_pos + tm.end()));
            }
        } else {
            depth += 1;
        }
    }
    None
}

/// Applies every `hidden_blocks` rule from every `redirect_protect.paths`
/// entry whose `regex` matches the current request path. One backend
/// check per matching `paths` entry — that entry's own `check_path`/
/// `type_return`/etc., the exact same check already deciding whether
/// the path itself is reachable — reused for every `hidden_blocks`
/// rule under it, rather than a separate request per element. Each
/// rule's targeted element (found by its literal `html_tag` — see
/// that field's own doc comment) gets replaced with `fallback_html`
/// (or removed outright if unset) when that check fails, left
/// untouched when it passes. A `paths` entry whose regex doesn't
/// match this request, or that has no `hidden_blocks` at all,
/// contributes nothing — no check is even made for it. A rule whose
/// `html_tag` isn't found anywhere in `html` is a silent no-op, not
/// an error.
pub async fn apply_hidden_blocks(
    mut html: String,
    rule: &RouteRule,
    req: &HttpRequest,
    data: &web::Data<AppState>,
) -> String {
    let Some(rp) = rule.redirect_protect.as_ref() else {
        return html;
    };
    let request_path = req.uri().path();

    for pp in &rp.paths {
        if !pp.applies_to(request_path) || pp.hidden_blocks.is_empty() {
            continue;
        }
        // One check per matching `paths` entry, reused for every
        // `hidden_blocks` rule under it — not one backend request
        // per element. Skipped entirely when there's nothing to
        // apply it to.
        let session_valid = check_backend_session(
            &rule.target,
            &pp.check_path,
            pp.type_return,
            pp.expected_status,
            pp.expected_field.as_deref(),
            pp.expected_value.as_deref(),
            req,
            data,
        )
        .await;
        for hb in &pp.hidden_blocks {
            let Some((start, end)) = find_matching_tag(&html, &hb.html_tag) else {
                continue;
            };
            if !session_valid {
                let replacement = hb.fallback_html.as_deref().unwrap_or("");
                html.replace_range(start..end, replacement);
            }
        }
    }
    html
}

/// Resolves the token to pass as `substitute_proxyauth_tags`'s
/// `csrf_token` argument under the `tag_proxyauth` mechanism
/// specifically — `None` (leaving `{{ csrf_token }}` untouched in the
/// output) whenever CSRF protection itself is off for this route's
/// vhost (`rule.csrf_enabled` false), rather than generating and
/// splicing in a token regardless.
///
/// This exists as its own named function specifically because it's a
/// regression guard: an earlier version of every call site below
/// generated a token unconditionally whenever `tag_proxyauth` was on,
/// whether or not `csrf_token`/CSRF protection was actually enabled
/// for that vhost — meaning `csrf_token: false` didn't fully disable
/// CSRF-related behavior the way an operator would reasonably expect,
/// since `/auth` never checks a token nobody asked ProxyAuth to
/// generate. See `tests_network/proxy.rs` for the regression test.
pub fn resolve_tag_csrf_token(rule: &RouteRule, config: &AppConfig) -> Option<String> {
    rule.csrf_enabled(config)
        .then(|| crate::token::csrf::make_csrf_token(&config.secret))
}

/// A route with an empty `vhost` list is a catch-all — it matches
/// regardless of the request's `Host` header, preserving the behavior
/// every `routes.yml` had before `vhost` existed. A non-empty list
/// requires an exact (case-insensitive, port-stripped) match against
/// one of its entries.
/// Whether a `vhost` entry is a wildcard pattern (`*.example.com`).
/// Only a leading `*.` counts — `foo.*.example.com` or `*foo.com` are
/// not patterns, they're (nonsensical) literal names, and treating
/// them as patterns would be inventing syntax no certificate can
/// match.
pub fn is_wildcard_vhost(entry: &str) -> bool {
    entry.starts_with("*.")
}

/// Matches one `vhost` entry against a normalized host.
///
/// `*.example.com` covers exactly one extra label: `a.example.com`
/// yes, `example.com` no (the apex is a separate name), and
/// `a.b.example.com` no. This is RFC 6125's rule — the same one
/// browsers apply to certificate SANs. Matching more broadly here
/// would let ProxyAuth route a hostname its own certificate doesn't
/// actually cover, which fails at the TLS layer anyway but much less
/// legibly.
pub fn vhost_entry_matches(entry: &str, host_norm: &str) -> bool {
    let entry_norm = normalize_host(entry);
    match entry_norm.strip_prefix("*.") {
        None => entry_norm == host_norm,
        Some(suffix) => host_norm
            .strip_suffix(suffix)
            .and_then(|prefix| prefix.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.')),
    }
}

pub fn vhost_matches(host: Option<&str>, vhosts: &[String]) -> bool {
    if vhosts.is_empty() {
        return true;
    }
    let Some(host) = host else {
        return false;
    };
    let host_norm = normalize_host(host);
    vhosts.iter().any(|v| vhost_entry_matches(v, &host_norm))
}

/// Whether any entry in `vhosts` names `host` literally, as opposed to
/// covering it via a wildcard. Used to give an exact vhost precedence
/// over a wildcard one — see `build_route_order`.
pub fn vhost_matches_exactly(host: Option<&str>, vhosts: &[String]) -> bool {
    let Some(host) = host else {
        return false;
    };
    let host_norm = normalize_host(host);
    vhosts
        .iter()
        .any(|v| !is_wildcard_vhost(v) && normalize_host(v) == host_norm)
}

/// Finds the first route that explicitly declares `host` in its
/// `vhost` list — used to resolve vhost-level settings
/// (`session_cookie`, `csrf_token`, the redirect URLs, ...) for
/// requests that aren't matched against `routes.yml` by path/prefix
/// the way proxied requests are: `/auth`, `/logout`, and error pages.
///
/// Deliberately excludes catch-all routes (an empty `vhost` list,
/// which `vhost_matches` alone treats as "matches everything") —
/// unlike proxying a specific path, there's no path here to break a
/// tie with, so including catch-alls would make the result depend on
/// routes.yml's ordering (whichever route — vhost-specific or
/// catch-all — happens to come first) rather than genuinely reflect
/// "does a vhost-scoped config exist for this host". No match already
/// correctly falls back to the global default via every
/// `RouteRule::resolved_*`/`*_enabled` method's own `.unwrap_or(...)`.
pub fn find_vhost_route<'a>(host: Option<&str>, routes: &'a [RouteRule]) -> Option<&'a RouteRule> {
    let host = host?;
    // Exact first, wildcard only as a fallback — same precedence
    // `build_route_order` applies to request routing. Resolving
    // vhost-level settings from a `*.example.com` route while requests
    // to that host are routed by an exact `example.com` one would be a
    // silent, hard-to-spot split.
    routes
        .iter()
        .find(|r| vhost_matches_exactly(Some(host), &r.vhost))
        .or_else(|| {
            routes
                .iter()
                .find(|r| !r.vhost.is_empty() && vhost_matches(Some(host), &r.vhost))
        })
}

/// Finds the route that should actually *serve* `path` on `host` —
/// unlike `find_vhost_route` (which deliberately excludes catch-all
/// routes to resolve vhost-level *settings*), this matches like real
/// request routing does: by path prefix, filtered to routes whose
/// `vhost` either matches `host` or is empty (a catch-all, matching
/// any host). Used by `render_error_page` to find the route backing
/// `logout_redirect_url`'s path — this exists as its own named,
/// tested function specifically because of a real bug this fixed:
/// matching by path prefix alone, with no vhost filtering at all,
/// meant that on a multi-vhost instance where more than one vhost has
/// its own route at the same prefix (e.g. every vhost's own "/"), the
/// *first one in routes.yml* would win regardless of which vhost the
/// current request was actually for — silently serving one vhost's
/// content (or, worse, a completely unrelated site's) on another
/// vhost's error/logout page.
/// Finds the route that should actually *serve* `path` on `host` —
/// used by `render_error_page` to find the route backing
/// `logout_redirect_url`'s path. Reuses `match_route` (the same
/// longest-prefix-first, root-goes-last ordering real request routing
/// uses via `match_route_idx`/`build_route_order`) rather than a
/// naive `path.starts_with(&r.prefix)` scan in list order — an
/// earlier version of this fix did exactly that naive scan, and while
/// it *did* fix the original bug (no vhost filtering at all), writing
/// real tests for it surfaced a subtler one: a plain first-match scan
/// lets a route's `/` prefix or an earlier-listed catch-all shadow a
/// more specific route like `/app`, depending purely on routes.yml's
/// ordering — inconsistent with how every other request actually
/// gets routed, and confusing to debug since it'd only misbehave for
/// specific orderings.
#[allow(dead_code)] // genuinely called (render_error_page -> auth(), registered via .to(auth) in main.rs) — the bin target's dead-code check can't prove reachability through actix's handler-wrapping indirection, even though the lib target's own check (satisfied by pub-ness, confirmed by tests_network/proxy.rs) shows no such warning
pub fn find_route_for_redirect_path<'a>(
    path: &str,
    host: Option<&str>,
    routes: &'a [RouteRule],
) -> Option<&'a RouteRule> {
    match_route(path, host, routes)
}

/// Extracts and normalizes the `Host` the request came in on, from
/// either the `Host` header or the request's connection info (which
/// also accounts for `X-Forwarded-Host` when actix is configured to
/// trust it). Returns `None` when no host is present at all, in which
/// case only vhost-less (catch-all) routes can match.
pub fn request_host(req: &HttpRequest) -> Option<String> {
    let host = req.connection_info().host().to_string();
    if host.is_empty() { None } else { Some(host) }
}

/// Finds the best route for `raw_path`/`host`.
///
/// Candidates are first narrowed to routes whose `vhost` matches the
/// request's `Host` header (or that have no `vhost` at all, i.e.
/// catch-all routes) — then, among those, the existing longest-prefix
/// rule picks the winner, in the precomputed order from
/// `init_routes_order` when available. A vhost-scoped route and a
/// catch-all route can share the same prefix: whichever is reached
/// first in prefix-length order wins, so put the more specific one
/// first in `routes.yml` if both could otherwise match.
/// Whether `routes[i]` is eligible on this pass — see
/// `match_route_idx` for what the two passes are.
///
/// Pass one accepts a route that names `host` literally, and a
/// catch-all (empty `vhost`). Catch-alls are deliberately kept in the
/// first pass rather than demoted alongside wildcards: they ranked
/// alongside exact routes before wildcards existed, and moving them
/// would silently change the behaviour of configurations written
/// before any of this.
///
/// Pass two accepts anything `vhost_matches` accepts, which adds
/// exactly the wildcard matches.
pub fn eligible_on_pass(host: Option<&str>, rule: &RouteRule, exact_pass: bool) -> bool {
    if exact_pass {
        rule.vhost.is_empty() || vhost_matches_exactly(host, &rule.vhost)
    } else {
        vhost_matches(host, &rule.vhost)
    }
}

/// Finds the route index serving `raw_path` on `host`.
///
/// Two passes over the precomputed order. The first considers only
/// routes naming `host` literally (plus catch-alls); the second adds
/// routes matching it through a `*.` pattern. A host named explicitly
/// anywhere in `routes.yml` therefore always wins over a pattern that
/// would also cover it — regardless of file order, prefix length, and
/// regardless of whether the pattern sits in a list that also contains
/// literal names.
///
/// That last point is why this is two passes rather than a sort key:
/// `["*.example.com", "example.com"]` is an exact match for
/// `example.com` and a wildcard match for `a.example.com`, so the
/// distinction only exists once the requested host is known.
pub fn match_route_idx(raw_path: &str, host: Option<&str>, routes: &[RouteRule]) -> Option<usize> {
    {
        let guard = ORDERED_ROUTE_IDX.load();
        if let Some(order) = guard.as_deref() {
            // The cache is only valid for the *exact* route table that
            // registered it. `ORDERED_ROUTE_IDX` is a single process-
            // global slot, so the test binary's modules (tests_network,
            // tests_e2e, …) all share it — and each `init_routes_order`
            // call from a different module's fixture overwrites the
            // previous one. The old check was `order.len() == routes.len()`
            // only, which let a 5-route table from one module be applied
            // to a *different* 5-route table from another module (same
            // length, different contents) — the root cause of the flaky
            // e2e failures when the full suite ran. The length check is
            // now paired with the caller's `Arc::as_ptr(&routes)` — but
            // `match_route_idx` doesn't receive the Arc, only the slice,
            // so we can't do that here. Instead, the registration site
            // stores the `Arc`'s allocation address alongside the order
            // (see `init_routes_order`), and the hit check below
            // compares against it. A slice that was never registered
            // (the common test case) simply falls through to the
            // rebuild below, which is cheap (tens of items, one sort).
            // In production `init_routes` is called once at startup on
            // the one table that serves traffic, so this is always a hit.
            if ORDERED_ROUTE_IDX_SRC.load(std::sync::atomic::Ordering::SeqCst)
                == routes.as_ptr() as usize
                && order.iter().all(|&i| i < routes.len())
            {
                for exact_pass in [true, false] {
                    for &i in order {
                        if eligible_on_pass(host, &routes[i], exact_pass)
                            && matches_route(raw_path, &routes[i])
                        {
                            return Some(i);
                        }
                    }
                }
                return None;
            }
        }
    }

    let idx = build_route_order(routes);
    for exact_pass in [true, false] {
        for &i in &idx {
            if eligible_on_pass(host, &routes[i], exact_pass) && matches_route(raw_path, &routes[i])
            {
                return Some(i);
            }
        }
    }
    None
}

#[allow(dead_code)] // same reason as find_route_for_redirect_path just above — genuinely used (by that same function), the bin target's check just can't prove it through actix's handler indirection
pub fn match_route<'a>(
    raw_path: &str,
    host: Option<&str>,
    routes: &'a [RouteRule],
) -> Option<&'a RouteRule> {
    match_route_idx(raw_path, host, routes).map(|i| &routes[i])
}
