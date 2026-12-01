use super::body::is_navigation;
use super::client::{
    check_static_auth, refresh_on_public_route, serve_static_file, validate_and_refresh,
};
use super::headers::{
    ResponseBody, UpstreamFailure, body_to_stream, check_backend_session, client_ip,
    incoming_to_boxbody, inject_header, is_hop_by_hop_header, is_secure_request,
    resolve_redirect_protect_response, strips_upstream_accept_encoding, upstream_failure,
    widen_boxbody,
};
use super::routes::{
    apply_custom_headers, apply_custom_headers_builder, apply_hidden_blocks, build_allow_header,
    build_regex_target, extract_username_for_tags, find_vhost_route, ip_allowed, is_login_page,
    is_method_allowed, login_page_redirect, login_page_redirect_target, match_route_idx,
    normalize_host, redirect_target_is_meaningful, request_host, resolve_tag_csrf_token,
    substitute_proxyauth_tags, target_authority_tampered, to_actix_status,
};
use crate::AppState;
use crate::config::config::BackendConfig;
use crate::config::config::BackendInput;
use crate::hyper_web::{
    Error, HttpRequest, HttpResponse, HttpResponseBuilder, error, http::StatusCode, http::header,
    web,
};
use crate::network::accesslog::LogContext;
use crate::network::loadbalancing::forward_failover;
use crate::network::shared_client::{
    ClientOptions, get_or_build_client, get_or_build_client_proxy,
};
use crate::token::csrf::{fix_mime_actix, inject_csrf_token, validate_csrf_token};
use crate::token::security::apply_filters_regex_allow_only;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Bytes;
use hyper::header::USER_AGENT;
use hyper::{Method, Request, Uri};
use std::net::IpAddr;
use std::str::FromStr;
use tokio::time::timeout;
use tracing::warn;
/// How a signed-in visitor's response may be cached.
///
/// A page has to be revalidated: served from the browser's cache it
/// never reaches ProxyAuth, so the session could not be renewed on it —
/// and a shared cache must not keep it at all. Everything else (scripts,
/// stylesheets, images, fonts, API answers) keeps the route's own
/// caching, downgraded from `public` to `private` so a CDN or a company
/// proxy does not serve one signed-in visitor's file to the next.
/// Applying `no-cache` to every asset, as this used to, emptied the
/// browser cache of anyone signed in.
pub fn signed_in_cache_policy(req: &HttpRequest, resp: &mut HttpResponse) {
    // What counts as a page: an HTML document, a response that does not
    // say what it is — the browser will sniff it, so treat it as one —
    // or a browser navigation, whatever the backend labelled it.
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase());
    let is_page = match content_type.as_deref() {
        None => true,
        Some(v) => {
            v.starts_with("text/html")
                || v.starts_with("application/xhtml+xml")
                || is_navigation(req)
        }
    };

    let current = resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    // A stricter policy already set by the route (`cache: false`) stands.
    if current.as_deref().is_some_and(|v| v.contains("no-store")) {
        return;
    }

    let headers = resp.headers_mut();

    if is_page {
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("private, no-cache"),
        );
        headers.remove(header::EXPIRES);
        return;
    }

    let Some(current) = current else {
        return;
    };
    if !current.contains("public") {
        return;
    }

    let private = current.replacen("public", "private", 1);
    match header::HeaderValue::from_str(&private) {
        Ok(value) => {
            headers.insert(header::CACHE_CONTROL, value);
            headers.remove(header::EXPIRES);
        }
        Err(e) => warn!("could not mark a signed-in response private: {e}"),
    }
}

pub async fn global_proxy_inner(
    req: HttpRequest,
    body: web::Bytes,
    data: web::Data<AppState>,
) -> Result<HttpResponse, Error> {
    // Checked before anything else — including CORS preflight — so a
    // known-abusive IP never gets any response beyond a flat 403,
    // regardless of which route or method it's trying.
    if let Some(ip) = client_ip(&req, &data.config) {
        if data.ip_blocklist.load().iter().any(|net| net.contains(&ip)) {
            warn!(
                "{} 403 {} {} — blocked by ip_blocklist",
                ip,
                req.method(),
                req.path()
            );
            return Ok(HttpResponse::Forbidden()
                .append_header(("server", "ProxyAuth"))
                .body("403 Forbidden"));
        }
    }

    // ACME HTTP-01 challenge responses — checked ahead of everything
    // else (auth, CSRF, normal routing) so an in-flight certificate
    // renewal is never blocked by unrelated route config. Only ever
    // matches while `acme::renew_certificate` has actually published
    // something for this exact (vhost, token) pair — see
    // `acme::challenge`'s module doc comment for why this is a
    // separate overlay rather than a real routes.yml entry.
    if req.method() == crate::hyper_web::http::Method::GET {
        if let Some(token) = crate::acme::challenge::extract_token(req.path()) {
            let host = req.connection_info().host().to_string();
            let vhost = normalize_host(&host);
            if let Some(key_authorization) = crate::acme::challenge::lookup(&vhost, token) {
                return Ok(HttpResponse::Ok()
                    .content_type("application/octet-stream")
                    .body(key_authorization));
            }
        }
    }

    // `redirect_protect` — maintenance-mode gate, see
    // `RedirectProtectConfig`'s own doc comment for the full
    // semantics. Checked ahead of everything else below (OIDC
    // discovery, normal routing, auth) so a matched visitor never
    // reaches any of it — but after IP blocklisting and ACME above,
    // since a certificate renewal must never be blocked by this, and
    // a genuinely blocklisted IP should still just get a flat 403
    // rather than seeing a maintenance page.
    if let Some(rule) = find_vhost_route(request_host(&req).as_deref(), &data.routes.routes) {
        if let Some(rp) = &rule.redirect_protect {
            // Fails *closed*: a visitor whose IP couldn't be
            // determined at all is treated the same as one that's
            // simply not on `allow_ip` — redirected, not let through.
            // The entire point of this gate is "only these IPs get
            // normal access"; silently allowing an unidentifiable
            // visitor through would contradict that.
            let is_allowed = client_ip(&req, &data.config).is_some_and(|ip| {
                // `redirect_protect_url_ips` only ever has an entry
                // for a route that configured `allow_url_ips`/
                // `deny_url_ips` at all — everything else here reduces
                // to exactly the pre-existing `allow_ip`-only check.
                let (url_allow, url_deny) = data
                    .redirect_protect_url_ips
                    .get(&rule.redirect_protect_route_key())
                    .map(|entry| entry.value().clone())
                    .unwrap_or_default();

                // Deny wins, unconditionally — checked first, same
                // discipline `is_ip_allowed`'s own deny-before-allow
                // ordering already uses elsewhere in this codebase.
                if url_deny.iter().any(|net| net.contains(&ip)) {
                    return false;
                }
                rp.allow_ip_compiled.iter().any(|net| net.contains(&ip))
                    || url_allow.iter().any(|net| net.contains(&ip))
            });
            if !is_allowed {
                return Ok(resolve_redirect_protect_response(rp, &req, &body, &data).await);
            }

            // Path-scoped session gates, layered on top of the IP
            // check above — a request already past `is_allowed` still
            // has to prove its session is actually valid, for every
            // `paths` rule whose regex matches this
            // specific path. Delegated to the backend itself via
            // `check_backend_session`, rather than checked against
            // ProxyAuth's own `session_token` — this way it works
            // regardless of what the backend's own auth scheme
            // actually is, including on an `oidc:`-enabled vhost where
            // ProxyAuth's own session cookie isn't the authority to
            // begin with.
            let request_path = req.uri().path();
            for pp in &rp.paths {
                // `regex` matches and no `exclude` does.
                if !pp.applies_to(request_path) {
                    continue;
                }
                // A `paths` entry with `hidden_blocks` configured
                // doesn't gate the whole path — its check is deferred
                // entirely to `apply_hidden_blocks`, run against the
                // actual response once the request has already gone
                // through. Redirecting/blocking here would mean the
                // page never gets far enough to have anything for
                // `hidden_blocks` to act on in the first place.
                if !pp.hidden_blocks.is_empty() {
                    continue;
                }
                let session_valid = check_backend_session(
                    &rule.target,
                    &pp.check_path,
                    pp.type_return,
                    pp.expected_status,
                    pp.expected_field.as_deref(),
                    pp.expected_value.as_deref(),
                    &req,
                    &data,
                )
                .await;
                if !session_valid {
                    if let Some(location) = &rp.redirect_url {
                        return Ok(HttpResponse::SeeOther()
                            .append_header(("server", "ProxyAuth"))
                            .append_header(("location", location.as_str()))
                            .finish());
                    }
                    return Ok(resolve_redirect_protect_response(rp, &req, &body, &data).await);
                }
            }
        }
    }

    // OIDC provider endpoints — same interception style as the ACME
    // block above, checked ahead of normal routing. Only matches on a
    // vhost that actually has `oidc:` configured on at least one of
    // its routes; every other vhost's traffic falls through to
    // normal routing unaffected, even if a request happens to hit
    // these exact paths. Full flow: discovery/jwks (read-only) below,
    // then `/oidc/authorize` (browser-facing) and `POST /oidc/token`
    // (server-to-server) further down, `/oidc/userinfo` alongside
    // discovery/jwks since it's also Bearer-token-only with no
    // session/browser involvement.
    if req.method() == crate::hyper_web::http::Method::GET {
        let path = req.path();
        if path == "/.well-known/openid-configuration" || path == "/oidc/jwks.json" {
            if let Some(host) = request_host(&req) {
                if let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes) {
                    if rule.oidc.is_some() {
                        let issuer = format!("https://{host}");
                        let mut resp = if path == "/oidc/jwks.json" {
                            crate::proto::oidc_provider::discovery::jwks_handler()
                        } else {
                            crate::proto::oidc_provider::discovery::discovery_handler(&issuer)
                        };
                        apply_custom_headers(&mut resp, rule);
                        return Ok(resp);
                    }
                }
            }
        }

        // `/oidc/userinfo` — Bearer-token-only, no browser/session
        // involvement, so (unlike `/oidc/authorize`) it can be dispatched
        // inline here the same way discovery/JWKS are, rather than
        // needing its own block below.
        if path == "/oidc/userinfo" {
            if let Some(host) = request_host(&req) {
                if let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes) {
                    if rule.oidc.is_some() {
                        let mut resp = crate::proto::oidc_provider::userinfo::userinfo_handler(
                            req.clone(),
                            data.clone(),
                        )
                        .await;
                        apply_custom_headers(&mut resp, rule);
                        return Ok(resp);
                    }
                }
            }
        }

        // `/oidc/end-session` — RP-Initiated Logout, also Bearer/query-only,
        // no request body needed, dispatched inline the same way.
        if path == "/oidc/end-session" {
            if let Some(host) = request_host(&req) {
                if let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes) {
                    if rule.oidc.is_some() {
                        let mut resp = crate::proto::oidc_provider::logout::end_session_handler(
                            req.clone(),
                            data.clone(),
                        )
                        .await;
                        apply_custom_headers(&mut resp, rule);
                        return Ok(resp);
                    }
                }
            }
        }
    }

    // `/oidc/authorize` needs the full request (query params, request
    // body, session cookie/Authorization header) rather than just the
    // path, so it's handled by its own function instead of inline
    // here — but the vhost-has-oidc-configured gate is checked first,
    // the same way, so a vhost without `oidc:` is completely
    // unaffected even if something on it happens to be named
    // `/oidc/authorize`.
    //
    // Unlike discovery/JWKS/userinfo/end-session above, this checks
    // *both* GET (the browser landing here from the relying party)
    // and POST (the login form `/oidc/authorize` itself renders submitting
    // back to this same URL — see `authorize::render_login_form`) —
    // it can't live inside the GET-only block above for that reason.
    if req.path() == "/oidc/authorize"
        && (req.method() == crate::hyper_web::http::Method::GET
            || req.method() == crate::hyper_web::http::Method::POST)
    {
        if let Some(host) = request_host(&req) {
            if let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes) {
                if rule.oidc.is_some() {
                    let mut resp = crate::proto::oidc_provider::authorize::authorize_handler(
                        req.clone(),
                        body,
                        data.clone(),
                    )
                    .await;
                    apply_custom_headers(&mut resp, rule);
                    return Ok(resp);
                }
            }
        }
    }

    // `POST /token` — server-to-server, called by the relying party
    // directly (never via the browser), so there's no return_to/login
    // detour to consider here the way `/oidc/authorize` has. Same
    // oidc-configured-vhost gate as every other interception in this
    // block.
    if req.method() == crate::hyper_web::http::Method::POST && req.path() == "/oidc/token" {
        if let Some(host) = request_host(&req) {
            if let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes) {
                if rule.oidc.is_some() {
                    let mut resp = crate::proto::oidc_provider::token::token_handler(
                        req.clone(),
                        body,
                        data.clone(),
                    )
                    .await;
                    apply_custom_headers(&mut resp, rule);
                    return Ok(resp);
                }
            }
        }
    }

    if req.method() == crate::hyper_web::http::Method::OPTIONS {
        // The OIDC provider's own discovery/JWKS documents are meant
        // to be publicly, universally fetchable — see
        // `proto::oidc_provider::discovery`'s own reasoning for why
        // their actual GET responses always carry
        // `Access-Control-Allow-Origin: *` unconditionally, regardless
        // of this vhost's own `cors_origins` allow-list. This preflight
        // handler didn't know about that special case at all: it
        // checked every path against the same vhost-wide allow-list,
        // rejecting a genuinely legitimate preflight from any caller
        // whose origin wasn't explicitly listed — exactly the callers
        // these two endpoints exist to serve.
        if req.path() == "/.well-known/openid-configuration" || req.path() == "/oidc/jwks.json" {
            if let Some(rule) = find_vhost_route(request_host(&req).as_deref(), &data.routes.routes)
            {
                if rule.oidc.is_some() {
                    return Ok(HttpResponse::Ok()
                        .insert_header((header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"))
                        .insert_header((header::ACCESS_CONTROL_ALLOW_METHODS, "GET, OPTIONS"))
                        .insert_header((
                            header::ACCESS_CONTROL_ALLOW_HEADERS,
                            "Authorization, Content-Type, Accept",
                        ))
                        .insert_header((header::ACCESS_CONTROL_MAX_AGE, "3600"))
                        .finish());
                }
            }
        }

        let origin_header = req.headers().get(header::ORIGIN);
        let origin = origin_header.and_then(|v| v.to_str().ok());
        let preflight_vhost_route =
            find_vhost_route(request_host(&req).as_deref(), &data.routes.routes);

        // A same-origin request must never be blocked by CORS — CORS
        // is fundamentally a *cross*-origin mechanism; enforcing it
        // against the origin a request is already legitimately coming
        // from was blocking a backend's own frontend from calling its
        // own API (browsers send `Origin` even for a same-origin
        // POST/PUT/DELETE, not just genuinely cross-origin ones), for
        // no security benefit — nothing was ever being protected
        // *from* the origin itself. Compares scheme too, not just
        // host: `Origin` embeds both, and a request actually arriving
        // over https shouldn't treat a same-host `http://` origin as
        // equivalent — those are different origins per the Fetch
        // spec's own definition, even though this vhost isn't
        // expected to ever legitimately see one in practice.
        let same_origin = origin
            .and_then(|o| request_host(&req).map(|h| (o, h)))
            .is_some_and(|(o, host)| {
                let expected_scheme = if is_secure_request(&req, &data.config) {
                    "https://"
                } else {
                    "http://"
                };
                o.strip_prefix(expected_scheme)
                    .map(|rest| rest.trim_end_matches('/').eq_ignore_ascii_case(&host))
                    .unwrap_or(false)
            });

        let allowed = preflight_vhost_route
            .and_then(|r| r.resolved_cors_origins(&data.config))
            .or(data.config.cors_origins.as_ref());
        let is_allowed = same_origin
            || match (origin, allowed) {
                (Some(o), Some(list)) => {
                    let origin_normalized = o.trim_end_matches('/');
                    list.iter()
                        .any(|allowed| allowed.trim_end_matches('/') == origin_normalized)
                }
                _ => false,
            };

        if let (Some(origin_str), true) = (origin, is_allowed) {
            return Ok(HttpResponse::Ok()
                .insert_header((header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_str))
                .insert_header((
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    "GET, HEAD, POST, PUT, DELETE, OPTIONS",
                ))
                .insert_header((
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "Authorization, Content-Type, Accept",
                ))
                .insert_header((header::ACCESS_CONTROL_MAX_AGE, "3600"))
                .finish());
        } else {
            return Ok(HttpResponse::Forbidden().body("CORS origin not allowed"));
        }
    }

    let path = req.path();
    let method = req.method().as_str();

    let ip = req
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "-".to_string());

    let user_agent = req
        .headers()
        .get("User-Agent")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("-");

    // UX: session_cookie mode only. If the visitor already has a valid
    // session and lands on the home page or wherever logout_redirect_url
    // points, skip straight into the app instead of showing that page as
    // if they were logged out — landing on a "logged out"/home page while
    // still actually authenticated is confusing. Any other path is left
    // completely untouched (still goes through normal routes.yml matching
    // below), so this only affects these two specific landing pages.
    //
    // No route has been matched yet at this point (that happens further
    // down) — find_vhost_route resolves this vhost's own
    // session_cookie/logout_redirect_url override, if routes.yml sets
    // one, the same way the auth flow itself does.
    let early_vhost_route = find_vhost_route(request_host(&req).as_deref(), &data.routes.routes);
    // SECURITY/CORRECTNESS: same gap as the two `required_login`
    // checks in `proxy_with_proxy`/`proxy_without_proxy` — this "skip
    // the logged-out landing page if there's already a session" check
    // was never meant to run at all on an oidc-enabled vhost (its
    // backend has its own, entirely separate session/landing-page
    // logic), but never had a code-level bypass added either. Left
    // unfixed: it ran for every "/" visit regardless, and its own
    // `existing_session_response` call can end up at
    // `render_error_page`, which requires the *global*
    // `logout_redirect_url` (a different setting from this vhost's
    // own `oidc.logout_redirect_uris`) to be configured — failing
    // with "logout_redirect_url is not configured" on a vhost that
    // was never meant to need it in the first place.
    let early_oidc_enabled = early_vhost_route.map(|r| r.oidc.is_some()).unwrap_or(false);
    let early_session_cookie_enabled = !early_oidc_enabled
        && early_vhost_route
            .map(|r| r.session_cookie_enabled(&data.config))
            .unwrap_or(data.config.session_cookie);
    // Only on the login page itself. This used to run on every "/" too,
    // which is right when the login form *is* the site root, but on a
    // site whose login page lives elsewhere (`/login`) it sent every
    // signed-in visitor of the public home page to `login_redirect_url`
    // — and showed an error page to anyone with an expired cookie.
    // `is_login_page` still resolves to "/" when no login page is
    // configured, so the historical layout keeps its behaviour.
    if early_session_cookie_enabled {
        if is_login_page(path, early_vhost_route, &data.config) {
            if let Some(resp) =
                crate::token::auth::existing_session_response(&req, &data, &ip).await
            {
                return Ok(resp);
            }
        }
    }

    data.stats.incr();

    let host = request_host(&req);
    if let Some(idx) = match_route_idx(path, host.as_deref(), &data.routes.routes) {
        // Lets the access-log and compression middlewares resolve this
        // route's settings without redoing the match themselves.
        LogContext::set_route(&req, idx);
        let rule = &data.routes.routes[idx];
        let has_ip_restriction =
            !rule.allow_ips_compiled.is_empty() || !rule.deny_ips_compiled.is_empty();
        if has_ip_restriction {
            let resolved_ip = client_ip(&req, &data.config);
            if !ip_allowed(resolved_ip, rule) {
                warn!(
                    "{} 403 {} {} {} — blocked by allow_ips/deny_ips on route \"{}\"",
                    resolved_ip
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    method,
                    path,
                    user_agent,
                    rule.prefix
                );
                return Ok(HttpResponse::Forbidden()
                    .append_header(("server", "ProxyAuth"))
                    .body("403 Forbidden"));
            }
        }

        // Public routes: a visitor who is signed in keeps their session
        // renewed while browsing, exactly as on protected routes.
        if !rule.required_login && rule.oidc.is_none() {
            refresh_on_public_route(&req, &data, rule).await;
        }

        let use_proxy = rule.proxy;
        if rule.static_path.is_some() {
            let ip_str = client_ip(&req, &data.config)
                .map(|i| i.to_string())
                .unwrap_or_else(|| "-".to_string());
            let (username, token_id) = match check_static_auth(&req, &data, rule, &ip_str).await {
                Ok(identity) => identity,
                Err(resp) => return Ok(resp),
            };
            // Same as the proxied-route handlers: publishes the resolved
            // identity for the access log's [username]/[tid] fields. Was
            // previously missing entirely on this path — static routes
            // correctly enforced `required_login`, but the resolved
            // identity never reached the access log, so it always showed
            // `-` regardless.
            LogContext::set_user(&req, &username, &token_id);
            if method != "GET" && method != "HEAD" {
                return Ok(HttpResponse::MethodNotAllowed()
                    .append_header(("server", "ProxyAuth"))
                    .append_header(("Allow", "GET, HEAD"))
                    .body("405 Method Not Allowed"));
            }
            let mut static_resp = serve_static_file(
                rule,
                path,
                data.config.cache_duration_secs,
                &req,
                &data,
                &ip_str,
            )
            .await;
            apply_custom_headers(&mut static_resp, rule);
            return Ok(static_resp);
        }
        if use_proxy {
            proxy_with_proxy(req, body, data, idx).await
        } else {
            proxy_without_proxy(req, body, data, idx).await
        }
    } else {
        // No ad-hoc line here any more: the access-log middleware logs
        // this 404 in the configured format, like everything else. That
        // is the point of the rework — not a fourth logger alongside
        // the others, but the removal of the ones that emitted
        // divergent formats on a subset of code paths.
        Ok(HttpResponse::NotFound()
            .append_header(("server", "ProxyAuth"))
            .body("404 Not Found"))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Proxy SOCKS/HTTP upstream proxy
// ─────────────────────────────────────────────────────────────────────────────
pub async fn proxy_with_proxy(
    req: HttpRequest,
    body: web::Bytes,
    data: web::Data<AppState>,
    route_idx: usize,
) -> Result<HttpResponse, Error> {
    let rule = &data.routes.routes[route_idx];

    let path = req.path();
    let ip = client_ip(&req, &data.config)
        .unwrap_or(IpAddr::from([127, 0, 0, 1]))
        .to_string();
    let method_str = req.method().as_str();

    let user_agent = req
        .headers()
        .get("User-Agent")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("-");

    let add_cors_headers = |resp: &mut HttpResponseBuilder, req: &HttpRequest| {
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            let origin_trimmed = origin.trim_end_matches('/');
            let is_allowed = rule
                .resolved_cors_origins(&data.config)
                .map(|list| {
                    list.iter()
                        .any(|allowed| allowed.trim_end_matches('/') == origin_trimmed)
                })
                .unwrap_or(false);
            if is_allowed {
                resp.insert_header((header::ACCESS_CONTROL_ALLOW_ORIGIN, origin));
                resp.insert_header((header::ACCESS_CONTROL_ALLOW_METHODS, req.method().as_str()));
                resp.insert_header((
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "Authorization, Content-Type, Accept",
                ));
                resp.insert_header((header::ACCESS_CONTROL_MAX_AGE, "3600"));
            }
        }
    };

    // ── ACL ─────────────────────────────────────────────────────────
    if let Some(status) = apply_filters_regex_allow_only(rule, &req, &body) {
        LogContext::set_error_detail(&req, "acl filter rejected");
        let mut resp = HttpResponse::build(status);
        resp.insert_header(("server", "ProxyAuth"));
        add_cors_headers(&mut resp, &req);
        warn!(
            "[{}] - {} {} {} {}",
            ip, path, method_str, "403 acl no match", user_agent
        );
        return Ok(resp.body("403 Forbidden"));
    }

    // ── Allow Method ───────────────────────────────────────────────────
    if !is_method_allowed(rule.allow_methods.as_deref(), method_str) {
        let allow = build_allow_header(rule.allow_methods.as_deref());
        LogContext::set_error_detail(&req, "method not allowed");
        let mut resp = HttpResponse::build(StatusCode::METHOD_NOT_ALLOWED);
        resp.insert_header(("Allow", allow));
        resp.insert_header(("server", "ProxyAuth"));
        add_cors_headers(&mut resp, &req);
        warn!(
            "[{}] - {} {} {} {}",
            ip, path, method_str, "405 method not allowed", user_agent
        );
        return Ok(resp.body("405 Method Not Allowed"));
    }

    // ── CSRF ────────────────────────────────────────────────────────────────
    // `rule.oidc.is_none()`: on an oidc-enabled vhost, the backend's
    // own frontend has no knowledge of ProxyAuth's CSRF mechanism at
    // all — it was never issued a ProxyAuth CSRF token, and never
    // will be. Without this gate, every state-changing request the
    // backend's own app makes to itself (through ProxyAuth) would be
    // rejected as an invalid CSRF request, breaking the backend
    // entirely rather than just the parts ProxyAuth itself handles.
    if rule.session_cookie_enabled(&data.config)
        && rule.csrf_enabled(&data.config)
        && rule.requires_csrf()
        && rule.oidc.is_none()
    {
        if !validate_csrf_token(req.method(), &req, &body, &data.config.secret) {
            LogContext::set_error_detail(&req, "invalid csrf token");
            let html = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>401 Unauthorized</title></head><body><h1>invalid csrf request</h1></body></html>"#;
            let mut resp = HttpResponse::build(StatusCode::UNAUTHORIZED);
            resp.insert_header(("server", "ProxyAuth"));
            resp.insert_header((header::CONTENT_TYPE, "text/html; charset=utf-8"));
            resp.insert_header((
                header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate, max-age=0",
            ));
            resp.insert_header(("Pragma", "no-cache"));
            resp.insert_header(("Expires", "0"));
            add_cors_headers(&mut resp, &req);
            warn!(
                "[{}] - {} {} {} {}",
                ip, path, method_str, "401 invalid csrf", user_agent
            );
            return Ok(resp.body(html));
        }
    }

    // ── URL TARGET ─────────────────────────────────────────
    let original_uri = req.uri();
    let path_no_query = original_uri.path();
    let prefix_norm = rule.prefix.trim_end_matches('/');
    let raw_forward = path_no_query
        .strip_prefix(prefix_norm)
        .unwrap_or(path_no_query);
    let cleaned_remainder = raw_forward.trim_start_matches('/').trim_end_matches('/');

    let forward_path = if !rule.secure_path {
        if rule.preserve_prefix {
            let p = path_no_query.trim_start_matches('/');
            if p.is_empty() {
                String::new()
            } else {
                format!("/{}", p)
            }
        } else {
            if cleaned_remainder.is_empty() {
                String::new()
            } else {
                format!("/{}", cleaned_remainder)
            }
        }
    } else {
        String::new()
    };

    let mut target_url = if let Some(re) = &rule.regex_compiled {
        if rule.target.contains('{') {
            let rewritten = build_regex_target(re, &rule.target, path_no_query);
            if target_authority_tampered(&rule.target, &rewritten) {
                warn!(
                    "[{}] {} {} 502 blocked: regex capture on route \"{}\" tried to change the target host ({} -> {})",
                    ip, path, method_str, rule.prefix, rule.target, rewritten
                );
                return Ok(HttpResponse::BadGateway()
                    .append_header(("server", "ProxyAuth"))
                    .body("502 Bad Gateway"));
            }
            rewritten
        } else {
            let mut t = rule.target.trim_end_matches('/').to_string();
            t.push_str(path_no_query);
            t
        }
    } else {
        let mut t = rule.target.trim_end_matches('/').to_string();
        t.push_str(&forward_path);
        t
    };
    if let Some(q) = original_uri.query() {
        if target_url.contains('?') {
            target_url.push('&');
        } else {
            target_url.push('?');
        }
        target_url.push_str(q);
    }
    // `ws://`/`wss://` targets (forward_websocket) map to http/https for
    // ordinary requests on the same route.
    let full_url = crate::network::websocket::normalize_target_url(target_url);

    let client = get_or_build_client_proxy(
        ClientOptions {
            use_proxy: true,
            proxy_addr: Some(rule.proxy_config.clone()),
            use_cert: false,
            cert_path: None,
            key_path: None,
        },
        &data.config,
    );

    let uri = Uri::from_str(&full_url)
        .map_err(|e| error::ErrorBadRequest(format!("Invalid proxy URI: {}", e)))?;

    // ── Auth ────────────────────────────────────────────────────
    // SECURITY/CORRECTNESS: `oidc:` means this vhost's backend makes
    // its own auth decision via the token it receives from the OIDC
    // flow — ProxyAuth's own required_login/session enforcement was
    // always meant to step aside entirely here (see `RouteRule::oidc`'s
    // own doc comment), but this specific check never actually had a
    // code-level bypass added for it, only the 5 dedicated OIDC
    // endpoints did. Left unfixed, this was reachable even on an
    // oidc-enabled vhost, and its own root-path redirect below could
    // self-loop when `login_redirect_url` isn't configured (defaults
    // to "/", redirecting "/" to "/" — exactly what it looks like).
    let (username, token_id) = if rule.required_login && rule.oidc.is_none() {
        let token_header = req
            .headers()
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .or_else(|| {
                if !is_secure_request(&req, &data.config) {
                    return None;
                }
                crate::network::proxy::request_cookie(&req, "session_token")
            });

        let Some(token_header) = token_header else {
            if let Some(target) = login_page_redirect_target(&req, rule, &data.config) {
                LogContext::set_error_detail(&req, "no session, sent to redirect_login_url");
                return Ok(login_page_redirect(target, false));
            }
            let mut resp = HttpResponse::Unauthorized();
            resp.append_header(("server", "ProxyAuth"));
            add_cors_headers(&mut resp, &req);
            return Err(error::InternalError::from_response("Missing token", resp.finish()).into());
        };

        let (username, token_id, _expiry) =
            match validate_and_refresh(&req, &data, rule, token_header, &ip).await {
                Ok(result) => result,
                Err(_err) => {
                    warn!(
                        "[{}] {} {} 401 Unauthorized token attempt {} {}",
                        ip, path, method_str, user_agent, _err
                    );
                    if let Some(target) = login_page_redirect_target(&req, rule, &data.config) {
                        LogContext::set_error_detail(
                            &req,
                            "expired or invalid session, sent to redirect_login_url",
                        );
                        return Ok(login_page_redirect(target, true));
                    }
                    let mut resp = HttpResponse::Unauthorized();
                    resp.append_header(("server", "ProxyAuth"));
                    resp.append_header((
                        "Set-Cookie",
                        "session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
                    ));
                    if req.uri() != "/" && req.uri() != "" {
                        resp.append_header(("location", "/"));
                    }
                    add_cors_headers(&mut resp, &req);
                    return Ok(resp.body("401 Unauthorized"));
                }
            };

        // Single source of truth for "does this username get through
        // this route" — see `AppConfig::route_access_decision`. Also
        // what `proxyauth routes-audit`/`check-access` call, so that
        // tool can never silently disagree with what's enforced here.
        //
        // `rule.oidc.is_none()`: on an oidc-enabled vhost,
        // `required_login` was already bypassed above, leaving
        // `username` empty — checking that empty username against
        // `allow_users`/`allow_groups`/`allow_roles` here would reject
        // every single request regardless of who the backend's own
        // OIDC-based auth actually let through, since ProxyAuth itself
        // never resolved a real username to check in the first place.
        if rule.oidc.is_none()
            && !data
                .config
                .route_access_decision(rule, &username)
                .is_allowed()
        {
            // Signed in, but not allowed on this route: a real 403. Not a
            // redirect to the login page — signing in again cannot change
            // the answer, and a login page that forwards signed-in
            // visitors would bounce straight back here.
            warn!(client_ip = %ip, username = %username, path = %forward_path, target = %full_url, "This username is not authorized to access");
            LogContext::set_error_detail(&req, "signed in but not allowed on this route");
            let mut resp = HttpResponse::Forbidden();
            resp.append_header(("server", "ProxyAuth"));
            add_cors_headers(&mut resp, &req);
            return Ok(resp.body("403 Forbidden"));
        }

        // SECURITY/CORRECTNESS: `login_redirect_url` defaults to "/"
        // when unconfigured — without this check, an authenticated
        // visitor hitting "/" on a vhost that never set its own
        // `login_redirect_url` gets redirected to "/", which redirects
        // to "/", forever (`NS_ERROR_REDIRECT_LOOP` in the browser).
        // Redirecting only when there's genuinely somewhere else to
        // go turns "misconfigured" into "just proxies '/' through
        // normally" instead of a hard failure.
        // The route's own `login_redirect_url` (inherited from its
        // `vhosts:` group), then the global one — this used to read the
        // global value only, so a per-vhost setting was ignored here.
        let redirect_target = rule
            .resolved_login_redirect_url(&data.config)
            .unwrap_or("/");
        let on_login_page = req.uri() == "" || is_login_page(req.path(), Some(rule), &data.config);
        if on_login_page && req.path() == "/" && redirect_target_is_meaningful(redirect_target) {
            return Ok(HttpResponse::SeeOther()
                .append_header(("server", "ProxyAuth"))
                .append_header(("location", redirect_target))
                .finish());
        }

        (username, token_id)
    } else {
        (String::new(), String::new())
    };

    // Publishes the resolved identity for the access log's [username]
    // and [token-id] placeholders. Takes and releases `extensions_mut`
    // inside its own body — the `RefMut` must not be held across an
    // `.await`, or the next borrow panics.
    LogContext::set_user(&req, &username, &token_id);

    // ── Build hyper request ────────────────────────────────────
    // Resolved once, ahead of the header loop. Without this, the
    // `compression` block would look like it does nothing on proxied
    // routes: the client's `Accept-Encoding` is relayed to the backend
    // verbatim, the backend compresses first, and the compression
    // middleware then (correctly) refuses to re-encode a body that
    // already carries a `Content-Encoding`. Asking upstream for
    // `identity` is what lets ProxyAuth apply the configured algorithm
    // and level itself — nginx's `proxy_set_header Accept-Encoding ""`.
    let strip_accept_encoding = strips_upstream_accept_encoding(rule, &data.config);

    let hyper_method = Method::from_bytes(method_str.as_bytes()).unwrap_or(Method::GET);
    let mut request_builder = Request::builder().method(&hyper_method).uri(&uri);

    // SECURITY: hop-by-hop / connection-framing headers (RFC 9110 §7.6.1)
    // must never be relayed across a proxy boundary as-is. Forwarding them
    // verbatim (previously only `authorization`/`user-agent`/`x-user*` were
    // excluded) let a client's own Content-Length/Transfer-Encoding/TE/
    // Trailer/Upgrade/Keep-Alive/Proxy-* headers ride along with a request
    // whose body we always re-serialize as fixed-length — inconsistent
    // framing metadata is exactly the kind of thing that enables HTTP
    // request/response smuggling between two independent HTTP
    // implementations that disagree on how to interpret it. It also let a
    // client-supplied `Connection` header get copied here and then
    // *duplicated* by the `.header("Connection", "close")` call below,
    // since `http::request::Builder::header()` appends rather than
    // replaces.
    for (key, value) in req.headers() {
        let key_str = key.as_str();

        // Authorization is consumed by ProxyAuth only when the
        // route itself requires ProxyAuth authentication — and on an
        // oidc-enabled vhost, ProxyAuth never actually consumes it
        // for that purpose at all (see the `required_login` gate
        // above), regardless of what `required_login` is literally
        // set to, so it should always reach the backend transparently
        // there.
        if key_str == "authorization" && rule.required_login && rule.oidc.is_none() {
            continue;
        }

        // `is_hop_by_hop_header` existed and was documented, but was
        // never actually called — the SECURITY note above described a
        // fix that had only half landed. Without this test, a client's
        // own Content-Length / Transfer-Encoding / TE / Trailer /
        // Upgrade / Keep-Alive / Proxy-* headers were relayed verbatim
        // to the backend, alongside a body this proxy always
        // re-serializes as fixed-length. Two HTTP implementations
        // disagreeing on framing metadata is precisely what enables
        // request smuggling.
        // SECURITY: a client-supplied X-Forwarded-Host/X-Forwarded-Proto/
        // X-Real-IP/X-Forwarded-For must never reach the backend
        // unfiltered — `http::request::Builder::header()` appends
        // rather than replaces, so when `forward_proxy_headers` is on,
        // failing to exclude these here would have sent the backend
        // *two* values for the same header (the client's own,
        // potentially spoofed one, immediately followed by ProxyAuth's
        // trusted one) rather than replacing it outright. Excluded
        // unconditionally, not just when `forward_proxy_headers` is
        // on: even with it off, a backend that naively trusts these
        // headers shouldn't be able to be fed an attacker-chosen IP
        // or host through ProxyAuth by simply asking.
        if !is_hop_by_hop_header(key_str)
            && key_str != "user-agent"
            && key_str != "x-user"
            && key_str != "x-user-roles"
            && key_str != "x-groups"
            && key_str != "x-user-groups"
            && key_str != "x-forwarded-host"
            && key_str != "x-forwarded-proto"
            && key_str != "x-real-ip"
            && key_str != "x-forwarded-for"
            // `host` is excluded from the copy-through only when
            // `forward_proxy_headers` is on — the existing, unchanged
            // default behavior (copy the client's own Host through
            // as-is) is preserved for every route that doesn't opt
            // into this, so this doesn't silently change what backends
            // already receive today. When it *is* on, `host` is set
            // explicitly and deliberately further below instead — see
            // that block's own comment for why it still needs
            // excluding here (same append-not-replace reasoning as the
            // four `X-Forwarded-*`/`X-Real-IP` headers above).
            // `content-encoding` describes the body as it was actually
            // received. actix may have decoded the payload before it
            // reached this handler, so relaying the client's original
            // header would announce an encoding the body no longer
            // carries and the backend would fail to decode it. This is
            // what made `git clone` fail: git sends its upload-pack
            // request gzipped, Forgejo got the header without the gzip
            // and answered 500. Same discipline already applied to
            // `content-length` via `is_hop_by_hop_header`.
            && key_str != "content-encoding"
            && !(rule.forward_proxy_headers_enabled() && key_str == "host")
            && !(strip_accept_encoding && key_str == "accept-encoding")
        {
            // Same `http` 1.x types on both sides: the name and value move
            // across as-is (a reference-count bump), with no re-parsing.
            if let Some(h) = request_builder.headers_mut() {
                h.append(key.clone(), value.clone());
            }
        }
    }

    if strip_accept_encoding {
        request_builder = request_builder.header(hyper::header::ACCEPT_ENCODING, "identity");
    }

    // Standard reverse-proxy headers — see `RouteRule::forward_proxy_headers`'s
    // own doc comment. `X-Real-IP`/`X-Forwarded-For` are built from
    // `ip`, ProxyAuth's own already-resolved and trusted client IP
    // (`client_ip`, which itself respects `trust_proxy_forward_for`),
    // never copied from anything the client sent directly.
    if rule.forward_proxy_headers_enabled() {
        if let Some(original_host) = request_host(&req) {
            // Explicit `Host` too, matching the nginx
            // `proxy_set_header Host $host;` idiom this setting is
            // meant to replace — real end-to-end testing (a raw TCP
            // listener, no HTTP library on the receiving end to
            // introduce any ambiguity) confirmed hyper genuinely
            // respects an explicitly-set Host header rather than
            // silently overriding it with the connection target, so
            // this reaches the backend exactly as set here.
            if let Ok(hv) = hyper::header::HeaderValue::from_str(&original_host) {
                request_builder = request_builder.header("Host", hv);
            }
            if let Ok(hv) = hyper::header::HeaderValue::from_str(&original_host) {
                request_builder = request_builder.header("X-Forwarded-Host", hv);
            }
        }
        let proto = if is_secure_request(&req, &data.config) {
            "https"
        } else {
            "http"
        };
        request_builder = request_builder.header("X-Forwarded-Proto", proto);
        if let Ok(hv) = hyper::header::HeaderValue::from_str(&ip) {
            request_builder = request_builder.header("X-Real-IP", hv);
        }
        if let Ok(hv) = hyper::header::HeaderValue::from_str(&ip) {
            request_builder = request_builder.header("X-Forwarded-For", hv);
        }
    }

    request_builder = request_builder
        .header("Connection", "close")
        .header(USER_AGENT, user_agent);
    request_builder = inject_header(request_builder, &username, &data.config);

    let hyper_req = if hyper_method == Method::GET || hyper_method == Method::HEAD {
        match request_builder.body(Empty::<Bytes>::new().boxed()) {
            Ok(req) => req,
            Err(e) => {
                warn!(client_ip = %ip, target = %full_url, "Request build failed (GET): {}", e);
                let mut resp = HttpResponse::InternalServerError();
                resp.append_header(("server", "ProxyAuth"));
                add_cors_headers(&mut resp, &req);
                return Ok(resp.finish());
            }
        }
    } else {
        match request_builder.body(Full::new(body.clone()).boxed()) {
            Ok(req) => req,
            Err(e) => {
                warn!(client_ip = %ip, target = %full_url, "Request build failed: {}", e);
                let mut resp = HttpResponse::InternalServerError();
                resp.append_header(("server", "ProxyAuth"));
                add_cors_headers(&mut resp, &req);
                return Ok(resp.finish());
            }
        }
    };

    // ── send upstream ───────────────────────────────────────────────
    // ── Backend cache (`cache_backend`) ─────────────────────────────
    let mut hyper_req = hyper_req;
    let (cached_response, cache_pending) = match crate::network::backend_cache::begin(
        rule,
        hyper_req.method(),
        hyper_req.headers(),
        &full_url,
        data.config.backend_timeout_duration(),
    )
    .await
    {
        crate::network::backend_cache::Step::Hit(r) => (Some(r), None),
        crate::network::backend_cache::Step::Fetch(p) => {
            for (name, value) in p.conditional_headers() {
                hyper_req.headers_mut().insert(name, value);
            }
            (None, Some(p))
        }
        crate::network::backend_cache::Step::Off => (None, None),
    };

    let response_result: hyper::Response<ResponseBody> = if let Some(r) = cached_response {
        r
    } else if !rule.backends.is_empty() {
        let backends: Vec<BackendConfig> = rule
            .backends
            .iter()
            .map(|b| match b {
                BackendInput::Simple(url) => BackendConfig {
                    url: url.clone(),
                    weight: 1,
                },
                BackendInput::Detailed(cfg) => cfg.clone(),
            })
            .collect();

        // Uniquely identifies this route for the sticky-backend cache —
        // see `forward_failover`'s doc comment. `vhost` alone isn't
        // enough (a vhost can have many routes), `prefix` alone isn't
        // enough either (two different vhosts can both have a route at
        // the same prefix) — the pair together is exactly what
        // `routes.yml` itself uses to distinguish routes.
        let route_key = format!("{}|{}", rule.vhost.join(","), rule.prefix);
        widen_boxbody(
            forward_failover(hyper_req, &backends, Some(&rule.proxy_config), &route_key)
                .await
                .map_err(|e| {
                    warn!(client_ip = %ip, target = %full_url, "Failover failed: {}", e);
                    error::ErrorBadGateway("502 Bad Gateway")
                })?,
        )
    } else {
        match timeout(
            data.config.backend_timeout_duration(),
            client.request(hyper_req),
        )
        .await
        {
            Ok(Ok(res)) => incoming_to_boxbody(res),
            Ok(Err(e)) => {
                warn!(client_ip = %ip, target = %full_url, "Upstream error: {}", e);
                return Ok(upstream_failure(UpstreamFailure::Unreachable, |r| {
                    add_cors_headers(r, &req)
                }));
            }
            Err(e) => {
                warn!(client_ip = %ip, target = %full_url, "Timeout error: {}", e);
                return Ok(upstream_failure(UpstreamFailure::Timeout, |r| {
                    add_cors_headers(r, &req)
                }));
            }
        }
    };
    let response_result = match cache_pending {
        Some(p) => p.finish(response_result).await,
        None => response_result,
    };

    let status = response_result.status();
    // Logged, not replaced. Substituting a bare 500 for the backend's
    // real status and body leaves an operator with the one thing that
    // cannot be diagnosed: a `server: ProxyAuth` 500 with
    // `content-length: 0` is indistinguishable from a fault in the
    // proxy itself, which is exactly how the git-upload-pack failure
    // above stayed invisible.
    if status.is_server_error() {
        warn!(client_ip = %ip, target = %full_url, "Upstream returned server error: {}", status);
    }

    let mut client_resp = HttpResponse::build(to_actix_status(status));

    for (key, value) in response_result.headers() as &hyper::HeaderMap {
        let k = key.as_str();
        // Hop-by-hop headers are per-connection and must not be
        // forwarded to the client (RFC 9110 §7.6.1). Letting the
        // upstream's `connection`, `transfer-encoding`,
        // `content-length` or `keep-alive` through means the backend
        // dictates the framing of a connection it is not part of,
        // which is the classic source of response desynchronisation
        // and request smuggling. The request-building paths in this
        // file already filter these through `is_hop_by_hop_header`;
        // the response paths did not, which was an asymmetry rather
        // than a decision. actix recomputes the framing headers it
        // needs from the body it is actually sending.
        //
        // `content-length` is the same deliberate exception as in
        // `proxy_without_proxy`: on HEAD the body is empty, so actix
        // would emit 0, but the client is entitled to the length the
        // matching GET would have returned. Kept identical here so the
        // two proxy paths do not answer HEAD differently.
        let keep_head_content_length =
            method_str.eq_ignore_ascii_case("HEAD") && k.eq_ignore_ascii_case("content-length");
        if is_hop_by_hop_header(k) && !keep_head_content_length {
            continue;
        }

        if k != "user-agent" && k != "authorization" && k != "server" {
            if let Some(h) = client_resp.headers_mut() {
                h.append(key.clone(), value.clone());
            }
        }
    }

    let (resp_parts, resp_body) = response_result.into_parts();
    let headers: hyper::HeaderMap = resp_parts.headers;

    // `streaming` is a request, not a guarantee: the three mechanisms
    // below rewrite the whole body and therefore need it in full, so
    // any of them being active on this route wins and the response is
    // buffered as before. `validate_streaming_on_routes` reports that
    // contradiction at startup.
    let rewrites_body = rule.tag_proxyauth_enabled()
        || rule.has_hidden_blocks()
        || (rule.session_cookie_enabled(&data.config)
            && rule.csrf_enabled(&data.config)
            && rule.oidc.is_none());

    if rule.streaming_enabled() && !rewrites_body && !method_str.eq_ignore_ascii_case("HEAD") {
        if rule.cache_enabled() {
            let max_age = rule
                .cache_duration_secs
                .unwrap_or(data.config.cache_duration_secs);
            client_resp.insert_header((
                header::CACHE_CONTROL,
                format!("public, max-age={}", max_age),
            ));
        } else {
            client_resp.insert_header((
                header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate, max-age=0",
            ));
            client_resp.insert_header(("Pragma", "no-cache"));
            client_resp.insert_header(("Expires", "0"));
        }

        add_cors_headers(&mut client_resp, &req);
        fix_mime_actix(req.uri().path(), &mut client_resp, to_actix_status(status));
        apply_custom_headers_builder(&mut client_resp, rule);
        client_resp.append_header(("server", "ProxyAuth"));

        return Ok(client_resp.streaming(body_to_stream(resp_body)));
    }

    let mut body_bytes: Bytes = resp_body
        .collect()
        .await
        .map_err(|e| {
            warn!(client_ip = %ip, target = %full_url, "Body read error: {}", e);
            let mut resp = HttpResponse::InternalServerError();
            resp.append_header(("server", "ProxyAuth"));
            add_cors_headers(&mut resp, &req);
            error::InternalError::from_response("500 Internal Server Error", resp.finish())
        })?
        .to_bytes();

    // ── Cache policy ────────────────────────────────────────────────
    if rule.cache_enabled() {
        let max_age = rule
            .cache_duration_secs
            .unwrap_or(data.config.cache_duration_secs);
        let cc = format!("public, max-age={}", max_age);
        client_resp.insert_header((header::CACHE_CONTROL, cc));
    } else {
        // Deliberately NOT touching Content-Type here — it's already
        // been forwarded from the upstream's real response headers a
        // few lines up. Forcing it to text/html regardless of what the
        // response actually is (JSON, an image, anything else) would
        // corrupt every non-HTML response on a route with cache: false.
        client_resp.insert_header((
            header::CACHE_CONTROL,
            "no-store, no-cache, must-revalidate, max-age=0",
        ));
        client_resp.insert_header(("Pragma", "no-cache"));
        client_resp.insert_header(("Expires", "0"));
    }

    // `rule.oidc.is_none()`: no point rewriting the backend's own
    // response body looking for `{{ csrf_token }}` tags it was never
    // going to contain — the backend doesn't speak ProxyAuth's own
    // templating on an oidc-enabled vhost, same reasoning as the CSRF
    // validation gate above.
    if rule.session_cookie_enabled(&data.config)
        && rule.csrf_enabled(&data.config)
        && rule.oidc.is_none()
    {
        if let Some((new_body, new_len)) =
            inject_csrf_token(&headers, &body_bytes, &data.config.secret)
        {
            body_bytes = new_body;
            client_resp.insert_header((header::CONTENT_LENGTH, new_len.to_string()));
        }
    }

    // `{{ username }}`/`{{ proxyauth_version }}`/`{{ proxyauth_id }}`
    // (and `{{ csrf_token }}` too, independent of whatever
    // session_cookie/csrf_token resolved to just above — tag_proxyauth
    // is its own, separate opt-in) — same tags as static files, now
    // also available in whatever HTML the backend itself returns, so
    // a target's own page can use them too, not just ProxyAuth's own
    // static content.
    if rule.tag_proxyauth_enabled() || rule.has_hidden_blocks() {
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if ct.to_ascii_lowercase().starts_with("text/html") {
            if let Ok(text) = String::from_utf8(body_bytes.to_vec()) {
                let username = extract_username_for_tags(&req, &data, &ip).await;
                let csrf_token = resolve_tag_csrf_token(rule, &data.config);
                let substituted = if rule.tag_proxyauth_enabled() {
                    substitute_proxyauth_tags(&text, username.as_deref(), csrf_token.as_deref())
                } else {
                    text
                };
                let substituted = apply_hidden_blocks(substituted, rule, &req, &data).await;
                let new_len = substituted.len();
                body_bytes = Bytes::from(substituted.into_bytes());
                client_resp.insert_header((header::CONTENT_LENGTH, new_len.to_string()));
            }
        }
    }

    add_cors_headers(&mut client_resp, &req);
    fix_mime_actix(req.uri().path(), &mut client_resp, to_actix_status(status));
    apply_custom_headers_builder(&mut client_resp, rule);
    Ok(client_resp
        .append_header(("server", "ProxyAuth"))
        .body(body_bytes))
}

// ─────────────────────────────────────────────────────────────────────────────
// Proxy direct (no upstream proxy)
// ─────────────────────────────────────────────────────────────────────────────
pub async fn proxy_without_proxy(
    req: HttpRequest,
    body: web::Bytes,
    data: web::Data<AppState>,
    route_idx: usize,
) -> Result<HttpResponse, Error> {
    let rule = &data.routes.routes[route_idx];

    let path = req.path();
    let ip = client_ip(&req, &data.config)
        .unwrap_or(IpAddr::from([127, 0, 0, 1]))
        .to_string();

    let method_str = req.method().as_str();

    let user_agent = req
        .headers()
        .get("User-Agent")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("-");

    let is_head = req.method() == crate::hyper_web::http::Method::HEAD;

    let add_cors_headers = |resp: &mut HttpResponseBuilder, req: &HttpRequest| {
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            let origin_trimmed = origin.trim_end_matches('/');

            let is_allowed = rule
                .resolved_cors_origins(&data.config)
                .map(|list| {
                    list.iter()
                        .any(|allowed| allowed.trim_end_matches('/') == origin_trimmed)
                })
                .unwrap_or(false);

            if is_allowed {
                resp.insert_header((header::ACCESS_CONTROL_ALLOW_ORIGIN, origin));

                resp.insert_header((
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    "GET, HEAD, POST, PUT, DELETE, OPTIONS",
                ));

                resp.insert_header((
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "Authorization, Content-Type, Accept",
                ));

                resp.insert_header((header::ACCESS_CONTROL_MAX_AGE, "3600"));
            }
        }
    };

    // ── ACL ─────────────────────────────────────────────────────────
    if let Some(status) = apply_filters_regex_allow_only(rule, &req, &body) {
        LogContext::set_error_detail(&req, "acl filter rejected");
        let mut resp = HttpResponse::build(status);

        resp.insert_header(("server", "ProxyAuth"));

        add_cors_headers(&mut resp, &req);

        warn!(
            "[{}] - {} {} {} {}",
            ip, path, method_str, "403 acl no match", user_agent
        );

        return Ok(resp.body("403 Forbidden"));
    }

    // ── Allow method ─────────────────────────────────────────────────
    if !is_method_allowed(rule.allow_methods.as_deref(), method_str) {
        let allow = build_allow_header(rule.allow_methods.as_deref());
        LogContext::set_error_detail(&req, "method not allowed");

        let mut resp = HttpResponse::build(StatusCode::METHOD_NOT_ALLOWED);

        resp.insert_header(("Allow", allow));
        resp.insert_header(("server", "ProxyAuth"));

        add_cors_headers(&mut resp, &req);

        warn!(
            "[{}] - {} {} {} {}",
            ip, path, method_str, "405 method not allowed", user_agent
        );

        return Ok(resp.body("405 Method Not Allowed"));
    }

    // ── CSRF ─────────────────────────────────────────────────────────
    if rule.session_cookie_enabled(&data.config)
        && rule.csrf_enabled(&data.config)
        && rule.requires_csrf()
        && rule.oidc.is_none()
    {
        if !validate_csrf_token(req.method(), &req, &body, &data.config.secret) {
            LogContext::set_error_detail(&req, "invalid csrf token");
            let html = r#"<!doctype html>
                <html lang="en">
                <head>
                <meta charset="utf-8">
                <title>401 Unauthorized</title>
                </head>
                <body>
                <h1>invalid csrf request</h1>
                </body>
                </html>"#;

            let mut resp = HttpResponse::build(StatusCode::UNAUTHORIZED);

            resp.insert_header(("server", "ProxyAuth"));
            resp.insert_header((header::CONTENT_TYPE, "text/html; charset=utf-8"));

            resp.insert_header((
                header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate, max-age=0",
            ));

            resp.insert_header(("Pragma", "no-cache"));
            resp.insert_header(("Expires", "0"));

            add_cors_headers(&mut resp, &req);

            warn!(
                "[{}] - {} {} {} {}",
                ip, path, method_str, "401 invalid csrf", user_agent
            );

            return Ok(resp.body(html));
        }
    }

    // ── Build URL target ─────────────────────────────────────────────
    let original_uri = req.uri();
    let path_no_query = original_uri.path();

    let prefix_norm = rule.prefix.trim_end_matches('/');

    let raw_forward = path_no_query
        .strip_prefix(prefix_norm)
        .unwrap_or(path_no_query);

    let cleaned_remainder = raw_forward.trim_start_matches('/').trim_end_matches('/');

    let forward_path = if !rule.secure_path {
        if rule.preserve_prefix {
            let p = path_no_query.trim_start_matches('/');

            if p.is_empty() {
                String::new()
            } else {
                format!("/{}", p)
            }
        } else {
            if cleaned_remainder.is_empty() {
                String::new()
            } else {
                format!("/{}", cleaned_remainder)
            }
        }
    } else {
        String::new()
    };

    let mut target_url = if let Some(re) = &rule.regex_compiled {
        if rule.target.contains('{') {
            let rewritten = build_regex_target(re, &rule.target, path_no_query);

            if target_authority_tampered(&rule.target, &rewritten) {
                warn!(
                    "[{}] {} {} 502 blocked: regex capture on route \"{}\" tried to change the target host ({} -> {})",
                    ip, path, method_str, rule.prefix, rule.target, rewritten
                );

                return Ok(HttpResponse::BadGateway()
                    .append_header(("server", "ProxyAuth"))
                    .body("502 Bad Gateway"));
            }

            rewritten
        } else {
            let mut t = rule.target.trim_end_matches('/').to_string();

            t.push_str(path_no_query);

            t
        }
    } else {
        let mut t = rule.target.trim_end_matches('/').to_string();

        t.push_str(&forward_path);

        t
    };

    if let Some(q) = original_uri.query() {
        if target_url.contains('?') {
            target_url.push('&');
        } else {
            target_url.push('?');
        }

        target_url.push_str(q);
    }

    // `ws://`/`wss://` targets (forward_websocket) map to http/https for
    // ordinary requests on the same route.
    let full_url = crate::network::websocket::normalize_target_url(target_url);

    // ── Client : cache global partagé ────────────────────────────────
    let client_opts = if !rule.cert.is_empty() {
        ClientOptions {
            use_proxy: false,
            proxy_addr: None,
            use_cert: true,
            cert_path: rule.cert.get("file").cloned(),
            key_path: rule.cert.get("key").cloned(),
        }
    } else {
        ClientOptions {
            use_proxy: false,
            proxy_addr: None,
            use_cert: false,
            cert_path: None,
            key_path: None,
        }
    };

    let client = get_or_build_client(client_opts, &data.config).map_err(|e| {
        tracing::error!("mTLS client build failed: {e}");
        error::ErrorBadGateway("502 Bad Gateway")
    })?;

    let uri = Uri::from_str(&full_url)
        .map_err(|e| error::ErrorBadRequest(format!("Invalid URI: {}", e)))?;

    // ── Auth ─────────────────────────────────────────────────────────
    // SECURITY/CORRECTNESS: `oidc:` means this vhost's backend makes
    // its own auth decision via the token it receives from the OIDC
    // flow — ProxyAuth's own required_login/session enforcement was
    // always meant to step aside entirely here (see `RouteRule::oidc`'s
    // own doc comment), but this specific check never actually had a
    // code-level bypass added for it, only the 5 dedicated OIDC
    // endpoints did. Left unfixed, this was reachable even on an
    // oidc-enabled vhost, and its own root-path redirect below could
    // self-loop when `login_redirect_url` isn't configured (defaults
    // to "/", redirecting "/" to "/" — exactly what it looks like).
    let (username, token_id) = if rule.required_login && rule.oidc.is_none() {
        let token_header = req
            .headers()
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .or_else(|| {
                if !is_secure_request(&req, &data.config) {
                    return None;
                }

                crate::network::proxy::request_cookie(&req, "session_token")
            });

        let Some(token_header) = token_header else {
            if let Some(target) = login_page_redirect_target(&req, rule, &data.config) {
                LogContext::set_error_detail(&req, "no session, sent to redirect_login_url");
                return Ok(login_page_redirect(target, false));
            }

            let mut resp = HttpResponse::Unauthorized();

            resp.append_header(("server", "ProxyAuth"));

            add_cors_headers(&mut resp, &req);

            return Err(error::InternalError::from_response("Missing token", resp.finish()).into());
        };

        let (username, token_id, _expiry) =
            match validate_and_refresh(&req, &data, rule, token_header, &ip).await {
                Ok(result) => result,

                Err(_err) => {
                    warn!(
                        "[{}] {} {} 401 Unauthorized token attempt {} {}",
                        ip, path, method_str, user_agent, _err
                    );

                    if let Some(target) = login_page_redirect_target(&req, rule, &data.config) {
                        LogContext::set_error_detail(
                            &req,
                            "expired or invalid session, sent to redirect_login_url",
                        );
                        return Ok(login_page_redirect(target, true));
                    }

                    let mut resp = HttpResponse::Unauthorized();

                    resp.append_header(("server", "ProxyAuth"));

                    resp.append_header((
                        "Set-Cookie",
                        "session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
                    ));

                    if req.uri() != "/" && req.uri() != "" {
                        resp.append_header(("location", "/"));
                    }

                    add_cors_headers(&mut resp, &req);

                    return Ok(resp.body("401 Unauthorized"));
                }
            };

        // `rule.oidc.is_none()`: same reasoning as the twin check in
        // `proxy_with_proxy` above — an oidc-enabled vhost already
        // bypassed `required_login`, leaving `username` empty; without
        // this gate, that empty username would fail
        // `allow_users`/`allow_groups`/`allow_roles` unconditionally.
        if rule.oidc.is_none()
            && !data
                .config
                .route_access_decision(rule, &username)
                .is_allowed()
        {
            // Same as `proxy_with_proxy`: signed in, but not allowed on
            // this route. A 403 — and the session is kept, since it is
            // still valid for the routes this user may reach.
            warn!(client_ip = %ip, username = %username, path = %path, target = %full_url, "This username is not authorized to access");
            LogContext::set_error_detail(&req, "signed in but not allowed on this route");

            let mut resp = HttpResponse::Forbidden();

            resp.append_header(("server", "ProxyAuth"));

            add_cors_headers(&mut resp, &req);

            return Ok(resp.body("403 Forbidden"));
        }

        // SECURITY/CORRECTNESS: same guard as the twin check in
        // `proxy_with_proxy` above — `login_redirect_url` defaulting
        // to "/" when unconfigured otherwise makes an authenticated
        // visit to "/" redirect to "/", forever.
        // The route's own `login_redirect_url` (inherited from its
        // `vhosts:` group), then the global one — this used to read the
        // global value only, so a per-vhost setting was ignored here.
        let redirect_target = rule
            .resolved_login_redirect_url(&data.config)
            .unwrap_or("/");
        let on_login_page = req.uri() == "" || is_login_page(req.path(), Some(rule), &data.config);
        if on_login_page && req.path() == "/" && redirect_target_is_meaningful(redirect_target) {
            return Ok(HttpResponse::SeeOther()
                .append_header(("server", "ProxyAuth"))
                .append_header(("location", redirect_target))
                .finish());
        }

        (username, token_id)
    } else {
        (String::new(), String::new())
    };

    // See the matching call in `proxy_with_proxy`.
    LogContext::set_user(&req, &username, &token_id);

    // Resolved once, ahead of the header loop. Without this, the
    // `compression` block would look like it does nothing on proxied
    // routes: the client's `Accept-Encoding` is relayed to the backend
    // verbatim, the backend compresses first, and the compression
    // middleware then (correctly) refuses to re-encode a body that
    // already carries a `Content-Encoding`. Asking upstream for
    // `identity` is what lets ProxyAuth apply the configured algorithm
    // and level itself — nginx's `proxy_set_header Accept-Encoding ""`.
    let strip_accept_encoding = strips_upstream_accept_encoding(rule, &data.config);

    // ── Build request Hyper ──────────────────────────────────────────
    //
    // IMPORTANT:
    // Preserve the original HTTP method.
    //
    // GET  -> GET upstream
    // HEAD -> HEAD upstream
    // POST -> POST upstream
    // etc.
    //
    let hyper_method = Method::from_bytes(method_str.as_bytes()).unwrap_or(Method::GET);

    let mut request_builder = Request::builder().method(&hyper_method).uri(&uri);

    for (key, value) in req.headers() {
        let key_str = key.as_str();

        // Authorization is consumed by ProxyAuth only when the
        // route itself requires ProxyAuth authentication — and on an
        // oidc-enabled vhost, ProxyAuth never actually consumes it
        // for that purpose at all (see the `required_login` gate
        // above), regardless of what `required_login` is literally
        // set to, so it should always reach the backend transparently
        // there.
        if key_str == "authorization" && rule.required_login && rule.oidc.is_none() {
            continue;
        }

        // `is_hop_by_hop_header` existed and was documented, but was
        // never actually called — the SECURITY note above described a
        // fix that had only half landed. Without this test, a client's
        // own Content-Length / Transfer-Encoding / TE / Trailer /
        // Upgrade / Keep-Alive / Proxy-* headers were relayed verbatim
        // to the backend, alongside a body this proxy always
        // re-serializes as fixed-length. Two HTTP implementations
        // disagreeing on framing metadata is precisely what enables
        // request smuggling.
        // SECURITY: a client-supplied X-Forwarded-Host/X-Forwarded-Proto/
        // X-Real-IP/X-Forwarded-For must never reach the backend
        // unfiltered — `http::request::Builder::header()` appends
        // rather than replaces, so when `forward_proxy_headers` is on,
        // failing to exclude these here would have sent the backend
        // *two* values for the same header (the client's own,
        // potentially spoofed one, immediately followed by ProxyAuth's
        // trusted one) rather than replacing it outright. Excluded
        // unconditionally, not just when `forward_proxy_headers` is
        // on: even with it off, a backend that naively trusts these
        // headers shouldn't be able to be fed an attacker-chosen IP
        // or host through ProxyAuth by simply asking.
        if !is_hop_by_hop_header(key_str)
            && key_str != "user-agent"
            && key_str != "x-user"
            && key_str != "x-user-roles"
            && key_str != "x-groups"
            && key_str != "x-user-groups"
            && key_str != "x-forwarded-host"
            && key_str != "x-forwarded-proto"
            && key_str != "x-real-ip"
            && key_str != "x-forwarded-for"
            // `host` is excluded from the copy-through only when
            // `forward_proxy_headers` is on — the existing, unchanged
            // default behavior (copy the client's own Host through
            // as-is) is preserved for every route that doesn't opt
            // into this, so this doesn't silently change what backends
            // already receive today. When it *is* on, `host` is set
            // explicitly and deliberately further below instead — see
            // that block's own comment for why it still needs
            // excluding here (same append-not-replace reasoning as the
            // four `X-Forwarded-*`/`X-Real-IP` headers above).
            // `content-encoding` describes the body as it was actually
            // received. actix may have decoded the payload before it
            // reached this handler, so relaying the client's original
            // header would announce an encoding the body no longer
            // carries and the backend would fail to decode it. This is
            // what made `git clone` fail: git sends its upload-pack
            // request gzipped, Forgejo got the header without the gzip
            // and answered 500. Same discipline already applied to
            // `content-length` via `is_hop_by_hop_header`.
            && key_str != "content-encoding"
            && !(rule.forward_proxy_headers_enabled() && key_str == "host")
            && !(strip_accept_encoding && key_str == "accept-encoding")
        {
            // Same `http` 1.x types on both sides: the name and value move
            // across as-is (a reference-count bump), with no re-parsing.
            if let Some(h) = request_builder.headers_mut() {
                h.append(key.clone(), value.clone());
            }
        }
    }

    if strip_accept_encoding {
        request_builder = request_builder.header(hyper::header::ACCEPT_ENCODING, "identity");
    }

    // Standard reverse-proxy headers — see `RouteRule::forward_proxy_headers`'s
    // own doc comment. `X-Real-IP`/`X-Forwarded-For` are built from
    // `ip`, ProxyAuth's own already-resolved and trusted client IP
    // (`client_ip`, which itself respects `trust_proxy_forward_for`),
    // never copied from anything the client sent directly.
    if rule.forward_proxy_headers_enabled() {
        if let Some(original_host) = request_host(&req) {
            // Explicit `Host` too, matching the nginx
            // `proxy_set_header Host $host;` idiom this setting is
            // meant to replace — real end-to-end testing (a raw TCP
            // listener, no HTTP library on the receiving end to
            // introduce any ambiguity) confirmed hyper genuinely
            // respects an explicitly-set Host header rather than
            // silently overriding it with the connection target, so
            // this reaches the backend exactly as set here.
            if let Ok(hv) = hyper::header::HeaderValue::from_str(&original_host) {
                request_builder = request_builder.header("Host", hv);
            }
            if let Ok(hv) = hyper::header::HeaderValue::from_str(&original_host) {
                request_builder = request_builder.header("X-Forwarded-Host", hv);
            }
        }
        let proto = if is_secure_request(&req, &data.config) {
            "https"
        } else {
            "http"
        };
        request_builder = request_builder.header("X-Forwarded-Proto", proto);
        if let Ok(hv) = hyper::header::HeaderValue::from_str(&ip) {
            request_builder = request_builder.header("X-Real-IP", hv);
        }
        if let Ok(hv) = hyper::header::HeaderValue::from_str(&ip) {
            request_builder = request_builder.header("X-Forwarded-For", hv);
        }
    }

    request_builder = request_builder.header(USER_AGENT, user_agent);
    request_builder = inject_header(request_builder, &username, &data.config);

    // ── WebSocket ────────────────────────────────────────────────────
    //
    // Same checks and same headers as any proxied request (all done
    // above); only the transport changes. See `network::websocket`.
    if let Some(mode) = rule
        .forward_websocket_enabled()
        .then(|| crate::network::websocket::websocket_request(&req))
        .flatten()
    {
        return Ok(crate::network::websocket::tunnel(
            &req,
            mode,
            request_builder,
            &full_url,
            data.config.backend_timeout_duration(),
            &ip,
        )
        .await);
    }

    // ── Build request body ───────────────────────────────────────────
    //
    // HEAD MUST NOT have a request body.
    //
    let hyper_req = if hyper_method == Method::GET || hyper_method == Method::HEAD {
        match request_builder.body(Empty::<Bytes>::new().boxed()) {
            Ok(req) => req,

            Err(e) => {
                warn!(
                    client_ip = %ip,
                    target = %full_url,
                    "Route fallback: 500 Internal error (GET/HEAD): {}",
                      e
                );

                let mut builder = HttpResponse::InternalServerError();

                builder.append_header(("server", "ProxyAuth"));

                add_cors_headers(&mut builder, &req);

                return Ok(builder.finish());
            }
        }
    } else {
        match request_builder.body(Full::new(body.clone()).boxed()) {
            Ok(req) => req,

            Err(e) => {
                warn!(
                    client_ip = %ip,
                    target = %full_url,
                    "Route fallback: 500 Internal error reason: {}",
                    e
                );

                let mut builder = HttpResponse::InternalServerError();

                builder.append_header(("server", "ProxyAuth"));

                add_cors_headers(&mut builder, &req);

                return Ok(builder.finish());
            }
        }
    };

    // ── Backend cache (`cache_backend`) ─────────────────────────────
    let mut hyper_req = hyper_req;
    let (cached_response, cache_pending) = match crate::network::backend_cache::begin(
        rule,
        hyper_req.method(),
        hyper_req.headers(),
        &full_url,
        data.config.backend_timeout_duration(),
    )
    .await
    {
        crate::network::backend_cache::Step::Hit(r) => (Some(r), None),
        crate::network::backend_cache::Step::Fetch(p) => {
            for (name, value) in p.conditional_headers() {
                hyper_req.headers_mut().insert(name, value);
            }
            (None, Some(p))
        }
        crate::network::backend_cache::Step::Off => (None, None),
    };

    // ── Send upstream ────────────────────────────────────────────────
    let response_result: hyper::Response<ResponseBody> = if let Some(r) = cached_response {
        r
    } else if !rule.backends.is_empty() {
        let backends: Vec<BackendConfig> = rule
            .backends
            .iter()
            .map(|b| match b {
                BackendInput::Simple(url) => BackendConfig {
                    url: url.clone(),
                    weight: 1,
                },

                BackendInput::Detailed(cfg) => cfg.clone(),
            })
            .collect();

        let route_key = format!("{}|{}", rule.vhost.join(","), rule.prefix);
        match forward_failover(hyper_req, &backends, None, &route_key).await {
            Ok(res) => widen_boxbody(res),

            Err(e) => {
                warn!(
                    client_ip = %ip,
                    target = %full_url,
                    "Failover failed: {}",
                    e
                );

                return Ok(upstream_failure(UpstreamFailure::Unreachable, |r| {
                    add_cors_headers(r, &req)
                }));
            }
        }
    } else {
        match timeout(
            data.config.backend_timeout_duration(),
            client.request(hyper_req),
        )
        .await
        {
            Ok(Ok(res)) => incoming_to_boxbody(res),

            Ok(Err(e)) => {
                warn!(
                    client_ip = %ip,
                    target = %full_url,
                    "Route fallback reason (client error): {}",
                      e
                );

                return Ok(upstream_failure(UpstreamFailure::Unreachable, |r| {
                    add_cors_headers(r, &req)
                }));
            }

            Err(e) => {
                warn!(
                    client_ip = %ip,
                    target = %full_url,
                    "Route fallback reason (timeout): {}",
                      e
                );

                return Ok(upstream_failure(UpstreamFailure::Timeout, |r| {
                    add_cors_headers(r, &req)
                }));
            }
        }
    };
    let response_result = match cache_pending {
        Some(p) => p.finish(response_result).await,
        None => response_result,
    };

    // ── Upstream status ──────────────────────────────────────────────
    let status = response_result.status();

    // See the twin site in `proxy_with_proxy` for why this only logs.
    if status.is_server_error() {
        warn!(
            client_ip = %ip,
            target = %full_url,
            "Upstream returned server error: {}",
            status
        );
    }

    // ── Split response ──────────────────────────────────────────────
    let (parts, resp_body) = response_result.into_parts();

    let status = parts.status;
    let headers: hyper::HeaderMap = parts.headers;

    let mut client_resp = HttpResponse::build(to_actix_status(status));

    // Preserve upstream response headers.
    //
    // Content-Length is intentionally preserved for HEAD.
    // The client needs to know the size the corresponding GET
    // response would have had.
    for (key, value) in &headers {
        let k = key.as_str();

        // Hop-by-hop headers are per-connection and must not reach the
        // client (RFC 9110 §7.6.1) — forwarding the upstream's
        // `connection`, `transfer-encoding` or `keep-alive` lets the
        // backend dictate the framing of a connection it is not part
        // of, which is how response desynchronisation happens. The
        // request-building path above already filters these through
        // `is_hop_by_hop_header`; this response path did not.
        //
        // `content-length` is the deliberate exception noted above:
        // on HEAD the body is empty, so actix would emit 0, but the
        // client is entitled to the length the matching GET would
        // have returned.
        let keep_head_content_length = is_head && k.eq_ignore_ascii_case("content-length");
        if is_hop_by_hop_header(k) && !keep_head_content_length {
            continue;
        }

        if k != "user-agent" && k != "authorization" && k != "server" {
            if let Some(h) = client_resp.headers_mut() {
                h.append(key.clone(), value.clone());
            }
        }
    }

    // `streaming` is a request, not a guarantee: the three mechanisms
    // below rewrite the whole body and therefore need it in full, so
    // any of them being active on this route wins and the response is
    // buffered as before. `validate_streaming_on_routes` reports that
    // contradiction at startup.
    let rewrites_body = rule.tag_proxyauth_enabled()
        || rule.has_hidden_blocks()
        || (rule.session_cookie_enabled(&data.config)
            && rule.csrf_enabled(&data.config)
            && rule.oidc.is_none());

    if rule.streaming_enabled() && !rewrites_body && !is_head {
        if rule.cache_enabled() {
            let max_age = rule
                .cache_duration_secs
                .unwrap_or(data.config.cache_duration_secs);
            client_resp.insert_header((
                header::CACHE_CONTROL,
                format!("public, max-age={}", max_age),
            ));
        } else {
            client_resp.insert_header((
                header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate, max-age=0",
            ));
            client_resp.insert_header(("Pragma", "no-cache"));
            client_resp.insert_header(("Expires", "0"));
        }

        add_cors_headers(&mut client_resp, &req);
        fix_mime_actix(req.uri().path(), &mut client_resp, to_actix_status(status));
        apply_custom_headers_builder(&mut client_resp, rule);
        client_resp.append_header(("server", "ProxyAuth"));

        return Ok(client_resp.streaming(body_to_stream(resp_body)));
    }

    // ── Response body ───────────────────────────────────────────────
    //
    // HEAD:
    //   Do NOT collect/download the upstream body.
    //
    // GET/other:
    //   Collect normally.
    //
    let mut body_bytes: Bytes = if is_head {
        Bytes::new()
    } else {
        resp_body
            .collect()
            .await
            .map_err(|e| {
                warn!(
                    client_ip = %ip,
                    target = %full_url,
                    "Body read error: {}",
                    e
                );

                error::ErrorInternalServerError("500 Internal Server Error")
            })?
            .to_bytes()
    };

    // ── Cache policy ────────────────────────────────────────────────
    if rule.cache_enabled() {
        let max_age = rule
            .cache_duration_secs
            .unwrap_or(data.config.cache_duration_secs);
        let cc = format!("public, max-age={}", max_age);
        client_resp.insert_header((header::CACHE_CONTROL, cc));
    } else {
        // Deliberately NOT touching Content-Type here — see the same
        // comment at the other cache:false site above.
        client_resp.insert_header((
            header::CACHE_CONTROL,
            "no-store, no-cache, must-revalidate, max-age=0",
        ));

        client_resp.insert_header(("Pragma", "no-cache"));

        client_resp.insert_header(("Expires", "0"));
    }

    // ── CSRF injection ──────────────────────────────────────────────
    //
    // Never modify a HEAD response body.
    //
    if !is_head
        && rule.session_cookie_enabled(&data.config)
        && rule.csrf_enabled(&data.config)
        && rule.oidc.is_none()
    {
        if let Some((new_body, new_len)) =
            inject_csrf_token(&headers, &body_bytes, &data.config.secret)
        {
            body_bytes = new_body;

            client_resp.insert_header((header::CONTENT_LENGTH, new_len.to_string()));
        }
    }

    // `{{ username }}`/`{{ csrf_token }}`/`{{ proxyauth_version }}`/
    // `{{ proxyauth_id }}` — same tag_proxyauth-gated substitution as
    // static files and the other proxied-response path, so a target's
    // own HTML can use these tags too, not just ProxyAuth's own static
    // content.
    if !is_head && (rule.tag_proxyauth_enabled() || rule.has_hidden_blocks()) {
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if ct.to_ascii_lowercase().starts_with("text/html") {
            if let Ok(text) = String::from_utf8(body_bytes.to_vec()) {
                let username = extract_username_for_tags(&req, &data, &ip).await;
                let csrf_token = resolve_tag_csrf_token(rule, &data.config);
                let substituted = if rule.tag_proxyauth_enabled() {
                    substitute_proxyauth_tags(&text, username.as_deref(), csrf_token.as_deref())
                } else {
                    text
                };
                let substituted = apply_hidden_blocks(substituted, rule, &req, &data).await;
                let new_len = substituted.len();
                body_bytes = Bytes::from(substituted.into_bytes());
                client_resp.insert_header((header::CONTENT_LENGTH, new_len.to_string()));
            }
        }
    }

    add_cors_headers(&mut client_resp, &req);

    fix_mime_actix(req.uri().path(), &mut client_resp, to_actix_status(status));

    // ── Final response ──────────────────────────────────────────────
    //
    // For HEAD, Actix receives an empty body while all relevant
    // response headers (including Content-Length from upstream)
    // remain intact.
    //
    apply_custom_headers_builder(&mut client_resp, rule);
    Ok(client_resp
        .append_header(("server", "ProxyAuth"))
        .body(body_bytes))
}
