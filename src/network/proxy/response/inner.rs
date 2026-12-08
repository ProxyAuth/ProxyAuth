use crate::AppState;
use crate::acme::challenge::{extract_token, lookup as challenge_lookup};
use crate::hyper_web::http::Method;
use crate::hyper_web::http::header;
use crate::hyper_web::{Error, HttpRequest, HttpResponse, web};
use crate::network::accesslog::LogContext;
use crate::network::proxy::client::{
    check_static_auth, refresh_on_public_route, serve_static_file,
};
use crate::network::proxy::headers::{
    SessionCheck, check_backend_session, client_ip, is_secure_request,
    resolve_redirect_protect_response,
};
use crate::network::proxy::routes::{
    apply_custom_headers, find_vhost_route, ip_allowed, is_login_page, match_route_idx,
    normalize_host, request_host,
};
use crate::network::proxy::{proxy_with_proxy, proxy_without_proxy};
use crate::proto::oidc_provider::authorize::authorize_handler;
use crate::proto::oidc_provider::discovery::{discovery_handler, jwks_handler};
use crate::proto::oidc_provider::logout::end_session_handler;
use crate::proto::oidc_provider::token::token_handler;
use crate::proto::oidc_provider::userinfo::userinfo_handler;
use crate::token::auth::existing_session_response;
use tracing::warn;

pub async fn global_proxy_inner(
    req: HttpRequest,
    body: web::Bytes,
    data: web::Data<AppState>,
) -> Result<HttpResponse, Error> {
    // Checked before anything else — including CORS preflight — so a
    // known-abusive IP never gets any response beyond a flat 403,
    // regardless of which route or method it's trying.
    if let Some(ip) = client_ip(&req, &data.config)
        && data.ip_blocklist.load().iter().any(|net| net.contains(&ip))
    {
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

    // ACME HTTP-01 challenge responses — checked ahead of everything
    // else (auth, CSRF, normal routing) so an in-flight certificate
    // renewal is never blocked by unrelated route config. Only ever
    // matches while `acme::renew_certificate` has actually published
    // something for this exact (vhost, token) pair — see
    // `acme::challenge`'s module doc comment for why this is a
    // separate overlay rather than a real routes.yml entry.
    if req.method() == Method::GET
        && let Some(token) = extract_token(req.path())
    {
        let host = req.connection_info().host().to_string();
        let vhost = normalize_host(&host);
        if let Some(key_authorization) = challenge_lookup(&vhost, token) {
            return Ok(HttpResponse::Ok()
                .content_type("application/octet-stream")
                .body(key_authorization));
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
    if let Some(rule) = find_vhost_route(request_host(&req).as_deref(), &data.routes.routes)
        && let Some(rp) = &rule.redirect_protect
    {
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
            let session_valid = check_backend_session(SessionCheck {
                target: &rule.target,
                check_path: &pp.check_path,
                type_return: pp.type_return,
                expected_status: pp.expected_status,
                expected_field: pp.expected_field.as_deref(),
                expected_value: pp.expected_value.as_deref(),
                req: &req,
                data: &data,
            })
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
    if req.method() == Method::GET {
        let path = req.path();
        if (path == "/.well-known/openid-configuration" || path == "/oidc/jwks.json")
            && let Some(host) = request_host(&req)
            && let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes)
            && rule.oidc.is_some()
        {
            let issuer = format!("https://{host}");
            let mut resp = if path == "/oidc/jwks.json" {
                jwks_handler()
            } else {
                discovery_handler(&issuer)
            };
            apply_custom_headers(&mut resp, rule);
            return Ok(resp);
        }

        // `/oidc/userinfo` — Bearer-token-only, no browser/session
        // involvement, so (unlike `/oidc/authorize`) it can be dispatched
        // inline here the same way discovery/JWKS are, rather than
        // needing its own block below.
        if path == "/oidc/userinfo"
            && let Some(host) = request_host(&req)
            && let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes)
            && rule.oidc.is_some()
        {
            let mut resp = userinfo_handler(req.clone(), data.clone()).await;
            apply_custom_headers(&mut resp, rule);
            return Ok(resp);
        }

        // `/oidc/end-session` — RP-Initiated Logout, also Bearer/query-only,
        // no request body needed, dispatched inline the same way.
        if path == "/oidc/end-session"
            && let Some(host) = request_host(&req)
            && let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes)
            && rule.oidc.is_some()
        {
            let mut resp = end_session_handler(req.clone(), data.clone()).await;
            apply_custom_headers(&mut resp, rule);
            return Ok(resp);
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
        && (req.method() == Method::GET || req.method() == Method::POST)
        && let Some(host) = request_host(&req)
        && let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes)
        && rule.oidc.is_some()
    {
        let mut resp = authorize_handler(req.clone(), body, data.clone()).await;
        apply_custom_headers(&mut resp, rule);
        return Ok(resp);
    }

    // `POST /token` — server-to-server, called by the relying party
    // directly (never via the browser), so there's no return_to/login
    // detour to consider here the way `/oidc/authorize` has. Same
    // oidc-configured-vhost gate as every other interception in this
    // block.
    if req.method() == Method::POST
        && req.path() == "/oidc/token"
        && let Some(host) = request_host(&req)
        && let Some(rule) = find_vhost_route(Some(&host), &data.routes.routes)
        && rule.oidc.is_some()
    {
        let mut resp = token_handler(req.clone(), body, data.clone()).await;
        apply_custom_headers(&mut resp, rule);
        return Ok(resp);
    }

    if req.method() == Method::OPTIONS {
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
        if (req.path() == "/.well-known/openid-configuration" || req.path() == "/oidc/jwks.json")
            && let Some(rule) = find_vhost_route(request_host(&req).as_deref(), &data.routes.routes)
            && rule.oidc.is_some()
        {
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
    if early_session_cookie_enabled
        && is_login_page(path, early_vhost_route, &data.config)
        && let Some(resp) = existing_session_response(&req, &data, &ip).await
    {
        return Ok(resp);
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
