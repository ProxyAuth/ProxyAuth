use crate::AppState;
use crate::config::config::{BackendConfig, BackendInput};
use crate::hyper_web::error;
use crate::hyper_web::http::StatusCode;
use crate::hyper_web::http::header;
use crate::hyper_web::{Error, HttpRequest, HttpResponse, HttpResponseBuilder, web};
use crate::network::accesslog::LogContext;
use crate::network::backend_cache::{Step as CacheStep, begin as backend_cache_begin};
use crate::network::loadbalancing::forward_failover;
use crate::network::proxy::client::validate_and_refresh;
use crate::network::proxy::headers::{
    ResponseBody, UpstreamFailure, body_to_stream, client_ip, incoming_to_boxbody, inject_header,
    is_hop_by_hop_header, is_secure_request, strips_upstream_accept_encoding, upstream_failure,
    widen_boxbody,
};
use crate::network::proxy::request_cookie;
use crate::network::proxy::routes::{
    apply_custom_headers_builder, apply_hidden_blocks, build_allow_header, build_regex_target,
    extract_username_for_tags, is_login_page, is_method_allowed, login_page_redirect,
    login_page_redirect_target, redirect_target_is_meaningful, request_host,
    resolve_tag_csrf_token, substitute_proxyauth_tags, target_authority_tampered, to_actix_status,
};
use crate::network::shared_client::{ClientOptions, get_or_build_client_proxy};
use crate::network::websocket::normalize_target_url;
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
        && !validate_csrf_token(req.method(), &req, &body, &data.config.secret)
    {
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
    let full_url = normalize_target_url(target_url);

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
                request_cookie(&req, "session_token")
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
    let (cached_response, cache_pending) = match backend_cache_begin(
        rule,
        hyper_req.method(),
        hyper_req.headers(),
        &full_url,
        data.config.backend_timeout_duration(),
    )
    .await
    {
        CacheStep::Hit(r) => (Some(r), None),
        CacheStep::Fetch(p) => {
            for (name, value) in p.conditional_headers() {
                hyper_req.headers_mut().insert(name, value);
            }
            (None, Some(p))
        }
        CacheStep::Off => (None, None),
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

        if k != "user-agent"
            && k != "authorization"
            && k != "server"
            && let Some(h) = client_resp.headers_mut()
        {
            h.append(key.clone(), value.clone());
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
        && let Some((new_body, new_len)) =
            inject_csrf_token(&headers, &body_bytes, &data.config.secret)
    {
        body_bytes = new_body;
        client_resp.insert_header((header::CONTENT_LENGTH, new_len.to_string()));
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
        if ct.to_ascii_lowercase().starts_with("text/html")
            && let Ok(text) = String::from_utf8(body_bytes.to_vec())
        {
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

    add_cors_headers(&mut client_resp, &req);
    fix_mime_actix(req.uri().path(), &mut client_resp, to_actix_status(status));
    apply_custom_headers_builder(&mut client_resp, rule);
    Ok(client_resp
        .append_header(("server", "ProxyAuth"))
        .body(body_bytes))
}
