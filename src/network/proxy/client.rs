use super::headers::{client_ip, is_secure_request};
use super::response::{global_proxy_inner, signed_in_cache_policy};
use super::routes::{
    apply_hidden_blocks, build_regex_target, canonicalize_prefix, extract_username_for_tags,
    login_page_redirect, login_page_redirect_target, resolve_tag_csrf_token,
    substitute_proxyauth_tags,
};
use crate::AppState;
use crate::config::config::RouteRule;
use crate::hyper_web::{Error, HttpRequest, HttpResponse, http::StatusCode, http::header, web};
use crate::network::accesslog::LogContext;
use std::path::Path;
use tracing::warn;
pub(crate) fn content_type_for(path: &Path) -> &'static str {
    guess_content_type(path)
}

pub(crate) fn guess_content_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}

/// Resolves `req_path` against `rule.static_path` and serves the
/// file(s) — ProxyAuth's equivalent of nginx's `root`/`alias`. Uses
/// `tokio::fs` (which itself runs the blocking syscalls on a
/// background thread pool), so this never blocks the async worker.
///
/// `static_path` can point at a single file — served as-is for every
/// request under this route, ignoring the rest of the path — or at a
/// directory, in which case the remainder of the request path (after
/// stripping this route's `prefix`) is resolved inside it, falling
/// back to `static_index` for directory-shaped requests.
///
/// Path-traversal safety (directory mode): the root is canonicalized
/// once up front; the candidate file is canonicalized too (resolving
/// any `..`/symlinks), and the result must still start with the
/// canonical root or the request is rejected outright. A raw `..`
/// segment is also rejected before ever touching the filesystem, as a
/// cheap first line of defense.
/// Turns a filesystem error from serving a static file into the right
/// response, and — for the case actually worth an admin's attention —
/// a log line that says so plainly. A permission error almost always
/// means the `proxyauth` user itself can't read the path (missing
/// read, or missing execute/traverse on a parent directory), which
/// looks identical to a 404 otherwise and is easy to mistake for a
/// typo'd path instead of a permissions problem.
pub fn static_read_error_response(prefix: &str, path: &Path, e: &std::io::Error) -> HttpResponse {
    // EMFILE (24) / ENFILE (23) : plus de descripteurs de fichiers, côté
    // processus ou côté système. Le fichier existe très probablement :
    // c'est le serveur qui est saturé, pas le chemin qui est faux. Un 404
    // ici serait faux, mis en cache par les navigateurs et les CDN, et
    // invisible dans les logs.
    pub const ENFILE: i32 = 23;
    pub const EMFILE: i32 = 24;

    if matches!(e.raw_os_error(), Some(EMFILE) | Some(ENFILE)) {
        warn!(
            "static route \"{prefix}\": too many open files while reading {} — raise the open-files limit of the proxyauth service (ulimit -n / LimitNOFILE / rc_ulimit)",
            path.display()
        );
        return HttpResponse::ServiceUnavailable()
            .append_header(("server", "ProxyAuth"))
            .append_header(("Retry-After", "1"))
            .body("503 Service Unavailable");
    }

    if e.kind() == std::io::ErrorKind::PermissionDenied {
        warn!(
            "static route \"{prefix}\": permission denied reading {} — the \"proxyauth\" user needs read (and, for directories, execute/traverse) access to this path",
            path.display()
        );
        HttpResponse::InternalServerError()
            .append_header(("server", "ProxyAuth"))
            .body("500 Internal Server Error")
    } else {
        HttpResponse::NotFound()
            .append_header(("server", "ProxyAuth"))
            .body("404 Not Found")
    }
}

pub async fn serve_static_file(
    rule: &RouteRule,
    req_path: &str,
    cache_duration_secs: u64,
    req: &HttpRequest,
    data: &web::Data<AppState>,
    ip: &str,
) -> HttpResponse {
    let Some(static_path) = rule.static_path.as_deref() else {
        return HttpResponse::InternalServerError()
            .append_header(("server", "ProxyAuth"))
            .body("500 Internal Server Error");
    };

    let root = match crate::network::fs_cache::canonicalize(Path::new(static_path)).await {
        Ok(p) => p,
        Err(e) => {
            warn!(
                "static \"{}\" (route \"{}\") is not readable: {e}",
                static_path, rule.prefix
            );
            return HttpResponse::InternalServerError()
                .append_header(("server", "ProxyAuth"))
                .body("500 Internal Server Error");
        }
    };

    let root_is_file = match crate::network::fs_cache::kind(&root).await {
        Ok((is_file, _)) => is_file,
        Err(e) => {
            return static_read_error_response(&rule.prefix, &root, &e);
        }
    };

    // Single-file mode: this route always serves exactly this file,
    // whatever the request path under `prefix` looks like — like
    // nginx's `alias` pointing straight at one file (e.g. a fixed
    // `/robots.txt` or `/favicon.ico` route).
    let max_age = rule.cache_duration_secs.unwrap_or(cache_duration_secs);
    if root_is_file {
        let policy = crate::config::internal_cache::CachePolicy::new(
            &data.config.internal_cache,
            rule.internal_cache.as_ref(),
        );
        return match crate::network::fs_cache::read(
            &root,
            guess_content_type(&root),
            &policy,
            crate::network::fs_cache::pool_for(Some(rule)).as_deref(),
        )
        .await
        {
            Ok(file) => static_file_response(&root, file, rule, max_age, req, data, ip).await,
            Err(e) => static_read_error_response(&rule.prefix, &root, &e),
        };
    }

    // Directory mode.
    let remainder_owned;
    let remainder: &str = if let Some(re) = &rule.regex_compiled {
        // Regex route: there's no `prefix` to strip — the subpath under
        // `static` comes from `static_rewrite`, filled in from the
        // regex's named captures (nginx's `$name` rewrite equivalent).
        // No template configured just means "serve the directory
        // itself" (falls through to `static_index` below).
        match &rule.static_rewrite {
            Some(tpl) => {
                remainder_owned = build_regex_target(re, tpl, req_path);
                remainder_owned
                    .trim_start_matches('/')
                    .trim_end_matches('/')
            }
            None => "",
        }
    } else {
        let prefix_norm = canonicalize_prefix(&rule.prefix);
        if prefix_norm == "/" {
            req_path.trim_start_matches('/')
        } else {
            req_path
                .strip_prefix(&prefix_norm)
                .unwrap_or(req_path)
                .trim_start_matches('/')
        }
    };

    if remainder.split('/').any(|seg| seg == "..") {
        return HttpResponse::Forbidden()
            .append_header(("server", "ProxyAuth"))
            .body("403 Forbidden");
    }

    let mut candidate = root.join(remainder);

    let is_dir = crate::network::fs_cache::kind(&candidate)
        .await
        .map(|(_, is_dir)| is_dir)
        .unwrap_or(false);
    if is_dir || remainder.is_empty() {
        candidate = candidate.join(&rule.static_index);
    }

    let resolved = match crate::network::fs_cache::canonicalize(&candidate).await {
        Ok(p) => p,
        Err(e) => {
            return static_read_error_response(&rule.prefix, &candidate, &e);
        }
    };

    if !resolved.starts_with(&root) {
        warn!(
            "blocked path-traversal attempt on route \"{}\": {} resolved outside {}",
            rule.prefix,
            candidate.display(),
            root.display()
        );
        return HttpResponse::Forbidden()
            .append_header(("server", "ProxyAuth"))
            .body("403 Forbidden");
    }

    let policy = crate::config::internal_cache::CachePolicy::new(
        &data.config.internal_cache,
        rule.internal_cache.as_ref(),
    );
    match crate::network::fs_cache::read(
        &resolved,
        guess_content_type(&resolved),
        &policy,
        crate::network::fs_cache::pool_for(Some(rule)).as_deref(),
    )
    .await
    {
        Ok(file) => static_file_response(&resolved, file, rule, max_age, req, data, ip).await,
        Err(e) => static_read_error_response(&rule.prefix, &resolved, &e),
    }
}

/// Builds the response for a file read from `fs_cache`.
///
/// HTML with `tag_proxyauth` or hidden blocks is rendered per request
/// (CSRF token, username): only the raw template comes from the cache.
/// Anything else is sent straight from the cached `Bytes` (no copy) with
/// a weak `ETag`, and a matching `If-None-Match` gets a `304` with no
/// body — the browser keeps its copy and nothing is transferred.
pub async fn static_file_response(
    path: &Path,
    file: crate::network::fs_cache::FileHandle,
    rule: &RouteRule,
    max_age: u64,
    req: &HttpRequest,
    data: &web::Data<AppState>,
    ip: &str,
) -> HttpResponse {
    let content_type = guess_content_type(path);
    let templated = (rule.tag_proxyauth_enabled() || rule.has_hidden_blocks())
        && content_type.starts_with("text/html");

    let mut resp = HttpResponse::Ok();
    resp.append_header(("server", "ProxyAuth"))
        .content_type(content_type);
    if rule.cache_enabled() {
        resp.append_header((
            header::CACHE_CONTROL,
            format!("public, max-age={}", max_age),
        ));
    } else {
        resp.append_header((
            header::CACHE_CONTROL,
            "no-store, no-cache, must-revalidate, max-age=0",
        ));
        resp.append_header(("Pragma", "no-cache"));
        resp.append_header(("Expires", "0"));
    }

    if !templated {
        let etag = file.etag();
        let matches = req
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|t| t.trim() == etag || t.trim() == "*"));
        resp.append_header((header::ETAG, etag));
        if matches {
            resp.status(StatusCode::NOT_MODIFIED);
            return resp.finish();
        }
        // Taille connue d'avance : `Content-Length` même quand le corps
        // est un flux depuis le disque.
        resp.append_header((header::CONTENT_LENGTH, file.len()));
        return match file.into_body().await {
            Ok(body) => resp.body(body),
            Err(e) => static_read_error_response(&rule.prefix, path, &e),
        };
    }

    // Modèle HTML réécrit à chaque requête : il faut son texte entier
    // (au plus 16 Mo, jamais un gros fichier).
    let raw = match file.into_bytes(16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => return static_read_error_response(&rule.prefix, path, &e),
    };
    let rendered = match String::from_utf8(raw.to_vec()) {
        Ok(text) => {
            let username = extract_username_for_tags(req, data, ip).await;
            // Independent of `username` — a login page, where nobody is
            // authenticated yet, is exactly the case that most needs a
            // CSRF token (for the login form's own POST). But NOT
            // independent of csrf_token itself — injecting a token when
            // CSRF protection is deliberately off for this vhost would be
            // a pointless, confusing no-op at best.
            let csrf_token = resolve_tag_csrf_token(rule, &data.config);
            let tagged = if rule.tag_proxyauth_enabled() {
                substitute_proxyauth_tags(&text, username.as_deref(), csrf_token.as_deref())
            } else {
                text
            };
            apply_hidden_blocks(tagged, rule, req, data)
                .await
                .into_bytes()
        }
        Err(e) => e.into_bytes(),
    };
    resp.body(rendered)
}

/// Minimal `required_login` gate for static routes: the same
/// Bearer-token / session-cookie extraction and
/// `AppConfig::route_access_decision` check the proxied routes use,
/// trimmed down — no CSRF (irrelevant to serving a file) and no "/"
/// login-redirect special case. `Ok(())` means the request may proceed;
/// `Err(resp)` is the response to send back instead.
/// Enforces `required_login` for a static route, the same way the
/// proxied-route handlers do — and, on success, returns the resolved
/// `(username, token_id)` so the caller can pass it to
/// `LogContext::set_user`. Static routes used to authenticate correctly
/// here but silently drop the resolved identity (`_token_id` was
/// discarded, `username` never reached the log context at all) — the
/// access log's `[username]`/`[tid]` fields showed `-` for every static
/// route even with `required_login: true` correctly enforced. Empty
/// strings are returned when `required_login` is `false`, matching the
/// same "nothing to log" convention `proxy_with_proxy`/
/// `proxy_without_proxy` already use.
pub async fn check_static_auth(
    req: &HttpRequest,
    data: &web::Data<AppState>,
    rule: &RouteRule,
    ip: &str,
) -> Result<(String, String), HttpResponse> {
    // SECURITY/CORRECTNESS: same gap already found and fixed three
    // times elsewhere in this file (the two `required_login` checks
    // in `proxy_with_proxy`/`proxy_without_proxy`, and the early
    // "already has a session" check for "/") — a static route on an
    // oidc-enabled vhost was never meant to have ProxyAuth's own
    // required_login enforcement apply at all; the backend makes its
    // own auth decision via the OIDC token it receives instead.
    if !rule.required_login || rule.oidc.is_some() {
        return Ok((String::new(), String::new()));
    }

    let token_header = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .or_else(|| {
            if !is_secure_request(req, &data.config) {
                return None;
            }
            crate::network::proxy::request_cookie(&req, "session_token")
        });

    let Some(token_header) = token_header else {
        if let Some(target) = login_page_redirect_target(req, rule, &data.config) {
            LogContext::set_error_detail(req, "no session, sent to redirect_login_url");
            return Err(login_page_redirect(target, false));
        }
        return Err(HttpResponse::Unauthorized()
            .append_header(("server", "ProxyAuth"))
            .body("401 Unauthorized"));
    };

    let (username, token_id) = match validate_and_refresh(req, data, rule, token_header, ip).await {
        Ok((username, token_id, _expiry)) => (username, token_id),
        Err(_) => {
            if let Some(target) = login_page_redirect_target(req, rule, &data.config) {
                LogContext::set_error_detail(
                    req,
                    "expired or invalid session, sent to redirect_login_url",
                );
                return Err(login_page_redirect(target, true));
            }
            return Err(HttpResponse::Unauthorized()
                .append_header(("server", "ProxyAuth"))
                .append_header((
                    "Set-Cookie",
                    "session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
                ))
                .body("401 Unauthorized"));
        }
    };

    if !data
        .config
        .route_access_decision(rule, &username)
        .is_allowed()
    {
        LogContext::set_error_detail(req, "signed in but not allowed on this route");
        return Err(HttpResponse::Forbidden()
            .append_header(("server", "ProxyAuth"))
            .body("403 Forbidden"));
    }

    Ok((username, token_id))
}

/// Validates a session token and applies the route's renewal policy
/// (see `token::refresh`). A renewed cookie is queued on the request and
/// added to the response by [`global_proxy`]; a session past
/// `session_max_lifetime_secs` is reported as invalid, so callers treat
/// it exactly like an expired token.
pub async fn validate_and_refresh(
    req: &HttpRequest,
    data: &web::Data<AppState>,
    rule: &RouteRule,
    token: &str,
    ip: &str,
) -> Result<(String, String, u64), String> {
    let session = crate::token::security::validate_session(token, data, &data.config, ip).await?;

    match crate::token::refresh::refresh_session(req, data, rule, &session).await {
        crate::token::refresh::SessionRefresh::Keep => {
            if crate::token::refresh::token_came_from_cookie(req) {
                crate::token::refresh::mark_signed_in(req);
            }
        }
        crate::token::refresh::SessionRefresh::Renewed(cookie) => {
            crate::token::refresh::remember_renewal(req, cookie);
        }
        crate::token::refresh::SessionRefresh::TooOld => {
            return Err("session reached session_max_lifetime_secs".to_string());
        }
    }

    Ok((session.username, session.token_id, session.remaining_secs))
}

/// Session renewal on a route that does not require a login.
///
/// The page is always served, whatever happens here. When the request
/// carries a session cookie:
///
/// - valid, and due for renewal → a new cookie is queued for the
///   response and the old token is revoked after the grace period, as on
///   a protected route;
/// - no longer valid (expired, revoked, grace period over) → the cookie
///   is cleared, so the browser stops sending it with every page and
///   asset of the public site.
///
/// Nothing happens without a cookie, when renewal is off for the route,
/// on a connection the session cookie is not accepted on, or for a
/// `Bearer` client.
pub async fn refresh_on_public_route(
    req: &HttpRequest,
    data: &web::Data<AppState>,
    rule: &RouteRule,
) {
    if !rule.session_cookie_enabled(&data.config)
        || !rule.resolved_session_refresh(&data.config).enabled()
        || !crate::token::refresh::token_came_from_cookie(req)
        || !is_secure_request(req, &data.config)
    {
        return;
    }

    let Some(cookie) = req.cookie("session_token") else {
        return;
    };
    let token = cookie.value();
    if token.is_empty() {
        return;
    }

    let ip = client_ip(req, &data.config)
        .map(|i| i.to_string())
        .unwrap_or_else(|| "-".to_string());

    match crate::token::security::validate_session(token, data, &data.config, &ip).await {
        Ok(session) => {
            match crate::token::refresh::refresh_session(req, data, rule, &session).await {
                crate::token::refresh::SessionRefresh::Keep => {
                    crate::token::refresh::mark_signed_in(req);
                }
                crate::token::refresh::SessionRefresh::Renewed(new_cookie) => {
                    crate::token::refresh::remember_renewal(req, new_cookie);
                }
                crate::token::refresh::SessionRefresh::TooOld => clear_session_cookie(req),
            }
        }
        Err(_) => clear_session_cookie(req),
    }
}

pub fn clear_session_cookie(req: &HttpRequest) {
    crate::token::refresh::remember_renewal(
        req,
        "session_token=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict".to_string(),
    );
}

pub async fn global_proxy(
    req: HttpRequest,
    body: web::Bytes,
    data: web::Data<AppState>,
) -> Result<HttpResponse, Error> {
    let result = global_proxy_inner(req.clone(), body, data).await;

    // A session renewed while handling this request: its new cookie
    // goes on whatever response came out, error pages included — the
    // session itself is valid, and dropping the cookie would leave the
    // browser holding a token about to be refused.
    match result {
        Ok(mut resp) => {
            if let Some(cookie) = crate::token::refresh::take_renewal_cookie(&req) {
                match header::HeaderValue::from_str(&cookie) {
                    Ok(value) => {
                        let headers = resp.headers_mut();
                        headers.append(header::SET_COOKIE, value);
                        // A response carrying a session token must never
                        // be stored: a shared cache (CDN, corporate
                        // proxy) would hand this visitor's session to the
                        // next one, and a browser cache would replay the
                        // page without the cookie. Public pages are the
                        // ones most likely to be cached, so this
                        // overrides whatever the backend asked for.
                        headers.insert(
                            header::CACHE_CONTROL,
                            header::HeaderValue::from_static("private, no-store, max-age=0"),
                        );
                        headers.remove(header::EXPIRES);
                        headers
                            .insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
                    }
                    Err(e) => warn!("renewed session cookie could not be attached: {e}"),
                }
            } else if crate::token::refresh::is_signed_in(&req) {
                signed_in_cache_policy(&req, &mut resp);
            }
            Ok(resp)
        }
        Err(e) => Err(e),
    }
}
