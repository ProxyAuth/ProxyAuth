use super::client::guess_content_type;
use super::routes::{ALWAYS_TRUSTED, joined_cookie_header, to_actix_status};
use crate::config::compression::CompressionConfig;
use crate::config::config::CheckReturnType;
use crate::config::config::RedirectProtectConfig;
use crate::config::config::RouteRule;
use crate::hyper_web::{HttpRequest, HttpResponse, HttpResponseBuilder, web};
use crate::network::ipnet::IpNet;
use crate::network::shared_client::{BoxBody, ClientOptions, get_or_build_client};
use crate::{AppConfig, AppState};
use futures_util::StreamExt;
use http_body_util::{BodyExt, BodyStream, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::http::request::Builder;
use hyper::{Method, Request, Uri};
use std::convert::Infallible;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use tokio::time::{Duration, timeout};
use tracing::warn;
pub fn inject_header(mut builder: Builder, username: &str, config: &AppConfig) -> Builder {
    if username.is_empty() {
        return builder;
    }
    if let Ok(val) = hyper::header::HeaderValue::from_str(username) {
        builder = builder.header("x-user", val);
    }
    // Looked up directly by username — does NOT clone the whole user
    // list (unlike combined_users()), since this runs on every proxied
    // request and only ever needs a single user's roles.
    if let Some(roles) = config.roles_for_username(username) {
        let roles_str = roles.join(",");
        if let Ok(val) = hyper::header::HeaderValue::from_str(&roles_str) {
            builder = builder.header("x-user-roles", val);
        }
    }
    // Same lookup, for group membership — lets the backend see which
    // of a user's groups granted them access (or just use it for its
    // own authorization), the same way it already can with roles.
    if let Some(groups) = config.groups_for_username(username) {
        let groups_str = groups.join(",");
        if let Ok(val) = hyper::header::HeaderValue::from_str(&groups_str) {
            // `X-User-Groups` is the documented name; `x-groups` is still
            // sent for backends that already read it. Both are stripped
            // from what the client sends (see filters).
            builder = builder.header("x-user-groups", val.clone());
            builder = builder.header("x-groups", val);
        }
    }
    builder
}

pub(crate) fn is_secure_request(req: &HttpRequest, config: &AppConfig) -> bool {
    if is_trusted_peer(req, config) {
        // Trusted proxy (e.g. local nginx) already terminated TLS and is
        // telling us the original scheme was https — trust it.
        req.connection_info().scheme() == "https"
    } else {
        // Untrusted / direct connection: ignore all forwarding headers.
        // Use the actual TLS state of the socket proxyauth is listening on.
        req.app_config().secure()
    }
}

/// RFC 9110 §7.6.1 hop-by-hop / connection-framing headers. These must
/// never be relayed as-is across a proxy boundary — each hop is expected
/// to generate its own framing headers based on how it actually sends the
/// message, not copy them from the previous hop. Comparison is
/// case-insensitive by construction since callers already pass
/// `HeaderName::as_str()`, which is always lowercase.
pub(crate) fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "content-length"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

pub fn is_trusted_peer(req: &HttpRequest, config: &AppConfig) -> bool {
    req.peer_addr()
        .map(|addr| is_trusted_ip(&addr.ip(), config))
        .unwrap_or(false)
}

/// Trusted relay: loopback, or an entry from
/// `trust_proxy_forward_for` (address or network).
pub fn is_trusted_ip(ip: &IpAddr, config: &AppConfig) -> bool {
    if ALWAYS_TRUSTED.iter().any(|net| net.contains(ip)) {
        return true;
    }
    match &config.trust_proxy_forward_for {
        None => false,
        Some(trusted) => trusted.iter().any(|entry| {
            entry.parse::<IpAddr>().is_ok_and(|t| &t == ip)
                || entry.parse::<IpNet>().is_ok_and(|net| net.contains(ip))
        }),
    }
}

pub fn client_ip(req: &HttpRequest, config: &AppConfig) -> Option<IpAddr> {
    let peer_ip = req.peer_addr().map(|addr| addr.ip())?;
    let forwarded: Vec<&str> = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let real_ip = req.headers().get("x-real-ip").and_then(|v| v.to_str().ok());
    Some(resolve_client_ip(peer_ip, &forwarded, real_ip, |ip| {
        is_trusted_ip(ip, config)
    }))
}

/// The client address, from the connection and headers set by
/// trusted relays.
///
/// `X-Forwarded-For` is read **right to left**: each relay appends
/// on the right the address that contacted it, and everything to the left of
/// the last trusted relay was written by the client itself. We therefore
/// walk back as long as the address is that of a trusted relay, and
/// the first one that is not is the client. Taking the first in the
/// list, as before, allowed a client to choose its IP (`X-Forwarded-For:
/// 1.2.3.4`) and bypass rate limit, block lists and `allow_ips`.
///
/// An unreadable value stops the reading: we trust nothing
/// beyond it. Without `X-Forwarded-For`, `X-Real-IP` (set by the relay) is
/// used; without a trusted relay, the connection address.
pub fn resolve_client_ip(
    peer: IpAddr,
    forwarded_headers: &[&str],
    real_ip: Option<&str>,
    trusted: impl Fn(&IpAddr) -> bool,
) -> IpAddr {
    if !trusted(&peer) {
        return peer;
    }
    let hops: Vec<&str> = forwarded_headers
        .iter()
        .flat_map(|h| h.split(','))
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .collect();
    if !hops.is_empty() {
        // The last trusted relay encountered, if the whole chain
        // is trusted: it is then the closest to the client that we know.
        let mut nearest = peer;
        for hop in hops.iter().rev() {
            match hop.parse::<IpAddr>() {
                Ok(ip) if trusted(&ip) => nearest = ip,
                Ok(ip) => return ip,
                Err(_) => return nearest,
            }
        }
        return nearest;
    }
    real_ip
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer)
}

/// Whether to ask the backend for an uncompressed body (`identity`), so
/// ProxyAuth applies its own `compression` settings.
pub fn strips_upstream_accept_encoding(rule: &RouteRule, config: &AppConfig) -> bool {
    CompressionConfig::route_strips_upstream_accept_encoding(
        rule.compression.as_ref(),
        &config.compression,
    )
}

/// Why the backend did not provide a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpstreamFailure {
    /// Connection refused/reset, DNS, TLS, invalid response, or
    /// all backends in a pool failed.
    Unreachable,
    /// No response within `backend_timeout`.
    Timeout,
}

/// Response when the backend of an existing route does not respond.
///
/// Same statuses as nginx/Envoy (RFC 9110 § 15.6):
/// * `502 Bad Gateway` — ProxyAuth did not get a valid response from
///   the backend (service stopped, connection refused…);
/// * `504 Gateway Timeout` — the backend did not respond in time.
///
/// `503 Service Unavailable` remains reserved for what ProxyAuth itself
/// makes unavailable (maintenance `redirect_protect`, unconfigured
/// feature), and `404` to a URL no route covers.
///
/// `cors` adds the route's CORS headers (local closure of the
/// handler, which knows the route and configuration).
pub(crate) fn upstream_failure(
    why: UpstreamFailure,
    cors: impl FnOnce(&mut HttpResponseBuilder),
) -> HttpResponse {
    let mut resp = match why {
        UpstreamFailure::Unreachable => HttpResponse::BadGateway(),
        UpstreamFailure::Timeout => HttpResponse::GatewayTimeout(),
    };
    resp.append_header(("server", "ProxyAuth"));
    cors(&mut resp);
    resp.body(match why {
        UpstreamFailure::Unreachable => "502 Bad Gateway",
        UpstreamFailure::Timeout => "504 Gateway Timeout",
    })
}

/// Response-side body type. Distinct from `BoxBody` (whose error type
/// is `Infallible`, correct for the *request* bodies this proxy builds
/// itself): a streamed upstream response can fail mid-body, so its
/// error type has to be able to represent that.
pub type ResponseBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

/// Boxes the upstream response without reading its body — the body
/// stays a lazy stream, pulled as the client consumes it. The previous
/// version called `collect().await` here, loading the entire response
/// into memory before emitting a single byte: on a git packfile of a
/// few hundred MB that is as much RAM pinned per concurrent request,
/// plus a first-byte delay equal to the whole transfer.
pub fn incoming_to_boxbody(res: hyper::Response<Incoming>) -> hyper::Response<ResponseBody> {
    let (parts, body) = res.into_parts();
    hyper::Response::from_parts(parts, body.boxed())
}

/// Widens a `BoxBody` (error type `Infallible`) into a `ResponseBody`.
/// `match e {}` is the standard way to discharge an `Infallible` — the
/// value can never exist, so there is no arm to write.
pub fn widen_boxbody(res: hyper::Response<BoxBody>) -> hyper::Response<ResponseBody> {
    let (parts, body) = res.into_parts();
    hyper::Response::from_parts(parts, body.map_err(|e: Infallible| match e {}).boxed())
}

/// Adapts an `http_body::Body` into the `Stream` that
/// `HttpResponse::streaming` expects. Trailer frames are dropped.
pub fn body_to_stream<B>(
    body: B,
) -> impl futures_util::Stream<Item = Result<Bytes, Box<dyn std::error::Error + Send + Sync + 'static>>>
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    BodyStream::new(body).filter_map(|frame| async move {
        match frame {
            Ok(f) => f.into_data().ok().map(Ok),
            Err(e) => Some(Err(
                Box::new(e) as Box<dyn std::error::Error + Send + Sync + 'static>
            )),
        }
    })
}

/// Very small extension → MIME map, good enough for the kind of static
/// assets `static` is meant for (docs sites, SPA builds, downloads).
/// Anything unrecognized falls back to `application/octet-stream`
/// rather than a guess — serving an unknown file as `text/*` risks the
/// browser sniffing it as HTML and executing it (stored XSS via file
/// upload/download endpoints), which a wrong-but-inert binary MIME type
/// avoids.
/// Serves the maintenance-mode page for `RedirectProtectConfig` —
/// reads `path` fresh on every call (see that field's own doc comment
/// for why), guessing the content type the same way `serve_static_file`
/// does. `503 Service Unavailable` regardless of what's being served —
/// the correct HTTP semantics for "temporarily unavailable," so caches
/// and crawlers don't treat this as the route's real content.
///
/// A read failure here (missing file, bad permissions) fails *closed*
/// — a `500` rather than silently falling through to this route's
/// normal content — since the entire point of this gate is to keep
/// matched visitors away from that content; quietly letting them
/// through because the maintenance page itself is misconfigured would
/// defeat the feature at exactly the moment it's needed.
pub async fn serve_redirect_protect_page(path: &str) -> HttpResponse {
    let path_ref = Path::new(path);
    match tokio::fs::read(path_ref).await {
        Ok(bytes) => {
            let content_type = guess_content_type(path_ref);
            HttpResponse::ServiceUnavailable()
                .append_header(("server", "ProxyAuth"))
                .content_type(content_type)
                .body(bytes)
        }
        Err(e) => {
            warn!("redirect_protect: path {path:?} is not readable: {e}");
            HttpResponse::InternalServerError()
                .append_header(("server", "ProxyAuth"))
                .body("500 Internal Server Error")
        }
    }
}

/// Proxies the original request — method, path/query, headers (minus
/// hop-by-hop), and body — to `target`, for
/// `RedirectProtectConfig.target`. Returns `None` on any failure
/// (invalid resulting URI, unreachable backend, timeout), letting the
/// caller fall back to serving `path` as a static file instead — see
/// `RedirectProtectConfig.target`'s own doc comment.
pub async fn proxy_to_redirect_protect_target(
    target: &str,
    req: &HttpRequest,
    body: &web::Bytes,
    data: &web::Data<AppState>,
) -> Option<HttpResponse> {
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let uri_str = format!("{}{}", target.trim_end_matches('/'), path_and_query);
    let uri = match Uri::from_str(&uri_str) {
        Ok(uri) => uri,
        Err(e) => {
            warn!("redirect_protect: invalid target URI \"{uri_str}\": {e}");
            return None;
        }
    };

    let method = Method::from_bytes(req.method().as_str().as_bytes()).unwrap_or(Method::GET);
    let mut request_builder = Request::builder().method(&method).uri(&uri);
    for (name, value) in req.headers().iter() {
        let name_str = name.as_str();
        // Same exclusions the normal proxying path applies to a
        // client's own copy-through — `x-user`/`x-user-roles`/
        // `x-groups` are ProxyAuth-asserted values elsewhere, never
        // meant to be trusted verbatim from whatever a client sent.
        // This function doesn't set them itself, but a naive backend
        // on the other end might still trust them if they arrived at
        // all — excluding them here is the same discipline, not an
        // oversight to skip just because this path is different.
        if is_hop_by_hop_header(name_str)
            || name_str == "x-user"
            || name_str == "x-user-roles"
            || name_str == "x-groups"
            || name_str == "x-user-groups"
        {
            continue;
        }
        // `name`/`value` are actix_web's own header types, backed by
        // a different major version of the `http` crate than hyper
        // uses here — no direct conversion exists between the two,
        // so this goes through raw bytes instead, the same way the
        // normal proxied-request path already does elsewhere in this
        // file.
        if let Ok(hv) = hyper::header::HeaderValue::from_bytes(value.as_bytes()) {
            request_builder = request_builder.header(name_str, hv);
        }
    }

    let hyper_req = request_builder.body(Full::new(body.clone()).boxed()).ok()?;

    let client_opts = ClientOptions {
        use_proxy: false,
        proxy_addr: None,
        use_cert: false,
        cert_path: None,
        key_path: None,
    };
    let client = get_or_build_client(client_opts, &data.config).ok()?;

    // Same shape as a normal proxied request's own timeout — this is
    // meant to actually serve the response body a blocked visitor
    // sees, not a quick internal check, so it gets the same budget a
    // real backend request would.
    let resp = match timeout(
        data.config.backend_timeout_duration(),
        client.request(hyper_req),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        _ => return None,
    };

    let status = resp.status();
    let mut client_resp = HttpResponse::build(to_actix_status(status));
    for (key, value) in resp.headers() {
        let k = key.as_str();
        if is_hop_by_hop_header(k) || k == "server" {
            continue;
        }
        client_resp.append_header((k, value.as_bytes()));
    }
    client_resp.append_header(("server", "ProxyAuth"));

    let body_bytes = resp.into_body().collect().await.ok()?.to_bytes();
    Some(client_resp.body(body_bytes))
}

/// Resolves the actual response a blocked `redirect_protect` visitor
/// gets — `rp.target` if it's set and reaching it succeeds, `rp.path`
/// as a static file otherwise, or a bare `503` if neither is set (or
/// usable). Centralizes the "try target, fall back to path, fall back
/// to a plain response" logic in one place rather than duplicating it
/// at both `redirect_protect` call sites (the IP check and the
/// `paths` session check).
pub async fn resolve_redirect_protect_response(
    rp: &RedirectProtectConfig,
    req: &HttpRequest,
    body: &web::Bytes,
    data: &web::Data<AppState>,
) -> HttpResponse {
    if let Some(target) = &rp.target {
        if let Some(resp) = proxy_to_redirect_protect_target(target, req, body, data).await {
            return resp;
        }
        warn!("redirect_protect: target \"{target}\" unreachable, falling back");
    }

    match &rp.path {
        Some(path) => serve_redirect_protect_page(path).await,
        // Neither `target` (unset, or set but unreachable) nor `path`
        // gives this gate anything to actually show — a generic `503`
        // rather than serving the route's real content, which would
        // defeat the entire point of the gate having matched at all.
        None => HttpResponse::ServiceUnavailable()
            .append_header(("server", "ProxyAuth"))
            .body("503 Service Unavailable"),
    }
}

/// Issues a real request to `target`'s own backend at `check_path`,
/// forwarding the original request's `Cookie` header unchanged, and
/// reports whether the session is genuinely valid — see
/// `ProtectedPathRule::check_path`'s own doc comment for the full
/// reasoning. Any failure at all — an invalid resulting URI, an
/// unreachable backend, a timeout, a non-2xx status, a body that
/// doesn't parse as JSON or doesn't carry the expected field/value
/// when one was configured — is treated as "not authenticated." Fails
/// *closed*, same discipline as the IP check right next to where this
/// is called: a backend that can't be reached, or doesn't answer the
/// way it's expected to, is not the same as one that confirmed the
/// session is valid.
/// Parameters for [`check_backend_session`], grouped to keep the
/// signature small.
pub struct SessionCheck<'a> {
    pub target: &'a str,
    pub check_path: &'a str,
    pub type_return: CheckReturnType,
    pub expected_status: Option<u16>,
    pub expected_field: Option<&'a str>,
    pub expected_value: Option<&'a str>,
    pub req: &'a HttpRequest,
    pub data: &'a web::Data<AppState>,
}

pub async fn check_backend_session(ctx: SessionCheck<'_>) -> bool {
    let SessionCheck {
        target,
        check_path,
        type_return,
        expected_status,
        expected_field,
        expected_value,
        req,
        data,
    } = ctx;
    let uri_str = format!("{}{}", target.trim_end_matches('/'), check_path);
    let Ok(uri) = Uri::from_str(&uri_str) else {
        warn!("redirect_protect: invalid check_path URI \"{uri_str}\"");
        return false;
    };

    let mut request_builder = Request::builder().method(Method::GET).uri(&uri);
    // All Cookie lines joined (HTTP/2 sends one per cookie).
    if let Some(cookie_header) = joined_cookie_header(req) {
        // Same cross-crate `http` type mismatch as in
        // `proxy_to_redirect_protect_target` — actix_web's
        // `HeaderValue` doesn't convert directly into hyper's, so
        // this goes through raw bytes. `hyper::header::COOKIE` is
        // used directly for the name, sidestepping the same issue on
        // that side entirely since it's a plain constant in both
        // crates.
        if let Ok(hv) = hyper::header::HeaderValue::from_bytes(cookie_header.as_bytes()) {
            request_builder = request_builder.header(hyper::header::COOKIE, hv);
        }
    }

    let Ok(hyper_req) = request_builder.body(Empty::<Bytes>::new().boxed()) else {
        return false;
    };

    let client_opts = ClientOptions {
        use_proxy: false,
        proxy_addr: None,
        use_cert: false,
        cert_path: None,
        key_path: None,
    };
    let Ok(client) = get_or_build_client(client_opts, &data.config) else {
        return false;
    };

    // Deliberately short — this check runs ahead of every matching
    // request, and a slow backend here shouldn't make every one of
    // them wait as long as a normal proxied request would.
    let resp = match timeout(Duration::from_millis(3000), client.request(hyper_req)).await {
        Ok(Ok(resp)) => resp,
        _ => return false,
    };
    let status = resp.status();

    match type_return {
        CheckReturnType::StatusCode => match expected_status {
            // A specific code was asked for: exact match only —
            // stricter than "any 2xx", so a route whose real success
            // case is e.g. exactly 200 doesn't also quietly accept a
            // 201 or 204 it never meant to.
            Some(expected) => status.as_u16() == expected,
            // No specific code: the common case — any 2xx counts, a
            // redirect to a login page (302/303) or a 401 correctly
            // doesn't.
            None => status.is_success(),
        },
        CheckReturnType::Json => {
            // A non-2xx response body isn't worth parsing at all —
            // an error page's JSON (if any) was never going to carry
            // a meaningful `expected_field` anyway.
            if !status.is_success() {
                return false;
            }
            // `Json` mode with nothing to actually check is treated
            // as always-false rather than always-true — silently
            // reducing to "any 2xx" would be a surprising, easy to
            // miss downgrade from what the config visibly asked for.
            let Some(field) = expected_field else {
                warn!(
                    "check_backend_session: type_return: json but no expected_field set — treating as never satisfied"
                );
                return false;
            };

            // A hard cap on how much of the body we'll ever read for
            // this — meant to be a small status response
            // (`{"authenticated": true}`, not a page of content), and
            // an operator-configured backend behaving unexpectedly
            // (or, worse, something else entirely answering at that
            // address) shouldn't be able to hold an unbounded amount
            // of memory open on ProxyAuth's side just because a
            // maintenance-mode check happened to hit it.
            pub const MAX_CHECK_BODY_BYTES: u64 = 65536;
            let body_bytes = match timeout(
                Duration::from_millis(2000),
                http_body_util::Limited::new(resp.into_body(), MAX_CHECK_BODY_BYTES as usize)
                    .collect(),
            )
            .await
            {
                Ok(Ok(collected)) => collected.to_bytes(),
                _ => return false,
            };

            let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body_bytes) else {
                return false;
            };

            let Some(actual) = json.get(field).and_then(json_value_as_flat_string) else {
                return false;
            };

            match expected_value {
                Some(expected) => actual == expected,
                // A field named but no expected_value given:
                // presence (with a scalar value at all) is enough on
                // its own.
                None => true,
            }
        }
    }
}

/// Renders a JSON scalar the way an operator would naturally write it
/// in `expected_value` — a string by its own content (no added
/// quotes), a bool/number by their ordinary display form. Arrays,
/// objects, and `null` have no sensible flat form, so they're not
/// something `expected_value` can match against at all.
pub fn json_value_as_flat_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
