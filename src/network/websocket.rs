//! Relais WebSocket (`forward_websocket: true` dans routes.yml).
//!
//! ```yaml
//! vhosts:
//!   - vhost: ["app.example.com"]
//!     routes:
//!       - prefix: "/socket"
//!         target: "ws://127.0.0.1:3000"     # ou wss://, http://, https://
//!         forward_websocket: true
//!         required_login: true              # applied before the tunnel
//! ```
//!
//! Flow, for a WebSocket open request (HTTP/1.1 `GET` with
//! `Upgrade: websocket`) on a route that allows it:
//!
//! 1. All the usual route checks have already happened
//!    (token, `username`/roles, rate limit, filtered headers and
//!    added `X-User`/`X-Forwarded-*`): the request sent to the backend
//!    is the one the proxy would have sent, plus `Connection: Upgrade`
//!    and `Upgrade: websocket`.
//! 2. ProxyAuth opens its own connection to the target (TLS for
//!    `wss://`/`https://`) and performs the WebSocket handshake there.
//! 3. If the backend accepts (`101 Switching Protocols`), ProxyAuth
//!    replies `101` to the client with the backend's headers
//!    (`Sec-WebSocket-Accept`, subprotocol, extensions), then relays
//!    bytes in both directions until one side closes.
//!    Otherwise, the backend's response is returned as-is.
//!
//! Frames are not decoded: the tunnel is transparent (text,
//! binary, ping/pong, end-to-end negotiated `permessage-deflate`
//! compression).
//!
//! # HTTP/2 (RFC 8441)
//!
//! The server advertises extended CONNECT (`SETTINGS_ENABLE_CONNECT_PROTOCOL`).
//! An HTTP/2 client then opens its WebSocket as a stream of the
//! existing connection: `CONNECT` with `:protocol: websocket`, without
//! `Upgrade` or `Sec-WebSocket-Key`. ProxyAuth performs the same HTTP/1.1
//! handshake toward the backend (generating the key and verifying the
//! backend's `Sec-WebSocket-Accept`), replies `200` to the client and
//! relays bytes between the HTTP/2 stream and the backend connection.
//! The backend has nothing special to handle. A vhost in `protocol: h2`
//! thus accepts WebSockets.
//!
//! Limits: only the main `target` (no `backends:`); no outbound proxy.
//! The token is checked at open time: an already-open connection is not
//! cut at its expiry.

use crate::hyper_web::body::Body;
use crate::hyper_web::http::header::{self, HeaderMap, HeaderValue};
use crate::hyper_web::http::{Method, StatusCode, Version};
use crate::hyper_web::{HttpRequest, HttpResponse};
use crate::network::proxy::is_hop_by_hop_header;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Uri;
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tracing::{debug, warn};

use crate::hyper_web::server::{ClientUpgrade, ConnectProtocol};

/// How the client opened its WebSocket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsMode {
    /// HTTP/1.1 `GET` + `Upgrade: websocket` (RFC 6455).
    Http1,
    /// HTTP/2 extended CONNECT with `:protocol: websocket` (RFC 8441).
    Http2,
}

/// RFC 6455 §1.3 GUID, used for `Sec-WebSocket-Accept`.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn accept_for(key: &str) -> String {
    use crate::encoders::compat::general_purpose::standard_encode;
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &input);
    standard_encode(digest.as_ref())
}

fn random_key() -> String {
    use crate::encoders::compat::general_purpose::standard_encode;
    let mut k = [0u8; 16];
    let _ = getrandom::fill(&mut k);
    standard_encode(&k)
}

fn header_has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|v| {
        v.to_str()
            .map(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
            .unwrap_or(false)
    })
}

/// Vraie demande d'ouverture WebSocket ? HTTP/1.1 (RFC 6455 §4.1) ou
/// HTTP/2 (RFC 8441 §4).
pub fn websocket_request(req: &HttpRequest) -> Option<WsMode> {
    let h = req.headers();
    if req.method() == Method::GET
        && req.version() == Version::HTTP_11
        && header_has_token(h, header::CONNECTION, "upgrade")
        && header_has_token(h, header::UPGRADE, "websocket")
        && h.contains_key(header::SEC_WEBSOCKET_KEY)
        && h.contains_key(header::SEC_WEBSOCKET_VERSION)
    {
        return Some(WsMode::Http1);
    }
    let is_ws_connect = req.method() == Method::CONNECT
        && req.version() == Version::HTTP_2
        && req
            .extensions()
            .get::<ConnectProtocol>()
            .is_some_and(|p| p.0.eq_ignore_ascii_case("websocket"));
    is_ws_connect.then_some(WsMode::Http2)
}

/// `ws://` → `http://`, `wss://` → `https://`; no scheme → `http://`.
pub fn normalize_target_url(s: String) -> String {
    if let Some(rest) = s.strip_prefix("ws://") {
        format!("http://{rest}")
    } else if let Some(rest) = s.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if s.starts_with("http://") || s.starts_with("https://") {
        s
    } else {
        format!("http://{s}")
    }
}

fn plain(status: StatusCode, body: &'static str) -> HttpResponse {
    HttpResponse::build(status)
        .insert_header(("server", "ProxyAuth"))
        .body(body)
}

thread_local! {
    /// One connector (trust roots loaded once) per worker.
    static CONNECTOR: hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector> = {
        let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("Failed to load native roots")
            .https_or_http()
            // HTTP/1.1 only: the WebSocket upgrade exists only in h1.
            .enable_http1()
            .wrap_connector(http)
    };
}

/// Opens the tunnel. `request_builder` is the request already prepared by
/// the proxy for `full_url` (filtered headers, identity injected).
pub async fn tunnel(
    req: &HttpRequest,
    mode: WsMode,
    request_builder: hyper::http::request::Builder,
    full_url: &str,
    timeout: Duration,
    idle_timeout: Duration,
    ip: &str,
) -> HttpResponse {
    let Some(client_upgrade) = req.extensions_mut().remove::<ClientUpgrade>() else {
        // Request arrived on a connection with no possible upgrade (HTTP/2).
        return plain(StatusCode::BAD_REQUEST, "WebSocket requires HTTP/1.1");
    };

    let uri: Uri = match full_url.parse() {
        Ok(u) => u,
        Err(_) => return plain(StatusCode::BAD_GATEWAY, "502 Bad Gateway"),
    };

    // Request toward the backend: relative path, plus the two upgrade
    // headers that hop-by-hop filtering (rightly) removed.
    let path = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    // Toward the backend, always the HTTP/1.1 handshake: an HTTP/2
    // client arrives as CONNECT, without a key — ProxyAuth generates one.
    let ws_key = match mode {
        WsMode::Http1 => None,
        WsMode::Http2 => Some(random_key()),
    };
    let mut builder = request_builder
        .method(hyper::Method::GET)
        .uri(path)
        .version(hyper::Version::HTTP_11);
    if let Some(h) = builder.headers_mut() {
        h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        if let Some(k) = &ws_key {
            if let Ok(v) = HeaderValue::from_str(k) {
                h.insert(header::SEC_WEBSOCKET_KEY, v);
            }
            if !h.contains_key(header::SEC_WEBSOCKET_VERSION) {
                h.insert(
                    header::SEC_WEBSOCKET_VERSION,
                    HeaderValue::from_static("13"),
                );
            }
        }
        if !h.contains_key(header::HOST)
            && let Some(auth) = uri.authority()
            && let Ok(v) = HeaderValue::from_str(auth.as_str())
        {
            h.insert(header::HOST, v);
        }
    }
    let backend_req = match builder.body(Empty::<Bytes>::new()) {
        Ok(r) => r,
        Err(e) => {
            warn!(client_ip = %ip, target = %full_url, "websocket: invalid upstream request: {e}");
            return plain(StatusCode::BAD_GATEWAY, "502 Bad Gateway");
        }
    };

    let handshake = async {
        use tower_service::Service;
        let mut connector = CONNECTOR.with(|c| c.clone());
        let io = connector
            .call(uri.clone())
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(io)
            .await
            .map_err(|e| format!("handshake: {e}"))?;
        tokio::task::spawn_local(async move {
            if let Err(e) = conn.with_upgrades().await {
                debug!("websocket upstream connection ended: {e}");
            }
        });
        sender
            .send_request(backend_req)
            .await
            .map_err(|e| format!("request: {e}"))
    };

    let mut backend_resp = match tokio::time::timeout(timeout, handshake).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            warn!(client_ip = %ip, target = %full_url, "websocket: upstream unreachable: {e}");
            return plain(StatusCode::BAD_GATEWAY, "502 Bad Gateway");
        }
        Err(_) => {
            warn!(client_ip = %ip, target = %full_url, "websocket: upstream handshake timed out");
            return plain(StatusCode::GATEWAY_TIMEOUT, "504 Gateway Timeout");
        }
    };

    // Backend refusal (401, 403, 426…): relayed as-is.
    if backend_resp.status() != hyper::StatusCode::SWITCHING_PROTOCOLS {
        let status = backend_resp.status();
        let headers = backend_resp.headers().clone();
        let body = match backend_resp.into_body().collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => Bytes::new(),
        };
        let mut out = HttpResponse::with_body(status, body);
        for (k, v) in headers.iter() {
            if !is_hop_by_hop_header(k.as_str()) {
                out.headers_mut().append(k.clone(), v.clone());
            }
        }
        return out;
    }

    let backend_upgrade = hyper::upgrade::on(&mut backend_resp);

    let res = match mode {
        // 101 to the client, with the backend's handshake
        // (Sec-WebSocket-Accept / -Protocol / -Extensions, Upgrade,
        // Connection): the client provided the key, the backend answered it.
        WsMode::Http1 => {
            let mut res = HttpResponse::new(StatusCode::SWITCHING_PROTOCOLS);
            for (k, v) in backend_resp.headers().iter() {
                res.headers_mut().append(k.clone(), v.clone());
            }
            res
        }
        // 200 to the HTTP/2 client (RFC 8441 §5), after verifying that
        // the backend accepted *our* key. Only the negotiated subprotocol
        // and extensions are forwarded: connection-specific headers do not
        // exist in HTTP/2, and a successful CONNECT must carry neither
        // body nor Content-Length.
        WsMode::Http2 => {
            let expected = ws_key.as_deref().map(accept_for);
            let got = backend_resp
                .headers()
                .get(header::SEC_WEBSOCKET_ACCEPT)
                .and_then(|v| v.to_str().ok());
            if expected.as_deref() != got {
                warn!(client_ip = %ip, target = %full_url, "websocket: upstream returned an invalid Sec-WebSocket-Accept");
                return plain(StatusCode::BAD_GATEWAY, "502 Bad Gateway");
            }
            let mut res = HttpResponse::new(StatusCode::OK);
            for name in [
                header::SEC_WEBSOCKET_PROTOCOL,
                header::SEC_WEBSOCKET_EXTENSIONS,
            ] {
                for v in backend_resp.headers().get_all(&name) {
                    res.headers_mut().append(name.clone(), v.clone());
                }
            }
            res
        }
    };
    let res = res.set_body(Body::none());

    let target = full_url.to_string();
    let ip = ip.to_string();
    tokio::task::spawn_local(async move {
        let (client, backend) = match tokio::join!(client_upgrade.0, backend_upgrade) {
            (Ok(c), Ok(b)) => (c, b),
            (c, b) => {
                debug!(
                    client_ip = %ip, target = %target,
                    "websocket: upgrade failed (client: {:?}, upstream: {:?})",
                    c.err(), b.err()
                );
                return;
            }
        };
        let client = TokioIo::new(client);
        let backend = TokioIo::new(backend);

        // Idle guard: both halves stamp a shared "last activity"
        // timestamp, and the relay is raced against an inactivity
        // watchdog. When the watchdog fires, `select!` drops the relay
        // future, which closes both halves of the tunnel — abandoned
        // sockets no longer pin a task and two connections forever.
        let last = Arc::new(AtomicU64::new(now_millis()));
        let watchdog_last = Arc::clone(&last);
        let mut client = Activity::new(client, Arc::clone(&last));
        let mut backend = Activity::new(backend, last);
        tokio::select! {
            r = tokio::io::copy_bidirectional(&mut client, &mut backend) => match r {
                Ok((up, down)) => debug!(
                    client_ip = %ip, target = %target,
                    "websocket closed ({up} bytes up, {down} bytes down)"
                ),
                Err(e) => debug!(client_ip = %ip, target = %target, "websocket ended: {e}"),
            },
            _ = wait_idle(&watchdog_last, idle_timeout) => {
                warn!(
                    client_ip = %ip, target = %target,
                    "websocket: idle for {:?}, closing tunnel", idle_timeout
                );
            }
        }
    });

    res
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Wraps a stream and stamps a shared last-activity timestamp
/// (milliseconds since the epoch) on every successful read or write.
/// Used by the tunnel's idle watchdog to tell "quiet because idle"
/// from "quiet because closed".
struct Activity<S> {
    inner: S,
    last: Arc<AtomicU64>,
}

impl<S> Activity<S> {
    fn new(inner: S, last: Arc<AtomicU64>) -> Self {
        Self { inner, last }
    }

    fn stamp(&self) {
        self.last.store(now_millis(), Ordering::Relaxed);
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Activity<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, std::task::Poll::Ready(Ok(_))) {
            self.stamp();
        }
        r
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Activity<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(r, std::task::Poll::Ready(Ok(n)) if n > 0) {
            self.stamp();
        }
        r
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Resolves once no byte has flowed in either direction for `idle`.
/// Ticks at half the idle interval, so the tunnel closes within
/// `idle + idle/2` of the last activity — precise enough for an
/// anti-abandonment guard.
async fn wait_idle(last: &Arc<AtomicU64>, idle: Duration) {
    let mut tick = tokio::time::interval(idle / 2);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let elapsed = now_millis().saturating_sub(last.load(Ordering::Relaxed));
        if elapsed >= idle.as_millis() as u64 {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_key_matches_rfc6455_example() {
        // RFC 6455 §1.3
        assert_eq!(
            accept_for("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_ne!(random_key(), random_key());
        assert_eq!(random_key().len(), 24);
    }

    #[test]
    fn target_schemes_are_normalized() {
        assert_eq!(
            normalize_target_url("ws://10.0.0.1:3000/x".into()),
            "http://10.0.0.1:3000/x"
        );
        assert_eq!(
            normalize_target_url("wss://h.example/x".into()),
            "https://h.example/x"
        );
        assert_eq!(
            normalize_target_url("https://h.example".into()),
            "https://h.example"
        );
        assert_eq!(
            normalize_target_url("10.0.0.1:3000".into()),
            "http://10.0.0.1:3000"
        );
    }
}
