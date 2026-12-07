use super::body::is_navigation;
use super::client::{
    check_static_auth, refresh_on_public_route, serve_static_file, validate_and_refresh,
};
use super::headers::{
    ResponseBody, SessionCheck, UpstreamFailure, body_to_stream, check_backend_session, client_ip,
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

// The two large forwarding functions and the top-level dispatch live in
// sibling modules to keep this file at a readable size. `use super::*`
// in each child re-uses the import block above, so the whole module
// keeps a single source of truth for its dependencies.
mod inner;
mod with_proxy;
mod without_proxy;

pub use inner::global_proxy_inner;
pub use with_proxy::proxy_with_proxy;
pub use without_proxy::proxy_without_proxy;
