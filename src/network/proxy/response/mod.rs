use super::body::is_navigation;
use crate::hyper_web::{HttpRequest, HttpResponse, http::header};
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
