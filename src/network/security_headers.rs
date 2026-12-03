//! Automatic security headers (`"discovery-csp": "auto"`).
//!
//! ```json
//! { "discovery-csp": "auto" }
//! ```
//!
//! With `auto`, ProxyAuth adds to every response served **over HTTPS** a
//! baseline of headers that protect any site without breaking it:
//!
//! | Header | Value | Protects against |
//! |---|---|---|
//! | `Content-Security-Policy` | `frame-ancestors 'self'; base-uri 'self'; object-src 'none'; form-action 'self'; upgrade-insecure-requests` | clickjacking, `<base>` injection, plugins, form hijacking, mixed content |
//! | `X-Frame-Options` | `SAMEORIGIN` | clickjacking (older browsers) |
//! | `X-Content-Type-Options` | `nosniff` | XSS via MIME type sniffing |
//! | `Referrer-Policy` | `strict-origin-when-cross-origin` | URL leakage (tokens, paths) to other sites |
//! | `Strict-Transport-Security` | `max-age=31536000` | forced downgrade to HTTP, intercepted cookies |
//! | `Cross-Origin-Opener-Policy` | `same-origin-allow-popups` | cross-window attacks (tabnabbing, XS-Leaks) |
//! | `X-XSS-Protection` | `0` | disables the XSS filter of older browsers, itself exploitable |
//!
//! The CSP policy intentionally does **not restrict scripts or styles**
//! (`script-src`, `style-src`…): those are what break existing
//! applications (inline scripts, CDN). It locks down what serves no
//! legitimate site: being framed by another site, changing the URL base,
//! loading plugins, sending a form elsewhere.
//!
//! Rules:
//! * **HTTPS only**: nothing is added on a plain connection
//!   (HSTS has no meaning there, and an HTTP site is not yet meant to be
//!   protected this way).
//! * **The backend keeps control**: a header the response already carries
//!   is never replaced or duplicated. An application that sends its own
//!   CSP (for example to allow a partner to frame it) is not touched, and
//!   if that CSP sets `frame-ancestors`, no `X-Frame-Options` is added to
//!   contradict it.
//! * A vhost can disable itself (`discovery-csp: off` in routes.yml),
//!   or enable it alone when config.json does not.

use crate::AppState;
use crate::hyper_web::dev::{Middleware, Next, ServiceFuture, ServiceRequest};
use crate::hyper_web::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use crate::hyper_web::web;
use crate::network::proxy::{find_vhost_route, request_host};
use serde::{Deserialize, Serialize};

/// Value of `discovery-csp`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DiscoveryCsp {
    /// Baseline security headers on all HTTPS responses.
    Auto,
    /// Nothing is added (default).
    #[default]
    Off,
}

/// The baseline applied by `auto`.
pub const BASELINE_CSP: &str = "frame-ancestors 'self'; base-uri 'self'; object-src 'none'; form-action 'self'; upgrade-insecure-requests";

fn baseline() -> [(HeaderName, HeaderValue); 7] {
    [
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(BASELINE_CSP),
        ),
        (
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("SAMEORIGIN"),
        ),
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ),
        (
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin-allow-popups"),
        ),
        (header::X_XSS_PROTECTION, HeaderValue::from_static("0")),
    ]
}

/// Adds the baseline headers to `headers` that are not already present.
/// Returns the number of headers added.
pub fn apply_baseline(headers: &mut HeaderMap) -> usize {
    // The application itself sets who can frame it (`frame-ancestors`
    // in its CSP): do not add an X-Frame-Options that would contradict it
    // on older browsers.
    let app_sets_framing = headers
        .get_all(header::CONTENT_SECURITY_POLICY)
        .iter()
        .chain(
            headers
                .get_all(header::CONTENT_SECURITY_POLICY_REPORT_ONLY)
                .iter(),
        )
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.to_ascii_lowercase().contains("frame-ancestors"));
    let mut added = 0;
    for (name, value) in baseline() {
        if name == header::X_FRAME_OPTIONS && app_sets_framing {
            continue;
        }
        // `Content-Security-Policy-Report-Only` set by the application:
        // it is in the process of setting its own CSP, let it do so.
        if name == header::CONTENT_SECURITY_POLICY
            && headers.contains_key(header::CONTENT_SECURITY_POLICY_REPORT_ONLY)
        {
            continue;
        }
        if !headers.contains_key(&name) {
            headers.insert(name, value);
            added += 1;
        }
    }
    added
}

/// Effective setting for a request: the vhost's, otherwise config.json.
pub fn mode_for(state: &AppState, host: Option<&str>) -> DiscoveryCsp {
    find_vhost_route(host, &state.routes.routes)
        .and_then(|r| r.discovery_csp)
        .or(state.config.discovery_csp)
        .unwrap_or_default()
}

/// Middleware, to register with `App::wrap`.
pub struct SecurityHeaders {
    pub state: web::Data<AppState>,
}

impl Middleware for SecurityHeaders {
    fn call(&self, req: ServiceRequest, next: Next) -> ServiceFuture {
        // HTTPS only: the connection itself is TLS.
        if !req.app_config().secure() {
            return next.call(req);
        }
        let host = request_host(req.request());
        if mode_for(&self.state, host.as_deref()) != DiscoveryCsp::Auto {
            return next.call(req);
        }
        let fut = next.call(req);
        Box::pin(async move {
            let mut res = fut.await?;
            apply_baseline(res.headers_mut());
            Ok(res)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_the_whole_baseline_to_a_bare_response() {
        let mut h = HeaderMap::new();
        assert_eq!(apply_baseline(&mut h), 7);
        assert_eq!(h[header::CONTENT_SECURITY_POLICY], BASELINE_CSP);
        assert_eq!(h[header::X_FRAME_OPTIONS], "SAMEORIGIN");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::STRICT_TRANSPORT_SECURITY], "max-age=31536000");
        assert!(BASELINE_CSP.contains("frame-ancestors 'self'"));
        assert!(
            !BASELINE_CSP.contains("script-src"),
            "scripts are never restricted"
        );
    }

    #[test]
    fn never_overrides_what_the_backend_sent() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("frame-ancestors https://partner.example"),
        );
        h.insert(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("ALLOW-FROM https://partner.example"),
        );
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        );
        assert_eq!(apply_baseline(&mut h), 4);
        assert_eq!(h.get_all(header::CONTENT_SECURITY_POLICY).iter().count(), 1);
        assert_eq!(
            h[header::X_FRAME_OPTIONS],
            "ALLOW-FROM https://partner.example"
        );
        assert_eq!(
            h[header::CONTENT_SECURITY_POLICY],
            "frame-ancestors https://partner.example"
        );
        assert_eq!(
            h[header::STRICT_TRANSPORT_SECURITY],
            "max-age=63072000; includeSubDomains"
        );
    }

    #[test]
    fn no_x_frame_options_when_the_app_sets_frame_ancestors() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("frame-ancestors https://partner.example"),
        );
        apply_baseline(&mut h);
        assert!(
            !h.contains_key(header::X_FRAME_OPTIONS),
            "would contradict the app's own framing rule"
        );
        assert!(h.contains_key(header::X_CONTENT_TYPE_OPTIONS));
    }

    #[test]
    fn report_only_policy_is_respected() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_SECURITY_POLICY_REPORT_ONLY,
            HeaderValue::from_static("default-src 'self'"),
        );
        apply_baseline(&mut h);
        assert!(!h.contains_key(header::CONTENT_SECURITY_POLICY));
        assert!(h.contains_key(header::X_FRAME_OPTIONS));
    }

    #[test]
    fn parses_config_values() {
        assert_eq!(
            serde_json::from_str::<DiscoveryCsp>(r#""auto""#).unwrap(),
            DiscoveryCsp::Auto
        );
        assert_eq!(
            serde_json::from_str::<DiscoveryCsp>(r#""off""#).unwrap(),
            DiscoveryCsp::Off
        );
        assert!(serde_json::from_str::<DiscoveryCsp>(r#""strict""#).is_err());
    }
}
