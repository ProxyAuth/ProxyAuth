#[cfg(test)]
mod tests {
    use proxyauth::hyper_web::http::header::{self, HeaderMap, HeaderValue};
    use proxyauth::network::security_headers::{BASELINE_CSP, DiscoveryCsp, apply_baseline};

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
