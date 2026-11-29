#[cfg(test)]
mod tests {
    use proxyauth::config::config::{AppConfig, RouteRule};
    use proxyauth::network::proxy::{
        find_route_for_redirect_path, init_routes_order, match_route_idx, resolve_tag_csrf_token,
    };
    use crate::helpers::routes::reset_routes_order;
    use std::sync::Mutex;

    /// Les tests partagent le `static` `ORDERED_ROUTE_IDX` — un seul
    /// thread peut appeler `init_routes_order` à la fois, sinon un test
    /// écrase le cache du suivant et les deux échouent.
    static ROUTES_ORDER_LOCK: Mutex<()> = Mutex::new(());

    /// Verrouille le `static` global, initialise les routes, exécute
    /// `f` avec ces routes, puis réinitialise. Les assertions doivent
    /// se faire **dans** le closure : `find_route_for_redirect_path`
    /// retourne `Option<&RouteRule>` (borrow du `Vec` local), qui ne
    /// peut pas survivre au retour de `with_routes`.
    fn with_routes(routes: Vec<RouteRule>, f: impl FnOnce(&[RouteRule])) {
        let _guard = ROUTES_ORDER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_routes_order();
        init_routes_order(&routes);
        f(&routes);
        reset_routes_order();
    }

    /// `prefix` is `RouteRule`'s one genuinely required field (no
    /// serde default) — every other field does have one, so a minimal
    /// JSON object naming just the fields these tests actually care
    /// about is enough, no need to spell out all ~30 fields the way a
    /// literal struct construction would require.
    fn rule(prefix: &str, vhost: &[&str]) -> RouteRule {
        let vhost_json = vhost
            .iter()
            .map(|v| format!("\"{v}\""))
            .collect::<Vec<_>>()
            .join(",");
        let json = format!(r#"{{"prefix": "{prefix}", "vhost": [{vhost_json}]}}"#);
        serde_json::from_str(&json)
            .expect("RouteRule must deserialize given just prefix/vhost — every other field has a serde default")
    }

    /// Same idea for `RouteRule`, but adding a `csrf_token` override —
    /// `None` (the JSON key omitted) leaves it unset (inherits the
    /// global default), `Some(b)` sets it explicitly.
    fn rule_with_csrf(prefix: &str, csrf_token: Option<bool>) -> RouteRule {
        let csrf_field = match csrf_token {
            Some(b) => format!(r#","csrf_token": {b}"#),
            None => String::new(),
        };
        let json = format!(r#"{{"prefix": "{prefix}"{csrf_field}}}"#);
        serde_json::from_str(&json).expect("RouteRule must deserialize with just prefix + optional csrf_token")
    }

    /// `token_expiry_seconds`/`secret`/`users` are `AppConfig`'s only
    /// fields without a serde default — everything else, including
    /// `csrf_token` (defaults to `true`), falls back on its own if
    /// omitted from the JSON.
    fn global_config(csrf_token: Option<bool>) -> AppConfig {
        let csrf_field = match csrf_token {
            Some(b) => format!(r#","csrf_token": {b}"#),
            None => String::new(),
        };
        let json = format!(
            r#"{{"token_expiry_seconds": 3600, "secret": "test-secret", "users": [], "log": {{"type": "disabled"}}{csrf_field}}}"#
        );
        serde_json::from_str(&json).expect("AppConfig must deserialize with just the required fields + optional csrf_token")
    }

    #[test]
    fn find_route_for_redirect_path_picks_the_matching_vhosts_route() {
        // Reproduces the exact real-world bug this function was
        // extracted to fix: an unrelated vhost's "/" route (here,
        // standing in for something like a "cv" site sharing the same
        // routes.yml) appears BEFORE the actual target vhost's own
        // "/" route — a completely ordinary, realistic ordering, not
        // a contrived edge case.
        let routes = vec![
            rule("/", &["cv.example.com"]),
            rule("/", &["demo.proxyauth.app"]),
            rule("/app", &["demo.proxyauth.app"]),
        ];
        with_routes(routes, |routes| {
            let found = find_route_for_redirect_path("/", Some("demo.proxyauth.app"), routes)
                .expect("a route matching / + demo.proxyauth.app must exist");
            assert_eq!(
                found.vhost,
                vec!["demo.proxyauth.app".to_string()],
                "must pick demo.proxyauth.app's own route, not cv.example.com's — even though cv's comes first in the list"
            );
        });
    }

    #[test]
    fn find_route_for_redirect_path_never_picks_a_different_vhosts_route() {
        // The inverse check: requesting cv.example.com must never
        // resolve to demo's route either — this isn't just "first
        // vhost-specific match wins", it's genuinely scoped per host.
        let routes = vec![
            rule("/", &["cv.example.com"]),
            rule("/", &["demo.proxyauth.app"]),
        ];
        with_routes(routes, |routes| {
            let found = find_route_for_redirect_path("/", Some("cv.example.com"), routes)
                .expect("a route matching / + cv.example.com must exist");
            assert_eq!(found.vhost, vec!["cv.example.com".to_string()]);
        });
    }

    #[test]
    fn find_route_for_redirect_path_falls_back_to_a_catchall() {
        // A route with no `vhost` at all (empty list) is a catch-all —
        // matches any host, same semantics as normal request routing.
        let routes = vec![rule("/", &[])];
        with_routes(routes, |routes| {
            assert!(
                find_route_for_redirect_path("/", Some("anything.example.com"), routes).is_some(),
                "a catch-all route must match any host"
            );
        });
    }

    #[test]
    fn find_route_for_redirect_path_same_prefix_catchall_vs_vhost_specific_is_list_order() {
        // NOT a regression test for the original bug — this documents
        // a separate, narrower, pre-existing characteristic of
        // build_route_order/match_route_idx (the same ordering *every*
        // request uses, not something specific to this function):
        // sorting only considers path-prefix specificity, never vhost
        // specificity. Two routes sharing the *exact same* prefix tie
        // in that sort, and a stable sort then falls back to
        // routes.yml's own listed order — so whichever of the two is
        // listed first in routes.yml wins here, catch-all or not.
        //
        // This is NOT the bug that got fixed: the original report and
        // `find_route_for_redirect_path_picks_the_matching_vhosts_route`
        // above both involve two *vhost-specific* routes (neither an
        // actual catch-all) — vhost_matches correctly skips the
        // non-matching one there regardless of list order, since it's
        // checked before a route is even considered a candidate. This
        // test is narrower: a genuine empty-vhost catch-all specifically
        // competing with a vhost-specific route at the identical prefix
        // is a much rarer configuration, and changing it would mean
        // changing build_route_order itself — core routing logic used
        // by every request, not just this one code path — which is out
        // of scope for the vhost bug this function exists to fix.
        let routes = vec![
            rule("/", &[]), // catch-all, listed first -> wins, by list order
            rule("/", &["demo.proxyauth.app"]),
        ];
        with_routes(routes, |routes| {
            let found = find_route_for_redirect_path("/", Some("demo.proxyauth.app"), routes)
                .expect("a route matching / must exist");
            assert_eq!(
                found.vhost,
                Vec::<String>::new(),
                "catch-all listed first wins, by list order"
            );
        });

        // Swap the listing order -> the vhost-specific one wins instead,
        // confirming this really is list-order-dependent, not some
        // fixed "catch-all always wins" rule.
        let routes_swapped = vec![
            rule("/", &["demo.proxyauth.app"]),
            rule("/", &[]),
        ];
        with_routes(routes_swapped, |routes| {
            let found = find_route_for_redirect_path("/", Some("demo.proxyauth.app"), routes)
                .expect("a route matching / must exist");
            assert_eq!(
                found.vhost,
                vec!["demo.proxyauth.app".to_string()],
                "vhost-specific listed first wins, by list order"
            );
        });
    }

    #[test]
    fn find_route_for_redirect_path_none_for_unknown_host_with_no_catchall() {
        let routes = vec![rule("/", &["demo.proxyauth.app"])];
        with_routes(routes, |routes| {
            assert!(
                find_route_for_redirect_path("/", Some("unknown.example.com"), routes).is_none(),
                "no catch-all and no matching vhost -> None"
            );
        });
    }

    #[test]
    fn find_route_for_redirect_path_respects_path_prefix_too() {
        // Not just a vhost bugfix regression test — confirms the
        // function still does its other, original job correctly:
        // picking the right PATH within a vhost that has more than
        // one route.
        let routes = vec![
            rule("/", &["demo.proxyauth.app"]),
            rule("/app", &["demo.proxyauth.app"]),
        ];
        with_routes(routes, |routes| {
            let found = find_route_for_redirect_path("/app", Some("demo.proxyauth.app"), routes)
                .expect("a route matching /app + demo.proxyauth.app must exist");
            assert_eq!(found.prefix, "/app");
        });
    }

    // ── resolve_tag_csrf_token ──────────────────────────────────────
    //
    // Regression tests for a real reported bug: the tag_proxyauth
    // mechanism's {{ csrf_token }} substitution generated a token
    // unconditionally whenever tag_proxyauth was on, ignoring
    // csrf_token/csrf_enabled entirely — so `csrf_token: false`
    // didn't fully disable CSRF-related behavior the way an operator
    // would reasonably expect. resolve_tag_csrf_token is the fix:
    // None (a token that never gets generated at all) whenever CSRF
    // protection is off for the resolved route/vhost.

    #[test]
    fn resolve_tag_csrf_token_none_when_globally_disabled_and_route_has_no_override() {
        let global = global_config(Some(false));
        let route = rule_with_csrf("/", None);
        assert_eq!(resolve_tag_csrf_token(&route, &global), None);
    }

    #[test]
    fn resolve_tag_csrf_token_some_when_globally_enabled_and_route_has_no_override() {
        let global = global_config(Some(true));
        let route = rule_with_csrf("/", None);
        assert!(resolve_tag_csrf_token(&route, &global).is_some());
    }

    #[test]
    fn resolve_tag_csrf_token_none_when_route_overrides_off_despite_global_on() {
        // The exact reported scenario: csrf protection turned off for
        // this specific route/vhost (via its own csrf_token: false),
        // even though the global default is on. Must NOT generate a
        // token — this is precisely the case the original bug got
        // wrong (a token was generated here regardless).
        let global = global_config(Some(true));
        let route = rule_with_csrf("/", Some(false));
        assert_eq!(
            resolve_tag_csrf_token(&route, &global),
            None,
            "a route/vhost that explicitly disables csrf_token must not get a tag_proxyauth-injected CSRF token, even though the global default is on"
        );
    }

    #[test]
    fn resolve_tag_csrf_token_some_when_route_overrides_on_despite_global_off() {
        // The inverse: a route/vhost can also turn csrf ON
        // independently of a globally-off default — confirms this
        // isn't just "global wins", the route's own resolved value is
        // what's actually checked.
        let global = global_config(Some(false));
        let route = rule_with_csrf("/", Some(true));
        assert!(resolve_tag_csrf_token(&route, &global).is_some());
    }

    // ── URL bypass: a protected prefix stays protected however the
    //    path is disguised ─────────────────────────────────────────────
    //
    // The whole value of a route's `prefix` is that a protected prefix
    // can't be dodged by dressing the path up. These go through the same
    // public `match_route_idx` real request routing uses, so they cover
    // canonicalisation AND route selection together: every disguised
    // spelling of `/app` must resolve to the protected route, never slip
    // to a weaker catch-all, and genuinely different paths must not be
    // caught by `/app`.

    /// `/app` (protected) plus a catch-all `/`. `build_route_order` puts
    /// `/` last, so `/app` and every disguised spelling must resolve to
    /// index 0, and only genuinely different paths fall to index 1.
    #[test]
    fn disguised_paths_resolve_to_the_protected_route() {
        let routes = vec![rule("/app", &[]), rule("/", &[])];
        with_routes(routes, |routes| {
            for path in [
                "/app",
                "/app/",
                "/app/sub",
                "/app/../app",       // dot segments normalise back to /app
                "/app/./sub",
                "//app",             // redundant leading slashes
                "///app///sub",
                "/app%2Fsub",        // percent-encoded slash
                "/app%2f..%2fapp",
                "/app\\sub",         // backslash separator
                "/./app",
            ] {
                assert_eq!(
                    match_route_idx(path, None, routes),
                    Some(0),
                    "path {path:?} must route to the protected /app route, not the catch-all"
                );
            }
        });
    }

    #[test]
    fn sibling_and_different_paths_do_not_hit_the_protected_route() {
        let routes = vec![rule("/app", &[]), rule("/", &[])];
        with_routes(routes, |routes| {
            for path in [
                "/application", // substring, not a prefix boundary
                "/app-extra",
                "/apps",
                "/other",
                "/APP", // case-sensitive: a different path
            ] {
                assert_eq!(
                    match_route_idx(path, None, routes),
                    Some(1),
                    "path {path:?} must fall to the catch-all, never silently onto /app"
                );
            }
        });
    }

    #[test]
    fn no_catch_all_means_disguised_paths_still_match_but_outsiders_miss() {
        // Without a catch-all, the disguises still match /app (Some(0)),
        // and a path outside the prefix matches nothing at all rather
        // than leaking onto the protected route.
        let routes = vec![rule("/app", &[])];
        with_routes(routes, |routes| {
            assert_eq!(match_route_idx("/app/../app", None, routes), Some(0));
            assert_eq!(match_route_idx("//app//x", None, routes), Some(0));
            assert_eq!(match_route_idx("/application", None, routes), None);
            assert_eq!(match_route_idx("/APP", None, routes), None);
        });
    }
}

#[cfg(test)]
mod cookie_header_tests {
    use proxyauth::network::proxy::{joined_cookie_header, request_cookie};
    use proxyauth::hyper_web::test::TestRequest;

    /// Navigateur en HTTP/2 : une ligne `Cookie` par cookie, et un cookie de
    /// consentement (régie publicitaire) envoyé avant `session_token`.
    #[tokio::test]
    async fn session_cookie_found_in_any_cookie_line() {
        let req = TestRequest::default()
            .append_header(("cookie", "FCCDCF=%5Bnull%2Cnull%5D"))
            .append_header(("cookie", "session_token=abc123"))
            .to_http_request();
        assert_eq!(request_cookie(&req, "session_token"), Some("abc123"));
        assert_eq!(request_cookie(&req, "FCCDCF"), Some("%5Bnull%2Cnull%5D"));
        assert_eq!(
            joined_cookie_header(&req).as_deref(),
            Some("FCCDCF=%5Bnull%2Cnull%5D; session_token=abc123")
        );
    }

    #[tokio::test]
    async fn single_line_and_absent_cookie() {
        let req = TestRequest::default()
            .append_header(("cookie", "a=1; session_token=xyz; b=2"))
            .to_http_request();
        assert_eq!(request_cookie(&req, "session_token"), Some("xyz"));
        let empty = TestRequest::default().to_http_request();
        assert_eq!(request_cookie(&empty, "session_token"), None);
        assert_eq!(joined_cookie_header(&empty), None);
        // Un nom qui ne fait que commencer pareil n'est pas confondu.
        let other = TestRequest::default()
            .append_header(("cookie", "session_token_old=1"))
            .to_http_request();
        assert_eq!(request_cookie(&other, "session_token"), None);
    }
}

#[cfg(test)]
mod forwarded_ip_tests {
    use proxyauth::network::proxy::{html_escape, resolve_client_ip};
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    // 10.0.0.5 is our load balancer; loopback is always trusted.
    fn trusted(i: &IpAddr) -> bool {
        i.is_loopback() || *i == ip("10.0.0.5")
    }

    #[test]
    fn a_client_cannot_choose_its_ip() {
        // nginx appends the real address to whatever the client sent.
        let got = resolve_client_ip(ip("10.0.0.5"), &["1.2.3.4, 203.0.113.9"], None, trusted);
        assert_eq!(
            got,
            ip("203.0.113.9"),
            "the right-most untrusted hop is the client"
        );
        // Two trusted hops in front: still the first untrusted from the right.
        let got = resolve_client_ip(
            ip("127.0.0.1"),
            &["6.6.6.6, 203.0.113.9, 10.0.0.5"],
            None,
            trusted,
        );
        assert_eq!(got, ip("203.0.113.9"));
    }

    #[test]
    fn no_trusted_hops_falls_back_to_the_connection_ip() {
        let got = resolve_client_ip(ip("8.8.8.8"), &["1.1.1.1"], None, |_| false);
        assert_eq!(got, ip("8.8.8.8"));
    }

    #[test]
    fn html_escape_escapes_the_usual_offenders() {
        assert_eq!(html_escape("a<b>&c"), "a&lt;b&gt;&amp;c");
        assert_eq!(html_escape("say \"hi\""), "say &quot;hi&quot;");
        assert_eq!(html_escape("no specials"), "no specials");
    }
}
