use proxyauth::config::config::RouteConfig;
use proxyauth::network::ratelimit::*;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use crate::helpers::routes::reset_routes_order;
use proxyauth::network::proxy::init_routes_order;

/// Les tests partagent le `static` `ORDERED_ROUTE_IDX` — un seul thread
/// peut appeler `init_routes_order` à la fois, sinon un test écrase le
/// cache du suivant et les deux échouent.
static ROUTES_ORDER_LOCK: Mutex<()> = Mutex::new(());

fn with_routes_order<R>(
    routes: RouteConfig,
    f: impl FnOnce(&[proxyauth::config::config::RouteRule]) -> R,
) -> R {
    let _guard = ROUTES_ORDER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_routes_order();
    let expanded = routes.expand_vhost_groups().routes;
    init_routes_order(&expanded);
    f(&expanded)
}

fn cfg(yaml: &str) -> RateLimitConfig {
    serde_yaml::from_str(yaml).unwrap()
}

const S: u64 = 1_000_000_000;

#[test]
fn catch_all_route_limits_its_prefix_and_login_paths_only() {
    let routes: RouteConfig = serde_yaml::from_str(
        r#"
routes:
  - prefix: "/app"
    target: "http://127.0.0.1:1"
    ratelimit:
      limit_req_per_sec: 1
      burst: 5
      auth:
        limit_req_per_sec: 1
        burst: 3
"#,
    )
    .unwrap();
    with_routes_order(routes, |routes| {
        let rl = RateLimiters::from_routes(routes).unwrap();
        let general = rl
            .resolve(routes, "/app/x", Some("localhost"))
            .map(|e| Arc::as_ptr(&e.limiter));
        let auth = rl
            .resolve(routes, "/auth", Some("localhost"))
            .map(|e| Arc::as_ptr(&e.limiter));
        assert!(
            general.is_some() && auth.is_some() && general != auth,
            "route and auth limits are distinct"
        );
        assert!(
            rl.resolve(routes, "/", Some("localhost")).is_none(),
            "a path no route serves must not consume the route's quota"
        );
        assert!(rl.resolve(routes, "/other", None).is_none());
    });
}

#[test]
fn a_route_with_its_own_block_has_its_own_counter() {
    let routes: RouteConfig = serde_yaml::from_str(
        r#"
vhosts:
  - vhost: ["app.example.com"]
    ratelimit: { limit_req_per_sec: 10, burst: 20 }
    routes:
      - { prefix: "/", target: "http://127.0.0.1:1" }
      - { prefix: "/docs", target: "http://127.0.0.1:1" }
      - prefix: "/search"
        target: "http://127.0.0.1:1"
        ratelimit: { limit_req_per_sec: 10, burst: 20 }   # same values, own block
      - prefix: "/export"
        target: "http://127.0.0.1:1"
        ratelimit: { limit_req_per_sec: 10, burst: 20 }
"#,
    )
    .unwrap();
    with_routes_order(routes, |routes| {
        let rl = RateLimiters::from_routes(routes).unwrap();
        let host = Some("app.example.com");
        let id = |path: &str| {
            rl.resolve(routes, path, host)
                .map(|e| Arc::as_ptr(&e.limiter))
        };

        assert!(id("/").is_some());
        assert_eq!(
            id("/"),
            id("/docs/x"),
            "routes inheriting the group share one counter"
        );
        assert_ne!(
            id("/search"),
            id("/"),
            "an own block is separate, even with identical values"
        );
        assert_ne!(
            id("/search"),
            id("/export"),
            "two own blocks are separate from each other"
        );
        assert_eq!(
            id("/auth"),
            id("/"),
            "login paths follow the vhost's (group) limit"
        );
    });
}

#[test]
fn auth_only_block_limits_login_paths_and_not_routes() {
    let routes: RouteConfig = serde_yaml::from_str(
        r#"
vhosts:
  - vhost: ["app.example.com"]
    ratelimit:
      auth:
        limit_req_per_sec: 10
        burst: 3
        timeout: 300
        key: ip
    routes:
      - { prefix: "/", target: "http://127.0.0.1:1" }
"#,
    )
    .unwrap();
    with_routes_order(routes, |routes| {
        let rl = RateLimiters::from_routes(routes).unwrap();
        let host = Some("app.example.com");
        assert!(
            rl.resolve(routes, "/", host).is_none(),
            "routes are not limited"
        );
        assert!(rl.resolve(routes, "/page", host).is_none());
        assert!(
            rl.resolve(routes, "/auth", host).is_some(),
            "login paths are"
        );
        assert!(rl.resolve(routes, "/refresh_token", host).is_some());
    });

    // Nothing at all, or route settings without a rate: refused.
    for bad in ["{}", "{ burst: 5, auth: { limit_req_per_sec: 1 } }"] {
        let yaml = format!(
            "routes:\n  - {{ prefix: \"/\", target: \"http://127.0.0.1:1\", ratelimit: {bad} }}\n"
        );
        let r: RouteConfig = serde_yaml::from_str(&yaml).unwrap();
        let r = r.expand_vhost_groups().routes;
        assert!(
            RateLimiters::from_routes(&r).is_err(),
            "{bad} must be refused"
        );
    }
}

#[test]
fn bandwidth_max_is_one_counter_for_the_whole_vhost() {
    let dir = std::env::temp_dir().join(format!("pa-bw-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let page = dir.join("busy.html");
    std::fs::write(&page, "<h1>busy</h1>").unwrap();
    let yaml = format!(
        r#"
vhosts:
  - vhost: ["app.example.com"]
    bandwith_max:                       # the spelling from the request works too
      request_per_second: 3
      static_page: "{}"
    routes:
      - {{ prefix: "/", target: "http://127.0.0.1:1" }}
      - {{ prefix: "/api", target: "http://127.0.0.1:1" }}
"#,
        page.display()
    );
    let routes: RouteConfig = serde_yaml::from_str(&yaml).unwrap();
    with_routes_order(routes, |routes| {
        let rl = RateLimiters::from_routes(routes).unwrap();
        assert!(!rl.is_empty(), "cap counters must be tracked");
        let host = Some("app.example.com");
        let a = rl.resolve_cap(routes, "/", host).unwrap();
        let b = rl.resolve_cap(routes, "/api/x", host).unwrap();
        assert!(
            Arc::ptr_eq(a, b),
            "routes inheriting the vhost share one cap"
        );
        assert!(
            rl.resolve_cap(routes, "/.well-known/acme-challenge/t", host)
                .is_none()
        );
        // 3 requests pass, whatever path or client; the 4th gets the page.
        for _ in 0..3 {
            assert!(matches!(a.limiter.check("*"), Decision::Allow { .. }));
        }
        assert!(matches!(b.limiter.check("*"), Decision::Deny { .. }));
        assert_eq!(&a.page.body()[..], b"<h1>busy</h1>");
        assert_eq!(a.page.content_type, "text/html; charset=utf-8");
        // Who is subject to the cap.
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        assert!(a.applies_to(ip("203.0.113.9")), "no lists: everyone");
    });

    let filtered_yaml = yaml.replace(
        "      static_page:",
        "      ip_filtered: [\"0.0.0.0/0\", \"::/0\"]\n      ip_nofiltered: [\"192.168.0.0/24\", \"fe80::/64\", \"10.1.2.3\"]\n      static_page:",
    );
    let routes2: RouteConfig = serde_yaml::from_str(&filtered_yaml).unwrap();
    with_routes_order(routes2, |routes2| {
        let rl2 = RateLimiters::from_routes(routes2).unwrap();
        let c = rl2
            .resolve_cap(routes2, "/", Some("app.example.com"))
            .unwrap();
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        assert!(
            c.applies_to(ip("203.0.113.9")),
            "an outside address is capped"
        );
        assert!(c.applies_to(ip("2001:db8::1")));
        assert!(
            !c.applies_to(ip("192.168.0.42")),
            "the internal network never is"
        );
        assert!(!c.applies_to(ip("fe80::1234")));
        assert!(!c.applies_to(ip("10.1.2.3")), "a single address works too");
        assert!(c.applies_to(None), "unknown address: capped");
    });

    let only = yaml.replace(
        "      static_page:",
        "      ip_filtered: [\"203.0.113.0/24\"]\n      static_page:",
    );
    let r3: RouteConfig = serde_yaml::from_str(&only).unwrap();
    with_routes_order(r3, |r3| {
        let rl3 = RateLimiters::from_routes(r3).unwrap();
        let c3 = rl3.resolve_cap(r3, "/", Some("app.example.com")).unwrap();
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        assert!(c3.applies_to(ip("203.0.113.7")) && !c3.applies_to(ip("198.51.100.1")));
    });
    // Invalid entries stop startup — `fe80::00::00/64` has two `::`.
    let bad_net = yaml.replace(
        "      static_page:",
        "      ip_nofiltered: [\"fe80::00::00/64\"]\n      static_page:",
    );
    let r4: RouteConfig = serde_yaml::from_str(&bad_net).unwrap();
    let err = RateLimiters::from_routes(&r4.expand_vhost_groups().routes).unwrap_err();
    assert!(
        err.contains("ip_nofiltered") && err.contains("fe80::00::00/64"),
        "{err}"
    );
    // Excluded paths: never capped, never counted.
    let ex = yaml.replace(
        "      static_page:",
        "      exclude: ['\\.(css|js|png|svg|woff2)$', '^/healthz$']\n      static_page:",
    );
    let r5: RouteConfig = serde_yaml::from_str(&ex).unwrap();
    with_routes_order(r5, |r5| {
        let rl5 = RateLimiters::from_routes(r5).unwrap();
        let host = Some("app.example.com");
        assert!(rl5.resolve_cap(r5, "/static/app.js", host).is_none());
        assert!(rl5.resolve_cap(r5, "/img/logo.png", host).is_none());
        assert!(rl5.resolve_cap(r5, "/healthz", host).is_none());
        assert!(
            rl5.resolve_cap(r5, "/page", host).is_some(),
            "other paths are still capped"
        );
    });
    let bad_re = yaml.replace(
        "      static_page:",
        "      exclude: ['(']\n      static_page:",
    );
    let r6: RouteConfig = serde_yaml::from_str(&bad_re).unwrap();
    assert!(
        RateLimiters::from_routes(&r6.expand_vhost_groups().routes)
            .unwrap_err()
            .contains("exclude")
    );
    // A missing page stops startup.
    let bad = yaml.replace("busy.html", "missing.html");
    let routes: RouteConfig = serde_yaml::from_str(&bad).unwrap();
    assert!(RateLimiters::from_routes(&routes.expand_vhost_groups().routes).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

const SEC: u64 = 1_000_000_000;

#[test]
fn progressive_penalty_grows_then_is_forgotten() {
    let q = cfg("limit_req_per_sec: 1\nburst: 1\ntimeout: 10\npenalty: { factor: 3, max: 60, forget_after: 300 }")
        .quota()
        .unwrap();
    let l = Limiter::new(q);
    let deny_secs = |d: Decision| match d {
        Decision::Deny { retry_after } => retry_after.as_secs(),
        Decision::Allow { .. } => 0,
    };
    let mut t = 0;
    assert!(matches!(l.check_at("k", t), Decision::Allow { .. }));
    // 1st offence: 10 s; 2nd: 30 s; 3rd: 90 s capped at 60 s.
    assert_eq!(deny_secs(l.check_at("k", t)), 10);
    t += 11 * SEC;
    assert!(matches!(l.check_at("k", t), Decision::Allow { .. }));
    assert_eq!(deny_secs(l.check_at("k", t)), 30);
    t += 31 * SEC;
    assert!(matches!(l.check_at("k", t), Decision::Allow { .. }));
    assert_eq!(deny_secs(l.check_at("k", t)), 60);
    // Requests refused during a block do not extend it.
    assert_eq!(deny_secs(l.check_at("k", t + SEC)), 59);
    // Quiet for longer than forget_after: back to the base timeout.
    t += 400 * SEC;
    assert!(matches!(l.check_at("k", t), Decision::Allow { .. }));
    assert_eq!(deny_secs(l.check_at("k", t)), 10);
    // Without penalty: always the same timeout.
    let plain = Limiter::new(
        cfg("limit_req_per_sec: 1\nburst: 1\ntimeout: 10")
            .quota()
            .unwrap(),
    );
    for i in 0..3u64 {
        let at = i * 11 * SEC;
        assert!(matches!(plain.check_at("k", at), Decision::Allow { .. }));
        assert_eq!(deny_secs(plain.check_at("k", at)), 10);
    }
}

#[test]
fn cpu_sampling_interval() {
    let a: AdaptiveConfig = serde_yaml::from_str("{}").unwrap();
    assert_eq!(a.sample_interval, 2.0, "every 2 s by default");
    for (y, v) in [
        ("{ sample_interval: 5 }", 5.0),
        ("{ sample_interval: \"3s\" }", 3.0),
        ("{ interval: \"500ms\" }", 0.5),
    ] {
        assert_eq!(
            serde_yaml::from_str::<AdaptiveConfig>(y)
                .unwrap()
                .sample_interval,
            v,
            "{y}"
        );
    }
    assert!(serde_yaml::from_str::<AdaptiveConfig>("{ sample_interval: soon }").is_err());
}

#[test]
fn expensive_requests_use_more_of_the_bucket() {
    let l = Limiter::new(cfg("limit_req_per_sec: 1\nburst: 10").quota().unwrap());
    // A request costing 4 uses four tokens: two pass, the third does not.
    assert!(matches!(
        l.check_weighted_at("k", 0, 4.0),
        Decision::Allow { .. }
    ));
    assert!(matches!(
        l.check_weighted_at("k", 0, 4.0),
        Decision::Allow { .. }
    ));
    assert!(matches!(
        l.check_weighted_at("k", 0, 4.0),
        Decision::Deny { .. }
    ));
    // Two plain requests still fit in what is left.
    assert!(matches!(
        l.check_weighted_at("k", 0, 1.0),
        Decision::Allow { .. }
    ));
    assert!(matches!(
        l.check_weighted_at("k", 0, 1.0),
        Decision::Allow { .. }
    ));
    assert!(matches!(
        l.check_weighted_at("k", 0, 1.0),
        Decision::Deny { .. }
    ));
    // A full bucket always admits one request, however heavy.
    let l = Limiter::new(cfg("limit_req_per_sec: 1\nburst: 2").quota().unwrap());
    assert!(matches!(
        l.check_weighted_at("k", 0, 50.0),
        Decision::Allow { .. }
    ));
}

#[test]
fn cost_rules_and_adaptive_factor() {
    let c = cfg(r#"
limit_req_per_sec: 5
burst: 20
costs:
  - { regex: '\.(zip|tar\.gz)$', cost: 10 }
  - { methods: ["post", "PUT"], cost: 2 }
adaptive: { cpu_threshold: 70, min_factor: 0.25 }
"#);
    c.quota().unwrap();
    let routes: RouteConfig = serde_yaml::from_str(
        r#"
routes:
  - prefix: "/"
    target: "http://127.0.0.1:1"
    ratelimit:
      limit_req_per_sec: 5
      burst: 20
      costs:
        - { regex: '\.(zip|tar\.gz)$', cost: 10 }
        - { methods: ["post", "PUT"], cost: 2 }
"#,
    )
    .unwrap();
    with_routes_order(routes, |routes| {
        let rl = RateLimiters::from_routes(routes).unwrap();
        let e = rl.resolve(routes, "/x", None).unwrap();
        assert_eq!(e.weight("GET", "/repo/archive/main.zip").1, 10);
        assert_eq!(e.weight("GET", "/repo/archive/main.tar.gz").1, 10);
        assert_eq!(e.weight("POST", "/form").1, 2);
        assert_eq!(e.weight("GET", "/page").1, 1);
    });

    let a = AdaptiveConfig {
        cpu_threshold: 70,
        min_factor: 0.25,
        sample_interval: 2.0,
    };
    assert_eq!(a.factor(50), 1.0);
    assert_eq!(a.factor(70), 1.0);
    assert!(
        (a.factor(85) - 0.625).abs() < 1e-9,
        "halfway: halfway between 1 and 0.25"
    );
    assert_eq!(a.factor(100), 0.25);

    for bad in [
        "limit_req_per_sec: 1\nburst: 5\ncosts: [{ regex: 'x', cost: 6 }]", // cost > burst
        "limit_req_per_sec: 1\ncosts: [{ cost: 2 }]",                       // no regex nor methods
        "limit_req_per_sec: 1\npenalty: { factor: 2 }", // penalty without timeout
        "limit_req_per_sec: 1\ntimeout: 10\npenalty: { factor: 1 }", // factor < 2
        "limit_req_per_sec: 1\nadaptive: { cpu_threshold: 100 }", // threshold out of range
        "limit_req_per_sec: 1\nadaptive: { min_factor: 0 }", // factor out of range
        "limit_req_per_sec: 1\nadaptive: { sample_interval: 0.1 }", // too often
    ] {
        assert!(cfg(bad).quota().is_err(), "{bad} must be refused");
    }
}

#[test]
fn per_second_with_burst() {
    let q = cfg("limit_req_per_sec: 5\nburst: 5").quota().unwrap();
    let l = Limiter::new(q);
    for i in 0..5 {
        assert!(
            matches!(l.check_at("a", 0), Decision::Allow { .. }),
            "req {i}"
        );
    }
    assert!(matches!(l.check_at("a", 0), Decision::Deny { .. }));
    // Une autre clé a son propre compteur.
    assert!(matches!(
        l.check_at("b", 0),
        Decision::Allow { remaining: 4 }
    ));
    // 200 ms plus tard : une place s'est libérée (T = 200 ms).
    assert!(matches!(l.check_at("a", S / 5), Decision::Allow { .. }));
    assert!(matches!(l.check_at("a", S / 5), Decision::Deny { .. }));
}

#[test]
fn limit_request_over_period() {
    let q = cfg("limit_request: 3\nperiod: 60").quota().unwrap();
    assert_eq!(q.burst, 3);
    let l = Limiter::new(q);
    for _ in 0..3 {
        assert!(matches!(l.check_at("a", 0), Decision::Allow { .. }));
    }
    match l.check_at("a", 0) {
        Decision::Deny { retry_after } => assert_eq!(retry_after, Duration::from_secs(20)),
        d => panic!("{d:?}"),
    }
    assert!(matches!(l.check_at("a", 20 * S), Decision::Allow { .. }));
}

#[test]
fn timeout_blocks_after_exceeding() {
    let q = cfg("limit_req_per_sec: 1\nburst: 1\ntimeout: 10")
        .quota()
        .unwrap();
    let l = Limiter::new(q);
    assert!(matches!(l.check_at("a", 0), Decision::Allow { .. }));
    match l.check_at("a", 0) {
        Decision::Deny { retry_after } => assert_eq!(retry_after, Duration::from_secs(10)),
        d => panic!("{d:?}"),
    }
    // Le débit seul l'aurait relâché après 1 s ; le blocage tient 10 s.
    assert!(matches!(l.check_at("a", 2 * S), Decision::Deny { .. }));
    assert!(matches!(l.check_at("a", 10 * S), Decision::Allow { .. }));
}

#[test]
fn invalid_configs_are_rejected() {
    assert!(cfg("burst: 5").quota().is_err());
    assert!(
        cfg("limit_req_per_sec: 5\nlimit_request: 5")
            .quota()
            .is_err()
    );
    assert!(cfg("limit_req_per_sec: 0").quota().is_err());
    assert!(cfg("limit_req_per_sec: 5\nperiod: 10").quota().is_err());
    assert!(serde_yaml::from_str::<RateLimitConfig>("limit_req_per_sc: 5").is_err());
}

#[test]
fn purge_forgets_idle_keys() {
    let l = Limiter::new(cfg("limit_req_per_sec: 1000").quota().unwrap());
    l.check_at("a", 0);
    assert_eq!(l.tracked_keys(), 1);
    std::thread::sleep(Duration::from_millis(5));
    l.purge();
    assert_eq!(l.tracked_keys(), 0);
}
