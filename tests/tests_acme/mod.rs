use proxyauth::acme::*;
use proxyauth::config::config::RouteRule;
use std::collections::HashMap as StdHashMap;

fn rule(vhost: &[&str], certbot_renew: bool, cert_kv: Option<(&str, &str)>) -> RouteRule {
    // `prefix` is RouteRule's one genuinely required field (no
    // serde default) — every other field does have one, but this
    // helper still needs to supply *something* for `prefix`
    // specifically.
    let mut r: RouteRule = serde_json::from_str(r#"{"prefix": "/"}"#).expect(
        "RouteRule must deserialize given just prefix — every other field has a serde default",
    );
    r.vhost = vhost.iter().map(|s| s.to_string()).collect();
    r.certbot_renew = certbot_renew;
    if let Some((cert, key)) = cert_kv {
        let mut m = StdHashMap::new();
        m.insert("cert".to_string(), cert.to_string());
        m.insert("key".to_string(), key.to_string());
        r.vhost_cert = m;
    }
    r
}

#[test]
fn collects_vhost_with_rew_and_cert_on_same_route() {
    let routes = vec![rule(
        &["a.example.com"],
        true,
        Some((
            "/etc/proxyauth/cert/a.example.com/fullchain.pem",
            "/etc/proxyauth/cert/a.example.com/privkey.pem",
        )),
    )];
    let managed = collect_managed_vhosts(&routes);
    assert_eq!(managed.len(), 1);
    assert_eq!(managed[0].names, vec!["a.example.com".to_string()]);
}

#[test]
fn collects_vhost_with_rew_and_cert_on_different_routes() {
    // certbot_renew on one route, vhost_cert on another — both for
    // the same vhost, mirroring how vhost_cert lookups already
    // work elsewhere in this codebase.
    let routes = vec![
        rule(&["b.example.com"], true, None),
        rule(
            &["b.example.com"],
            false,
            Some((
                "/etc/proxyauth/cert/b.example.com/fullchain.pem",
                "/etc/proxyauth/cert/b.example.com/privkey.pem",
            )),
        ),
    ];
    let managed = collect_managed_vhosts(&routes);
    assert_eq!(managed.len(), 1);
    assert_eq!(managed[0].names, vec!["b.example.com".to_string()]);
}

#[test]
fn skips_rew_without_any_cert_path() {
    let routes = vec![rule(&["c.example.com"], true, None)];
    let managed = collect_managed_vhosts(&routes);
    assert!(
        managed.is_empty(),
        "no vhost_cert anywhere -> nothing to manage"
    );
}

#[test]
fn ignores_cert_without_rew() {
    // vhost_cert alone (no certbot_renew: true anywhere) must NOT
    // opt a vhost into automatic renewal — that would silently
    // start managing certificates for vhosts an operator never
    // asked ProxyAuth to touch.
    let routes = vec![rule(
        &["d.example.com"],
        false,
        Some((
            "/etc/proxyauth/cert/d.example.com/fullchain.pem",
            "/etc/proxyauth/cert/d.example.com/privkey.pem",
        )),
    )];
    let managed = collect_managed_vhosts(&routes);
    assert!(managed.is_empty());
}

#[test]
fn dedupes_same_vhost_listed_on_multiple_rew_routes() {
    let routes = vec![
        rule(
            &["e.example.com"],
            true,
            Some((
                "/etc/proxyauth/cert/e.example.com/fullchain.pem",
                "/etc/proxyauth/cert/e.example.com/privkey.pem",
            )),
        ),
        rule(&["e.example.com"], true, None),
    ];
    let managed = collect_managed_vhosts(&routes);
    assert_eq!(managed.len(), 1, "the same vhost must not be scanned twice");
}

#[test]
fn days_until_expiry_none_for_missing_file() {
    assert_eq!(
        days_until_expiry(std::path::Path::new("/nonexistent/path.pem")),
        None
    );
}

#[test]
fn find_vhost_cert_paths_finds_configured_vhost() {
    let routes = vec![rule(
        &["f.example.com"],
        false, // certbot_renew NOT set — must still be found by name
        Some((
            "/etc/proxyauth/cert/f.example.com/fullchain.pem",
            "/etc/proxyauth/cert/f.example.com/privkey.pem",
        )),
    )];
    let found = find_vhost_cert_paths(&routes, "f.example.com");
    assert!(found.is_some());
    let (cert, key) = found.unwrap();
    assert_eq!(
        cert,
        std::path::PathBuf::from("/etc/proxyauth/cert/f.example.com/fullchain.pem")
    );
    assert_eq!(
        key,
        std::path::PathBuf::from("/etc/proxyauth/cert/f.example.com/privkey.pem")
    );
}

#[test]
fn find_vhost_cert_paths_is_case_insensitive() {
    let routes = vec![rule(
        &["G.Example.com"],
        false,
        Some(("/cert/g/fullchain.pem", "/cert/g/privkey.pem")),
    )];
    assert!(find_vhost_cert_paths(&routes, "g.example.com").is_some());
    assert!(find_vhost_cert_paths(&routes, "G.EXAMPLE.COM").is_some());
}

#[test]
fn find_vhost_cert_paths_none_for_unknown_vhost() {
    let routes = vec![rule(
        &["h.example.com"],
        false,
        Some(("/cert/h/fullchain.pem", "/cert/h/privkey.pem")),
    )];
    assert_eq!(
        find_vhost_cert_paths(&routes, "not-configured.example.com"),
        None
    );
}

#[test]
fn find_vhost_cert_paths_none_without_vhost_cert() {
    let routes = vec![rule(&["i.example.com"], false, None)];
    assert_eq!(find_vhost_cert_paths(&routes, "i.example.com"), None);
}

#[test]
fn collect_all_vhost_certs_includes_manually_managed() {
    // certbot_renew: false, but vhost_cert IS configured — must
    // still show up here (unlike collect_managed_vhosts).
    let routes = vec![rule(
        &["j.example.com"],
        false,
        Some(("/cert/j/fullchain.pem", "/cert/j/privkey.pem")),
    )];
    let all = collect_all_vhost_certs(&routes);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].names, vec!["j.example.com".to_string()]);
}

#[test]
fn group_with_several_names_becomes_one_certificate() {
    // Regression: this used to produce two ManagedVhost entries
    // pointing at the same cert path, so each issued its own
    // single-SAN certificate and overwrote the other. One entry
    // carrying both names is what makes a single multi-SAN
    // certificate get issued.
    let routes = vec![rule(
        &["example.com", "www.example.com"],
        true,
        Some(("/cert/example/fullchain.pem", "/cert/example/privkey.pem")),
    )];
    let managed = collect_managed_vhosts(&routes);
    assert_eq!(managed.len(), 1);
    assert_eq!(
        managed[0].names,
        vec!["example.com".to_string(), "www.example.com".to_string()]
    );
    assert_eq!(managed[0].primary(), "example.com");
}

#[test]
fn distinct_cert_paths_stay_separate() {
    let routes = vec![
        rule(
            &["one.example.com"],
            true,
            Some(("/cert/one/fullchain.pem", "/cert/one/privkey.pem")),
        ),
        rule(
            &["two.example.com"],
            true,
            Some(("/cert/two/fullchain.pem", "/cert/two/privkey.pem")),
        ),
    ];
    let managed = collect_managed_vhosts(&routes);
    assert_eq!(managed.len(), 2);
}

#[test]
fn collect_all_vhost_certs_excludes_vhost_without_cert() {
    let routes = vec![rule(&["k.example.com"], false, None)];
    assert!(collect_all_vhost_certs(&routes).is_empty());
}

#[test]
fn collect_all_vhost_certs_dedupes() {
    let routes = vec![
        rule(
            &["l.example.com"],
            true,
            Some(("/cert/l/fullchain.pem", "/cert/l/privkey.pem")),
        ),
        rule(
            &["l.example.com"],
            false,
            Some(("/cert/l-other/fullchain.pem", "/cert/l-other/privkey.pem")),
        ),
    ];
    let all = collect_all_vhost_certs(&routes);
    assert_eq!(all.len(), 1, "the same vhost must not appear twice");
}

#[test]
fn read_cert_info_none_for_missing_file() {
    assert!(read_cert_info(std::path::Path::new("/nonexistent/cert.pem")).is_err());
}
