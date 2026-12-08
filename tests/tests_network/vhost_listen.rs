#[cfg(test)]
mod tests {
    use hyper::Version;
    use proxyauth::config::config::RouteRule;
    use proxyauth::hyper_web::server::ConnProtocol;
    use proxyauth::network::vhost_listen::{HttpProtocol, ListenPlan, protocol_for_sni};

    fn rule(vhost: &[&str], port: Option<u16>, proto: Option<HttpProtocol>) -> RouteRule {
        let mut r: RouteRule = serde_json::from_str(r#"{"prefix": "/"}"#).unwrap();
        r.vhost = vhost.iter().map(|s| s.to_string()).collect();
        r.port = port;
        r.protocol = proto;
        r
    }

    #[test]
    fn plan_collects_ports_and_protocols() {
        let routes = vec![
            rule(&["a.example.com"], None, None),
            rule(&["b.example.com"], Some(8443), Some(HttpProtocol::H2)),
            rule(&["c.example.com"], Some(9000), Some(HttpProtocol::H1)),
            rule(&["d.example.com"], Some(9000), Some(HttpProtocol::H2)),
        ];
        let plan = ListenPlan::build(&routes, 443);
        assert_eq!(plan.ports, vec![443, 8443, 9000]);
        assert_eq!(plan.conn_protocol[&443], ConnProtocol::Auto);
        assert_eq!(plan.conn_protocol[&8443], ConnProtocol::Http2);
        assert_eq!(plan.conn_protocol[&9000], ConnProtocol::Auto);
    }

    #[test]
    fn sni_resolution_prefers_exact_then_wildcard() {
        let routes = vec![
            rule(&["*.example.com"], None, Some(HttpProtocol::H1)),
            rule(&["api.example.com"], None, Some(HttpProtocol::H2)),
        ];
        assert_eq!(
            protocol_for_sni(&routes, Some("api.example.com")),
            HttpProtocol::H2
        );
        assert_eq!(
            protocol_for_sni(&routes, Some("www.example.com")),
            HttpProtocol::H1
        );
        assert_eq!(
            protocol_for_sni(&routes, Some("other.org")),
            HttpProtocol::Auto
        );
        assert_eq!(protocol_for_sni(&routes, None), HttpProtocol::Auto);
    }

    #[test]
    fn protocol_parsing() {
        let p: HttpProtocol = serde_yaml::from_str("h2").unwrap();
        assert_eq!(p, HttpProtocol::H2);
        let p: HttpProtocol = serde_yaml::from_str("http1").unwrap();
        assert_eq!(p, HttpProtocol::H1);
        assert!(HttpProtocol::H1.accepts(Version::HTTP_11));
        assert!(!HttpProtocol::H1.accepts(Version::HTTP_2));
        assert!(!HttpProtocol::H2.accepts(Version::HTTP_11));
    }
}
