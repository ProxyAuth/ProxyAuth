#[cfg(test)]
mod tests {
    use proxyauth::network::ipnet::IpNet;
    use std::net::IpAddr;

    #[test]
    fn test_ipv4_cidr_parsing() {
        let net: IpNet = "192.168.1.0/24".parse().unwrap();
        assert_eq!(net.ip(), "192.168.1.0".parse::<IpAddr>().unwrap());
        assert_eq!(net.prefix_len(), 24);
    }

    #[test]
    fn test_ipv6_cidr_parsing() {
        let net: IpNet = "2001:db8::/32".parse().unwrap();
        assert_eq!(net.ip(), "2001:db8::".parse::<IpAddr>().unwrap());
        assert_eq!(net.prefix_len(), 32);
    }

    #[test]
    fn test_ipv4_contains() {
        let net: IpNet = "192.168.1.0/24".parse().unwrap();
        assert!(net.contains(&"192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(net.contains(&"192.168.1.255".parse::<IpAddr>().unwrap()));
        assert!(!net.contains(&"192.168.2.1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_ipv6_contains() {
        let net: IpNet = "2001:db8::/32".parse().unwrap();
        assert!(net.contains(&"2001:db8::1".parse::<IpAddr>().unwrap()));
        assert!(net.contains(&"2001:db8:ffff::".parse::<IpAddr>().unwrap()));
        assert!(!net.contains(&"2001:db9::1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_single_host() {
        let net: IpNet = "192.168.1.1/32".parse().unwrap();
        assert!(net.contains(&"192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(!net.contains(&"192.168.1.2".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_any_network() {
        let net: IpNet = "0.0.0.0/0".parse().unwrap();
        assert!(net.contains(&"192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(net.contains(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(net.contains(&"8.8.8.8".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_invalid_cidr() {
        assert!("192.168.1.0/33".parse::<IpNet>().is_err());
        assert!("invalid/24".parse::<IpNet>().is_err());
        assert!("/24".parse::<IpNet>().is_err());
    }

    #[test]
    fn test_display() {
        let net: IpNet = "192.168.1.0/24".parse().unwrap();
        assert_eq!(net.to_string(), "192.168.1.0/24");
    }

    #[test]
    fn test_ipv4_in_ipv6_mapped() {
        // Test IPv4-mapped IPv6 address (::ffff:192.168.1.1)
        let net_v4: IpNet = "192.168.1.0/24".parse().unwrap();
        let ip_v6_mapped: IpAddr = "::ffff:192.168.1.1".parse().unwrap();
        // IPv4-mapped addresses should NOT match pure IPv4 CIDR (different families)
        assert!(!net_v4.contains(&ip_v6_mapped));
    }

    #[test]
    fn test_ipv6_network_with_ipv6_address() {
        // Test IPv6 network with IPv6 address
        let net_v6: IpNet = "2001:db8::/32".parse().unwrap();
        let ip_v6: IpAddr = "2001:db8:1234:5678:9abc:def0:1122:3344".parse().unwrap();
        assert!(net_v6.contains(&ip_v6));
    }

    #[test]
    fn test_ipv6_network_boundary() {
        // Test IPv6 network boundary conditions
        let net_v6: IpNet = "2001:db8::/32".parse().unwrap();
        // IP just outside the /32 range
        let ip_outside: IpAddr = "2001:db9::1".parse().unwrap();
        assert!(!net_v6.contains(&ip_outside));
        // IP at the boundary
        let ip_boundary: IpAddr = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
        assert!(net_v6.contains(&ip_boundary));
    }

    #[test]
    fn test_ipv4_mixed_scenarios() {
        // Test that IPv4 and IPv6 don't cross-match
        let net_v4: IpNet = "10.0.0.0/8".parse().unwrap();
        let net_v6: IpNet = "fd00::/8".parse().unwrap();

        let ip_v4: IpAddr = "10.1.2.3".parse().unwrap();
        let ip_v6: IpAddr = "fd12:3456:789a::1".parse().unwrap();

        assert!(net_v4.contains(&ip_v4));
        assert!(!net_v4.contains(&ip_v6)); // IPv6 in IPv4 network = false
        assert!(net_v6.contains(&ip_v6));
        assert!(!net_v6.contains(&ip_v4)); // IPv4 in IPv6 network = false
    }

    #[test]
    fn test_single_host_ipv6() {
        // Test single IPv6 host (/128)
        let net: IpNet = "2001:db8::1/128".parse().unwrap();
        let ip_match: IpAddr = "2001:db8::1".parse().unwrap();
        let ip_nomatch: IpAddr = "2001:db8::2".parse().unwrap();

        assert!(net.contains(&ip_match));
        assert!(!net.contains(&ip_nomatch));
    }

    #[test]
    fn test_large_ipv6_network() {
        // Test a very large IPv6 network (/32 - correct boundary)
        let net: IpNet = "2001:db8::/32".parse().unwrap();
        let ip_inside: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        let ip_outside: IpAddr = "2001:db9::1".parse().unwrap();

        assert!(net.contains(&ip_inside));
        assert!(!net.contains(&ip_outside));
    }

    #[test]
    fn test_ipv4_mapped_ipv6_in_ipv6_network() {
        // Test IPv4-mapped IPv6 in an IPv6 network
        let net_v6: IpNet = "::ffff:0:0/96".parse().unwrap();
        let ip_mapped: IpAddr = "::ffff:192.168.1.1".parse().unwrap();

        assert!(net_v6.contains(&ip_mapped));
    }
}
