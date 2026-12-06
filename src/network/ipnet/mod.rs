//! Internal CIDR/IPNet implementation to replace the `ipnet` crate
//!
//! Supports IPv4 and IPv6, allows checking if an IP is within a CIDR network.

use std::net::IpAddr;
use std::str::FromStr;

/// Represents an IP network with a prefix length (CIDR)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IpNet {
    ip: IpAddr,
    prefix_len: u8,
}

impl IpNet {
    /// Creates an IpNet from an IP and a prefix length
    pub fn new(ip: IpAddr, prefix_len: u8) -> Result<Self, String> {
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };

        if prefix_len > max_prefix {
            return Err(format!(
                "Prefix length {} is too large for IP address: {}",
                prefix_len, ip
            ));
        }

        Ok(Self { ip, prefix_len })
    }

    /// Returns the IP address of the network
    #[allow(dead_code)] // used by this module's tests
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// Returns the prefix length
    #[allow(dead_code)] // used by this module's tests
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Checks if an IP is within the network
    pub fn contains(&self, ip: &IpAddr) -> bool {
        match (self.ip, *ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let net_u32 = u32::from(net);
                let ip_u32 = u32::from(ip);
                self.contains_v4(net_u32, ip_u32)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let net_u128 = u128::from(net);
                let ip_u128 = u128::from(ip);
                self.contains_v6(net_u128, ip_u128)
            }
            _ => false, // IPv4 and IPv6 cannot be compared
        }
    }

    fn contains_v4(&self, net: u32, ip: u32) -> bool {
        if self.prefix_len == 0 {
            return true;
        }

        let mask = if self.prefix_len == 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - self.prefix_len)
        };

        (net & mask) == (ip & mask)
    }

    fn contains_v6(&self, net: u128, ip: u128) -> bool {
        if self.prefix_len == 0 {
            return true;
        }

        let mask = if self.prefix_len == 128 {
            u128::MAX
        } else {
            u128::MAX << (128 - self.prefix_len)
        };

        (net & mask) == (ip & mask)
    }

    /// Converts to CIDR notation.
    #[allow(dead_code)] // used by this module's tests
    #[allow(clippy::wrong_self_convention)]
    pub fn to_string_cidr(&self) -> String {
        format!("{}/{}", self.ip, self.prefix_len)
    }
}

impl FromStr for IpNet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let mut parts = s.splitn(2, '/');
        let ip_str = parts
            .next()
            .ok_or_else(|| "Missing IP address".to_string())?;
        let prefix_str = parts.next().unwrap_or(match ip_str.contains(':') {
            true => "128", // IPv6 default
            false => "32", // IPv4 default
        });

        let ip = ip_str
            .parse::<IpAddr>()
            .map_err(|e| format!("Invalid IP address: {}", e))?;
        let prefix_len = prefix_str
            .parse::<u8>()
            .map_err(|e| format!("Invalid prefix length: {}", e))?;

        Self::new(ip, prefix_len)
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.ip, self.prefix_len)
    }
}

impl From<IpAddr> for IpNet {
    fn from(ip: IpAddr) -> Self {
        let prefix_len = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self::new(ip, prefix_len).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
