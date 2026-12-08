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
