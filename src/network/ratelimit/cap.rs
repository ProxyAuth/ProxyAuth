//! Global ceiling `bandwidth_max`: a single counter for the whole vhost,
//! the page served to the surplus, and the determination of subject addresses.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::Limiter;

/// A global ceiling: its counter and the page served to the surplus.
#[derive(Debug)]
pub struct Cap {
    pub limiter: Arc<Limiter>,
    pub page: Arc<CapPage>,
    pub rps: u32,
    filtered: Vec<crate::network::ipnet::IpNet>,
    nofiltered: Vec<crate::network::ipnet::IpNet>,
    exclude: Vec<regex::Regex>,
}

impl Cap {
    /// The path is excluded from the ceiling (an `exclude` regex matches it).
    pub fn excludes(&self, path: &str) -> bool {
        self.exclude.iter().any(|re| re.is_match(path))
    }

    /// Does the ceiling apply to this client? `ip_nofiltered` addresses
    /// always pass, without being counted; otherwise those of `ip_filtered`
    /// (all if the list is empty). Without a known IP, the ceiling applies.
    pub fn applies_to(&self, ip: Option<std::net::IpAddr>) -> bool {
        let Some(ip) = ip else { return true };
        if self.nofiltered.iter().any(|n| n.contains(&ip)) {
            return false;
        }
        self.filtered.is_empty() || self.filtered.iter().any(|n| n.contains(&ip))
    }
}

/// An address or a CIDR network (`10.0.0.1`, `192.168.0.0/24`, `::1`,
/// `fe80::/64`).
pub fn parse_net(entry: &str) -> Result<crate::network::ipnet::IpNet, String> {
    let e = entry.trim();
    e.parse::<crate::network::ipnet::IpNet>()
        .or_else(|_| {
            e.parse::<std::net::IpAddr>()
                .map(crate::network::ipnet::IpNet::from)
        })
        .map_err(|_| {
            format!(
                "{entry:?} is not an IP address or a CIDR network (e.g. 192.168.0.0/24, fe80::/64)"
            )
        })
}

/// The surplus page, kept in memory and re-read if the file changes
/// (checked at most every 5 s): it is served precisely when the server
/// is most loaded.
#[derive(Debug)]
pub struct CapPage {
    path: PathBuf,
    pub content_type: String,
    cached: Mutex<(bytes::Bytes, Option<std::time::SystemTime>, Instant)>,
}

impl CapPage {
    pub fn load(path: &str) -> Result<Self, String> {
        let p = PathBuf::from(path);
        let body =
            std::fs::read(&p).map_err(|e| format!("cannot read `static_page` {path}: {e}"))?;
        let mtime = std::fs::metadata(&p).and_then(|m| m.modified()).ok();
        Ok(Self {
            content_type: crate::network::proxy::guess_content_type(&p).to_string(),
            path: p,
            cached: Mutex::new((bytes::Bytes::from(body), mtime, Instant::now())),
        })
    }

    pub fn body(&self) -> bytes::Bytes {
        let mut c = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if c.2.elapsed() >= Duration::from_secs(5) {
            c.2 = Instant::now();
            let mtime = std::fs::metadata(&self.path)
                .and_then(|m| m.modified())
                .ok();
            if mtime != c.1 {
                if let Ok(b) = std::fs::read(&self.path) {
                    c.0 = bytes::Bytes::from(b);
                    c.1 = mtime;
                }
            }
        }
        c.0.clone()
    }
}

/// Builds a ceiling with an already-instantiated counter (the constructor
/// pushes this counter into the purge list — it must not be instantiated
/// twice here).
pub fn build_cap_with_limiter(
    limiter: Arc<Limiter>,
    page: Arc<CapPage>,
    rps: u32,
    filtered: Vec<crate::network::ipnet::IpNet>,
    nofiltered: Vec<crate::network::ipnet::IpNet>,
    exclude: Vec<regex::Regex>,
) -> Arc<Cap> {
    Arc::new(Cap {
        limiter,
        page,
        rps,
        filtered,
        nofiltered,
        exclude,
    })
}
