//! Plafond global `bandwidth_max` : un compteur unique pour tout le vhost,
//! la page servie au surplus, et la détermination des adresses soumises.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::Limiter;

/// Un plafond global : son compteur et la page servie au surplus.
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
    /// Le chemin est exclu du plafond (une regex de `exclude` y correspond).
    pub fn excludes(&self, path: &str) -> bool {
        self.exclude.iter().any(|re| re.is_match(path))
    }

    /// Le plafond s'applique-t-il à ce client ? Les adresses de
    /// `ip_nofiltered` passent toujours, sans être comptées ; sinon celles
    /// de `ip_filtered` (toutes si la liste est vide). Sans IP connue, le
    /// plafond s'applique.
    pub fn applies_to(&self, ip: Option<std::net::IpAddr>) -> bool {
        let Some(ip) = ip else { return true };
        if self.nofiltered.iter().any(|n| n.contains(&ip)) {
            return false;
        }
        self.filtered.is_empty() || self.filtered.iter().any(|n| n.contains(&ip))
    }
}

/// Une adresse ou un réseau CIDR (`10.0.0.1`, `192.168.0.0/24`, `::1`,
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

/// La page de surplus, gardée en mémoire et relue si le fichier change
/// (vérifié au plus toutes les 5 s) : elle est servie précisément quand
/// le serveur est le plus chargé.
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

/// Construit un plafond avec un compteur déjà instancié (le construteur
/// pousse ce compteur dans la liste de purge — il ne faut donc pas
/// l'instancier ici deux fois).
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
