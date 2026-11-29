use super::*;
use super::detector::{Detector, Offender};
use super::rule::{REGISTRY, now_ms};

#[derive(Serialize, Deserialize)]
pub struct StoredOffender {
    vhost: String,
    ip: IpAddr,
    #[serde(flatten)]
    offender: Offender,
}

#[derive(Serialize, Deserialize)]
pub struct StoreFile {
    version: u32,
    saved: u64,
    offenders: Vec<StoredOffender>,
}

/// Les détecteurs qui partagent ce fichier.
pub fn detectors_of(path: &str) -> Vec<Arc<Detector>> {
    all_detectors()
        .into_iter()
        .filter(|d| d.ban.as_ref().and_then(|b| b.store.as_deref()) == Some(path))
        .collect()
}

/// Écrit l'état de ces détecteurs (adresses bannies ou dans leur fenêtre
/// de comptage) : fichier temporaire puis renommage, droits 0600.
pub fn save_store(path: &str, detectors: &[Arc<Detector>]) -> std::io::Result<usize> {
    let sec = now_ms() / 1000;
    let mut offenders = Vec::new();
    for d in detectors {
        let period = d.ban.as_ref().map(|b| b.period).unwrap_or(0);
        for e in d.offenders.iter() {
            if e.banned_until > sec || sec.saturating_sub(e.window_start) < period {
                offenders.push(StoredOffender {
                    vhost: d.label.clone(),
                    ip: *e.key(),
                    offender: e.value().clone(),
                });
            }
        }
    }
    let n = offenders.len();
    let body = serde_json::to_vec(&StoreFile {
        version: 1,
        saved: sec,
        offenders,
    })?;
    let tmp = format!("{path}.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        let mut f = opts.open(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(n)
}

/// Sauvegarde tous les fichiers `ban.store` (arrêt, unban, tâche de fond).
pub fn save_all_stores() {
    let mut paths: Vec<String> = all_detectors()
        .iter()
        .filter_map(|d| d.ban.as_ref().and_then(|b| b.store.clone()))
        .collect();
    paths.sort();
    paths.dedup();
    for p in paths {
        if let Err(e) = save_store(&p, &detectors_of(&p)) {
            tracing::warn!("antibot: cannot save bans to {p}: {e}");
        }
    }
}

/// Relit un fichier `ban.store` dans les détecteurs des vhosts qu'il
/// nomme. Les dates sont absolues : un bannissement reprend avec le temps
/// qu'il lui restait, une fenêtre de comptage là où elle en était.
pub fn load_store(path: &str, detectors: &[Arc<Detector>]) -> (usize, usize) {
    let Ok(bytes) = std::fs::read(path) else {
        return (0, 0);
    };
    let Ok(file) = serde_json::from_slice::<StoreFile>(&bytes) else {
        tracing::warn!("antibot: {path} is not a ban store, ignored");
        return (0, 0);
    };
    let sec = now_ms() / 1000;
    let (mut banned, mut counting) = (0, 0);
    for so in file.offenders {
        let Some(d) = detectors.iter().find(|d| d.label == so.vhost) else {
            continue;
        };
        let period = d.ban.as_ref().map(|b| b.period).unwrap_or(0);
        if so.offender.banned_until > sec {
            banned += 1;
        } else if sec.saturating_sub(so.offender.window_start) < period {
            counting += 1;
        } else {
            continue;
        }
        d.offenders.insert(so.ip, so.offender);
    }
    (banned, counting)
}

// ───────────────────────────────────────────── export of bans (ip_blocklists format)

pub fn iso(sec: u64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(sec as i64, 0)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// Le contenu du fichier `ban.export` : seulement les bannissements en
/// cours. La durée restante n'y figure pas — elle reste gérée par
/// l'anti-bot (et `ban.store`) ; quand elle s'achève, l'IP sort du fichier.
pub fn export_text(detectors: &[Arc<Detector>], sec: u64) -> String {
    let mut bans: Vec<(u64, String, IpAddr, String)> = Vec::new();
    for d in detectors {
        for e in d.offenders.iter() {
            if e.banned_until > sec {
                bans.push((e.banned_at, d.label.clone(), *e.key(), e.ban_reason.clone()));
            }
        }
    }
    bans.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)));
    bans.dedup_by(|a, b| a.2 == b.2);
    let mut out = format!(
        "# ProxyAuth anti-bot bans — {} address(es)\n# Format: ip_blocklists (one IP per line). Loaded with \"antibots_auto\": true.\n",
        bans.len()
    );
    for (at, vhost, ip, reason) in bans {
        let reason = reason.replace(['\n', '\r'], " ");
        out.push_str(&format!(
            "\n# {} · {vhost} · {}\n{ip}\n",
            if at > 0 { iso(at) } else { "-".into() },
            if reason.is_empty() { "-" } else { &reason }
        ));
    }
    out
}

pub static EXPORTED: OnceLock<Mutex<std::collections::HashMap<String, String>>> = OnceLock::new();

/// Réécrit les fichiers `ban.export` dont le contenu a changé
/// (atomiquement, mode 0644). Appelé toutes les 5 s, et aussitôt après
/// `unban`.
pub fn write_exports() {
    let sec = now_ms() / 1000;
    let mut paths: Vec<String> = all_detectors()
        .iter()
        .filter_map(|d| d.ban.as_ref().and_then(|b| b.export.clone()))
        .collect();
    paths.sort();
    paths.dedup();
    let last = EXPORTED.get_or_init(Default::default);
    for path in paths {
        let ds: Vec<Arc<Detector>> = all_detectors()
            .into_iter()
            .filter(|d| d.ban.as_ref().and_then(|b| b.export.as_deref()) == Some(path.as_str()))
            .collect();
        let text = export_text(&ds, sec);
        let mut l = last.lock().unwrap_or_else(|e| e.into_inner());
        // L'en-tête ne change qu'avec la liste : on compare tout.
        if l.get(&path) == Some(&text) {
            continue;
        }
        let tmp = format!("{path}.tmp");
        let res = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o644);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        })();
        match res {
            Ok(()) => {
                l.insert(path, text);
            }
            Err(e) => tracing::warn!("antibot: cannot write {path}: {e}"),
        }
    }
}

/// Les fichiers `ban.export` de ces routes (pour `antibots_auto`).
pub fn export_paths(routes: &[RouteRule]) -> Vec<String> {
    let mut v: Vec<String> = routes
        .iter()
        .filter_map(|r| r.antibot.as_ref()?.ban.as_ref()?.export.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

// ───────────────────────────────────────────── administration

/// Une adresse bannie, pour `proxyauth antibot list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanInfo {
    pub vhost: String,
    pub ip: String,
    pub remaining_secs: u64,
    pub detections: u32,
    /// Ce qui a conduit au bannissement, raison principale en tête.
    #[serde(default)]
    pub reason: String,
}

pub fn all_detectors() -> Vec<Arc<Detector>> {
    let Some(reg) = REGISTRY.get() else {
        return Vec::new();
    };
    let mut out: Vec<Arc<Detector>> = Vec::new();
    for rule in reg.by_route.iter().flatten() {
        if !out.iter().any(|d| Arc::ptr_eq(d, &rule.detector)) {
            out.push(rule.detector.clone());
        }
    }
    out
}

/// Lève le bannissement d'une adresse sur tous les vhosts, et oublie ses
/// détections. Renvoie les vhosts où elle était bannie.
pub fn unban(ip: IpAddr) -> Vec<String> {
    let sec = now_ms() / 1000;
    let mut lifted = Vec::new();
    for d in all_detectors() {
        if let Some((_, o)) = d.offenders.remove(&ip) {
            if o.banned_until > sec {
                lifted.push(d.label.clone());
                d.write(
                    &d.label,
                    &ip.to_string(),
                    "",
                    "unbanned by an administrator (proxyauth antibot unban)",
                    "",
                    &ClientInfo::default(),
                );
                tracing::warn!(client_ip = %ip, vhost = %d.label, "antibot: address unbanned by an administrator");
            }
        }
    }
    if !lifted.is_empty() {
        save_all_stores();
        write_exports();
    }
    lifted
}

/// Adresses bannies en ce moment, tous vhosts confondus.
pub fn bans() -> Vec<BanInfo> {
    let sec = now_ms() / 1000;
    let mut out = Vec::new();
    for d in all_detectors() {
        for e in d.offenders.iter() {
            if e.banned_until > sec {
                out.push(BanInfo {
                    vhost: d.label.clone(),
                    ip: e.key().to_string(),
                    remaining_secs: e.banned_until - sec,
                    detections: e.count,
                    reason: e.ban_reason.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.vhost.cmp(&b.vhost).then(a.ip.cmp(&b.ip)));
    out
}
