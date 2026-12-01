use super::*;

pub fn hostname_matches(host: &str, domains: &[String]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    domains.iter().any(|d| {
        let d = d
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        !d.is_empty() && (h == d || h.ends_with(&format!(".{d}")))
    })
}

/// DNS inverse confirmé (FCrDNS) : le nom donné par le PTR de l'adresse
/// doit appartenir à un domaine autorisé **et** se résoudre lui-même vers
/// cette adresse. Sans la seconde étape, n'importe qui pourrait nommer son
/// adresse `crawl.googlebot.com`.
pub fn verify_hostname(
    ip: IpAddr,
    domains: &[String],
    reverse: impl Fn(IpAddr) -> Option<String>,
    forward: impl Fn(&str) -> Vec<IpAddr>,
) -> Option<String> {
    let name = reverse(ip)?;
    (hostname_matches(&name, domains) && forward(&name).contains(&ip)).then_some(name)
}

/// PTR de l'adresse, par le résolveur du système (`getnameinfo`).
pub fn reverse_dns(ip: IpAddr) -> Option<String> {
    let mut host = [0 as libc::c_char; 1025];
    let rc = match ip {
        IpAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: structure initialisée, tampon de sortie de taille
            // annoncée ; getnameinfo n'écrit pas au-delà.
            unsafe {
                libc::getnameinfo(
                    (&sin as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
        IpAddr::V6(v6) => {
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.octets(),
            };
            // SAFETY: comme ci-dessus.
            unsafe {
                libc::getnameinfo(
                    (&sin6 as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: getnameinfo a écrit une chaîne terminée par NUL.
    let name = unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) };
    name.to_str().ok().map(str::to_owned)
}

pub fn forward_dns(name: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    (name, 0)
        .to_socket_addrs()
        .map(|it| it.map(|a| a.ip()).collect())
        .unwrap_or_default()
}

/// Résultats mis en cache une heure (cinq minutes en cas d'échec) : une
/// adresse n'est résolue qu'une fois.
static DNS_CACHE: OnceLock<dashmap::DashMap<IpAddr, (Option<String>, u64)>> = OnceLock::new();
/// Au plus 32 résolutions en même temps : une attaque depuis des milliers
/// d'adresses ne monopolise pas les threads ; au-delà, pas d'exemption.
static DNS_SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

/// Robot vérifié par son nom ? La requête attend au plus `wait` ; une
/// résolution plus lente **continue en arrière-plan** et met elle-même son
/// résultat en cache, pour la requête suivante. Avant, la requête attendait
/// jusqu'à 3 s — la page de vérification arrivait alors avec 3 s de retard
/// pour chaque nouvelle adresse au DNS lent — et un délai dépassé était
/// mémorisé 5 minutes comme un échec.
pub async fn hostname_allowed(
    ip: IpAddr,
    domains: &'static [String],
    wait: Duration,
) -> Option<String> {
    let cache = DNS_CACHE.get_or_init(dashmap::DashMap::new);
    let sec = now_ms() / 1000;
    if let Some(hit) = cache.get(&ip).filter(|e| e.1 > sec) {
        return hit.0.clone();
    }
    let slots = DNS_SLOTS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(32)))
        .clone();
    let Ok(permit) = slots.try_acquire_owned() else {
        return None;
    };
    if cache.len() > 100_000 {
        cache.retain(|_, e| e.1 > sec);
    }
    // Une seule résolution par adresse : en attendant, l'adresse compte
    // comme non vérifiée (au plus 10 s).
    cache.insert(ip, (None, sec + 10));
    let lookup = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let result = verify_hostname(ip, domains, reverse_dns, forward_dns);
        let now = now_ms() / 1000;
        if let Some(c) = DNS_CACHE.get() {
            c.insert(
                ip,
                (
                    result.clone(),
                    now + if result.is_some() { 3600 } else { 300 },
                ),
            );
        }
        result
    });
    match tokio::time::timeout(wait, lookup).await {
        Ok(Ok(r)) => r,
        _ => None,
    }
}

// ───────────────────────────────────────────── detections

/// Une ligne CSV : chaque champ entre guillemets, guillemets doublés,
/// retours à la ligne retirés (un User-Agent ne peut pas casser le fichier).

pub fn csv_line(fields: &[&str]) -> String {
    let mut line = fields
        .iter()
        .map(|f| format!("\"{}\"", f.replace(['\r', '\n'], " ").replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(",");
    line.push('\n');
    line
}

pub const CSV_HEADER: &str = "timestamp,host,ip,user_agent,reason,path,gpu,renderer,vendor,webgl_version,viewport,screen,pixel_ratio,cores,webdriver,language,platform,timezone,difficulty,algorithm,solve_ms,workers,bits,server_ms,gpu_check,gpu_api,gpu_ms,gpu_adapter,proxyauth_version\n";

/// Ce que le navigateur a rapporté en envoyant sa solution. Vide pour les
/// détections faites sans solution (page redemandée, POST…).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClientInfo {
    pub renderer: String,
    pub vendor: String,
    pub webgl_version: String,
    pub viewport: String,
    pub screen: String,
    pub pixel_ratio: String,
    pub cores: String,
    pub webdriver: String,
    pub language: String,
    pub platform: String,
    pub timezone: String,
    pub difficulty: String,
    pub algorithm: String,
    pub solve_ms: String,
    /// Workers lancés par le navigateur (annoncés avec la solution).
    pub workers: String,
    /// Bits exigés : 4 × difficulté + bits des workers.
    pub bits: String,
    /// Temps mesuré **par le serveur**, de l'envoi de la page de défi à la
    /// réception de la solution (délai de démarrage compris) — contrairement
    /// à `solve_ms`, mesuré par le navigateur, il ne peut pas être falsifié.
    pub server_ms: String,
    /// Épreuve GPU, mesurée par le serveur : `hardware`, `slow`, `timeout`,
    /// `unavailable`, `invalid`, ou vide sans `gpu_check`.
    pub gpu_check: String,
    pub gpu_api: String,
    pub gpu_ms: String,
    /// Fabricant / architecture annoncés par WebGPU (`nvidia/pascal`).
    pub gpu_adapter: String,
}

impl ClientInfo {
    /// Lu depuis la requête de solution ; chaque valeur est bornée à 200
    /// caractères (elle vient du client).
    pub fn from_query(q: &str) -> Self {
        let g = |n: &str| {
            query_param(q, n)
                .map(|v| v.chars().take(200).collect())
                .unwrap_or_default()
        };
        let pair = |a: &str, b: &str| {
            let (x, y): (String, String) = (g(a), g(b));
            if x.is_empty() && y.is_empty() {
                String::new()
            } else {
                format!("{x}x{y}")
            }
        };
        Self {
            renderer: g("r"),
            vendor: g("v"),
            webgl_version: g("gv"),
            viewport: pair("w", "h"),
            screen: pair("sw", "sh"),
            pixel_ratio: g("dpr"),
            cores: g("c"),
            webdriver: match g("wd").as_str() {
                "1" => "yes".into(),
                "0" => "no".into(),
                _ => String::new(),
            },
            language: g("l"),
            platform: g("p"),
            timezone: g("tz"),
            difficulty: g("d"),
            algorithm: g("a"),
            solve_ms: g("elapsed"),
            workers: g("wk"),
            bits: String::new(),
            server_ms: String::new(),
            gpu_check: g("gpu_check"),
            gpu_api: g("gpu_api"),
            gpu_ms: g("gpu_ms"),
            gpu_adapter: g("ga"),
        }
    }

    /// `hardware`, `software` (SwiftShader, llvmpipe…), `none` (pas de
    /// WebGL), ou vide si le navigateur n'a rien envoyé.
    pub fn gpu(&self) -> &'static str {
        if self.renderer.is_empty() {
            if self.viewport.is_empty() { "" } else { "none" }
        } else if software_renderer(&self.renderer) {
            "software"
        } else {
            "hardware"
        }
    }
}

/// Écrit le journal CSV dans un thread à part, par blocs : une rafale de
/// détections pendant une attaque ne ralentit pas les requêtes.
pub fn csv_writer(path: String) -> std::sync::mpsc::Sender<String> {
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let _ = std::thread::Builder::new()
        .name("antibot-log".into())
        .spawn(move || {
            use std::io::Write;
            // Ouvert au premier événement, donc après l'abandon des
            // privilèges root : le fichier appartient à `run_user`.
            let mut out: Option<std::io::BufWriter<std::fs::File>> = None;
            loop {
                match rx.recv_timeout(Duration::from_secs(1)) {
                    Ok(line) => {
                        if out.is_none() {
                            let mut opts = std::fs::OpenOptions::new();
                            opts.create(true).append(true);
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::OpenOptionsExt;
                                opts.mode(0o640);
                            }
                            match opts.open(&path) {
                                Ok(f) => {
                                    let empty = f.metadata().map(|m| m.len() == 0).unwrap_or(false);
                                    let mut w = std::io::BufWriter::new(f);
                                    if empty {
                                        let _ = w.write_all(CSV_HEADER.as_bytes());
                                    }
                                    out = Some(w);
                                }
                                Err(e) => {
                                    tracing::error!(
                                        "antibot: cannot open detection log {path}: {e}"
                                    );
                                    continue;
                                }
                            }
                        }
                        if let Some(w) = out.as_mut() {
                            // Tout ce qui attend est écrit d'un bloc, puis le
                            // tampon est vidé : une ligne est sur le disque
                            // aussitôt, même si la suivante arrive avant la
                            // seconde d'inactivité (qui seule vidait le tampon
                            // auparavant — sous un flot continu, rien n'était
                            // écrit, et un arrêt perdait tout).
                            let _ = w.write_all(line.as_bytes());
                            while let Ok(more) = rx.try_recv() {
                                let _ = w.write_all(more.as_bytes());
                            }
                            let _ = w.flush();
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if let Some(w) = out.as_mut() {
                            let _ = w.flush();
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        if let Some(w) = out.as_mut() {
                            let _ = w.flush();
                        }
                        return;
                    }
                }
            }
        });
    tx
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Offender {
    pub window_start: u64,
    pub count: u32,
    pub banned_until: u64,
    /// Détections de la fenêtre par raison (8 raisons distinctes au plus).
    reasons: Vec<(String, u32)>,
    /// Résumé figé au moment du bannissement (`proxyauth antibot list`).
    pub ban_reason: String,
    /// Début du bannissement (secondes Unix).
    #[serde(default)]
    pub banned_at: u64,
}

impl Offender {
    fn new(sec: u64) -> Self {
        Self {
            window_start: sec,
            count: 0,
            banned_until: 0,
            reasons: Vec::new(),
            ban_reason: String::new(),
            banned_at: 0,
        }
    }

    /// Raison principale, puis les autres : `POST request without a pass ×3, window of size zero ×1`.
    fn summary(&self) -> String {
        let mut r = self.reasons.clone();
        r.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        r.iter()
            .map(|(reason, n)| format!("{reason} ×{n}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Détections d'un vhost : journal CSV et bannissements.
#[derive(Debug)]
pub struct Detector {
    /// Le vhost (pour `proxyauth antibot list`).
    pub label: String,
    pub log: Option<Mutex<std::sync::mpsc::Sender<String>>>,
    pub ban: Option<BanConfig>,
    pub offenders: dashmap::DashMap<IpAddr, Offender>,
    /// Lignes identiques (adresse, raison, chemin) écrites au plus une fois
    /// par minute : (dernière écriture, répétitions tues depuis).
    pub recent: dashmap::DashMap<u64, (u64, u32)>,
}

const CSV_REPEAT_WINDOW: u64 = 60;

impl Detector {
    /// Bannie en ce moment ? Renvoie la fin du bannissement.
    pub fn banned_until(&self, ip: IpAddr, sec: u64) -> Option<u64> {
        self.offenders
            .get(&ip)
            .map(|o| o.banned_until)
            .filter(|u| *u > sec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write(
        &self,
        host: &str,
        ip: &str,
        ua: &str,
        reason: &str,
        path: &str,
        info: &ClientInfo,
    ) {
        if let Some(tx) = &self.log {
            let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let line = csv_line(&[
                &ts,
                host,
                ip,
                ua,
                reason,
                path,
                info.gpu(),
                &info.renderer,
                &info.vendor,
                &info.webgl_version,
                &info.viewport,
                &info.screen,
                &info.pixel_ratio,
                &info.cores,
                &info.webdriver,
                &info.language,
                &info.platform,
                &info.timezone,
                &info.difficulty,
                &info.algorithm,
                &info.solve_ms,
                &info.workers,
                &info.bits,
                &info.server_ms,
                &info.gpu_check,
                &info.gpu_api,
                &info.gpu_ms,
                &info.gpu_adapter,
                crate::VERSION,
            ]);
            let _ = tx.lock().unwrap_or_else(|e| e.into_inner()).send(line);
        }
    }

    /// Une ligne au journal, sans compter pour le bannissement.
    pub fn note(&self, host: &str, ip: Option<IpAddr>, ua: &str, reason: &str, path: &str) {
        let ip_s = ip.map(|i| i.to_string()).unwrap_or_default();
        self.write(host, &ip_s, ua, reason, path, &ClientInfo::default());
    }

    /// Une vérification réussie (`log_passes`).
    pub fn passed(&self, host: &str, ip: &str, ua: &str, path: &str, info: &ClientInfo) {
        self.write(host, ip, ua, "passed", path, info);
    }

    /// Une détection : écrite au journal, comptée pour le bannissement.
    pub fn detect(
        &self,
        sec: u64,
        host: &str,
        ip: Option<IpAddr>,
        ua: &str,
        reason: &str,
        path: &str,
    ) {
        self.detect_with(sec, host, ip, ua, reason, path, &ClientInfo::default());
    }

    /// Comme [`detect`](Self::detect), avec ce que le navigateur a envoyé.
    #[allow(clippy::too_many_arguments)]
    pub fn detect_with(
        &self,
        sec: u64,
        host: &str,
        ip: Option<IpAddr>,
        ua: &str,
        reason: &str,
        path: &str,
        info: &ClientInfo,
    ) {
        let ip_s = ip.map(|i| i.to_string()).unwrap_or_default();
        self.log_once(sec, host, &ip_s, ua, reason, path, info);
        self.count_for_ban(sec, host, ip, &ip_s, ua, reason, path);
    }

    /// Une requête passée sans défi (`log_bypass`) : journalisée une fois
    /// par minute, jamais comptée.
    pub fn bypass(
        &self,
        sec: u64,
        host: &str,
        ip: Option<IpAddr>,
        ua: &str,
        why: &str,
        path: &str,
    ) {
        let ip_s = ip.map(|i| i.to_string()).unwrap_or_default();
        self.log_once(
            sec,
            host,
            &ip_s,
            ua,
            &format!("passed without challenge: {why}"),
            path,
            &ClientInfo::default(),
        );
    }

    /// Le journal ne répète pas la même ligne plus d'une fois par minute ;
    /// la suivante indique combien ont été tues.
    #[allow(clippy::too_many_arguments)]
    fn log_once(
        &self,
        sec: u64,
        host: &str,
        ip_s: &str,
        ua: &str,
        reason: &str,
        path: &str,
        info: &ClientInfo,
    ) {
        if self.log.is_some() {
            if self.recent.len() > 100_000 {
                self.recent
                    .retain(|_, (t, _)| sec.saturating_sub(*t) < CSV_REPEAT_WINDOW);
            }
            let h = blake3::hash(format!("{ip_s}\n{reason}\n{path}").as_bytes());
            let k = u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap_or([0; 8]));
            let mut e = self.recent.entry(k).or_insert((0, 0));
            if e.0 != 0 && sec.saturating_sub(e.0) < CSV_REPEAT_WINDOW {
                e.1 += 1;
            } else {
                let reason = if e.1 > 0 {
                    format!("{reason} (+{} identical in the previous minute)", e.1)
                } else {
                    reason.to_string()
                };
                *e = (sec, 0);
                drop(e);
                self.write(host, ip_s, ua, &reason, path, info);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn count_for_ban(
        &self,
        sec: u64,
        host: &str,
        ip: Option<IpAddr>,
        ip_s: &str,
        ua: &str,
        reason: &str,
        path: &str,
    ) {
        let (Some(ban), Some(ip)) = (&self.ban, ip) else {
            return;
        };
        let mut o = self
            .offenders
            .entry(ip)
            .or_insert_with(|| Offender::new(sec));
        if o.banned_until > sec {
            return;
        }
        if sec.saturating_sub(o.window_start) >= ban.period {
            o.window_start = sec;
            o.count = 0;
            o.reasons.clear();
        }
        o.count += 1;
        if let Some(i) = o.reasons.iter().position(|(r, _)| r == reason) {
            o.reasons[i].1 += 1;
        } else if o.reasons.len() < 8 {
            o.reasons.push((reason.to_string(), 1));
        }
        if o.count >= ban.after {
            o.banned_until = sec + ban.duration;
            o.ban_reason = o.summary();
            o.banned_at = sec;
            let detections = o.count;
            drop(o);
            tracing::warn!(client_ip = %ip, host = %host, "antibot: address banned for {}s after {detections} detections", ban.duration);
            self.write(
                host,
                ip_s,
                ua,
                &format!(
                    "banned for {}s after {detections} detections in {}s",
                    ban.duration, ban.period
                ),
                path,
                &ClientInfo::default(),
            );
        }
    }

    /// Oublie les adresses ni bannies, ni récemment détectées.
    pub fn purge(&self, sec: u64) {
        let period = self.ban.as_ref().map(|b| b.period).unwrap_or(0);
        self.offenders
            .retain(|_, o| o.banned_until > sec || sec.saturating_sub(o.window_start) < period);
    }
}
