use crate::VERSION;
use crate::network::antibot::{BanConfig, now_ms, query_param, software_renderer};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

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

/// Confirmed reverse DNS (FCrDNS): the name given by the address's PTR
/// must belong to an authorized domain **and** resolve itself back to
/// that address. Without the second step, anyone could name their
/// address `crawl.googlebot.com`.
pub fn verify_hostname(
    ip: IpAddr,
    domains: &[String],
    reverse: impl Fn(IpAddr) -> Option<String>,
    forward: impl Fn(&str) -> Vec<IpAddr>,
) -> Option<String> {
    let name = reverse(ip)?;
    (hostname_matches(&name, domains) && forward(&name).contains(&ip)).then_some(name)
}

/// PTR of the address, via the system resolver (`getnameinfo`).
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
            // SAFETY: initialized structure, output buffer of the
            // announced size; getnameinfo does not write beyond it.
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
            // SAFETY: as above.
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
    // SAFETY: getnameinfo wrote a NUL-terminated string.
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

/// Results cached for one hour (five minutes on failure): an
/// address is resolved only once.
static DNS_CACHE: OnceLock<dashmap::DashMap<IpAddr, (Option<String>, u64)>> = OnceLock::new();
/// At most 32 resolutions at once: an attack from thousands
/// of addresses does not monopolize the threads; beyond that, no exemption.
static DNS_SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

/// Bot verified by its name? The request waits at most `wait`; a
/// slower resolution **continues in the background** and caches its own
/// result, for the next request. Before, the request waited
/// up to 3s — the verification page then arrived with a 3s delay
/// for each new address on slow DNS — and a missed deadline was
/// memorized for 5 minutes as a failure.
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
    // One resolution per address: while waiting, the address counts
    // as unverified (at most 10s).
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

/// A CSV line: each field quoted, quotes doubled,
/// newlines removed (a User-Agent cannot break the file).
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

/// What the browser reported when sending its solution. Empty for
/// detections made without a solution (page re-requested, POST…).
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
    /// Workers started by the browser (announced with the solution).
    pub workers: String,
    /// Required bits: 4 × difficulty + workers' bits.
    pub bits: String,
    /// Time measured **by the server**, from sending the challenge page to
    /// receiving the solution (startup delay included) — unlike
    /// `solve_ms`, measured by the browser, it cannot be forged.
    pub server_ms: String,
    /// GPU test, measured by the server: `hardware`, `slow`, `timeout`,
    /// `unavailable`, `invalid`, or empty without `gpu_check`.
    pub gpu_check: String,
    pub gpu_api: String,
    pub gpu_ms: String,
    /// Manufacturer / architecture announced by WebGPU (`nvidia/pascal`).
    pub gpu_adapter: String,
}

impl ClientInfo {
    /// Read from the solution request; each value is bounded to 200
    /// characters (it comes from the client).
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

    /// `hardware`, `software` (SwiftShader, llvmpipe…), `none` (no
    /// WebGL), or empty if the browser sent nothing.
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

/// Writes the CSV log in a separate thread, in batches: a burst of
/// detections during an attack does not slow down the requests.
pub fn csv_writer(path: String) -> std::sync::mpsc::Sender<String> {
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let _ = std::thread::Builder::new()
        .name("antibot-log".into())
        .spawn(move || {
            use std::io::Write;
            // Opened on the first event, therefore after dropping
            // root privileges: the file belongs to `run_user`.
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
                            // Everything waiting is written in one batch, then the
                            // buffer is flushed: a line is on the disk
                            // immediately, even if the next one arrives before the
                            // inactivity second (which alone used to flush the buffer
                            // before — under a continuous flow, nothing was
                            // written, and a stop lost everything).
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
    /// Window detections by reason (at most 8 distinct reasons).
    reasons: Vec<(String, u32)>,
    /// Summary frozen at the time of the ban (`proxyauth antibot list`).
    pub ban_reason: String,
    /// Start of the ban (Unix seconds).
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

/// Detections of a vhost: CSV log and bans.
#[derive(Debug)]
pub struct Detector {
    /// The vhost (for `proxyauth antibot list`).
    pub label: String,
    pub log: Option<Mutex<std::sync::mpsc::Sender<String>>>,
    pub ban: Option<BanConfig>,
    pub offenders: dashmap::DashMap<IpAddr, Offender>,
    /// Identical lines (address, reason, path) written at most once
    /// per minute: (last write, repetitions silenced since).
    pub recent: dashmap::DashMap<u64, (u64, u32)>,
}

const CSV_REPEAT_WINDOW: u64 = 60;

impl Detector {
    /// Banned right now? Returns the end of the ban.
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
            let ts = jiff::Timestamp::now().to_string();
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
                VERSION,
            ]);
            let _ = tx.lock().unwrap_or_else(|e| e.into_inner()).send(line);
        }
    }

    /// Une ligne au journal, sans compter pour le bannissement.
    pub fn note(&self, host: &str, ip: Option<IpAddr>, ua: &str, reason: &str, path: &str) {
        let ip_s = ip.map(|i| i.to_string()).unwrap_or_default();
        self.write(host, &ip_s, ua, reason, path, &ClientInfo::default());
    }

    /// A successful verification (`log_passes`).
    pub fn passed(&self, host: &str, ip: &str, ua: &str, path: &str, info: &ClientInfo) {
        self.write(host, ip, ua, "passed", path, info);
    }

    /// A detection: written to the log, counted for the ban.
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

    /// Like [`detect`](Self::detect), with what the browser sent.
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

    /// A request that passed without a challenge (`log_bypass`): logged once
    /// per minute, never counted.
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

    /// The log does not repeat the same line more than once per minute;
    /// the next one indicates how many were silenced.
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

    /// Forgets addresses neither banned nor recently detected.
    pub fn purge(&self, sec: u64) {
        let period = self.ban.as_ref().map(|b| b.period).unwrap_or(0);
        self.offenders
            .retain(|_, o| o.banned_until > sec || sec.saturating_sub(o.window_start) < period);
    }
}
