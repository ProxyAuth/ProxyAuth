use super::CHALLENGE_MAX_AGE_MS;
use super::config::{
    AntiBotConfig, CoreUsage, LevelCount, LoadLevel, LoadScope, LockdownRule, LockdownSpec,
    LockdownState, Page, SoftwareGuard, Traffic,
};
use super::detector::{Detector, csv_writer};
use crate::config::config::RouteRule;
use crate::encoders::hex::{decode_hex, encode_hex};
use crate::hyper_web::dev::ServiceRequest;
use crate::hyper_web::http::header;
use crate::network::antibot::{
    Algorithm, FLAG_REJECT_HEADLESS, FLAG_REJECT_SOFTWARE_GL, FLAG_SCALE_WORKERS, FLAG_WEBGL,
    MAX_DIFFICULTY, expected_hashes, load_store, save_all_stores, server_software, server_traffic,
    write_exports,
};
use crate::network::ipnet::IpNet;
use crate::network::proxy::{find_vhost_route, match_route_idx};
use ahash::RandomState;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct Rule {
    pub cfg: AntiBotConfig,
    pub exclude: Vec<regex::Regex>,
    pub nofiltered: Vec<IpNet>,
    pub traffic: Arc<Traffic>,
    pub page: Arc<Page>,
    /// End of the threshold-triggered activation (Unix seconds).
    pub active_until: std::sync::atomic::AtomicU64,
    pub detector: Arc<Detector>,
    /// First challenge page served to each browser (address +
    /// User-Agent fingerprint), within the 30-minute window.
    pub challenged: dashmap::DashMap<(IpAddr, [u8; 8]), u64>,
    /// Is the hostname check disabled (so the state change is logged
    /// only once)?
    pub hostname_off: std::sync::atomic::AtomicBool,
    /// `gpu_check.on_software` et ses paliers.
    pub software: Option<Arc<SoftwareGuard>>,
    /// `lockdown`.
    pub lockdown: Option<Arc<LockdownState>>,
}

impl Rule {
    /// Has a challenge page already been served to this address in the
    /// last 30 minutes (a challenge's lifetime)? Records it.
    pub fn challenged_recently(&self, ip: IpAddr, ua: &str, sec: u64) -> bool {
        let window = CHALLENGE_MAX_AGE_MS / 1000;
        if self.challenged.len() > 100_000 {
            self.challenged
                .retain(|_, t| sec.saturating_sub(*t) < window);
        }
        // Per browser (address + User-Agent): multiple people behind the
        // same address do not count against each other.
        let key = (
            ip,
            blake3::hash(ua.as_bytes()).as_bytes()[..8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        // Grace period: the time to wait and compute, plus pages opened
        // at the same time. Only a new request after this delay, without
        // having solved in between, is suspicious.
        let grace = self.cfg.max_start.max(self.cfg.min_start).max(0.0) as u64 + 30;
        match self.challenged.get(&key).map(|t| *t) {
            Some(first) if sec.saturating_sub(first) < window => sec.saturating_sub(first) > grace,
            _ => {
                self.challenged.insert(key, sec);
                false
            }
        }
    }

    /// Is the anti-bot challenging right now? Always without a threshold;
    /// with a threshold, as soon as it is reached and for `hold` seconds after.
    pub fn active(&self, sec: u64) -> bool {
        use std::sync::atomic::Ordering;
        let Some(threshold) = self.cfg.request else {
            return true;
        };
        if self.traffic.count(sec, self.cfg.period) >= threshold {
            let until = sec + self.cfg.hold.max(1);
            let prev = self.active_until.fetch_max(until, Ordering::Relaxed);
            if prev <= sec {
                tracing::warn!(
                    threshold = threshold,
                    period = self.cfg.period,
                    "antibot: traffic threshold reached, challenge enabled for at least {}s",
                    self.cfg.hold
                );
            }
            return true;
        }
        self.active_until.load(Ordering::Relaxed) > sec
    }

    /// Visitor cores to use: those of the last reached level that sets
    /// them, otherwise `client_cores`.
    pub fn client_cores(&self, sec: u64) -> CoreUsage {
        self.cfg
            .load_levels
            .iter()
            .filter(|l| l.client_cores.is_some() && self.level_reached(l, sec))
            .filter_map(|l| l.client_cores)
            .last()
            .unwrap_or(self.cfg.client_cores)
    }

    /// Is the hostname check active? Disabled while traffic exceeds
    /// `hostname_check_limit`; the log records each transition.
    pub fn hostname_check_enabled(&self, sec: u64) -> bool {
        use std::sync::atomic::Ordering;
        let Some(limit) = &self.cfg.hostname_check_limit else {
            return true;
        };
        let traffic = match limit.scope {
            LoadScope::Vhost => &*self.traffic,
            LoadScope::Server => server_traffic(),
        };
        let over = traffic.count(sec, limit.period) >= limit.request;
        if self.hostname_off.swap(over, Ordering::Relaxed) != over {
            if over {
                tracing::warn!(
                    "antibot: more than {} requests in {}s — hostname check (reverse DNS) turned off, every client goes through the other rules",
                    limit.request,
                    limit.period
                );
            } else {
                tracing::info!(
                    "antibot: traffic back under {} requests in {}s — hostname check turned on again",
                    limit.request,
                    limit.period
                );
            }
        }
        !over
    }

    /// Is the level reached, according to the traffic it counts?
    fn level_reached(&self, level: &LoadLevel, sec: u64) -> bool {
        let traffic = match (level.count, level.scope) {
            (LevelCount::Requests, LoadScope::Vhost) => &*self.traffic,
            (LevelCount::Requests, LoadScope::Server) => server_traffic(),
            (LevelCount::Software, LoadScope::Vhost) => match &self.software {
                Some(g) => &g.seen,
                None => return false,
            },
            (LevelCount::Software, LoadScope::Server) => server_software(),
        };
        traffic.count(sec, level.period) >= level.request
    }

    /// Page controls, tightened during a lockdown.
    pub fn flags_at(&self, sec: u64) -> u8 {
        let lock = |r| self.lockdown.as_ref().is_some_and(|l| l.refuses(sec, r));
        (if self.cfg.webgl || lock(LockdownRule::NoWebgl) || lock(LockdownRule::SoftwareRenderer) {
            FLAG_WEBGL
        } else {
            0
        }) | (if self.cfg.reject_software_gl || lock(LockdownRule::SoftwareRenderer) {
            FLAG_REJECT_SOFTWARE_GL
        } else {
            0
        }) | (if self.cfg.reject_headless || lock(LockdownRule::Headless) {
            FLAG_REJECT_HEADLESS
        } else {
            0
        }) | (if self.cfg.scale_with_workers {
            FLAG_SCALE_WORKERS
        } else {
            0
        })
    }

    /// Parameters drawn for a visitor: difficulty (raised by load levels),
    /// algorithm and start delay in ms.
    /// Maximum age of a pass right now: the shortest among reached levels,
    /// otherwise `cookie_ttl`.
    pub fn pass_max_age(&self, sec: u64) -> u64 {
        self.cfg
            .load_levels
            .iter()
            .filter(|l| l.cookie_ttl.is_some() && self.level_reached(l, sec))
            .filter_map(|l| l.cookie_ttl)
            .min()
            .unwrap_or(self.cfg.cookie_ttl)
            .min(self.cfg.cookie_ttl)
    }

    pub fn draw(&self, sec: u64) -> (u8, Algorithm, u64) {
        let r = random_u64();
        let mut d = if self.cfg.random_difficulty.is_empty() {
            self.cfg.difficulty
        } else {
            self.cfg.random_difficulty[(r % self.cfg.random_difficulty.len() as u64) as usize]
        };
        for level in &self.cfg.load_levels {
            if self.level_reached(level, sec)
                && let Some(ld) = level.difficulty
            {
                d = d.max(ld);
            }
        }
        let a = if self.cfg.random_algorithm.is_empty() {
            self.cfg.algorithm
        } else {
            self.cfg.random_algorithm[((r >> 16) % self.cfg.random_algorithm.len() as u64) as usize]
        };
        let (lo, hi) = (
            self.cfg.min_start,
            self.cfg.max_start.max(self.cfg.min_start),
        );
        let frac = ((r >> 32) % 10_001) as f64 / 10_000.0;
        let start_ms = ((lo + (hi - lo) * frac) * 1000.0).round() as u64;
        (d.min(MAX_DIFFICULTY), a, start_ms)
    }
}

fn random_u64() -> u64 {
    RandomState::new().hash_one(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    )
}

pub struct Registry {
    pub by_route: Vec<Option<Arc<Rule>>>,
    pub key: [u8; 32],
}

pub static REGISTRY: OnceLock<Registry> = OnceLock::new();

pub fn validate(cfg: &AntiBotConfig, place: &str) -> Result<(), String> {
    let d_ok = |d: u8| (1..=MAX_DIFFICULTY).contains(&d);
    if !d_ok(cfg.difficulty) {
        return Err(format!(
            "{place}: `difficulty` must be between 1 and {MAX_DIFFICULTY}"
        ));
    }
    if let Some(d) = cfg.random_difficulty.iter().find(|d| !d_ok(**d)) {
        return Err(format!(
            "{place}: `random_difficulty` value {d} must be between 1 and {MAX_DIFFICULTY}"
        ));
    }
    if cfg.cookie_ttl < 60 {
        return Err(format!("{place}: `cookie_ttl` must be at least 60 seconds"));
    }
    if cfg.min_start < 0.0 || cfg.min_start > 60.0 {
        return Err(format!(
            "{place}: `min_start` must be between 0 and 60 seconds"
        ));
    }
    if cfg.max_start >= 0.0 && (cfg.max_start < cfg.min_start || cfg.max_start > 60.0) {
        return Err(format!(
            "{place}: `max_start` must be at least `min_start` and at most 60 seconds"
        ));
    }
    if let Some(l) = &cfg.hostname_check_limit
        && (l.request == 0 || !(1..=60).contains(&l.period))
    {
        return Err(format!(
            "{place}: `hostname_check_limit` needs `request` ≥ 1 and `period` between 1 and 60 seconds"
        ));
    }
    let level_lockdowns = cfg
        .load_levels
        .iter()
        .filter(|l| l.lockdown_config().is_some())
        .count();
    if level_lockdowns > 1 || (level_lockdowns == 1 && cfg.lockdown.is_some()) {
        return Err(format!(
            "{place}: only one lockdown — one `load_levels` entry with `lockdown`, or the `lockdown` block"
        ));
    }
    if let Some(LockdownSpec::Rules { refuse, .. }) =
        cfg.load_levels.iter().find_map(|l| l.lockdown.as_ref())
        && refuse.is_empty()
    {
        return Err(format!("{place}: a lockdown `refuse` list is empty"));
    }
    if let Some(l) = &cfg.lockdown {
        if l.request == 0 || !(1..=60).contains(&l.period) {
            return Err(format!(
                "{place}: `lockdown` needs `request` ≥ 1 and `period` between 1 and 60 seconds"
            ));
        }
        if l.refuse.is_empty() {
            return Err(format!(
                "{place}: `lockdown.refuse` is empty — remove `lockdown` instead"
            ));
        }
    }
    if let Some(g) = &cfg.gpu_check {
        if !(16..=31).contains(&g.bits) {
            return Err(format!(
                "{place}: `gpu_check.bits` must be between 16 and 31"
            ));
        }
        for l in &g.software_levels {
            if l.request == 0 || !(1..=60).contains(&l.period) {
                return Err(format!(
                    "{place}: a `software_levels` entry needs `request` ≥ 1 and `period` between 1 and 60 seconds"
                ));
            }
            if l.on_software.is_none() && l.software_extra.is_none() {
                return Err(format!(
                    "{place}: a `software_levels` entry needs `on_software`, `software_extra`, or both"
                ));
            }
            if l.software_extra.is_some_and(|x| !(1..=4).contains(&x)) {
                return Err(format!(
                    "{place}: a `software_levels` software_extra must be between 1 and 4"
                ));
            }
        }
        if !(1..=4).contains(&g.software_extra) {
            return Err(format!(
                "{place}: `gpu_check.software_extra` must be between 1 and 4"
            ));
        }
        if !(0.2..=30.0).contains(&g.budget) || !(0.05..=30.0).contains(&g.hardware_under) {
            return Err(format!(
                "{place}: `gpu_check.budget` and `hardware_under` must be between 0.2 and 30 seconds"
            ));
        }
    }
    if !(0.01..=5.0).contains(&cfg.dns_timeout) {
        return Err(format!(
            "{place}: `dns_timeout` must be between 10ms and 5s"
        ));
    }
    if !(10..=3600).contains(&cfg.key_ttl) {
        return Err(format!(
            "{place}: `key_ttl` must be between 10 and 3600 seconds"
        ));
    }
    if let Some(b) = &cfg.ban {
        if let Some(export) = &b.export {
            let dir = std::path::Path::new(export)
                .parent()
                .filter(|d| !d.as_os_str().is_empty());
            if dir.is_some_and(|d| !d.is_dir()) {
                return Err(format!(
                    "{place}: the directory of `ban.export` {export} does not exist"
                ));
            }
        }
        if let Some(store) = &b.store {
            let dir = std::path::Path::new(store)
                .parent()
                .filter(|d| !d.as_os_str().is_empty());
            if dir.is_some_and(|d| !d.is_dir()) {
                return Err(format!(
                    "{place}: the directory of `ban.store` {store} does not exist"
                ));
            }
        }
        if b.after == 0 || b.period == 0 || b.duration == 0 {
            return Err(format!(
                "{place}: `ban` needs `after`, `period` and `duration` of at least 1"
            ));
        }
    }
    if cfg
        .detection_log
        .as_deref()
        .is_some_and(|p| p.trim().is_empty())
    {
        return Err(format!("{place}: `detection_log` is empty"));
    }
    if let Some(r) = cfg.request
        && (r == 0 || !(1..=60).contains(&cfg.period))
    {
        return Err(format!(
            "{place}: the activation threshold needs `request` ≥ 1 and `period` between 1 and 60 seconds"
        ));
    }
    for l in &cfg.load_levels {
        if l.difficulty.is_some_and(|d| !d_ok(d)) {
            return Err(format!(
                "{place}: a `load_levels` difficulty must be between 1 and {MAX_DIFFICULTY}"
            ));
        }
        if l.cookie_ttl.is_some_and(|t| t < 60) {
            return Err(format!(
                "{place}: a `load_levels` cookie_time_challenge must be at least 60 seconds"
            ));
        }
        if (l.on_software.is_some()
            || l.software_extra.is_some()
            || l.count == LevelCount::Software)
            && cfg.gpu_check.is_none()
        {
            return Err(format!(
                "{place}: a `load_levels` entry with `on_software`, `software_extra` or `count: software` needs `gpu_check`"
            ));
        }
        if l.software_extra.is_some_and(|x| !(1..=4).contains(&x)) {
            return Err(format!(
                "{place}: a `load_levels` software_extra must be between 1 and 4"
            ));
        }
        if l.difficulty.is_none()
            && l.cookie_ttl.is_none()
            && l.client_cores.is_none()
            && l.lockdown.is_none()
            && l.on_software.is_none()
            && l.software_extra.is_none()
        {
            return Err(format!(
                "{place}: a `load_levels` entry needs a `difficulty`, a `cookie_time_challenge`, a `client_cores`, a `lockdown`, an `on_software` or a `software_extra`"
            ));
        }
        if l.request == 0 || !(1..=60).contains(&l.period) {
            return Err(format!(
                "{place}: a `load_levels` entry needs `request` ≥ 1 and `period` between 1 and 60 seconds"
            ));
        }
    }
    Ok(())
}

/// Validates and compiles the `antibot:` blocks; `Err` stops startup.
pub fn init(routes: &[RouteRule], secret: &str) -> Result<Vec<String>, String> {
    let mut by_route = Vec::with_capacity(routes.len());
    let mut summary = Vec::new();
    // One rule (and one traffic counter) per vhost and configuration.
    let mut shared: std::collections::HashMap<String, Arc<Rule>> = std::collections::HashMap::new();
    let mut writers: std::collections::HashMap<String, std::sync::mpsc::Sender<String>> =
        std::collections::HashMap::new();
    let mut detectors: Vec<Arc<Detector>> = Vec::new();
    for r in routes {
        let Some(cfg) = r.antibot.as_ref().filter(|c| c.enabled) else {
            by_route.push(None);
            continue;
        };
        let place = format!(
            "routes.yml: route `{}` (vhost {:?}): antibot",
            r.prefix, r.vhost
        );
        validate(cfg, &place)?;
        let scope = format!(
            "{}|{}",
            r.vhost.join(","),
            serde_json::to_string(cfg).unwrap_or_default()
        );
        if let Some(rule) = shared.get(&scope) {
            by_route.push(Some(rule.clone()));
            continue;
        }
        let exclude = cfg
            .exclude
            .iter()
            .map(|x| {
                regex::Regex::new(x)
                    .map_err(|e| format!("{place}.exclude: invalid regex {x:?}: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let nofiltered = cfg
            .ip_nofiltered
            .iter()
            .map(|e| {
                let e = e.trim();
                e.parse::<IpNet>()
                    .or_else(|_| e.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| {
                        format!(
                            "{place}.ip_nofiltered: {e:?} is not an IP address or a CIDR network"
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let page =
            Arc::new(Page::load(cfg.static_page.as_deref()).map_err(|e| format!("{place}: {e}"))?);
        let label = if r.vhost.is_empty() {
            "(catch-all)".to_string()
        } else {
            r.vhost.join(", ")
        };
        let diffs = if cfg.random_difficulty.is_empty() {
            cfg.difficulty.to_string()
        } else {
            format!("{:?}", cfg.random_difficulty)
        };
        let algs: Vec<&str> = if cfg.random_algorithm.is_empty() {
            vec![cfg.algorithm.name()]
        } else {
            cfg.random_algorithm.iter().map(|a| a.name()).collect()
        };
        let max_d = cfg
            .random_difficulty
            .iter()
            .copied()
            .chain([cfg.difficulty])
            .chain(cfg.load_levels.iter().filter_map(|l| l.difficulty))
            .max()
            .unwrap_or(cfg.difficulty);
        if max_d >= 9 {
            // ~20 million SHA-256 per second on an 8-core PC.
            let secs = expected_hashes(max_d) / 20_000_000.0;
            let human = if secs < 3600.0 * 24.0 {
                format!("{:.0} minutes", secs / 60.0)
            } else if secs < 3600.0 * 24.0 * 365.0 {
                format!("{:.0} days", secs / 86400.0)
            } else {
                format!("{:.1e} years", secs / (86400.0 * 365.0))
            };
            let warn = format!(
                "warning: antibot {label}: difficulty {max_d} means ~{:.1e} hashes, about {human} for an 8-core PC — visitors will not get through",
                expected_hashes(max_d)
            );
            eprintln!("{warn}");
            tracing::warn!("{warn}");
        }
        summary.push(format!(
            "antibot {label}: {}difficulty {diffs}, {}, start {}–{}s{}{}{}, load levels [{}], pass {}s{}{}",
            match cfg.request {
                Some(r) => format!("active above {r} req / {}s (hold {}s), ", cfg.period, cfg.hold),
                None => "always active, ".to_string(),
            } + &cfg
                .lockdown
                .clone()
                .or_else(|| cfg.load_levels.iter().find_map(LoadLevel::lockdown_config))
                .map(|l| format!("lockdown above {} req / {}s, ", l.request, l.period))
                .unwrap_or_default(),
            algs.join("/"),
            cfg.min_start,
            cfg.max_start.max(cfg.min_start),
            if cfg.webgl { ", webgl" } else { "" },
            if cfg.reject_headless { ", no headless" } else { "" },
            if cfg.static_page.is_some() { ", custom page" } else { "" },
            cfg.load_levels
                .iter()
                .map(|l| format!(
                    "≥{}/{}s:{}{}",
                    l.request,
                    l.period,
                    l.difficulty.map(|d| format!(" d{d}")).unwrap_or_default(),
                    l.cookie_ttl.map(|t| format!(" pass {t}s")).unwrap_or_default()
                ))
                .collect::<Vec<_>>()
                .join(", "),
            cfg.cookie_ttl,
            cfg.detection_log.as_ref().map(|p| format!(", log {p}")).unwrap_or_default()
                + &if cfg.hostname_nofiltered.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", hostnames never challenged: {}{}",
                        cfg.hostname_nofiltered.join(" "),
                        cfg.hostname_check_limit
                            .as_ref()
                            .map(|l| format!(" (check off above {} req / {}s)", l.request, l.period))
                            .unwrap_or_default()
                    )
                },
            cfg.ban
                .as_ref()
                .map(|b| format!(", ban after {} detections / {}s for {}s", b.after, b.period, b.duration))
                .unwrap_or_default()
        ));
        if let Some(path) = &cfg.detection_log {
            // The directory must exist; the file is created on demand.
            let dir = std::path::Path::new(path)
                .parent()
                .filter(|d| !d.as_os_str().is_empty());
            if let Some(d) = dir
                && !d.is_dir()
            {
                return Err(format!(
                    "{place}: the directory of `detection_log` {path} does not exist"
                ));
            }
        }
        let detector = Arc::new(Detector {
            label: label.clone(),
            log: cfg.detection_log.as_ref().map(|p| {
                Mutex::new(
                    writers
                        .entry(p.clone())
                        .or_insert_with(|| csv_writer(p.clone()))
                        .clone(),
                )
            }),
            ban: cfg.ban.clone(),
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        });
        detectors.push(detector.clone());
        let traffic = Arc::new(Traffic::new());
        let rule = Arc::new(Rule {
            cfg: cfg.clone(),
            exclude,
            nofiltered,
            traffic: traffic.clone(),
            page,
            active_until: std::sync::atomic::AtomicU64::new(0),
            detector,
            challenged: dashmap::DashMap::new(),
            hostname_off: std::sync::atomic::AtomicBool::new(false),
            software: cfg
                .gpu_check
                .clone()
                .map(|g| Arc::new(SoftwareGuard::new(g, &cfg.load_levels, traffic.clone()))),
            lockdown: cfg
                .lockdown
                .clone()
                .or_else(|| cfg.load_levels.iter().find_map(LoadLevel::lockdown_config))
                .map(|l| Arc::new(LockdownState::new(l))),
        });
        shared.insert(scope, rule.clone());
        by_route.push(Some(rule));
    }
    // Bans kept across restarts (`ban.store`).
    let mut stores: Vec<String> = detectors
        .iter()
        .filter_map(|d| d.ban.as_ref().and_then(|b| b.store.clone()))
        .collect();
    stores.sort();
    stores.dedup();
    for path in &stores {
        let ds: Vec<Arc<Detector>> = detectors
            .iter()
            .filter(|d| d.ban.as_ref().and_then(|b| b.store.as_deref()) == Some(path.as_str()))
            .cloned()
            .collect();
        let (banned, counting) = load_store(path, &ds);
        summary.push(format!(
            "antibot ban store {path}: {banned} banned, {counting} being counted, restored"
        ));
    }
    if detectors
        .iter()
        .any(|d| d.ban.as_ref().is_some_and(|b| b.export.is_some()))
    {
        let _ = std::thread::Builder::new()
            .name("antibot-export".into())
            .spawn(|| {
                loop {
                    // A banned IP appears within 5 s; an expired or lifted
                    // ban disappears the same way.
                    std::thread::sleep(Duration::from_secs(5));
                    write_exports();
                }
            });
    }
    if detectors.iter().any(|d| d.ban.is_some()) {
        let with_store = !stores.is_empty();
        let _ = std::thread::Builder::new()
            .name("antibot-purge".into())
            .spawn(move || {
                let mut tick = 0u64;
                loop {
                    std::thread::sleep(Duration::from_secs(30));
                    tick += 1;
                    if tick.is_multiple_of(2) {
                        let sec = now_ms() / 1000;
                        for d in &detectors {
                            d.purge(sec);
                        }
                    }
                    if with_store {
                        save_all_stores();
                    }
                }
            });
    }
    let key = blake3::derive_key("proxyauth antibot v1", secret.as_bytes());
    let _ = REGISTRY.set(Registry { by_route, key });
    Ok(summary)
}

pub fn registry() -> Option<&'static Registry> {
    REGISTRY
        .get()
        .filter(|r| r.by_route.iter().any(Option::is_some))
}

pub fn resolve(
    reg: &'static Registry,
    routes: &[RouteRule],
    path: &str,
    host: Option<&str>,
) -> Option<&'static Rule> {
    let idx = match_route_idx(path, host, routes).or_else(|| {
        let r = find_vhost_route(host, routes)?;
        routes
            .iter()
            .position(|x| x.vhost == r.vhost && x.antibot.is_some())
    })?;
    reg.by_route.get(idx)?.as_deref()
}

// ───────────────────────────────────────────── crypto helpers

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn mac(key: &[u8; 32], data: &str) -> String {
    blake3::keyed_hash(key, data.as_bytes())
        .to_hex()
        .to_string()
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && {
        let mut result = 0u8;
        for i in 0..a.len() {
            result |= a.as_bytes()[i] ^ b.as_bytes()[i];
        }
        result == 0
    }
}

pub fn user_agent(req: &ServiceRequest) -> String {
    req.headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// The challenge: MAC of all its parameters and the client.
#[allow(clippy::too_many_arguments)]
pub fn challenge_for(
    key: &[u8; 32],
    ts_ms: u64,
    d: u8,
    alg: Algorithm,
    ttl: u64,
    start_ms: u64,
    flags: u8,
    ip: &str,
    ua: &str,
) -> String {
    mac(
        key,
        &format!(
            "challenge|{ts_ms}|{d}|{}|{ttl}|{start_ms}|{flags}|{ip}|{ua}",
            alg.name()
        ),
    )
}

/// Does the hash start with `difficulty` hex zeros?
#[cfg_attr(not(test), allow(dead_code))] // used by tests/tests_network/antibot.rs
pub fn meets_difficulty(hash: &[u8], difficulty: u8) -> bool {
    let full = usize::from(difficulty / 2);
    hash.len() > full
        && hash[..full].iter().all(|b| *b == 0)
        && (difficulty.is_multiple_of(2) || hash[full] >> 4 == 0)
}

/// The 12 bytes the WebGL render must produce for this challenge: the
/// shader computes `(byte × 7 + offset) mod 256` for four byte triplets
/// of the challenge (see the page's fragment shader).
pub fn expected_webgl(challenge: &str) -> Option<String> {
    let bytes = decode_hex(challenge.get(..24)?);
    let mut out = Vec::with_capacity(12);
    for k in 0..4u32 {
        let offs = [k * 31, k * 17 + 3, k * 13 + 11];
        for c in 0..3 {
            out.push(((u32::from(bytes[(k * 3) as usize + c]) * 7 + offs[c]) % 256) as u8);
        }
    }
    Some(encode_hex(&out))
}

pub fn software_renderer(r: &str) -> bool {
    let r = r.to_ascii_lowercase();
    [
        "swiftshader",
        "llvmpipe",
        "softpipe",
        "software",
        "mesa offscreen",
        "microsoft basic render",
        "warp",
    ]
    .iter()
    .any(|s| r.contains(s))
}

/// `issued.expiration.MAC`: the issue time allows re-challenging,
/// under load, passes older than the level allows.
pub fn pass_cookie(key: &[u8; 32], issued: u64, expires: u64, ua: &str) -> String {
    format!(
        "{issued}.{expires}.{}",
        mac(key, &format!("pass|{issued}|{expires}|{ua}"))
    )
}

/// Issue time of the pass if it is valid for this browser.
pub fn pass_issued(key: &[u8; 32], value: &str, ua: &str) -> Option<u64> {
    match pass_state(key, value, ua) {
        PassState::Valid(issued) => Some(issued),
        _ => None,
    }
}

/// State of a presented pass cookie.
#[derive(Debug, PartialEq, Eq)]
pub enum PassState {
    /// Correct signature and not expired: issued at this time.
    Valid(u64),
    /// Correct signature but expired: a visitor whose pass simply reached
    /// its expiry — not a detection.
    Expired,
    /// Unknown format (older ProxyAuth version, truncated cookie) — also
    /// not a detection.
    Malformed,
    /// Well-formed but wrong signature: forged, or copied from another
    /// browser. Only suspicious case.
    Forged,
}

pub fn pass_state(key: &[u8; 32], value: &str, ua: &str) -> PassState {
    let mut it = value.splitn(3, '.');
    let (Some(i), Some(e), Some(sig)) = (it.next(), it.next(), it.next()) else {
        return PassState::Malformed;
    };
    let (Ok(issued), Ok(expires)) = (i.parse::<u64>(), e.parse::<u64>()) else {
        return PassState::Malformed;
    };
    if sig.len() != 64 {
        return PassState::Malformed;
    }
    if !ct_eq(sig, &mac(key, &format!("pass|{issued}|{expires}|{ua}"))) {
        return PassState::Forged;
    }
    if expires > now_ms() / 1000 {
        PassState::Valid(issued)
    } else {
        PassState::Expired
    }
}

// The `pass_is_valid` function was moved to tests/helpers/antibot.rs
// because it is only used by tests.

pub fn safe_redirect(target: &str) -> String {
    if target.starts_with('/')
        && !target.starts_with("//")
        && !target.contains('\\')
        && !target.contains('\n')
    {
        target.to_string()
    } else {
        "/".to_string()
    }
}

pub fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| percent_decode(v))
    })
}

/// `application/x-www-form-urlencoded` decoding (`+` and `%XX`).
pub fn percent_decode(v: &str) -> String {
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                match u8::from_str_radix(
                    std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"),
                    16,
                ) {
                    Ok(b) => {
                        out.push(b);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ───────────────────────────────────────────── middleware
