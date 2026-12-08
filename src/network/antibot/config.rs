use crate::network::antibot::{Algorithm, DEFAULT_PAGE};
use serde::{Deserialize, Deserializer, Serialize};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub enum CoreUsage {
    #[default]
    Full,
    /// Divisor ≥ 2: `cores / n − 1`, at least 1.
    Divide(u8),
}

impl<'de> Deserialize<'de> for CoreUsage {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Loose::deserialize(d)? {
            Loose::S(s)
                if matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "full" | "all" | "max"
                ) =>
            {
                Ok(CoreUsage::Full)
            }
            other => {
                let n = loose_u8(other).map_err(serde::de::Error::custom)?;
                if (2..=16).contains(&n) {
                    Ok(CoreUsage::Divide(n))
                } else {
                    Err(serde::de::Error::custom(format!(
                        "`client_cores` is `full` or a divisor between 2 and 16, not {n}"
                    )))
                }
            }
        }
    }
}

impl CoreUsage {
    /// What the browser receives: 0 = all cores, otherwise the divisor.
    pub fn divisor(self) -> u8 {
        match self {
            CoreUsage::Full => 0,
            CoreUsage::Divide(n) => n,
        }
    }

    /// The computation the page performs, for a given number of cores (the
    /// JavaScript does the same; used for tests and documentation).
    #[cfg_attr(not(test), allow(dead_code))] // used by tests/tests_network/antibot.rs
    pub fn threads(self, cores: u32) -> u32 {
        match self {
            CoreUsage::Full => cores.max(1),
            CoreUsage::Divide(n) => (cores / u32::from(n)).saturating_sub(1).max(1),
        }
    }
}

/// `hostname_check_limit`: `request` requests in `period` seconds, on the
/// vhost (default) or the whole server (`scope: server`).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostnameCheckLimit {
    pub request: u64,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub scope: LoadScope,
}

/// `gpu_check` : une recherche de nonce sur la carte graphique.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GpuCheck {
    /// `auto` (WebGPU, sinon WebGL 2), `webgpu`, `webgl2`.
    #[serde(default)]
    pub mode: GpuMode,
    /// Required zero bits: 2^bits attempts on average (28 ≈ 268 million).
    #[serde(default = "default_gpu_bits")]
    pub bits: u8,
    /// Time allowed to the browser; beyond that, it gives up (`timeout`).
    #[serde(default = "default_gpu_budget", deserialize_with = "de_seconds")]
    pub budget: f64,
    /// Below this time, measured by the server, the card counts
    /// as a real GPU (`hardware`); above it, `slow`.
    #[serde(default = "default_gpu_budget", deserialize_with = "de_seconds")]
    pub hardware_under: f64,
    /// What to do with a client **without a real GPU** (`software`, `slow`,
    /// `timeout`, `invalid`, `unavailable`): `allow` (let it through, simple
    /// signal), `harder` (proof of work heavy by `software_extra`
    /// steps), `detect` (let it through, but count a detection), `refuse`.
    #[serde(default)]
    pub on_software: OnSoftware,
    /// Difficulty steps added with `harder` (1 to 4; each step ×16).
    #[serde(default = "default_software_extra")]
    pub software_extra: u8,
    /// Ratchet under a wave of clients without a real GPU: beyond
    /// `request` in `period` seconds, `on_software` and/or
    /// `software_extra` move to the level's value (the most severe of
    /// the levels reached wins), for at least `software_hold` seconds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub software_levels: Vec<SoftwareLevel>,
    /// Minimum duration of a ratchet after the last
    /// exceeding (default 60s).
    #[serde(default = "default_software_hold", deserialize_with = "de_seconds_u64")]
    pub software_hold: u64,
}
fn default_software_hold() -> u64 {
    60
}

/// `lockdown:` — under extreme traffic, every client presenting itself as
/// a browser must prove it fully, without the usual
/// exceptions. Each `refuse` measure can be chosen; by default,
/// all of them.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LockdownConfig {
    /// Requests in `period` seconds beyond which the lockdown
    /// activates.
    pub request: u64,
    #[serde(default = "default_period")]
    pub period: u64,
    /// Traffic counted: this vhost (default) or the whole server.
    #[serde(default)]
    pub scope: LoadScope,
    /// Minimum lockdown duration after the last exceeding.
    #[serde(default = "default_lockdown_hold", deserialize_with = "de_seconds_u64")]
    pub hold: u64,
    /// What is refused during the lockdown (default: everything).
    #[serde(default = "all_lockdown_rules")]
    pub refuse: Vec<LockdownRule>,
    /// What `request` counts (as in `load_levels`).
    #[serde(default)]
    pub count: LevelCount,
}
fn default_lockdown_hold() -> u64 {
    120
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LockdownRule {
    /// No real graphics card on the GPU test (with `gpu_check`).
    NoGpu,
    /// Announced software WebGL rendering (SwiftShader, llvmpipe, WARP).
    SoftwareRenderer,
    /// No valid WebGL rendering.
    NoWebgl,
    /// `navigator.webdriver`, 0×0 window.
    Headless,
    /// Clients that do not announce themselves as browsers: refused
    /// instead of passing (`only_browsers`).
    NonBrowsers,
    /// Hostname-verified bots are no longer exempted.
    Crawlers,
    /// Passes issued before the lockdown are re-requested.
    OldPasses,
}

pub fn all_lockdown_rules() -> Vec<LockdownRule> {
    use LockdownRule::*;
    vec![
        NoGpu,
        SoftwareRenderer,
        NoWebgl,
        Headless,
        NonBrowsers,
        Crawlers,
        OldPasses,
    ]
}

/// The lockdown state of a vhost.
#[derive(Debug)]
pub struct LockdownState {
    cfg: LockdownConfig,
    until: std::sync::atomic::AtomicU64,
    pub started: std::sync::atomic::AtomicU64,
}

impl LockdownState {
    pub fn new(cfg: LockdownConfig) -> Self {
        Self {
            cfg,
            until: Default::default(),
            started: Default::default(),
        }
    }
    pub fn active(&self, sec: u64) -> bool {
        self.until.load(std::sync::atomic::Ordering::Relaxed) > sec
    }
    pub fn refuses(&self, sec: u64, r: LockdownRule) -> bool {
        self.active(sec) && self.cfg.refuse.contains(&r)
    }
    /// Re-evaluates based on the counted traffic, and logs the changes.
    pub fn update(&self, sec: u64, vhost_traffic: &Traffic, vhost_software: Option<&Traffic>) {
        use std::sync::atomic::Ordering;
        let none = Traffic::new();
        let traffic = match (self.cfg.count, self.cfg.scope) {
            (LevelCount::Requests, LoadScope::Vhost) => vhost_traffic,
            (LevelCount::Requests, LoadScope::Server) => server_traffic(),
            (LevelCount::Software, LoadScope::Vhost) => vhost_software.unwrap_or(&none),
            (LevelCount::Software, LoadScope::Server) => server_software(),
        };
        let was = self.active(sec);
        if traffic.count(sec, self.cfg.period) >= self.cfg.request {
            if !was {
                self.started.store(sec, Ordering::Relaxed);
                tracing::warn!(
                    "antibot: LOCKDOWN — more than {} requests in {}s: every client must prove it is a real browser ({}), for at least {}s",
                    self.cfg.request,
                    self.cfg.period,
                    self.cfg
                        .refuse
                        .iter()
                        .map(|r| format!("{r:?}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    self.cfg.hold
                );
            }
            self.until.store(sec + self.cfg.hold, Ordering::Relaxed);
        } else if !was && self.started.load(Ordering::Relaxed) != 0 {
            self.started.store(0, Ordering::Relaxed);
            tracing::info!("antibot: lockdown over");
        }
    }
}

/// A level of `software_levels`.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareLevel {
    /// Clients without a real GPU seen during `period` seconds.
    pub request: u64,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_software: Option<OnSoftware>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_extra: Option<u8>,
    /// Count on this vhost (default) or on the whole server.
    #[serde(default)]
    pub scope: LoadScope,
    /// `software` here (the clients without a real GPU); `requests` for the
    /// levels coming from `load_levels`.
    #[serde(default = "count_software")]
    pub count: LevelCount,
}
fn count_software() -> LevelCount {
    LevelCount::Software
}

impl OnSoftware {
    /// From the mildest to the most severe.
    pub fn severity(self) -> u8 {
        match self {
            OnSoftware::Allow => 0,
            OnSoftware::Detect => 1,
            OnSoftware::Harder => 2,
            OnSoftware::Refuse => 3,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            OnSoftware::Allow => "allow",
            OnSoftware::Detect => "detect",
            OnSoftware::Harder => "harder",
            OnSoftware::Refuse => "refuse",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(OnSoftware::Allow),
            "detect" => Some(OnSoftware::Detect),
            "harder" => Some(OnSoftware::Harder),
            "refuse" => Some(OnSoftware::Refuse),
            _ => None,
        }
    }
}

/// Clients sans vrai GPU vus par tout le serveur (`scope: server`).
static SERVER_SOFTWARE: OnceLock<Traffic> = OnceLock::new();
pub fn server_software() -> &'static Traffic {
    SERVER_SOFTWARE.get_or_init(Traffic::new)
}

/// The `on_software` state of a vhost: counter of clients without a real GPU
/// and the ratchet in progress.
#[derive(Debug)]
pub struct SoftwareGuard {
    pub cfg: GpuCheck,
    /// `gpu_check.software_levels` and the `load_levels` levels that
    /// set `on_software` / `software_extra`.
    levels: Vec<SoftwareLevel>,
    /// The vhost's requests (levels `count: requests`).
    requests: Arc<Traffic>,
    pub seen: Traffic,
    /// Decision imposed until `until` (Unix seconds).
    escalated: Mutex<Option<(OnSoftware, u8, u64)>>,
}

impl SoftwareGuard {
    pub fn new(cfg: GpuCheck, load_levels: &[LoadLevel], requests: Arc<Traffic>) -> Self {
        let mut levels = cfg.software_levels.clone();
        levels.extend(
            load_levels
                .iter()
                .filter(|l| l.on_software.is_some() || l.software_extra.is_some())
                .map(|l| SoftwareLevel {
                    request: l.request,
                    period: l.period,
                    on_software: l.on_software,
                    software_extra: l.software_extra,
                    scope: l.scope,
                    count: l.count,
                }),
        );
        Self {
            cfg,
            levels,
            requests,
            seen: Traffic::new(),
            escalated: Mutex::new(None),
        }
    }

    /// Counts a client without a real GPU.
    pub fn record(&self, sec: u64) {
        self.seen.record(sec);
        server_software().record(sec);
    }

    /// The mode and steps in force right now.
    pub fn decision(&self, sec: u64) -> (OnSoftware, u8) {
        let (mut mode, mut extra) = (self.cfg.on_software, self.cfg.software_extra);
        let mut reached = false;
        for l in &self.levels {
            let traffic = match (l.count, l.scope) {
                (LevelCount::Software, LoadScope::Vhost) => &self.seen,
                (LevelCount::Software, LoadScope::Server) => server_software(),
                (LevelCount::Requests, LoadScope::Vhost) => &*self.requests,
                (LevelCount::Requests, LoadScope::Server) => server_traffic(),
            };
            if traffic.count(sec, l.period) >= l.request {
                reached = true;
                if let Some(m) = l.on_software.filter(|m| m.severity() > mode.severity()) {
                    mode = m;
                }
                if let Some(x) = l.software_extra {
                    extra = extra.max(x);
                }
            }
        }
        let mut esc = self.escalated.lock().unwrap_or_else(|e| e.into_inner());
        if reached {
            let changed = esc
                .map(|(m, x, until)| until <= sec || m != mode || x != extra)
                .unwrap_or(true);
            if changed {
                tracing::warn!(
                    "antibot: wave of clients without a real GPU — on_software now {} (software_extra {extra}) for at least {}s",
                    mode.name(),
                    self.cfg.software_hold
                );
            }
            *esc = Some((mode, extra, sec + self.cfg.software_hold));
            return (mode, extra);
        }
        match *esc {
            Some((m, x, until)) if until > sec => (m, x),
            Some(_) => {
                *esc = None;
                tracing::info!(
                    "antibot: the wave is over — on_software back to {}",
                    self.cfg.on_software.name()
                );
                (self.cfg.on_software, self.cfg.software_extra)
            }
            None => (mode, extra),
        }
    }
}
fn default_software_extra() -> u8 {
    2
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OnSoftware {
    #[default]
    Allow,
    Harder,
    Detect,
    Refuse,
}

/// The GPU test result does not show a real graphics card.
pub fn no_hardware_gpu(class: &str) -> bool {
    matches!(
        class,
        "software" | "slow" | "timeout" | "invalid" | "unavailable" | "not run"
    )
}
fn default_gpu_bits() -> u8 {
    28
}
fn default_gpu_budget() -> f64 {
    2.0
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuMode {
    #[default]
    Auto,
    Webgpu,
    Webgl2,
}

impl GpuMode {
    pub fn name(self) -> &'static str {
        match self {
            GpuMode::Auto => "auto",
            GpuMode::Webgpu => "webgpu",
            GpuMode::Webgl2 => "webgl2",
        }
    }
}

/// The GPU test hash: 32 rounds of a 32-bit integer mixer.
/// The same code runs in WGSL (WebGPU), in GLSL (WebGL 2) and here, where a
/// single evaluation is enough to verify a solution.
pub fn gpu_hash(seed: u32, n: u32) -> u32 {
    let mut x = seed ^ n;
    for i in 0..32u32 {
        x ^= x >> 16;
        x = x.wrapping_mul(0x7feb_352d);
        x ^= x >> 15;
        x = x.wrapping_mul(0x846c_a68b);
        x ^= x >> 16;
        x = x.wrapping_add(0x9e37_79b9u32.wrapping_add(i));
    }
    x
}

pub fn gpu_meets(h: u32, bits: u8) -> bool {
    bits == 0 || (h >> (32 - u32::from(bits.min(31)))) == 0
}

/// Language of the anti-bot pages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    #[serde(alias = "french", alias = "français")]
    Fr,
    #[serde(alias = "english")]
    En,
}

/// The texts of a language.
pub struct Texts {
    pub html_lang: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub preparing: &'static str,
    pub noscript: &'static str,
    pub need_https: &'static str,
    pub need_webgl: &'static str,
    pub gpu: &'static str,
    pub starting: &'static str,
    pub running: &'static str,
    pub core: &'static str,
    pub cores: &'static str,
    pub done: &'static str,
    pub worker_failed: &'static str,
    pub failed_title: &'static str,
    pub failed_body: &'static str,
    pub retry: &'static str,
    pub banned_title: &'static str,
    pub banned_body: &'static str,
}

impl Language {
    pub fn texts(self) -> &'static Texts {
        match self {
            Language::Fr => &Texts {
                html_lang: "fr",
                title: "Vérification de votre navigateur",
                description: "Nous vérifions que votre connexion provient d'un navigateur légitime avant de vous donner accès à cette ressource.",
                preparing: "Préparation de la vérification…",
                noscript: "JavaScript est nécessaire pour terminer cette vérification.",
                need_https: "Cette vérification nécessite un navigateur récent en HTTPS.",
                need_webgl: "Cette vérification nécessite WebGL, désactivé ou indisponible dans ce navigateur.",
                gpu: "Veuillez patienter…",
                starting: "Démarrage de la vérification dans {s} s…",
                running: "Vérification en cours (difficulté {d}, {a}, {n} {cores})…",
                core: "cœur",
                cores: "cœurs",
                done: "Vérifié — redirection…",
                worker_failed: "La vérification n'a pas pu s'exécuter dans ce navigateur.",
                failed_title: "Vérification échouée",
                failed_body: "La vérification a expiré ou n'a pas pu être validée.",
                retry: "Réessayer",
                banned_title: "Accès bloqué",
                banned_body: "Trop de tentatives automatisées ont été détectées depuis votre adresse. Réessayez plus tard.",
            },
            Language::En => &Texts {
                html_lang: "en",
                title: "Checking your browser",
                description: "We are making sure your connection comes from a genuine browser before giving you access to this resource.",
                preparing: "Preparing the check…",
                noscript: "JavaScript is required to complete this check.",
                need_https: "This check needs a recent browser over HTTPS.",
                need_webgl: "This check needs WebGL, which is disabled or unavailable in this browser.",
                gpu: "Please wait…",
                starting: "Starting the check in {s} s…",
                running: "Checking (difficulty {d}, {a}, {n} {cores})…",
                core: "core",
                cores: "cores",
                done: "Verified — redirecting…",
                worker_failed: "The check could not run in this browser.",
                failed_title: "Verification failed",
                failed_body: "The check expired or could not be verified.",
                retry: "Try again",
                banned_title: "Access blocked",
                banned_body: "Too many automated attempts were detected from your address. Please try again later.",
            },
        }
    }
}

/// A load level: if the vhost received at least `request` requests
/// during the last `period` seconds, the difficulty moves to
/// `difficulty` (at minimum).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoadLevel {
    pub request: u64,
    #[serde(default = "default_period")]
    pub period: u64,
    /// Minimum difficulty at this level; default: unchanged.
    #[serde(default, deserialize_with = "de_opt_u8_loose")]
    pub difficulty: Option<u8>,
    /// Maximum age of a pass at this level, in seconds: under
    /// heavy load, visitors whose pass is older are
    /// re-challenged, and new ones receive a cookie of this duration.
    /// Also accepted: `cookie_time_challenge`.
    #[serde(
        default,
        alias = "cookie_time_challenge",
        deserialize_with = "de_opt_seconds_u64"
    )]
    pub cookie_ttl: Option<u64>,
    /// Traffic counted: the vhost's (`vhost`, default) or **the whole
    /// server's**, all vhosts combined (`server`).
    #[serde(default)]
    pub scope: LoadScope,
    /// Visitor cores used under this load (`full`, `2`, `3`…),
    /// instead of `client_cores`.
    #[serde(
        default,
        alias = "cpu_usage",
        alias = "cores",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_cores: Option<CoreUsage>,
    /// This level triggers the lockdown: `true` (all rules,
    /// 120s), or `{ hold, refuse }`. Only one level can do it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<LockdownSpec>,
    /// At this level, `gpu_check.on_software` becomes at least this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_software: Option<OnSoftware>,
    /// At this level, `gpu_check.software_extra` becomes at least this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_extra: Option<u8>,
    /// What `request` counts: `requests` (default) or `software`.
    #[serde(default)]
    pub count: LevelCount,
}

/// What a level counts: all requests (default), or the clients
/// without a real GPU on the `gpu_check` test (`software`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LevelCount {
    #[default]
    Requests,
    Software,
}

/// `lockdown:` inside a `load_levels` level.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum LockdownSpec {
    On(bool),
    Rules {
        #[serde(default = "default_lockdown_hold", deserialize_with = "de_seconds_u64")]
        hold: u64,
        #[serde(default = "all_lockdown_rules")]
        refuse: Vec<LockdownRule>,
    },
}

impl LoadLevel {
    /// The lockdown this level triggers, with its threshold.
    pub fn lockdown_config(&self) -> Option<LockdownConfig> {
        let (hold, refuse) = match self.lockdown.as_ref()? {
            LockdownSpec::On(false) => return None,
            LockdownSpec::On(true) => (default_lockdown_hold(), all_lockdown_rules()),
            LockdownSpec::Rules { hold, refuse } => (*hold, refuse.clone()),
        };
        Some(LockdownConfig {
            request: self.request,
            period: self.period,
            scope: self.scope,
            hold,
            refuse,
            count: self.count,
        })
    }
}
fn default_period() -> u64 {
    10
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LoadScope {
    #[default]
    Vhost,
    Server,
}

/// All the server's requests, all vhosts combined
/// (`scope: server`).
static SERVER_TRAFFIC: OnceLock<Traffic> = OnceLock::new();
pub fn server_traffic() -> &'static Traffic {
    SERVER_TRAFFIC.get_or_init(Traffic::new)
}

/// `ban:` — an address detected at least `after` times in `period`
/// seconds is blocked (`403`) for `duration` seconds, across the whole
/// vhost.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BanConfig {
    #[serde(default = "default_ban_after", alias = "detections")]
    pub after: u32,
    #[serde(default = "default_ban_period", deserialize_with = "de_seconds_u64")]
    pub period: u64,
    #[serde(default = "default_ban_duration", deserialize_with = "de_seconds_u64")]
    pub duration: u64,
    /// File where detections and bans are kept: saved
    /// every 30s, on shutdown and after `proxyauth antibot unban`, re-read
    /// on startup. Without it, a restart resets everything to zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    /// Text file of the addresses currently banned, in the format of
    /// `ip_blocklists`: one IP per line, preceded by a `#` comment
    /// (ban date, vhost, reasons). Rewritten as soon as it changes;
    /// an expired or lifted ban leaves it. Loaded automatically with
    /// `antibots_auto: true` (config.json), or by any
    /// `ip_blocklists` source, including on other servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<String>,
}
fn default_ban_after() -> u32 {
    100
}
fn default_ban_period() -> u64 {
    600
}
fn default_ban_duration() -> u64 {
    3600
}

/// `antibot:` on a vhost (inherited by its routes) or on a route.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AntiBotConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Hexadecimal zeros required at the head of the hash (1 to 8).
    #[serde(default = "default_difficulty", deserialize_with = "de_u8_loose")]
    pub difficulty: u8,
    /// A randomly drawn difficulty for each visitor.
    #[serde(
        default,
        deserialize_with = "de_u8_list_loose",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub random_difficulty: Vec<u8>,
    #[serde(default)]
    pub algorithm: Algorithm,
    /// A randomly drawn algorithm for each visitor.
    #[serde(
        default,
        alias = "random_algorithme",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub random_algorithm: Vec<Algorithm>,
    /// Minimum wait before the computation (`2`, `"2s"`, `"1500ms"`).
    #[serde(default, deserialize_with = "de_seconds")]
    pub min_start: f64,
    /// Maximum wait; default = `min_start`.
    #[serde(default = "neg", deserialize_with = "de_seconds")]
    pub max_start: f64,
    /// Require a WebGL rendering.
    #[serde(default = "yes")]
    pub webgl: bool,
    /// Reject software renderings (SwiftShader, llvmpipe…).
    #[serde(default)]
    pub reject_software_gl: bool,
    /// Reject `navigator.webdriver` and zero-sized windows.
    #[serde(default = "yes")]
    pub reject_headless: bool,
    /// Lifetime of a verification's AES key, in seconds: the
    /// script must be loaded and the solution sent within this delay, one
    /// time only. Also accepted: `key_lifetime`.
    #[serde(
        default = "default_key_ttl",
        alias = "key_lifetime",
        deserialize_with = "de_seconds_u64"
    )]
    pub key_ttl: u64,
    /// Adjust the difficulty to the visitor's number of workers: one more bit
    /// (work ×2) at each doubling, so that each waits
    /// about the same. `difficulty` is then that of a client with a single
    /// worker. Enabled by default.
    #[serde(default = "yes")]
    pub scale_with_workers: bool,
    /// Visitor cores used for the computation: `full` (all, default),
    /// or a divisor `n` → `cores / n − 1` (at least 1). `2` on an
    /// 8-core machine uses 3, `3` uses 1. The `slow` algorithm
    /// always stays on a single core.
    #[serde(default, alias = "cpu_usage", alias = "cores")]
    pub client_cores: CoreUsage,
    /// Second test, on the graphics card (WebGPU, else WebGL 2):
    /// measured by the server and logged (`gpu_check`). A signal, not
    /// a barrier: no one is refused on this criterion alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_check: Option<GpuCheck>,
    /// Lockdown under extreme traffic (see [`LockdownConfig`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<LockdownConfig>,
    /// Language of the pages (verification, failure, block): `fr` or `en`.
    #[serde(default, alias = "lang")]
    pub language: Language,
    /// Your own page, with `{{ script }}` (and `{{ title }}`).
    #[serde(default, alias = "page", skip_serializing_if = "Option::is_none")]
    pub static_page: Option<String>,
    /// Difficulty according to the vhost's traffic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub load_levels: Vec<LoadLevel>,
    /// Activation threshold: the anti-bot challenges no one as long as the vhost
    /// receives fewer than `request` requests per `period` seconds. Without
    /// `request`, it is always active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<u64>,
    /// Threshold window, in seconds (1 to 60).
    #[serde(default = "default_period")]
    pub period: u64,
    /// Once triggered, the anti-bot stays active for at least `hold` seconds
    /// after the last exceeding (default: 60), so it does not turn off
    /// and back on at the pace of an attack's waves.
    #[serde(default = "default_hold", deserialize_with = "de_seconds_u64")]
    pub hold: u64,
    /// CSV log of the detections: date, vhost, IP, User-Agent, reason
    /// (in English), path. Created if it does not exist, appended otherwise.
    #[serde(default, alias = "log", skip_serializing_if = "Option::is_none")]
    pub detection_log: Option<String>,
    /// Ban an address after too many detections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ban: Option<BanConfig>,
    /// Let through without a challenge any request carrying an
    /// `Authorization` header. **Disabled by default**: any client
    /// can add `Authorization: x` — that was an open door. To
    /// enable only for an API backend whose clients announce
    /// themselves as browsers.
    #[serde(default)]
    pub trust_authorization: bool,
    /// Write to `detection_log` each request that **passes without a challenge**,
    /// with the reason (`passed without challenge: …`) — to understand
    /// why a client did not get the page. One line per client, reason
    /// and path per minute; nothing is counted for the ban.
    #[serde(default)]
    pub log_bypass: bool,
    /// Also write the **successful** verifications to `detection_log`
    /// (reason `passed`), with the same information about the browser.
    #[serde(default)]
    pub log_passes: bool,
    /// Pass validity: seconds, or `"30m"`, `"12h"`, `"7d"`.
    /// Also accepted: `cookie_time_challenge`.
    #[serde(
        default = "default_cookie_ttl",
        alias = "cookie_time_challenge",
        deserialize_with = "de_seconds_u64"
    )]
    pub cookie_ttl: u64,
    /// Challenge only the "Mozilla" User-Agents (the browsers).
    #[serde(default = "yes")]
    pub only_browsers: bool,
    #[serde(
        default,
        alias = "excludes",
        alias = "exclude_regex",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_nofiltered: Vec<String>,
    /// Domains whose machines are never challenged, based on the **confirmed**
    /// reverse DNS of the address (`googlebot.com`, `search.msn.com`).
    /// A leading `*.` is accepted and ignored.
    #[serde(
        default,
        alias = "hostnames_nofiltered",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub hostname_nofiltered: Vec<String>,
    /// Maximum wait for a `hostname_nofiltered` DNS resolution
    /// before serving the verification page anyway: `300ms` by
    /// default. The resolution continues in the background and its result is
    /// cached for the next request.
    #[serde(default = "default_dns_timeout", deserialize_with = "de_seconds")]
    pub dns_timeout: f64,
    /// Beyond this traffic, the hostname verification is cut off:
    /// no more DNS resolution, and every client goes through the other
    /// anti-bot rules. Under an attack coming from thousands of addresses,
    /// this avoids thousands of resolutions. Also accepted:
    /// `hostname_disable_above`.
    #[serde(
        default,
        alias = "hostname_disable_above",
        skip_serializing_if = "Option::is_none"
    )]
    pub hostname_check_limit: Option<HostnameCheckLimit>,
}

fn yes() -> bool {
    true
}
fn neg() -> f64 {
    -1.0
}
fn default_difficulty() -> u8 {
    4
}
fn default_dns_timeout() -> f64 {
    0.3
}
fn default_key_ttl() -> u64 {
    120
}
fn default_hold() -> u64 {
    60
}
fn de_seconds_u64<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    de_seconds(d).map(|s| s.max(0.0).round() as u64)
}
fn default_cookie_ttl() -> u64 {
    7 * 24 * 3600
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Loose {
    N(f64),
    S(String),
}

fn loose_u8(v: Loose) -> Result<u8, String> {
    match v {
        Loose::N(n) if (0.0..=255.0).contains(&n) && n.fract() == 0.0 => Ok(n as u8),
        Loose::S(s) => s
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("{s:?} is not a number")),
        Loose::N(n) => Err(format!("{n} is not a small whole number")),
    }
}
fn de_u8_loose<'de, D: Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
    loose_u8(Loose::deserialize(d)?).map_err(serde::de::Error::custom)
}
fn de_opt_u8_loose<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    loose_u8(Loose::deserialize(d)?)
        .map(Some)
        .map_err(serde::de::Error::custom)
}
fn de_opt_seconds_u64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    de_seconds(d).map(|s| Some(s.max(0.0).round() as u64))
}
fn de_u8_list_loose<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    Vec::<Loose>::deserialize(d)?
        .into_iter()
        .map(loose_u8)
        .collect::<Result<_, _>>()
        .map_err(serde::de::Error::custom)
}
/// Secondes : `2`, `2.5`, `"2s"`, `"1500ms"`, `"10m"`, `"1h"`, `"7d"`.
fn de_seconds<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    match Loose::deserialize(d)? {
        Loose::N(n) => Ok(n),
        Loose::S(s) => {
            let t = s.trim();
            let (num, mult) = if let Some(v) = t.strip_suffix("ms") {
                (v, 0.001)
            } else if let Some(v) = t.strip_suffix('s') {
                (v, 1.0)
            } else if let Some(v) = t.strip_suffix('m') {
                (v, 60.0)
            } else if let Some(v) = t.strip_suffix('h') {
                (v, 3600.0)
            } else if let Some(v) = t.strip_suffix('d') {
                (v, 86400.0)
            } else {
                (t, 1.0)
            };
            num.trim().parse::<f64>().map(|n| n * mult).map_err(|_| {
                serde::de::Error::custom(format!(
                    "{s:?} is not a duration (e.g. 2s, 1500ms, 10m, 1h, 7d)"
                ))
            })
        }
    }
}

// ───────────────────────────────────────────── traffic counter

/// Requests received per second, over the last 60 seconds.
#[derive(Debug)]
pub struct Traffic {
    buckets: Mutex<[(u64, u64); 60]>,
}

impl Default for Traffic {
    fn default() -> Self {
        Self::new()
    }
}

impl Traffic {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new([(0, 0); 60]),
        }
    }
    pub fn record(&self, sec: u64) {
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let slot = &mut b[(sec % 60) as usize];
        if slot.0 != sec {
            *slot = (sec, 0);
        }
        slot.1 += 1;
    }
    /// Requests of the last `period` seconds (current second included).
    pub fn count(&self, sec: u64, period: u64) -> u64 {
        let b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let from = sec.saturating_sub(period.saturating_sub(1));
        b.iter()
            .filter(|(s, _)| *s >= from && *s <= sec)
            .map(|(_, c)| c)
            .sum()
    }
}

// ───────────────────────────────────────────── page

/// The page served, kept in memory and re-read if the file changes.
#[derive(Debug)]
pub struct Page {
    path: Option<std::path::PathBuf>,
    cached: Mutex<(String, Option<SystemTime>, Instant)>,
}

impl Page {
    pub fn load(path: Option<&str>) -> Result<Self, String> {
        let Some(path) = path else {
            return Ok(Self {
                path: None,
                cached: Mutex::new((DEFAULT_PAGE.to_string(), None, Instant::now())),
            });
        };
        let p = std::path::PathBuf::from(path);
        let html = std::fs::read_to_string(&p)
            .map_err(|e| format!("cannot read `static_page` {path}: {e}"))?;
        if !html.contains("{{ script }}") && !html.contains("{{script}}") {
            return Err(format!(
                "`static_page` {path} has no {{{{ script }}}} tag: the check would never run"
            ));
        }
        let mtime = std::fs::metadata(&p).and_then(|m| m.modified()).ok();
        Ok(Self {
            path: Some(p),
            cached: Mutex::new((html, mtime, Instant::now())),
        })
    }
    pub fn html(&self) -> String {
        let mut c = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = &self.path
            && c.2.elapsed() >= Duration::from_secs(5)
        {
            c.2 = Instant::now();
            let mtime = std::fs::metadata(p).and_then(|m| m.modified()).ok();
            if mtime != c.1
                && let Ok(h) = std::fs::read_to_string(p)
                && (h.contains("{{ script }}") || h.contains("{{script}}"))
            {
                c.0 = h;
                c.1 = mtime;
            }
        }
        c.0.clone()
    }
}
