use super::*;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub enum CoreUsage {
    #[default]
    Full,
    /// Diviseur ≥ 2 : `cœurs / n − 1`, au moins 1.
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
    /// Ce que le navigateur reçoit : 0 = tous les cœurs, sinon le diviseur.
    pub fn divisor(self) -> u8 {
        match self {
            CoreUsage::Full => 0,
            CoreUsage::Divide(n) => n,
        }
    }

    /// Le calcul que fait la page, pour un nombre de cœurs donné (le
    /// JavaScript fait le même ; sert aux tests et à la documentation).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn threads(self, cores: u32) -> u32 {
        match self {
            CoreUsage::Full => cores.max(1),
            CoreUsage::Divide(n) => (cores / u32::from(n)).saturating_sub(1).max(1),
        }
    }
}

/// `hostname_check_limit` : `request` requêtes en `period` secondes, sur le
/// vhost (défaut) ou tout le serveur (`scope: server`).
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
    /// Bits nuls exigés : 2^bits essais en moyenne (28 ≈ 268 millions).
    #[serde(default = "default_gpu_bits")]
    pub bits: u8,
    /// Temps accordé au navigateur ; au-delà, il abandonne (`timeout`).
    #[serde(default = "default_gpu_budget", deserialize_with = "de_seconds")]
    pub budget: f64,
    /// En dessous de ce temps, mesuré par le serveur, la carte compte
    /// comme un vrai GPU (`hardware`) ; au-dessus, `slow`.
    #[serde(default = "default_gpu_budget", deserialize_with = "de_seconds")]
    pub hardware_under: f64,
    /// Que faire d'un client **sans vrai GPU** (`software`, `slow`,
    /// `timeout`, `invalid`, `unavailable`) : `allow` (le laisser, simple
    /// signal), `harder` (preuve de travail alourdie de `software_extra`
    /// crans), `detect` (le laisser, mais compter une détection), `refuse`.
    #[serde(default)]
    pub on_software: OnSoftware,
    /// Crans de difficulté ajoutés avec `harder` (1 à 4 ; chaque cran ×16).
    #[serde(default = "default_software_extra")]
    pub software_extra: u8,
    /// Montée en puissance sous une vague de clients sans vrai GPU : au-delà
    /// de `request` en `period` secondes, `on_software` et/ou
    /// `software_extra` passent à la valeur du palier (le plus sévère des
    /// paliers atteints l'emporte), au moins `software_hold` secondes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub software_levels: Vec<SoftwareLevel>,
    /// Durée minimale d'une montée en puissance après le dernier
    /// dépassement (défaut 60 s).
    #[serde(default = "default_software_hold", deserialize_with = "de_seconds_u64")]
    pub software_hold: u64,
}
fn default_software_hold() -> u64 {
    60
}

/// `lockdown:` — sous un trafic extrême, tout client qui se présente comme
/// un navigateur doit le prouver entièrement, sans les exceptions
/// habituelles. Chaque mesure de `refuse` peut être choisie ; par défaut,
/// toutes.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LockdownConfig {
    /// Requêtes en `period` secondes au-delà desquelles le verrouillage
    /// s'active.
    pub request: u64,
    #[serde(default = "default_period")]
    pub period: u64,
    /// Trafic compté : ce vhost (défaut) ou tout le serveur.
    #[serde(default)]
    pub scope: LoadScope,
    /// Durée minimale du verrouillage après le dernier dépassement.
    #[serde(default = "default_lockdown_hold", deserialize_with = "de_seconds_u64")]
    pub hold: u64,
    /// Ce qui est refusé pendant le verrouillage (défaut : tout).
    #[serde(default = "all_lockdown_rules")]
    pub refuse: Vec<LockdownRule>,
    /// Ce que `request` compte (comme dans `load_levels`).
    #[serde(default)]
    pub count: LevelCount,
}
fn default_lockdown_hold() -> u64 {
    120
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LockdownRule {
    /// Pas de vraie carte graphique à l'épreuve GPU (avec `gpu_check`).
    NoGpu,
    /// Rendu WebGL logiciel annoncé (SwiftShader, llvmpipe, WARP).
    SoftwareRenderer,
    /// Pas de rendu WebGL valide.
    NoWebgl,
    /// `navigator.webdriver`, fenêtre 0×0.
    Headless,
    /// Les clients qui ne s'annoncent pas comme navigateurs : refusés au
    /// lieu de passer (`only_browsers`).
    NonBrowsers,
    /// Les robots vérifiés par nom d'hôte ne sont plus exemptés.
    Crawlers,
    /// Les laissez-passer délivrés avant le verrouillage sont redemandés.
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

/// L'état du verrouillage d'un vhost.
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
    /// Réévalue d'après le trafic compté, et journalise les changements.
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

/// Un palier de `software_levels`.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareLevel {
    /// Clients sans vrai GPU vus pendant `period` secondes.
    pub request: u64,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_software: Option<OnSoftware>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_extra: Option<u8>,
    /// Compter sur ce vhost (défaut) ou sur tout le serveur.
    #[serde(default)]
    pub scope: LoadScope,
    /// `software` ici (les clients sans vrai GPU) ; `requests` pour les
    /// paliers venus de `load_levels`.
    #[serde(default = "count_software")]
    pub count: LevelCount,
}
fn count_software() -> LevelCount {
    LevelCount::Software
}

impl OnSoftware {
    /// Du plus doux au plus sévère.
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

/// L'état de `on_software` d'un vhost : compteur des clients sans vrai GPU
/// et montée en puissance en cours.
#[derive(Debug)]
pub struct SoftwareGuard {
    pub cfg: GpuCheck,
    /// `gpu_check.software_levels` et les paliers de `load_levels` qui
    /// fixent `on_software` / `software_extra`.
    levels: Vec<SoftwareLevel>,
    /// Les requêtes du vhost (paliers `count: requests`).
    requests: Arc<Traffic>,
    pub seen: Traffic,
    /// Décision imposée jusqu'à `until` (secondes Unix).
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

    /// Compte un client sans vrai GPU.
    pub fn record(&self, sec: u64) {
        self.seen.record(sec);
        server_software().record(sec);
    }

    /// Le mode et les crans en vigueur maintenant.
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

/// Le résultat de l'épreuve GPU ne montre pas une vraie carte graphique.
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

/// Le hachage de l'épreuve GPU : 32 tours d'un mélangeur d'entiers 32 bits.
/// Le même code tourne en WGSL (WebGPU), en GLSL (WebGL 2) et ici, où une
/// seule évaluation suffit à vérifier une solution.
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

/// Langue des pages de l'anti-bot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    #[serde(alias = "french", alias = "français")]
    Fr,
    #[serde(alias = "english")]
    En,
}

/// Les textes d'une langue.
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

/// Un palier de charge : si le vhost a reçu au moins `request` requêtes
/// pendant les `period` dernières secondes, la difficulté passe à
/// `difficulty` (au minimum).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoadLevel {
    pub request: u64,
    #[serde(default = "default_period")]
    pub period: u64,
    /// Difficulté minimale à ce palier ; défaut : inchangée.
    #[serde(default, deserialize_with = "de_opt_u8_loose")]
    pub difficulty: Option<u8>,
    /// Âge maximal d'un laissez-passer à ce palier, en secondes : sous
    /// forte charge, les visiteurs dont le passage est plus ancien sont
    /// redéfiés, et les nouveaux reçoivent un cookie de cette durée.
    /// Aussi accepté : `cookie_time_challenge`.
    #[serde(
        default,
        alias = "cookie_time_challenge",
        deserialize_with = "de_opt_seconds_u64"
    )]
    pub cookie_ttl: Option<u64>,
    /// Trafic compté : celui du vhost (`vhost`, défaut) ou de **tout le
    /// serveur**, tous vhosts confondus (`server`).
    #[serde(default)]
    pub scope: LoadScope,
    /// Cœurs du visiteur utilisés sous cette charge (`full`, `2`, `3`…),
    /// à la place de `client_cores`.
    #[serde(
        default,
        alias = "cpu_usage",
        alias = "cores",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_cores: Option<CoreUsage>,
    /// Ce palier déclenche le verrouillage : `true` (toutes les règles,
    /// 120 s), ou `{ hold, refuse }`. Un seul palier peut le faire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<LockdownSpec>,
    /// À ce palier, `gpu_check.on_software` devient au moins celui-ci.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_software: Option<OnSoftware>,
    /// À ce palier, `gpu_check.software_extra` devient au moins celui-ci.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_extra: Option<u8>,
    /// Ce que `request` compte : `requests` (défaut) ou `software`.
    #[serde(default)]
    pub count: LevelCount,
}

/// Ce qu'un palier compte : toutes les requêtes (défaut), ou les clients
/// sans vrai GPU à l'épreuve `gpu_check` (`software`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LevelCount {
    #[default]
    Requests,
    Software,
}

/// `lockdown:` dans un palier de `load_levels`.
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
    /// Le verrouillage que ce palier déclenche, avec son seuil.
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

/// Toutes les requêtes du serveur, tous vhosts confondus
/// (`scope: server`).
static SERVER_TRAFFIC: OnceLock<Traffic> = OnceLock::new();
pub fn server_traffic() -> &'static Traffic {
    SERVER_TRAFFIC.get_or_init(Traffic::new)
}

/// `ban:` — une adresse détectée au moins `after` fois en `period`
/// secondes est bloquée (`403`) pendant `duration` secondes, sur tout le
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
    /// Fichier où les détections et bannissements sont gardés : sauvegardé
    /// toutes les 30 s, à l'arrêt et après `proxyauth antibot unban`, relu
    /// au démarrage. Sans lui, un redémarrage remet tout à zéro.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    /// Fichier texte des adresses bannies en ce moment, au format de
    /// `ip_blocklists` : une IP par ligne, précédée d'un commentaire `#`
    /// (date du bannissement, vhost, raisons). Réécrit dès qu'il change ;
    /// un bannissement expiré ou levé en sort. Chargé automatiquement avec
    /// `antibots_auto: true` (config.json), ou par n'importe quelle source
    /// `ip_blocklists`, y compris sur d'autres serveurs.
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

/// `antibot:` sur un vhost (hérité par ses routes) ou sur une route.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AntiBotConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Zéros hexadécimaux exigés en tête du hash (1 à 8).
    #[serde(default = "default_difficulty", deserialize_with = "de_u8_loose")]
    pub difficulty: u8,
    /// Une difficulté tirée au hasard pour chaque visiteur.
    #[serde(
        default,
        deserialize_with = "de_u8_list_loose",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub random_difficulty: Vec<u8>,
    #[serde(default)]
    pub algorithm: Algorithm,
    /// Un algorithme tiré au hasard pour chaque visiteur.
    #[serde(
        default,
        alias = "random_algorithme",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub random_algorithm: Vec<Algorithm>,
    /// Attente minimale avant le calcul (`2`, `"2s"`, `"1500ms"`).
    #[serde(default, deserialize_with = "de_seconds")]
    pub min_start: f64,
    /// Attente maximale ; défaut = `min_start`.
    #[serde(default = "neg", deserialize_with = "de_seconds")]
    pub max_start: f64,
    /// Exiger un rendu WebGL.
    #[serde(default = "yes")]
    pub webgl: bool,
    /// Refuser les rendus logiciels (SwiftShader, llvmpipe…).
    #[serde(default)]
    pub reject_software_gl: bool,
    /// Refuser `navigator.webdriver` et les fenêtres de taille nulle.
    #[serde(default = "yes")]
    pub reject_headless: bool,
    /// Durée de vie de la clé AES d'une vérification, en secondes : le
    /// script doit être chargé et la solution envoyée dans ce délai, une
    /// seule fois. Aussi accepté : `key_lifetime`.
    #[serde(
        default = "default_key_ttl",
        alias = "key_lifetime",
        deserialize_with = "de_seconds_u64"
    )]
    pub key_ttl: u64,
    /// Ajuster la difficulté au nombre de workers du visiteur : un bit de
    /// plus (travail ×2) à chaque doublement, pour que chacun attende à
    /// peu près autant. `difficulty` est alors celle d'un client à un seul
    /// worker. Activé par défaut.
    #[serde(default = "yes")]
    pub scale_with_workers: bool,
    /// Cœurs du visiteur utilisés pour le calcul : `full` (tous, défaut),
    /// ou un diviseur `n` → `cœurs / n − 1` (au moins 1). `2` sur une
    /// machine à 8 cœurs en utilise 3, `3` en utilise 1. L'algorithme
    /// `slow` reste toujours sur un seul cœur.
    #[serde(default, alias = "cpu_usage", alias = "cores")]
    pub client_cores: CoreUsage,
    /// Deuxième épreuve, sur la carte graphique (WebGPU, sinon WebGL 2) :
    /// mesurée par le serveur et journalisée (`gpu_check`). Un signal, pas
    /// une barrière : personne n'est refusé sur ce seul critère.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_check: Option<GpuCheck>,
    /// Verrouillage sous trafic extrême (voir [`LockdownConfig`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<LockdownConfig>,
    /// Langue des pages (vérification, échec, blocage) : `fr` ou `en`.
    #[serde(default, alias = "lang")]
    pub language: Language,
    /// Page à soi, avec `{{ script }}` (et `{{ title }}`).
    #[serde(default, alias = "page", skip_serializing_if = "Option::is_none")]
    pub static_page: Option<String>,
    /// Difficulté selon le trafic du vhost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub load_levels: Vec<LoadLevel>,
    /// Seuil d'activation : l'anti-bot ne défie personne tant que le vhost
    /// reçoit moins de `request` requêtes par `period` secondes. Sans
    /// `request`, il est toujours actif.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<u64>,
    /// Fenêtre du seuil, en secondes (1 à 60).
    #[serde(default = "default_period")]
    pub period: u64,
    /// Une fois déclenché, l'anti-bot reste actif au moins `hold` secondes
    /// après le dernier dépassement (défaut : 60), pour ne pas s'éteindre
    /// et se rallumer au rythme des vagues d'une attaque.
    #[serde(default = "default_hold", deserialize_with = "de_seconds_u64")]
    pub hold: u64,
    /// Journal CSV des détections : date, vhost, IP, User-Agent, raison
    /// (en anglais), chemin. Créé s'il n'existe pas, en ajout sinon.
    #[serde(default, alias = "log", skip_serializing_if = "Option::is_none")]
    pub detection_log: Option<String>,
    /// Bannir une adresse après trop de détections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ban: Option<BanConfig>,
    /// Laisser passer sans défi toute requête qui porte un en-tête
    /// `Authorization`. **Désactivé par défaut** : n'importe quel client
    /// peut ajouter `Authorization: x` — c'était une porte ouverte. À
    /// n'activer que pour un backend d'API dont les clients s'annoncent
    /// comme navigateurs.
    #[serde(default)]
    pub trust_authorization: bool,
    /// Écrire dans `detection_log` chaque requête qui **passe sans défi**,
    /// avec la raison (`passed without challenge: …`) — pour comprendre
    /// pourquoi un client n'a pas eu la page. Une ligne par client, raison
    /// et chemin et par minute ; rien n'est compté pour le bannissement.
    #[serde(default)]
    pub log_bypass: bool,
    /// Écrire aussi les vérifications **réussies** dans `detection_log`
    /// (raison `passed`), avec les mêmes informations sur le navigateur.
    #[serde(default)]
    pub log_passes: bool,
    /// Validité du laissez-passer : secondes, ou `"30m"`, `"12h"`, `"7d"`.
    /// Aussi accepté : `cookie_time_challenge`.
    #[serde(
        default = "default_cookie_ttl",
        alias = "cookie_time_challenge",
        deserialize_with = "de_seconds_u64"
    )]
    pub cookie_ttl: u64,
    /// Ne défier que les User-Agent « Mozilla » (les navigateurs).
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
    /// Domaines dont les machines ne sont jamais défiées, d'après le DNS
    /// inverse **confirmé** de l'adresse (`googlebot.com`, `search.msn.com`).
    /// Un `*.` en tête est accepté et ignoré.
    #[serde(
        default,
        alias = "hostnames_nofiltered",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub hostname_nofiltered: Vec<String>,
    /// Attente maximale d'une résolution DNS de `hostname_nofiltered`
    /// avant de servir quand même la page de vérification : `300ms` par
    /// défaut. La résolution continue en arrière-plan et son résultat est
    /// mis en cache pour la requête suivante.
    #[serde(default = "default_dns_timeout", deserialize_with = "de_seconds")]
    pub dns_timeout: f64,
    /// Au-delà de ce trafic, la vérification par nom d'hôte est coupée :
    /// plus aucune résolution DNS, et tout client passe par les autres
    /// règles de l'anti-bot. Sous une attaque venant de milliers d'adresses,
    /// cela évite des milliers de résolutions. Aussi accepté :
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
        Loose::N(n) if n >= 0.0 && n <= 255.0 && n.fract() == 0.0 => Ok(n as u8),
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

/// Requêtes reçues par seconde, sur les 60 dernières secondes.
#[derive(Debug)]
pub struct Traffic {
    buckets: Mutex<[(u64, u64); 60]>,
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
    /// Requêtes des `period` dernières secondes (seconde en cours comprise).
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

/// La page servie, gardée en mémoire et relue si le fichier change.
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
        if let Some(p) = &self.path {
            if c.2.elapsed() >= Duration::from_secs(5) {
                c.2 = Instant::now();
                let mtime = std::fs::metadata(p).and_then(|m| m.modified()).ok();
                if mtime != c.1 {
                    if let Ok(h) = std::fs::read_to_string(p) {
                        if h.contains("{{ script }}") || h.contains("{{script}}") {
                            c.0 = h;
                            c.1 = mtime;
                        }
                    }
                }
            }
        }
        c.0.clone()
    }
}
