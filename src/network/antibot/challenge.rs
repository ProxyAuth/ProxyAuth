use super::*;
use super::config::{SoftwareGuard, LockdownState, OnSoftware};
use super::rule::{now_ms, query_param};
use super::pages::{MAIN_JS, WORKER_JS};

pub const JS_PREFIX: &str = "/.proxyauth/antibot/js/";

/// Une vérification en cours : sa clé AES, ses paramètres, son client.
pub struct Pending {
    key: [u8; 32],
    params: String,
    ip: String,
    ua: String,
    created: u64,
    key_ttl: u64,
    served: bool,
    /// Épreuve GPU : graine, bits, début de la mesure (ms), résultat.
    gpu: Option<GpuPending>,
}

pub struct GpuPending {
    seed: u32,
    bits: u8,
    hardware_under_ms: u64,
    started: Option<u64>,
    result: Option<(&'static str, String, u64)>,
    /// Bits ajoutés à la preuve de travail (`on_software: harder`).
    penalty_bits: u32,
    /// Le mode retenu à la fin de l'épreuve (paliers compris).
    decision: OnSoftware,
    guard: Arc<SoftwareGuard>,
    lockdown: Option<Arc<LockdownState>>,
}

pub static PENDING: OnceLock<dashmap::DashMap<String, Pending>> = OnceLock::new();
pub fn pending() -> &'static dashmap::DashMap<String, Pending> {
    PENDING.get_or_init(dashmap::DashMap::new)
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], ring::error::Unspecified> {
    use ring::rand::SecureRandom;

    let mut bytes = [0u8; N];
    ring::rand::SystemRandom::new().fill(&mut bytes)?;

    Ok(bytes)
}

/// Enregistre une vérification ; renvoie son jeton et sa clé.
/// 
/// Utilisée principalement dans les tests pour créer des challenges.
#[allow(dead_code)]
pub fn register_pending(params: String, ip: &str, ua: &str, key_ttl: u64) -> (String, [u8; 32]) {
    register_pending_full(params, ip, ua, key_ttl, None, None).expect("random unavailable in tests")
}

/// Version avec GPU pour les tests.
#[allow(dead_code)]
pub fn register_pending_with(
    params: String,
    ip: &str,
    ua: &str,
    key_ttl: u64,
    gpu: Option<&Arc<SoftwareGuard>>,
) -> (String, [u8; 32]) {
    register_pending_full(params, ip, ua, key_ttl, gpu, None).expect("random unavailable in tests")
}

pub fn register_pending_full(
    params: String,
    ip: &str,
    ua: &str,
    key_ttl: u64,
    gpu: Option<&Arc<SoftwareGuard>>,
    lockdown: Option<&Arc<LockdownState>>,
) -> Result<(String, [u8; 32]), ring::error::Unspecified> {
    let map = pending();
    let sec = now_ms() / 1000;
    if map.len() > 100_000 {
        map.retain(|_, p| sec.saturating_sub(p.created) <= p.key_ttl);
        if map.len() > 100_000 {
            // Sous une attaque : on repart de zéro plutôt que de grossir.
            map.clear();
        }
    }
    let token = hex::encode(random_bytes::<16>()?);
    let key: [u8; 32] = random_bytes::<32>()?;
    let gpu = gpu
        .map(|guard| (guard, &guard.cfg))
        .map(|(guard, g)| GpuPending {
            seed: u32::from_le_bytes(random_bytes::<4>().expect("random")),
            bits: g.bits,
            hardware_under_ms: (g.hardware_under * 1000.0) as u64,
            started: None,
            result: None,
            penalty_bits: 0,
            decision: OnSoftware::Allow,
            guard: guard.clone(),
            lockdown: lockdown.cloned(),
        });
    map.insert(
        token.clone(),
        Pending {
            key,
            params,
            ip: ip.to_string(),
            ua: ua.to_string(),
            created: sec,
            key_ttl,
            served: false,
            gpu,
        },
    );
    Ok((token, key))
}

/// Le script d'une vérification, une seule fois, au même client, dans le
/// délai de la clé.
pub fn serve_script(token: &str, ip: &str, ua: &str) -> Option<String> {
    use base64::Engine;
    let sec = now_ms() / 1000;
    let mut p = pending().get_mut(token)?;
    if p.served || p.ip != ip || p.ua != ua || sec.saturating_sub(p.created) > p.key_ttl {
        return None;
    }
    p.served = true;
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(p.key);
    let worker = serde_json::to_string(WORKER_JS)
        .unwrap_or_default()
        .replace("</", "<\\/");
    Some(
        MAIN_JS
            .replace("__PARAMS__", &p.params)
            .replace("__KEY__", &key)
            .replace("__TOKEN__", token)
            .replace("__WORKER__", &worker),
    )
}

/// Préfixe des deux points d'entrée de l'épreuve GPU.
pub const GPU_PREFIX: &str = "/.proxyauth/antibot/gpu/";

/// Début de l'épreuve GPU : la graine n'est révélée qu'à cet instant, et
/// le serveur démarre son chronomètre. Une seule fois par vérification.
pub fn gpu_start(token: &str, ip: &str, ua: &str) -> Option<String> {
    let mut p = pending().get_mut(token)?;
    if p.ip != ip || p.ua != ua || !p.served {
        return None;
    }
    let g = p.gpu.as_mut()?;
    if g.started.is_some() {
        return None;
    }
    g.started = Some(now_ms());
    Some(serde_json::json!({ "seed": g.seed, "bits": g.bits }).to_string())
}

/// Fin de l'épreuve GPU : temps mesuré par le serveur et classement.
pub fn gpu_done(token: &str, ip: &str, ua: &str, q: &str) -> Option<&'static str> {
    let mut p = pending().get_mut(token)?;
    if p.ip != ip || p.ua != ua {
        return None;
    }
    let g = p.gpu.as_mut()?;
    if g.result.is_some() {
        return None;
    }
    let api: String = query_param(q, "api")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect();
    let class = match (
        g.started,
        query_param(q, "n").and_then(|n| n.parse::<i64>().ok()),
    ) {
        (None, _) => "unavailable",
        (Some(_), None) | (Some(_), Some(-1)) => "timeout",
        (Some(_), Some(n))
            if !(0..=i64::from(u32::MAX)).contains(&n)
                || !gpu_meets(gpu_hash(g.seed, n as u32), g.bits) =>
        {
            "invalid"
        }
        (Some(t0), Some(_)) => {
            if now_ms().saturating_sub(t0) <= g.hardware_under_ms {
                "hardware"
            } else {
                "slow"
            }
        }
    };
    let ms = g.started.map(|t0| now_ms().saturating_sub(t0)).unwrap_or(0);
    // Le navigateur dit lui-même faire le rendu en logiciel.
    let reported = format!(
        "{} {}",
        query_param(q, "r").unwrap_or_default(),
        query_param(q, "ga").unwrap_or_default()
    );
    let class = if matches!(class, "hardware" | "slow") && software_renderer(&reported) {
        "software"
    } else {
        class
    };
    g.result = Some((class, api, ms));
    if no_hardware_gpu(class) {
        // Compté, puis décision du moment : sous une vague, les paliers
        // durcissent `on_software` pour tous les clients sans vrai GPU.
        let sec = now_ms() / 1000;
        g.guard.record(sec);
        let (mode, extra) = g.guard.decision(sec);
        // Verrouillage : pas de vrai GPU, pas de passage.
        let mode = if g
            .lockdown
            .as_ref()
            .is_some_and(|l| l.refuses(sec, LockdownRule::NoGpu))
        {
            OnSoftware::Refuse
        } else {
            mode
        };
        g.decision = mode;
        g.penalty_bits = if mode == OnSoftware::Harder {
            4 * u32::from(extra)
        } else {
            0
        };
    }
    Some(class)
}

/// Classement GPU retenu : celui du serveur, ou `software` si le navigateur
/// annonce un rendu logiciel.
pub fn effective_gpu_class(q: &str) -> String {
    let class = query_param(q, "gpu_check").unwrap_or_default();
    let reported = format!(
        "{} {}",
        query_param(q, "r").unwrap_or_default(),
        query_param(q, "ga").unwrap_or_default()
    );
    if matches!(class.as_str(), "hardware" | "slow") && software_renderer(&reported) {
        "software".into()
    } else {
        class
    }
}

/// Les bits supplémentaires que le navigateur doit maintenant chercher.
pub fn gpu_penalty(token: &str) -> u32 {
    pending()
        .get(token)
        .and_then(|p| p.gpu.as_ref().map(|g| g.penalty_bits))
        .unwrap_or(0)
}

/// Déchiffre une solution (AES-256-GCM, le jeton en données associées).
pub fn open_sealed(key: &[u8; 32], token: &str, iv_b64: &str, c_b64: &str) -> Option<String> {
    use base64::Engine;
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let iv: [u8; 12] = b.decode(iv_b64).ok()?.try_into().ok()?;
    let mut data = b.decode(c_b64).ok()?;
    let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
    let plain = k
        .open_in_place(
            Nonce::assume_unique_for_key(iv),
            Aad::from(token.as_bytes()),
            &mut data,
        )
        .ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

/// Retire la vérification (usage unique) et déchiffre sa solution ; renvoie
/// les champs sous forme de chaîne de requête, lue ensuite comme avant.
pub fn take_solution(q: &str, ip: &str, ua: &str) -> Result<String, &'static str> {
    let token = query_param(q, "t").ok_or("unencrypted solution")?;
    let (_, p) = pending()
        .remove(&token)
        .ok_or("unknown or already used challenge key")?;
    if p.ip != ip || p.ua != ua {
        return Err("challenge key issued to another client");
    }
    if !p.served {
        return Err("challenge script was never loaded");
    }
    if (now_ms() / 1000).saturating_sub(p.created) > p.key_ttl {
        return Err("challenge key expired");
    }
    let plain = open_sealed(
        &p.key,
        &token,
        &query_param(q, "iv").unwrap_or_default(),
        &query_param(q, "c").unwrap_or_default(),
    )
    .ok_or("solution could not be decrypted")?;
    let mut map: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&plain).map_err(|_| "solution could not be decrypted")?;
    // Le résultat GPU vient du serveur, jamais du client.
    for k in [
        "gpu_check",
        "gpu_api",
        "gpu_ms",
        "gpu_penalty_bits",
        "gpu_decision",
    ] {
        map.remove(k);
    }
    if let Some(g) = &p.gpu {
        let (class, api, ms) = g.result.clone().unwrap_or(("not run", String::new(), 0));
        map.insert("gpu_check".into(), class.into());
        map.insert("gpu_api".into(), api.into());
        map.insert(
            "gpu_ms".into(),
            if ms > 0 {
                ms.to_string()
            } else {
                String::new()
            }
            .into(),
        );
        map.insert("gpu_penalty_bits".into(), g.penalty_bits.to_string().into());
        map.insert("gpu_decision".into(), g.decision.name().into());
    }
    Ok(map
        .iter()
        .map(|(k, v)| {
            let v = v
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string());
            format!("{}={}", percent_encode(k), percent_encode(&v))
        })
        .collect::<Vec<_>>()
        .join("&"))
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
