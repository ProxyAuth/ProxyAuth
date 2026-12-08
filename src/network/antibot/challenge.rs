use super::config::{LockdownState, OnSoftware, SoftwareGuard};
use super::pages::{MAIN_JS, WORKER_JS};
use super::rule::{now_ms, query_param};
use crate::encoders::hex::encode_hex;
use crate::network::antibot::{
    LockdownRule, gpu_hash, gpu_meets, no_hardware_gpu, software_renderer,
};
use std::sync::{Arc, OnceLock};

pub const JS_PREFIX: &str = "/.proxyauth/antibot/js/";

/// An in-progress check: its AES key, its parameters, its client.
pub struct Pending {
    key: [u8; 32],
    params: String,
    ip: String,
    ua: String,
    created: u64,
    key_ttl: u64,
    served: bool,
    /// GPU test: seed, bits, start of measurement (ms), result.
    gpu: Option<GpuPending>,
}

pub struct GpuPending {
    seed: u32,
    bits: u8,
    hardware_under_ms: u64,
    started: Option<u64>,
    result: Option<(&'static str, String, u64)>,
    /// Bits added to the proof of work (`on_software: harder`).
    penalty_bits: u32,
    /// The mode retained at the end of the test (levels included).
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

// The functions `register_pending` and `register_pending_with` were
// moved to tests/helpers/antibot.rs because they are only used by
// tests.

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
            // Under an attack: start from scratch rather than grow.
            map.clear();
        }
    }
    let token = encode_hex(&random_bytes::<16>()?);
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

/// The script of a check, only once, to the same client, within the
/// key's lifetime.
pub fn serve_script(token: &str, ip: &str, ua: &str) -> Option<String> {
    use crate::encoders::compat::b64_encode;
    let sec = now_ms() / 1000;
    let mut p = pending().get_mut(token)?;
    if p.served || p.ip != ip || p.ua != ua || sec.saturating_sub(p.created) > p.key_ttl {
        return None;
    }
    p.served = true;
    let key = b64_encode(&p.key);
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

/// Prefix of the two GPU test entry points.
pub const GPU_PREFIX: &str = "/.proxyauth/antibot/gpu/";

/// Start of the GPU test: the seed is revealed only at this instant, and
/// the server starts its stopwatch. Only once per check.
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

/// End of the GPU test: time measured by the server and classification.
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
    // The browser itself reports rendering in software.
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
        // Counted, then the current decision: under a wave, the levels
        // tighten `on_software` for all clients without a real GPU.
        let sec = now_ms() / 1000;
        g.guard.record(sec);
        let (mode, extra) = g.guard.decision(sec);
        // Lockdown: no real GPU, no passage.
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

/// Retained GPU classification: the server's, or `software` if the browser
/// announces a software render.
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

/// The extra bits the browser must now search.
pub fn gpu_penalty(token: &str) -> u32 {
    pending()
        .get(token)
        .and_then(|p| p.gpu.as_ref().map(|g| g.penalty_bits))
        .unwrap_or(0)
}

/// Decrypts a solution (AES-256-GCM, the token as associated data).
pub fn open_sealed(key: &[u8; 32], token: &str, iv_b64: &str, c_b64: &str) -> Option<String> {
    use crate::encoders::compat::b64_decode;
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let iv: [u8; 12] = b64_decode(iv_b64).ok()?.try_into().ok()?;
    let mut data = b64_decode(c_b64).ok()?;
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

/// Removes the check (one-time use) and decrypts its solution; returns
/// the fields as a query string, read afterwards as before.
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
    // The GPU result comes from the server, never from the client.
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
