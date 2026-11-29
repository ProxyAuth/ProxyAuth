//! Échantillonnage de l'occupation CPU (`/proc/stat`) pour le mode
//! `adaptive:`. Un seul thread tourne pour tout le serveur ; le plus court
//! des intervalles demandés par les blocs l'emporte.

use std::{
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

static CPU_PERCENT: AtomicU32 = AtomicU32::new(0);
static CPU_SAMPLER: std::sync::Once = std::sync::Once::new();

/// Occupation du processeur de la machine (toutes les cœurs), en %,
/// mesurée périodiquement depuis `/proc/stat`.
pub fn cpu_percent() -> u32 {
    CPU_PERCENT.load(Ordering::Relaxed)
}

/// Intervalle de mesure en ms : le plus court demandé par les blocs.
static CPU_INTERVAL_MS: AtomicU64 = AtomicU64::new(u64::MAX);

pub(crate) fn start_cpu_sampler(interval_secs: f64) {
    let ms = (interval_secs * 1000.0).round().max(500.0) as u64;
    CPU_INTERVAL_MS.fetch_min(ms, Ordering::Relaxed);
    CPU_SAMPLER.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("ratelimit-cpu".into())
            .spawn(|| {
                let read = || -> Option<(u64, u64)> {
                    let stat = std::fs::read_to_string("/proc/stat").ok()?;
                    let line = stat.lines().next()?;
                    let v: Vec<u64> = line
                        .split_whitespace()
                        .skip(1)
                        .filter_map(|x| x.parse().ok())
                        .collect();
                    if v.len() < 4 {
                        return None;
                    }
                    let idle = v[3] + v.get(4).copied().unwrap_or(0); // idle + iowait
                    Some((v.iter().sum(), idle))
                };
                let mut prev = read();
                loop {
                    let ms = CPU_INTERVAL_MS.load(Ordering::Relaxed).clamp(500, 60_000);
                    std::thread::sleep(Duration::from_millis(ms));
                    let cur = read();
                    if let (Some((t0, i0)), Some((t1, i1))) = (prev, cur) {
                        let total = t1.saturating_sub(t0);
                        let idle = i1.saturating_sub(i0);
                        if total > 0 {
                            let busy = ((total - idle.min(total)) * 100 / total) as u32;
                            CPU_PERCENT.store(busy, Ordering::Relaxed);
                        }
                    }
                    prev = cur;
                }
            });
    });
}
