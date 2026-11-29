//! Limiteur GCRA (« Generic Cell Rate Algorithm ») — le compteur lui-même.
//!
//! Chaque clé a une « heure d'arrivée théorique » (TAT). Une requête de
//! poids `w` avance la TAT de `w × T` (T = période / N) ; elle est acceptée
//! tant que la TAT ne dépasse pas « maintenant + burst × T ». Avec
//! `timeout`, une clé qui dépasse est en plus bloquée : chaque requête
//! refusée pendant le blocage ne le prolonge pas, et `penalty` allonge le
//! blocage des récidives récentes.

use std::time::{Duration, Instant};

use dashmap::DashMap;

use super::Quota;

#[derive(Debug, Clone, Copy)]
struct KeyState {
    /// Heure d'arrivée théorique, en ns depuis `Limiter::start`.
    tat: u64,
    /// Fin du blocage `timeout`, en ns depuis `Limiter::start`.
    blocked_until: u64,
    /// Blocages déjà subis (pénalité progressive).
    strikes: u32,
    /// Dernier blocage, en ns depuis `Limiter::start`.
    last_strike: u64,
}

/// Résultat d'une vérification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow { remaining: u32 },
    Deny { retry_after: Duration },
}

/// Un compteur (une configuration), partagé par tous les workers.
#[derive(Debug)]
pub struct Limiter {
    quota: Quota,
    emission_ns: u64,
    tolerance_ns: u64,
    block_ns: u64,
    start: Instant,
    states: DashMap<String, KeyState>,
}

impl Limiter {
    pub fn new(quota: Quota) -> Self {
        let emission_ns = (quota.period.as_nanos() / u128::from(quota.count)).max(1) as u64;
        Limiter {
            quota,
            emission_ns,
            tolerance_ns: emission_ns.saturating_mul(u64::from(quota.burst)),
            block_ns: quota.block.as_nanos().min(u128::from(u64::MAX)) as u64,
            start: Instant::now(),
            states: DashMap::new(),
        }
    }

    pub fn quota(&self) -> Quota {
        self.quota
    }

    fn now_ns(&self) -> u64 {
        self.start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
    }

    #[allow(dead_code)] // tests et diagnostic ; le middleware pèse ses requêtes
    pub fn check(&self, key: &str) -> Decision {
        self.check_at(key, self.now_ns())
    }

    /// Requête de poids `weight` (coût × charge ; 1.0 = une requête).
    pub fn check_weighted(&self, key: &str, weight: f64) -> Decision {
        self.check_weighted_at(key, self.now_ns(), weight)
    }

    /// Cœur de l'algorithme, à horloge explicite (testable).
    #[allow(dead_code)] // tests
    pub fn check_at(&self, key: &str, now: u64) -> Decision {
        self.check_weighted_at(key, now, 1.0)
    }

    /// Durée du blocage d'une `strikes`-ième récidive.
    fn block_for(&self, strikes: u32) -> u64 {
        if self.quota.penalty_factor <= 1 {
            return self.block_ns;
        }
        let max = self.quota.penalty_max.as_nanos().min(u128::from(u64::MAX)) as u64;
        let mut b = self.block_ns;
        for _ in 0..strikes {
            b = b.saturating_mul(u64::from(self.quota.penalty_factor));
            if b >= max {
                return max;
            }
        }
        b.min(max)
    }

    pub fn check_weighted_at(&self, key: &str, now: u64, weight: f64) -> Decision {
        // Poids d'une requête en « temps de bucket ». Plafonné à la
        // tolérance : un bucket plein laisse toujours passer une requête,
        // même très chère ou sous forte charge.
        let increment = ((self.emission_ns as f64) * weight.max(0.0))
            .round()
            .clamp(1.0, self.tolerance_ns.max(self.emission_ns) as f64)
            as u64;
        let mut st = self.states.entry(key.to_owned()).or_insert(KeyState {
            tat: now,
            blocked_until: 0,
            strikes: 0,
            last_strike: 0,
        });

        if st.blocked_until > now {
            return Decision::Deny {
                retry_after: Duration::from_nanos(st.blocked_until - now),
            };
        }

        let new_tat = st.tat.max(now).saturating_add(increment);
        let allowed_from = new_tat.saturating_sub(self.tolerance_ns);
        if allowed_from > now {
            let mut wait = allowed_from - now;
            if self.block_ns > 0 {
                // Pénalité progressive : les récidives anciennes sont
                // oubliées, les récentes allongent le blocage.
                let forget = self
                    .quota
                    .penalty_forget
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64;
                if st.strikes > 0 && now.saturating_sub(st.last_strike) > forget {
                    st.strikes = 0;
                }
                let block = self.block_for(st.strikes);
                st.strikes = st.strikes.saturating_add(1);
                st.last_strike = now;
                st.blocked_until = now.saturating_add(block);
                wait = wait.max(block);
            }
            return Decision::Deny {
                retry_after: Duration::from_nanos(wait),
            };
        }

        st.tat = new_tat;
        let used = new_tat - now;
        let remaining = (self.tolerance_ns.saturating_sub(used) / self.emission_ns) as u32;
        Decision::Allow { remaining }
    }

    /// Oublie les clés revenues à l'état neuf (ni dette, ni blocage).
    pub fn purge(&self) {
        let now = self.now_ns();
        let forget = self
            .quota
            .penalty_forget
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64;
        self.states.retain(|_, st| {
            st.tat > now
                || st.blocked_until > now
                // Une récidive récente doit être retenue pour la suivante.
                || (st.strikes > 0 && now.saturating_sub(st.last_strike) <= forget)
        });
        self.states.shrink_to_fit();
    }

    #[allow(dead_code)] // tests et diagnostic
    pub fn tracked_keys(&self) -> usize {
        self.states.len()
    }
}
