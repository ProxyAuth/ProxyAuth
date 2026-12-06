//! GCRA ("Generic Cell Rate Algorithm") limiter — the counter itself.
//!
//! Each key has a "theoretical arrival time" (TAT). A request of
//! weight `w` advances the TAT by `w × T` (T = period / N); it is
//! accepted as long as the TAT does not exceed "now + burst × T". With
//! `timeout`, a key that exceeds is additionally blocked: each request
//! denied during the block does not extend it, and `penalty` lengthens
//! the block of recent recurrences.

use std::time::{Duration, Instant};

use dashmap::DashMap;

use super::Quota;

#[derive(Debug, Clone, Copy)]
struct KeyState {
    /// Theoretical arrival time, in ns since `Limiter::start`.
    tat: u64,
    /// End of the `timeout` block, in ns since `Limiter::start`.
    blocked_until: u64,
    /// Blocks already taken (progressive penalty).
    strikes: u32,
    /// Last block, in ns since `Limiter::start`.
    last_strike: u64,
}

/// Result of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow { remaining: u32 },
    Deny { retry_after: Duration },
}

/// A counter (one configuration), shared by all workers.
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

    #[allow(dead_code)] // tests and diagnostics; the middleware weights its requests
    pub fn check(&self, key: &str) -> Decision {
        self.check_at(key, self.now_ns())
    }

    /// Request of weight `weight` (cost × load; 1.0 = one request).
    pub fn check_weighted(&self, key: &str, weight: f64) -> Decision {
        self.check_weighted_at(key, self.now_ns(), weight)
    }

    /// Core of the algorithm, with an explicit clock (testable).
    #[allow(dead_code)] // tests
    pub fn check_at(&self, key: &str, now: u64) -> Decision {
        self.check_weighted_at(key, now, 1.0)
    }

    /// Block duration of a `strikes`-th recurrence.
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
        // Request weight in "bucket time". Capped at the tolerance: a
        // full bucket always lets a request through, even a very expensive
        // one or under heavy load.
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
                // Progressive penalty: old recurrences are forgotten,
                // recent ones lengthen the block.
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

    /// Forgets keys back to a fresh state (no debt, no block).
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
                // A recent recurrence must be kept for the next one.
                || (st.strikes > 0 && now.saturating_sub(st.last_strike) <= forget)
        });
        self.states.shrink_to_fit();
    }

    #[allow(dead_code)] // tests and diagnostics
    pub fn tracked_keys(&self) -> usize {
        self.states.len()
    }
}
