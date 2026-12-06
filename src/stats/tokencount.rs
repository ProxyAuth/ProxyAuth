use dashmap::DashMap;
use jiff::{SignedDuration, Timestamp};
use rustc_hash::FxHasher;
use serde::Serialize;
use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

type FxDashMap<K, V> = DashMap<K, V, BuildHasherDefault<FxHasher>>;

#[derive(Debug)]
pub struct CounterToken {
    counts: FxDashMap<Arc<str>, TokenUsage>,
    key_cache: FxDashMap<(String, String), Arc<str>>, // Cache for key reuse
}

#[derive(Debug, Serialize)]
pub struct TokenUsage {
    pub token_id: String,
    pub count: AtomicU64,
    pub delivery_at: Timestamp,
    pub expire_at: Timestamp,
}

#[derive(Debug, Serialize)]
pub struct AllTokenUsage {
    pub user: String,
    pub tokens: Vec<TokenUsage>,
}

impl Default for CounterToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CounterToken {
    pub fn new() -> Self {
        Self {
            counts: FxDashMap::default(),
            key_cache: FxDashMap::default(),
        }
    }

    fn make_key(&self, user: &str, token_id: &str) -> Arc<str> {
        let key_tuple = (user.to_string(), token_id.to_string());
        self.key_cache
            .entry(key_tuple)
            .or_insert_with(|| Arc::from(format!("{}:{}", user, token_id)))
            .clone()
    }

    //     pub fn record_and_get(&self, user: &str, token_id: &str) -> u64 {
    //         let key = self.make_key(user, token_id);
    //         let entry = self.counts.entry(key).or_insert_with(|| AtomicU64::new(0));
    //         entry.fetch_add(1, Ordering::Relaxed) + 1
    //     }
    pub fn record_and_get(&self, user: &str, token_id: &str, expire_at: &str) -> u64 {
        let key = self.make_key(user, token_id);
        let now = Timestamp::now();
        let parsed_expire: i64 = expire_at.parse().expect("Invalid expire_at format");
        let expire_at_ts = now + SignedDuration::new(parsed_expire, 0);
        let usage = self
            .counts
            .entry(key.clone())
            .or_insert_with(|| TokenUsage {
                token_id: token_id.to_string(),
                count: AtomicU64::new(0),
                delivery_at: now,
                expire_at: expire_at_ts,
            });
        usage.count.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn get_count(&self, user: &str, token_id: &str) -> u64 {
        let key = self.make_key(user, token_id);
        self.counts
            .get(&key)
            .map(|entry| entry.count.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn get_all_tokens_json(&self) -> Vec<AllTokenUsage> {
        let mut grouped: HashMap<String, Vec<TokenUsage>, BuildHasherDefault<FxHasher>> =
            HashMap::with_hasher(BuildHasherDefault::<FxHasher>::default());
        grouped.reserve(self.counts.len() / 2);
        for entry in self.counts.iter() {
            let key = entry.key();
            if let Some((user, token_id)) = key.split_once(':') {
                let usage = entry.value(); // `&TokenUsage`
                let count = entry.value().count.load(Ordering::Relaxed);
                grouped
                    .entry(user.to_string())
                    .or_insert_with(|| Vec::with_capacity(4))
                    .push(TokenUsage {
                        token_id: token_id.to_string().clone(),
                        count: count.into(),
                        delivery_at: usage.delivery_at,
                        expire_at: usage.expire_at,
                    });
            }
        }
        grouped
            .into_iter()
            .map(|(user, tokens)| AllTokenUsage { user, tokens })
            .collect()
    }

    /// Number of tokens/sessions that are still valid (not expired).
    pub fn count_active_sessions(&self) -> usize {
        let now = Timestamp::now();
        self.counts
            .iter()
            .filter(|entry| entry.value().expire_at > now)
            .count()
    }

    /// Detail of active (non-expired) sessions, grouped by user.
    /// Same logic as `get_all_tokens_json`, but filtered to valid tokens only.
    pub fn get_active_sessions_json(&self) -> Vec<AllTokenUsage> {
        let now = Timestamp::now();
        let mut grouped: HashMap<String, Vec<TokenUsage>, BuildHasherDefault<FxHasher>> =
            HashMap::with_hasher(BuildHasherDefault::<FxHasher>::default());
        grouped.reserve(self.counts.len() / 2);

        for entry in self.counts.iter() {
            let usage = entry.value();
            if usage.expire_at <= now {
                continue; // expired token, skip it
            }
            let key = entry.key();
            if let Some((user, token_id)) = key.split_once(':') {
                let count = usage.count.load(Ordering::Relaxed);
                grouped
                    .entry(user.to_string())
                    .or_insert_with(|| Vec::with_capacity(4))
                    .push(TokenUsage {
                        token_id: token_id.to_string(),
                        count: count.into(),
                        delivery_at: usage.delivery_at,
                        expire_at: usage.expire_at,
                    });
            }
        }

        grouped
            .into_iter()
            .map(|(user, tokens)| AllTokenUsage { user, tokens })
            .collect()
    }

    /// Purge expired entries so the map doesn't grow indefinitely.
    /// Cleans up both `counts` and `key_cache` to keep memory usage bounded.
    /// Returns the number of expired token entries removed.
    pub fn purge_expired(&self) -> usize {
        let now = Timestamp::now();

        let before = self.counts.len();
        self.counts.retain(|_, usage| usage.expire_at > now);
        let removed = before - self.counts.len();

        self.key_cache
            .retain(|_, cached_key| self.counts.contains_key(cached_key));

        removed
    }

    pub fn reset_all(&self) {
        self.counts.clear();
        self.key_cache.clear();
    }
}
