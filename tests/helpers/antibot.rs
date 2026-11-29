//! Test helpers for anti-bot functionality.

use proxyauth::network::antibot::challenge::register_pending_full;
use proxyauth::network::antibot::config::SoftwareGuard;
use std::sync::Arc;

/// Enregistre une vérification anti-bot ; renvoie son jeton et sa clé.
///
/// Wrapper de `register_pending_full` pour les tests.
pub fn register_pending(
    params: String,
    ip: &str,
    ua: &str,
    key_ttl: u64,
) -> (String, [u8; 32]) {
    register_pending_full(params, ip, ua, key_ttl, None, None)
        .expect("random unavailable in tests")
}

/// Version avec GPU pour les tests.
pub fn register_pending_with(
    params: String,
    ip: &str,
    ua: &str,
    key_ttl: u64,
    gpu: Option<&Arc<SoftwareGuard>>,
) -> (String, [u8; 32]) {
    register_pending_full(params, ip, ua, key_ttl, gpu, None)
        .expect("random unavailable in tests")
}

/// Vérifie si un pass anti-bot est valide.
///
/// Wrapper de `pass_issued` pour les tests.
pub fn pass_is_valid(key: &[u8; 32], value: &str, ua: &str) -> bool {
    proxyauth::network::antibot::rule::pass_issued(key, value, ua).is_some()
}
