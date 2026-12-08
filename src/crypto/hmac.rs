//! HMAC (Hash-based Message Authentication Code) implementations.
//!
//! Supports SHA1, SHA256, and SHA512 via the generic HMAC algorithm
//! (RFC 2104) and ring's hashing functions.

use ring::hmac;
use ring::hmac::Key;

/// Computes HMAC-SHA1
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&key, message);
    tag.as_ref().to_vec()
}

/// Computes HMAC-SHA256
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, message);
    tag.as_ref().to_vec()
}

/// Computes HMAC-SHA512
pub fn hmac_sha512(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = Key::new(hmac::HMAC_SHA512, key);
    let tag = hmac::sign(&key, message);
    tag.as_ref().to_vec()
}
