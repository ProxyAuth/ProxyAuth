//! Simple HKDF-SHA256 implementation (RFC 5869)

use crate::crypto::hmac::hmac_sha256;

/// Computes HKDF-SHA256 (Extract + Expand)
pub fn hkdf_sha256(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    // Default salt is a string of HashLen zeros
    let salt = salt.unwrap_or(&[0u8; 32]);

    // Extract
    let prk = hmac_sha256(salt, ikm);

    // Expand
    let mut okm = Vec::with_capacity(len);
    let mut t = Vec::new();
    let mut counter = 1u8;

    while okm.len() < len {
        let mut input = t.clone();
        input.extend_from_slice(info);
        input.push(counter);

        let block = hmac_sha256(&prk, &input);
        t = block.to_vec();
        okm.extend_from_slice(&block);
        counter += 1;
    }

    okm.truncate(len);
    okm
}
