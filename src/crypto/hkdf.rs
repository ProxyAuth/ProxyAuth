//! Implémentation simple de HKDF-SHA256 (RFC 5869)

use crate::crypto::hmac::hmac_sha256;

/// Calcule HKDF-SHA256 (Extract + Expand)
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

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_hkdf_sha256_basic() {
        let salt = b"salt";
        let ikm = b"input key material";
        let info = b"info";
        let result = hkdf_sha256(Some(salt), ikm, info, 32);
        assert_eq!(result.len(), 32);
    }
    
    #[test]
    fn test_hkdf_sha256_different_lengths() {
        let salt = b"salt";
        let ikm = b"input key material";
        let info = b"info";
        
        let result1 = hkdf_sha256(Some(salt), ikm, info, 16);
        let result2 = hkdf_sha256(Some(salt), ikm, info, 32);
        
        assert_eq!(result1.len(), 16);
        assert_eq!(result2.len(), 32);
    }
}
