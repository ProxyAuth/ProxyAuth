//! Implémentations de HMAC (Hash-based Message Authentication Code)
//! 
//! Supporte SHA1, SHA256 et SHA512 via l'algorithme HMAC générique
//! (RFC 2104) et les fonctions de hachage de ring.

use ring::hmac;
use ring::hmac::Key;

/// Calcule HMAC-SHA1
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&key, message);
    tag.as_ref().to_vec()
}

/// Calcule HMAC-SHA256
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, message);
    tag.as_ref().to_vec()
}

/// Calcule HMAC-SHA512
pub fn hmac_sha512(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = Key::new(hmac::HMAC_SHA512, key);
    let tag = hmac::sign(&key, message);
    tag.as_ref().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_hmac_sha1_basic() {
        let key = b"key";
        let message = b"The quick brown fox jumps over the lazy dog";
        let result = hmac_sha1(key, message);
        // SHA1 produit 20 bytes
        assert_eq!(result.len(), 20);
    }
    
    #[test]
    fn test_hmac_sha256_basic() {
        let key = b"key";
        let message = b"The quick brown fox jumps over the lazy dog";
        let result = hmac_sha256(key, message);
        // SHA256 produit 32 bytes
        assert_eq!(result.len(), 32);
    }
    
    #[test]
    fn test_hmac_sha512_basic() {
        let key = b"key";
        let message = b"The quick brown fox jumps over the lazy dog";
        let result = hmac_sha512(key, message);
        // SHA512 produit 64 bytes
        assert_eq!(result.len(), 64);
    }
    
    #[test]
    fn test_hmac_different_messages() {
        let key = b"key";
        let result1 = hmac_sha256(key, b"message1");
        let result2 = hmac_sha256(key, b"message2");
        assert_ne!(result1, result2);
    }
    
    #[test]
    fn test_hmac_different_keys() {
        let message = b"message";
        let result1 = hmac_sha256(b"key1", message);
        let result2 = hmac_sha256(b"key2", message);
        assert_ne!(result1, result2);
    }
}
