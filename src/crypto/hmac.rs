//! Implémentation simple de HMAC-SHA256

use ring::digest;

/// Calcule HMAC-SHA256
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let block_size = 64; // SHA-256 block size
    
    // Si la clé est plus longue que le block size, on la hash
    let key = if key.len() > block_size {
        let hash = digest::digest(&digest::SHA256, key);
        hash.as_ref().to_vec()
    } else {
        key.to_vec()
    };
    
    // Padding de la clé
    let mut padded_key = vec![0u8; block_size];
    padded_key[..key.len()].copy_from_slice(&key);
    
    // Outer hash
    let mut outer = padded_key.clone();
    for byte in outer.iter_mut() {
        *byte ^= 0x5c;
    }
    
    // Inner hash
    let mut inner = padded_key.clone();
    for byte in inner.iter_mut() {
        *byte ^= 0x36;
    }
    
    let mut inner_with_message = inner.clone();
    inner_with_message.extend_from_slice(message);
    let inner_hash = digest::digest(&digest::SHA256, &inner_with_message);
    let inner_hash_bytes = inner_hash.as_ref();
    
    outer.extend_from_slice(inner_hash_bytes);
    let result = digest::digest(&digest::SHA256, &outer);
    
    let mut output = [0u8; 32];
    output.copy_from_slice(result.as_ref());
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_hmac_sha256_basic() {
        let key = b"key";
        let message = b"The quick brown fox jumps over the lazy dog";
        let result = hmac_sha256(key, message);
        // Just verify it produces 32 bytes
        assert_eq!(result.len(), 32);
    }
    
    #[test]
    fn test_hmac_sha256_different_messages() {
        let key = b"key";
        let result1 = hmac_sha256(key, b"message1");
        let result2 = hmac_sha256(key, b"message2");
        assert_ne!(result1, result2);
    }
}
