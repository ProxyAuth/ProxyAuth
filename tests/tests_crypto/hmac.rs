#[cfg(test)]
mod tests {
    use proxyauth::crypto::hmac::{hmac_sha1, hmac_sha256, hmac_sha512};

    #[test]
    fn test_hmac_sha1_basic() {
        let key = b"key";
        let message = b"The quick brown fox jumps over the lazy dog";
        let result = hmac_sha1(key, message);
        // SHA1 produces 20 bytes
        assert_eq!(result.len(), 20);
    }

    #[test]
    fn test_hmac_sha256_basic() {
        let key = b"key";
        let message = b"The quick brown fox jumps over the lazy dog";
        let result = hmac_sha256(key, message);
        // SHA256 produces 32 bytes
        assert_eq!(result.len(), 32);
    }

    #[test]
    fn test_hmac_sha512_basic() {
        let key = b"key";
        let message = b"The quick brown fox jumps over the lazy dog";
        let result = hmac_sha512(key, message);
        // SHA512 produces 64 bytes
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
