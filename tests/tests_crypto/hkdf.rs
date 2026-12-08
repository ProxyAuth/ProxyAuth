#[cfg(test)]
mod tests {
    use proxyauth::crypto::hkdf::hkdf_sha256;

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
