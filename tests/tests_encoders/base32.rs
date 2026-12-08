#[cfg(test)]
mod tests {
    use proxyauth::encoders::base32::{decode_base32, encode_base32};

    #[test]
    fn test_base32_encode() {
        assert_eq!(encode_base32(b"Hello"), "JBSWY3DP");
        assert_eq!(encode_base32(b"Hi"), "JBUQ====");
        assert_eq!(encode_base32(b"H"), "JA======");
        assert_eq!(encode_base32(b""), "");
    }

    #[test]
    fn test_base32_decode() {
        assert_eq!(decode_base32("JBSWY3DP"), b"Hello");
        assert_eq!(decode_base32("JBUQ===="), b"Hi");
        assert_eq!(decode_base32("JA======"), b"H");
        assert_eq!(decode_base32(""), b"");
    }

    #[test]
    fn test_base32_roundtrip() {
        let original = b"Test data 123!@#$%^&*()";
        let encoded = encode_base32(original);
        let decoded = decode_base32(&encoded);
        assert_eq!(decoded, original);
    }
}
