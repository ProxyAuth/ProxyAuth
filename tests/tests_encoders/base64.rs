#[cfg(test)]
mod tests {
    use proxyauth::encoders::base64::{
        decode_base64, decode_base64_url_safe, encode_base64, encode_base64_url_safe,
    };

    #[test]
    fn test_base64_encode() {
        assert_eq!(encode_base64(b"Hello World!"), "SGVsbG8gV29ybGQh");
        assert_eq!(encode_base64(b"Hello"), "SGVsbG8=");
        assert_eq!(encode_base64(b"Hi"), "SGk=");
        assert_eq!(encode_base64(b"H"), "SA==");
    }

    #[test]
    fn test_base64_decode() {
        assert_eq!(decode_base64("SGVsbG8gV29ybGQh"), b"Hello World!");
        assert_eq!(decode_base64("SGVsbG8="), b"Hello");
        assert_eq!(decode_base64("SGk="), b"Hi");
        assert_eq!(decode_base64("SA=="), b"H");
    }

    #[test]
    fn test_base64_roundtrip() {
        let original = b"Test data 123!@#$%^&*()";
        let encoded = encode_base64(original);
        let decoded = decode_base64(&encoded);
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_base64_url_safe() {
        let data = b"abc?def/ghi";
        let encoded = encode_base64_url_safe(data);
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert!(!encoded.contains('='));

        let decoded = decode_base64_url_safe(&encoded);
        assert_eq!(decoded, data);
    }
}
