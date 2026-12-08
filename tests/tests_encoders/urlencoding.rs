#[cfg(test)]
mod tests {
    use proxyauth::encoders::urlencoding::{decode_url, encode_url};

    #[test]
    fn test_url_encode() {
        assert_eq!(encode_url("Hello World"), "Hello%20World");
        assert_eq!(encode_url("test@example.com"), "test%40example%2Ecom");
        assert_eq!(encode_url("a/b?c=d&f=g"), "a%2Fb%3Fc%3Dd%26f%3Dg");
        assert_eq!(encode_url("100%"), "100%25");
        assert_eq!(encode_url("abc-123_abc~"), "abc-123_abc~");
    }

    #[test]
    fn test_url_decode() {
        assert_eq!(decode_url("Hello%20World"), "Hello World");
        assert_eq!(decode_url("test%40example%2Ecom"), "test@example.com");
        assert_eq!(decode_url("a%2Fb%3Fc%3Dd%26f%3Dg"), "a/b?c=d&f=g");
        assert_eq!(decode_url("100%25"), "100%");
        assert_eq!(decode_url("abc-123_abc~"), "abc-123_abc~");
    }

    #[test]
    fn test_url_roundtrip() {
        let original = "Hello World! Test 123";
        let encoded = encode_url(original);
        let decoded = decode_url(&encoded);
        assert_eq!(decoded, original);
    }
}
