#[cfg(test)]
mod tests {
    use proxyauth::encoders::hex::{decode_hex, encode_hex};

    #[test]
    fn test_hex_encode() {
        assert_eq!(encode_hex(&[0x00]), "00");
        assert_eq!(encode_hex(&[0xff]), "ff");
        assert_eq!(encode_hex(&[0x12, 0x34]), "1234");
        assert_eq!(encode_hex(&[0xab, 0xcd, 0xef]), "abcdef");
        assert_eq!(encode_hex(b"Hello"), "48656c6c6f");
    }

    #[test]
    fn test_hex_decode() {
        assert_eq!(decode_hex("00"), vec![0x00]);
        assert_eq!(decode_hex("ff"), vec![0xff]);
        assert_eq!(decode_hex("1234"), vec![0x12, 0x34]);
        assert_eq!(decode_hex("abcdef"), vec![0xab, 0xcd, 0xef]);
        assert_eq!(decode_hex("48656c6c6f"), b"Hello");
    }

    #[test]
    fn test_hex_roundtrip() {
        let original = vec![0x00, 0x01, 0x02, 0xff, 0xfe, 0xfd];
        let encoded = encode_hex(&original);
        let decoded = decode_hex(&encoded);
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_hex_uppercase() {
        assert_eq!(encode_hex(&[0xAB]), "ab");
        assert_eq!(decode_hex("AB"), vec![0xAB]);
        assert_eq!(decode_hex("ab"), vec![0xAB]);
    }
}
