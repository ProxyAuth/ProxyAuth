//! Implémentation interne de hexadécimal pour remplacer la dépendance externe

const ALPHABET: [u8; 16] = *b"0123456789abcdef";

/// Encode des données en hexadécimal
pub fn encode_hex(data: &[u8]) -> String {
    let mut result = String::with_capacity(data.len() * 2);
    for &byte in data {
        result.push(ALPHABET[(byte >> 4) as usize] as char);
        result.push(ALPHABET[byte as usize & 0xF] as char);
    }
    result
}

/// Décode une chaîne hexadécimale
pub fn decode_hex(s: &str) -> Vec<u8> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return vec![];
    }
    
    let mut result = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < s.len() {
        let high = hex_val(s.as_bytes()[i]);
        if high == 255 {
            return vec![];
        }
        let low = hex_val(s.as_bytes()[i + 1]);
        if low == 255 {
            return vec![];
        }
        result.push((high << 4) | low);
        i += 2;
    }
    result
}

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 255,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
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
