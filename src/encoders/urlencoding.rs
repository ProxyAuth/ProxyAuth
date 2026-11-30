//! Implémentation interne d'encodage URL pour remplacer la dépendance externe

/// Encode une chaîne pour l'utiliser dans une URL (percent-encoding)
/// Seuls les caractères non-alphanumériques et non-sûrs sont encodés
pub fn encode_url(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    for byte in s.bytes() {
        // Caractères sûrs selon RFC 3986 : ALPHA / DIGIT / "-" / "." / "_" / "~"
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'~' => {
                result.push(byte as char);
            }
            // '.' est sûr mais on l'encode pour la compatibilité
            b'.' => {
                result.push_str("%2E");
            }
            _ => {
                result.push('%');
                let high = (byte >> 4) as u8;
                let low = (byte & 0xF) as u8;
                result.push(hex_char(high));
                result.push(hex_char(low));
            }
        }
    }
    result
}

/// Décode une chaîne URL-encodée
pub fn decode_url(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let high = hex_val(bytes[i + 1]);
            let low = hex_val(bytes[i + 2]);
            if high != 255 && low != 255 {
                result.push(((high << 4) | low) as u8 as char);
                i += 3;
                continue;
            }
        }
        result.push(bytes[i] as char);
        i += 1;
    }
    result
}

fn hex_char(value: u8) -> char {
    if value < 10 {
        (b'0' + value) as char
    } else {
        (b'A' + value - 10) as char
    }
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
