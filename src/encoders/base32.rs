//! Implémentation interne de base32 pour remplacer la dépendance externe

const ALPHABET: [u8; 32] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encode des données en base32 (RFC 4648)
pub fn encode_base32(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    
    let mut result = String::new();
    let mut buffer: u64 = 0;
    let mut bits_left = 0;
    
    for &byte in data {
        buffer = (buffer << 8) | byte as u64;
        bits_left += 8;
        
        while bits_left >= 5 {
            bits_left -= 5;
            let index = ((buffer >> bits_left) & 0x1F) as usize;
            result.push(ALPHABET[index] as char);
        }
    }
    
    if bits_left > 0 {
        let index = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        result.push(ALPHABET[index] as char);
    }
    
    // Padding avec '='
    let pad_len = (8 - result.len() % 8) % 8;
    for _ in 0..pad_len {
        result.push('=');
    }
    
    result
}

/// Décode une chaîne base32
pub fn decode_base32(s: &str) -> Vec<u8> {
    let s = s.trim().trim_end_matches('=');
    let mut result = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left = 0;
    
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        
        let index = ALPHABET.iter().position(|&a| a == c || a == c.to_ascii_uppercase());
        if let Some(idx) = index {
            buffer = (buffer << 5) | idx as u32;
            bits_left += 5;
            
            if bits_left >= 8 {
                bits_left -= 8;
                result.push((buffer >> bits_left) as u8);
                buffer &= (1 << bits_left) - 1;
            }
        }
    }
    
    result
}

/// Décode une chaîne base32 (sans padding) et retourne une Option
pub fn decode_base32_opt(s: &str) -> Option<Vec<u8>> {
    let result = decode_base32(s);
    if result.is_empty() && !s.trim().trim_end_matches('=').is_empty() {
        None
    } else {
        Some(result)
    }
}

/// Décode une chaîne base32 (sans padding) et retourne un Result
pub fn decode_base32_result(s: &str) -> Result<Vec<u8>, String> {
    match decode_base32_opt(s) {
        Some(bytes) => Ok(bytes),
        None => Err(String::from("Invalid base32 input")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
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
