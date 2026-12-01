//! Implémentation interne de base64 pour remplacer la dépendance externe

const ALPHABET: [u8; 64] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE_ALPHABET: [u8; 64] =
    *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode des données en base64 standard
pub fn encode_base64(data: &[u8]) -> String {
    let mut result = String::with_capacity((data.len() + 2) / 3 * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let has_b1 = i + 1 < data.len();
        let has_b2 = i + 2 < data.len();
        let b1 = if has_b1 { data[i + 1] } else { 0 };
        let b2 = if has_b2 { data[i + 2] } else { 0 };

        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);

        result.push(ALPHABET[(n >> 18) as usize & 63] as char);
        result.push(ALPHABET[(n >> 12) as usize & 63] as char);

        if has_b1 {
            result.push(ALPHABET[(n >> 6) as usize & 63] as char);
        } else {
            result.push('=');
        }

        if has_b2 {
            result.push(ALPHABET[n as usize & 63] as char);
        } else {
            result.push('=');
        }

        i += 3;
    }
    result
}

/// Décode une chaîne base64 standard
pub fn decode_base64(s: &str) -> Vec<u8> {
    let s = s.trim();
    let bytes = s.as_bytes();
    let mut result = Vec::with_capacity(s.len() * 3 / 4);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let c0 = decode_char(bytes[i], &ALPHABET);
        if c0 == 255 {
            return vec![];
        }

        let c1 = decode_char(bytes[i + 1], &ALPHABET);
        if c1 == 255 {
            return vec![];
        }

        let mut n = ((c0 as u32) << 18) | ((c1 as u32) << 12);
        result.push((n >> 16) as u8);

        if i + 2 < bytes.len() && bytes[i + 2] != b'=' {
            let c2 = decode_char(bytes[i + 2], &ALPHABET);
            if c2 == 255 {
                return vec![];
            }
            n |= (c2 as u32) << 6;
            result.push((n >> 8) as u8);

            if i + 3 < bytes.len() && bytes[i + 3] != b'=' {
                let c3 = decode_char(bytes[i + 3], &ALPHABET);
                if c3 == 255 {
                    return vec![];
                }
                n |= c3 as u32;
                result.push(n as u8);
            }
        }

        i += 4;
    }
    result
}

/// Encode en base64 URL-safe (sans padding)
pub fn encode_base64_url_safe(data: &[u8]) -> String {
    let mut result = String::with_capacity((data.len() + 2) / 3 * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let has_b1 = i + 1 < data.len();
        let has_b2 = i + 2 < data.len();
        let b1 = if has_b1 { data[i + 1] } else { 0 };
        let b2 = if has_b2 { data[i + 2] } else { 0 };

        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);

        result.push(URL_SAFE_ALPHABET[(n >> 18) as usize & 63] as char);
        result.push(URL_SAFE_ALPHABET[(n >> 12) as usize & 63] as char);

        if has_b1 {
            result.push(URL_SAFE_ALPHABET[(n >> 6) as usize & 63] as char);
        }

        if has_b2 {
            result.push(URL_SAFE_ALPHABET[n as usize & 63] as char);
        }

        i += 3;
    }
    result
}

/// Décode une chaîne base64 URL-safe
pub fn decode_base64_url_safe(s: &str) -> Vec<u8> {
    let s = s.trim();
    let bytes = s.as_bytes();
    let mut result = Vec::with_capacity(s.len() * 3 / 4);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let c0 = decode_char(bytes[i], &URL_SAFE_ALPHABET);
        if c0 == 255 {
            return vec![];
        }

        let c1 = decode_char(bytes[i + 1], &URL_SAFE_ALPHABET);
        if c1 == 255 {
            return vec![];
        }

        let mut n = ((c0 as u32) << 18) | ((c1 as u32) << 12);
        result.push((n >> 16) as u8);

        if i + 2 < bytes.len() {
            let c2 = decode_char(bytes[i + 2], &URL_SAFE_ALPHABET);
            if c2 == 255 {
                return vec![];
            }
            n |= (c2 as u32) << 6;
            result.push((n >> 8) as u8);

            if i + 3 < bytes.len() {
                let c3 = decode_char(bytes[i + 3], &URL_SAFE_ALPHABET);
                if c3 == 255 {
                    return vec![];
                }
                n |= c3 as u32;
                result.push(n as u8);
            }
        }

        i += 4;
    }
    result
}

fn decode_char(c: u8, alphabet: &[u8]) -> u8 {
    if c == b'=' {
        return 255;
    }
    for (i, &a) in alphabet.iter().enumerate() {
        if a == c {
            return i as u8;
        }
    }
    255
}

#[cfg(test)]
mod tests {
    use super::*;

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
