//! Compatibility layer with the base64 crate API to ease migration

use crate::encoders::base64;

/// Module mimicking `base64::engine::general_purpose` with public functions
pub mod general_purpose {
    use super::*;

    /// Encode data as standard base64 with padding
    pub fn standard_encode(data: &[u8]) -> String {
        base64::encode_base64(data)
    }

    /// Decode a standard base64 string
    pub fn standard_decode(s: &str) -> Vec<u8> {
        base64::decode_base64(s)
    }

    /// Encode as URL-safe base64 without padding
    pub fn url_safe_encode(data: &[u8]) -> String {
        base64::encode_base64_url_safe(data)
    }

    /// Decode a URL-safe base64 string
    pub fn url_safe_decode(s: &str) -> Vec<u8> {
        base64::decode_base64_url_safe(s)
    }
}

/// Encode as URL-safe base64 without padding
#[inline]
pub fn b64_encode(data: &[u8]) -> String {
    general_purpose::url_safe_encode(data)
}

/// Decode a URL-safe base64 string
#[inline]
pub fn b64_decode(s: &str) -> Result<Vec<u8>, ()> {
    let result = general_purpose::url_safe_decode(s);
    if result.is_empty() {
        Err(())
    } else {
        Ok(result)
    }
}
