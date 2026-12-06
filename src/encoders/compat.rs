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

/// Error type for [`b64_decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct B64DecodeError;

impl std::fmt::Display for B64DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid base64 input")
    }
}

impl std::error::Error for B64DecodeError {}

/// Decode a URL-safe base64 string
#[inline]
pub fn b64_decode(s: &str) -> Result<Vec<u8>, B64DecodeError> {
    let result = general_purpose::url_safe_decode(s);
    if result.is_empty() {
        Err(B64DecodeError)
    } else {
        Ok(result)
    }
}
