//! Compatibilité avec l'API de la crate base64 pour faciliter la migration

use crate::encoders::base64;

/// Module simulant `base64::engine::general_purpose` avec des fonctions publiques
pub mod general_purpose {
    use super::*;
    
    /// Encode des données en base64 standard avec padding
    pub fn standard_encode(data: &[u8]) -> String {
        base64::encode_base64(data)
    }
    
    /// Décode une chaîne base64 standard
    pub fn standard_decode(s: &str) -> Vec<u8> {
        base64::decode_base64(s)
    }
    
    /// Encode en base64 URL-safe sans padding
    pub fn url_safe_encode(data: &[u8]) -> String {
        base64::encode_base64_url_safe(data)
    }
    
    /// Décode une chaîne base64 URL-safe
    pub fn url_safe_decode(s: &str) -> Vec<u8> {
        base64::decode_base64_url_safe(s)
    }
}

/// Encode en base64 URL-safe sans padding
#[inline]
pub fn b64_encode(data: &[u8]) -> String {
    general_purpose::url_safe_encode(data)
}

/// Décode une chaîne base64 URL-safe
#[inline]
pub fn b64_decode(s: &str) -> Result<Vec<u8>, ()> {
    let result = general_purpose::url_safe_decode(s);
    if result.is_empty() {
        Err(())
    } else {
        Ok(result)
    }
}
