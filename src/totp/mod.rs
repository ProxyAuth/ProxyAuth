//! Implémentation interne de TOTP (Time-Based One-Time Password)
//! 
//! Remplace `totp-rs` pour réduire les dépendances externes.
//! 
//! Spécification: RFC 6238 (TOTP) et RFC 4226 (HOTP)

use crate::crypto::hmac;
use std::time::{SystemTime, UNIX_EPOCH};

/// Algorithme de hachage pour TOTP
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    #[allow(dead_code)]
    SHA1,
    #[allow(dead_code)]
    SHA256,
    SHA512,
}

impl Algorithm {
    /// Nom de l'algorithme (pour les URI OTPAUTH)
    #[allow(dead_code)]
    pub fn name(&self) -> &'static str {
        match self {
            Algorithm::SHA1 => "SHA1",
            Algorithm::SHA256 => "SHA256",
            Algorithm::SHA512 => "SHA512",
        }
    }
}

/// Structure TOTP
pub struct TOTP {
    algorithm: Algorithm,
    digits: u32,
    #[allow(dead_code)]
    skew: u32,
    period: u64,
    secret: Vec<u8>,
}

impl TOTP {
    /// Crée un nouveau TOTP
    /// 
    /// # Arguments
    /// - `algorithm`: Algorithme de hachage (SHA1, SHA256, SHA512)
    /// - `digits`: Nombre de chiffres du code (généralement 6)
    /// - `skew`: Tolérance de dérive (en périodes)
    /// - `period`: Période en secondes (généralement 30)
    /// - `secret`: Secret en octets
    pub fn new(
        algorithm: Algorithm,
        digits: u32,
        skew: u32,
        period: u64,
        secret: Vec<u8>,
    ) -> Result<Self, String> {
        if digits < 4 || digits > 10 {
            return Err("digits must be between 4 and 10".to_string());
        }
        if period == 0 {
            return Err("period must be non-zero".to_string());
        }
        if secret.is_empty() {
            return Err("secret must not be empty".to_string());
        }
        
        Ok(Self {
            algorithm,
            digits,
            skew,
            period,
            secret,
        })
    }
    
    /// Génère le code TOTP pour le timestamp actuel
    pub fn generate(&self, now: SystemTime) -> String {
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u64;
        
        self.generate_at(now_secs)
    }
    
    /// Génère le code TOTP pour un timestamp en secondes depuis l'époque Unix
    pub fn generate_from_seconds(&self, now_secs: u64) -> String {
        self.generate_at(now_secs)
    }
    
    /// Génère le code TOTP pour un timestamp spécifique (en secondes)
    pub fn generate_at(&self, timestamp_secs: u64) -> String {
        // Calculer le counter (timestamp / period)
        let counter = timestamp_secs / self.period;
        
        // Convertir en 8 octets big-endian
        let mut counter_bytes = [0u8; 8];
        counter_bytes.copy_from_slice(&counter.to_be_bytes());
        
        // Calculer HMAC
        let hmac_bytes = self.hmac(&counter_bytes);
        
        // Dynamic truncation (RFC 4226)
        let offset = (hmac_bytes[hmac_bytes.len() - 1] & 0xf) as usize;
        let code = ((hmac_bytes[offset] & 0x7f) as u32)
            | ((hmac_bytes[offset + 1] & 0xff) as u32) << 8
            | ((hmac_bytes[offset + 2] & 0xff) as u32) << 16
            | ((hmac_bytes[offset + 3] & 0xff) as u32) << 24;
        
        // Modulo 10^digits
        let modulus = 10u32.pow(self.digits);
        let truncated = code % modulus;
        
        // Padding avec des zéros à gauche
        format!("{:0width$}", truncated, width = self.digits as usize)
    }
    
    /// Vérifie un code TOTP avec tolérance de dérive
    #[allow(dead_code)]
    pub fn verify(&self, code: &str, now: SystemTime) -> bool {
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u64;
        
        // Vérifier avec une fenêtre de skew
        for offset in 0..=self.skew {
            let timestamp = now_secs.saturating_sub((offset as u64) * self.period);
            let expected = self.generate_at(timestamp);
            
            // Comparaison constante (sécurité)
            if constant_time_eq(code.as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
        
        false
    }
    
    /// Calcule le HMAC
    fn hmac(&self, data: &[u8]) -> Vec<u8> {
        match self.algorithm {
            Algorithm::SHA1 => hmac::hmac_sha1(&self.secret, data),
            Algorithm::SHA256 => hmac::hmac_sha256(&self.secret, data),
            Algorithm::SHA512 => hmac::hmac_sha512(&self.secret, data),
        }
    }
}

/// Comparaison constante pour la sécurité
#[allow(dead_code)]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    
    let mut result = 0u8;
    for i in 0..a.len() {
        result |= a[i] ^ b[i];
    }
    result == 0
}