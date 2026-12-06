//! Internal TOTP (Time-Based One-Time Password) implementation
//!
//! Replaces `totp-rs` to reduce external dependencies.
//!
//! Specification: RFC 6238 (TOTP) and RFC 4226 (HOTP)

use crate::crypto::hmac;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hashing algorithm for TOTP
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // SHA1/SHA256 used by method_otp.rs and tests; SHA512 is production default
pub enum Algorithm {
    SHA1,
    SHA256,
    SHA512,
}

impl Algorithm {
    /// Algorithm name (for OTPAUTH URIs)
    #[allow(dead_code)] // kept for API completeness; not used in production
    pub fn name(&self) -> &'static str {
        match self {
            Algorithm::SHA1 => "SHA1",
            Algorithm::SHA256 => "SHA256",
            Algorithm::SHA512 => "SHA512",
        }
    }
}

/// TOTP structure
// `TOTP` keeps the protocol's own capitalization (RFC 6238).
#[allow(clippy::upper_case_acronyms)]
pub struct TOTP {
    algorithm: Algorithm,
    digits: u32,
    /// Drift tolerance (in periods). Stored for API completeness;
    /// the generate/validate methods accept an explicit tolerance
    /// argument instead.
    #[allow(dead_code)] // stored but never read; generate/validate use explicit tolerance
    skew: u32,
    period: u64,
    secret: Vec<u8>,
}

impl TOTP {
    /// Creates a new TOTP
    ///
    /// # Arguments
    /// - `algorithm`: Hashing algorithm (SHA1, SHA256, SHA512)
    /// - `digits`: Number of code digits (generally 6)
    /// - `skew`: Drift tolerance (in periods)
    /// - `period`: Period in seconds (generally 30)
    /// - `secret`: Secret in bytes
    pub fn new(
        algorithm: Algorithm,
        digits: u32,
        skew: u32,
        period: u64,
        secret: Vec<u8>,
    ) -> Result<Self, String> {
        if !(4..=10).contains(&digits) {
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

    /// Generates the TOTP code for the current timestamp
    pub fn generate(&self, now: SystemTime) -> String {
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();

        self.generate_at(now_secs)
    }

    /// Generates the TOTP code for a timestamp in seconds since the Unix epoch
    pub fn generate_from_seconds(&self, now_secs: u64) -> String {
        self.generate_at(now_secs)
    }

    /// Generates the TOTP code for a specific timestamp (in seconds)
    pub fn generate_at(&self, timestamp_secs: u64) -> String {
        // Compute the counter (timestamp / period)
        let counter = timestamp_secs / self.period;

        // Convert to 8 big-endian bytes
        let mut counter_bytes = [0u8; 8];
        counter_bytes.copy_from_slice(&counter.to_be_bytes());

        // Compute HMAC
        let hmac_bytes = self.hmac(&counter_bytes);

        // Dynamic truncation (RFC 4226)
        let offset = (hmac_bytes[hmac_bytes.len() - 1] & 0xf) as usize;
        let code = ((hmac_bytes[offset] & 0x7f) as u32)
            | (hmac_bytes[offset + 1] as u32) << 8
            | (hmac_bytes[offset + 2] as u32) << 16
            | (hmac_bytes[offset + 3] as u32) << 24;

        // Modulo 10^digits
        let modulus = 10u32.pow(self.digits);
        let truncated = code % modulus;

        // Zero-padding on the left
        format!("{:0width$}", truncated, width = self.digits as usize)
    }

    /// Verifies a TOTP code with drift tolerance
    #[allow(dead_code)] // available for callers; production uses generate() + manual comparison
    pub fn verify(&self, code: &str, now: SystemTime) -> bool {
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();

        // Check with a skew window
        for offset in 0..=self.skew {
            let timestamp = now_secs.saturating_sub((offset as u64) * self.period);
            let expected = self.generate_at(timestamp);

            // Constant-time comparison (security)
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

/// Constant-time comparison for security
#[allow(dead_code)] // used by verify() above; both unused in production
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
