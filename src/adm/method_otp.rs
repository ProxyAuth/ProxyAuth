use crate::encoders::base32 as base32_internal;
use crate::encoders::urlencoding::encode_url;
use crate::totp::{Algorithm, TOTP};

// TOTP enrollment helpers: base32 secret generation, otpauth:// URI
// building, and TOTP code generation/validation (delegates to
// `crate::totp`).

pub fn generate_base32_secret(length: usize) -> String {
    let mut bytes = vec![0u8; length];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable");
    base32_internal::encode_base32(&bytes)
        .trim_end_matches("=")
        .to_string()
}

#[allow(dead_code)] // used by src/adm/registry_otp.rs (clippy false positive)
pub fn generate_otpauth_uri(
    label: &str,
    issuer: &str,
    secret_base32: &str,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
) -> String {
    let label_raw = format!("{}:{}", issuer, label);
    let label_encoded = encode_url(&label_raw);
    let issuer_encoded = encode_url(issuer);
    let algo_str = match algorithm {
        Algorithm::SHA1 => "SHA1",
        Algorithm::SHA256 => "SHA256",
        Algorithm::SHA512 => "SHA512",
    };

    format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
        label_encoded, secret_base32, issuer_encoded, algo_str, digits, period
    )
}

// Used by the module's own tests; kept private but reachable from
// `generate_totp_code`/`validate_totp_code` below.
#[allow(dead_code)] // used by this module's tests
fn decode_b32_nopad(s: &str) -> Result<Vec<u8>, String> {
    let norm = s.trim().replace(' ', "").to_ascii_uppercase();
    base32_internal::decode_base32_result(&norm).map_err(|e| format!("Base32 decode error: {e}"))
}

#[allow(dead_code)] // exercised by this module's tests
pub fn generate_totp_code(
    secret_base32: &str,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
) -> Result<String, String> {
    let secret = decode_b32_nopad(secret_base32)?;
    let totp = TOTP::new(algorithm, digits, 0, period, secret)
        .map_err(|e| format!("Error TOTP: {e:?}"))?;

    Ok(totp.generate(std::time::SystemTime::now()))
}

#[allow(dead_code)] // exercised by this module's tests
pub fn validate_totp_code(
    user_code: &str,
    secret_base32: &str,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    tolerance: i64,
) -> Result<bool, String> {
    let secret = decode_b32_nopad(secret_base32)?;
    let totp = TOTP::new(algorithm, digits, 0, period, secret)
        .map_err(|e| format!("TOTP creation error: {e:?}"))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("Time error: {e:?}"))?
        .as_secs() as i64;

    for offset in -tolerance..=tolerance {
        let time = (now + offset * period as i64) as u64;
        let code = totp.generate_from_seconds(time);
        if code == user_code {
            return Ok(true);
        }
    }
    Ok(false)
}
