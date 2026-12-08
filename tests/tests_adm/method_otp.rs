#[cfg(test)]
mod tests {
    use proxyauth::adm::method_otp::{
        generate_base32_secret, generate_otpauth_uri, generate_totp_code, validate_totp_code,
    };
    use proxyauth::encoders::base32 as base32_internal;
    use proxyauth::totp::Algorithm;

    fn secret_len_for(algo: Algorithm) -> usize {
        match algo {
            Algorithm::SHA1 => 20,
            Algorithm::SHA256 => 32,
            Algorithm::SHA512 => 64,
        }
    }

    fn gen_secret_for(algo: Algorithm) -> String {
        generate_base32_secret(secret_len_for(algo))
    }

    #[test]
    fn generate_totp_code_has_expected_length_and_numeric() {
        let algo = Algorithm::SHA1;
        let secret_b32 = gen_secret_for(algo);
        let digits = 6;
        let period = 30;

        let code = generate_totp_code(&secret_b32, algo, digits, period)
            .expect("TOTP generation should succeed");
        assert_eq!(code.len(), digits as usize);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn validate_totp_code_with_zero_tolerance() {
        let algo = Algorithm::SHA1;
        let secret_b32 = gen_secret_for(algo);
        let digits = 6;
        let period = 30;

        let code = generate_totp_code(&secret_b32, algo, digits, period).expect("generate");
        let ok = validate_totp_code(&code, &secret_b32, algo, digits, period, 0).expect("validate");
        assert!(ok);
    }

    #[test]
    fn validate_totp_code_rejects_wrong_code() {
        let algo = Algorithm::SHA1;
        let secret_b32 = gen_secret_for(algo);
        let digits = 6;
        let period = 30;

        let code = generate_totp_code(&secret_b32, algo, digits, period).expect("generate");

        let mut wrong_bytes = code.into_bytes();
        let i = wrong_bytes.len() - 1;
        let last = wrong_bytes[i];
        wrong_bytes[i] = if last == b'9' { b'0' } else { last + 1 };
        let wrong = String::from_utf8(wrong_bytes).unwrap();

        let ok = validate_totp_code(&wrong, &secret_b32, algo, digits, period, 0)
            .expect("validate should run");
        assert!(!ok, "wrong code should be rejected");
    }

    #[test]
    fn generate_otpauth_uri_format_is_sane() {
        let algo = Algorithm::SHA1;
        let secret_b32 = gen_secret_for(algo);
        let uri = generate_otpauth_uri("alice@example.com", "ProxyAuth", &secret_b32, algo, 6, 30);

        assert!(
            uri.starts_with("otpauth://totp/"),
            "URI must start with otpauth://totp/"
        );
        assert!(uri.contains("issuer=ProxyAuth"));
        assert!(uri.contains("algorithm=SHA1"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
        assert!(uri.contains("secret="));
    }

    #[test]
    fn generate_base32_secret_roundtrips() {
        let s = generate_base32_secret(20);
        let decoded = base32_internal::decode_base32(&s);
        assert_eq!(decoded.len(), 20);
    }

    #[test]
    fn generate_totp_code_all_algorithms() {
        for algo in [Algorithm::SHA1, Algorithm::SHA256, Algorithm::SHA512] {
            let secret_b32 = gen_secret_for(algo);
            let code = generate_totp_code(&secret_b32, algo, 6, 30).expect("totp");
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()));
        }
    }
}
