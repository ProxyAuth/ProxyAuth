#[cfg(test)]
mod tests {
    use proxyauth::proto::oidc_provider::der::extract_rsa_n_e;

    #[test]
    fn empty_input_returns_none_not_panic() {
        assert!(extract_rsa_n_e(&[]).is_none());
    }

    #[test]
    fn truncated_sequence_returns_none_not_panic() {
        assert!(extract_rsa_n_e(&[0x30, 0x64, 0x02, 0x01]).is_none());
    }

    #[test]
    fn wrong_outer_tag_returns_none() {
        assert!(extract_rsa_n_e(&[0x31, 0x03, 0x02, 0x01, 0x00]).is_none());
    }

    #[test]
    fn garbage_bytes_return_none_not_panic() {
        assert!(extract_rsa_n_e(&[0xff, 0xff, 0xff, 0xff, 0xff]).is_none());
    }

    #[test]
    fn length_claiming_more_than_available_returns_none() {
        assert!(extract_rsa_n_e(&[0x30, 0x88, 0xff, 0xff]).is_none());
    }

    /// A minimal, hand-built, *valid* PKCS#1 structure with tiny
    /// (non-cryptographic-strength) integers, so the happy path is
    /// covered by a fast, dependency-free unit test too — the
    /// module's own doc comment covers the real-key, real-openssl
    /// verification this alone doesn't replace.
    #[test]
    fn well_formed_minimal_structure_extracts_correctly() {
        // SEQUENCE { INTEGER 0 (version), INTEGER 0x00AB (n, with a
        // leading zero-pad byte to test that stripping path too),
        // INTEGER 0x010001 (e) }
        let der: &[u8] = &[
            0x30, 0x0C, // SEQUENCE, length 12
            0x02, 0x01, 0x00, // version = 0
            0x02, 0x02, 0x00, 0xAB, // n = 0x00AB -> stripped to [0xAB]
            0x02, 0x03, 0x01, 0x00, 0x01, // e = 0x010001
        ];
        let (n, e) = extract_rsa_n_e(der).expect("must parse a well-formed structure");
        assert_eq!(n, vec![0xAB]);
        assert_eq!(e, vec![0x01, 0x00, 0x01]);
    }
}
