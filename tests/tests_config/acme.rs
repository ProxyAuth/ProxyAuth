#[cfg(test)]
mod tests {
    use proxyauth::config::acme::AcmeConfig;

    #[test]
    fn defaults_match_documented_values() {
        let cfg = AcmeConfig::default();
        assert_eq!(cfg.check_interval_secs, 3600);
        assert_eq!(cfg.renew_before_days, 30);
        assert_eq!(
            cfg.directory_url,
            "https://acme-v02.api.letsencrypt.org/directory"
        );
        assert!(cfg.contact_email.is_none());
        assert_eq!(
            cfg.account_credentials_path,
            "/etc/proxyauth/acme/account.json"
        );
    }

    #[test]
    fn deserializes_from_empty_object() {
        let cfg: AcmeConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.check_interval_secs, 3600);
    }

    #[test]
    fn deserializes_staging_override() {
        let json = r#"{"directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory"}"#;
        let cfg: AcmeConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.directory_url.contains("staging"));
        // Everything else still falls back to its own default.
        assert_eq!(cfg.renew_before_days, 30);
    }
}
