#[cfg(test)]
mod tests {
    use proxyauth::config::logging::{DEFAULT_FORMAT, LoggingConfig, VhostLogging};

    #[test]
    fn enabled_by_default() {
        assert!(LoggingConfig::default().enabled);
    }

    #[test]
    fn unlisted_vhosts_inherit_global() {
        let mut cfg = LoggingConfig::default();
        cfg.vhosts.insert(
            "quiet.example.com".into(),
            VhostLogging {
                enabled: Some(false),
                ..Default::default()
            },
        );
        assert!(!cfg.vhost_enabled("quiet.example.com"));
        assert!(cfg.vhost_enabled("other.example.com"));
    }

    #[test]
    fn empty_vhost_map_is_a_fast_path() {
        assert!(LoggingConfig::default().vhost_enabled("anything"));
    }

    #[test]
    fn accepts_format_log_alias() {
        let json = r#"{"log": false, "format-log": "[ip] [status]"}"#;
        let cfg: LoggingConfig = serde_json::from_str(json).unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.format, "[ip] [status]");
    }

    #[test]
    fn missing_block_uses_defaults() {
        let cfg: LoggingConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.format, DEFAULT_FORMAT);
    }
}
