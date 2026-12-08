#[cfg(test)]
mod tests {
    use proxyauth::config::compression::CompressionConfig;

    #[test]
    fn disabled_by_default() {
        assert!(!CompressionConfig::default().is_enabled());
    }

    #[test]
    fn default_algorithm_order() {
        assert_eq!(
            CompressionConfig::default().algorithms(),
            vec!["br", "gzip", "deflate"]
        );
    }

    #[test]
    fn parses_comma_separated_algorithms() {
        let c = CompressionConfig {
            algorithm: Some("gzip, br".into()),
            ..Default::default()
        };
        assert_eq!(c.algorithms(), vec!["gzip", "br"]);
    }

    #[test]
    fn route_inherits_unset_fields() {
        let global = CompressionConfig {
            enabled: Some(true),
            algorithm: Some("br".into()),
            level: 9,
            min_size: 2048,
            ..Default::default()
        };
        // Route only turns it off; everything else comes from global.
        let route = CompressionConfig {
            enabled: Some(false),
            ..Default::default()
        };
        let merged = route.merged_over(&global);
        assert!(!merged.is_enabled());
        assert_eq!(merged.level, 9);
        assert_eq!(merged.min_size, 2048);
        assert_eq!(merged.algorithms(), vec!["br"]);
    }

    #[test]
    fn route_can_override_algorithm_only() {
        let global = CompressionConfig {
            enabled: Some(true),
            algorithm: Some("br".into()),
            ..Default::default()
        };
        let route = CompressionConfig {
            algorithm: Some("gzip".into()),
            ..Default::default()
        };
        let merged = route.merged_over(&global);
        assert!(merged.is_enabled());
        assert_eq!(merged.algorithms(), vec!["gzip"]);
    }

    #[test]
    fn upstream_identity_defaults_on() {
        assert!(CompressionConfig::default().strips_upstream_accept_encoding());
    }

    #[test]
    fn effective_level_static_falls_back() {
        let cfg = CompressionConfig {
            level: 5,
            level_static: None,
            ..Default::default()
        };
        assert_eq!(cfg.effective_level(true), 5);
        assert_eq!(cfg.effective_level(false), 5);
    }

    #[test]
    fn effective_level_static_override() {
        let cfg = CompressionConfig {
            level: 3,
            level_static: Some(9),
            ..Default::default()
        };
        assert_eq!(cfg.effective_level(true), 9);
        assert_eq!(cfg.effective_level(false), 3);
    }

    #[test]
    fn is_static_file_matches() {
        let cfg = CompressionConfig {
            file_static: vec![".js".into(), "css".into(), ".svg".into()],
            ..Default::default()
        };
        assert!(cfg.is_static_file("/assets/app.js"));
        assert!(cfg.is_static_file("/style.CSS"));
        assert!(cfg.is_static_file("/img/icon.svg"));
        assert!(!cfg.is_static_file("/api/data.json"));
        assert!(!cfg.is_static_file("/noext"));
    }

    #[test]
    fn exceeds_max_size_unset_never_triggers() {
        let cfg = CompressionConfig::default();
        assert!(!cfg.exceeds_max_size(usize::MAX));
    }

    #[test]
    fn exceeds_max_size_respects_the_ceiling() {
        let cfg = CompressionConfig {
            max_size: Some(1_000_000),
            ..Default::default()
        };
        assert!(!cfg.exceeds_max_size(999_999));
        assert!(!cfg.exceeds_max_size(1_000_000));
        assert!(cfg.exceeds_max_size(1_000_001));
    }

    #[test]
    fn route_strips_matches_the_merged_config() {
        let on = CompressionConfig {
            enabled: Some(true),
            ..Default::default()
        };
        let off = CompressionConfig {
            enabled: Some(false),
            ..Default::default()
        };
        let keep = CompressionConfig {
            upstream_identity: Some(false),
            ..Default::default()
        };
        for global in [&on, &off, &keep, &CompressionConfig::default()] {
            for route in [None, Some(&on), Some(&off), Some(&keep)] {
                let merged = match route {
                    Some(r) => r.merged_over(global),
                    None => global.clone(),
                };
                assert_eq!(
                    CompressionConfig::route_strips_upstream_accept_encoding(route, global),
                    merged.is_enabled() && merged.strips_upstream_accept_encoding(),
                );
            }
        }
    }

    #[test]
    fn merged_over_inherits_max_size() {
        let global = CompressionConfig {
            max_size: Some(5_000_000),
            ..Default::default()
        };
        let route = CompressionConfig::default();
        let merged = route.merged_over(&global);
        assert_eq!(merged.max_size, Some(5_000_000));
    }

    #[test]
    fn is_static_file_empty_list() {
        let cfg = CompressionConfig::default();
        assert!(!cfg.is_static_file("/anything.js"));
    }

    #[test]
    fn merged_over_inherits_level_static() {
        let global = CompressionConfig {
            level: 5,
            level_static: Some(9),
            ..Default::default()
        };
        let route = CompressionConfig::default();
        let merged = route.merged_over(&global);
        assert_eq!(merged.level_static, Some(9));
    }

    #[test]
    fn merged_over_inherits_file_static() {
        let global = CompressionConfig {
            file_static: vec![".js".into(), ".css".into()],
            ..Default::default()
        };
        let route = CompressionConfig::default();
        let merged = route.merged_over(&global);
        assert_eq!(merged.file_static, vec![".js", ".css"]);
    }
}
