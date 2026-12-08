#[cfg(test)]
mod tests {
    use proxyauth::config::internal_cache::{
        ByteSize, CachePolicy, InternalCacheConfig, mime_matches,
    };
    use std::path::Path;

    #[test]
    fn sizes_parse_with_and_without_units() {
        assert_eq!(ByteSize::parse("1048576").unwrap().0, 1_048_576);
        assert_eq!(ByteSize::parse("512KB").unwrap().0, 512 * 1024);
        assert_eq!(ByteSize::parse("64 MiB").unwrap().0, 64 * 1024 * 1024);
        assert_eq!(ByteSize::parse("1.5GB").unwrap().0, 1_610_612_736);
        assert!(ByteSize::parse("10 parsecs").is_err());
        let c: InternalCacheConfig =
            serde_json::from_str(r#"{"max_memory": "8MB", "max_file_size": 4096}"#).unwrap();
        assert_eq!(c.max_memory(), 8 * 1024 * 1024);
        assert_eq!(c.max_file_size, Some(ByteSize(4096)));
        assert!(serde_json::from_str::<InternalCacheConfig>(r#"{"max_memroy": 1}"#).is_err());
    }

    #[test]
    fn route_overrides_global_field_by_field() {
        let global: InternalCacheConfig =
            serde_json::from_str(r#"{"max_file_size": "1MB", "extensions": ["css", "js"]}"#)
                .unwrap();
        let route: InternalCacheConfig =
            serde_json::from_str(r#"{"max_file_size": "10MB"}"#).unwrap();
        let p = CachePolicy::new(&global, Some(&route));
        assert_eq!(p.max_file_size(), 10 * 1024 * 1024, "route wins");
        assert_eq!(p.revalidate(), std::time::Duration::from_millis(1000));
        assert!(!p.enabled(), "disabled by default");
        let on: InternalCacheConfig =
            serde_json::from_str(r#"{"enabled": true, "max_file_size": "10MB"}"#).unwrap();
        let p = CachePolicy::new(&global, Some(&on));
        assert!(p.accepts(Path::new("/a/app.js"), 5 * 1024 * 1024, "text/javascript"));
        assert!(
            !p.accepts(Path::new("/a/photo.png"), 10, "image/png"),
            "extension inherited from global"
        );
        // Global enabled, vhost disabled: the vhost wins.
        let global_on: InternalCacheConfig =
            serde_json::from_str(r#"{"enabled": true, "extensions": ["css"]}"#).unwrap();
        assert!(CachePolicy::new(&global_on, None).accepts(Path::new("/a.css"), 10, "text/css"));
        let off: InternalCacheConfig = serde_json::from_str(r#"{"enabled": false}"#).unwrap();
        assert!(!CachePolicy::new(&global_on, Some(&off)).accepts(
            Path::new("/a.css"),
            10,
            "text/css"
        ));
    }

    #[test]
    fn size_and_mime_filters() {
        let c: InternalCacheConfig = serde_json::from_str(
            r#"{"enabled": true, "min_file_size": 100, "max_file_size": 1000, "mime_types": ["text/*", "image/svg+xml"]}"#,
        )
        .unwrap();
        let p = CachePolicy::new(&c, None);
        assert!(p.accepts(Path::new("x.css"), 500, "text/css; charset=utf-8"));
        assert!(p.accepts(Path::new("x.svg"), 500, "image/svg+xml"));
        assert!(!p.accepts(Path::new("x.png"), 500, "image/png"));
        assert!(!p.accepts(Path::new("x.css"), 50, "text/css"), "too small");
        assert!(
            !p.accepts(Path::new("x.css"), 5000, "text/css"),
            "too large"
        );
    }

    #[test]
    fn mime_patterns() {
        assert!(mime_matches("text/*", "text/html; charset=utf-8"));
        assert!(mime_matches("*/*", "application/octet-stream"));
        assert!(!mime_matches("text/*", "application/json"));
        assert!(mime_matches("application/json", "Application/JSON"));
    }
}
