#[cfg(test)]
mod tests {
    use nix::sys::resource::{Resource, getrlimit};
    use proxyauth::network::fdlimit::{max_connections_for, raise};

    #[test]
    fn raise_never_lowers_the_limit() {
        let (soft, _) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        let l = raise().unwrap();
        assert_eq!(l.before, soft);
        assert!(l.after >= l.before);
    }

    #[test]
    fn capacity_counts_client_and_backend_sides() {
        assert_eq!(max_connections_for(1024), 384);
        assert_eq!(max_connections_for(100), 0);
    }
}
