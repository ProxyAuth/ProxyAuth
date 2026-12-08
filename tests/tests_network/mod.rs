mod antibot;
mod canonical_url;
#[path = "../common/mod.rs"]
mod common;
mod fdlimit;
mod ipnet;
mod loadbalancing;
mod login_redirect;
mod proxy;
mod ratelimit;
mod ratelimit_vhost;
mod security_headers;
mod vhost_listen;

/// Initialises le vault du processus une seule fois pour tous les tests.
#[ctor::ctor]
fn init_token_vault() {
    let config = proxyauth::AppConfig {
        secret: "test-vault-secret".into(),
        timezone: "UTC".into(),
        token_expiry_seconds: 3600,
        ..Default::default()
    };
    if let Err(e) = proxyauth::token::vault::init(&config) {
        panic!("test setup: cannot initialise the token vault: {e}");
    }
}
