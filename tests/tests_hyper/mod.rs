#[path = "../common/mod.rs"]
mod common;
mod hyper_server;
mod minimal_channel;
mod tls_resumption;
mod websocket_h2;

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
