//! Tests e2e : login redirect, session refresh, upstream status,
//! refresh token, reuseport.
#[path = "../common/mod.rs"]
mod common;
mod login_redirect;
mod refresh_token;
mod reuseport;
mod session_refresh;
mod upstream_status;

/// Initialises le vault du processus une seule fois pour tous les tests.
/// Le secret est arbitraire : `issue_token` et `verify_token` passent
/// tous par le vault, pas par `config.secret`.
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
