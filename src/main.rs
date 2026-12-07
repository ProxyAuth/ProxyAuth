// Copyright 2025 Vladimir Souchet
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Library modules are re-used from the `proxyauth` lib crate instead of
// being re-declared here. This compiles each module exactly once per
// build (the lib is linked, not duplicated into the binary crate) and
// keeps the crate-root path shape (`crate::network::...`, `crate::tls`
// via the local mods below) unchanged for the rest of this file.
pub use proxyauth::acme;
pub use proxyauth::adm;
pub use proxyauth::build;
pub use proxyauth::cli;
pub use proxyauth::config;
pub use proxyauth::crypto;
pub use proxyauth::databases;
pub use proxyauth::encoders;
pub use proxyauth::hyper_web;
pub use proxyauth::keystore;
pub use proxyauth::network;
pub use proxyauth::proto;
pub use proxyauth::reset;
pub use proxyauth::revoke;
pub use proxyauth::smtp;
pub use proxyauth::stats;
pub use proxyauth::token;
pub use proxyauth::totp;

// Binary-only modules (intentionally not part of the lib crate).
mod logs;
mod tls;

use crate::adm::registry_otp::{get_otpauth_uri, get_otpauth_uri_option, reset_otp_route};
use crate::adm::revoke::revoke_route;
use crate::adm::stats::{get_proxy_sessions, get_proxy_stats};
use crate::build::build_info::update_build_info;
use crate::cli::prompt::prompt;
use crate::hyper_web::{App, http::Method, web};
use crate::keystore::import::decrypt_keystore;
use crate::network::accesslog::{self, AccessLogger};
use crate::network::compression::Compress;
use crate::network::config::init_loadbalancer;
use crate::network::cors::CorsMiddleware;
use crate::network::proxy::init_routes;
use crate::network::stats::{RequestStats, spawn_stats_ticker};
use crate::revoke::db::{load_revoked_tokens, start_revoked_token_ttl};
use crate::smtp::smtp::SmtpClient;
use crate::smtp::template::ensure_reset_template_exists;
use config::config::{AppConfig, AppState, RouteConfig, load_config};
use config::def_config;
use dashmap::DashMap;
use futures_util::future::join_all;
use jiff::tz::TimeZone;
use logs::{ChannelLogWriter, get_logs, log_collector};
use network::proxy::global_proxy;
use network::ratelimit::{RateLimiters, VhostRateLimit};
use network::vhost_listen::{ListenPlan, VhostListenGuard};
use socket2::{Domain, Protocol, Socket, Type};
pub use stats::tokencount::CounterToken;
use std::net::TcpListener;
use std::{fs, process, sync::Arc, time::Duration};
use tls::bind_server;
use token::auth::{auth_dispatch, auth_options};
use token::logout::{logout_dispatch, logout_options};
use token::refresh_token::refresh_token_dispatch;
use token::registry::registry_route;
use token::reset_password::reset_password_route;
use token::vault as token_vault;
use tracing::info;
use tracing::{error, warn};
use tracing_loki::url::Url;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::{EnvFilter, Registry, fmt, layer::SubscriberExt, util::SubscriberInitExt};

// The allocator is chosen at compile time: mimalloc by default,
// jemalloc with `--features jemalloc`. It is in service before even reading
// config.json, hence the impossibility of setting it there.
#[cfg(not(feature = "jemalloc"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Name of the compiled allocator, displayed at startup.
const ALLOCATOR: &str = if cfg!(feature = "jemalloc") {
    "jemalloc"
} else {
    "mimalloc"
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const ID: &str = env!("id");

struct LocalTime;

impl FormatTime for LocalTime {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        let zdt = jiff::Timestamp::now().to_zoned_datetime(TimeZone::system());
        write!(w, "{}", zdt.strftime("%Y-%m-%d %H:%M:%S %:z"))
    }
}

/// `mi_option_purge_delay` (same position in mimalloc v2 and v3).
#[cfg(not(feature = "jemalloc"))]
const MI_OPTION_PURGE_DELAY: libmimalloc_sys::mi_option_t = 15;

/// Applies `purge_delay` (config.json, in seconds) to the allocator.
///
/// mimalloc keeps freed memory for a while before returning it to the
/// system, to reuse it without a system call (1s by default, and
/// more for its arenas). Under varying load, RSS therefore stays
/// higher than the memory actually used. `0` returns it
/// immediately: measured at about −20% RSS with 2,000
/// open HTTP/2 connections, for a slight system call overhead.
fn apply_purge_delay(seconds: Option<f64>) {
    let Some(secs) = seconds else { return };
    if !secs.is_finite() || secs < 0.0 {
        eprintln!("warning: config.json: purge_delay must be a number of seconds >= 0 (ignored)");
        return;
    }
    let ms = (secs * 1000.0).round().min(i32::MAX as f64);
    set_allocator_purge_delay_ms(ms as i64);
    info!("allocator ({ALLOCATOR}) purge delay set to {ms} ms");
}

#[cfg(not(feature = "jemalloc"))]
fn set_allocator_purge_delay_ms(ms: i64) {
    // SAFETY: setting a mimalloc option, no pointer; mimalloc
    // takes it into account on the next purges.
    unsafe { libmimalloc_sys::mi_option_set(MI_OPTION_PURGE_DELAY, ms as std::os::raw::c_long) };
}

/// jemalloc: the equivalent of `purge_delay` is the "decay" delay
/// of freed pages (`dirty_decay_ms`, then `muzzy_decay_ms`). Set for
/// future arenas (`arenas.*`) and for all existing ones
/// (`arena.4096.*`, 4096 = MALLCTL_ARENAS_ALL).
#[cfg(feature = "jemalloc")]
fn set_allocator_purge_delay_ms(ms: i64) {
    let value = ms as isize;
    for name in [
        &b"arenas.dirty_decay_ms\0"[..],
        &b"arenas.muzzy_decay_ms\0"[..],
        &b"arena.4096.dirty_decay_ms\0"[..],
        &b"arena.4096.muzzy_decay_ms\0"[..],
    ] {
        // SAFETY: jemalloc option names terminated by NUL, value of type
        // ssize_t as documented by jemalloc for these options.
        if let Err(e) = unsafe { tikv_jemalloc_ctl::raw::write(name, value) } {
            warn!(
                "jemalloc: cannot set {}: {e}",
                String::from_utf8_lossy(&name[..name.len() - 1])
            );
        }
    }
}

fn print_launcher(ratelimits: &[String], version: &str, worker: u8, addr: &str, id: &str) {
    let msg = if ratelimits.is_empty() {
        "ratelimit Off (no `ratelimit:` block in routes.yml)".to_string()
    } else {
        ratelimits.join("\n")
    };

    println!(
        "\nlaunch ProxyAuth v{} [{}] (allocator: {})\n{}\nstarting service: \"proxyauth-service\" worker: {} listening on {}",
        version, id, ALLOCATOR, msg, worker, addr
    );
}

/// Builds a `"host:port"` string suitable for `SocketAddr::parse`.
///
/// IPv6 literals need bracketing before a port is appended —
/// `"::1:8080"` is not a valid `SocketAddr` (it's ambiguous with the
/// address itself, since a bare IPv6 literal can itself contain many
/// colons); `"[::1]:8080"` is unambiguous. IPv4 addresses and
/// hostnames never contain a literal `:`, so its presence is a
/// reliable signal for which case this is. Doesn't double-wrap if the
/// operator already bracketed it themselves in `config.json`.
fn socket_addr_string(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

async fn create_listener(
    addr: &str,
    send_buf_size: usize,
    recv_buf_size: usize,
    backlog: i32,
) -> std::io::Result<TcpListener> {
    let sock_addr: std::net::SocketAddr = addr.parse().unwrap();
    let domain = if sock_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    // Inherited by accepted connections on Linux.
    socket.set_nodelay(true)?;
    // 0 = let the kernel size the buffers. Setting SO_SNDBUF /
    // SO_RCVBUF disables TCP auto-tuning (tcp_moderate_rcvbuf)
    // for all accepted connections: with 64 KiB, a connection
    // to a client at 50ms was capped at about 1 MB/s, regardless of the link.
    if send_buf_size > 0 {
        socket.set_send_buffer_size(send_buf_size)?;
    }
    if recv_buf_size > 0 {
        socket.set_recv_buffer_size(recv_buf_size)?;
    }
    socket.bind(&sock_addr.into())?;
    socket.listen(backlog)?;

    Ok(socket.into())
}

/// Handles ACME HTTP-01 challenge requests on plain port 80.
///
/// Let's Encrypt's validation servers always fetch
/// `http://{vhost}/.well-known/acme-challenge/{token}` over plain
/// HTTP on port 80 specifically — this isn't configurable on their
/// end, so a TLS-only deployment (the common case: everything real
/// served over 443, port 80 not listening at all) can never complete
/// a renewal without *something* answering there. Everything else
/// gets redirected to HTTPS, matching what operators generally expect
/// from port 80 anyway on an otherwise HTTPS-only site.
async fn acme_http01_responder(
    req: crate::hyper_web::HttpRequest,
) -> crate::hyper_web::HttpResponse {
    if req.method() == crate::hyper_web::http::Method::GET
        && let Some(token) = crate::acme::challenge::extract_token(req.path())
    {
        let host = req.connection_info().host().to_string();
        let vhost = crate::network::proxy::normalize_host(&host);
        return match crate::acme::challenge::lookup(&vhost, token) {
            Some(key_authorization) => crate::hyper_web::HttpResponse::Ok()
                .append_header(("server", "ProxyAuth"))
                .content_type("application/octet-stream")
                .body(key_authorization),
            // A genuinely unknown/expired token must be a plain
            // 404 — NOT the HTTPS redirect below. Redirecting a
            // failed challenge lookup just moves the "not found"
            // problem to the main server on 443, where it can get
            // entangled with completely unrelated routing rules
            // (allow_ips, auth, etc.) that were never meant to
            // apply to ACME validation at all — a real bug this
            // comment is here specifically to prevent
            // reintroducing: it once turned a should-be-404 into a
            // confusing 403 from an `allow_ips`-restricted route.
            None => crate::hyper_web::HttpResponse::NotFound()
                .append_header(("server", "ProxyAuth"))
                .finish(),
        };
    }

    let host = crate::network::proxy::normalize_host(req.connection_info().host());
    let location = format!("https://{host}{}", req.uri());
    crate::hyper_web::HttpResponse::MovedPermanently()
        .append_header(("server", "ProxyAuth"))
        .append_header(("Location", location))
        .finish()
}

/// Spawns a minimal, plain-HTTP-only server bound to port 80, whose
/// only job is `acme_http01_responder` above — entirely separate from
/// the main server(s) (which may be TLS-only on 443): it gets its own
/// small `HttpServer` with a single route rather than the whole
/// application. Only spawned when at least one route has
/// `certbot_renew: true` and the main server runs with `tls: true` — a
/// plain-HTTP main server already answers ACME challenges itself
/// (see the same check wired into `global_proxy`), so a second
/// listener on the same port would be redundant, and nothing needs
/// this at all if no vhost actually uses automatic renewal.
///
/// Must be called before privileges are dropped — like the main
/// listener(s), binding port 80 needs root (or `CAP_NET_BIND_SERVICE`)
/// on any port below 1024.
async fn spawn_acme_http01_listener(
    config: &AppConfig,
    routes: &RouteConfig,
    server_futures: &mut Vec<tokio::task::JoinHandle<std::io::Result<()>>>,
) {
    if !config.tls {
        return;
    }
    if !routes.routes.iter().any(|r| r.certbot_renew) {
        return;
    }

    for host in config.bind_addresses() {
        let addr = socket_addr_string(&host, 80);
        let listener = match create_listener(&addr, 0, 0, 128).await {
            Ok(l) => l,
            Err(e) => {
                error!(
                    "ACME: failed to bind the HTTP-01 challenge listener on {addr}: {e} — automatic renewal will keep failing until port 80 is reachable here"
                );
                continue;
            }
        };

        info!("ACME: HTTP-01 challenge listener bound on {addr}");

        let server = match crate::hyper_web::HttpServer::new(|| {
            App::new().default_service(web::to(acme_http01_responder))
        })
        .shutdown_timeout(config.shutdown_timeout_duration())
        .listen(listener)
        {
            Ok(s) => s.run(),
            Err(e) => {
                error!("ACME: failed to start the HTTP-01 challenge listener on {addr}: {e}");
                continue;
            }
        };

        server_futures.push(tokio::spawn(async move {
            let result = server.await;
            if let Err(ref e) = result {
                error!("ACME HTTP-01 listener terminated with error: {}", e);
            }
            result
        }));
    }
}

async fn wait_for_port(addr: &str, max_retries: u32, delay: Duration) {
    for attempt in 1..=max_retries {
        match create_listener(addr, 0, 0, 1).await {
            Ok(_) => {
                return;
            }
            Err(e) => {
                warn!(
                    "Port {} not yet available (attempt {}/{}): {}. Retrying in {}s...",
                    addr,
                    attempt,
                    max_retries,
                    e,
                    delay.as_secs()
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
    eprintln!(
        "Port {} still unavailable after {} retries. Aborting.",
        addr, max_retries
    );
    process::exit(1);
}

macro_rules! build_app {
    ($state:expr, $limiters:expr) => {{
        let state = $state.clone();
        App::new()
            .app_data(state.clone())
            .app_data(web::PayloadConfig::new(state.config.max_body_size))
            // Desired order: the last registered `wrap` is the
            // outermost. From inside to outside:
            // * VhostRateLimit — vhost/route rate limit
            //   (`ratelimit:` in routes.yml), before any handler, including
            //   /auth;
            // * VhostListenGuard — is the vhost served on this port and
            //   protocol? (421/505 otherwise);
            // * CORS, then Compress;
            // * AccessLogger, the outermost, to log the final status
            //   of *every* request, 421/429/505 included, with the
            //   size actually sent (compressed).
            // Anti-bot (`antibot:`): inside the rate limit, which
            // therefore also protects the verification page and its response.
            .wrap(network::antibot::AntiBot {
                state: state.clone(),
            })
            .wrap(VhostRateLimit {
                state: state.clone(),
                limiters: $limiters.clone(),
            })
            .wrap(VhostListenGuard {
                state: state.clone(),
            })
            // Automatic security headers (`discovery-csp`), on
            // HTTPS responses — including 421/429/505 produced lower down.
            .wrap(network::security_headers::SecurityHeaders {
                state: state.clone(),
            })
            .wrap(CorsMiddleware {
                config: state.clone(),
            })
            .wrap(Compress {
                state: state.clone(),
            })
            .wrap(AccessLogger {
                state: state.clone(),
            })
            .service(web::resource("/adm/stats").route(web::get().to(get_proxy_stats)))
            .service(web::resource("/adm/stats/sessions").route(web::get().to(get_proxy_sessions)))
            .service(web::resource("/adm/logs").route(web::get().to(get_logs)))
            .service(web::resource("/adm/revoke").route(web::post().to(revoke_route)))
            .service(web::resource("/adm/auth/totp/reset").route(web::post().to(reset_otp_route)))
            .service(
                web::resource("/logout")
                    .route(web::get().to(logout_dispatch))
                    .route(web::method(Method::OPTIONS).to(logout_options)),
            )
            .service(
                web::resource("/auth")
                    .route(web::post().to(auth_dispatch))
                    .route(web::method(Method::OPTIONS).to(auth_options)),
            )
            .service(web::resource("/refresh_token").route(web::post().to(refresh_token_dispatch)))
            .service(web::resource("/reset-password").route(web::post().to(reset_password_route)))
            .service(
                web::resource("/auth/registry")
                    .route(web::post().to(registry_route))
                    .route(web::method(Method::OPTIONS).to(auth_options)),
            )
            .service(
                web::resource("/adm/auth/totp/get")
                    .route(web::post().to(get_otpauth_uri))
                    .route(web::method(Method::OPTIONS).to(get_otpauth_uri_option)),
            )
            .default_service(web::to(global_proxy))
    }};
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    if let Err(e) = prompt().await {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }

    // Root is needed for two things only: binding a listen socket on a
    // privileged port (<1024, e.g. 443) and reading TLS certificate
    // files that aren't readable by an unprivileged account (certbot's
    // /etc/letsencrypt/live/*/privkey.pem is root-only by default).
    // Both happen inside the instance loop below (`create_listener` /
    // `bind_server`) — everything from here down to that loop, and the
    // loop itself, still runs as whatever user started the process
    // (root, typically, when installed as a system service). The drop
    // to the configured run_user happens right after the loop, once
    // every socket is bound and every certificate is loaded — nginx
    // uses the same "bind/read privileged resources first, drop
    // privileges before serving a single request" pattern, just via
    // its master-then-fork model instead of ProxyAuth's single
    // process. Nothing here should process untrusted network input
    // before that point.
    //
    // Fail fast, with a clear explanation, if this process can't
    // actually pull that off — instead of letting the real cause
    // surface many steps later as a bare OS "Permission denied" on
    // whatever privileged operation happens to run first (which looks
    // identical to, say, a typo'd path, and gives zero indication the
    // real issue is "this process isn't root").
    let (peeked_run_user, _peeked_run_group) = def_config::peek_run_user_group();
    def_config::ensure_can_become(&peeked_run_user);

    // create default config files on first run (never overwrites an existing file)
    def_config::create_default_file(
        "/etc/proxyauth/config/config.json",
        def_config::DEFAULT_CONFIG_JSON,
    )
    .expect("Could not create default config/config.json");

    def_config::create_default_file(
        "/etc/proxyauth/config/routes.yml",
        def_config::DEFAULT_ROUTES_YML,
    )
    .expect("Could not create default config/routes.yml");

    let config: Arc<AppConfig> = load_config("/etc/proxyauth/config/config.json");

    info!("allocator: {ALLOCATOR}");
    apply_purge_delay(config.purge_delay);

    // Open file limit: 1024 by default on Linux, i.e. a
    // ceiling of about 1000 simultaneous connections. Raised here, while
    // the process is still root (the limit survives dropping
    // privileges) — see network::fdlimit.
    match network::fdlimit::raise() {
        Ok(l) => {
            if l.after < network::fdlimit::COMFORTABLE {
                eprintln!(
                    "warning: open-files limit is only {} (was {}): ProxyAuth can hold about {} simultaneous connections before new ones stall. Raise LimitNOFILE in the service unit (or `ulimit -n`)",
                    l.after,
                    l.before,
                    network::fdlimit::max_connections_for(l.after)
                );
            } else if l.after != l.before {
                info!("open-files limit raised from {} to {}", l.before, l.after);
            }
        }
        Err(e) => eprintln!("warning: could not read/raise the open-files limit: {e}"),
    }

    // The kernel silently caps the `listen()` accept queue
    // at `net.core.somaxconn`.
    if let Some(somaxconn) = fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        && somaxconn < config.socket_listen
    {
        eprintln!(
            "warning: socket_listen is {} but net.core.somaxconn is {somaxconn}: the kernel caps the accept queue at {somaxconn}; raise it with `sysctl -w net.core.somaxconn={}`",
            config.socket_listen, config.socket_listen
        );
    }

    // Keys nothing reads are ignored by the parser; say so, instead of
    // letting a misspelt setting silently do nothing.
    if let Ok(raw) = fs::read_to_string("/etc/proxyauth/config/config.json")
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        for unknown in config::unknown_keys::check_app_config(&value, &config) {
            eprintln!("warning: {unknown}");
            warn!("{unknown}");
        }
    }

    // Periodically re-scan `databases` (if configured) so users added or
    // edited directly in the database eventually take effect without a
    // restart. Two independent timers:
    //   - incremental (refresh_interval_secs, default 30s): cheap,
    //     indexed query scoped to the last incremental_window_secs
    //     (default 5min) — picks up new/edited users quickly even with
    //     a large user base, since its cost scales with recent changes,
    //     not total row count.
    //   - full (full_refresh_interval_secs, default 5min): reads the
    //     whole table — the only way to detect a user hard-deleted from
    //     the database, since a time-window filter can never see a row
    //     that no longer exists.
    // Either can be set to 0 to disable it independently.
    //
    // Both loops below additionally skip themselves entirely while
    // Blakegate backup mode is active and connected (see
    // `AppConfig::should_use_database_as_fallback`) — Blakegate, not
    // this periodic refresh, is what's keeping memory current in that
    // case; the database is a write-only backup target instead (see
    // `proto::blakegate::apply_users_sync`). Note this does NOT cover
    // `load_config`'s own initial synchronous load at startup, further
    // up in this function — that one always runs regardless, as a
    // cold-start bootstrap giving this instance *something* to
    // authenticate against in the brief window before its first
    // Blakegate connection is established. Any stale data from that
    // initial load is superseded the moment the first `users_sync`
    // arrives, via the same revocation mechanism a full database
    // reload already uses for accounts no longer present.
    //
    // Both refresh_db_users*() calls below are synchronous/blocking
    // (Diesel isn't async) — a database that's unreachable can take a
    // long time to fail a TCP connection attempt (tens of seconds, if
    // packets are silently dropped rather than actively refused).
    // Running that directly inside a plain tokio::spawn ties up a
    // tokio worker thread for the whole duration; on a small instance
    // with few worker threads, that can starve the runtime enough that
    // graceful shutdown (SIGTERM handling) has no thread left to run
    // on until the blocking call eventually times out on its own.
    // spawn_blocking runs it on tokio's separate blocking-thread pool
    // instead, so a stuck database connection never holds up shutdown.
    if let Some(db_cfg) = &config.databases {
        if db_cfg.refresh_interval_secs > 0 {
            let refresh_config = Arc::clone(&config);
            let interval_secs = db_cfg.refresh_interval_secs;
            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                // First tick fires immediately; skip it since load_config
                // already did an initial (full) load.
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    // Blakegate backup mode active (`blakegate` configured)
                    // AND at least one connection currently up -> Blakegate
                    // is supplying user data right now, so the database
                    // must not also sync into memory on top of that. See
                    // `AppConfig::should_use_database_as_fallback`.
                    if !refresh_config.should_use_database_as_fallback() {
                        continue;
                    }
                    let refresh_config = Arc::clone(&refresh_config);
                    let _ = tokio::task::spawn_blocking(move || {
                        refresh_config.refresh_db_users_incremental();
                    })
                    .await;
                }
            });
        }

        if db_cfg.full_refresh_interval_secs > 0 {
            let refresh_config = Arc::clone(&config);
            let interval_secs = db_cfg.full_refresh_interval_secs;
            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    // Same reasoning as the incremental refresh above.
                    if !refresh_config.should_use_database_as_fallback() {
                        continue;
                    }
                    let refresh_config = Arc::clone(&refresh_config);
                    let _ = tokio::task::spawn_blocking(move || {
                        refresh_config.refresh_db_users();
                    })
                    .await;
                }
            });
        }

        // Periodically hard-delete users that were soft-deleted
        // (`db-delete-user`) more than deleted_retention_secs ago.
        // Safe to enable on every instance — a second, redundant purge
        // just deletes zero rows. Same spawn_blocking reasoning as
        // above — purge_*_in_config are blocking Diesel calls too.
        if db_cfg.purge_interval_secs > 0 {
            let purge_config = Arc::clone(&config);
            let interval_secs = db_cfg.purge_interval_secs;
            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let purge_config = Arc::clone(&purge_config);
                    let _ = tokio::task::spawn_blocking(move || {
                        let Some(db_cfg) = &purge_config.databases else {
                            return;
                        };
                        let n = crate::databases::db::purge_deleted_users_in_config(
                            db_cfg,
                            db_cfg.deleted_retention_secs,
                        );
                        if n > 0 {
                            println!("[databases] purged {n} soft-deleted user(s)");
                        }

                        let n_log = crate::databases::db::purge_deletion_log_in_config(
                            db_cfg,
                            db_cfg.deleted_retention_secs,
                        );
                        if n_log > 0 {
                            println!("[databases] purged {n_log} deletion log entr(y/ies)");
                        }
                    })
                    .await;
                }
            });
        }
    }

    // Password-reset tokens (`reset::db`, its own local LMDB store)
    // don't depend on `databases` at all — they're used for file-based
    // users too — so this purge runs unconditionally, unlike the
    // database-specific tasks above. Hourly by default is plenty for
    // something that's just cleaning up expired single-use tokens.
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(3600));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let _ = tokio::task::spawn_blocking(|| match reset::db::purge_expired() {
                Ok(n) if n > 0 => println!("[reset] purged {n} expired password-reset token(s)"),
                Ok(_) => {}
                Err(e) => eprintln!("[reset] failed to purge expired tokens: {e}"),
            })
            .await;
        }
    });

    init_loadbalancer(&config);

    let routes_str =
        fs::read_to_string("/etc/proxyauth/config/routes.yml").expect("cannot read routes");

    if let Err(e) = config::config::check_deprecated_secure_key(&routes_str) {
        eprintln!("{}", e);
        std::process::exit(1);
    }

    for unknown in config::unknown_keys::check_routes(&routes_str) {
        eprintln!("warning: {unknown}");
        warn!("{unknown}");
    }

    let routes_parsed: RouteConfig =
        serde_yaml::from_str(&routes_str).expect("Failed to parse routes.yml");
    let mut routes: RouteConfig = routes_parsed.expand_vhost_groups();

    for line in crate::token::refresh::describe_policies(&config, &routes.routes) {
        println!("{line}");
        info!("{line}");
    }

    for line in crate::token::registry::describe_registry(&config, &routes.routes) {
        println!("{line}");
        info!("{line}");
    }

    let counter_token = Arc::new(CounterToken::new());

    // ── Stats ────────────────────────────────────────────────
    let stats = RequestStats::new();
    spawn_stats_ticker(stats.clone());

    // ── remove periodic CounterToken ────────────────────
    {
        let counter_clone = Arc::clone(&counter_token);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(300)); // 5 min
            loop {
                tick.tick().await;
                let removed = counter_clone.purge_expired();
                if removed > 0 {
                    tracing::info!("purged {} expired tokens", removed);
                }
            }
        });
    }

    let revoked_tokens = match load_revoked_tokens() {
        Ok(tokens) => tokens,
        Err(e) => {
            error!(
                "Failed to load revoked token database: {}. Using empty token map.",
                e
            );
            Arc::new(DashMap::new())
        }
    };

    crate::revoke::db::set_token_lifetime(crate::config::config::max_token_lifetime(
        &config,
        &routes.routes,
    ) as i64);
    start_revoked_token_ttl(
        revoked_tokens.clone(),
        std::time::Duration::from_secs(15),
        config.redis.clone(),
    )
    .await;

    init_routes(&mut routes.routes);
    let routes = Arc::new(routes);

    // Connection pools to backends: one per worker, hence the
    // sharing of `max_idle_per_host` across all workers.
    network::shared_client::set_worker_threads(
        config.worker as usize * config.num_instances.max(1) as usize,
    );

    {
        use network::security_headers::DiscoveryCsp;
        let global = config.discovery_csp.unwrap_or_default();
        let overrides = routes
            .routes
            .iter()
            .filter(|r| r.discovery_csp.is_some_and(|m| m != global))
            .count();
        if global == DiscoveryCsp::Auto || overrides > 0 {
            info!(
                "discovery-csp: {} on HTTPS responses{}",
                if global == DiscoveryCsp::Auto {
                    "baseline security headers"
                } else {
                    "off by default"
                },
                if overrides > 0 {
                    format!(" ({overrides} route(s) override it)")
                } else {
                    String::new()
                }
            );
        }
        if global == DiscoveryCsp::Auto && !config.tls {
            eprintln!(
                "warning: config.json: \"discovery-csp\": \"auto\" only applies to HTTPS responses, and \"tls\" is false: no header will be added"
            );
        }
    }

    // Internal caches (disabled by default): global and per vhost.
    network::fs_cache::init(&config.internal_cache, &routes.routes);
    network::compression::init_compressed_caches(&config.internal_cache, &routes.routes);
    match network::antibot::init(&routes.routes, &config.secret) {
        Ok(lines) => {
            for line in lines {
                info!("{line}");
                println!("{line}");
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
    match network::backend_cache::init_backend_caches(&routes.routes) {
        Ok(lines) => {
            for line in lines {
                info!("{line}");
                println!("{line}");
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }

    // Pushes the in-memory config/routes state to every configured
    // `blakegate` endpoint over WebSocket, near real-time — entirely
    // decoupled from request handling below; see `blakegate`'s module
    // doc comment for exactly what's sent (redacted) and the
    // reconnect/polling model.
    proto::blakegate::spawn_clients(Arc::clone(&config), Arc::clone(&routes));

    // Periodic Let's Encrypt renewal check for every `certbot_renew:
    // true` vhost — see acme::spawn_periodic_scan's doc comment. A
    // fresh Arc<Vec<RouteRule>> rather than passing `routes` (the
    // Arc<RouteConfig> wrapper) directly, so this module only depends
    // on the specific piece it actually needs.
    crate::acme::spawn_periodic_scan(Arc::new(routes.routes.clone()), config.acme.clone());

    let ip_blocklist: Arc<arc_swap::ArcSwap<Vec<crate::network::ipnet::IpNet>>> =
        Arc::new(arc_swap::ArcSwap::from_pointee(Vec::new()));
    // Two parts, merged into `ip_blocklist`: the `ip_blocklists`
    // sources, and (`antibots_auto`) the anti-bot `ban.export` files,
    // re-read every 15 s.
    let bl_sources: Arc<arc_swap::ArcSwap<Vec<crate::network::ipnet::IpNet>>> =
        Arc::new(arc_swap::ArcSwap::from_pointee(Vec::new()));
    let bl_antibot: Arc<arc_swap::ArcSwap<Vec<crate::network::ipnet::IpNet>>> =
        Arc::new(arc_swap::ArcSwap::from_pointee(Vec::new()));
    let merge_blocklists = {
        let (a, b, out) = (
            Arc::clone(&bl_sources),
            Arc::clone(&bl_antibot),
            Arc::clone(&ip_blocklist),
        );
        move || {
            let mut all: Vec<crate::network::ipnet::IpNet> =
                a.load().iter().chain(b.load().iter()).copied().collect();
            all.sort();
            all.dedup();
            out.store(Arc::new(all));
        }
    };
    let antibot_exports = network::antibot::export_paths(&routes.routes);
    if config.antibots_auto {
        if antibot_exports.is_empty() {
            println!(
                "[ip_blocklist] antibots_auto: no `ban.export` file in routes.yml, nothing to load"
            );
        } else {
            let store = Arc::clone(&bl_antibot);
            let merge = merge_blocklists.clone();
            let paths = antibot_exports.clone();
            println!(
                "[ip_blocklist] antibots_auto: loading {} every 15 s",
                paths.join(", ")
            );
            tokio::spawn(async move {
                let mut last = usize::MAX;
                loop {
                    let mut nets = Vec::new();
                    for p in &paths {
                        if let Ok(text) = tokio::fs::read_to_string(p).await {
                            nets.extend(
                                text.lines()
                                    .map(str::trim)
                                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                                    .filter_map(|l| {
                                        l.parse::<crate::network::ipnet::IpNet>().ok().or_else(
                                            || {
                                                l.parse::<std::net::IpAddr>()
                                                    .ok()
                                                    .map(crate::network::ipnet::IpNet::from)
                                            },
                                        )
                                    }),
                            );
                        }
                    }
                    if nets.len() != last {
                        println!(
                            "[ip_blocklist] antibots_auto: {} banned address(es)",
                            nets.len()
                        );
                        last = nets.len();
                    }
                    store.store(Arc::new(nets));
                    merge();
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                }
            });
        }
    }
    if !config.ip_blocklists.is_empty() {
        let bl_config = Arc::clone(&config);
        let bl_store = Arc::clone(&bl_sources);
        let bl_merge = merge_blocklists.clone();
        tokio::spawn(async move {
            let fresh = crate::network::ipblocklist::refresh_all(&bl_config).await;
            println!(
                "[ip_blocklist] loaded {} entr(y/ies) from {} source(s)",
                fresh.len(),
                bl_config.ip_blocklists.len()
            );
            bl_store.store(Arc::new(fresh));
            bl_merge();

            if bl_config.ip_blocklist_refresh_interval_secs == 0 {
                return;
            }
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(
                bl_config.ip_blocklist_refresh_interval_secs,
            ));
            ticker.tick().await; // initial load above already covered the first fetch
            loop {
                ticker.tick().await;
                let fresh = crate::network::ipblocklist::refresh_all(&bl_config).await;
                println!("[ip_blocklist] refreshed: {} entr(y/ies)", fresh.len());
                bl_store.store(Arc::new(fresh));
                bl_merge();
            }
        });
    }

    let redirect_protect_url_ips: crate::config::config::UrlIpLists = Arc::new(DashMap::new());
    let any_redirect_protect_urls = routes.routes.iter().any(|r| {
        r.redirect_protect
            .as_ref()
            .is_some_and(|rp| rp.allow_url_ips.is_some() || rp.deny_url_ips.is_some())
    });
    if any_redirect_protect_urls {
        let rp_config = Arc::clone(&config);
        let rp_routes = Arc::clone(&routes);
        let rp_store = Arc::clone(&redirect_protect_url_ips);
        tokio::spawn(async move {
            network::ipblocklist::refresh_redirect_protect_urls(&rp_routes.routes, &rp_store).await;
            println!(
                "[redirect_protect] loaded url-fetched allow/deny lists for {} route(s)",
                rp_store.len()
            );

            if rp_config.redirect_protect_refresh_interval_secs == 0 {
                return;
            }
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(
                rp_config.redirect_protect_refresh_interval_secs,
            ));
            ticker.tick().await; // initial load above already covered the first fetch
            loop {
                ticker.tick().await;
                network::ipblocklist::refresh_redirect_protect_urls(&rp_routes.routes, &rp_store)
                    .await;
                println!(
                    "[redirect_protect] refreshed url-fetched allow/deny lists for {} route(s)",
                    rp_store.len()
                );
            }
        });
    }

    let state = web::Data::new(AppState {
        config: Arc::clone(&config),
        routes: Arc::clone(&routes),
        counter: counter_token,
        revoked_tokens,
        stats,
        ip_blocklist,
        redirect_protect_url_ips,
        otp_overrides: Arc::new(DashMap::new()),
        password_overrides: Arc::new(DashMap::new()),
        must_change_overrides: Arc::new(DashMap::new()),
    });

    // Local-only Unix socket for `proxyauth stats` to read live stats
    // directly, without an HTTPS round-trip or the admin token —
    // RequestStats/CounterToken are in-process memory with no other
    // way for the separate, short-lived CLI process to reach them.
    // Bound here, while still root (matching the ACME port-80
    // listener's own reasoning) so it can chown the socket to
    // run_user before the privilege drop further down.
    {
        let stats_clone = Arc::clone(&state.stats);
        let counter_clone = Arc::clone(&state.counter);
        let run_user = config.effective_run_user().to_string();
        let run_group = config.effective_run_group().map(str::to_string);
        tokio::spawn(async move {
            let socket_path = std::path::Path::new(network::stats::STATS_SOCKET_PATH);
            if let Err(e) = network::stats::spawn_stats_socket(
                stats_clone,
                counter_clone,
                socket_path,
                &run_user,
                run_group.as_deref(),
            )
            .await
            {
                error!("stats socket ({}) stopped: {e}", socket_path.display());
            }
        });
    }

    // Builds the process-wide token vault from the operator secret and
    // the build constants. Must happen before any request is served: a
    // missing vault is a startup-ordering bug, and failing here beats
    // discovering it on the first login.
    if let Err(e) = token_vault::init(&config) {
        eprintln!("fatal: cannot initialise the token vault: {e}");
        std::process::exit(1);
    }

    // logs
    fn init_logging(config: &AppConfig) {
        let logs = config
            .log
            .get("type")
            .map(|v| v.trim_matches('"'))
            .unwrap_or("local");

        let env_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("proxyauth=trace"))
            .add_directive("hyper=warn".parse().unwrap())
            .add_directive("hyper_util=warn".parse().unwrap());

        let base_registry = Registry::default().with(env_filter);

        match logs {
            "loki" => {
                let host = match config.log.get("host") {
                    Some(h) => h,
                    None => {
                        eprintln!("loki log type requires a 'host' entry in config.json");
                        process::exit(1);
                    }
                };
                let url = match Url::parse(host) {
                    Ok(u) => u,
                    Err(e) => {
                        eprintln!("Invalid Loki URL '{host}' in config.json: {e}");
                        process::exit(1);
                    }
                };

                let (loki_layer, task) = match tracing_loki::builder()
                    .label("app", "proxyauth")
                    .expect("builder failed")
                    .extra_field("pid", format!("{}", process::id()))
                    .expect("extra_field failed")
                    .build_url(url)
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("Invalid Loki configuration (host '{host}'): {e}");
                        process::exit(1);
                    }
                };

                let loki_filter = tracing_subscriber::filter::filter_fn(|meta| {
                    meta.target().starts_with("proxyauth")
                });

                let fmt_layer = fmt::Layer::new()
                    .with_timer(LocalTime)
                    .with_filter(loki_filter);

                base_registry
                    .with(loki_layer.with_filter(LevelFilter::INFO))
                    .with(fmt_layer)
                    .init();

                tokio::spawn(task);
            }

            "http" => {
                // Bounded on purpose: if the collector ever falls
                // behind, excess lines are dropped (see
                // logs::ChannelWriter) instead of queueing without
                // limit. 10k lines is far beyond any realistic
                // burst between two collector wakes.
                let (tx, rx) = tokio::sync::mpsc::channel::<String>(10_000);

                let max_logs = match config.log.get("write_max_logs") {
                    None => {
                        eprintln!("http log type requires a 'write_max_logs' entry in config.json");
                        process::exit(1);
                    }
                    Some(v) => match v.parse::<usize>() {
                        Ok(n) => n,
                        Err(_) => {
                            eprintln!("Invalid write_max_logs '{v}' in config.json: not a number");
                            process::exit(1);
                        }
                    },
                };

                if max_logs >= 100_000 {
                    eprintln!("write_max_logs must be < 100000");
                    process::exit(1);
                }

                let fmt_layer =
                    fmt::Layer::new()
                        .with_timer(LocalTime)
                        .with_writer(ChannelLogWriter {
                            sender: tx.clone().into(),
                        });

                base_registry.with(fmt_layer).init();

                tokio::spawn(log_collector(rx, max_logs));
            }

            "disabled" => {}

            _ => {
                // "local" (the default): writes directly to
                // /var/log/proxyauth/proxyauth.log via
                // `logs::ProxyAuthFileMakeWriter`, rather than the
                // implicit stdout default — so where these lines end
                // up doesn't depend on how the process happens to be
                // launched (an init script redirecting stdout, or not).
                //
                // Excludes the access-log target: those lines already
                // have their own destination (`access.log`, or a
                // per-vhost/route override) written directly by
                // `network::accesslog::VhostLogWriter` — without this
                // filter they'd *also* land here via the same
                // `info!(target: "proxyauth::access", ...)` call,
                // duplicating every request into both files instead of
                // keeping "requests" and "everything else" separate,
                // as intended.
                let local_filter = tracing_subscriber::filter::filter_fn(|meta| {
                    meta.target() != "proxyauth::access"
                });

                let fmt_layer = fmt::Layer::new()
                    .with_timer(LocalTime)
                    .with_writer(crate::logs::ProxyAuthFileMakeWriter)
                    .with_filter(local_filter);

                base_registry.with(fmt_layer).init();

                tokio::spawn(crate::logs::spawn_proxyauth_log_flusher(
                    config.logging.flush_interval_ms,
                ));
            }
        }
    }

    init_logging(&config);

    // Compiles the access-log format once, and starts the /proc
    // sampler only if that format actually uses [cpu-usage] or
    // [memory-usage]. Must run after init_logging so the tracing
    // subscriber the access log writes through already exists.
    accesslog::init(&config);

    // OIDC provider signing key — only generated/loaded if at least
    // one vhost actually declares `oidc:`. Skipping this entirely for
    // instances that don't use the feature avoids creating
    // /etc/proxyauth/oidc and a signing key nothing will ever read.
    if routes.routes.iter().any(|r| r.oidc.is_some()) {
        proto::oidc_provider::jwt::init_signing_key()
            .map_err(|e| format!("Failed to initialize OIDC provider signing key: {e}"))?;
    }

    // load SMTP template if smtp use
    if let Some(smtp_cfg) = &config.smtp {
        ensure_reset_template_exists()?;
        SmtpClient::new(smtp_cfg)?;
    } else {
        println!("SMTP not configured, skipping email setup.");
    }

    // check keystore if exist
    match decrypt_keystore(None) {
        Ok(Some(message)) => {
            let _ = update_build_info(&message);
            println!("Load keystore successfull from /etc/proxyauth/import/data.gpg");
        }
        Ok(None) => {}
        Err(err) => warn!("Failed to decrypt keystore: {:?}", err),
    }

    // Old rate limit location: it now lives in routes.yml,
    // per vhost. Signal it rather than ignoring it silently.
    if let Ok(raw) = fs::read_to_string("/etc/proxyauth/config/config.json")
        && (raw.contains("\"ratelimit_auth\"") || raw.contains("\"ratelimit_proxy\""))
    {
        eprintln!(
            "warning: config.json: `ratelimit_auth`/`ratelimit_proxy` are no longer read — rate limiting is now configured per vhost with a `ratelimit:` block in routes.yml (see network/ratelimit.rs); remove them from config.json"
        );
    }

    // Rate limiters, built once and shared by all
    // instances and all their workers: a single counter per vhost,
    // regardless of `num_instances`.
    let limiters = match RateLimiters::from_routes(&routes.routes) {
        Ok(l) => Arc::new(l),
        Err(e) => {
            eprintln!("{e}");
            process::exit(1);
        }
    };
    limiters.spawn_purge(Duration::from_secs(60));
    let ratelimit_summary = RateLimiters::describe(&routes.routes);

    // Ports to open: the one from config.json + the `port` of each vhost,
    // on each of the `host` addresses from config.json.
    let plan = ListenPlan::build(&routes.routes, config.port);
    let bind_addrs = config.bind_addresses();
    let addrs: Vec<(String, u16)> = plan
        .ports
        .iter()
        .flat_map(|&port| {
            bind_addrs
                .iter()
                .map(move |h| (socket_addr_string(h, port), port))
        })
        .collect();

    for (a, _) in &addrs {
        wait_for_port(a, 5, Duration::from_secs(2)).await;
    }

    let num_instances = config.num_instances;
    let mut server_futures = Vec::new();

    print_launcher(
        &ratelimit_summary,
        VERSION,
        config.worker,
        &addrs
            .iter()
            .map(|(a, _)| a.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        ID,
    );

    for _instance_id in 0..num_instances {
        let mut listener = Vec::with_capacity(addrs.len());
        for (a, port) in &addrs {
            listener.push((
                create_listener(a, 0, 0, config.socket_listen.try_into().unwrap()).await?,
                *port,
            ));
        }

        let state_cloned = state.clone();
        let limiters = limiters.clone();
        let server = bind_server(
            move || build_app!(state_cloned, limiters),
            listener,
            &plan,
            &config,
            &routes.routes,
        )?;

        server_futures.push(tokio::spawn(async move {
            let result = server.await;
            if let Err(ref e) = result {
                error!("Server instance terminated with error: {}", e);
            }
            result
        }));
    }

    // Bound before privileges are dropped below — port 80 needs root,
    // same reasoning as the main listener(s) above. A no-op (returns
    // immediately) unless tls: true and at least one route has
    // certbot_renew: true.
    spawn_acme_http01_listener(&config, &routes, &mut server_futures).await;

    // Every listener is bound and every TLS certificate (default +
    // per-vhost) is already loaded into the running server instances
    // above — nothing left needs root. Fix up ownership of anything
    // that might have just been created while still root (fresh
    // config.json/routes.yml/certs on a true first run), then drop to
    // the configured `run_user`/`run_group` (defaults to
    // `proxyauth`/its own group; set to e.g. `www-data` in
    // config.json to inherit that account's read access to files
    // instead of changing those files' permissions) before falling
    // into the loop below that actually waits on (and, via the
    // spawned tasks above, processes) real client connections.
    // `setuid`/`setgid` change credentials for the whole process
    // (every tokio worker thread), not just this one, so this covers
    // every request handled from this point on.
    def_config::reassert_ownership(config.effective_run_user(), config.effective_run_group());
    let _ = def_config::switch_to_user_and_group(
        config.effective_run_user(),
        config.effective_run_group(),
    );
    def_config::ensure_running_as(config.effective_run_user());

    let results = join_all(server_futures).await;
    // Anti-bot: bans and detections kept for the next
    // startup (`ban.store`).
    network::antibot::save_all_stores();
    for r in results {
        match r {
            Ok(Err(e)) => error!("Server exited with error: {}", e),
            Err(e) => error!("Server task panicked: {}", e),
            Ok(Ok(())) => {}
        }
    }

    // Every server future above has resolved — hyper_web's graceful
    // shutdown (built in, triggered by SIGTERM/SIGINT) already drained
    // in-flight requests by this point. One last flush so any
    // per-vhost/route log line written just before exit isn't left
    // sitting in a BufWriter that's about to be dropped without ever
    // reaching disk.
    accesslog::flush_vhost_writers();
    logs::flush_proxyauth_log();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;
    use std::thread;
    use std::time::Duration;

    #[cfg(not(feature = "jemalloc"))]
    #[test]
    fn purge_delay_reaches_mimalloc() {
        let before = unsafe { libmimalloc_sys::mi_option_get(MI_OPTION_PURGE_DELAY) };
        if std::env::var_os("MIMALLOC_PURGE_DELAY").is_none() {
            // Good target option: the documented default of mimalloc v3.
            assert_eq!(before, 1000, "index 15 must be mimalloc's purge_delay");
        }
        apply_purge_delay(Some(0.25));
        assert_eq!(
            unsafe { libmimalloc_sys::mi_option_get(MI_OPTION_PURGE_DELAY) },
            250
        );
        apply_purge_delay(Some(0.0));
        assert_eq!(
            unsafe { libmimalloc_sys::mi_option_get(MI_OPTION_PURGE_DELAY) },
            0
        );
        apply_purge_delay(Some(-1.0)); // rejected: value unchanged
        assert_eq!(
            unsafe { libmimalloc_sys::mi_option_get(MI_OPTION_PURGE_DELAY) },
            0
        );
        unsafe { libmimalloc_sys::mi_option_set(MI_OPTION_PURGE_DELAY, before) };
    }

    #[cfg(feature = "jemalloc")]
    #[test]
    fn purge_delay_reaches_jemalloc() {
        let read = |name: &[u8]| unsafe { tikv_jemalloc_ctl::raw::read::<isize>(name) }.unwrap();
        apply_purge_delay(Some(0.25));
        assert_eq!(read(b"arenas.dirty_decay_ms\0"), 250);
        assert_eq!(read(b"arenas.muzzy_decay_ms\0"), 250);
        apply_purge_delay(Some(0.0));
        assert_eq!(read(b"arenas.dirty_decay_ms\0"), 0);
        apply_purge_delay(Some(-1.0)); // rejected: value unchanged
        assert_eq!(read(b"arenas.dirty_decay_ms\0"), 0);
    }

    #[test]
    fn print_launcher_variants_do_not_panic() {
        print_launcher(&[], "0.0.0-test", 4, "127.0.0.1:1234", ID);
        print_launcher(
            &["ratelimit app.example.com: 5/s burst 5".to_string()],
            "0.0.0-test",
            4,
            "127.0.0.1:1234",
            ID,
        );
    }

    #[tokio::test]
    async fn create_listener_ipv4_accepts_connection() {
        let listener = create_listener("127.0.0.1:0", 64 * 1024, 64 * 1024, 128)
            .await
            .expect("failed to create IPv4 listener");

        let addr = listener.local_addr().expect("no local addr");
        assert_ne!(addr.port(), 0, "port should be assigned");

        let t = thread::spawn(move || {
            let (_sock, _peer) = listener.accept().expect("accept failed");
        });

        thread::sleep(Duration::from_millis(50));

        let _stream = TcpStream::connect(addr).expect("connect failed");

        t.join().expect("accept thread panicked");
    }

    #[tokio::test]
    async fn create_listener_ipv6_accepts_connection_if_available() {
        match create_listener("[::1]:0", 64 * 1024, 64 * 1024, 128).await {
            Ok(listener) => {
                let addr = listener.local_addr().expect("no local addr (v6)");
                assert_ne!(addr.port(), 0, "port should be assigned (v6)");

                let t = thread::spawn(move || {
                    let _ = listener.accept();
                });

                thread::sleep(Duration::from_millis(50));

                let _ = TcpStream::connect(addr);
                let _ = t.join();
            }
            Err(_e) => {}
        }
    }

    #[tokio::test]
    async fn wait_for_port_succeeds_on_free_port() {
        wait_for_port("127.0.0.1:0", 3, Duration::from_millis(100)).await;
    }
}
