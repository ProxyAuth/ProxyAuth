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
use chrono::Local;
use config::config::{AppConfig, AppState, RouteConfig, load_config};
use config::def_config;
use dashmap::DashMap;
use futures_util::future::join_all;
use logs::{ChannelLogWriter, get_logs, log_collector};
use network::ratelimit::{RateLimiters, VhostRateLimit};
use network::vhost_listen::{ListenPlan, VhostListenGuard};
pub use stats::tokencount::CounterToken;
use std::{fs, process, sync::Arc, time::Duration};
use tls::bind_server;
use tokio::sync::mpsc::unbounded_channel;
use tracing::info;
use tracing::{error, warn};
use tracing_loki::url::Url;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::{EnvFilter, Registry, fmt, layer::SubscriberExt, util::SubscriberInitExt};

use super::allocator::{apply_purge_delay, set_allocator_purge_delay_ms, ALLOCATOR, VERSION, ID};
use super::launcher::{print_launcher, socket_addr_string};
use super::listener::{create_listener, acme_http01_responder, spawn_acme_http01_listener, wait_for_port};

macro_rules! build_app {
    ($state:expr, $limiters:expr) => {{
        let state = $state.clone();
        App::new()
            .app_data(state.clone())
            .app_data(web::PayloadConfig::new(state.config.max_body_size))
            // Ordre voulu : le dernier `wrap` enregistré est le plus
            // extérieur. De l'intérieur vers l'extérieur :
            // * VhostRateLimit — limite de débit du vhost/de la route
            //   (`ratelimit:` dans routes.yml), avant tout handler, y
            //   compris /auth ;
            // * VhostListenGuard — le vhost est-il servi sur ce port et
            //   dans ce protocole ? (421 / 505 sinon) ;
            // * CORS, puis Compress ;
            // * AccessLogger, le plus extérieur, pour journaliser le statut
            //   final de *toute* requête, 421/429/505 compris, avec la
            //   taille réellement envoyée (compressée).
            // Anti-bot (`antibot:`) : à l'intérieur du rate limit, qui
            // protège donc aussi la page de vérification et sa réponse.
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
            // En-têtes de sécurité automatiques (`discovery-csp`), sur les
            // réponses HTTPS — y compris 421/429/505 produits plus bas.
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

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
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

    // Limite de fichiers ouverts : 1024 par défaut sous Linux, soit un
    // plafond d'environ 1000 connexions simultanées. Relevée ici, tant
    // que le processus est encore root (la limite survit à l'abandon
    // des droits) — voir network::fdlimit.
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

    // Le noyau plafonne silencieusement la file d'attente de `listen()`
    // à `net.core.somaxconn`.
    if let Some(somaxconn) = fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        if somaxconn < config.socket_listen {
            eprintln!(
                "warning: socket_listen is {} but net.core.somaxconn is {somaxconn}: the kernel caps the accept queue at {somaxconn}; raise it with `sysctl -w net.core.somaxconn={}`",
                config.socket_listen, config.socket_listen
            );
        }
    }

    // Keys nothing reads are ignored by the parser; say so, instead of
    // letting a misspelt setting silently do nothing.
    if let Ok(raw) = fs::read_to_string("/etc/proxyauth/config/config.json") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) {
            for unknown in config::unknown_keys::check_app_config(&value, &config) {
                eprintln!("warning: {unknown}");
                warn!("{unknown}");
            }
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

    // Pools de connexions vers les backends : un par worker, d'où le
    // partage de `max_idle_per_host` entre tous les workers.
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

    // Caches internes (désactivés par défaut) : globaux et par vhost.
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
    // Deux parts, fusionnées dans `ip_blocklist` : les sources
    // `ip_blocklists`, et (`antibots_auto`) les fichiers `ban.export` de
    // l'anti-bot, relus toutes les 15 s.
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
                                        l.parse::<crate::network::ipnet::IpNet>().ok().or_else(|| {
                                            l.parse::<std::net::IpAddr>()
                                                .ok()
                                                .map(crate::network::ipnet::IpNet::from)
                                        })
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

    let redirect_protect_url_ips: Arc<DashMap<String, (Vec<crate::network::ipnet::IpNet>, Vec<crate::network::ipnet::IpNet>)>> =
        Arc::new(DashMap::new());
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
                let host = config.log.get("host").expect("Missing Loki host config");
                let url = Url::parse(host).expect("Invalid Loki URL");

                let (loki_layer, task) = tracing_loki::builder()
                    .label("app", "proxyauth")
                    .expect("builder failed")
                    .extra_field("pid", format!("{}", process::id()))
                    .expect("extra_field failed")
                    .build_url(url)
                    .expect("build_url failed");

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
                let (tx, rx) = unbounded_channel::<String>();

                let max_logs = config
                    .log
                    .get("write_max_logs")
                    .and_then(|v| v.parse::<usize>().ok())
                    .expect("Invalid write_max_logs");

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

    // Ancien emplacement du rate limit : il vit désormais dans routes.yml,
    // par vhost. Le signaler plutôt que de l'ignorer en silence.
    if let Ok(raw) = fs::read_to_string("/etc/proxyauth/config/config.json") {
        if raw.contains("\"ratelimit_auth\"") || raw.contains("\"ratelimit_proxy\"") {
            eprintln!(
                "warning: config.json: `ratelimit_auth`/`ratelimit_proxy` are no longer read — rate limiting is now configured per vhost with a `ratelimit:` block in routes.yml (see network/ratelimit.rs); remove them from config.json"
            );
        }
    }

    // Limiteurs de débit, construits une seule fois et partagés par toutes
    // les instances et tous leurs workers : un seul compteur par vhost,
    // quel que soit `num_instances`.
    let limiters = match RateLimiters::from_routes(&routes.routes) {
        Ok(l) => Arc::new(l),
        Err(e) => {
            eprintln!("{e}");
            process::exit(1);
        }
    };
    limiters.spawn_purge(Duration::from_secs(60));
    let ratelimit_summary = RateLimiters::describe(&routes.routes);

    // Ports à ouvrir : celui de config.json + le `port` de chaque vhost,
    // sur chacune des adresses `host` de config.json.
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
    // Anti-bot : bannissements et détections gardés pour le prochain
    // démarrage (`ban.store`).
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
            // Bonne option visée : le défaut documenté de mimalloc v3.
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
        apply_purge_delay(Some(-1.0)); // refusé : valeur inchangée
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
        apply_purge_delay(Some(-1.0)); // refusé : valeur inchangée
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
