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

use crate::hyper_web::{App, http::Method, web};
use config::config::{AppConfig, AppState, RouteConfig, load_config};
use socket2::{Domain, Protocol, Socket, Type};
use std::{fs, process, sync::Arc, time::Duration};
use tracing::info;
use tracing::{error, warn};

use super::launcher::socket_addr_string;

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
    // Hérité par les connexions acceptées sous Linux.
    socket.set_nodelay(true)?;
    // 0 = laisser le noyau dimensionner les tampons. Fixer SO_SNDBUF /
    // SO_RCVBUF désactive l'auto-dimensionnement TCP (tcp_moderate_rcvbuf)
    // pour toutes les connexions acceptées : avec 64 Kio, une connexion
    // vers un client à 50 ms plafonnait vers 1 Mo/s, quel que soit le lien.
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
    if req.method() == crate::hyper_web::http::Method::GET {
        if let Some(token) = crate::acme::challenge::extract_token(req.path()) {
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
    }

    let host = crate::network::proxy::normalize_host(&req.connection_info().host().to_string());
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
