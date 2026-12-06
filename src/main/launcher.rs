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


use super::allocator::ALLOCATOR;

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
