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

//! Centralized access logging.
//!
//! # Why this exists
//!
//! Before this module, "the access log" was a handful of `info!` calls
//! scattered at the *end* of `proxy_with_proxy` / `proxy_without_proxy`,
//! plus a few ad-hoc lines on some (not all) of the early-return paths.
//! That design has three structural problems, all of which this module
//! is meant to fix:
//!
//! 1. **A log line is only reached if the handler runs to completion.**
//!    Every early `return` before those calls — CORS preflight, the
//!    `ip_blocklist` 403, `allow_ips`/`deny_ips` 403, static-route
//!    405/401, the session-cookie landing-page shortcut, the `/` login
//!    redirect, upstream timeouts, body-read errors — produced no
//!    access-log line at all. Anything returning `Err(actix::Error)`
//!    (the `error::ErrorInternalServerError(...)` paths) skipped it
//!    twice over.
//!
//! 2. **Whole handlers were never covered.** `/auth`, `/logout`,
//!    `/reset-password`, `/adm/*` are registered as their own services
//!    in `build_app!`, so they never enter `global_proxy` and were
//!    invisible to the access log — including failed logins.
//!
//! 3. **Static routes were never logged**, success or failure.
//!
//! Adding a fourth logger next to the other three would not have fixed
//! any of that. Instead, logging now lives in **one middleware wrapped
//! around the whole `App`**, so it observes the final status of every
//! request no matter which service produced it, including responses
//! synthesized by other middleware (the 429 from `actix-governor`) and
//! errors converted by actix itself.
//!
//! # Cost on the hot path
//!
//! The format string is parsed **once**, at startup, into a
//! `Vec<Segment>` (see `compile_format`). Per request the middleware
//! does: one `Instant::now()`, a handful of header lookups, and one
//! `String` build. Nothing is parsed, no regex runs, no lock is taken
//! (the `tracing` subscriber owns its own writer synchronization).
//!
//! `[cpu-usage]`/`[memory-usage]` are *sampled by a background ticker*
//! into two atomics and read with a `Relaxed` load — reading
//! `/proc/self/stat` on every request would put a syscall and a file
//! parse on the critical path. The ticker is only spawned when the
//! configured format actually references one of those two placeholders.

use crate::AppState;
use crate::config::config::AppConfig;
use crate::config::logging::LOG_DIR;
use crate::hyper_web::body::BodySize;
use crate::hyper_web::dev::{Middleware, Next, ServiceFuture, ServiceRequest, ServiceResponse};
use crate::hyper_web::http::header;
use crate::hyper_web::{HttpRequest, web};
use crate::network::proxy::client_ip;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tracing::info;

// ─────────────────────────────────────────────────────────────────────
// Per-request context handed from the handlers to this middleware
// ─────────────────────────────────────────────────────────────────────

/// Written into the request's extensions by `global_proxy` (and the
/// proxy handlers) so the middleware can resolve **route-level** log
/// settings and render `[username]`/`[route]` without redoing the
/// route match itself.
///
/// Absent for anything that never reaches `global_proxy` (`/auth`,
/// `/adm/*`, a 404 with no matching route, a request rejected by an
/// outer middleware) — in that case only the global and per-vhost
/// settings apply, which is the correct fallback: a request that never
/// matched a route can't be governed by a route's `log:` flag.
#[derive(Clone, Default)]
pub struct LogContext {
    /// Index into `AppState.routes.routes` of the matched route.
    pub route_idx: Option<usize>,
    pub username: Option<String>,
    pub token_id: Option<String>,
    /// Optional error detail string set by handlers when a request
    /// results in an error response (4xx/5xx). Rendered as
    /// `[error_detail]` in the access log format.
    pub error_detail: Option<String>,
}

impl LogContext {
    /// Records the matched route on the request. Kept in its own
    /// function so the `RefMut` from `extensions_mut()` is dropped
    /// before the caller's next `.await` — holding it across an await
    /// point would panic on the next borrow.
    pub fn set_route(req: &HttpRequest, idx: usize) {
        let mut ext = req.extensions_mut();
        match ext.get_mut::<LogContext>() {
            Some(ctx) => ctx.route_idx = Some(idx),
            None => {
                ext.insert(LogContext {
                    route_idx: Some(idx),
                    ..Default::default()
                });
            }
        }
    }

    /// Records the authenticated identity, once the handler has one.
    /// Empty strings (the "no login required" sentinel the proxy
    /// handlers use) are stored as `None` so the formatter renders `-`
    /// rather than a blank field.
    pub fn set_user(req: &HttpRequest, username: &str, token_id: &str) {
        let mut ext = req.extensions_mut();
        let entry = ext.get_mut::<LogContext>();
        // PERF: only materialize the identity strings when the access-log
        // format actually renders [username]/[token_id]. Nothing outside
        // the formatter (`emit`) reads them, so formats without those
        // fields skip two String allocations per request.
        //
        // Before `init()` compiles the format (tests, early startup) there
        // is no compiled format to gate against — store unconditionally so
        // the context stays correct; production always inits first, so the
        // gating still applies on the hot path.
        let (u, t) = match REQUIRED.get() {
            None => (
                (!username.is_empty()).then(|| username.to_string()),
                (!token_id.is_empty()).then(|| token_id.to_string()),
            ),
            Some(fields) => (
                (fields.username && !username.is_empty()).then(|| username.to_string()),
                (fields.token_id && !token_id.is_empty()).then(|| token_id.to_string()),
            ),
        };
        match entry {
            Some(ctx) => {
                ctx.username = u;
                ctx.token_id = t;
            }
            None => {
                ext.insert(LogContext {
                    route_idx: None,
                    username: u,
                    token_id: t,
                    ..Default::default()
                });
            }
        }
    }

    /// Records an error detail string for the access log.
    pub fn set_error_detail(req: &HttpRequest, detail: &str) {
        let mut ext = req.extensions_mut();
        match ext.get_mut::<LogContext>() {
            Some(ctx) => ctx.error_detail = Some(detail.to_string()),
            None => {
                ext.insert(LogContext {
                    error_detail: Some(detail.to_string()),
                    ..Default::default()
                });
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// Format compilation
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Vhost,
    Ip,
    Path,
    Method,
    Status,
    Length,
    UserAgent,
    XForwardedFor,
    Host,
    Protocol,
    Query,
    Referer,
    RequestTime,
    RequestTimeNs,
    CpuUsage,
    MemoryUsage,
    Username,
    TokenId,
    Route,
    Time,
    ErrorDetail,
    GeoAsn,
    GeoAsnName,
    GeoCity,
    GeoCountry,
    GeoHostname,
}

impl Field {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "vhost" => Field::Vhost,
            "ip" => Field::Ip,
            "path" => Field::Path,
            "method" => Field::Method,
            "status" => Field::Status,
            "length" => Field::Length,
            "user-agent" | "user_agent" => Field::UserAgent,
            "x-forwarded-for" | "x_forwarded_for" => Field::XForwardedFor,
            "host" => Field::Host,
            "protocol" => Field::Protocol,
            "query" => Field::Query,
            "referer" | "referrer" => Field::Referer,
            "request-time" | "request_time" => Field::RequestTime,
            "request-time-ns" | "request_time_ns" => Field::RequestTimeNs,
            "cpu-usage" | "cpu_usage" => Field::CpuUsage,
            "memory-usage" | "memory_usage" => Field::MemoryUsage,
            "username" | "user" => Field::Username,
            "token-id" | "tid" => Field::TokenId,
            "route" => Field::Route,
            "time" | "timestamp" => Field::Time,
            "error_detail" | "error-detail" | "error" => Field::ErrorDetail,
            "geo_asn" | "geo-asn" => Field::GeoAsn,
            "geo_asn_name" | "geo-asn-name" => Field::GeoAsnName,
            "geo_city" | "geo-city" => Field::GeoCity,
            "geo_country" | "geo-country" => Field::GeoCountry,
            "geoip_hostname" | "geoip-hostname" => Field::GeoHostname,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub enum Segment {
    Literal(String),
    Field(Field),
}

/// Splits a format string into literals and placeholders, once.
///
/// An unrecognized `[name]` is deliberately **kept verbatim as a
/// literal** rather than dropped or rejected: a typo'd placeholder then
/// shows up plainly in the log output (`[stauts]`), which is far easier
/// to notice and fix than a silently missing column, and it also means
/// a format containing literal square brackets still round-trips.
pub fn compile_format(fmt: &str) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    let mut literal = String::new();
    let bytes = fmt.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'['
            && let Some(rel_end) = fmt[i + 1..].find(']')
        {
            let name = &fmt[i + 1..i + 1 + rel_end];
            if let Some(field) = Field::from_name(&name.to_ascii_lowercase()) {
                if !literal.is_empty() {
                    out.push(Segment::Literal(std::mem::take(&mut literal)));
                }
                out.push(Segment::Field(field));
                i += rel_end + 2;
                continue;
            }
        }
        // Push one char (not one byte) so multi-byte UTF-8 separators
        // in a custom format survive intact.
        let ch = fmt[i..].chars().next().unwrap();
        literal.push(ch);
        i += ch.len_utf8();
    }

    if !literal.is_empty() {
        out.push(Segment::Literal(literal));
    }
    out
}

/// Compiled once at startup by `init`, read by every worker.
static FORMAT: OnceLock<Vec<Segment>> = OnceLock::new();

/// Per-vhost log-file writers, initialized once at startup.
static VHOST_WRITERS: OnceLock<VhostLogWriter> = OnceLock::new();

/// Bit-flags of fields actually present in the compiled format,
/// computed once at startup so the middleware can skip capturing
/// data that would never be rendered.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequiredFields {
    pub ip: bool,
    pub user_agent: bool,
    pub xff: bool,
    pub referer: bool,
    pub query: bool,
    pub protocol: bool,
    pub host: bool,
    pub cpu_usage: bool,
    pub memory_usage: bool,
    /// True when any `[geo_*]` field is present in the compiled format;
    /// gates the per-request GeoIP lookup in `emit`.
    pub geo: bool,
    /// True when the format renders `[username]` / `[token_id]`.
    /// Gates the per-request identity String allocations in `set_user`:
    /// both fields are consumed solely by the log formatter, so a format
    /// without them pays zero allocation per request.
    pub username: bool,
    pub token_id: bool,
}

static REQUIRED: OnceLock<RequiredFields> = OnceLock::new();

pub fn required_fields() -> RequiredFields {
    REQUIRED.get().copied().unwrap_or_default()
}

fn format_segments() -> &'static [Segment] {
    FORMAT.get().map(|v| v.as_slice()).unwrap_or(&[])
}

// ─────────────────────────────────────────────────────────────────────
// CPU / memory sampling
// ─────────────────────────────────────────────────────────────────────

/// Process CPU usage over the last sampling interval, in per-mille
/// (1000 = one core fully busy). Written by the ticker, read with a
/// `Relaxed` load on the request path.
static CPU_PERMILLE: AtomicU64 = AtomicU64::new(0);
/// Resident set size in KiB, same lifecycle as `CPU_PERMILLE`.
static MEM_KIB: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "linux")]
fn read_proc_sample() -> Option<(u64, u64)> {
    // utime + stime, in clock ticks: fields 14 and 15 of
    // /proc/self/stat. The comm field (2) may itself contain spaces
    // and parentheses, so split after the last ')' rather than
    // whitespace-splitting the whole line.
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_comm = &stat[stat.rfind(')')? + 1..];
    let mut it = after_comm.split_whitespace();
    // after_comm starts at field 3 (state), so utime is the 12th token.
    let utime: u64 = it.nth(11)?.parse().ok()?;
    let stime: u64 = it.next()?.parse().ok()?;

    // Field 2 of /proc/self/statm is the resident set size in pages.
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;

    Some((utime + stime, rss_pages))
}

#[cfg(not(target_os = "linux"))]
fn read_proc_sample() -> Option<(u64, u64)> {
    None
}

/// Samples `/proc/self/{stat,statm}` on a fixed interval and publishes
/// the result into the two atomics above. Spawned only when the
/// configured format actually uses `[cpu-usage]` or `[memory-usage]`.
async fn resource_sampler(interval_secs: u64) {
    // sysconf(_SC_CLK_TCK) is 100 on every mainstream Linux build; the
    // kernel's USER_HZ is fixed at 100 regardless of CONFIG_HZ, so this
    // doesn't need libc.
    const CLK_TCK: u64 = 100;
    let page_kib: u64 = 4; // 4 KiB pages; see the note in `init`.

    let mut last_ticks = read_proc_sample().map(|(t, _)| t).unwrap_or(0);
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
    ticker.tick().await;

    loop {
        ticker.tick().await;
        let Some((ticks, rss_pages)) = read_proc_sample() else {
            continue;
        };
        let delta = ticks.saturating_sub(last_ticks);
        last_ticks = ticks;

        // delta ticks over `interval_secs` seconds, as per-mille of one
        // core: (delta / CLK_TCK) / interval * 1000.
        let permille = delta.saturating_mul(1000) / (CLK_TCK * interval_secs).max(1);
        CPU_PERMILLE.store(permille, Ordering::Relaxed);
        MEM_KIB.store(rss_pages.saturating_mul(page_kib), Ordering::Relaxed);
    }
}

fn fmt_cpu(out: &mut String) {
    let permille = CPU_PERMILLE.load(Ordering::Relaxed);
    out.push_str(&format!("{}.{}%", permille / 10, permille % 10));
}

fn fmt_mem(out: &mut String) {
    let kib = MEM_KIB.load(Ordering::Relaxed);
    if kib >= 1024 {
        out.push_str(&format!("{}.{}MB", kib / 1024, (kib % 1024) * 10 / 1024));
    } else {
        out.push_str(&format!("{}KB", kib));
    }
}

// ─────────────────────────────────────────────────────────────────────
// Per-vhost log-file writers
// ─────────────────────────────────────────────────────────────────────

/// Thread-safe, per-vhost file writer.
///
/// PERF — designed for several dozen workers each logging tens of
/// thousands of requests per second:
///
/// * each file has a **per-thread** buffer ("shard"), with its own file
///   descriptor opened with `O_APPEND`. Before, a single
///   `Mutex<BufWriter>` per file was shared by all workers, and the disk
///   write (`write(2)`, every ~8 Kio) happened while holding it: all the
///   server's requests serialized on that lock, capping throughput
///   regardless of the number of cores. Each shard lock is now only
///   contended by the periodic flusher;
/// * whole lines (`\n` included) are written in a single call: an
///   `O_APPEND` `write(2)` on a regular file does not interleave with
///   that of another descriptor, so the lines of two threads never mix
///   (the order between threads may, however, vary by a few milliseconds
///   — each line's timestamp is authoritative);
/// * each thread keeps a local name → file cache: no global `RwLock`, no
///   path allocation per request.
pub struct VhostLogWriter {
    files: std::sync::RwLock<HashMap<String, std::sync::Arc<ShardedFile>>>,
}

/// A log file and its per-thread buffers, opened on demand.
struct ShardedFile {
    path: PathBuf,
    shards: Box<[Mutex<Option<BufWriter<File>>>]>,
}

/// Size of each buffer: ~400 lines, so a `write(2)` every ~400 requests
/// per thread instead of every ~50.
const SHARD_BUF: usize = 64 * 1024;

fn shard_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .clamp(4, 128)
}

/// Shard number of this thread, assigned once round-robin.
fn shard_index(n: usize) -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static MINE: usize = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    MINE.with(|i| *i) % n
}

impl ShardedFile {
    fn new(path: PathBuf) -> Self {
        let shards = (0..shard_count()).map(|_| Mutex::new(None)).collect();
        ShardedFile { path, shards }
    }

    fn open(&self) -> std::io::Result<BufWriter<File>> {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let file = File::options().create(true).append(true).open(&self.path)?;
        Ok(BufWriter::with_capacity(SHARD_BUF, file))
    }

    /// `line` must already end with `\n`.
    fn write_line(&self, line: &[u8]) {
        let shard = &self.shards[shard_index(self.shards.len())];
        let Ok(mut guard) = shard.lock() else { return };
        if guard.is_none() {
            match self.open() {
                Ok(w) => *guard = Some(w),
                Err(e) => {
                    eprintln!(
                        "[accesslog] failed to open log file {}: {e}",
                        self.path.display()
                    );
                    return;
                }
            }
        }
        if let Some(w) = guard.as_mut() {
            // Un seul `write_all` : si la ligne ne tient plus, BufWriter
            // vide d'abord ce qu'il contient (qui finit sur une fin de
            // ligne), puis la prend en entier.
            let _ = w.write_all(line);
        }
    }

    fn flush(&self) {
        for shard in self.shards.iter() {
            if let Ok(mut guard) = shard.lock()
                && let Some(w) = guard.as_mut()
            {
                let _ = w.flush();
            }
        }
    }
}

thread_local! {
    /// Cache par thread : `log_path` → fichier.
    static LOCAL_FILES: std::cell::RefCell<HashMap<String, std::sync::Arc<ShardedFile>>> =
        std::cell::RefCell::new(HashMap::new());
}

impl VhostLogWriter {
    /// Creates an empty writer map.  Actual files are opened lazily on
    /// first write so that per-route `log_file` values from
    /// `routes.yml` don't all need to be known at startup.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            files: std::sync::RwLock::new(HashMap::new()),
        }
    }

    fn file_for(&self, log_path: &str) -> std::sync::Arc<ShardedFile> {
        if let Some(f) = LOCAL_FILES.with(|c| c.borrow().get(log_path).cloned()) {
            return f;
        }
        let full = format!("{}/{}", LOG_DIR, log_path);
        let shared = {
            let found = self.files.read().ok().and_then(|m| m.get(&full).cloned());
            match found {
                Some(f) => f,
                None => {
                    let mut map = self.files.write().unwrap_or_else(|p| p.into_inner());
                    map.entry(full.clone())
                        .or_insert_with(|| {
                            std::sync::Arc::new(ShardedFile::new(PathBuf::from(&full)))
                        })
                        .clone()
                }
            }
        };
        LOCAL_FILES.with(|c| {
            c.borrow_mut().insert(log_path.to_string(), shared.clone());
        });
        shared
    }

    /// Writes a pre-rendered log line to the file for `log_path`.
    /// The trailing newline is added here.
    ///
    /// Deliberately does **not** flush on every call — that would turn
    /// every log line into its own `write(2)` syscall. Lines are flushed
    /// periodically instead (see `flush_ticker`) and on shutdown (see
    /// `flush_all` called from `main`'s shutdown path).
    pub fn write(&self, log_path: &str, line: &str) {
        if log_path.is_empty() {
            return;
        }
        let file = self.file_for(log_path);
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        file.write_line(&buf);
    }

    /// Flushes every open writer. Called periodically by
    /// `flush_ticker`, and once more on shutdown so a line
    /// written just before exit isn't silently dropped.
    pub fn flush_all(&self) {
        let files: Vec<_> = match self.files.read() {
            Ok(m) => m.values().cloned().collect(),
            Err(_) => return,
        };
        for f in files {
            f.flush();
        }
    }
}

/// Flushes every per-vhost/route log writer, if any exist. Safe to call
/// even when no `log_file` was ever configured (the writer map is just
/// empty) — used both by the periodic ticker below and by the
/// shutdown path in `main`.
pub fn flush_vhost_writers() {
    if let Some(writers) = VHOST_WRITERS.get() {
        writers.flush_all();
    }
}

/// Flushes `VHOST_WRITERS` on a fixed interval so a buffered line never
/// sits unwritten for longer than `interval_secs`, without paying a
/// syscall on every single log line the way flushing inside `write`
/// would. Spawned unconditionally by `init` — cheap to run even when no
/// vhost/route ever sets a `log_file` (the writer map is simply empty,
/// so each tick is a fast no-op).
async fn flush_ticker(interval_ms: u64) {
    let mut ticker = tokio::time::interval(std::time::Duration::from_millis(interval_ms.max(1)));
    ticker.tick().await;
    loop {
        ticker.tick().await;
        flush_vhost_writers();
    }
}

// ─────────────────────────────────────────────────────────────────────
// Startup
// ─────────────────────────────────────────────────────────────────────

/// Compiles the configured format and, if needed, starts the resource
/// sampler. Call once from `main`, **after** `init_logging` (so the
/// `tracing` subscriber exists) and before the servers are bound.
///
/// Note the `page_kib` constant in `resource_sampler` assumes 4 KiB
/// pages. That holds on x86-64 and on aarch64 with the standard 4K
/// granule; on a 16K/64K-page kernel `[memory-usage]` would read low by
/// that factor. Left as a constant rather than a `sysconf` call to keep
/// this module free of a libc dependency — it only affects a cosmetic
/// log field.
pub fn init(config: &AppConfig) {
    let segments = compile_format(&config.logging.format);

    let needs_sampler = segments.iter().any(|s| {
        matches!(
            s,
            Segment::Field(Field::CpuUsage) | Segment::Field(Field::MemoryUsage)
        )
    });

    let mut req = RequiredFields::default();
    for seg in &segments {
        if let Segment::Field(f) = seg {
            match f {
                Field::Ip => req.ip = true,
                Field::UserAgent => req.user_agent = true,
                Field::XForwardedFor => req.xff = true,
                Field::Referer => req.referer = true,
                Field::Query => req.query = true,
                Field::Protocol => req.protocol = true,
                Field::Host => req.host = true,
                Field::CpuUsage => req.cpu_usage = true,
                Field::MemoryUsage => req.memory_usage = true,
                Field::GeoAsn
                | Field::GeoAsnName
                | Field::GeoCity
                | Field::GeoCountry
                | Field::GeoHostname => req.geo = true,
                Field::Username => req.username = true,
                Field::TokenId => req.token_id = true,
                _ => {}
            }
        }
    }

    let _ = FORMAT.set(segments);
    let _ = REQUIRED.set(req);

    // Validate per-vhost log file paths before opening anything.
    if let Err(e) = config.logging.validate_log_paths() {
        panic!("logging config error: {e}");
    }

    // Create per-vhost/route log file writers (files opened lazily).
    let _ = VHOST_WRITERS.set(VhostLogWriter::new());

    // Periodic flush so a buffered line never sits unwritten for
    // longer than `logging.flush_interval_ms` (default 500ms) — see
    // `flush_ticker`'s doc comment for why this isn't just "flush on
    // every write" instead.
    tokio::spawn(flush_ticker(config.logging.flush_interval_ms));

    if needs_sampler && config.logging.enabled {
        let interval = config.logging.resource_sample_interval_secs.max(1);
        tokio::spawn(resource_sampler(interval));
    }

    // Custom internal range names and reverse-DNS naming work with or
    // without the GeoIP database — install them unconditionally.
    super::geoip::set_custom_ranges(&config.geoip.custom_ranges, config.geoip.resolve_hostname);
    super::geoip::spawn_hostname_resolver();

    // Initialize the GeoIP module if enabled.
    if config.geoip.enabled {
        super::geoip::init(&config.geoip.db_path);
        super::geoip::sync::spawn_sync_task(config);
    }
}

// ─────────────────────────────────────────────────────────────────────
// Middleware
// ─────────────────────────────────────────────────────────────────────

pub struct AccessLogger {
    pub state: web::Data<AppState>,
}

/// Everything the formatter needs that must be captured **before** the
/// request is consumed by the inner service. Kept as owned `String`s
/// because the request is moved into `service.call` and the response
/// future outlives this scope.
///
/// Fields are only populated when the compiled format actually
/// references them (see `RequiredFields`), keeping the cost on the
/// hot path proportional to the data that will be rendered.
struct Captured {
    method: String,
    path: String,
    query: String,
    protocol: String,
    host: String,
    vhost: String,
    ip: String,
    user_agent: String,
    xff: String,
    referer: String,
}

fn header_str(req: &ServiceRequest, name: &str) -> String {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string()
}

impl Middleware for AccessLogger {
    fn call(&self, req: ServiceRequest, next: Next) -> ServiceFuture {
        let state = self.state.clone();

        // Global kill switch, checked first: when logging is off
        // proxy-wide this middleware costs one boolean load and a
        // pass-through future — no captures, no timer, no allocation.
        if !state.config.logging.enabled {
            let fut = next.call(req);
            return Box::pin(fut);
        }

        // Resolved once here rather than in the formatter so the
        // `connection_info()` borrow (a `Ref`) is released before the
        // request moves into the inner service.
        let host = req.connection_info().host().to_string();
        let vhost = normalize_vhost(&host);

        // Per-vhost kill switch. Route-level is resolved after the
        // call, since the matched route isn't known until the handler
        // has run.
        if !state.config.logging.vhost_enabled(&vhost) {
            let fut = next.call(req);
            return Box::pin(fut);
        }

        let captured = {
            let req_fields = required_fields();
            Captured {
                method: req.method().as_str().to_string(),
                path: req.path().to_string(),
                query: if req_fields.query {
                    let q = req.query_string();
                    if q.is_empty() {
                        "-".into()
                    } else {
                        q.to_string()
                    }
                } else {
                    String::new()
                },
                protocol: if req_fields.protocol {
                    format!("{:?}", req.version())
                } else {
                    String::new()
                },
                vhost,
                host: if req_fields.host { host } else { String::new() },
                ip: if req_fields.ip {
                    client_ip(req.request(), &state.config)
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "-".to_string())
                } else {
                    String::new()
                },
                user_agent: if req_fields.user_agent {
                    header_str(&req, "user-agent")
                } else {
                    String::new()
                },
                xff: if req_fields.xff {
                    header_str(&req, "x-forwarded-for")
                } else {
                    String::new()
                },
                referer: if req_fields.referer {
                    header_str(&req, "referer")
                } else {
                    String::new()
                },
            }
        };

        let started = Instant::now();
        let fut = next.call(req);

        Box::pin(async move {
            // Deliberately not `fut.await?`: an `Err(actix::Error)` is
            // still a response the client received (a 4xx/5xx), and
            // those are precisely the failures that most need to show
            // up in the log — the `?` in the old code is one reason
            // they never did.
            match fut.await {
                Ok(res) => {
                    let ctx = res.request().extensions().get::<LogContext>().cloned();
                    if route_logging_enabled(&state, ctx.as_ref()) {
                        let status = res.status().as_u16();
                        let len = body_len(&res);
                        let lf = resolve_log_file(&state, ctx.as_ref(), &captured.vhost);
                        emit(&captured, ctx.as_ref(), status, len, started, &lf);
                    }
                    Ok(res)
                }
                Err(e) => {
                    let response = e.as_response_error().error_response();
                    let status = response.status().as_u16();
                    let len = match response.body().size() {
                        BodySize::Sized(n) => n,
                        _ => 0,
                    };
                    let lf = resolve_log_file(&state, None, &captured.vhost);
                    emit(&captured, None, status, len, started, &lf);
                    Err(e)
                }
            }
        })
    }
}

/// Response size as it will go out on the wire.
///
/// Every response ProxyAuth produces is fully buffered (`Bytes`) by the
/// time it reaches here, so `BodySize::Sized` is the normal case and
/// this costs nothing — the body is never touched, let alone consumed.
/// `Content-Length` is the fallback for anything streamed, and `0` for
/// a body whose length genuinely isn't known yet.
///
/// Because this middleware sits **outside** the compression middleware,
/// the value logged is the compressed, on-the-wire length — matching
/// nginx's `$body_bytes_sent` rather than `$upstream_response_length`.
fn body_len(res: &ServiceResponse) -> u64 {
    match res.response().body().size() {
        BodySize::Sized(n) => n,
        BodySize::None => 0,
        BodySize::Stream => res
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0),
    }
}

fn normalize_vhost(host: &str) -> String {
    let without_port = if host.starts_with('[') {
        match host.rfind(']') {
            Some(end) => &host[..=end],
            None => host,
        }
    } else {
        match host.rfind(':') {
            Some(pos) => &host[..pos],
            None => host,
        }
    };
    let trimmed = without_port.trim();
    if trimmed.is_empty() {
        "-".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Route-level opt-out, resolved after the handler ran.
///
/// A request with no `LogContext` never matched a route (404, `/auth`,
/// `/adm/*`, rejected by an outer middleware) — it is logged, since
/// only a route can carry a route-level `log: false` and there is no
/// route here to have set one.
fn route_logging_enabled(state: &web::Data<AppState>, ctx: Option<&LogContext>) -> bool {
    let Some(idx) = ctx.and_then(|c| c.route_idx) else {
        return true;
    };
    let Some(rule) = state.routes.routes.get(idx) else {
        return true;
    };

    // The route's own `log:` in routes.yml wins — it's the more
    // specific of the two, and it's the one that sits next to the route
    // it governs. `logging.routes` in config.json is the fallback, for
    // operators who'd rather keep every logging decision in one file
    // than spread across two.
    match rule.log {
        Some(explicit) => explicit,
        None => state
            .config
            .logging
            .route_enabled(&rule.prefix)
            .unwrap_or(true),
    }
}

/// Resolves the per-vhost/route log file for this request.  Priority
/// order: route `log_file` (from `routes.yml`) → vhost group
/// `log_file` → `logging.vhosts[vhost].log_file` (from `config.json`)
/// → `logging.log_file` (global default).
fn resolve_log_file(state: &web::Data<AppState>, ctx: Option<&LogContext>, vhost: &str) -> String {
    // Per-route override (set in routes.yml).
    if let Some(idx) = ctx.and_then(|c| c.route_idx)
        && let Some(rule) = state.routes.routes.get(idx)
        && let Some(ref lf) = rule.log_file
        && !lf.is_empty()
    {
        return lf.clone();
    }

    // Per-vhost override (from config.json).
    if let Some(entry) = state.config.logging.vhosts.get(vhost)
        && let Some(ref lf) = entry.log_file
        && !lf.is_empty()
    {
        return lf.clone();
    }

    // Global default.
    state.config.logging.log_file.clone()
}

fn emit(
    c: &Captured,
    ctx: Option<&LogContext>,
    status: u16,
    len: u64,
    started: Instant,
    log_file: &str,
) {
    let segments = format_segments();
    if segments.is_empty() {
        return;
    }

    // PERF: reuse a per-thread buffer instead of heap-allocating a fresh
    // String for every request. The buffer is taken out of the pool, used,
    // and put back at the end of this function — nothing outlives it, and
    // a panic in between only costs the buffer (the pool refills next time).
    thread_local! {
        static LINE_POOL: std::cell::RefCell<Option<String>> =
            const { std::cell::RefCell::new(None) };
    }
    let mut line = LINE_POOL
        .with(|p| p.borrow_mut().take())
        .unwrap_or_else(|| String::with_capacity(256));
    // The pooled buffer still holds the previous request's line: clear it
    // (capacity is kept) or every line would be appended on top of all
    // previous ones — quadratic log growth under load.
    line.clear();

    // Compute the GeoIP lookup once per request, only if any geo field is present.
    let geo = if required_fields().geo {
        super::geoip::lookup(c.ip.parse().unwrap_or(std::net::IpAddr::from([0, 0, 0, 0])))
    } else {
        std::sync::Arc::new(super::geoip::GeoInfo::unknown())
    };

    for seg in segments {
        match seg {
            Segment::Literal(s) => line.push_str(s),
            Segment::Field(f) => match f {
                Field::Vhost => line.push_str(&c.vhost),
                Field::Ip => line.push_str(&c.ip),
                Field::Path => line.push_str(&c.path),
                Field::Method => line.push_str(&c.method),
                Field::Status => line.push_str(itoa(status as u64).as_str()),
                Field::Length => line.push_str(itoa(len).as_str()),
                Field::UserAgent => line.push_str(&c.user_agent),
                Field::XForwardedFor => line.push_str(&c.xff),
                Field::Host => line.push_str(&c.host),
                Field::Protocol => line.push_str(&c.protocol),
                Field::Query => line.push_str(&c.query),
                Field::Referer => line.push_str(&c.referer),
                Field::RequestTime => {
                    let micros = started.elapsed().as_micros() as u64;
                    line.push_str(&format!("{}.{:03}ms", micros / 1000, micros % 1000));
                }
                Field::RequestTimeNs => {
                    // Bare integer, no unit suffix — deliberately, for
                    // compatibility with log analyzers (e.g. GoAccess)
                    // that expect a raw numeric value for a
                    // time-taken field rather than one with embedded
                    // units, and do their own unit interpretation via
                    // their own format config instead.
                    line.push_str(&started.elapsed().as_nanos().to_string());
                }
                Field::CpuUsage => fmt_cpu(&mut line),
                Field::MemoryUsage => fmt_mem(&mut line),
                Field::Username => {
                    line.push_str(ctx.and_then(|c| c.username.as_deref()).unwrap_or("-"))
                }
                Field::TokenId => {
                    line.push_str(ctx.and_then(|c| c.token_id.as_deref()).unwrap_or("-"))
                }
                Field::Route => line.push_str(
                    &ctx.and_then(|c| c.route_idx)
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                ),
                Field::ErrorDetail => {
                    line.push_str(ctx.and_then(|c| c.error_detail.as_deref()).unwrap_or("-"))
                }
                Field::Time => push_local_time(&mut line),
                Field::GeoAsn => line.push_str(&geo.asn),
                Field::GeoAsnName => line.push_str(&geo.asn_name),
                Field::GeoCity => line.push_str(&geo.city),
                Field::GeoCountry => line.push_str(&geo.country),
                Field::GeoHostname => line.push_str(&geo.hostname),
            },
        }
    }

    // One `info!` with the whole pre-rendered line: the `tracing`
    // subscriber (local / loki / http, per `config.log.type`) decides
    // where it goes, so this module stays transport-agnostic and the
    // existing `/adm/logs` endpoint keeps working unchanged.
    info!(target: "proxyauth::access", "{}", line);

    // Per-vhost/route file writer: if this request resolved to a
    // dedicated log file, also write the same pre-rendered line there.
    if !log_file.is_empty()
        && let Some(writers) = VHOST_WRITERS.get()
    {
        writers.write(log_file, &line);
    }

    // Return the buffer to the thread-local pool for the next request.
    LINE_POOL.with(|p| {
        let mut p = p.borrow_mut();
        if p.is_none() {
            *p = Some(line);
        }
    });
}

/// Appends the local time (`%Y-%m-%d %H:%M:%S`).
///
/// PERF: the text only changes once per second, so each thread renders
/// it once per second and reuses it, instead of running chrono's
/// formatter on every request.
fn push_local_time(line: &mut String) {
    thread_local! {
        static CACHE: std::cell::RefCell<(i64, String)> = const { std::cell::RefCell::new((i64::MIN, String::new())) };
    }
    let now = jiff::Timestamp::now();
    let sec = now.as_second();
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if c.0 != sec {
            c.1.clear();
            use std::fmt::Write as _;
            let zdt = now.to_zoned_datetime(jiff::tz::TimeZone::system());
            let _ = write!(c.1, "{}", zdt.strftime("%Y-%m-%d %H:%M:%S"));
            c.0 = sec;
        }
        line.push_str(&c.1);
    });
}

/// Tiny integer-to-string helper that avoids `format!`'s machinery for
/// the two numeric fields present in essentially every format string.
fn itoa(mut n: u64) -> String {
    if n == 0 {
        return "0".to_string();
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    // Safe: every byte written is an ASCII digit.
    String::from_utf8_lossy(&buf[i..]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_known_placeholders() {
        let segs = compile_format("[vhost] [ip] [status]");
        assert_eq!(segs.len(), 5); // field, " ", field, " ", field
        assert!(matches!(segs[0], Segment::Field(Field::Vhost)));
        assert!(matches!(segs[1], Segment::Literal(ref s) if s == " "));
        assert!(matches!(segs[4], Segment::Field(Field::Status)));
    }

    #[test]
    fn unknown_placeholder_survives_as_literal() {
        let segs = compile_format("[stauts]");
        assert_eq!(segs.len(), 1);
        assert!(matches!(segs[0], Segment::Literal(ref s) if s == "[stauts]"));
    }

    #[test]
    fn empty_format_compiles_to_nothing() {
        assert!(compile_format("").is_empty());
    }

    #[test]
    fn placeholder_names_are_case_insensitive() {
        let segs = compile_format("[VHost]");
        assert!(matches!(segs[0], Segment::Field(Field::Vhost)));
    }

    #[test]
    fn multibyte_literals_survive() {
        let segs = compile_format("→[ip]←");
        assert!(matches!(segs[0], Segment::Literal(ref s) if s == "→"));
        assert!(matches!(segs[2], Segment::Literal(ref s) if s == "←"));
    }

    #[test]
    fn unterminated_bracket_is_literal() {
        let segs = compile_format("[ip");
        assert!(matches!(segs[0], Segment::Literal(ref s) if s == "[ip"));
    }

    #[test]
    fn itoa_matches_std() {
        for n in [0u64, 1, 9, 10, 200, 404, 65535, u64::MAX] {
            assert_eq!(itoa(n), n.to_string());
        }
    }

    #[test]
    fn vhost_normalization_strips_port_and_case() {
        assert_eq!(normalize_vhost("Example.COM:8443"), "example.com");
        assert_eq!(normalize_vhost("[::1]:8080"), "[::1]");
        assert_eq!(normalize_vhost(""), "-");
    }
}

#[cfg(test)]
mod sharded_writer_tests {
    use super::*;

    /// 16 threads × 5 000 lines written concurrently: every line ends up
    /// in the file exactly once, intact (no interleaving between
    /// threads' writes).
    #[test]
    fn concurrent_lines_are_never_interleaved_or_lost() {
        let dir = std::env::temp_dir().join(format!("proxyauth-shard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("access.log");
        let file = std::sync::Arc::new(ShardedFile::new(path.clone()));

        let threads: Vec<_> = (0..16)
            .map(|t| {
                let file = file.clone();
                std::thread::spawn(move || {
                    for i in 0..5_000 {
                        // Long enough lines that buffers fill and spill
                        // many times during the test.
                        let line = format!("thread={t:02} line={i:05} {}\n", "x".repeat(120));
                        file.write_line(line.as_bytes());
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        file.flush();

        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 16 * 5_000);
        let mut seen = std::collections::HashSet::new();
        for l in &lines {
            assert!(
                l.starts_with("thread=") && l.ends_with(&"x".repeat(120)),
                "corrupted line: {l:.80}"
            );
            assert!(seen.insert(&l[..23]), "duplicated line: {l:.30}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
