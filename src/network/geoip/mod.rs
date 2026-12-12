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

//! GeoIP enrichment for the access log, backed by an encrypted IPDB archive.
//!
//! The companion `global-ip-intelligence` project (the "ipdb" project)
//! exports its LMDB database as a chunk-encrypted archive (magic `IPDB1`,
//! ChaCha20-Poly1305 per 64 KiB chunk). ProxyAuth periodically fetches
//! that archive over HTTP, decrypts it, and rebuilds a local LMDB copy
//! (via [`heed`]). Lookups then stay on disk (mmap), not in RAM.
//!
//! Archive layout (all integers little-endian):
//!
//! ```text
//! header   : [magic "IPDB1" 5][u64 version]
//! chunks   : repeated -> [u32 ct_len][nonce 12][ChaCha20-Poly1305(ct||tag)]
//!            nonce = chunk index (u32 LE) + 8 zero bytes
//! plaintext: [u64 n_tables] then per table:
//!            [u32 name_len][name UTF-8][u64 count(=0)]
//!            entries* : [u32 k_len][key][u32 v_len][value]
//!            [u32 0xFFFF_FFFF]  (table-end marker)
//! ```
//!
//! The 256-bit key is a 64-character hex string, configured in
//! `config.json` under the `geoip` section.

pub mod archive;
pub mod full;
pub mod sync;

use crate::config::config::CustomGeoRange;
use crate::network::ipnet::IpNet;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

use tracing::{info, warn};

/// Result of a GeoIP lookup. Every field renders as `"-"` when unknown
/// or when the GeoIP feature is disabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoInfo {
    /// Origin ASN number, e.g. `AS15169`.
    pub asn: String,
    /// Company / organization name (e.g. `Meta Platforms, Inc.`),
    /// falling back to the AS name (e.g. `FACEBOOK`) when unknown.
    pub asn_name: String,
    /// City name, lower-case as stored by the database.
    pub city: String,
    /// Country code, e.g. `FR`.
    pub country: String,
    /// Hostname resolved through reverse DNS (PTR) when
    /// `geoip.resolve_hostname` is on (or a custom range enables it).
    /// Rendered by the `[geoip_hostname]` log field; `"-"` otherwise.
    pub hostname: String,
}

impl GeoInfo {
    /// All-`"-"` placeholder used when the store is unavailable.
    pub fn unknown() -> Self {
        Self {
            asn: "-".into(),
            asn_name: "-".into(),
            city: "-".into(),
            country: "-".into(),
            hostname: "-".into(),
        }
    }
}

/// The opened local database, with its table handles resolved once.
///
/// Opening the LMDB environment and resolving the `prefixes_v2` /
/// `asns` database handles happens exactly once, in [`init`]; every
/// subsequent lookup reuses the stored handles (no per-lookup txn
/// creation, no per-lookup `create_database` call).
struct Store {
    env: heed::Env,
    prefixes: Option<heed::Database<heed::types::Bytes, heed::types::Bytes>>,
    asns: Option<heed::Database<heed::types::Bytes, heed::types::Bytes>>,
    /// City-level GeoIP data: `[source u16 BE][family u8][start bytes]`
    /// -> `[end bytes][location id u32 BE]` (ipdb's `geo_ranges`).
    geo_ranges: Option<heed::Database<heed::types::Bytes, heed::types::Bytes>>,
    /// Location id -> location JSON `{country, region, city, …}`
    /// (ipdb's `geo_locations`).
    geo_locations: Option<heed::Database<heed::types::Bytes, heed::types::Bytes>>,
    /// Source metadata table (`sources`), used to rebuild the range-source
    /// list after an import.
    sources: Option<heed::Database<heed::types::Bytes, heed::types::Bytes>>,
    /// Range-based GeoIP sources (id, name) in priority order. Rebuilt by
    /// [`refresh_geo_sources`] after each archive import — on a fresh
    /// install the tables are still empty when [`init`] runs.
    geo_sources: std::sync::RwLock<Vec<(u16, String)>>,
}

/// Priority order for range-based GeoIP source names — matches ipdb's
/// default `GEOIP_PROVIDERS` order (operator-declared geofeeds first, then
/// city-level databases, then country-only sources). Sources not listed
/// here sort last, alphabetically.
const GEO_SOURCE_PRIORITY: [&str; 5] = [
    "geofeed",
    "geolite2-city",
    "dbip-city-lite",
    "user-country",
    "server-country",
];

/// Sorts `(source id, name)` pairs by [`GEO_SOURCE_PRIORITY`], then
/// alphabetically.
fn sort_geo_sources(list: &mut [(u16, String)]) {
    let rank = |name: &str| {
        GEO_SOURCE_PRIORITY
            .iter()
            .position(|n| *n == name)
            .unwrap_or(usize::MAX)
    };
    list.sort_by(|a, b| rank(&a.1).cmp(&rank(&b.1)).then_with(|| a.1.cmp(&b.1)));
}

/// Collects the range-based GeoIP sources `(id, name)` from the `sources`
/// table (entries whose `storage` is `"ranges"`).
fn collect_geo_sources(
    db: &heed::Database<heed::types::Bytes, heed::types::Bytes>,
    rtxn: &heed::RoTxn,
    out: &mut Vec<(u16, String)>,
) {
    let Ok(iter) = db.iter(rtxn) else { return };
    for item in iter {
        let Ok((_, value)) = item else { continue };
        let Ok(info) = serde_json::from_slice::<serde_json::Value>(value) else {
            continue;
        };
        let is_range = info.get("storage").and_then(|v| v.as_str()) == Some("ranges");
        let id = info.get("id").and_then(|v| v.as_u64()).map(|v| v as u16);
        let name = info.get("name").and_then(|v| v.as_str());
        if is_range && let (Some(id), Some(name)) = (id, name) {
            out.push((id, name.to_string()));
        }
    }
}

/// Rebuilds the range-based GeoIP source priority list from the `sources`
/// table. Called after each successful archive import: on a fresh install
/// the tables are still empty when [`init`] runs, and the list must pick
/// up the sources the import just wrote.
pub fn refresh_geo_sources() {
    let Some(s) = store() else { return };
    let Some(db) = &s.sources else { return };
    let Ok(rtxn) = s.env.read_txn() else { return };
    let mut list = Vec::new();
    collect_geo_sources(db, &rtxn, &mut list);
    sort_geo_sources(&mut list);
    if let Ok(mut current) = s.geo_sources.write() {
        *current = list;
    }
}

// ---------------------------------------------------------------------------
// Custom internal ranges, private-address filtering, reverse DNS
// ---------------------------------------------------------------------------

/// One parsed `geoip.custom_ranges` entry.
#[derive(Debug, Clone)]
pub struct CustomEntry {
    /// The configured CIDR.
    pub net: IpNet,
    /// Static display name (organization column of the access log).
    pub name: Option<String>,
    /// Optional location overrides.
    pub city: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    /// Resolve the hostname (PTR) for addresses in this range.
    pub resolve_hostname: bool,
}

impl CustomEntry {
    /// The log-facing GeoInfo for this range: no ASN, the configured static
    /// name, the configured location, and the PTR hostname (when the range
    /// enables `resolve_hostname`) in its own field.
    fn to_geo_info(&self, hostname: Option<String>) -> GeoInfo {
        let name = self.name.clone().filter(|s| !s.is_empty());
        GeoInfo {
            asn: "-".into(),
            asn_name: name.unwrap_or_else(|| "-".into()),
            city: self
                .city
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".into()),
            country: self
                .country
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".into()),
            hostname: hostname
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".into()),
        }
    }
}

/// Configured custom ranges (installed once at startup by
/// [`set_custom_ranges`]).
static CUSTOM_RANGES: std::sync::RwLock<Vec<CustomEntry>> = std::sync::RwLock::new(Vec::new());

/// Global reverse-DNS switch (`geoip.resolve_hostname`).
static RESOLVE_HOSTNAME: AtomicBool = AtomicBool::new(false);

/// Cache of PTR resolutions: IP -> `Some(hostname)` when a PTR record was
/// found, `None` when the address was resolved but has no PTR record
/// (negative cache — prevents re-resolving PTR-less addresses on every
/// request). Entries live for the process lifetime.
static PTR_CACHE: OnceLock<std::sync::RwLock<HashMap<IpAddr, Option<String>>>> = OnceLock::new();

/// Queue feeding the background resolver worker.
static PTR_QUEUE: OnceLock<mpsc::Sender<IpAddr>> = OnceLock::new();

/// IPs whose PTR resolution is already in flight (dedup).
static PTR_PENDING: OnceLock<std::sync::RwLock<HashSet<IpAddr>>> = OnceLock::new();

/// Installs the configured custom ranges and the global reverse-DNS switch.
/// Called once at startup (and by the `proxyauth lookup` CLI). Invalid CIDRs
/// are skipped with a warning.
pub fn set_custom_ranges(map: &BTreeMap<String, CustomGeoRange>, resolve_hostname: bool) {
    let mut entries = Vec::new();
    for (cidr, value) in map {
        match cidr.parse::<IpNet>() {
            Ok(net) => {
                let (name, city, country, region, resolve) = match value {
                    CustomGeoRange::Name(n) => (Some(n.clone()), None, None, None, false),
                    CustomGeoRange::Full {
                        name,
                        city,
                        country,
                        region,
                        resolve_hostname,
                    } => (
                        name.clone(),
                        city.clone(),
                        country.clone(),
                        region.clone(),
                        *resolve_hostname,
                    ),
                };
                entries.push(CustomEntry {
                    net,
                    name,
                    city,
                    country,
                    region,
                    resolve_hostname: resolve,
                });
            }
            Err(e) => warn!(cidr, error = %e, "GeoIP: custom_ranges entry ignored (invalid CIDR)"),
        }
    }
    RESOLVE_HOSTNAME.store(resolve_hostname, Ordering::Relaxed);
    if let Ok(mut current) = CUSTOM_RANGES.write() {
        *current = entries;
    }
}

/// Returns the custom range containing `ip`, if any (first match in
/// config order — the `BTreeMap` iterates keys alphabetically).
pub fn custom_range_match(ip: IpAddr) -> Option<CustomEntry> {
    let ranges = CUSTOM_RANGES.read().ok()?;
    ranges.iter().find(|e| e.net.contains(&ip)).cloned()
}

/// True for addresses that must never resolve to internet data: private
/// (RFC1918 / ULA / CGNAT …), loopback, link-local, multicast, unspecified
/// and broadcast.
pub fn is_local_or_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_unspecified()
                || a.is_broadcast()
        }
        IpAddr::V6(a) => {
            let value = u128::from(a);
            a.is_loopback()
                || a.is_multicast()
                || a.is_unspecified()
                || (value >> 120) & 0xFE == 0xFC // fc00::/7 unique-local
                || value >> 112 == 0xFE80 // fe80::/10 link-local
        }
    }
}

/// The global `geoip.resolve_hostname` switch.
pub fn resolve_hostname_enabled() -> bool {
    RESOLVE_HOSTNAME.load(Ordering::Relaxed)
}

fn ptr_cache() -> &'static std::sync::RwLock<HashMap<IpAddr, Option<String>>> {
    PTR_CACHE.get_or_init(|| std::sync::RwLock::new(HashMap::new()))
}

fn ptr_pending() -> &'static std::sync::RwLock<HashSet<IpAddr>> {
    PTR_PENDING.get_or_init(|| std::sync::RwLock::new(HashSet::new()))
}

/// PTR resolution state for `ip` from the cache:
/// - `None` — not resolved yet (unknown)
/// - `Some(Some(name))` — resolved, PTR record found
/// - `Some(None)` — resolved, no PTR record (negative cache)
fn ptr_resolved(ip: &IpAddr) -> Option<Option<String>> {
    ptr_cache().read().ok()?.get(ip).cloned()
}

/// Queues `ip` for background PTR resolution (non-blocking; the request is
/// dropped when the queue is full — the IP is then retried on a later
/// lookup since it is not cached yet).
fn enqueue_hostname(ip: IpAddr) {
    if ptr_resolved(&ip).is_some() {
        return;
    }
    let Some(tx) = PTR_QUEUE.get() else { return };
    // Dedup: skip when this IP is already being resolved.
    let inserted = ptr_pending()
        .write()
        .map(|mut p| p.insert(ip))
        .unwrap_or(false);
    if !inserted {
        return;
    }
    if tx.try_send(ip).is_err() {
        // Queue full — forget the IP so a later lookup can retry it.
        if let Ok(mut p) = ptr_pending().write() {
            p.remove(&ip);
        }
    }
}

/// Blocking reverse DNS (PTR) lookup — used by the `proxyauth lookup` CLI,
/// where a short block is acceptable. The server path never blocks: it uses
/// [`spawn_hostname_resolver`] + the cache.
pub fn resolve_hostname_sync(ip: &IpAddr) -> Option<String> {
    reverse_dns(ip)
}

/// Spawns the background PTR resolver worker (idles on an empty queue).
/// Safe to call multiple times; only the first call spawns anything. No-op
/// outside a tokio runtime context.
pub fn spawn_hostname_resolver() {
    if PTR_QUEUE.get().is_some() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let (tx, rx) = mpsc::channel::<IpAddr>(1024);
    if PTR_QUEUE.set(tx).is_err() {
        return;
    }
    handle.spawn(hostname_resolver_worker(rx));
}

async fn hostname_resolver_worker(mut rx: mpsc::Receiver<IpAddr>) {
    while let Some(ip) = rx.recv().await {
        if ptr_resolved(&ip).is_some() {
            if let Ok(mut p) = ptr_pending().write() {
                p.remove(&ip);
            }
            continue;
        }
        let resolved = tokio::task::spawn_blocking(move || reverse_dns(&ip))
            .await
            .ok()
            .flatten();
        if let Ok(mut p) = ptr_pending().write() {
            p.remove(&ip);
        }
        // Cache the outcome either way — `None` records "no PTR record" so
        // the address is not re-resolved on every later request.
        if let Ok(mut cache) = ptr_cache().write() {
            cache.insert(ip, resolved);
        }
    }
}

/// Reverse DNS (PTR) via `getnameinfo`, with `NI_NAMEREQD` so addresses
/// without a PTR record fail instead of rendering as a numeric string.
fn reverse_dns(ip: &IpAddr) -> Option<String> {
    const BUF_LEN: usize = 256;
    let mut buf = [0 as std::ffi::c_char; BUF_LEN];
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(*v4).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                libc::getnameinfo(
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    buf.as_mut_ptr(),
                    BUF_LEN as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                    sin6_flowinfo: 0,
                    sin6_scope_id: 0,
                };
                libc::getnameinfo(
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    buf.as_mut_ptr(),
                    BUF_LEN as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

static STORE: OnceLock<Option<Store>> = OnceLock::new();

/// Returns a clone of the opened environment, so the background sync task
/// can run import transactions on the SAME env that [`lookup`] reads from.
/// heed refuses to open the same LMDB path twice ("environment already
/// open"), so the importer must reuse this handle rather than opening its
/// own.
pub fn env_for_import() -> Option<heed::Env> {
    STORE.get().and_then(|s| s.as_ref()).map(|s| s.env.clone())
}

/// Small bounded cache of recent GeoIP lookups, keyed by IP.
///
/// Clients repeat IPs constantly (same visitor making many requests);
/// caching turns repeat lookups into a single hash-map hit instead of
/// up to 33 (IPv4) / 129 (IPv6) LMDB gets plus a JSON parse. Bounded at
/// 4096 entries with a simple "clear when full" policy — cheap, and the
/// working set of active clients is usually far smaller.
static LOOKUP_CACHE: OnceLock<dashmap::DashMap<std::net::IpAddr, std::sync::Arc<GeoInfo>>> =
    OnceLock::new();
const CACHE_MAX: usize = 4096;

fn cache() -> &'static dashmap::DashMap<std::net::IpAddr, std::sync::Arc<GeoInfo>> {
    LOOKUP_CACHE.get_or_init(dashmap::DashMap::new)
}

/// Opens (or creates) the local LMDB database at `path` and makes it
/// available to [`lookup`]. Called once at startup when the `geoip`
/// config section is enabled.
pub fn init(path: &str) {
    // heed/LMDB refuse to open a path whose directory does not exist
    // (ENOENT), so create it first — a fresh install points `db_path`
    // at a directory that is not there yet.
    if let Err(e) = std::fs::create_dir_all(path) {
        warn!(path, error = %e, "GeoIP: cannot create local LMDB directory; lookups will render '-'");
        let _ = STORE.set(None);
        return;
    }
    // SAFETY: heed's EnvOpenOptions::open is the documented entry point;
    // the unsafe wrapper only exists because heed exposes raw mmap.
    // 64 GiB of virtual address space (mmap'd, not preallocated): the
    // imported database can reach ~1.5 GiB of data.mdb, so 64 MiB would
    // hit "Map full" on the first write. LMDB reserves address space, not
    // RAM.
    let env = unsafe {
        heed::EnvOpenOptions::new()
            .map_size(64 * 1024 * 1024 * 1024)
            .max_dbs(8)
            .open(path)
    };
    match env {
        Ok(env) => {
            // Resolve the table handles once, here, instead of on every
            // lookup. `create_database` needs a write txn; it is idempotent
            // (opening an existing named database returns its handle).
            let mut wtxn = match env.write_txn() {
                Ok(t) => t,
                Err(e) => {
                    warn!(path, error = %e, "GeoIP: cannot open write txn; lookups will render '-'");
                    let _ = STORE.set(None);
                    return;
                }
            };
            let prefixes = env
                .create_database::<heed::types::Bytes, heed::types::Bytes>(
                    &mut wtxn,
                    Some("prefixes_v2"),
                )
                .ok();
            let asns = env
                .create_database::<heed::types::Bytes, heed::types::Bytes>(&mut wtxn, Some("asns"))
                .ok();
            let geo_ranges = env
                .create_database::<heed::types::Bytes, heed::types::Bytes>(
                    &mut wtxn,
                    Some("geo_ranges"),
                )
                .ok();
            let geo_locations = env
                .create_database::<heed::types::Bytes, heed::types::Bytes>(
                    &mut wtxn,
                    Some("geo_locations"),
                )
                .ok();
            let sources = env
                .create_database::<heed::types::Bytes, heed::types::Bytes>(
                    &mut wtxn,
                    Some("sources"),
                )
                .ok();
            // Initial range-source list — empty on a fresh install (tables
            // filled later by the import, which then calls
            // `refresh_geo_sources`).
            let mut geo_sources = Vec::new();
            if let Some(db) = &sources {
                collect_geo_sources(db, &wtxn, &mut geo_sources);
            }
            sort_geo_sources(&mut geo_sources);
            if let Err(e) = wtxn.commit() {
                warn!(path, error = %e, "GeoIP: cannot commit init txn");
            }
            info!(path, "GeoIP: local LMDB store opened");
            let _ = STORE.set(Some(Store {
                env,
                prefixes,
                asns,
                geo_ranges,
                geo_locations,
                sources,
                geo_sources: std::sync::RwLock::new(geo_sources),
            }));
        }
        Err(e) => {
            warn!(path, error = %e, "GeoIP: cannot open local LMDB store; lookups will render '-'");
            let _ = STORE.set(None);
        }
    }
}

/// Returns the opened local store, if the GeoIP feature is enabled.
fn store() -> Option<&'static Store> {
    STORE.get().and_then(|o| o.as_ref())
}

/// Looks up an IP in the local database.
///
/// Strategy: probe exact binary prefix keys `[family, prefix_len,
/// network octets]` from the most specific prefix length down to the
/// default route (33 probes for IPv4, 129 for IPv6 — cheap exact gets
/// on an mmap'd B-tree). The first hit is the longest matching prefix.
/// The ASN name is resolved through the `asns` table.
///
/// Returns an `Arc` so cached results are shared with zero cloning;
/// field access via `geo.asn` etc. derefs transparently.
pub fn lookup(ip: IpAddr) -> std::sync::Arc<GeoInfo> {
    // PERF: one-entry thread-local cache in front of the global DashMap.
    // A hot IP (a single client hammering the proxy, a whole fleet behind
    // one address, any load test) repeats the same lookup thousands of
    // times per second per worker; every repeat used to take a read lock
    // on the DashMap's shared shard, bouncing the same cache line across
    // all workers. The thread-local answers the repeat with a comparison
    // and an Arc clone — no lock, no shared line. Staleness semantics are
    // unchanged: the global cache is never invalidated per entry either
    // (it is only cleared wholesale when full), and pending-PTR results
    // are excluded from both caches below, exactly as before.
    thread_local! {
        static LAST: std::cell::RefCell<Option<(IpAddr, std::sync::Arc<GeoInfo>)>> =
            const { std::cell::RefCell::new(None) };
    }
    if let Some(hit) = LAST.with(|c| {
        c.borrow()
            .as_ref()
            .filter(|(cached_ip, _)| *cached_ip == ip)
            .map(|(_, arc)| std::sync::Arc::clone(arc))
    }) {
        return hit;
    }

    // Fast path: cached lookup for repeat IPs (shared Arc, no clone).
    if let Some(cached) = cache().get(&ip) {
        let arc = std::sync::Arc::clone(&cached);
        LAST.with(|c| *c.borrow_mut() = Some((ip, std::sync::Arc::clone(&arc))));
        return arc;
    }

    let (info, cacheable) = resolve_info(ip);

    // Results still waiting on a background PTR resolution are not cached,
    // so the resolved hostname shows up on the next lookup.
    if !cacheable {
        return std::sync::Arc::new(info);
    }

    // Populate the cache (bounded: clear when full).
    let entry = std::sync::Arc::new(info);
    if cache().len() >= CACHE_MAX {
        cache().clear();
    }
    cache().insert(ip, std::sync::Arc::clone(&entry));
    LAST.with(|c| *c.borrow_mut() = Some((ip, std::sync::Arc::clone(&entry))));

    entry
}

/// Resolves one IP: custom ranges first, then the private-address filter,
/// then the GeoIP database. The second tuple element tells whether the
/// result may be cached (false while a PTR resolution is in flight).
fn resolve_info(ip: IpAddr) -> (GeoInfo, bool) {
    // Custom internal ranges win over the database and the private filter.
    if let Some(entry) = custom_range_match(ip) {
        if entry.resolve_hostname {
            match ptr_resolved(&ip) {
                Some(hostname) => return (entry.to_geo_info(hostname), true),
                None => {
                    enqueue_hostname(ip);
                    return (entry.to_geo_info(None), false);
                }
            }
        }
        return (entry.to_geo_info(None), true);
    }

    // Private/local addresses never resolve to internet data — unless the
    // global reverse-DNS switch names them from their PTR record.
    if is_local_or_private(ip) {
        if resolve_hostname_enabled() {
            match ptr_resolved(&ip) {
                Some(Some(hostname)) => return (hostname_geo_info(&hostname), true),
                Some(None) => return (GeoInfo::unknown(), true),
                None => {
                    enqueue_hostname(ip);
                    return (GeoInfo::unknown(), false);
                }
            }
        }
        return (GeoInfo::unknown(), true);
    }

    let Some(s) = store() else {
        return (GeoInfo::unknown(), true);
    };
    let mut info = lookup_in(s, ip);
    // Public addresses keep their full database record (ASN, organization,
    // city, country); the PTR hostname is added on top when the global
    // switch is on.
    if resolve_hostname_enabled() {
        match ptr_resolved(&ip) {
            Some(Some(hostname)) => info.hostname = hostname,
            Some(None) => {} // known: no PTR record — nothing to add
            None => {
                enqueue_hostname(ip);
                return (info, false); // pending — do not cache yet
            }
        }
    }
    (info, true)
}

/// GeoInfo for a bare PTR hostname (no ASN, no static name, no location).
fn hostname_geo_info(hostname: &str) -> GeoInfo {
    GeoInfo {
        asn: "-".into(),
        asn_name: "-".into(),
        city: "-".into(),
        country: "-".into(),
        hostname: hostname.to_string(),
    }
}

/// Same as [`lookup`] but against an explicit store — used by tests
/// with a temporary database.
fn lookup_in(s: &Store, ip: IpAddr) -> GeoInfo {
    let Ok(rtxn) = s.env.read_txn() else {
        return GeoInfo::unknown();
    };

    let mut asn: Option<u32> = None;
    let mut country: Option<String> = None;
    let mut city: Option<String> = None;

    // prefixes_v2: key = [family, prefix_len, network octets].
    if let Some(db) = &s.prefixes
        && let Some(hit) = probe_prefix(&rtxn, db, ip)
    {
        // Value is a JSON array of records; merge the fields we need.
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&hit)
            && let Some(arr) = value.as_array()
        {
            for record in arr {
                if asn.is_none() {
                    asn = record
                        .get("origin_asn")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32);
                }
                if country.is_none() {
                    country = record
                        .get("country_code")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
                if city.is_none() {
                    city = record
                        .get("city")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
                if asn.is_some() && country.is_some() && city.is_some() {
                    break;
                }
            }
        }
    }

    // City-level GeoIP (geolite2/dbip/geofeed/…) lives in `geo_ranges` +
    // `geo_locations`, NOT in `prefixes_v2` — probe the range sources and
    // let them take precedence over whatever the prefix records carried.
    let (geo_country, geo_city) = geo_range_lookup(s, &rtxn, ip);
    let country = geo_country.or(country);
    let city = geo_city.or(city);

    let asn_name = asn
        .and_then(|n| lookup_asn_name(&rtxn, s.asns.as_ref(), n))
        .unwrap_or_default();

    GeoInfo {
        asn: asn
            .map(|n| format!("AS{n}"))
            .unwrap_or_else(|| "-".to_string()),
        asn_name: if asn_name.is_empty() {
            "-".to_string()
        } else {
            asn_name
        },
        city: city.unwrap_or_else(|| "-".to_string()),
        country: country.unwrap_or_else(|| "-".to_string()),
        hostname: "-".to_string(),
    }
}

/// Resolves an ASN number to its company name via the `asns` table
/// (key: `asn.to_be_bytes()`, value: JSON object or array of objects).
///
/// The `organization` field (company name, e.g. `Meta Platforms, Inc.`)
/// is preferred — that is what the access log shows; falls back to
/// `as_name` (e.g. `FACEBOOK`) when no organization is known.
fn lookup_asn_name(
    rtxn: &heed::RoTxn,
    asns: Option<&heed::Database<heed::types::Bytes, heed::types::Bytes>>,
    asn: u32,
) -> Option<String> {
    let raw = asns?.get(rtxn, &asn.to_be_bytes()).ok()??;
    let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let items = value.as_array().cloned().unwrap_or_else(|| vec![value]);
    items
        .iter()
        .find_map(|v| v.get("organization").and_then(|s| s.as_str()))
        .or_else(|| {
            items
                .iter()
                .find_map(|v| v.get("as_name").and_then(|s| s.as_str()))
        })
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Probes `geo_ranges` / `geo_locations` for `ip`, walking the range-based
/// GeoIP sources in priority order (this is where city-level data lives —
/// `prefixes_v2` only carries routing/registration records).
///
/// Mirrors ipdb's range layout: key `[source u16 BE][family u8][start
/// bytes]` -> value `[end bytes][location id u32 BE]`, one
/// `get_lower_than_or_equal_to` probe per source. Returns the first
/// country and the first city found — sources are priority-ordered, so the
/// most authoritative source wins.
fn geo_range_lookup(s: &Store, rtxn: &heed::RoTxn, ip: IpAddr) -> (Option<String>, Option<String>) {
    let (Some(ranges), Some(locations)) = (&s.geo_ranges, &s.geo_locations) else {
        return (None, None);
    };
    let (family, bytes): (u8, Vec<u8>) = match ip {
        IpAddr::V4(a) => (4, a.octets().to_vec()),
        IpAddr::V6(a) => (6, a.octets().to_vec()),
    };
    let guard = s.geo_sources.read().ok();
    let sources: &[(u16, String)] = match &guard {
        Some(g) => g.as_slice(),
        None => &[],
    };
    let mut country = None;
    let mut city = None;
    for (id, _name) in sources {
        let mut key = id.to_be_bytes().to_vec();
        key.push(family);
        key.extend_from_slice(&bytes);
        let Ok(Some((found, value))) = ranges.get_lower_than_or_equal_to(rtxn, &key) else {
            continue;
        };
        // The found key must belong to the same source+family and start at
        // or below the IP; the value carries the range end + location id.
        if found.len() != key.len() || found[..3] != key[..3] || value.len() != bytes.len() + 4 {
            continue;
        }
        if &value[..bytes.len()] < bytes.as_slice() {
            continue; // IP falls after the end of the previous range
        }
        let Ok(Some(raw)) = locations.get(rtxn, &value[bytes.len()..]) else {
            continue;
        };
        let Ok(loc) = serde_json::from_slice::<serde_json::Value>(raw) else {
            continue;
        };
        if country.is_none() {
            country = loc
                .get("country")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if city.is_none() {
            city = loc
                .get("city")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if country.is_some() && city.is_some() {
            break;
        }
    }
    (country, city)
}

/// Longest-prefix probe: tries exact keys `[family, len, network]` from
/// the most specific prefix length down to 0.
fn probe_prefix(
    rtxn: &heed::RoTxn,
    db: &heed::Database<heed::types::Bytes, heed::types::Bytes>,
    ip: IpAddr,
) -> Option<Vec<u8>> {
    match ip {
        IpAddr::V4(v4) => {
            let addr = u32::from(v4);
            for len in (0..=32u8).rev() {
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                let network = Ipv4Addr::from(addr & mask);
                let mut key = Vec::with_capacity(6);
                key.push(4);
                key.push(len);
                key.extend_from_slice(&network.octets());
                if let Ok(Some(value)) = db.get(rtxn, &key) {
                    return Some(value.to_vec());
                }
            }
        }
        IpAddr::V6(v6) => {
            let addr = u128::from(v6);
            for len in (0..=128u8).rev() {
                let mask = if len == 0 {
                    0
                } else {
                    u128::MAX << (128 - len)
                };
                let network = Ipv6Addr::from(addr & mask);
                let mut key = Vec::with_capacity(18);
                key.push(6);
                key.push(len);
                key.extend_from_slice(&network.octets());
                if let Ok(Some(value)) = db.get(rtxn, &key) {
                    return Some(value.to_vec());
                }
            }
        }
    }
    None
}
