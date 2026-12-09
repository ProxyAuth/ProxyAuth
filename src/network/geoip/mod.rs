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
pub mod sync;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use tracing::{info, warn};

/// Result of a GeoIP lookup. Every field renders as `"-"` when unknown
/// or when the GeoIP feature is disabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoInfo {
    /// Origin ASN number, e.g. `AS15169`.
    pub asn: String,
    /// ASN name, e.g. `GOOGLE` / `CLOUDFLARE`.
    pub asn_name: String,
    /// City name, lower-case as stored by the database.
    pub city: String,
    /// Country code, e.g. `FR`.
    pub country: String,
}

impl GeoInfo {
    /// All-`"-"` placeholder used when the store is unavailable.
    pub fn unknown() -> Self {
        Self {
            asn: "-".into(),
            asn_name: "-".into(),
            city: "-".into(),
            country: "-".into(),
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
            if let Err(e) = wtxn.commit() {
                warn!(path, error = %e, "GeoIP: cannot commit init txn");
            }
            info!(path, "GeoIP: local LMDB store opened");
            let _ = STORE.set(Some(Store {
                env,
                prefixes,
                asns,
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
    // Fast path: cached lookup for repeat IPs (shared Arc, no clone).
    if let Some(cached) = cache().get(&ip) {
        return std::sync::Arc::clone(&cached);
    }

    let Some(s) = store() else {
        return std::sync::Arc::new(GeoInfo::unknown());
    };
    let info = lookup_in(s, ip);

    // Populate the cache (bounded: clear when full).
    let entry = std::sync::Arc::new(info);
    if cache().len() >= CACHE_MAX {
        cache().clear();
    }
    cache().insert(ip, std::sync::Arc::clone(&entry));

    entry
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
    }
}

/// Resolves an ASN number to its name via the `asns` table
/// (key: `asn.to_be_bytes()`, value: JSON object or array of objects).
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
        .find_map(|v| v.get("as_name").and_then(|s| s.as_str()))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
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
