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
//! ChaCha20-Poly1305 per 64 KiB chunk). ProxyAuth can periodically fetch
//! that archive over HTTP, decrypt it, and rebuild a local LMDB copy via
//! [`heed`]. Lookups then stay on disk (mmap), not in RAM.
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
            asn: "-".to_string(),
            asn_name: "-".to_string(),
            city: "-".to_string(),
            country: "-".to_string(),
        }
    }
}

/// The local LMDB copy of the IPDB archive, opened once at startup.
///
/// `None` until [`init`] succeeds; every lookup falls back to
/// `GeoInfo::unknown()` when the store was never opened or the
/// database does not exist yet (first sync not completed).
static STORE: OnceLock<Option<heed::Env>> = OnceLock::new();

/// Opens (or creates) the local LMDB database at `path` and makes it
/// available to [`lookup`]. Called once at startup when the `geoip`
/// config section is enabled.
pub fn init(path: &str) {
    // SAFETY: heed's EnvOpenOptions::open is the documented, safe-in-
    // practice entry point (it internally mmaps the environment file);
    // the unsafe wrapper only exists because heed exposes raw mmap.
    let env = unsafe {
        heed::EnvOpenOptions::new()
            .map_size(64 * 1024 * 1024)
            .max_dbs(8)
            .open(path)
    };
    match env {
        Ok(env) => {
            info!(path, "GeoIP: local LMDB store opened");
            let _ = STORE.set(Some(env));
        }
        Err(e) => {
            warn!(path, error = %e, "GeoIP: cannot open local LMDB store; lookups will render '-'");
            let _ = STORE.set(None);
        }
    }
}

/// Returns the opened LMDB environment, if the GeoIP feature is enabled.
fn env() -> Option<&'static heed::Env> {
    STORE.get().and_then(|o| o.as_ref())
}

/// Looks up an IP in the local database.
///
/// Strategy: probe exact binary prefix keys from the most specific
/// prefix length down to the default route (33 probes for IPv4, 129 for
/// IPv6 — LMDB exact gets on an mmap'd B-tree, cheap). The first hit is
/// the longest matching prefix. The ASN name is resolved through the
/// `asns` table.
pub fn lookup(ip: IpAddr) -> GeoInfo {
    let Some(env) = env() else {
        return GeoInfo::unknown();
    };
    let Ok(rtxn) = env.read_txn() else {
        return GeoInfo::unknown();
    };

    let asns = open_db::<heed::types::Bytes, heed::types::Bytes>(env, "asns");

    let mut asn: Option<u32> = None;
    let mut country: Option<String> = None;
    let mut city: Option<String> = None;

    // prefixes_v2: key = [family, prefix_len, network octets].
    let prefixes = open_db::<heed::types::Bytes, heed::types::Bytes>(env, "prefixes_v2");
    if let Some(hit) = prefixes
        .as_ref()
        .and_then(|db| probe_prefix(&rtxn, db.clone(), ip))
    {
        // Value is a JSON array of records; merge the fields we need.
        if let Ok(records) = serde_json::from_slice::<serde_json::Value>(&hit)
            && let Some(arr) = records.as_array()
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
        .and_then(|n| lookup_asn_name(&rtxn, asns.as_ref(), n))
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
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let items = value.as_array().cloned().unwrap_or_else(|| vec![value]);
    items
        .iter()
        .find_map(|v| v.get("as_name").and_then(|s| s.as_str()))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Opens a database by name, ignoring missing tables.
fn open_db<K, D>(env: &heed::Env, name: &str) -> Option<heed::Database<K, D>>
where
    K: 'static,
    D: 'static,
{
    // heed's create_database requires a write transaction, but we can
    // use it in read-only mode by opening a txn, creating the db, and
    // immediately dropping the txn (the db handle stays valid).
    let mut wtxn = env.write_txn().ok()?;
    let db = env.create_database::<K, D>(&mut wtxn, Some(name)).ok()?;
    // Commit the (empty) txn to finalize the database creation if needed.
    let _ = wtxn.commit();
    Some(db)
}

/// Longest-prefix probe: tries exact keys `[family, len, network]` from
/// the most specific prefix length down to 0.
fn probe_prefix(
    rtxn: &heed::RoTxn,
    db: heed::Database<heed::types::Bytes, heed::types::Bytes>,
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
