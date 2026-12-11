//! Full GeoIP lookup reproducing the `ipdb lookup` JSON record from the
//! local LMDB store populated by the ipdb archive import.
//!
//! Used by the `proxyauth lookup <IP>` CLI command: same record shape as
//! `ipdb lookup` (summary + routing/registration/custom sections +
//! geolocation consensus), rebuilt from the five imported tables
//! (`prefixes_v2`, `asns`, `sources`, `geo_ranges`, `geo_locations`).
//!
//! `max_sources` mirrors ipdb's `LOOKUP_MAX_SOURCES`: the `sources` list
//! of every record is truncated to that many entries while `seen_by` keeps
//! the real total. `0` means no limit.

use serde_json::{Map, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::GEO_SOURCE_PRIORITY;

/// Source whose ASN metadata (as_name / organization / country_code) is
/// preferred for enrichment — same constant as ipdb.
const CAIDA_SOURCE: &str = "CAIDA AS-to-Organization";

/// CAIDA enrichment for one ASN.
#[derive(Clone, Default)]
struct AsInfo {
    as_name: Option<String>,
    organization: Option<String>,
    country: Option<String>,
}

/// One GeoIP source's answer for the queried IP.
struct GeoAnswer {
    source: String,
    /// "start-end" (range storage) or the covering prefix (legacy records).
    range: String,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    accuracy_radius_km: Option<u32>,
}

/// One grouped location of the geolocation merge step.
struct MergedLocation {
    status: &'static str,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    sources: Vec<String>,
    country_sources: Vec<String>,
}

/// Looks up `ip` in the LMDB database at `db_path` and returns the full
/// JSON record (pretty-printed by the caller). `max_sources` truncates the
/// per-record `sources` list (0 = no limit); `seen_by` stays the real total.
pub fn lookup_json(db_path: &str, ip: IpAddr, max_sources: usize) -> Result<Value, String> {
    // Custom internal ranges take precedence over the database. The CLI
    // resolves PTRs synchronously — a short block is acceptable here.
    if let Some(entry) = super::custom_range_match(ip) {
        let hostname = if entry.resolve_hostname {
            super::resolve_hostname_sync(&ip)
        } else {
            None
        };
        return Ok(custom_range_json(ip, &entry, hostname.as_deref()));
    }

    // Private/local addresses never resolve to internet data — unless the
    // global reverse-DNS switch names them from their PTR record.
    if super::is_local_or_private(ip) {
        let hostname = if super::resolve_hostname_enabled() {
            super::resolve_hostname_sync(&ip)
        } else {
            None
        };
        return Ok(private_ip_json(ip, hostname.as_deref()));
    }

    if !std::path::Path::new(db_path).exists() {
        return Err(format!(
            "GeoIP database not found at {db_path} — enable the geoip section or wait for the first archive import"
        ));
    }
    // SAFETY: heed's EnvOpenOptions::open is the documented entry point.
    // Read-only usage (read_txn only), so this is safe against the running
    // server holding the same environment — LMDB is multi-process.
    let env = unsafe {
        heed::EnvOpenOptions::new()
            .map_size(8 * 1024 * 1024 * 1024)
            .max_dbs(8)
            .open(db_path)
    }
    .map_err(|e| format!("cannot open {db_path}: {e}"))?;

    // First read txn: open the table handles and commit it so the handles'
    // metadata is shared with the env (heed's documented requirement when
    // reading an environment another process wrote to).
    {
        let rtxn = env.read_txn().map_err(|e| format!("read txn: {e}"))?;
        for name in [
            "prefixes_v2",
            "asns",
            "sources",
            "geo_ranges",
            "geo_locations",
        ] {
            env.open_database::<heed::types::Bytes, heed::types::Bytes>(&rtxn, Some(name))
                .map_err(|e| format!("table '{name}': {e}"))?
                .ok_or_else(|| {
                    format!("table '{name}' missing — the database looks empty or was built by another version")
                })?;
        }
        rtxn.commit().map_err(|e| format!("commit: {e}"))?;
    }

    let rtxn = env.read_txn().map_err(|e| format!("read txn: {e}"))?;
    let prefixes = env
        .open_database::<heed::types::Bytes, heed::types::Bytes>(&rtxn, Some("prefixes_v2"))
        .map_err(|e| format!("prefixes_v2: {e}"))?
        .ok_or("table 'prefixes_v2' missing")?;
    let asns = env
        .open_database::<heed::types::Bytes, heed::types::Bytes>(&rtxn, Some("asns"))
        .map_err(|e| format!("asns: {e}"))?
        .ok_or("table 'asns' missing")?;
    let geo_ranges = env
        .open_database::<heed::types::Bytes, heed::types::Bytes>(&rtxn, Some("geo_ranges"))
        .map_err(|e| format!("geo_ranges: {e}"))?
        .ok_or("table 'geo_ranges' missing")?;
    let geo_locations = env
        .open_database::<heed::types::Bytes, heed::types::Bytes>(&rtxn, Some("geo_locations"))
        .map_err(|e| format!("geo_locations: {e}"))?
        .ok_or("table 'geo_locations' missing")?;

    // Source registry: id -> (name, range-storage flag).
    let sources_db = env
        .open_database::<heed::types::Bytes, heed::types::Bytes>(&rtxn, Some("sources"))
        .map_err(|e| format!("sources: {e}"))?
        .ok_or("table 'sources' missing")?;
    let mut registry: HashMap<u16, (String, bool)> = HashMap::new();
    if let Ok(iter) = sources_db.iter(&rtxn) {
        for item in iter {
            let Ok((_, value)) = item else { continue };
            let Ok(info) = serde_json::from_slice::<Value>(value) else {
                continue;
            };
            let Some(id) = info.get("id").and_then(Value::as_u64).map(|v| v as u16) else {
                continue;
            };
            let name = info
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let is_range = info.get("storage").and_then(Value::as_str) == Some("ranges");
            registry.insert(id, (name, is_range));
        }
    }

    // GeoIP consensus priority: range sources in GEO_SOURCE_PRIORITY order.
    let rank = |name: &str| {
        GEO_SOURCE_PRIORITY
            .iter()
            .position(|p| *p == name)
            .unwrap_or(usize::MAX)
    };
    let mut priority: Vec<String> = registry
        .values()
        .filter(|(_, is_range)| *is_range)
        .map(|(name, _)| name.clone())
        .collect();
    priority.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.cmp(b)));

    let mut asn_cache: HashMap<u32, AsInfo> = HashMap::new();
    let mut geo_answers: Vec<GeoAnswer> = Vec::new();
    // One section per record kind, filled with the MOST specific hit only.
    // The prefix length is tracked next to the section (ipdb skips it in
    // the serialized JSON but needs it for the summary).
    let mut routing: Option<(Value, u8)> = None;
    let mut registration: Option<(Value, u8)> = None;
    let mut custom: Option<(Value, u8)> = None;

    // prefixes_v2: probe every prefix length from most specific down.
    for key in candidate_keys(ip) {
        let Ok(Some(raw)) = prefixes.get(&rtxn, &key) else {
            continue;
        };
        let Ok(records) = serde_json::from_slice::<Vec<Value>>(raw) else {
            continue;
        };
        let Some((cidr, prefix_len, broad)) = decode_key(&key) else {
            continue;
        };
        for (slot, kind) in [
            (&mut routing, "bgp"),
            (&mut registration, "rir"),
            (&mut custom, "custom"),
        ] {
            if slot.is_none()
                && let Some(section) = build_section(
                    &cidr,
                    prefix_len,
                    broad,
                    kind,
                    &records,
                    &registry,
                    &asns,
                    &rtxn,
                    &mut asn_cache,
                    max_sources,
                )
            {
                *slot = Some((section, prefix_len));
            }
        }
        // Legacy Geo records stored by prefix (pre range-storage): one
        // answer per source that saw the record.
        for record in records
            .iter()
            .filter(|r| r.get("kind").and_then(Value::as_str) == Some("geo"))
        {
            let Some(ids) = record.get("sources").and_then(Value::as_array) else {
                continue;
            };
            for id in ids.iter().filter_map(Value::as_u64) {
                let Some((name, _)) = registry.get(&(id as u16)) else {
                    continue;
                };
                geo_answers.push(GeoAnswer {
                    source: name.clone(),
                    range: cidr.clone(),
                    country: opt_str(record, "country_code"),
                    region: opt_str(record, "region"),
                    city: opt_str(record, "city"),
                    latitude: record.get("latitude").and_then(Value::as_f64),
                    longitude: record.get("longitude").and_then(Value::as_f64),
                    accuracy_radius_km: record
                        .get("accuracy_radius")
                        .and_then(Value::as_u64)
                        .map(|v| v as u32),
                });
            }
        }
    }

    // Range-stored GeoIP sources: one probe per source.
    for (id, (name, is_range)) in &registry {
        if !is_range {
            continue;
        }
        if let Some(answer) = geo_range_answer(&rtxn, &geo_ranges, &geo_locations, *id, name, ip) {
            geo_answers.push(answer);
        }
    }

    let geolocation = consensus(&mut geo_answers, &priority);

    // ---- summary ----
    let mut summary = Map::new();
    // Most specific non-broad section wins (a default/overly-broad route
    // does not designate the holder of the IP).
    let network = [routing.as_ref(), registration.as_ref(), custom.as_ref()]
        .into_iter()
        .flatten()
        .filter(|(s, _)| s.get("broad_route").is_none())
        .max_by_key(|(_, len)| *len)
        .and_then(|(s, _)| s.get("prefix").and_then(Value::as_str).map(str::to_string));
    if let Some(prefix) = &network {
        summary.insert("network".into(), Value::String(prefix.clone()));
    }
    // Owner: top routing record (or custom), skipping broad routes.
    let owner = [routing.as_ref(), custom.as_ref()]
        .into_iter()
        .flatten()
        .filter(|(s, _)| s.get("broad_route").is_none())
        .find_map(|(s, _)| s.get("records").and_then(Value::as_array)?.first());
    if let Some(top) = owner {
        insert_if_present(&mut summary, "asn", top, "origin_asn");
        insert_if_present(&mut summary, "as_name", top, "as_name");
        insert_if_present(&mut summary, "organization", top, "organization");
        insert_if_present(
            &mut summary,
            "organization_country",
            top,
            "organization_country",
        );
    }
    if let Some(top) = registration
        .as_ref()
        .and_then(|(s, _)| s.get("records").and_then(Value::as_array)?.first())
    {
        // ipdb emits `registry` before `registered_country`.
        if let Some(first) = top
            .get("sources")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
        {
            summary.insert(
                "registry".into(),
                Value::String(first.trim_start_matches("rir:").to_string()),
            );
        }
        insert_if_present(&mut summary, "registered_country", top, "country_code");
    }
    // Position: GeoIP consensus, else a CSV import carrying country/coords.
    let mut matched_geo = false;
    if let Some(geo) = &geolocation {
        matched_geo = true;
        let c = &geo["consensus"];
        copy_into(&mut summary, c, "country", "geo_country");
        if let Some(agreement) = c.get("agreement").and_then(Value::as_str) {
            summary.insert("geo_agreement".into(), Value::String(agreement.to_string()));
        }
        copy_into(&mut summary, c, "location_from", "geo_source");
        let country = c.get("country").and_then(Value::as_str);
        if let Some(country) = country {
            let agreeing: Vec<Value> = geo["providers"]
                .as_array()
                .map(|providers| {
                    providers
                        .iter()
                        .filter(|a| a.get("country").and_then(Value::as_str) == Some(country))
                        .filter_map(|a| a.get("source").cloned())
                        .collect()
                })
                .unwrap_or_default();
            if !agreeing.is_empty() {
                summary.insert("geo_country_sources".into(), Value::Array(agreeing));
            }
        }
        copy_into(&mut summary, c, "region", "region");
        copy_into(&mut summary, c, "city", "city");
        copy_into(&mut summary, c, "latitude", "latitude");
        copy_into(&mut summary, c, "longitude", "longitude");
        copy_into(&mut summary, c, "accuracy_radius_km", "accuracy_radius_km");
    } else if let Some(top) = custom
        .as_ref()
        .and_then(|(s, _)| s.get("records").and_then(Value::as_array))
        .and_then(|records| {
            records
                .iter()
                .find(|r| r.get("country_code").is_some() || r.get("latitude").is_some())
        })
    {
        copy_into(&mut summary, top, "country_code", "geo_country");
        copy_into(&mut summary, top, "region", "region");
        copy_into(&mut summary, top, "city", "city");
        copy_into(&mut summary, top, "latitude", "latitude");
        copy_into(&mut summary, top, "longitude", "longitude");
        copy_into(&mut summary, top, "accuracy_radius", "accuracy_radius_km");
    }

    let mut out = Map::new();
    out.insert("ip".into(), Value::String(ip.to_string()));
    out.insert(
        "matched".into(),
        Value::Bool(network.is_some() || matched_geo),
    );
    out.insert("summary".into(), Value::Object(summary));
    if let Some((section, _)) = routing {
        out.insert("routing".into(), section);
    }
    if let Some((section, _)) = registration {
        out.insert("registration".into(), section);
    }
    if let Some(geo) = geolocation {
        out.insert("geolocation".into(), geo);
    }
    if let Some((section, _)) = custom {
        out.insert("custom".into(), section);
    }
    Ok(Value::Object(out))
}

/// JSON for an IP covered by a configured custom range.
fn custom_range_json(ip: IpAddr, entry: &super::CustomEntry, hostname: Option<&str>) -> Value {
    let name = hostname.or(entry.name.as_deref()).filter(|s| !s.is_empty());
    let mut summary = Map::new();
    if let Some(name) = name {
        summary.insert("as_name".into(), Value::String(name.to_string()));
    }
    if let Some(city) = entry.city.as_deref().filter(|s| !s.is_empty()) {
        summary.insert("city".into(), Value::String(city.to_string()));
    }
    if let Some(country) = entry.country.as_deref().filter(|s| !s.is_empty()) {
        summary.insert("country".into(), Value::String(country.to_string()));
    }

    let mut range = Map::new();
    range.insert("prefix".into(), Value::String(entry.net.to_string_cidr()));
    if let Some(name) = name {
        range.insert("name".into(), Value::String(name.to_string()));
    }
    if let Some(city) = entry.city.as_deref().filter(|s| !s.is_empty()) {
        range.insert("city".into(), Value::String(city.to_string()));
    }
    if let Some(country) = entry.country.as_deref().filter(|s| !s.is_empty()) {
        range.insert("country".into(), Value::String(country.to_string()));
    }
    if let Some(region) = entry.region.as_deref().filter(|s| !s.is_empty()) {
        range.insert("region".into(), Value::String(region.to_string()));
    }
    range.insert(
        "resolve_hostname".into(),
        Value::Bool(entry.resolve_hostname),
    );

    let mut out = Map::new();
    out.insert("ip".into(), Value::String(ip.to_string()));
    out.insert("matched".into(), Value::Bool(!summary.is_empty()));
    out.insert("source".into(), Value::String("custom_range".into()));
    out.insert("summary".into(), Value::Object(summary));
    out.insert("custom_range".into(), Value::Object(range));
    Value::Object(out)
}

/// JSON for a private/local address: no internet data by design. A PTR
/// hostname (when `geoip.resolve_hostname` is on) is the only thing that
/// may be reported.
fn private_ip_json(ip: IpAddr, hostname: Option<&str>) -> Value {
    let mut summary = Map::new();
    if let Some(hostname) = hostname {
        summary.insert("as_name".into(), Value::String(hostname.to_string()));
    }
    let mut out = Map::new();
    out.insert("ip".into(), Value::String(ip.to_string()));
    out.insert("matched".into(), Value::Bool(hostname.is_some()));
    out.insert("private".into(), Value::Bool(true));
    if hostname.is_some() {
        out.insert("source".into(), Value::String("hostname".into()));
    }
    out.insert("summary".into(), Value::Object(summary));
    Value::Object(out)
}

/// Copies `from_key` of `source` into `target` under `to_key`, only when
/// present and non-null.
fn copy_into(target: &mut Map<String, Value>, source: &Value, from_key: &str, to_key: &str) {
    if let Some(v) = source.get(from_key)
        && !v.is_null()
    {
        target.insert(to_key.to_string(), v.clone());
    }
}

/// Same, but `source` is any Value and the field must exist non-null.
fn insert_if_present(
    target: &mut Map<String, Value>,
    to_key: &str,
    source: &Value,
    from_key: &str,
) {
    if let Some(v) = source.get(from_key)
        && !v.is_null()
    {
        target.insert(to_key.to_string(), v.clone());
    }
}

fn opt_str(record: &Value, key: &str) -> Option<String> {
    record
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Builds the section for one record kind from the records of one prefix
/// key — `None` when the key holds no record of that kind.
///
/// Mirrors ipdb's `Section` serialization: `prefix`, `broad_route` (only
/// when true) and `records` — the prefix length stays internal.
#[allow(clippy::too_many_arguments)]
fn build_section(
    cidr: &str,
    prefix_len: u8,
    broad: bool,
    kind: &str,
    records: &[Value],
    registry: &HashMap<u16, (String, bool)>,
    asns: &heed::Database<heed::types::Bytes, heed::types::Bytes>,
    rtxn: &heed::RoTxn,
    asn_cache: &mut HashMap<u32, AsInfo>,
    max_sources: usize,
) -> Option<Value> {
    let mut views: Vec<Value> = records
        .iter()
        .filter(|r| r.get("kind").and_then(Value::as_str) == Some(kind))
        .filter_map(|r| record_view(r, registry, asns, rtxn, asn_cache, max_sources))
        .collect();
    if views.is_empty() {
        return None;
    }
    // Most-seen first.
    views.sort_by(|a, b| {
        b.get("seen_by")
            .and_then(Value::as_u64)
            .cmp(&a.get("seen_by").and_then(Value::as_u64))
    });
    let _ = prefix_len; // tracked by the caller, not serialized (ipdb skips it)
    let mut section = Map::new();
    section.insert("prefix".into(), Value::String(cidr.to_string()));
    if broad {
        section.insert("broad_route".into(), Value::Bool(true));
    }
    section.insert("records".into(), Value::Array(views));
    Some(Value::Object(section))
}

/// Turns one stored prefix record into its public view: source ids resolved
/// to names (truncated to `max_sources`, `seen_by` keeping the real total),
/// ASN enriched with CAIDA metadata.
fn record_view(
    record: &Value,
    registry: &HashMap<u16, (String, bool)>,
    asns: &heed::Database<heed::types::Bytes, heed::types::Bytes>,
    rtxn: &heed::RoTxn,
    asn_cache: &mut HashMap<u32, AsInfo>,
    max_sources: usize,
) -> Option<Value> {
    let ids: Vec<u16> = record
        .get("sources")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_u64)
        .map(|v| v as u16)
        .collect();
    if ids.is_empty() {
        return None;
    }
    let names: Vec<String> = ids
        .iter()
        .map(|id| {
            registry
                .get(id)
                .map(|(name, _)| name.clone())
                .unwrap_or_else(|| format!("source#{id}"))
        })
        .collect();
    // seen_by keeps the real total; only the list is shortened.
    let seen_by = names.len();
    let shown: Vec<Value> = {
        let list: &[String] = if max_sources > 0 {
            &names[..max_sources.min(names.len())]
        } else {
            &names
        };
        list.iter().map(|s| Value::String(s.clone())).collect()
    };

    let info = record
        .get("origin_asn")
        .and_then(Value::as_u64)
        .map(|asn| caida_info(asns, rtxn, asn as u32, asn_cache))
        .unwrap_or_default();

    // Field order mirrors ipdb's RecordView serialization.
    let mut out = Map::new();
    out.insert("kind".into(), record.get("kind")?.clone());
    insert_if_present(&mut out, "origin_asn", record, "origin_asn");
    // as_name / organization: record value first, CAIDA as fallback.
    let as_name = opt_str(record, "as_name").or(info.as_name);
    if let Some(v) = as_name {
        out.insert("as_name".into(), Value::String(v));
    }
    let organization = opt_str(record, "organization").or(info.organization);
    if let Some(v) = organization {
        out.insert("organization".into(), Value::String(v));
    }
    if let Some(v) = info.country {
        out.insert("organization_country".into(), Value::String(v));
    }
    for key in [
        "country_code",
        "status",
        "region",
        "city",
        "latitude",
        "longitude",
        "accuracy_radius",
        "provider",
        "provider_type",
    ] {
        insert_if_present(&mut out, key, record, key);
    }
    for flag in [
        "is_vpn",
        "is_proxy",
        "is_tor",
        "is_datacenter",
        "is_anycast",
    ] {
        if record.get(flag).and_then(Value::as_bool) == Some(true) {
            out.insert(flag.into(), Value::Bool(true));
        }
    }
    insert_if_present(&mut out, "confidence", record, "confidence");
    out.insert("seen_by".into(), Value::Number(seen_by.into()));
    out.insert("sources".into(), Value::Array(shown));
    Some(Value::Object(out))
}

/// CAIDA metadata for one ASN (cached per lookup).
fn caida_info(
    asns: &heed::Database<heed::types::Bytes, heed::types::Bytes>,
    rtxn: &heed::RoTxn,
    asn: u32,
    cache: &mut HashMap<u32, AsInfo>,
) -> AsInfo {
    if let Some(info) = cache.get(&asn) {
        return info.clone();
    }
    let mut info = AsInfo::default();
    if let Ok(Some(raw)) = asns.get(rtxn, &asn.to_be_bytes())
        && let Ok(value) = serde_json::from_slice::<Value>(raw)
    {
        let items: Vec<Value> = value.as_array().cloned().unwrap_or_else(|| vec![value]);
        if let Some(caida) = items
            .iter()
            .find(|v| v.get("source").and_then(Value::as_str) == Some(CAIDA_SOURCE))
        {
            let field = |name: &str| opt_str(caida, name);
            info = AsInfo {
                as_name: field("as_name"),
                organization: field("organization"),
                country: field("country_code"),
            };
        }
    }
    cache.insert(asn, info.clone());
    info
}

/// Probes `geo_ranges` / `geo_locations` for one range-storage source.
fn geo_range_answer(
    rtxn: &heed::RoTxn,
    geo_ranges: &heed::Database<heed::types::Bytes, heed::types::Bytes>,
    geo_locations: &heed::Database<heed::types::Bytes, heed::types::Bytes>,
    source_id: u16,
    source_name: &str,
    ip: IpAddr,
) -> Option<GeoAnswer> {
    let (family, bytes): (u8, Vec<u8>) = match ip {
        IpAddr::V4(a) => (4, a.octets().to_vec()),
        IpAddr::V6(a) => (6, a.octets().to_vec()),
    };
    let mut key = source_id.to_be_bytes().to_vec();
    key.push(family);
    key.extend_from_slice(&bytes);
    let Ok(Some((found, value))) = geo_ranges.get_lower_than_or_equal_to(rtxn, &key) else {
        return None;
    };
    if found.len() != key.len() || found[..3] != key[..3] || value.len() != bytes.len() + 4 {
        return None;
    }
    let end = &value[..bytes.len()];
    if end < bytes.as_slice() {
        return None; // the IP falls after the end of the previous range
    }
    let raw = geo_locations.get(rtxn, &value[bytes.len()..]).ok()??;
    let location: Value = serde_json::from_slice(raw).ok()?;
    let to_ip = |b: &[u8]| -> String {
        match family {
            4 => <[u8; 4]>::try_from(b)
                .map(Ipv4Addr::from)
                .map(|a| a.to_string())
                .unwrap_or_default(),
            _ => <[u8; 16]>::try_from(b)
                .map(Ipv6Addr::from)
                .map(|a| a.to_string())
                .unwrap_or_default(),
        }
    };
    Some(GeoAnswer {
        source: source_name.to_string(),
        range: format!("{}-{}", to_ip(&found[3..]), to_ip(end)),
        country: opt_str(&location, "country"),
        region: opt_str(&location, "region"),
        city: opt_str(&location, "city"),
        latitude: location.get("latitude").and_then(Value::as_f64),
        longitude: location.get("longitude").and_then(Value::as_f64),
        accuracy_radius_km: location
            .get("accuracy_radius")
            .and_then(Value::as_u64)
            .map(|v| v as u32),
    })
}

/// Candidate prefix keys for `ip`, from the most specific prefix down to
/// the default route (33 probes for IPv4, 129 for IPv6).
fn candidate_keys(ip: IpAddr) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    match ip {
        IpAddr::V4(addr) => {
            let value = u32::from(addr);
            for prefix in (0..=32_u8).rev() {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let network = Ipv4Addr::from(value & mask);
                let mut key = Vec::with_capacity(6);
                key.push(4);
                key.push(prefix);
                key.extend_from_slice(&network.octets());
                keys.push(key);
            }
        }
        IpAddr::V6(addr) => {
            let value = u128::from(addr);
            for prefix in (0..=128_u8).rev() {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let network = Ipv6Addr::from(value & mask);
                let mut key = Vec::with_capacity(18);
                key.push(6);
                key.push(prefix);
                key.extend_from_slice(&network.octets());
                keys.push(key);
            }
        }
    }
    keys
}

/// Decodes a prefix key into (CIDR string, prefix length, is-broad).
fn decode_key(key: &[u8]) -> Option<(String, u8, bool)> {
    match (key.first()?, key.len()) {
        (4, 6) => {
            let octets: [u8; 4] = key[2..6].try_into().ok()?;
            let addr = Ipv4Addr::from(octets);
            let len = key[1];
            Some((format!("{addr}/{len}"), len, len < 8))
        }
        (6, 18) => {
            let octets: [u8; 16] = key[2..18].try_into().ok()?;
            let addr = Ipv6Addr::from(octets);
            let len = key[1];
            Some((format!("{addr}/{len}"), len, len < 16))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- consensus

/// Comparable city name: lowercase, no accents or punctuation
/// (« São Paulo » = « sao paulo »).
fn fold_city(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.trim().to_lowercase().chars() {
        let mapped = match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ą' => "a",
            'ç' | 'ć' | 'č' => "c",
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ę' | 'ě' => "e",
            'ì' | 'í' | 'î' | 'ï' | 'ī' | 'ı' => "i",
            'ñ' | 'ń' | 'ň' => "n",
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ő' => "o",
            'ù' | 'ú' | 'û' | 'ü' | 'ū' | 'ů' | 'ű' => "u",
            'ý' | 'ÿ' => "y",
            'ś' | 'š' | 'ş' | 'ș' => "s",
            'ź' | 'ż' | 'ž' => "z",
            'ł' => "l",
            'ř' => "r",
            'ť' | 'ț' => "t",
            'ď' => "d",
            'ß' => "ss",
            '-' | '\'' | '’' | '.' => " ",
            _ => "",
        };
        if mapped.is_empty() {
            if c.is_alphanumeric() || c == ' ' {
                out.push(c);
            }
        } else {
            out.push_str(mapped);
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Distance under which two source positions count as the same place.
const SAME_PLACE_KM: f64 = 40.0;

fn haversine_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (lat1, lon1, lat2, lon2) = (
        a.0.to_radians(),
        a.1.to_radians(),
        b.0.to_radians(),
        b.1.to_radians(),
    );
    let h = ((lat2 - lat1) / 2.0).sin().powi(2)
        + lat1.cos() * lat2.cos() * ((lon2 - lon1) / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().asin()
}

fn same_place(a: &MergedLocation, b: &GeoAnswer) -> bool {
    if a.country != b.country {
        return false;
    }
    let norm = |s: &Option<String>| s.as_deref().map(fold_city);
    if let (Some(x), Some(y)) = (norm(&a.city), norm(&b.city))
        && x == y
    {
        return true;
    }
    match (a.latitude, a.longitude, b.latitude, b.longitude) {
        (Some(la), Some(lo), Some(lb), Some(lob)) => {
            haversine_km((la, lo), (lb, lob)) <= SAME_PLACE_KM
        }
        _ => false,
    }
}

fn rank(source: &str, priority: &[String]) -> usize {
    priority
        .iter()
        .position(|p| p == source)
        .unwrap_or(usize::MAX)
}

fn answer_to_json(a: &GeoAnswer) -> Value {
    let mut out = Map::new();
    out.insert("source".into(), Value::String(a.source.clone()));
    out.insert("range".into(), Value::String(a.range.clone()));
    for (key, value) in [
        (
            "country",
            a.country.as_ref().map(|v| Value::String(v.clone())),
        ),
        (
            "region",
            a.region.as_ref().map(|v| Value::String(v.clone())),
        ),
        ("city", a.city.as_ref().map(|v| Value::String(v.clone()))),
        ("latitude", a.latitude.map(Value::from)),
        ("longitude", a.longitude.map(Value::from)),
        (
            "accuracy_radius_km",
            a.accuracy_radius_km.map(|v| Value::from(v as u64)),
        ),
    ] {
        if let Some(v) = value {
            out.insert(key.into(), v);
        }
    }
    Value::Object(out)
}

fn merged_to_json(m: &MergedLocation) -> Value {
    let mut out = Map::new();
    out.insert("status".into(), Value::String(m.status.to_string()));
    for key in ["country", "region", "city"] {
        let value = match key {
            "country" => m.country.as_ref(),
            "region" => m.region.as_ref(),
            _ => m.city.as_ref(),
        };
        if let Some(v) = value {
            out.insert(key.into(), Value::String(v.clone()));
        }
    }
    if let Some(v) = m.latitude {
        out.insert("latitude".into(), Value::from(v));
    }
    if let Some(v) = m.longitude {
        out.insert("longitude".into(), Value::from(v));
    }
    out.insert(
        "sources".into(),
        Value::Array(m.sources.iter().map(|s| Value::String(s.clone())).collect()),
    );
    if !m.country_sources.is_empty() {
        out.insert(
            "country_sources".into(),
            Value::Array(
                m.country_sources
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    Value::Object(out)
}

/// Groups the (priority-sorted) answers into distinct locations.
fn merge(answers: &[GeoAnswer], winner: Option<&str>, priority: &[String]) -> Vec<MergedLocation> {
    let mut groups: Vec<MergedLocation> = Vec::new();
    // Only a city constitutes a place; a source without a city gives country only.
    let has_place = |a: &GeoAnswer| a.city.is_some();
    for a in answers.iter().filter(|a| has_place(a)) {
        if let Some(g) = groups
            .iter_mut()
            .find(|g| g.city.is_some() && same_place(g, a))
        {
            g.sources.push(a.source.clone());
            if g.city.is_none() {
                g.city = a.city.clone();
            }
            if g.region.is_none() {
                g.region = a.region.clone();
            }
            continue;
        }
        groups.push(MergedLocation {
            status: "possible",
            country: a.country.clone(),
            region: a.region.clone(),
            city: a.city.clone(),
            latitude: a.latitude,
            longitude: a.longitude,
            sources: vec![a.source.clone()],
            country_sources: Vec::new(),
        });
    }
    for a in answers
        .iter()
        .filter(|a| !has_place(a) && a.country.is_some())
    {
        if let Some(g) = groups.iter_mut().find(|g| g.country == a.country) {
            g.country_sources.push(a.source.clone());
        } else {
            groups.push(MergedLocation {
                status: "possible",
                country: a.country.clone(),
                region: None,
                city: None,
                latitude: None,
                longitude: None,
                sources: vec![a.source.clone()],
                country_sources: Vec::new(),
            });
        }
    }
    // Majority country first, then most sources, then highest-priority source.
    groups.sort_by_key(|g| {
        let best = g
            .sources
            .iter()
            .chain(&g.country_sources)
            .map(|s| rank(s, priority))
            .min()
            .unwrap_or(usize::MAX);
        (
            g.country.as_deref() != winner,
            std::cmp::Reverse(g.sources.len() + g.country_sources.len()),
            best,
        )
    });
    if let Some(first) = groups.first_mut() {
        first.status = "probable";
    }
    groups
}

/// Combines the answers: majority country (ties broken by priority), then
/// city/coordinates of the highest-priority agreeing source.
fn consensus(answers: &mut Vec<GeoAnswer>, priority: &[String]) -> Option<Value> {
    if answers.is_empty() {
        return None;
    }
    answers.sort_by_key(|a| rank(&a.source, priority));
    let mut votes: HashMap<&str, (usize, usize)> = HashMap::new(); // country -> (votes, best rank)
    for a in answers.iter() {
        if let Some(c) = a.country.as_deref() {
            let entry = votes.entry(c).or_insert((0, usize::MAX));
            entry.0 += 1;
            entry.1 = entry.1.min(rank(&a.source, priority));
        }
    }
    let total: usize = votes.values().map(|v| v.0).sum();
    let winner = votes
        .iter()
        .max_by(|a, b| a.1.0.cmp(&b.1.0).then(b.1.1.cmp(&a.1.1)))
        .map(|(c, _)| c.to_string());
    let agreeing = winner
        .as_deref()
        .and_then(|w| votes.get(w))
        .map(|v| v.0)
        .unwrap_or(0);
    let mut other_countries: Vec<String> = votes
        .keys()
        .filter(|c| Some(**c) != winner.as_deref())
        .map(|c| c.to_string())
        .collect();
    other_countries.sort();

    // A position without a city is a "country centre" point: prefer sources
    // that give a city, only fall back otherwise.
    let agrees = |a: &&GeoAnswer| winner.is_none() || a.country == winner;
    let has_coords = |a: &&GeoAnswer| a.latitude.is_some() && a.longitude.is_some();
    let located: Vec<&GeoAnswer> = answers
        .iter()
        .filter(agrees)
        .filter(has_coords)
        .filter(|a| a.city.is_some())
        .collect();
    let best = located
        .first()
        .copied()
        .or_else(|| answers.iter().filter(agrees).find(has_coords));
    let spread_km = if located.len() >= 2 {
        let mut max = 0f64;
        for (i, a) in located.iter().enumerate() {
            for b in &located[i + 1..] {
                max = max.max(haversine_km(
                    (a.latitude?, a.longitude?),
                    (b.latitude?, b.longitude?),
                ));
            }
        }
        Some(max.round() as u32)
    } else {
        None
    };
    // City / region: the agreeing highest-priority source, even without coordinates.
    let named = answers
        .iter()
        .find(|a| a.city.is_some() && a.country == winner);

    let mut c = Map::new();
    if let Some(v) = winner.as_ref() {
        c.insert("country".into(), Value::String(v.clone()));
    }
    c.insert(
        "agreement".into(),
        Value::String(format!("{agreeing}/{total}")),
    );
    c.insert("agreeing".into(), Value::Number(agreeing.into()));
    c.insert("total".into(), Value::Number(total.into()));
    if !other_countries.is_empty() {
        c.insert(
            "other_countries".into(),
            Value::Array(other_countries.into_iter().map(Value::String).collect()),
        );
    }
    let region = best
        .and_then(|b| b.region.clone())
        .or_else(|| named.and_then(|n| n.region.clone()));
    if let Some(v) = region {
        c.insert("region".into(), Value::String(v));
    }
    let city = best
        .and_then(|b| b.city.clone())
        .or_else(|| named.and_then(|n| n.city.clone()));
    if let Some(v) = city {
        c.insert("city".into(), Value::String(v));
    }
    if let Some(v) = best.and_then(|b| b.latitude) {
        c.insert("latitude".into(), Value::from(v));
    }
    if let Some(v) = best.and_then(|b| b.longitude) {
        c.insert("longitude".into(), Value::from(v));
    }
    if let Some(v) = best.and_then(|b| b.accuracy_radius_km) {
        c.insert("accuracy_radius_km".into(), Value::from(v as u64));
    }
    if let Some(b) = best {
        c.insert("location_from".into(), Value::String(b.source.clone()));
    }
    if let Some(v) = spread_km {
        c.insert("spread_km".into(), Value::from(v as u64));
    }

    let merged = merge(answers, winner.as_deref(), priority);
    let geo = Map::from_iter([
        ("consensus".to_string(), Value::Object(c)),
        (
            "merged".to_string(),
            Value::Array(merged.iter().map(merged_to_json).collect()),
        ),
        (
            "providers".to_string(),
            Value::Array(answers.iter().map(answer_to_json).collect()),
        ),
    ]);
    Some(Value::Object(geo))
}
