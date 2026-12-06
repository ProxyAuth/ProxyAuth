# GeoIP Integration

ProxyAuth can enrich its access logs with geographic information about client IPs: ASN number, ASN name, city, and country. This requires an external [IPDB server](https://github.com/your-org/ipdb) running the `global-ip-intelligence` project.

## Configuration

Add a `geoip` section to your `config.json`:

```json
{
  "geoip": {
    "enabled": true,
    "url": "https://ipdb.example.com/v1/db/archive",
    "version_url": "https://ipdb.example.com/v1/version",
    "key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "refresh_interval_secs": 21600,
    "db_path": "data/geoip"
  }
}
```

### Fields

- **`enabled`** (bool, default `false`): Master switch. When `false`, all geo fields render as `"-"` and no background sync runs.

- **`url`** (string, required when enabled): HTTP(S) URL of the encrypted IPDB archive. This is the `/v1/db/archive` endpoint of your IPDB server.

- **`version_url`** (string, optional): HTTP(S) URL of the version-check endpoint (`/v1/version`). If absent, derived from `url` by replacing the last path segment with `version`.

- **`key`** (string, required when enabled): 64-character hex string (32 bytes) used to decrypt the archive. This is the same key configured on your IPDB server.

- **`refresh_interval_secs`** (u64, default `21600` = 6 hours): How often to check the remote version and re-import if changed. Set to `0` to disable the background sync (the archive is fetched once at startup if the local store is empty).

- **`db_path`** (string, default `"data/geoip"`): Filesystem path of the local LMDB database. Relative paths resolve from the working directory.

## Access Log Fields

Once GeoIP is enabled, four new fields become available in your access log format:

- **`[geo_asn]`**: Origin ASN number (e.g., `AS15169`). Renders as `"-"` when unknown.
- **`[geo_asn_name]`**: ASN name (e.g., `GOOGLE`, `CLOUDFLARE`). Renders as `"-"` when unknown.
- **`[geo_city]`**: City name (lower-case as stored by the database). Renders as `"-"` when unknown.
- **`[geo_country]`**: Country code (e.g., `FR`, `US`). Renders as `"-"` when unknown.

Example log format:

```json
{
  "logging": {
    "format": "[time] [ip] [geo_asn] [geo_asn_name] [geo_city] [geo_country] [method] [path] [status]"
  }
}
```

## Architecture

1. **Background sync task**: ProxyAuth periodically checks the remote database version via HTTP. If the version has changed (or if the local store is empty), it downloads the encrypted archive.

2. **Decryption**: The archive is decrypted chunk-by-chunk using ChaCha20-Poly1305. Each 64 KiB chunk is authenticated with a nonce derived from the chunk index.

3. **LMDB storage**: The decrypted tables (`prefixes_v2`, `asns`, `sources`, `geo_ranges`, `geo_locations`) are imported into a local LMDB database via the `heed` crate. Lookups stay on disk (mmap), not in RAM.

4. **Lookup**: For each request with a geo field in the log format, ProxyAuth probes the local database from the most-specific prefix length down to the default route (33 probes for IPv4, 129 for IPv6 — cheap LMDB exact gets on an mmap'd B-tree).

## Security

- The decryption key is stored in `config.json`. Ensure this file has restrictive permissions (e.g., `600`, owned by the ProxyAuth user).
- The local LMDB database contains sensitive geographic data. Ensure the `db_path` directory has appropriate permissions.
- The background sync task uses HTTPS by default; ensure your IPDB server uses a valid TLS certificate.

## Troubleshooting

- **"GeoIP: version check failed"**: The `version_url` is unreachable or returns an error. Check the URL and network connectivity.
- **"GeoIP: download/import failed"**: The archive URL is wrong, the key is invalid, or the LMDB path is not writable. Check the logs for details.
- **All geo fields show "-"**: The `geoip.enabled` flag is `false`, or the local database is empty (first sync not completed yet).

## See Also

- [IPDB project](https://github.com/your-org/ipdb) — the companion database server
- [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238) — TOTP (not related to GeoIP, but mentioned in the codebase)