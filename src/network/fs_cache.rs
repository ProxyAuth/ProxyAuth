//! In-memory cache for files served by static routes and
//! error pages.
//!
//! # Why
//!
//! Serving a static file cost up to five filesystem operations per
//! request (`canonicalize` ×2, `metadata` ×2, `read`), each via `tokio::fs`, so each with a round-trip
//! to tokio's blocking thread pool. The content, however,
//! rarely changes.
//!
//! # How
//!
//! * **Nothing is loaded at startup.** A file enters memory
//!   only on its first request, and only if it passes the
//!   `internal_cache` filters (size, extension, MIME type — see
//!   `config::internal_cache`).
//! * **Loaded once**: if multiple requests ask for the same
//!   time for a file not in the cache, only one reads it; the others
//!   wait and receive the same copy.
//! * **Other files are streamed from disk**, in
//!   64 KiB blocks: a 2 GB download costs a few tens
//!   of KiB of memory, not 2 GB (that was the case before: each request
//!   read the entire file into memory).
//! * Path resolutions, types (file / directory) and contents are
//!   kept in memory.
//! * An entry is **revalidated at most once per
//!   [`REVALIDATE_EVERY`]**: for a content, a single `stat` compares
//!   size and modification date; if it changed, it is re-read. A
//!   change on disk is therefore visible in less than a second,
//!   without restart — no manual invalidation needed.
//! * Failures (missing file…) are also memorized, for one second:
//!   a burst of requests to non-existent paths does not translate
//!   into a burst of system calls.
//! * Everything is bounded: `internal_cache.max_file_size` per file,
//!   `internal_cache.max_memory` total (least-recently-used eviction),
//!   [`MAX_PATHS`] path entries. Keys
//!   can come from arbitrary requests; memory, however, cannot
//!   grow without limit.
//! * The content is a shared [`Bytes`]: sending a cached file does not
//!   copy it.

use bytes::Bytes;
use once_cell::sync::Lazy;
use quick_cache::Weighter;
use quick_cache::sync::Cache;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Maximum delay before a disk change is taken into account.
pub const REVALIDATE_EVERY: Duration = Duration::from_secs(1);

/// Total memory dedicated to contents, if `init` was not called.
pub const BYTES_BUDGET: u64 = crate::config::internal_cache::DEFAULT_MAX_MEMORY;

/// Path resolution / file type entries.
pub const MAX_PATHS: usize = 50_000;

/// A read file, with enough to detect that it changed.
#[derive(Debug)]
pub struct CachedFile {
    pub bytes: Bytes,
    pub len: u64,
    pub modified: Option<SystemTime>,
}

impl CachedFile {
    /// Weak HTTP validator, derived from size and modification date
    /// (same principle as nginx).
    pub fn etag(&self) -> String {
        let nanos = self
            .modified
            .and_then(|m| m.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("W/\"{:x}-{:x}\"", self.len, nanos)
    }
}

#[derive(Clone)]
struct ContentEntry {
    file: Arc<CachedFile>,
    checked: Instant,
}

#[derive(Clone)]
struct ContentWeighter;

impl Weighter<PathBuf, ContentEntry> for ContentWeighter {
    fn weight(&self, key: &PathBuf, val: &ContentEntry) -> u64 {
        // The path counts too: a very large number of small files
        // should not bypass the budget.
        val.file.len + key.as_os_str().len() as u64 + 64
    }
}

/// A file contents cache, with its own memory budget.
///
/// There is one global one (`internal_cache.max_memory` from config.json)
/// and, for each vhost that sets its own `max_memory` in routes.yml,
/// a dedicated cache (shared by the vhost's routes).
pub struct FileCache {
    contents: Cache<PathBuf, ContentEntry, ContentWeighter>,
}

impl FileCache {
    pub fn with_budget(budget: u64) -> Self {
        // Estimate the number of entries to size the tables: assume
        // ~16 KiB files on average, bounded.
        let estimated = (budget / (16 * 1024)).clamp(64, 65_536) as usize;
        FileCache {
            contents: Cache::with_weighter(estimated, budget.max(1), ContentWeighter),
        }
    }
}

/// All file caches, resolved at startup.
struct FilePools {
    global: Option<Arc<FileCache>>,
    /// vhost → (budget, cache). A route that sets a `max_memory`
    /// different from its group has its own cache.
    by_vhost: std::collections::HashMap<Vec<String>, Vec<(u64, Arc<FileCache>)>>,
}

static POOLS: std::sync::OnceLock<FilePools> = std::sync::OnceLock::new();

/// Without `init` (tests): a global cache at the default budget.
static DEFAULT_POOL: Lazy<Arc<FileCache>> =
    Lazy::new(|| Arc::new(FileCache::with_budget(BYTES_BUDGET)));

/// Creates the file caches. Call once at startup, after loading routes.
///
/// The global cache exists only if `internal_cache.enabled` is `true`
/// in config.json; a vhost that enables the cache without setting its own
/// `max_memory` uses this global budget (the cache is then created for
/// it). Each vhost `max_memory` is added to the global budget.
pub fn init(
    global: &crate::config::internal_cache::InternalCacheConfig,
    routes: &[crate::config::config::RouteRule],
) {
    let _ = POOLS.set(FilePools::build(global, routes));
}

impl FilePools {
    fn build(
        global: &crate::config::internal_cache::InternalCacheConfig,
        routes: &[crate::config::config::RouteRule],
    ) -> Self {
        let global_enabled = global.enabled.unwrap_or(false);
        let mut needs_global = global_enabled;
        let mut by_vhost: std::collections::HashMap<Vec<String>, Vec<(u64, Arc<FileCache>)>> =
            std::collections::HashMap::new();
        for r in routes {
            let rc = r.internal_cache.as_ref();
            if !rc.and_then(|c| c.enabled).unwrap_or(global_enabled) {
                continue;
            }
            match rc.and_then(|c| c.max_memory).map(|b| b.0) {
                None => needs_global = true,
                Some(budget) => {
                    let entry = by_vhost.entry(r.vhost.clone()).or_default();
                    if !entry.iter().any(|(b, _)| *b == budget) {
                        entry.push((budget, Arc::new(FileCache::with_budget(budget))));
                    }
                }
            }
        }
        FilePools {
            global: needs_global.then(|| Arc::new(FileCache::with_budget(global.max_memory()))),
            by_vhost,
        }
    }

    fn pick(&self, rule: Option<&crate::config::config::RouteRule>) -> Option<Arc<FileCache>> {
        let own = rule.and_then(|r| {
            let budget = r.internal_cache.as_ref()?.max_memory?.0;
            self.by_vhost
                .get(&r.vhost)?
                .iter()
                .find(|(b, _)| *b == budget)
                .map(|(_, c)| c.clone())
        });
        own.or_else(|| self.global.clone())
    }
}

/// A route's file cache: its own (`max_memory` from its vhost),
/// otherwise the global one. `None` if there is none.
pub fn pool_for(rule: Option<&crate::config::config::RouteRule>) -> Option<Arc<FileCache>> {
    match POOLS.get() {
        Some(p) => p.pick(rule),
        None => Some(DEFAULT_POOL.clone()),
    }
}

/// Memorized result of a `canonicalize` or `metadata`.
#[derive(Clone)]
enum PathInfo {
    Resolved(PathBuf),
    Kind { is_file: bool, is_dir: bool },
    Failed(io::ErrorKind, String),
}

#[derive(Clone)]
struct PathEntry {
    info: PathInfo,
    checked: Instant,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum PathKey {
    Canonical(PathBuf),
    Kind(PathBuf),
}

static PATHS: Lazy<Cache<PathKey, PathEntry>> = Lazy::new(|| Cache::new(MAX_PATHS));

fn fresh(checked: Instant) -> bool {
    checked.elapsed() < REVALIDATE_EVERY
}

fn to_error(kind: io::ErrorKind, msg: &str) -> io::Error {
    io::Error::new(kind, msg.to_string())
}

/// `tokio::fs::canonicalize`, memorized.
pub async fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    let key = PathKey::Canonical(path.to_path_buf());
    if let Some(e) = PATHS.get(&key) {
        if fresh(e.checked) {
            return match e.info {
                PathInfo::Resolved(p) => Ok(p),
                PathInfo::Failed(k, m) => Err(to_error(k, &m)),
                PathInfo::Kind { .. } => unreachable!("canonical key holds a path"),
            };
        }
    }
    let res = tokio::fs::canonicalize(path).await;
    let info = match &res {
        Ok(p) => PathInfo::Resolved(p.clone()),
        Err(e) => PathInfo::Failed(e.kind(), e.to_string()),
    };
    PATHS.insert(
        key,
        PathEntry {
            info,
            checked: Instant::now(),
        },
    );
    res
}

/// `(is_file, is_dir)` of a path, memorized.
pub async fn kind(path: &Path) -> io::Result<(bool, bool)> {
    let key = PathKey::Kind(path.to_path_buf());
    if let Some(e) = PATHS.get(&key) {
        if fresh(e.checked) {
            return match e.info {
                PathInfo::Kind { is_file, is_dir } => Ok((is_file, is_dir)),
                PathInfo::Failed(k, m) => Err(to_error(k, &m)),
                PathInfo::Resolved(_) => unreachable!("kind key holds a kind"),
            };
        }
    }
    let res = tokio::fs::metadata(path).await;
    let (info, out) = match res {
        Ok(m) => (
            PathInfo::Kind {
                is_file: m.is_file(),
                is_dir: m.is_dir(),
            },
            Ok((m.is_file(), m.is_dir())),
        ),
        Err(e) => (PathInfo::Failed(e.kind(), e.to_string()), Err(e)),
    };
    PATHS.insert(
        key,
        PathEntry {
            info,
            checked: Instant::now(),
        },
    );
    out
}

/// A file ready to be sent: in memory, or to be read as a stream.
#[derive(Debug, Clone)]
pub enum FileHandle {
    Memory(Arc<CachedFile>),
    Disk {
        path: PathBuf,
        len: u64,
        modified: Option<SystemTime>,
    },
}

impl FileHandle {
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        match self {
            FileHandle::Memory(f) => f.len,
            FileHandle::Disk { len, .. } => *len,
        }
    }

    /// Weak HTTP validator (size + modification date).
    pub fn etag(&self) -> String {
        match self {
            FileHandle::Memory(f) => f.etag(),
            FileHandle::Disk { len, modified, .. } => CachedFile {
                bytes: Bytes::new(),
                len: *len,
                modified: *modified,
            }
            .etag(),
        }
    }

    /// HTTP body: shared memory copy, or block-by-block stream.
    pub async fn into_body(self) -> io::Result<crate::hyper_web::body::Body> {
        match self {
            FileHandle::Memory(f) => Ok(f.bytes.clone().into()),
            FileHandle::Disk { path, .. } => {
                let file = tokio::fs::File::open(&path).await?;
                let stream = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);
                Ok(crate::hyper_web::body::Body::from_stream(stream))
            }
        }
    }

    /// Full content in memory (HTML templates to rewrite). Refused
    /// beyond `limit` to never load a very large file.
    pub async fn into_bytes(self, limit: u64) -> io::Result<Bytes> {
        match self {
            FileHandle::Memory(f) => Ok(f.bytes.clone()),
            FileHandle::Disk { path, len, .. } => {
                if len > limit {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{} is too large to be rendered in memory", path.display()),
                    ));
                }
                Ok(Bytes::from(tokio::fs::read(&path).await?))
            }
        }
    }
}

/// A file: from memory if it is there and unchanged; put in memory if it
/// passes the `policy` filters; otherwise read as a stream.
///
/// `mime` is the MIME type the response will announce (`mime_types`
/// filter).
pub async fn read(
    path: &Path,
    mime: &str,
    policy: &crate::config::internal_cache::CachePolicy<'_>,
    pool: Option<&FileCache>,
) -> io::Result<FileHandle> {
    let revalidate = policy.revalidate();
    // No cache for this route: stream from disk.
    let pool = if policy.enabled() { pool } else { None };
    let Some(pool) = pool else {
        let meta = tokio::fs::metadata(path).await?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        return Ok(FileHandle::Disk {
            path: path.to_path_buf(),
            len: meta.len(),
            modified: meta.modified().ok(),
        });
    };
    let contents = &pool.contents;

    let cached = contents.get(path);
    if let Some(e) = &cached {
        if e.checked.elapsed() < revalidate {
            return Ok(FileHandle::Memory(e.file.clone()));
        }
    }

    let meta = tokio::fs::metadata(path).await?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let (len, modified) = (meta.len(), meta.modified().ok());

    if !policy.accepts(path, len, mime) {
        // No longer eligible (file grew, filter changed…): free the space.
        if cached.is_some() {
            contents.remove(path);
        }
        return Ok(FileHandle::Disk {
            path: path.to_path_buf(),
            len,
            modified,
        });
    }

    // Revalidation: unchanged → refresh the entry without re-reading.
    if let Some(e) = cached {
        if e.file.len == len && e.file.modified == modified {
            contents.insert(
                path.to_path_buf(),
                ContentEntry {
                    file: e.file.clone(),
                    checked: Instant::now(),
                },
            );
            return Ok(FileHandle::Memory(e.file));
        }
        // Changed: remove the old version and re-read below.
        contents.remove(path);
    }

    // Single load: the first request reads, the subsequent ones wait for
    // its result instead of re-reading the same file.
    match contents.get_value_or_guard_async(path).await {
        Ok(e) => Ok(FileHandle::Memory(e.file)),
        Err(guard) => {
            let bytes = Bytes::from(tokio::fs::read(path).await?);
            let file = Arc::new(CachedFile {
                len: bytes.len() as u64,
                bytes,
                modified,
            });
            let _ = guard.insert(ContentEntry {
                file: file.clone(),
                checked: Instant::now(),
            });
            Ok(FileHandle::Memory(file))
        }
    }
}

/// Text content of a file (error pages), via the cache.
pub async fn read_to_string(
    path: &Path,
    policy: &crate::config::internal_cache::CachePolicy<'_>,
    pool: Option<&FileCache>,
) -> io::Result<String> {
    let mime = crate::network::proxy::content_type_for(path);
    let bytes = read(path, mime, policy, pool)
        .await?
        .into_bytes(16 * 1024 * 1024)
        .await?;
    String::from_utf8(bytes.to_vec()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("proxyauth-fscache-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    use crate::config::internal_cache::{CachePolicy, InternalCacheConfig};

    /// Cache enabled (it is disabled by default).
    fn defaults() -> InternalCacheConfig {
        serde_json::from_str(r#"{"enabled": true}"#).unwrap()
    }

    fn pool() -> Arc<FileCache> {
        Arc::new(FileCache::with_budget(BYTES_BUDGET))
    }

    static TEST_POOL: Lazy<Arc<FileCache>> = Lazy::new(pool);

    async fn content(f: &Path, cfg: &InternalCacheConfig) -> (bool, Vec<u8>) {
        let h = read(
            f,
            "text/plain",
            &CachePolicy::new(cfg, None),
            Some(&TEST_POOL),
        )
        .await
        .unwrap();
        let in_memory = matches!(h, FileHandle::Memory(_));
        let body = h.into_bytes(u64::MAX).await.unwrap().to_vec();
        (in_memory, body)
    }

    #[tokio::test]
    async fn serves_from_memory_then_sees_changes_within_a_second() {
        let d = tmp("change");
        let f = d.join("page.html");
        std::fs::write(&f, "v1").unwrap();
        let cfg = defaults();

        assert_eq!(content(&f, &cfg).await, (true, b"v1".to_vec()));

        // Changed on disk: while the entry is fresh, memory answers
        // (no system call)...
        std::fs::write(&f, "version-2").unwrap();
        assert_eq!(content(&f, &cfg).await.1, b"v1");

        // ... and after the revalidation delay, the new content.
        tokio::time::sleep(REVALIDATE_EVERY + Duration::from_millis(50)).await;
        assert_eq!(content(&f, &cfg).await.1, b"version-2");
    }

    #[tokio::test]
    async fn deleted_file_is_noticed_and_failures_are_remembered() {
        let d = tmp("delete");
        let f = d.join("gone.txt");
        std::fs::write(&f, "x").unwrap();
        let cfg = defaults();
        let p = CachePolicy::new(&cfg, None);
        assert!(read(&f, "text/plain", &p, Some(&TEST_POOL)).await.is_ok());
        std::fs::remove_file(&f).unwrap();
        tokio::time::sleep(REVALIDATE_EVERY + Duration::from_millis(50)).await;
        assert!(read(&f, "text/plain", &p, Some(&TEST_POOL)).await.is_err());

        let missing = d.join("never.txt");
        assert!(canonicalize(&missing).await.is_err());
        std::fs::write(&missing, "now").unwrap();
        // Failure memorized for one second...
        assert!(canonicalize(&missing).await.is_err());
        tokio::time::sleep(REVALIDATE_EVERY + Duration::from_millis(50)).await;
        // ... then re-checked.
        assert!(canonicalize(&missing).await.is_ok());
    }

    #[tokio::test]
    async fn large_files_are_streamed_not_kept_in_memory() {
        let d = tmp("large");
        let f = d.join("big.bin");
        let size = (crate::config::internal_cache::DEFAULT_MAX_FILE_SIZE + 1) as usize;
        std::fs::write(&f, vec![7u8; size]).unwrap();
        let cfg = defaults();
        let h = read(
            &f,
            "application/octet-stream",
            &CachePolicy::new(&cfg, None),
            Some(&TEST_POOL),
        )
        .await
        .unwrap();
        assert!(matches!(h, FileHandle::Disk { .. }), "streamed from disk");
        assert!(
            TEST_POOL.contents.get(f.as_path()).is_none(),
            "never kept in memory"
        );
        let body = crate::hyper_web::body::to_bytes(h.into_body().await.unwrap())
            .await
            .unwrap();
        assert_eq!(body.len(), size);
    }

    #[tokio::test]
    async fn filters_and_disabled_cache_stream_instead() {
        let d = tmp("filters");
        let css = d.join("a.css");
        let png = d.join("b.png");
        std::fs::write(&css, "body{}").unwrap();
        std::fs::write(&png, "png").unwrap();
        let only_css: InternalCacheConfig =
            serde_json::from_str(r#"{"enabled": true, "extensions": ["css"]}"#).unwrap();
        let p = CachePolicy::new(&only_css, None);
        assert!(matches!(
            read(&css, "text/css", &p, Some(&TEST_POOL)).await.unwrap(),
            FileHandle::Memory(_)
        ));
        assert!(matches!(
            read(&png, "image/png", &p, Some(&TEST_POOL)).await.unwrap(),
            FileHandle::Disk { .. }
        ));

        // Disabled by default: nothing in memory.
        let default = InternalCacheConfig::default();
        let other = d.join("c.css");
        std::fs::write(&other, "x").unwrap();
        assert!(matches!(
            read(
                &other,
                "text/css",
                &CachePolicy::new(&default, None),
                Some(&TEST_POOL)
            )
            .await
            .unwrap(),
            FileHandle::Disk { .. }
        ));
        assert!(TEST_POOL.contents.get(other.as_path()).is_none());
    }

    #[tokio::test]
    async fn concurrent_misses_load_the_file_once() {
        let d = tmp("once");
        let f = d.join("shared.js");
        std::fs::write(&f, vec![b'x'; 200_000]).unwrap();
        let cfg = defaults();
        let p = CachePolicy::new(&cfg, None);
        let handles = futures_util::future::join_all(
            (0..20).map(|_| read(&f, "text/javascript", &p, Some(&TEST_POOL))),
        )
        .await;
        let ptrs: std::collections::HashSet<usize> = handles
            .into_iter()
            .map(|h| match h.unwrap() {
                FileHandle::Memory(a) => Arc::as_ptr(&a) as usize,
                FileHandle::Disk { .. } => panic!("should be cached"),
            })
            .collect();
        assert_eq!(
            ptrs.len(),
            1,
            "one copy in memory for all concurrent readers"
        );
    }

    #[tokio::test]
    async fn kind_reports_files_and_directories() {
        let d = tmp("kind");
        std::fs::write(d.join("a"), "1").unwrap();
        assert_eq!(kind(&d).await.unwrap(), (false, true));
        assert_eq!(kind(&d.join("a")).await.unwrap(), (true, false));
        assert!(kind(&d.join("nope")).await.is_err());
    }

    #[test]
    fn pools_per_vhost() {
        use crate::config::config::RouteConfig;
        let routes: RouteConfig = serde_yaml::from_str(
            r#"
vhosts:
  - vhost: ["cdn.example.com"]
    internal_cache: { enabled: true, max_memory: "8MB" }
    routes:
      - { prefix: "/a", static: "/tmp" }
      - { prefix: "/b", static: "/tmp" }
  - vhost: ["on.example.com"]
    internal_cache: { enabled: true }
    routes:
      - { prefix: "/", static: "/tmp" }
  - vhost: ["plain.example.com"]
    routes:
      - { prefix: "/", static: "/tmp" }
"#,
        )
        .unwrap();
        let routes = routes.expand_vhost_groups().routes;
        // Global disabled (default): only vhosts that enable it have a cache.
        let p = FilePools::build(&InternalCacheConfig::default(), &routes);
        let ptr = |i: usize| p.pick(Some(&routes[i])).map(|c| Arc::as_ptr(&c));
        assert!(
            ptr(0).is_some() && ptr(0) == ptr(1),
            "one cache for the vhost's routes"
        );
        assert!(
            ptr(2).is_some() && ptr(2) != ptr(0),
            "enabled without max_memory: global budget"
        );
        assert!(
            p.global.is_some(),
            "global cache created for the vhost that needs it"
        );
        let none = FilePools::build(&InternalCacheConfig::default(), &routes[3..]);
        assert!(none.global.is_none(), "nothing enabled: no cache at all");
    }

    #[test]
    fn etag_changes_with_content() {
        let a = CachedFile {
            bytes: Bytes::from_static(b"a"),
            len: 1,
            modified: Some(SystemTime::UNIX_EPOCH),
        };
        let b = CachedFile {
            bytes: Bytes::from_static(b"ab"),
            len: 2,
            modified: Some(SystemTime::UNIX_EPOCH),
        };
        assert_ne!(a.etag(), b.etag());
    }
}
