//! Process file descriptor limit (`RLIMIT_NOFILE`).
//!
//! Each client connection consumes one descriptor, each backend
//! connection another one. Linux's default "soft" limit is **1024**: beyond
//! about 1000 simultaneous connections, `accept()` fails (EMFILE),
//! clients stay queued then time out, and backend connections no longer
//! open (502). ProxyAuth therefore raises it itself at startup, before
//! dropping root privileges, as nginx (`worker_rlimit_nofile`) or HAProxy do.

use nix::sys::resource::{Resource, getrlimit, setrlimit};

/// Target ceiling: plenty for a proxy, and the usual maximum of
/// `fs.nr_open`.
const TARGET: u64 = 1_048_576;

/// What was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdLimit {
    pub before: u64,
    pub after: u64,
}

fn nr_open() -> u64 {
    std::fs::read_to_string("/proc/sys/fs/nr_open")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(TARGET)
}

/// Raises the soft limit — and, if the process has the right (root /
/// CAP_SYS_RESOURCE), the hard limit — to [`TARGET`], bounded by
/// `fs.nr_open`. Without privilege, the soft limit rises to the hard
/// limit, which is always allowed.
pub fn raise() -> std::io::Result<FdLimit> {
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).map_err(std::io::Error::from)?;
    let wanted = TARGET.min(nr_open());

    // Privileged attempt: soft = hard = `wanted` (never lowering a hard
    // limit already higher).
    let new_hard = hard.max(wanted);
    if setrlimit(Resource::RLIMIT_NOFILE, wanted.min(new_hard), new_hard).is_err() {
        // No right to touch the hard limit: soft → hard.
        setrlimit(Resource::RLIMIT_NOFILE, hard, hard).map_err(std::io::Error::from)?;
    }

    let (after, _) = getrlimit(Resource::RLIMIT_NOFILE).map_err(std::io::Error::from)?;
    Ok(FdLimit {
        before: soft,
        after,
    })
}

/// Below this, ProxyAuth warns at startup.
pub const COMFORTABLE: u64 = 65_536;

/// Simultaneous client connections sustainable with `limit` descriptors:
/// one client connection + at most one to a backend each, minus a margin
/// for files, logs and listener sockets.
pub fn max_connections_for(limit: u64) -> u64 {
    limit.saturating_sub(256) / 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raise_never_lowers_the_limit() {
        let (soft, _) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        let l = raise().unwrap();
        assert_eq!(l.before, soft);
        assert!(l.after >= l.before);
    }

    #[test]
    fn capacity_counts_client_and_backend_sides() {
        assert_eq!(max_connections_for(1024), 384);
        assert_eq!(max_connections_for(100), 0);
    }
}
