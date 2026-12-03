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

use jiff::tz::TimeZone;
use tracing::info;
use tracing_subscriber::fmt::time::FormatTime;

static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Name of the compiled allocator, displayed at startup.
const ALLOCATOR: &str = if cfg!(feature = "jemalloc") {
    "jemalloc"
} else {
    "mimalloc"
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const ID: &str = env!("id");

struct LocalTime;

impl FormatTime for LocalTime {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        let zdt = jiff::Timestamp::now().to_zoned_datetime(TimeZone::system());
        write!(w, "{}", zdt.strftime("%Y-%m-%d %H:%M:%S %:z"))
    }
}

/// `mi_option_purge_delay` (same position in mimalloc v2 and v3).
#[cfg(not(feature = "jemalloc"))]
const MI_OPTION_PURGE_DELAY: libmimalloc_sys::mi_option_t = 15;

/// Applies `purge_delay` (config.json, in seconds) to the allocator.
///
/// mimalloc keeps freed memory for a while before returning it to the
/// system, to reuse it without a system call (1 s by default, and more
/// for its arenas). Under varying load, the RSS therefore stays higher
/// than the memory actually in use. `0` returns it immediately: measured
/// at about −20 % RSS with 2 000 open HTTP/2 connections, for a slight
/// system-call overhead.
fn apply_purge_delay(seconds: Option<f64>) {
    let Some(secs) = seconds else { return };
    if !secs.is_finite() || secs < 0.0 {
        eprintln!("warning: config.json: purge_delay must be a number of seconds >= 0 (ignored)");
        return;
    }
    let ms = (secs * 1000.0).round().min(i32::MAX as f64);
    set_allocator_purge_delay_ms(ms as i64);
    info!("allocator ({ALLOCATOR}) purge delay set to {ms} ms");
}

#[cfg(not(feature = "jemalloc"))]
fn set_allocator_purge_delay_ms(ms: i64) {
    // SAFETY: setting a mimalloc option, no pointer; mimalloc takes it
    // into account on the next purges.
    unsafe { libmimalloc_sys::mi_option_set(MI_OPTION_PURGE_DELAY, ms as std::os::raw::c_long) };
}

/// jemalloc: the equivalent of `purge_delay` is the "decay" delay of freed
/// pages (`dirty_decay_ms`, then `muzzy_decay_ms`). Set for upcoming arenas
/// (`arenas.*`) and for all already-existing ones (`arena.4096.*`,
/// 4096 = MALLCTL_ARENAS_ALL).
#[cfg(feature = "jemalloc")]
fn set_allocator_purge_delay_ms(ms: i64) {
    let value = ms as isize;
    for name in [
        &b"arenas.dirty_decay_ms\0"[..],
        &b"arenas.muzzy_decay_ms\0"[..],
        &b"arena.4096.dirty_decay_ms\0"[..],
        &b"arena.4096.muzzy_decay_ms\0"[..],
    ] {
        // SAFETY: NUL-terminated jemalloc option names, ssize_t value as
        // documented by jemalloc for these options.
        if let Err(e) = unsafe { tikv_jemalloc_ctl::raw::write(name, value) } {
            warn!(
                "jemalloc: cannot set {}: {e}",
                String::from_utf8_lossy(&name[..name.len() - 1])
            );
        }
    }
}
