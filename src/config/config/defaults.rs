use serde::Deserialize;
use std::collections::HashMap;

// Re-exported here so the rest of the codebase keeps importing every
// config type from a single path (`crate::config::config::*`), as it
use super::app_config::AppConfig;
use super::route_rules::BackendInput;
use super::route_rules::RouteRule;
use super::users_db::User;
pub fn default_host() -> String {
    "0.0.0.0".to_string()
}

pub fn default_hosts() -> Vec<String> {
    vec![default_host()]
}

/// Accepts `"host": "0.0.0.0"` (a bare string, the pre-existing
/// format) or `"host": ["0.0.0.0", "::1"]` (an array), normalizing
/// either into `Vec<String>` — so existing `config.json` files with
/// the old single-string form keep working unmodified.
pub fn deserialize_host<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum HostField {
        Single(String),
        Multiple(Vec<String>),
    }
    match HostField::deserialize(deserializer)? {
        HostField::Single(s) => Ok(vec![s]),
        HostField::Multiple(v) => Ok(v),
    }
}

pub fn default_timezone() -> String {
    "Europe/Paris".to_string()
}

pub fn default_port() -> u16 {
    8080
}

pub fn default_cache_duration_secs() -> u64 {
    300
}

pub fn default_secure_path() -> bool {
    false
}

pub fn default_preserve_prefix() -> bool {
    false
}

pub fn default_username() -> Vec<String> {
    [].to_vec()
}

pub fn default_max_connections() -> usize {
    50_000
}

pub fn default_keep_alive() -> u64 {
    5000
}

pub fn default_num_instances() -> u8 {
    2
}

pub fn default_client_timeout() -> u64 {
    5000
}

pub fn default_pending_connections_limit() -> u32 {
    65535
}

/// Queue of not-yet-accepted connections (`listen()`).
/// 4096 = default `net.core.somaxconn` since Linux 5.4; the kernel
/// caps to this value anyway. With 1024, a flood of thousands of
/// connections overflowed the queue: the client re-sent its SYN after
/// 1 s, then 3 s… hence "connect" taking several seconds.
pub fn default_socket_listen() -> u32 {
    4096
}

pub fn default_backends() -> Vec<BackendInput> {
    Vec::new()
}

pub fn default_tls() -> bool {
    true
}

pub fn default_csrf_token() -> bool {
    true
}

pub fn default_required_login() -> bool {
    false
}

pub fn default_fast() -> bool {
    false
}

pub fn default_worker() -> u8 {
    4
}

pub fn default_proxy() -> bool {
    false
}

pub fn default_stats() -> bool {
    false
}

pub fn default_proxy_config() -> String {
    "".to_string()
}

pub fn default_max_idle_per_host() -> u16 {
    50
}

pub fn default_max_age_session_cookie() -> i64 {
    3600
}

pub fn default_login_via_otp() -> bool {
    false
}

pub fn default_session_cookie() -> bool {
    false
}

pub fn default_max_body_size() -> usize {
    10 * 1024 * 1024 // 10 MB default if not set in config file
}

pub fn default_backend_timeout() -> u64 {
    10_000 // 10 s, the value both upstream call sites used to hardcode
}

/// 5 minutes without a single byte in either direction closes an
/// established WebSocket tunnel. Legitimate idle WebSocket clients
/// keep their connection alive with application-level ping/pong
/// frames, which count as traffic here.
pub fn default_ws_idle_timeout() -> u64 {
    300_000
}

pub fn default_log() -> HashMap<String, String> {
    let mut log = HashMap::new();
    log.insert("type".to_string(), "local".to_string());
    log.insert("write_max_logs".to_string(), "1000".into());
    log
}

pub fn default_cert() -> HashMap<String, String> {
    HashMap::new()
}

pub fn default_vhost() -> Vec<String> {
    Vec::new()
}

pub fn default_vhost_cert() -> HashMap<String, String> {
    HashMap::new()
}

pub fn default_headers() -> HashMap<String, String> {
    HashMap::new()
}

pub fn default_static_index() -> String {
    "index.html".to_string()
}

pub fn default_ip_blocklist_refresh_interval() -> u64 {
    3600
}

pub fn default_run_user() -> String {
    "proxyauth".to_string()
}

/// Checks a raw `routes.yml` for the deprecated `secure` key, which was
/// renamed to `required_login`. Unlike a normal unknown field, `secure`
/// used to control whether a route required authentication — silently
/// ignoring it would leave routes unauthenticated without warning anyone,
/// so we fail loudly instead of falling back to the `required_login`
/// default.
pub fn check_deprecated_secure_key(routes_str: &str) -> Result<(), String> {
    let doc: serde_yaml::Value =
        serde_yaml::from_str(routes_str).map_err(|e| format!("Failed to parse routes.yml: {e}"))?;

    let routes = doc
        .get("routes")
        .and_then(|r| r.as_sequence())
        .cloned()
        .unwrap_or_default();

    let offenders: Vec<String> = routes
        .iter()
        .filter_map(|route| {
            let map = route.as_mapping()?;
            if map.contains_key(serde_yaml::Value::String("secure".to_string())) {
                let prefix = map
                    .get(serde_yaml::Value::String("prefix".to_string()))
                    .and_then(|p| p.as_str())
                    .unwrap_or("<unknown prefix>");
                Some(prefix.to_string())
            } else {
                None
            }
        })
        .collect();

    if offenders.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "routes.yml: 'secure' key is deprecated, rename it to 'required_login' (route(s): {}).",
            offenders.join(", ")
        ))
    }
}

/// What let (or would let) a given username through a route, given its
/// `username`/`groups`/`roles` configuration — see
/// `AppConfig::route_access_decision`. Kept as a real enum rather than
/// a bare `bool` specifically so `proxyauth routes-audit`/`check-access`
/// (see `cli::audit`) can report *why*, not just whether — and so that
/// tool is guaranteed to reflect the exact same logic
/// `network::proxy`'s access check enforces, both calling this one
/// function, rather than two implementations that could quietly drift
/// apart over time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAccessDecision {
    /// The username is explicitly listed in `RouteRule.username`.
    AllowedByUsername,
    /// Not listed by username, but a member of this allowed group.
    AllowedByGroup(String),
    /// Not listed by username or group, but holds this allowed role.
    AllowedByRole(String),
    /// `username`, `groups`, and `roles` were all left empty on this
    /// route — read as "any authenticated account may use this
    /// route", not a misconfiguration (see the doc comment on
    /// `RouteRule.roles`).
    AllowedNoRestrictionConfigured,
    /// None of the above — the request would be rejected.
    Denied,
}

impl RouteAccessDecision {
    pub fn is_allowed(&self) -> bool {
        !matches!(self, RouteAccessDecision::Denied)
    }
}

impl AppConfig {
    /// `backend_timeout` as a `Duration`, with `0` restored to the
    /// default rather than taken literally.
    ///
    /// A zero-length timeout is never what an operator means: it would
    /// abandon every proxied request the instant it is issued, turning
    /// the whole instance into a `503` generator. Elsewhere in this
    /// config a `0` legitimately means "off" — e.g.
    /// `ip_blocklist_refresh_interval_secs` — so the value has to stay
    /// accepted at parse time and be guarded here, at the point of use,
    /// instead.
    /// Effective `shutdown_timeout`; a negative or invalid value falls
    /// back to the default.
    pub fn shutdown_timeout_duration(&self) -> std::time::Duration {
        match self.shutdown_timeout {
            Some(s) if s.is_finite() && s >= 0.0 => {
                std::time::Duration::from_secs_f64(s.min(3600.0))
            }
            _ => crate::hyper_web::server::DEFAULT_SHUTDOWN_TIMEOUT,
        }
    }

    pub fn backend_timeout_duration(&self) -> std::time::Duration {
        let ms = if self.backend_timeout == 0 {
            default_backend_timeout()
        } else {
            self.backend_timeout
        };
        std::time::Duration::from_millis(ms)
    }

    /// `ws_idle_timeout` as a `Duration`, with `0` restored to the
    /// default (same reasoning as `backend_timeout_duration`: a zero
    /// idle timeout would close every tunnel the instant it opens).
    pub fn ws_idle_timeout_duration(&self) -> std::time::Duration {
        let ms = if self.ws_idle_timeout == 0 {
            default_ws_idle_timeout()
        } else {
            self.ws_idle_timeout
        };
        std::time::Duration::from_millis(ms)
    }

    /// The address(es) to bind to — `address` (a list) if it's set and
    /// non-empty, otherwise the single `host` for backward
    /// compatibility. Always returns at least one entry.
    pub fn bind_addresses(&self) -> Vec<String> {
        if self.host.is_empty() {
            // Defends against an explicit `"host": []` in config.json
            // — always bind to *something* rather than silently
            // listening nowhere.
            vec![default_host()]
        } else {
            self.host.clone()
        }
    }

    /// Decides whether `username` may access a route with these
    /// `username`/`groups`/`roles` settings — the single source of
    /// truth both `network::proxy`'s live access check and
    /// `proxyauth routes-audit`/`check-access` call, so the CLI audit
    /// tool can never silently disagree with what the running proxy
    /// actually enforces.
    pub fn route_access_decision(&self, rule: &RouteRule, username: &str) -> RouteAccessDecision {
        if rule.username.iter().any(|u| u == username) {
            return RouteAccessDecision::AllowedByUsername;
        }

        if !rule.groups.is_empty() {
            let user_groups = self.groups_for_username(username).unwrap_or_default();
            if let Some(g) = rule.groups.iter().find(|g| user_groups.contains(g)) {
                return RouteAccessDecision::AllowedByGroup(g.clone());
            }
        }

        if !rule.roles.is_empty() {
            let user_roles = self.roles_for_username(username).unwrap_or_default();
            if let Some(r) = rule.roles.iter().find(|r| user_roles.contains(r)) {
                return RouteAccessDecision::AllowedByRole(r.clone());
            }
        }

        if rule.username.is_empty() && rule.groups.is_empty() && rule.roles.is_empty() {
            return RouteAccessDecision::AllowedNoRestrictionConfigured;
        }

        RouteAccessDecision::Denied
    }

    /// `run_user`, treating an explicitly empty string
    /// (`"run_user": ""` in `config.json`) the same as the field being
    /// absent entirely — `#[serde(default = ...)]` only kicks in when
    /// a field is *missing*, not when it's present but empty, so
    /// without this an explicit `""` would otherwise be used verbatim
    /// as a literal (nonexistent) username to switch to.
    pub fn effective_run_user(&self) -> &str {
        if self.run_user.trim().is_empty() {
            "proxyauth"
        } else {
            self.run_user.trim()
        }
    }

    /// Same normalization as `effective_run_user`, for `run_group`:
    /// an explicit empty string is treated as `None` (use
    /// `effective_run_user`'s own primary group), not as a literal
    /// empty-named group to look up.
    pub fn effective_run_group(&self) -> Option<&str> {
        self.run_group
            .as_deref()
            .map(str::trim)
            .filter(|g| !g.is_empty())
    }
}

impl AppConfig {
    /// Returns a snapshot combining file-based `users` with the current
    /// database-loaded users (if `databases` is configured), in a stable
    /// concatenation: `users` first (unchanged order), then `db_users`
    /// (unchanged order). This order matters — issued tokens embed a
    /// numeric index into this combined list (see `user_by_index`), so
    /// nothing here may ever reorder or remove entries, only append or
    /// update in place (see `refresh_db_users`).
    pub fn combined_users(&self) -> Vec<User> {
        let mut combined = self.users.clone();
        if let Ok(db_users) = self.db_users.read() {
            combined.extend(db_users.iter().cloned());
        }
        combined
    }

    /// Returns a single user's `roles`, looked up by username, via
    /// `roles_index` — an O(1) average-case HashMap lookup, not a scan
    /// over every user. Used on the proxied-request hot path
    /// (`inject_header`), which only ever needs one user's roles per
    /// request — a linear scan (or worse, `combined_users()`'s full
    /// clone) doesn't scale with the user count.
    pub fn roles_for_username(&self, username: &str) -> Option<Vec<String>> {
        self.roles_index.read().ok()?.get(username).cloned()
    }

    /// Same as `roles_for_username`, for `groups_index` — the lookup
    /// `RouteRule.groups` access checks use, on the same proxied-request
    /// hot path.
    pub fn groups_for_username(&self, username: &str) -> Option<Vec<String>> {
        self.groups_index.read().ok()?.get(username).cloned()
    }

    /// Marks this instance's in-memory state as changed — called from
    /// every function that actually mutates it. See `generation`'s doc
    /// comment: the Blakegate client task polls `current_generation()`
    /// to know when to push a fresh snapshot.
    pub fn bump_generation(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Current value of `generation` — changes whenever
    /// `bump_generation()` has been called since this instance
    /// started. Not meaningful on its own, only as "did this go up
    /// since I last checked".
    pub fn current_generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// `true` when `blakegate` has at least one entry configured —
    /// meaning this instance is meant to be running in Blakegate
    /// "backup mode": Blakegate is the source of truth for users,
    /// pushed over the websocket (`proto::blakegate::apply_users_sync`),
    /// not the local database. Doesn't reflect whether any connection
    /// is actually *up* right now — see `should_use_database_as_fallback`
    /// for that.
    pub fn blakegate_backup_mode_active(&self) -> bool {
        !self.blakegate.is_empty()
    }

    /// Whether the periodic database-refresh tasks
    /// (`refresh_db_users`/`refresh_db_users_incremental`, scheduled in
    /// `main.rs`) should actually run right now.
    ///
    /// `true` in two cases: backup mode isn't active at all (`blakegate`
    /// is empty — the normal, pre-existing behavior, unaffected by any
    /// of this), or backup mode *is* active but every configured
    /// endpoint is currently unreachable. That second case is the
    /// fallback this whole mode exists to provide: if Blakegate goes
    /// away, this instance still has a locally-backed-up copy of its
    /// users (kept up to date by `apply_users_sync`'s own write to the
    /// database every time Blakegate pushes a fresh list) to fall back
    /// on, rather than being stuck with whatever was last pushed
    /// indefinitely or unable to authenticate anyone new.
    ///
    /// `false` — meaning the periodic refresh is skipped — only when
    /// backup mode is active AND at least one Blakegate connection is
    /// currently up: in that case Blakegate is actively supplying user
    /// data, and the database must not also be syncing into memory at
    /// the same time, or the two sources could fight each other over
    /// which one 'wins' on any given refresh tick.
    pub fn should_use_database_as_fallback(&self) -> bool {
        !self.blakegate_backup_mode_active()
            || self
                .blakegate_connected
                .load(std::sync::atomic::Ordering::Relaxed)
                == 0
    }

    /// Applies a full, authoritative user list pushed by Blakegate —
    /// see `proto::blakegate::apply_users_sync`. Same semantics as a
    /// full database reload (`refresh_db_users`): any account *not* in
    /// `fresh` is treated as removed and revoked (password poisoned,
    /// dropped from the roles/groups indices) — this mirrors that
    /// exact mechanism, just sourced from a Blakegate push instead of
    /// a database query, since a `users_sync` message is meant to be
    /// the complete, current list, not an incremental diff.
    pub fn apply_blakegate_users(&self, fresh: &[User]) {
        let fresh_usernames: std::collections::HashSet<&str> =
            fresh.iter().map(|u| u.username.as_str()).collect();

        let Some(mut guard) = self.apply_upserts(fresh) else {
            return;
        };

        let Ok(mut revoked) = self.db_revoked.write() else {
            eprintln!("[blakegate] failed to acquire db_revoked lock while applying users_sync");
            return;
        };

        for (idx, user) in guard.iter_mut().enumerate() {
            if fresh_usernames.contains(user.username.as_str()) {
                revoked.remove(&idx);
            } else if revoked.insert(idx) {
                user.password = "!revoked!".to_string();
                self.index_roles(&user.username, &None);
                self.index_groups(&user.username, &None);
            }
        }
        drop(revoked);
        drop(guard);

        self.bump_generation();
    }

    /// Inserts or removes a single entry in `roles_index`, keeping it in
    /// sync with a user's current `roles`. `None`/empty roles removes
    /// the entry entirely (a HashMap miss and "no roles" both correctly
    /// resolve to `roles_for_username` returning `None`).
    pub fn index_roles(&self, username: &str, roles: &Option<Vec<String>>) {
        let Ok(mut index) = self.roles_index.write() else {
            return;
        };
        match roles {
            Some(r) if !r.is_empty() => {
                index.insert(username.to_string(), r.clone());
            }
            _ => {
                index.remove(username);
            }
        }
    }

    /// Same as `index_roles`, for `groups_index`/`User.groups`.
    pub fn index_groups(&self, username: &str, groups: &Option<Vec<String>>) {
        let Ok(mut index) = self.groups_index.write() else {
            return;
        };
        match groups {
            Some(g) if !g.is_empty() => {
                index.insert(username.to_string(), g.clone());
            }
            _ => {
                index.remove(username);
            }
        }
    }

    /// Resolves a user by its position in the same index space
    /// `combined_users()` produces, without cloning the whole list.
    /// Indices `0..self.users.len()` map to file users; indices at or
    /// past that map into `db_users`. Used when validating a token's
    /// embedded user index. Returns `None` — rejecting the token — for
    /// an index whose database user was since deleted (see
    /// `refresh_db_users`), even though the slot itself still exists.
    pub fn user_by_index(&self, index: usize) -> Option<User> {
        if let Some(u) = self.users.get(index) {
            return Some(u.clone());
        }
        let db_index = index.checked_sub(self.users.len())?;

        if let Ok(revoked) = self.db_revoked.read()
            && revoked.contains(&db_index)
        {
            return None;
        }

        self.db_users.read().ok()?.get(db_index).cloned()
    }

    /// Re-reads `databases` (if configured) and refreshes the in-memory
    /// `db_users` snapshot. Never panics — a DB outage just leaves the
    /// previous snapshot in place.
    ///
    /// SECURITY: existing users are updated *in place* and new users are
    /// only ever *appended* — never removed or reordered — so a
    /// previously issued token's embedded index (see `user_by_index`)
    /// keeps resolving to the same slot across refreshes.
    ///
    /// A user removed from the database is detected here (its username
    /// is no longer present in `fresh`) and its slot is *revoked*
    /// in place, without ever deleting/reordering it:
    /// - its `password` is overwritten with a sentinel that can never
    ///   verify, so it immediately stops being able to log in again;
    /// - its raw index is recorded in `db_revoked`, so `user_by_index`
    ///   rejects any token already issued for it, invalidating that
    ///   session immediately rather than waiting for it to expire.
    ///
    /// If a username reappears later (re-created), the slot is reused
    /// and un-revoked automatically.
    ///
    /// SECURITY: if the database can't be reached at all right now, and
    /// there's no usable local cache either
    /// (`load_users_from_config` returns `None`), this returns
    /// immediately without touching `db_users`/`db_revoked` — a
    /// transient outage must never be misread as "every database user
    /// was deleted."
    ///
    /// If the only thing available is the local LMDB cache
    /// (`UsersSource::Cache`) rather than a fresh database read
    /// (`UsersSource::Database`), the revoke-by-absence comparison below
    /// is skipped entirely — only upserts are applied. The cache is
    /// only refreshed on a successful *full* scan, so it can lag behind
    /// a user created moments ago via the more frequent incremental
    /// scan; comparing that user's presence against a stale cached
    /// snapshot would incorrectly revoke them for simply not having
    /// existed yet in that older snapshot. Only a genuinely current
    /// database read is trustworthy enough to conclude "this username
    /// is really gone."
    pub fn refresh_db_users(&self) {
        let Some(db_cfg) = &self.databases else {
            return;
        };

        let Some(source) = crate::databases::db::load_users_from_config(db_cfg) else {
            return;
        };

        let fresh = source.users();

        if let crate::databases::db::UsersSource::Cache(_) = &source {
            self.apply_upserts(fresh);
            self.bump_generation();
            return;
        }

        let fresh_usernames: std::collections::HashSet<&str> =
            fresh.iter().map(|u| u.username.as_str()).collect();

        let Some(mut guard) = self.apply_upserts(fresh) else {
            return;
        };

        let Ok(mut revoked) = self.db_revoked.write() else {
            eprintln!("[databases] failed to acquire db_revoked lock");
            return;
        };

        for (idx, user) in guard.iter_mut().enumerate() {
            if fresh_usernames.contains(user.username.as_str()) {
                revoked.remove(&idx);
            } else if revoked.insert(idx) {
                // Not a valid argon2 hash — PasswordHash::verify_password
                // will fail to parse it and always return an error, so
                // this account can never authenticate again.
                user.password = "!revoked!".to_string();
                self.index_roles(&user.username, &None);
                self.index_groups(&user.username, &None);
            }
        }

        self.bump_generation();
    }

    /// Lightweight sibling of `refresh_db_users`: reads only the users
    /// changed in the last `incremental_window_secs` (see
    /// `DatabaseConfig`) instead of the whole table — the query cost
    /// scales with recent changes, not total row count.
    ///
    /// Unlike the previous design, this *can* revoke users now: a
    /// soft-deletion (`db::mark_user_deleted`) is itself a
    /// `modified_at`-bumping UPDATE, so it naturally falls inside the
    /// scanned window and comes back as `DbUserChange::Deleted` — no
    /// need to wait for the slower full scan to notice it. The full
    /// scan (`refresh_db_users`) remains a safety net for anything that
    /// bypassed the soft-delete convention (e.g. a manual hard `DELETE`
    /// run directly against the database).
    pub fn refresh_db_users_incremental(&self) {
        let Some(db_cfg) = &self.databases else {
            return;
        };

        let changes = crate::databases::db::load_recently_changed_from_config(
            db_cfg,
            db_cfg.incremental_window_secs,
        );
        if changes.is_empty() {
            return;
        }

        let mut upserts = Vec::new();
        let mut deletions = Vec::new();
        for change in changes {
            match change {
                crate::databases::db::DbUserChange::Upserted(u) => upserts.push(u),
                crate::databases::db::DbUserChange::Deleted { username } => {
                    deletions.push(username)
                }
            }
        }

        if !upserts.is_empty() {
            self.apply_upserts(&upserts);
        }

        for username in &deletions {
            self.revoke_username_now(username);
        }

        self.bump_generation();
    }

    /// Revokes a single user immediately, by username, without scanning
    /// the whole `db_users` list for absentees like `refresh_db_users`
    /// does. Same poisoning mechanism (password sentinel + `db_revoked`
    /// index) — just triggered by an explicit soft-deletion event
    /// instead of "missing from a full reload". A no-op if the username
    /// isn't currently known.
    pub fn revoke_username_now(&self, username: &str) {
        let mut guard = match self.db_users.write() {
            Ok(g) => g,
            Err(e) => {
                eprintln!("[databases] failed to acquire db_users lock: {e}");
                return;
            }
        };

        let Some(idx) = guard.iter().position(|u| u.username == username) else {
            return;
        };

        let Ok(mut revoked) = self.db_revoked.write() else {
            eprintln!("[databases] failed to acquire db_revoked lock");
            return;
        };

        if revoked.insert(idx) {
            guard[idx].password = "!revoked!".to_string();
            self.index_roles(username, &None);
            self.index_groups(username, &None);
        }
    }

    /// Immediately reflects a single database user's fresh data (e.g.
    /// right after a password change via `/reset-password`) into the
    /// in-memory `db_users` snapshot, without waiting for the next
    /// scan tick. Thin public wrapper around the same `apply_upserts`
    /// the periodic scans use.
    pub fn upsert_db_user_now(&self, user: User) {
        self.apply_upserts(&[user]);
    }

    /// Shared upsert-in-place-or-append step used by both
    /// `refresh_db_users` and `refresh_db_users_incremental`. Returns
    /// the write guard (still held) so `refresh_db_users` can continue
    /// straight on to its deletion-detection pass without re-locking.
    ///
    /// Also un-revokes every touched index: a user reappearing via
    /// upsert (soft-delete undone, or re-created with the same
    /// username) must stop being rejected by `user_by_index` — without
    /// this, a previously revoked slot would stay revoked forever even
    /// after being upserted with fresh, valid data.
    pub fn apply_upserts<'a>(
        &'a self,
        fresh: &[User],
    ) -> Option<std::sync::RwLockWriteGuard<'a, Vec<User>>> {
        let mut guard = match self.db_users.write() {
            Ok(g) => g,
            Err(e) => {
                eprintln!("[databases] failed to acquire db_users lock: {e}");
                return None;
            }
        };

        let mut touched_indices = Vec::with_capacity(fresh.len());

        for new_user in fresh {
            if let Some(idx) = guard.iter().position(|u| u.username == new_user.username) {
                guard[idx] = new_user.clone();
                touched_indices.push(idx);
            } else {
                guard.push(new_user.clone());
                touched_indices.push(guard.len() - 1);
            }
            self.index_roles(&new_user.username, &new_user.roles);
            self.index_groups(&new_user.username, &new_user.groups);
        }

        if let Ok(mut revoked) = self.db_revoked.write() {
            for idx in touched_indices {
                revoked.remove(&idx);
            }
        } else {
            eprintln!("[databases] failed to acquire db_revoked lock while un-revoking");
        }

        Some(guard)
    }
}
