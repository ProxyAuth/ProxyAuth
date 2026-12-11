use crate::AppConfig;
use crate::AppState;
use crate::build::build_info::get;
use crate::config::config::RegexCond;
use crate::config::config::RouteRule;
use crate::hyper_web::HttpRequest;
use crate::hyper_web::http::Method;
use crate::hyper_web::http::StatusCode;
use crate::hyper_web::http::header::CONTENT_TYPE;
use crate::hyper_web::http::header::HeaderMap;
use crate::hyper_web::web;
use crate::network::canonical_url::canonicalize_path_for_match;
use crate::revoke::load::current_generation;
use crate::revoke::load::is_token_revoked;
use crate::token::vault::vault;
use jiff::Timestamp;
use regex::Regex;
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use tracing::{debug, error, info, warn};

// Build metadata accessors. All of them are folded into the vault's key
// at startup by `token::vault::build_key`, so a difference in any build
// constant yields a different key — see that function for why that
// binding is worth keeping now that the old shuffle no longer provides
// it.

pub fn get_build_time() -> u64 {
    let get_build = get();

    get_build.build_time
}

pub fn get_build_rand() -> u64 {
    let get_build = get();

    get_build.build_rand
}

pub fn get_build_seed2() -> u64 {
    let get_build = get();

    get_build.build_seed2
}

pub fn get_build_epochdate() -> i64 {
    let get_build = get();

    get_build.build_epoch
}

/// Convenience wrapper over [`get_build_epochdate`].
///
/// The vault folds the raw epoch in, not this; only the integration
/// tests call this one, and a library build cannot see those call sites.
#[allow(dead_code)] // used by tests/tests_token/security.rs
pub fn get_build_datetime() -> Timestamp {
    // The build epoch is a random value (0..999_999_999_999) used as a
    // secret seed, not a real timestamp. Clamp to jiff's valid range so
    // this helper stays usable in tests.
    let epoch = get_build_epochdate().clamp(0, 253_402_207_200);
    Timestamp::from_second(epoch).expect("clamped epoch is in range")
}

pub fn get_build_hk() -> String {
    let get_build = get();

    get_build.build_hk
}

#[allow(dead_code)] // used by tests/tests_token/security.rs
pub fn format_long_date(seconds: u128) -> String {
    let seconds_per_year = 31_557_600u128;
    let year = seconds / seconds_per_year;
    let remaining = seconds % seconds_per_year;

    let _days = remaining / 86400;
    let hours = (remaining % 86400) / 3600;
    let minutes = (remaining % 3600) / 60;
    let seconds = remaining % 60;

    format!(
        "+{:0>8}-01-01T{:02}:{:02}:{:02}Z",
        year, hours, minutes, seconds
    )
}

/// Error type for [`check_date_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DateTokenError;

impl std::fmt::Display for DateTokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "date token invalid or expired")
    }
}

impl std::error::Error for DateTokenError {}

impl From<jiff::Error> for DateTokenError {
    fn from(_: jiff::Error) -> Self {
        DateTokenError
    }
}

thread_local! {
    /// Memoized IANA timezone validation. `config.timezone` is constant
    /// for the life of the process, so after a worker thread's first
    /// request this is one string comparison — no tz-database lookup on
    /// the per-request path (it used to run `TimeZone::get` every time).
    static TZ_VALID_CACHE: std::cell::RefCell<Option<(String, bool)>> =
        const { std::cell::RefCell::new(None) };
}

/// Validates that `timezone` is a real IANA name, memoized per thread.
/// Keeps misconfigured deployments honest without paying the lookup per
/// request. The comparison itself is done in UTC instants, so no
/// conversion is needed either way.
fn timezone_is_valid(timezone: &str) -> bool {
    TZ_VALID_CACHE.with(|c| {
        let mut cell = c.borrow_mut();
        if let Some((cached, valid)) = cell.as_ref() {
            if cached == timezone {
                return *valid;
            }
        }
        let valid = jiff::tz::TimeZone::get(timezone).is_ok();
        *cell = Some((timezone.to_string(), valid));
        valid
    })
}

pub fn check_date_token(
    time_str: &str,
    username: &str,
    ip: &str,
    timezone: &str,
) -> Result<u64, DateTokenError> {
    if !timezone_is_valid(timezone) {
        warn!("[{}] invalid timezone '{}'", ip, timezone);
        return Err(DateTokenError);
    }

    let expire_time: Timestamp = time_str
        .parse::<i64>()
        .map(|ts| Timestamp::from_second(ts).expect("invalid ts"))
        .or_else(|_| {
            // Try RFC 3339 (ISO 8601) — jiff's Display/FromStr on Timestamp is RFC 3339
            time_str
                .parse::<Timestamp>()
                // Try RFC 2822 (email date)
                .or_else(|_| jiff::fmt::rfc2822::parse(time_str).map(|zdt| zdt.timestamp()))
                .map_err(|_| "parse error".to_string())
        })
        .map_err(|_| {
            warn!("[{}] failed to parse expiration time: {}", ip, time_str);
            DateTokenError
        })?;

    // PERF: one clock read for both the expiry test and the remaining-time
    // computation — reading it twice could even report a negative window.
    let now = Timestamp::now();
    if now >= expire_time {
        warn!("[{}] token is expired for user {}", ip, username);
        return Err(DateTokenError);
    }

    Ok((expire_time - now).as_secs_f64() as u64)
}

/// Fast path of [`check_date_token`] when the expiry is already a Unix
/// epoch in seconds — which is what every sealed session carries. The
/// string entry point used to stringify the epoch and re-parse it on
/// every authenticated request; this skips both.
pub fn check_date_token_secs(
    expire_epoch: u64,
    username: &str,
    ip: &str,
    timezone: &str,
) -> Result<u64, DateTokenError> {
    if !timezone_is_valid(timezone) {
        warn!("[{}] invalid timezone '{}'", ip, timezone);
        return Err(DateTokenError);
    }

    let expire_time = Timestamp::from_second(expire_epoch.min(i64::MAX as u64) as i64)
        .map_err(|_| {
            warn!("[{}] invalid expiration timestamp: {}", ip, expire_epoch);
            DateTokenError
        })?;

    let now = Timestamp::now();
    if now >= expire_time {
        warn!("[{}] token is expired for user {}", ip, username);
        return Err(DateTokenError);
    }

    Ok((expire_time - now).as_secs_f64() as u64)
}

/// Mints a sealed session token.
///
/// The digest, the sealing and the optional obfuscation pass are all in
/// `zerocrypt` now; what remains here is ProxyAuth's own vocabulary —
/// the user's index, the expiry string, the token id.
///
/// `index_user` is genuinely read back by [`validate_token`] to resolve
/// which account a token belongs to. Passing the wrong one does not fail
/// loudly, it resolves a valid session to the wrong user.
pub fn issue_token(
    username: &str,
    index_user: usize,
    expiry_ts: &str,
    token_id: &str,
) -> Result<String, String> {
    let expires_at = expiry_ts
        .parse::<u64>()
        .map_err(|_| "invalid expiry timestamp".to_string())?;

    let now = now_secs();
    issue_session_token(
        username,
        expires_at,
        token_id,
        &TokenData {
            index_user,
            issued_at: now,
            session_started_at: now,
            ..TokenData::default()
        },
    )
}

/// Issues a token carrying explicit [`TokenData`] — what a session
/// renewal uses to keep the original login time.
pub fn issue_session_token(
    username: &str,
    expires_at: u64,
    token_id: &str,
    data: &TokenData,
) -> Result<String, String> {
    let encoded = data.encode();
    vault()
        .with(|v| {
            v.token(username)
                .expires_at(expires_at)
                .id(token_id)
                // The library has no concept of a user index or a session:
                // both ride in the token's free-form data field.
                .data(&encoded)
                .issue()
        })
        .map_err(|e| format!("token issue failed: {e}"))
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Which job a token does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenKind {
    /// Presented on requests: cookie or `Authorization: Bearer`.
    #[default]
    Access,
    /// Only accepted by `POST /refresh_token`, to obtain a new pair.
    Refresh,
}

/// What ProxyAuth stores in a token's data field.
///
/// ```text
/// index:issued_at:session_started_at[:previous_token_id][;r][;g=N]
/// ```
///
/// - Tokens issued before session renewal existed hold only `index`;
///   they still validate, their two dates unknown (`0`).
/// - `previous_token_id` names the token a cookie renewal replaced.
/// - `;r` marks a refresh token. Earlier versions cannot parse it, so they
///   never accept one as an access token.
/// - `;g=N` is the generation of a refreshed API session (absent = 0).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TokenData {
    /// Position of the account in `AppConfig::combined_users()`.
    pub index_user: usize,
    /// When this token was issued (Unix seconds).
    pub issued_at: u64,
    /// When the session began — the original login, kept across
    /// renewals and refreshes (Unix seconds).
    pub session_started_at: u64,
    /// The id of the token this one replaced, for a token issued by a
    /// cookie session renewal.
    pub previous_token_id: Option<String>,
    /// Access or refresh token.
    pub kind: TokenKind,
    /// How many times the API session this token belongs to has been
    /// refreshed when it was issued. Tokens of an older generation are
    /// refused.
    pub generation: u32,
}

/// Whether `value` can be carried as a token id in the data field.
/// Token ids are hex digests; letters, digits, `-`, `_` and `.` are
/// accepted, and nothing that could break the layout.
pub fn is_token_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl TokenData {
    pub fn encode(&self) -> String {
        let mut out = format!(
            "{}:{}:{}",
            self.index_user, self.issued_at, self.session_started_at
        );
        if let Some(prev) = &self.previous_token_id {
            out.push(':');
            out.push_str(prev);
        }
        if self.kind == TokenKind::Refresh {
            out.push_str(";r");
        }
        if self.generation > 0 {
            out.push_str(&format!(";g={}", self.generation));
        }
        out
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let mut sections = raw.split(';');
        let base = sections.next()?;

        let mut parts = base.split(':');
        let index_user = parts.next()?.parse().ok()?;
        let issued_at = match parts.next() {
            Some(v) => v.parse().ok()?,
            None => 0,
        };
        let session_started_at = match parts.next() {
            Some(v) => v.parse().ok()?,
            None => issued_at,
        };
        let previous_token_id = match parts.next() {
            Some(v) if is_token_id(v) => Some(v.to_string()),
            Some(_) => return None,
            None => None,
        };
        if parts.next().is_some() {
            return None;
        }

        let mut kind = TokenKind::Access;
        let mut generation = 0u32;
        let mut seen_kind = false;
        let mut seen_generation = false;
        for extension in sections {
            match extension {
                "r" if !seen_kind => {
                    kind = TokenKind::Refresh;
                    seen_kind = true;
                }
                g if g.starts_with("g=") && !seen_generation => {
                    generation = g[2..].parse().ok()?;
                    seen_generation = true;
                }
                _ => return None,
            }
        }

        Some(Self {
            index_user,
            issued_at,
            session_started_at,
            previous_token_id,
            kind,
            generation,
        })
    }
}

/// Everything a successful validation knows about a session.
#[derive(Debug, Clone)]
pub struct ValidSession {
    pub username: String,
    pub token_id: String,
    /// Seconds until the token expires.
    pub remaining_secs: u64,
    /// The token's own expiry (Unix seconds).
    pub expires_at: u64,
    pub data: TokenData,
}

/// Verifies a token and returns `(username, token_id, seconds_remaining)`.
///
/// Signature unchanged, so every existing call site keeps working. The
/// cryptography is delegated; everything below it — the expiry policy,
/// the user lookup, revocation, stats and logging — is application
/// behaviour and stays here.
///
/// # The order of the checks below is load-bearing
///
/// `vault().verify()` is **cached** (see `token::vault`), because for a
/// given key the answer to "is this token authentic" cannot change.
/// Everything after it reads live state and runs on every request:
/// the user lookup, the name/index agreement, the expiry policy against
/// the current config, and revocation.
///
/// That ordering is what makes the cache safe. Revoking a token, editing
/// or removing a user, or lowering `token_expiry_seconds` all take effect
/// immediately, because none of those answers is remembered.
///
/// Moving any of those checks above the `verify` call, or caching their
/// results, would break that guarantee — a revoked token would keep
/// working until its cache entry aged out, which is exactly the failure
/// this arrangement avoids. If you need to add a check that reads
/// mutable state, add it below, not above.
pub async fn validate_token(
    token: &str,
    data_app: &web::Data<AppState>,
    config: &AppConfig,
    ip: &str,
) -> Result<(String, String, u64), String> {
    validate_session(token, data_app, config, ip)
        .await
        .map(|s| (s.username, s.token_id, s.remaining_secs))
}

/// Same checks as [`validate_token`], returning the whole session —
/// including its issue and login dates, which session renewal needs.
/// A refresh token is refused here, and so is a token superseded by a
/// refresh of its session.
pub async fn validate_session(
    token: &str,
    data_app: &web::Data<AppState>,
    config: &AppConfig,
    ip: &str,
) -> Result<ValidSession, String> {
    let session = verify_token(
        token,
        data_app,
        config,
        ip,
        TokenKind::Access,
        config.token_expiry_seconds.max(0) as u64,
    )
    .await?;

    let current = current_generation(&session.token_id, &data_app.revoked_tokens);
    if session.data.generation < current {
        warn!(
            "[{}] token_id {} of user {} was superseded by a refresh (generation {} < {})",
            ip, session.token_id, session.username, session.data.generation, current
        );
        return Err("superseded token".to_string());
    }

    Ok(session)
}

/// A refresh token, checked the same way as an access token except for
/// its kind and its lifetime (`max_lifetime`, the refresh lifetime in
/// force). The generation is left to the caller, which has to compare
/// and advance it atomically.
pub async fn validate_refresh_token(
    token: &str,
    data_app: &web::Data<AppState>,
    config: &AppConfig,
    ip: &str,
    max_lifetime: u64,
) -> Result<ValidSession, String> {
    verify_token(
        token,
        data_app,
        config,
        ip,
        TokenKind::Refresh,
        max_lifetime,
    )
    .await
}

async fn verify_token(
    token: &str,
    data_app: &web::Data<AppState>,
    config: &AppConfig,
    ip: &str,
    expected: TokenKind,
    max_lifetime: u64,
) -> Result<ValidSession, String> {
    let session = match vault().verify(token) {
        Ok(session) => session,
        Err(zerocrypt::Error::Expired) => {
            return Err("Your token is expired".to_string());
        }
        Err(_) => {
            warn!("[{}] Invalid token", ip);
            return Err("no valid token".to_string());
        }
    };

    // ── everything from here down reads live state, every request ──
    // Nothing below this line is cached. See the note on this function.
    let token_data = TokenData::parse(session.data()).ok_or("Index invalide")?;
    if token_data.kind != expected {
        warn!(
            "[{}] {:?} token presented where a {:?} token is expected",
            ip, token_data.kind, expected
        );
        return Err("no valid token".to_string());
    }
    let index_user = token_data.index_user;
    let user = config.user_by_index(index_user).ok_or("User not found")?;

    // The token carries the name it was issued to; the index must still
    // resolve to that same account. They can only disagree if the user
    // list changed under a live token, and silently serving the wrong
    // account is exactly the failure mode worth refusing.
    if user.username != session.user() {
        warn!(
            "[{}] token for {} resolved to index {} which is now {}",
            ip,
            session.user(),
            index_user,
            user.username
        );
        return Err("no valid token".to_string());
    }

    let time_expire =
        check_date_token_secs(session.expires_at(), &user.username, ip, &config.timezone)
            .map_err(|_| "Your token is expired")?;

    if time_expire > max_lifetime {
        error!(
            "[{}] username {} try to access token limit config {} value request {}",
            ip, user.username, max_lifetime, time_expire
        );
        return Err("Bad time token".to_string());
    }

    if is_token_revoked(session.id(), &data_app.revoked_tokens) {
        warn!(
            "[{}] token_id {} is revoked from user {}",
            ip,
            session.id(),
            user.username
        );
        return Err("revoked token".to_string());
    }

    if config.stats {
        let count =
            data_app
                .counter
                .record_and_get(&user.username, session.id(), &time_expire.to_string());

        // PERF: was `info!` — one formatted line per authenticated
        // request, duplicating the access log. debug! keeps it available
        // for troubleshooting without the per-request cost.
        debug!(
            "[{}] user {} is logged token expire in {} seconds [token used: {}]",
            ip, user.username, time_expire, count
        );
    } else {
        debug!(
            "[{}] user {} is logged token expire in {} seconds",
            ip, user.username, time_expire
        );
    }
    Ok(ValidSession {
        username: user.username.to_string(),
        token_id: session.id().to_string(),
        remaining_secs: time_expire,
        expires_at: session.expires_at(),
        data: token_data,
    })
}

/// Resolves the username a token belongs to, without the full policy
/// checks [`validate_token`] applies.
///
/// Still authenticated: an unsealed or tampered token is rejected here
/// too. It is the revocation, expiry-policy and stats work that is
/// skipped, not the cryptography.
pub fn extract_token_user(token: &str, config: &AppConfig, ip: String) -> Result<String, String> {
    let session = match vault().verify(token) {
        Ok(session) => session,
        Err(zerocrypt::Error::Expired) => {
            warn!("[{}] Token is expired", ip);
            return Err("Your token is expired".into());
        }
        Err(_) => {
            warn!("[{}] Failed to open token (invalid format)", ip);
            return Err("Invalid token format".into());
        }
    };

    let index_user: usize = match TokenData::parse(session.data()) {
        Some(d) => d.index_user,
        None => {
            warn!("[{}] Failed to parse user index from token", ip);
            return Err("Invalid user index".into());
        }
    };

    match config.user_by_index(index_user) {
        Some(user) if user.username == session.user() => Ok(user.username.clone()),
        Some(user) => {
            warn!(
                "[{}] token for {} resolved to index {} which is now {}",
                ip,
                session.user(),
                index_user,
                user.username
            );
            Err("User not found".into())
        }
        None => {
            warn!("[{}] User index out of bounds: {}", ip, index_user);
            Err("User not found".into())
        }
    }
}

pub fn all_values_match<'a, I>(vals: I, re: &Regex) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    vals.into_iter().all(|v| re.is_match(v))
}

pub fn parse_query_map(q: &str) -> HashMap<String, Vec<String>> {
    let mut map = HashMap::<String, Vec<String>>::new();
    for pair in q.split('&').filter(|s| !s.is_empty()) {
        let mut it = pair.splitn(2, '=');
        let k = it.next().unwrap_or("").to_string();
        let v = it.next().unwrap_or("").to_string();
        map.entry(k).or_default().push(v);
    }
    map
}

pub fn apply_filters_regex_allow_only(
    rule: &RouteRule,
    req: &HttpRequest,
    body: &[u8],
) -> Option<StatusCode> {
    let compiled = match &rule.filters_compiled {
        Some(c) => c,
        None => return None,
    };

    let method = req.method();
    let path_canon = canonicalize_path_for_match(req.uri().path());
    let query = parse_query_map(req.uri().query().unwrap_or("")); // HashMap<String, Vec<String>>

    let mut need_utf8 = false;
    let mut need_json = false;
    for c in &compiled.allow {
        match c {
            RegexCond::BodyRaw { .. } => need_utf8 = true,
            RegexCond::BodyJson { .. } => need_json = true,
            _ => {}
        }
    }

    let ct = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let body_utf8 = if need_utf8 {
        std::str::from_utf8(body).ok()
    } else {
        None
    };

    let body_json = if need_json && ct.contains("application/json") {
        serde_json::from_slice::<JsonValue>(body).ok()
    } else {
        None
    };

    if compiled.allow.is_empty() {
        return if compiled.default_allow {
            None
        } else {
            Some(StatusCode::FORBIDDEN)
        };
    }

    let ok = compiled.allow.iter().all(|cond| {
        cond_matches_strict(
            cond,
            CondMatchCtx {
                method,
                path: &path_canon,
                headers: req.headers().clone(),
                query: &query,
                body_utf8,
                body_json: body_json.as_ref(),
                content_type_lower: &ct,
            },
        )
    });

    if ok {
        None
    } else {
        Some(StatusCode::FORBIDDEN)
    }
}

/// Request context passed to [`cond_matches_strict`], grouped to keep
/// the signature small.
pub struct CondMatchCtx<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub headers: HeaderMap,
    pub query: &'a std::collections::HashMap<String, Vec<String>>,
    pub body_utf8: Option<&'a str>,
    pub body_json: Option<&'a JsonValue>,
    pub content_type_lower: &'a str,
}

pub fn cond_matches_strict(cond: &RegexCond, ctx: CondMatchCtx<'_>) -> bool {
    let CondMatchCtx {
        method,
        path,
        headers,
        query,
        body_utf8,
        body_json,
        content_type_lower,
    } = ctx;
    match cond {
        RegexCond::Method { re } => re.is_match(method.as_str()),
        RegexCond::Path { re } => re.is_match(path),

        RegexCond::Header { name_re, re } => {
            let mut matched_any_name = false;
            let mut values_for_matched_names: Vec<String> = Vec::new();

            for (k, v) in headers.iter() {
                let name = k.as_str();
                if name_re.is_match(name) {
                    matched_any_name = true;
                    if let Ok(val) = v.to_str() {
                        values_for_matched_names.push(val.to_string());
                    } else {
                        return false;
                    }
                }
            }

            if !matched_any_name {
                return false;
            }

            all_values_match(values_for_matched_names.iter().map(|s| s.as_str()), re)
        }

        RegexCond::Query { name_re, re } => {
            let mut matched_any_name = false;

            for (k, vals) in query {
                if name_re.is_match(k) {
                    matched_any_name = true;

                    if !all_values_match(vals.iter().map(|s| s.as_str()), re) {
                        return false;
                    }
                }
            }

            matched_any_name
        }

        RegexCond::BodyRaw { re } => match body_utf8 {
            Some(s) => re.is_match(s),
            None => false,
        },

        RegexCond::BodyJson { key, re } => {
            if !content_type_lower.contains("application/json") {
                return false;
            }
            let Some(j) = body_json else {
                return false;
            };

            match j.get(key) {
                Some(JsonValue::String(s)) => re.is_match(s),
                Some(JsonValue::Number(n)) => re.is_match(&n.to_string()),
                Some(JsonValue::Bool(b)) => re.is_match(if *b { "true" } else { "false" }),
                Some(other) => re.is_match(&other.to_string()),
                None => false,
            }
        }
    }
}
