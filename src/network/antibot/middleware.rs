use super::challenge::{
    GPU_PREFIX, JS_PREFIX, effective_gpu_class, gpu_done, gpu_penalty, gpu_start,
    register_pending_full, serve_script, take_solution,
};
use super::config::OnSoftware;
use super::detector::ClientInfo;
use super::pages::SCRIPT_HTML;
use super::rule::{Registry, Rule, ct_eq, now_ms, query_param, registry, safe_redirect};
use super::{CHALLENGE_MAX_AGE_MS, COOKIE};
use crate::AppState;
use crate::hyper_web::HttpResponse;
use crate::hyper_web::dev::{Middleware, Next, ServiceFuture, ServiceRequest};
use crate::hyper_web::http::header;
use crate::hyper_web::web;
use crate::network::antibot::{
    Algorithm, FLAG_REJECT_HEADLESS, FLAG_REJECT_SOFTWARE_GL, FLAG_SCALE_WORKERS, FLAG_WEBGL,
    Language, LockdownRule, MAX_DIFFICULTY, PASS_PATH, PassState, challenge_for, expected_webgl,
    hostname_allowed, meets_bits, no_hardware_gpu, pass_cookie, pass_issued, pass_state, resolve,
    server_traffic, software_renderer, user_agent, worker_bits,
};
use crate::network::proxy::html_escape;
use crate::network::proxy::{client_ip, request_host};
use hyper::header::HeaderValue;
use std::net::IpAddr;
use std::time::Duration;

pub struct AntiBot {
    pub state: web::Data<AppState>,
}

impl Middleware for AntiBot {
    fn call(&self, req: ServiceRequest, next: Next) -> ServiceFuture {
        let Some(reg) = registry() else {
            return next.call(req);
        };
        // Tout le trafic du serveur, pour les paliers `scope: server`.
        server_traffic().record(now_ms() / 1000);
        let path = req.path().to_string();
        let host = request_host(req.request());
        if let Some(rest) = path.strip_prefix(GPU_PREFIX) {
            let ip = client_ip(req.request(), &self.state.config)
                .map(|i| i.to_string())
                .unwrap_or_default();
            let ua = user_agent(&req);
            let res = match rest.split_once('/') {
                Some((token, "start")) => match gpu_start(token, &ip, &ua) {
                    Some(json) => HttpResponse::Ok()
                        .insert_header((header::CONTENT_TYPE, "application/json"))
                        .insert_header((header::CACHE_CONTROL, "no-store"))
                        .body(json),
                    None => HttpResponse::NotFound().finish(),
                },
                Some((token, "done")) => match gpu_done(token, &ip, &ua, req.query_string()) {
                    Some(_) => HttpResponse::Ok()
                        .insert_header((header::CONTENT_TYPE, "application/json"))
                        .insert_header((header::CACHE_CONTROL, "no-store"))
                        .body(format!("{{\"extra\":{}}}", gpu_penalty(token))),
                    None => HttpResponse::NotFound().finish(),
                },
                _ => HttpResponse::NotFound().finish(),
            };
            return Box::pin(async move { Ok(req.into_response(res)) });
        }
        if let Some(token) = path
            .strip_prefix(JS_PREFIX)
            .and_then(|t| t.strip_suffix(".js"))
        {
            let ip = client_ip(req.request(), &self.state.config)
                .map(|i| i.to_string())
                .unwrap_or_default();
            let res = match serve_script(token, &ip, &user_agent(&req)) {
                Some(js) => HttpResponse::Ok()
                    .insert_header((
                        header::CONTENT_TYPE,
                        "application/javascript; charset=utf-8",
                    ))
                    .insert_header((header::CACHE_CONTROL, "no-store"))
                    .insert_header(("x-robots-tag", "noindex, nofollow"))
                    .body(js),
                None => HttpResponse::NotFound()
                    .insert_header((header::CACHE_CONTROL, "no-store"))
                    .finish(),
            };
            return Box::pin(async move { Ok(req.into_response(res)) });
        }
        if path == PASS_PATH {
            let res = verify_pass(reg, &req, &self.state, host.as_deref());
            return Box::pin(async move { Ok(req.into_response(res)) });
        }
        let Some(rule) = resolve(reg, &self.state.routes.routes, &path, host.as_deref()) else {
            return next.call(req);
        };
        // Vhost traffic, for the threshold and `load_levels`: all
        // requests count, challenged or not — an attack blocked by the
        // challenge keeps the threshold reached.
        let sec = now_ms() / 1000;
        rule.traffic.record(sec);
        if path.starts_with("/.well-known/acme-challenge/") {
            return next.call(req);
        }
        let ip = client_ip(req.request(), &self.state.config);
        let ua = user_agent(&req);
        let host_s = host.clone().unwrap_or_default();
        let bypass = |why: &str| {
            if rule.cfg.log_bypass {
                rule.detector.bypass(sec, &host_s, ip, &ua, why, &path);
            }
        };
        if ip.is_some_and(|ip| rule.nofiltered.iter().any(|n| n.contains(&ip))) {
            bypass("address in ip_nofiltered");
            return next.call(req);
        }
        // A banned address is blocked across the whole vhost, whether the
        // challenge is active or not.
        if let Some(until) = ip.and_then(|ip| rule.detector.banned_until(ip, sec)) {
            let lang = rule.cfg.language;
            return Box::pin(
                async move { Ok(req.into_response(banned_response(until - sec, lang))) },
            );
        }
        // Lockdown: re-evaluated on every request based on counted traffic;
        // while it lasts, the anti-bot is active regardless of its threshold.
        let lockdown = rule.lockdown.as_ref().inspect(|l| {
            l.update(sec, &rule.traffic, rule.software.as_ref().map(|g| &g.seen));
        });
        let locked = |r| lockdown.is_some_and(|l| l.refuses(sec, r));
        if !rule.active(sec) && !lockdown.is_some_and(|l| l.active(sec)) {
            bypass("below the activation threshold (request / period)");
            return next.call(req);
        }

        if path.starts_with("/.well-known/") || path == "/robots.txt" || path == "/favicon.ico" {
            return next.call(req);
        }
        if rule.exclude.iter().any(|re| re.is_match(&path)) {
            bypass("excluded path (exclude)");
            return next.call(req);
        }
        if rule.cfg.trust_authorization && req.headers().contains_key(header::AUTHORIZATION) {
            bypass("Authorization header (trust_authorization)");
            return next.call(req);
        }
        if !ua.contains("Mozilla") && locked(LockdownRule::NonBrowsers) {
            rule.detector.note(
                &host_s,
                ip,
                &ua,
                "non-browser client refused during lockdown",
                &path,
            );
            return Box::pin(async move {
                Ok(req.into_response(
                    HttpResponse::ServiceUnavailable()
                        .insert_header((header::RETRY_AFTER, "120"))
                        .insert_header((header::CACHE_CONTROL, "no-store"))
                        .insert_header(("x-antibot-reason", "lockdown"))
                        .finish(),
                ))
            });
        }
        if rule.cfg.only_browsers && !ua.contains("Mozilla") {
            bypass("User-Agent is not a browser (only_browsers)");
            return next.call(req);
        }
        // Valid pass, and not older than the current load level allows.
        if req
            .cookie(COOKIE)
            .and_then(|c| pass_issued(&reg.key, c.value(), &ua))
            .is_some_and(|issued| {
                sec.saturating_sub(issued) <= rule.pass_max_age(sec)
                    // Lockdown: only passes obtained since.
                    && !(locked(LockdownRule::OldPasses)
                        && lockdown.is_some_and(|l| issued <= l.started.load(std::sync::atomic::Ordering::Relaxed)))
            })
        {
            return next.call(req);
        }
        // Robots identified by hostname (reverse DNS confirmed):
        // resolution only now, when the client was about to be
        // challenged — never for requests that already pass.
        // Disabled beyond `hostname_check_limit`: no DNS at all.
        if !rule.cfg.hostname_nofiltered.is_empty()
            && rule.hostname_check_enabled(sec)
            && !locked(LockdownRule::Crawlers)
            && let Some(addr) = ip
        {
            return Box::pin(async move {
                let wait = Duration::from_secs_f64(rule.cfg.dns_timeout);
                if let Some(name) =
                    hostname_allowed(addr, &rule.cfg.hostname_nofiltered, wait).await
                {
                    if rule.cfg.log_bypass {
                        rule.detector.bypass(
                            sec,
                            &host_s,
                            ip,
                            &ua,
                            &format!("verified hostname {name}"),
                            &path,
                        );
                    }
                    tracing::debug!(client_ip = %addr, hostname = %name, "antibot: verified hostname, not challenged");
                    return next.call(req).await;
                }
                let res = challenge_or_refuse(reg, rule, sec, &host_s, ip, &ua, &path, &req);
                Ok(req.into_response(res))
            });
        }
        let res = challenge_or_refuse(reg, rule, sec, &host_s, ip, &ua, &path, &req);
        Box::pin(async move { Ok(req.into_response(res)) })
    }
}

/// Challenge (GET/HEAD) or refusal (other methods), with detections.
#[allow(clippy::too_many_arguments)]
fn challenge_or_refuse(
    reg: &'static Registry,
    rule: &'static Rule,
    sec: u64,
    host_s: &str,
    ip: Option<IpAddr>,
    ua: &str,
    path: &str,
    req: &ServiceRequest,
) -> HttpResponse {
    let method = req.method().clone();
    let h = |n: &str| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    // Background request from an already-open page (fetch, XHR, image…)
    // by a real browser: its `Sec-Fetch-*` headers say so. It gets a 403
    // without a challenge page — what would a script do with it? — and
    // **without detection**: this is typically a tab opened before the
    // pass expired (a Forgejo page polling the server every ten seconds),
    // not a robot.
    let fetch_mode = h("sec-fetch-mode");
    let same_site = matches!(h("sec-fetch-site"), "same-origin" | "same-site");
    let background = !fetch_mode.is_empty() && fetch_mode != "navigate";
    let cookie = req.cookie(COOKIE);
    let state = cookie.as_ref().map(|c| pass_state(&reg.key, c.value(), ua));
    if state == Some(PassState::Forged) {
        // Logged, but not counted for banning: a browser update changes
        // its User-Agent and thus invalidates an authentic pass. A forged
        // cookie gives no access anyway.
        rule.detector.note(
            host_s,
            ip,
            ua,
            "pass cookie not valid for this browser (forged, or the browser was updated)",
            path,
        );
    }

    if background || (method != hyper::Method::GET && method != hyper::Method::HEAD) {
        // A non-GET navigation (form submitted without ever going through
        // the check) remains a detection, unless it comes from a site page
        // opened before the pass expired.
        let browser_background = background || same_site;
        if !browser_background {
            rule.detector.detect(
                sec,
                host_s,
                ip,
                ua,
                &format!("{method} request without a pass"),
                path,
            );
        }
        return HttpResponse::Forbidden()
            .insert_header((header::CONTENT_TYPE, "application/json"))
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .body(r#"{"error":"antibot_challenge_required","message":"Reload the page to pass the browser check again."}"#);
    }

    // Navigation: the challenge page. Only counts as a detection the
    // browser that re-requests it after the grace period without having
    // solved it — not an expired pass, nor tabs opened at the same time.
    if state.is_none() && ip.is_some_and(|ip| rule.challenged_recently(ip, ua, sec)) {
        rule.detector.detect(
            sec,
            host_s,
            ip,
            ua,
            "challenge requested again without being solved",
            path,
        );
    }
    let ip_s = ip.map(|i| i.to_string()).unwrap_or_default();
    challenge_page(reg, rule, &ip_s, ua, req).unwrap_or_else(|e| {
        tracing::error!(?e, "antibot: system random unavailable");
        HttpResponse::InternalServerError()
            .insert_header((header::CONTENT_TYPE, "application/json"))
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .body(r#"{"error":"antibot_unavailable"}"#)
    })
}

fn verify_pass(
    reg: &'static Registry,
    req: &ServiceRequest,
    state: &web::Data<AppState>,
    host: Option<&str>,
) -> HttpResponse {
    let ip_addr = client_ip(req.request(), &state.config);
    let ip = ip_addr.map(|i| i.to_string()).unwrap_or_default();
    let ua = user_agent(req);
    // The solution arrives encrypted with this check's key; once
    // decrypted, it reads as a query string.
    let decrypted = take_solution(req.query_string(), &ip, &ua);
    let q_owned = decrypted.clone().unwrap_or_default();
    let q = q_owned.as_str();
    let redirect = safe_redirect(&query_param(q, "redir").unwrap_or_default());
    // The vhost's rule, for logging and banning.
    let rule = resolve(reg, &state.routes.routes, &redirect, host)
        .or_else(|| resolve(reg, &state.routes.routes, "/", host));
    let sec = now_ms() / 1000;
    if let Some(until) = rule
        .zip(ip_addr)
        .and_then(|(r, ip)| r.detector.banned_until(ip, sec))
    {
        return banned_response(
            until - sec,
            rule.map(|r| r.cfg.language).unwrap_or_default(),
        );
    }

    // Outcome: (ttl, challenge timestamp, required bits).
    let outcome = (|| -> Result<(u64, u64, u32), &'static str> {
        decrypted.as_ref().map_err(|e| *e)?;
        let p = |n: &str| query_param(q, n).ok_or("missing parameter");
        let ts: u64 = p("ts")?.parse().map_err(|_| "bad ts")?;
        let d: u8 = p("d")?.parse().map_err(|_| "bad difficulty")?;
        let alg = Algorithm::parse(&p("a")?).ok_or("bad algorithm")?;
        let ttl: u64 = p("ttl")?.parse().map_err(|_| "bad ttl")?;
        let start: u64 = p("s")?.parse().map_err(|_| "bad start")?;
        let flags: u8 = p("f")?.parse().map_err(|_| "bad flags")?;
        let challenge = p("challenge")?;
        let nonce: u64 = p("nonce")?.parse().map_err(|_| "bad nonce")?;
        let t = now_ms();
        if !(1..=MAX_DIFFICULTY).contains(&d)
            || ts > t + 60_000
            || t.saturating_sub(ts) > CHALLENGE_MAX_AGE_MS
        {
            return Err("challenge expired");
        }
        if !ct_eq(
            &challenge,
            &challenge_for(&reg.key, ts, d, alg, ttl, start, flags, &ip, &ua),
        ) {
            return Err("challenge not issued to this client");
        }
        // The start delay is enforced: a solution arriving before it did
        // not wait, regardless of its correctness.
        if t < ts + start {
            return Err("solved before the start delay");
        }
        if flags & FLAG_REJECT_HEADLESS != 0 {
            if query_param(q, "wd").as_deref() == Some("1") {
                return Err("automated browser (navigator.webdriver)");
            }
            let w: u32 = query_param(q, "w")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let h: u32 = query_param(q, "h")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if w == 0 || h == 0 {
                return Err("window of size zero");
            }
        }
        if flags & FLAG_WEBGL != 0 {
            let got = query_param(q, "wg").unwrap_or_default();
            if !expected_webgl(&challenge).is_some_and(|e| ct_eq(&got, &e)) {
                return Err("WebGL rendering missing or wrong");
            }
            if flags & FLAG_REJECT_SOFTWARE_GL != 0
                && software_renderer(&query_param(q, "r").unwrap_or_default())
            {
                return Err("software WebGL renderer");
            }
        }
        let hash = alg.digest(format!("{challenge}{nonce}").as_bytes());
        // Base difficulty (4 bits per step), plus the bits from the
        // announced worker count. Announcing fewer workers never lowers
        // below the base: a lying client gains nothing on `difficulty`.
        let workers: u32 = query_param(q, "wk")
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        let extra = if flags & FLAG_SCALE_WORKERS != 0 {
            worker_bits(workers)
        } else {
            0
        };
        // `on_software: harder`: bits set by the server at the end of the
        // GPU test, never by the client.
        let penalty: u32 = query_param(q, "gpu_penalty_bits")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if !meets_bits(&hash, 4 * u32::from(d) + extra + penalty) {
            return Err("proof of work not met");
        }
        // Mode decided by the server at the end of the GPU test (levels
        // included); a client that skipped the test gets the current one.
        let decision = query_param(q, "gpu_decision").and_then(|d| OnSoftware::parse(&d));
        let decision = decision.or_else(|| {
            rule.and_then(|r| r.software.as_ref())
                .map(|g| g.decision(now_ms() / 1000).0)
        });
        if decision == Some(OnSoftware::Refuse) && no_hardware_gpu(&effective_gpu_class(q)) {
            return Err("no hardware GPU (gpu_check)");
        }
        Ok((ttl, ts, 4 * u32::from(d) + extra + penalty))
    })();

    match outcome {
        Ok((ttl, ts, bits)) => {
            let issued = now_ms() / 1000;
            let expires = issued + ttl;
            let cookie = format!(
                "{COOKIE}={}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax{}",
                pass_cookie(&reg.key, issued, expires, &ua),
                if req.app_config().secure() {
                    "; Secure"
                } else {
                    ""
                }
            );
            let mut info = ClientInfo::from_query(q);
            // A software render announced by the browser itself (WebGL or
            // WebGPU) is never a real GPU, regardless of the time.
            if matches!(info.gpu_check.as_str(), "hardware" | "slow")
                && (software_renderer(&info.renderer) || software_renderer(&info.gpu_adapter))
            {
                info.gpu_check = "software".into();
            }
            let server_ms = now_ms().saturating_sub(ts);
            info.bits = bits.to_string();
            info.server_ms = server_ms.to_string();
            tracing::info!(
                client_ip = %ip,
                difficulty = %info.difficulty,
                bits = bits,
                algorithm = %info.algorithm,
                workers = %info.workers,
                solve_ms = %info.solve_ms,
                server_ms = server_ms,
                gpu_check = %info.gpu_check,
                gpu_ms = %info.gpu_ms,
                "antibot: challenge solved in {} ms (browser) / {server_ms} ms (server), pass issued for {ttl}s",
                if info.solve_ms.is_empty() { "?" } else { info.solve_ms.as_str() }
            );
            if let Some(r) = rule {
                let detect = query_param(q, "gpu_decision").as_deref() == Some("detect");
                if r.cfg.gpu_check.is_some() && detect && no_hardware_gpu(&info.gpu_check) {
                    r.detector.detect(
                        sec,
                        host.unwrap_or(""),
                        ip_addr,
                        &ua,
                        &format!("no hardware GPU (gpu_check: {})", info.gpu_check),
                        &redirect,
                    );
                }
            }
            if let Some(r) = rule.filter(|r| r.cfg.log_passes) {
                r.detector
                    .passed(host.unwrap_or(""), &ip, &ua, &redirect, &info);
            }
            HttpResponse::Found()
                .insert_header((header::LOCATION, redirect))
                .insert_header((header::SET_COOKIE, cookie))
                .insert_header((header::CACHE_CONTROL, "no-store"))
                .finish()
        }
        Err(reason) => {
            tracing::warn!(client_ip = %ip, user_agent = %ua, reason = reason, "antibot: solution refused");
            if let Some(r) = rule {
                r.detector.detect_with(
                    sec,
                    host.unwrap_or(""),
                    ip_addr,
                    &ua,
                    reason,
                    &redirect,
                    &ClientInfo::from_query(q),
                );
            }
            let t = rule.map(|r| r.cfg.language).unwrap_or_default().texts();
            HttpResponse::Forbidden()
                .insert_header((header::CONTENT_TYPE, "text/html; charset=utf-8"))
                .insert_header((header::CACHE_CONTROL, "no-store"))
                .insert_header(("x-antibot-reason", reason))
                .body(format!(
                    "<!doctype html><html lang=\"{}\"><meta charset=utf-8><title>{}</title>\
                     <body style=\"font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem\">\
                     <h1>{}</h1><p>{}</p><p><a href=\"{}\">{}</a></p>",
                    t.html_lang,
                    t.failed_title,
                    t.failed_title,
                    t.failed_body,
                    html_escape(&redirect),
                    t.retry
                ))
        }
    }
}

/// Response to a banned address.
fn banned_response(retry_after: u64, lang: Language) -> HttpResponse {
    let t = lang.texts();
    HttpResponse::Forbidden()
        .insert_header((header::CONTENT_TYPE, "text/html; charset=utf-8"))
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header((header::RETRY_AFTER, retry_after.to_string()))
        .insert_header(("x-antibot-reason", "address banned"))
        .body(format!(
            "<!doctype html><html lang=\"{}\"><meta charset=utf-8><title>{}</title>\
             <body style=\"font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem\">\
             <h1>{}</h1><p>{}</p>",
            t.html_lang, t.banned_title, t.banned_title, t.banned_body
        ))
}

fn challenge_page(
    reg: &'static Registry,
    rule: &Rule,
    ip: &str,
    ua: &str,
    req: &ServiceRequest,
) -> Result<HttpResponse, ring::error::Unspecified> {
    let ts = now_ms();
    let t = rule.cfg.language.texts();
    let (d, alg, start_ms) = rule.draw(ts / 1000);
    let flags = rule.flags_at(ts / 1000);
    // Under load, a shorter pass (`cookie_time_challenge` level).
    let ttl = rule.pass_max_age(ts / 1000);
    let challenge = challenge_for(&reg.key, ts, d, alg, ttl, start_ms, flags, ip, ua);
    let redir = match req.query_string() {
        "" => req.path().to_string(),
        q => format!("{}?{q}", req.path()),
    };
    let params = serde_json::json!({
        "challenge": challenge, "ts": ts, "d": d, "a": alg.name(), "algo": alg.webcrypto(),
        "single": alg.single_thread(), "cores": rule.client_cores(ts / 1000).divisor(), "scale": flags & FLAG_SCALE_WORKERS != 0, "ttl": ttl, "s": start_ms, "f": flags,
        "webgl": flags & FLAG_WEBGL != 0, "redir": redir, "pass": PASS_PATH,
        "gpu": rule.cfg.gpu_check.as_ref().map(|g| serde_json::json!({ "mode": g.mode.name(), "budget": (g.budget * 1000.0) as u64 })),
        "t": {
            "need_https": t.need_https, "need_webgl": t.need_webgl, "starting": t.starting,
            "running": t.running, "core": t.core, "cores": t.cores, "done": t.done,
            "worker_failed": t.worker_failed, "gpu": t.gpu,
        },
    });
    let params = params.to_string().replace("</", "<\\/");
    // AES key and script specific to this page: the script is served
    // once, at a URL only this page knows.
    let (token, _key) = register_pending_full(
        params,
        ip,
        ua,
        rule.cfg.key_ttl,
        rule.software.as_ref(),
        rule.lockdown.as_ref(),
    )
    .inspect_err(|&e| {
        tracing::error!(?e, "antibot: system random unavailable");
    })?;
    let script = SCRIPT_HTML
        .replace("__PREPARING__", t.preparing)
        .replace("__NOSCRIPT__", t.noscript)
        .replace("__SRC__", &format!("{JS_PREFIX}{token}.js"));
    let body = rule
        .page
        .html()
        .replace("{{ script }}", &script)
        .replace("{{script}}", &script)
        .replace("{{ title }}", t.title)
        .replace("{{title}}", t.title)
        .replace("{{ description }}", t.description)
        .replace("{{description}}", t.description)
        .replace("{{ lang }}", t.html_lang)
        .replace("{{lang}}", t.html_lang);
    let mut res = HttpResponse::Ok()
        .insert_header((header::CONTENT_TYPE, "text/html; charset=utf-8"))
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header(("x-robots-tag", "noindex, nofollow"))
        .body(body);
    res.headers_mut()
        .insert("x-proxyauth-antibot", HeaderValue::from_static("challenge"));
    Ok(res)
}
