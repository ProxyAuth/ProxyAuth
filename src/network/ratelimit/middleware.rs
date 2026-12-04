//! hyper rate-limiting middleware (`VhostRateLimit`) and the 503
//! response of the global ceiling (`bandwidth_max`).

use std::sync::Arc;

use crate::AppState;
use crate::hyper_web::HttpResponse;
use crate::hyper_web::dev::{Middleware, Next, ServiceFuture, ServiceRequest};
use crate::hyper_web::http::header::{self, HeaderValue};
use crate::hyper_web::web::Data;
use crate::network::proxy::{client_ip, request_host};

use super::gcra::Decision;
use super::keys::{RateLimiters, too_many_requests};

/// The surplus page of `bandwidth_max`.
fn over_capacity_response(cap: &super::cap::Cap) -> HttpResponse {
    HttpResponse::ServiceUnavailable()
        .insert_header((header::CONTENT_TYPE, cap.page.content_type.as_str()))
        .insert_header((header::RETRY_AFTER, "1"))
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header(("x-bandwidth-max", cap.rps.to_string()))
        .body(cap.page.body())
}

/// Route without `ratelimit` but with `bandwidth_max`: only the ceiling.
fn over_capacity_or_next(
    cap: Arc<super::cap::Cap>,
    req: ServiceRequest,
    next: Next,
    host: Option<&str>,
) -> ServiceFuture {
    match cap.limiter.check("*") {
        Decision::Allow { .. } => next.call(req),
        Decision::Deny { .. } => {
            tracing::warn!(
                host = %host.unwrap_or("-"),
                path = %req.path(),
                limit = cap.rps,
                "bandwidth_max reached: request served the static page (503)"
            );
            Box::pin(async move { Ok(req.into_response(over_capacity_response(&cap))) })
        }
    }
}

/// Rate-limiting middleware, to register with
/// `App::wrap(VhostRateLimit { .. })`.
pub struct VhostRateLimit {
    pub state: Data<AppState>,
    pub limiters: Arc<RateLimiters>,
}

impl Middleware for VhostRateLimit {
    fn call(&self, req: ServiceRequest, next: Next) -> ServiceFuture {
        if self.limiters.is_empty() {
            return next.call(req);
        }
        let state = &self.state;
        let host = request_host(req.request());
        let cap = self
            .limiters
            .resolve_cap(&state.routes.routes, req.path(), host.as_deref())
            .cloned();
        let Some(entry) = self
            .limiters
            .resolve(&state.routes.routes, req.path(), host.as_deref())
        else {
            return match cap {
                Some(cap) => {
                    let ip = client_ip(req.request(), &state.config);
                    if cap.applies_to(ip) {
                        over_capacity_or_next(cap, req, next, host.as_deref())
                    } else {
                        next.call(req)
                    }
                }
                None => next.call(req),
            };
        };

        let Some(ip) = client_ip(req.request(), &state.config) else {
            // Without an IP we cannot count: refuse rather than let it
            // pass unlimited.
            let res = HttpResponse::InternalServerError().body("Unable to determine client IP");
            return Box::pin(async move { Ok(req.into_response(res)) });
        };
        let ip_addr = ip;
        let ip = ip.to_string();
        // The global ceiling does not concern exempted addresses.
        let cap = cap.filter(|c| c.applies_to(Some(ip_addr)));
        // Weight of the request: its cost (`costs`), divided by the
        // load factor (`adaptive`). 1.0 for an ordinary request at rest.
        let (weight, cost, load_factor) = entry.weight(req.method().as_str(), req.path());
        // Per-IP ceiling first: whatever keys are presented, an address
        // never exceeds this rate.
        let (key, decision, quota) = match &entry.ceiling {
            Some(c) => match c.check_weighted(&ip, weight) {
                Decision::Allow { .. } => {
                    let key = super::keys::key_for(&req, state, entry, &ip);
                    let d = entry.limiter.check_weighted(&key, weight);
                    (key, d, entry.limiter.quota())
                }
                deny => (format!("ip_ceiling:{ip}"), deny, c.quota()),
            },
            None => {
                let key = super::keys::key_for(&req, state, entry, &ip);
                let d = entry.limiter.check_weighted(&key, weight);
                (key, d, entry.limiter.quota())
            }
        };

        match decision {
            // The global ceiling only counts the requests the per-client
            // limit would have let through: an already-refused client
            // does not consume the capacity of the others.
            Decision::Allow { .. }
                if cap
                    .as_ref()
                    .is_some_and(|c| !matches!(c.limiter.check("*"), Decision::Allow { .. })) =>
            {
                let cap = cap.expect("checked above");
                Box::pin(async move { Ok(req.into_response(over_capacity_response(&cap))) })
            }
            Decision::Allow { remaining } => {
                let fut = next.call(req);
                Box::pin(async move {
                    let mut res = fut.await?;
                    let h = res.headers_mut();
                    h.insert("x-ratelimit-limit", HeaderValue::from(quota.burst));
                    h.insert("x-ratelimit-remaining", HeaderValue::from(remaining));
                    Ok(res)
                })
            }
            Decision::Deny { retry_after } => {
                let user_agent = req
                    .headers()
                    .get(header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-");
                tracing::warn!(
                    client_ip = %ip,
                    key = %key,
                    method = %req.method(),
                    host = %host.as_deref().unwrap_or("-"),
                    path = %req.path(),
                    user_agent = %user_agent,
                    cost = cost,
                    load_factor = %format!("{load_factor:.2}"),
                    retry_after_secs = retry_after.as_secs(),
                    "Rate limit exceeded (429)"
                );
                let res = too_many_requests(retry_after, quota);
                debug_assert_eq!(
                    res.status(),
                    crate::hyper_web::http::StatusCode::TOO_MANY_REQUESTS
                );
                Box::pin(async move { Ok(req.into_response(res)) })
            }
        }
    }
}
