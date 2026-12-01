//! Middleware hyper de limitation de débit (`VhostRateLimit`) et réponse
//! 503 de plafond global (`bandwidth_max`).

use std::sync::Arc;

use crate::AppState;
use crate::hyper_web::HttpResponse;
use crate::hyper_web::dev::{Middleware, Next, ServiceFuture, ServiceRequest};
use crate::hyper_web::http::header::{self, HeaderValue};
use crate::hyper_web::web::Data;
use crate::network::proxy::{client_ip, request_host};

use super::gcra::Decision;
use super::keys::{RateLimiters, too_many_requests};

/// La page de surplus de `bandwidth_max`.
fn over_capacity_response(cap: &super::cap::Cap) -> HttpResponse {
    HttpResponse::ServiceUnavailable()
        .insert_header((header::CONTENT_TYPE, cap.page.content_type.as_str()))
        .insert_header((header::RETRY_AFTER, "1"))
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header(("x-bandwidth-max", cap.rps.to_string()))
        .body(cap.page.body())
}

/// Route sans `ratelimit` mais avec `bandwidth_max` : seul le plafond.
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

/// Middleware de limitation de débit, à enregistrer avec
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
            // Sans IP on ne peut pas compter : on refuse plutôt que de
            // laisser passer sans limite.
            let res = HttpResponse::InternalServerError().body("Unable to determine client IP");
            return Box::pin(async move { Ok(req.into_response(res)) });
        };
        let ip_addr = ip;
        let ip = ip.to_string();
        // Le plafond global ne concerne pas les adresses exemptées.
        let cap = cap.filter(|c| c.applies_to(Some(ip_addr)));
        // Poids de la requête : son coût (`costs`), divisé par le facteur
        // de charge (`adaptive`). 1.0 pour une requête ordinaire au calme.
        let (weight, cost, load_factor) = entry.weight(req.method().as_str(), req.path());
        // Plafond par IP d'abord : quelles que soient les clés présentées,
        // une adresse ne dépasse jamais ce débit.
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
            // Le plafond global ne compte que les requêtes que la limite
            // par client aurait laissées passer : un client déjà refusé ne
            // consomme pas la capacité des autres.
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
