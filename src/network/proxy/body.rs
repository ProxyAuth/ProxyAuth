use crate::hyper_web::HttpRequest;
/// Whether the browser is opening a page, rather than fetching
/// something for a page it already has. `Sec-Fetch-Mode` says so
/// outright; without it, a request that accepts HTML is one.
pub fn is_navigation(req: &HttpRequest) -> bool {
    let header_value = |name: &str| {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_ascii_lowercase())
    };
    if let Some(mode) = header_value("sec-fetch-mode") {
        return mode == "navigate";
    }
    if header_value("x-requested-with").is_some() {
        return false;
    }
    header_value("accept").is_some_and(|accept| accept.contains("text/html"))
}

