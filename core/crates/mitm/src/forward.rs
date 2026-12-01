//! Requests sent to the proxy in absolute form (`GET http://host/path`), not tunneled.

use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};

use crate::body::{Body, incoming, status};
use crate::filtering::{count_saved, is_blocked, is_domain_blocked};
use crate::http::bare_host;
use crate::proxy::State;
use crate::request::{NoResponse, answer_blocked, bad_gateway, gets_no_response};
use crate::upstream::{Target, UpstreamError, learn_from_failure};

/// Filters and forwards one request. `https://` URLs are forwarded over TLS; anything
/// that is not an absolute `http://` or `https://` URL gets `400`. A request whose host
/// the DNS blocklist blocks, or that the filter engine blocks, is answered by
/// [`answer_blocked`], as on an intercepted connection. The Fetch Metadata standard has
/// browsers send `Sec-Fetch-Dest` only to `https://` URLs, which they send through
/// `CONNECT` rather than here, so a blocked `http://` request from a browser gets the
/// empty `403` an app gets. An upstream that cannot be reached, or closes or resets the
/// connection before any response, gets [`NoResponse`]: the client connection closes, so
/// the browser shows its own error page, as without the proxy, instead of an empty `502`.
pub(crate) async fn forward(
    state: &State,
    request: Request<Incoming>,
) -> Result<Response<Body>, NoResponse> {
    let uri = request.uri();
    let tls = match uri.scheme_str() {
        Some("http") => false,
        Some("https") => true,
        _ => return Ok(status(StatusCode::BAD_REQUEST)),
    };
    let Some(host) = uri.host().map(bare_host) else {
        return Ok(status(StatusCode::BAD_REQUEST));
    };
    if is_domain_blocked(&state.ctx, host) {
        count_saved(&state.ctx, request.headers(), uri.path());
        return answer_blocked(request.headers());
    }
    let target = Target {
        tls,
        host: host.to_string(),
        port: uri.port_u16().unwrap_or(if tls { 443 } else { 80 }),
        server_name: host.to_string(),
    };
    let url = uri.to_string();
    if is_blocked(&state.ctx, &url, uri.path(), request.headers(), None) {
        return answer_blocked(request.headers());
    }
    match state.pool.send(&target, request.map(incoming)).await {
        Ok(response) => Ok(response),
        Err(e) => {
            state.log_upstream_failure(&target.authority(), &e);
            if gets_no_response(&e) {
                return Err(NoResponse::Closed);
            }
            if let UpstreamError::Exhausted = e {
                return Ok(status(StatusCode::SERVICE_UNAVAILABLE));
            }
            // No connection to close: requests here are not tunneled.
            let _ = learn_from_failure(&state.ctx, &target.server_name, &e);
            Ok(bad_gateway(&e))
        }
    }
}
