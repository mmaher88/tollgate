//! Response bodies and the small responses the proxy makes itself.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::header::{ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use hyper::{Response, StatusCode};

/// Why a body ended early: hyper's error for a body that is forwarded, or the proxy's own
/// for one it changes on the way (see `crate::inject`).
pub(crate) type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// Every body the proxy sends or forwards.
pub(crate) type Body = UnsyncBoxBody<Bytes, BodyError>;

/// A body as hyper received it, to forward.
pub(crate) fn incoming(body: Incoming) -> Body {
    body.map_err(BodyError::from).boxed_unsync()
}

pub(crate) fn empty() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// An empty response with this status.
pub(crate) fn status(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(empty());
    *response.status_mut() = code;
    response
}

/// A short plain-text response with this status, which the client must not cache.
pub(crate) fn text(code: StatusCode, message: String) -> Response<Body> {
    let body = Full::new(Bytes::from(message))
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = code;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// An empty `403` that any origin may read, so a page that gets it does not stall on a CORS
/// error: the answer to a blocked request from an app, which sends no `Sec-Fetch-Dest` (see
/// `crate::request::answer_blocked`), to an app's request on a blocked host's connection
/// (see `crate::sink`), and to a `CONNECT` for a blocked host that gets no blocked
/// connection (see `crate::connect`).
pub(crate) fn blocked() -> Response<Body> {
    let mut response = status(StatusCode::FORBIDDEN);
    response
        .headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    response
}

/// What [`blocked_page`] says. It names no rule: the Activity log records the block with its
/// URL, and allowing the site is done there.
const BLOCKED_PAGE: &str = "Tollgate blocked this page.\n\n\
                            One of your filter lists blocks it. To allow it, open Tollgate, \
                            go to Activity and tap the block.\n";

/// The answer to a blocked top-level navigation (`Sec-Fetch-Dest: document`, see
/// `crate::request::answer_blocked`): a short plain-text `403` saying that Tollgate blocked
/// the page, so the browser shows why it has nothing instead of an empty page. Not cached,
/// so the page loads once the site is allowed.
pub(crate) fn blocked_page() -> Response<Body> {
    text(StatusCode::FORBIDDEN, BLOCKED_PAGE.to_string())
}

/// Wraps a body and runs `on_done` once, when the body ends, fails or is dropped.
pub(crate) struct DoneBody<B> {
    inner: B,
    on_done: Option<Box<dyn FnOnce() + Send>>,
}

impl<B> DoneBody<B> {
    pub(crate) fn new(inner: B, on_done: impl FnOnce() + Send + 'static) -> DoneBody<B> {
        DoneBody {
            inner,
            on_done: Some(Box::new(on_done)),
        }
    }

    fn done(&mut self) {
        if let Some(on_done) = self.on_done.take() {
            on_done();
        }
    }
}

impl<B> Drop for DoneBody<B> {
    fn drop(&mut self) {
        self.done();
    }
}

impl<B> hyper::body::Body for DoneBody<B>
where
    B: hyper::body::Body + Unpin,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(polled, Poll::Ready(None | Some(Err(_)))) {
            self.done();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
