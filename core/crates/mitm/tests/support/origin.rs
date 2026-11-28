//! Local origin servers. Nothing here touches the network beyond 127.0.0.1.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::HOST;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;

/// What an origin has seen so far.
#[derive(Default)]
pub struct Counters {
    pub connections: AtomicUsize,
    pub live: AtomicUsize,
    pub max_live: AtomicUsize,
    pub requests: AtomicUsize,
    /// Bytes of `/big` bodies handed to the server so far.
    pub produced: AtomicUsize,
}

pub struct Origin {
    pub addr: SocketAddr,
    pub counters: Arc<Counters>,
}

impl Origin {
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn connections(&self) -> usize {
        self.counters.connections.load(Ordering::SeqCst)
    }

    pub fn live(&self) -> usize {
        self.counters.live.load(Ordering::SeqCst)
    }

    pub fn max_live(&self) -> usize {
        self.counters.max_live.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> usize {
        self.counters.requests.load(Ordering::SeqCst)
    }

    pub fn produced(&self) -> usize {
        self.counters.produced.load(Ordering::SeqCst)
    }
}

/// Chunk size of `/big` bodies.
pub const CHUNK: usize = 16 * 1024;

/// The bytes of `/big` bodies: byte `i` is `i % 251`.
pub fn pattern_byte(i: usize) -> u8 {
    (i % 251) as u8
}

/// `len=<n> sha256=<hex>` for `data`, as `/echo` answers.
pub fn digest_line(data: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut hex = String::new();
    for byte in digest.as_ref() {
        write!(hex, "{byte:02x}").unwrap();
    }
    format!("len={} sha256={hex}", data.len())
}

/// `/big` bodies: [`CHUNK`]-byte data frames made only when the server asks for the next
/// one, each counted in `produced` as it is handed over.
struct Chunks {
    sent: usize,
    total: usize,
    counters: Arc<Counters>,
}

impl Stream for Chunks {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.sent >= self.total {
            return Poll::Ready(None);
        }
        let len = CHUNK.min(self.total - self.sent);
        let chunk: Vec<u8> = (self.sent..self.sent + len).map(pattern_byte).collect();
        self.sent += len;
        self.counters.produced.fetch_add(len, Ordering::SeqCst);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(chunk)))))
    }
}

/// `/drip` bodies: a line right away, then another every `every`, never ending.
struct Drip {
    sent: usize,
    every: tokio::time::Interval,
}

impl Stream for Drip {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.every.poll_tick(cx).is_pending() {
            return Poll::Pending;
        }
        self.sent += 1;
        let line = format!("data: {}\n\n", self.sent);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(line)))))
    }
}

type OriginBody = BoxBody<Bytes, Infallible>;

fn full(text: impl Into<Bytes>) -> OriginBody {
    Full::new(text.into()).boxed()
}

/// `/echo`: reads the whole request body and answers with its [`digest_line`].
async fn echo(request: Request<Incoming>) -> Response<OriginBody> {
    match request.into_body().collect().await {
        Ok(body) => Response::new(full(digest_line(&body.to_bytes()))),
        Err(e) => {
            let mut response = Response::new(full(e.to_string()));
            *response.status_mut() = StatusCode::BAD_REQUEST;
            response
        }
    }
}

/// `/big?bytes=N`: `N` bytes of [`pattern_byte`] in [`CHUNK`]-byte frames.
fn big(request: &Request<Incoming>, counters: Arc<Counters>) -> Response<OriginBody> {
    let total = request
        .uri()
        .query()
        .and_then(|q| q.strip_prefix("bytes="))
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let chunks = Chunks {
        sent: 0,
        total,
        counters,
    };
    Response::new(StreamBody::new(chunks).boxed())
}

/// `/drip?every=<ms>`: a server-sent events stream that never ends, one event right away
/// and another every `ms` milliseconds (default one hour, so it holds after the first).
fn drip(request: &Request<Incoming>) -> Response<OriginBody> {
    let ms = request
        .uri()
        .query()
        .and_then(|q| q.strip_prefix("every="))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(3_600_000);
    let drip = Drip {
        sent: 0,
        every: tokio::time::interval(Duration::from_millis(ms)),
    };
    let mut response = Response::new(StreamBody::new(drip).boxed());
    response
        .headers_mut()
        .insert("content-type", "text/event-stream".parse().unwrap());
    response
}

/// `/headers?count=N&size=S`: `N` `set-cookie` headers, each with an `S`-byte value.
fn headers(request: &Request<Incoming>) -> Response<OriginBody> {
    let query = request.uri().query().unwrap_or("");
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
    };
    let mut response = Response::new(full("headers"));
    for i in 0..param("count") {
        let value = format!("c{i}={}", "x".repeat(param("size")));
        response
            .headers_mut()
            .append("set-cookie", value.parse().unwrap());
    }
    response
}

/// What `/html` serves.
pub const PAGE: &str = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\
<title>A page</title></head>\n<body><p class=\"generic-ad\">An ad</p></body>\n</html>\n";

/// A gzip member holding `data` (with zeros for the checksum and the length).
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(data, 6));
    out.extend_from_slice(&[0; 8]);
    out
}

/// `/html?<flags>`: [`PAGE`] as `text/html`, with the request's `Accept-Encoding` in
/// `x-accept-encoding`. Flags, joined by `&`:
///
/// - `gzip`: gzip, when the request accepts it.
/// - `br`: labelled `br` whatever the request accepts (the bytes are not brotli).
/// - `json`: labelled `application/json`.
/// - `csp`: with a Content-Security-Policy that admits scripts by nonce only.
/// - `unmodified`: `304` without a body (with the policy, if `csp` is given too).
/// - `long`: with 6,000 paragraphs in the body, over 200 KiB.
fn page(request: &Request<Incoming>) -> Response<OriginBody> {
    let query = request.uri().query().unwrap_or("");
    let flag = |name: &str| query.split('&').any(|flag| flag == name);
    let accept = request
        .headers()
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut text = PAGE.to_string();
    if flag("long") {
        let filler: String = (0..6000)
            .map(|i| format!("<p class=\"p{}\">paragraph {i:06}</p>\n", i % 7))
            .collect();
        text = text.replace("</body>", &format!("{filler}</body>"));
    }
    let mut body = text.into_bytes();
    let mut response = Response::builder()
        .header("x-accept-encoding", &accept)
        .header("etag", "\"v1\"")
        .header("accept-ranges", "bytes");
    response = if flag("json") {
        response.header("content-type", "application/json")
    } else {
        response.header("content-type", "text/html; charset=utf-8")
    };
    if flag("csp") {
        response = response.header(
            "content-security-policy",
            "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; style-src 'self'",
        );
    }
    if flag("br") {
        response = response.header("content-encoding", "br");
    } else if flag("gzip") && accept.split(',').any(|coding| coding.trim() == "gzip") {
        body = gzip(&body);
        response = response.header("content-encoding", "gzip");
    }
    if flag("unmodified") {
        return response.status(304).body(full("")).unwrap();
    }
    response
        .header("content-length", body.len())
        .body(full(body))
        .unwrap()
}

/// The Content-Security-Policies `/fixture` can come with, by name. The page's own inline
/// style and script carry the nonce `abc`.
pub const FIXTURE_POLICIES: [(&str, &str); 5] = [
    // Nonces and 'strict-dynamic', as sites that follow the current advice have it.
    (
        "strict",
        "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; style-src 'nonce-abc'",
    ),
    // Inline code allowed, which a nonce would switch off; nothing from the origin.
    (
        "inline",
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
    ),
    // Other hosts only, and requests to another host only.
    (
        "hosts",
        "default-src 'none'; script-src 'nonce-abc' https://cdn.example; \
         style-src 'nonce-abc' https://cdn.example; connect-src https://api.example",
    ),
    // Nothing at all but the page's own inline code, by hash-less nonce.
    (
        "none",
        "default-src 'none'; script-src-elem 'nonce-abc'; style-src-elem 'nonce-abc'",
    ),
    // Everything from the origin: nothing to widen.
    ("self", "default-src 'self' 'unsafe-inline'"),
];

/// `/fixture`: a page for a real browser (see `tests/browser.rs`), with one element for
/// each way a cosmetic rule can apply, each in a `div` whose id says which. `?csp=<name>`
/// adds one of [`FIXTURE_POLICIES`] as a header, `?meta=<name>` as a `<meta>` element.
fn fixture(request: &Request<Incoming>) -> Response<OriginBody> {
    let query = request.uri().query().unwrap_or("");
    let policy = |key: &str| {
        let name = query
            .split('&')
            .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('='))?;
        let (_, policy) = FIXTURE_POLICIES.iter().find(|(known, _)| *known == name)?;
        Some(*policy)
    };
    let meta = policy("meta")
        .map(|policy| format!("<meta http-equiv=\"Content-Security-Policy\" content=\"{policy}\">"))
        .unwrap_or_default();
    let page = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
{meta}
<title>Tollgate fixture</title>
<style nonce="abc">.box {{ height: 20px; }}</style>
</head>
<body>
<div id="site" class="site-ad box">hidden by a rule for this site</div>
<div id="attribute" data-ad class="box">hidden by a generic rule without a class or id</div>
<div id="generic" class="generic-ad box">hidden by a generic rule for its class</div>
<div id="ad-banner" class="box">hidden by a generic rule for its id</div>
<div id="kept" class="article box">kept</div>
<div id="excepted" class="excepted box">kept by an exception</div>
<div id="toggled" class="box">hidden once its class is set</div>
<script nonce="abc">
  window.fixtureRan = true;
  setTimeout(() => {{
    const late = document.createElement('div');
    late.id = 'late';
    late.className = 'late-ad box';
    late.textContent = 'hidden though added later';
    document.body.appendChild(late);
    document.getElementById('toggled').classList.add('toggled-ad');
  }}, 200);
</script>
</body>
</html>
"#
    );
    let mut response = Response::builder().header("content-type", "text/html; charset=utf-8");
    if let Some(policy) = policy("csp") {
        response = response.header("content-security-policy", policy);
    }
    response.body(full(page)).unwrap()
}

/// Decrements `live` when a connection ends.
pub struct Live(Arc<Counters>);

impl Live {
    pub fn new(counters: &Arc<Counters>) -> Live {
        counters.connections.fetch_add(1, Ordering::SeqCst);
        let live = counters.live.fetch_add(1, Ordering::SeqCst) + 1;
        counters.max_live.fetch_max(live, Ordering::SeqCst);
        Live(counters.clone())
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Answers `/echo` with [`echo`], `/big` with [`big`], `/headers` with [`headers`], `/drip`
/// with [`drip`], `/html` with [`page`], `/fixture` with [`fixture`], and
/// every other request with a line
/// describing it: `GET /path?q authority=host:port version=HTTP/1.1 conn=1 cookie=a=1|b=2`.
/// `?delay=<ms>` waits before answering.
async fn handle(
    conn: usize,
    counters: Arc<Counters>,
    request: Request<Incoming>,
) -> Result<Response<OriginBody>, Infallible> {
    counters.requests.fetch_add(1, Ordering::SeqCst);
    match request.uri().path() {
        "/echo" => return Ok(echo(request).await),
        "/big" => return Ok(big(&request, counters)),
        "/headers" => return Ok(headers(&request)),
        "/drip" => return Ok(drip(&request)),
        "/html" => return Ok(page(&request)),
        "/fixture" => return Ok(fixture(&request)),
        _ => {}
    }
    if let Some(ms) = request
        .uri()
        .query()
        .and_then(|q| q.strip_prefix("delay="))
        .and_then(|v| v.parse::<u64>().ok())
    {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    let authority = request
        .uri()
        .authority()
        .map(|a| a.to_string())
        .or_else(|| {
            request
                .headers()
                .get(HOST)
                .and_then(|h| h.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_default();
    let cookie = request
        .headers()
        .get_all("cookie")
        .iter()
        .map(|v| v.to_str().unwrap_or("?"))
        .collect::<Vec<_>>()
        .join("|");
    let line = format!(
        "{} {} authority={authority} version={:?} conn={conn} cookie={cookie}",
        request.method(),
        request.uri().path_and_query().map_or("/", |pq| pq.as_str()),
        request.version(),
    );
    Ok(Response::new(full(line)))
}

/// Serves HTTP/1.1 or HTTP/2 on `io` with [`handle`]. Like real servers, it accepts far
/// larger request headers than hyper's defaults.
pub async fn serve_http<T>(io: T, conn: usize, counters: Arc<Counters>)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |request| handle(conn, counters.clone(), request));
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder.http1().max_headers(1000);
    builder.http2().max_header_list_size(1024 * 1024);
    let _ = builder
        .serve_connection_with_upgrades(TokioIo::new(io), service)
        .await;
}

/// A plain HTTP origin on 127.0.0.1.
pub async fn http() -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counters = Arc::new(Counters::default());
    let shared = counters.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let live = Live::new(&shared);
            let conn = shared.connections.load(Ordering::SeqCst);
            let counters = shared.clone();
            tokio::spawn(async move {
                let _live = live;
                serve_http(tcp, conn, counters).await;
            });
        }
    });
    Origin { addr, counters }
}

/// A port with nothing listening on it.
pub async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}
