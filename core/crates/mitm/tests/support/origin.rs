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
use hyper::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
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
<style nonce="abc">.box {{ height: 20px; }} .fixed {{ position: fixed; top: -100px; }}</style>
</head>
<body>
<div id="site" class="site-ad box">hidden by a rule for this site</div>
<div id="attribute" data-ad class="box">hidden by a generic rule without a class or id</div>
<div id="generic" class="generic-ad box">hidden by a generic rule for its class</div>
<div id="ad-banner" class="box">hidden by a generic rule for its id</div>
<div id="kept" class="article box">kept</div>
<div id="excepted" class="excepted box">kept by an exception</div>
<div id="toggled" class="box">hidden once its class is set</div>
<div id="has-text" class="card box">Sponsored: hidden for its text</div>
<div id="has-text-kept" class="card box">kept, with other text</div>
<div id="upward" class="wrap box"><span class="inner">hidden for what it holds</span></div>
<div id="styled" class="lock box">given another height</div>
<div id="removed" class="pop box">Subscribe: removed</div>
<div id="unlocked" class="gate locked box" data-locked="1">without its class and attribute</div>
<div id="by-attr" data-sponsored="yes" class="box">hidden for an attribute</div>
<div id="by-css" class="fixed box">hidden for its computed style</div>
<div id="by-length" class="long box">hidden for having at least forty characters of text</div>
<div id="short" class="long box">kept: short</div>
<div id="by-xpath" class="box">hidden by an XPath expression</div>
<div id="promoted" class="card box">Promoted: kept <span id="promoted-body" class="body">in another colour</span></div>
<div id="on-path" class="on-path box">hidden on this path</div>
<div id="off-path" class="off-path box">kept: hidden on another path</div>
<script nonce="abc">
  window.fixtureRan = true;
  setTimeout(() => {{
    const late = document.createElement('div');
    late.id = 'late';
    late.className = 'late-ad box';
    late.textContent = 'hidden though added later';
    document.body.appendChild(late);
    document.getElementById('toggled').classList.add('toggled-ad');
    const text = document.createElement('div');
    text.id = 'late-text';
    text.className = 'card box';
    text.textContent = 'Sponsored: hidden for its text, though added later';
    document.body.appendChild(text);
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

/// `/scriptlets`: a page for a real browser (see `tests/browser.rs`) whose scripts do what
/// each scriptlet is there to stop or change, and record in `window.results` whether
/// the scriptlet did its work (`true` for each); `window.done` is set at the end. The
/// rules it goes with are `SCRIPTLET_RULES` there.
fn scriptlets(_: &Request<Incoming>) -> Response<OriginBody> {
    const PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Tollgate scriptlets</title>
</head>
<body>
<div id="swept" data-tg-remove="1" class="tg-remove-class keep">swept</div>
<script>window.tgRemoved = 'ran'; /* tgRemoveMe */</script>
<script>window.tgReplaced = 'tgReplaceFrom';</script>
<script>
  window.results = {};
  window.tg = { flag: false, nested: {} };
  window.tgText = 'text';
</script>
<script>window.reachedRead = 'before'; window.tgAds; window.reachedRead = 'after';</script>
<script>window.reachedWrite = 'before'; window.tgWrite = 1; window.reachedWrite = 'after';</script>
<script>/* tgNeedle */ window.reachedNeedle = 'before'; document.createElement('div'); window.reachedNeedle = 'after';</script>
<script>window.reachedOther = 'before'; document.createElement('div'); window.reachedOther = 'after';</script>
<script>
  window.reachedStack = 'before';
  function tgStackFn() { return window.tgStackProp; }
  tgStackFn();
  window.reachedStack = 'after';
</script>
<script>window.tgStackOther = (function () { window.tgStackProp; return 'fine'; })();</script>
<script>
(async () => {
  const r = window.results;
  const wait = (ms) => new Promise((done) => setTimeout(done, ms));
  try {
    r['set-constant'] = window.tg.flag === true;
    r['set-constant by its alias, a function'] = typeof window.tgNoop === 'function' && window.tgNoop() === undefined;
    r['set-constant leaves a value of another kind'] = window.tgText === 'text';
    window.tg.nested.later = { deep: 1 };
    r['set-constant on an object made later'] = window.tg.nested.later.deep === 7;
    r['trusted-set-constant'] = !!window.tgJson && window.tgJson.a === 1;
    r['abort-on-property-read'] = window.reachedRead === 'before';
    r['abort-on-property-write'] = window.reachedWrite === 'before';
    r['abort-current-script'] = window.reachedNeedle === 'before' && window.reachedOther === 'after';
    r['abort-on-stack-trace'] = window.reachedStack === 'before' && window.tgStackOther === 'fine';
    r['remove-node-text'] = window.tgRemoved === undefined;
    r['replace-node-text'] = window.tgReplaced === 'tgReplaceTo';

    setTimeout(function () { window.tgTimeoutRan = 'tgTimeoutNeedle'; }, 10);
    setTimeout(function () { window.tgOtherTimeoutRan = true; }, 10);
    const interval = setInterval(function () { window.tgIntervalRan = 'tgIntervalNeedle'; }, 10);
    setTimeout(function () { window.tgBoosted = 'tgBoostNeedle'; }, 5000);

    r['no-window-open-if'] = window.open('https://popup.example/ad') === null;

    window.addEventListener('tgevent', function () { window.tgListened = 'tgListenerNeedle'; });
    window.addEventListener('tgevent', function () { window.tgOtherListened = true; });
    window.dispatchEvent(new Event('tgevent'));
    r['addEventListener-defuser'] = window.tgListened === undefined && window.tgOtherListened === true;

    eval("window.tgEval1 = 'tgEvalNeedle'");
    eval('window.tgEval2 = 2');
    r['noeval-if'] = window.tgEval1 === undefined && window.tgEval2 === 2;

    const blocked = await fetch('/tgblocked.json').then((response) => response.json());
    const passed = await fetch('/echo', { method: 'POST', body: 'x' }).then((response) => response.text());
    r['no-fetch-if'] = JSON.stringify(blocked) === '{}' && passed.startsWith('len=1 ');

    const xhr = (url) => new Promise((done) => {
      const request = new XMLHttpRequest();
      request.open('GET', url);
      request.onload = () => done(request.status + ':' + request.responseText);
      request.onerror = () => done('error');
      request.send();
    });
    r['no-xhr-if'] = (await xhr('/tgxhr')) === '200:' && (await xhr('/anything')).startsWith('200:GET /anything');

    const parsed = JSON.parse('{"tgAds":1,"keep":2,"tgNested":{"ads":1,"x":2},"tgList":[{"ad":1,"id":1},{"id":2}]}');
    r['json-prune'] = JSON.stringify(parsed) === '{"keep":2,"tgNested":{"x":2},"tgList":[{"id":1},{"id":2}]}';

    const cookies = document.cookie;
    r['set-cookie'] = /(^|; )tgConsent=accepted(;|$)/.test(cookies) && !cookies.includes('tgRefused');
    r['trusted-set-cookie'] = cookies.includes('tgTrusted=any%20text!');
    r['remove-cookie'] = !cookies.includes('tgRemoveCookie');
    r['set-local-storage-item'] = localStorage.getItem('tgLocal') === 'true';
    r['trusted-set-local-storage-item'] = /^\d{13}$/.test(localStorage.getItem('tgLocalTime'));
    r['set-session-storage-item'] = sessionStorage.getItem('tgSession') === '{}';

    r['nowebrtc'] = typeof RTCPeerConnection === 'function' && !('iceConnectionState' in new RTCPeerConnection());

    const clicks = [];
    const button = (id) => {
      const element = document.createElement('button');
      element.id = id;
      element.onclick = () => clicks.push(id);
      document.body.appendChild(element);
    };
    // The second one is there first: the clicks still come in the order of the rule.
    setTimeout(() => button('tg-second'), 200);
    setTimeout(() => button('tg-first'), 400);
    await wait(1200);
    clearInterval(interval);
    r['trusted-click-element'] = clicks.join(',') === 'tg-first,tg-second';
    r['no-setTimeout-if'] = window.tgTimeoutRan === undefined && window.tgOtherTimeoutRan === true;
    r['no-setInterval-if'] = window.tgIntervalRan === undefined;
    r['nano-setTimeout-booster'] = window.tgBoosted === 'tgBoostNeedle';

    const swept = document.getElementById('swept');
    r['remove-attr'] = !swept.hasAttribute('data-tg-remove');
    r['remove-class'] = !swept.classList.contains('tg-remove-class') && swept.classList.contains('keep');
    r['no names left on the page'] = !Object.getOwnPropertyNames(window).some((name) => name.startsWith('tollgate'));
  } catch (error) {
    r['the checks ran to their end'] = String(error);
  }
  window.done = true;
})();
</script>
</body>
</html>
"#;
    Response::builder()
        .header("content-type", "text/html; charset=utf-8")
        .header("set-cookie", "tgRemoveCookie=1; Path=/")
        .body(full(PAGE))
        .unwrap()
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

/// Three seconds of a test card at 32 by 32 pixels, as WebM (VP8), with a tone (Opus) and
/// without a sound track: what a browser without licensed codecs plays too.
const CLIP_WITH_SOUND: &[u8] = include_bytes!("media/sound.webm");
const CLIP_WITHOUT_SOUND: &[u8] = include_bytes!("media/silent.webm");

/// `/videos`: a page for a real browser (see `tests/browser.rs`) with videos that start
/// by themselves in every way a page has, and what `browser-check.js` needs to try them:
/// `window.results` records how each `play()` ended, by the video's id. Its frames are
/// pages of another site, `frames.tollgate.test`, as a player in a frame is.
const VIDEOS_PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Tollgate videos</title>
</head>
<body>
<video id="auto" src="/videos/sound.webm" autoplay muted playsinline></video>
<video id="loop-silent" src="/videos/silent.webm" autoplay muted loop playsinline></video>
<video id="loop-sound" src="/videos/sound.webm" autoplay muted loop playsinline></video>
<video id="script" src="/videos/sound.webm" muted playsinline></video>
<video id="tapped" src="/videos/sound.webm" muted playsinline></video>
<video id="later" src="/videos/sound.webm" muted playsinline></video>
<button id="go" style="display:block;width:200px;height:60px">play</button>
<button id="frame-go" style="display:block;width:200px;height:60px">frame</button>
<div style="height:3000px"></div>
<script>
  const frames = 'https://frames.tollgate.test:' + location.port + '/videos/frame';
  const early = document.createElement('iframe');
  early.id = 'early';
  early.src = frames + '?early';
  document.body.appendChild(early);

  window.results = {};
  window.attempt = (id) => {
    window.results[id] = undefined;
    document.getElementById(id).play().then(
      () => { window.results[id] = 'played'; },
      (error) => { window.results[id] = error.name; });
  };
  window.attempt('script');
  document.getElementById('go').addEventListener('click', () => window.attempt('tapped'));
  // A player that fetches before it plays.
  window.attemptLater = (id, delay) => setTimeout(() => window.attempt(id), delay);
  document.getElementById('frame-go').addEventListener('click', () => {
    // A player in a frame that the click brings in, set to start by itself.
    const late = document.createElement('iframe');
    late.id = 'late';
    late.src = frames + '?late';
    document.body.appendChild(late);
    // And the frame that was there is asked to play, as a player's API is.
    early.contentWindow.postMessage('play', '*');
  });
  // What reaches the page's own listeners of the frames' talk.
  window.seen = [];
  window.addEventListener('message', (event) => window.seen.push(JSON.stringify(event.data)));
</script>
</body>
</html>
"#;

/// `/videos/frame`: the page in the frames of [`VIDEOS_PAGE`], a player that starts by
/// itself and that plays when the page around it says `play`.
const VIDEOS_FRAME: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Tollgate videos, a frame</title>
</head>
<body>
<video id="v" src="/videos/sound.webm" autoplay muted playsinline></video>
<script>
  const video = document.getElementById('v');
  window.seen = [];
  window.addEventListener('message', (event) => {
    window.seen.push(JSON.stringify(event.data));
    if (event.data === 'play') {
      video.play().then(() => { window.result = 'played'; }, (error) => { window.result = error.name; });
    }
  });
</script>
</body>
</html>
"#;

fn html(page: &'static str) -> Response<OriginBody> {
    Response::builder()
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .body(full(page))
        .unwrap()
}

fn clip(data: &'static [u8]) -> Response<OriginBody> {
    Response::builder()
        .header(CONTENT_TYPE, "video/webm")
        .header(CONTENT_LENGTH, data.len())
        .body(full(data))
        .unwrap()
}

/// Answers `/echo` with [`echo`], `/big` with [`big`], `/headers` with [`headers`], `/drip`
/// with [`drip`], `/html` with [`page`], `/fixture` with [`fixture`],
/// `/scriptlets` with [`scriptlets`], `/videos` and what is under it with the pages and
/// clips for videos, and every other request with a line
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
        "/scriptlets" => return Ok(scriptlets(&request)),
        "/videos" => return Ok(html(VIDEOS_PAGE)),
        "/videos/frame" => return Ok(html(VIDEOS_FRAME)),
        "/videos/sound.webm" => return Ok(clip(CLIP_WITH_SOUND)),
        "/videos/silent.webm" => return Ok(clip(CLIP_WITHOUT_SOUND)),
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
