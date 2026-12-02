//! Cosmetic filtering through intercepted connections: pages a browser navigates to get a
//! stylesheet and a script, which the proxy serves itself on the page's origin, and
//! everything else passes as it came.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::{http1, http2};
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tollgate_mitm::{CertAuthority, ProxyContext};
use tollgate_policy::Config;

use support::client::{Reply, read_reply};
use support::origin::{PAGE, gzip};
use support::tunnel::{connect, tls, tls_config};
use support::{proxy, tls_origin};

const NAME: &str = "www.tollgate.test";

const RULES: &str = "\
||ads.tollgate.test^
www.tollgate.test##.site-ad
other.tollgate.test##.other-site-ad
##div[data-ad]
##.generic-ad
##.excepted
www.tollgate.test#@#.excepted
###ad-banner
@@||www.tollgate.test^*/plain$generichide
scripts.tollgate.test##.card:has-text(Sponsored)
scripts.tollgate.test##.popup:remove()
scripts.tollgate.test##body:style(overflow: auto !important)
scripts.tollgate.test##+js(set-constant, ads.enabled, false)
scripts.tollgate.test##+js(trusted-click-element, #accept)
";

/// A site with scriptlet rules.
const SCRIPTS: &str = "scripts.tollgate.test";

/// What a browser's navigation and its other requests say they are for.
const NAVIGATION: (&str, &str) = ("sec-fetch-dest", "document");
const FRAME: (&str, &str) = ("sec-fetch-dest", "iframe");
const FETCH: (&str, &str) = ("sec-fetch-dest", "empty");
const BROWSER_ENCODINGS: (&str, &str) = ("accept-encoding", "gzip, deflate, br");

struct Setup {
    ca: Arc<CertAuthority>,
    origin: support::origin::Origin,
    proxy: proxy::TestProxy,
}

/// A request with a body, on HTTP/2 or HTTP/1.1.
enum Client {
    Http2(http2::SendRequest<Full<Bytes>>),
    Http1(http1::SendRequest<Full<Bytes>>),
}

impl Client {
    async fn send(&mut self, request: Request<Full<Bytes>>) -> Reply {
        let response = match self {
            Client::Http2(sender) => sender.send_request(request).await,
            Client::Http1(sender) => sender.send_request(request).await,
        };
        read_reply(response.unwrap()).await
    }

    async fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> Reply {
        self.send(request("GET", url, headers, "")).await
    }
}

fn request(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Request<Full<Bytes>> {
    let mut builder = Request::builder().method(method).uri(url);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .unwrap()
}

impl Setup {
    fn url(&self, path: &str) -> String {
        format!("https://{NAME}:{}{path}", self.origin.port())
    }

    async fn tls(
        &self,
        name: &str,
        protocol: &[u8],
    ) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let target = format!("127.0.0.1:{}", self.origin.port());
        let tcp = connect(self.proxy.addr, &target).await;
        tls(tcp, tls_config(&[&self.ca], &[protocol]), name)
            .await
            .unwrap()
    }

    /// An intercepted HTTP/2 connection to the origin.
    async fn client(&self) -> Client {
        self.client_for(NAME).await
    }

    /// An intercepted HTTP/2 connection to the origin as the site `name`.
    async fn client_for(&self, name: &str) -> Client {
        let (sender, conn) = http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(self.tls(name, b"h2").await))
            .await
            .unwrap();
        tokio::spawn(conn);
        Client::Http2(sender)
    }

    /// An intercepted HTTP/1.1 connection to the origin, whose requests need a path and a
    /// `Host` header instead of a URL.
    async fn http1(&self) -> Client {
        let (sender, conn) = http1::handshake(TokioIo::new(self.tls(NAME, b"http/1.1").await))
            .await
            .unwrap();
        tokio::spawn(conn);
        Client::Http1(sender)
    }

    fn pages(&self) -> u64 {
        self.proxy.stats().cosmetic_pages
    }
}

async fn setup() -> Setup {
    setup_with(Config::default(), |_| {}).await
}

/// An origin for [`NAME`] behind a proxy that intercepts it, with [`RULES`].
async fn setup_with(config: Config, edit: impl FnOnce(&mut ProxyContext)) -> Setup {
    let ca = Arc::new(CertAuthority::generate("Tollgate Test CA").unwrap());
    let origin_ca = Arc::new(CertAuthority::generate("Origin CA").unwrap());
    let origin = tls_origin::https(origin_ca.clone(), &[b"h2", b"http/1.1"]).await;
    let mut ctx = proxy::context(ca.clone(), &config, Some(RULES));
    edit(&mut ctx);
    let proxy = proxy::start(ctx, tls_origin::trusting(&origin_ca)).await;
    Setup { ca, origin, proxy }
}

/// The nonce of the addition in `page`, after checking that the addition is right after
/// the `<head>` tag and that the rest of the page is [`PAGE`].
fn nonce_of_addition(page: &str) -> String {
    let (before, rest) = page.split_once("<head>").expect("a head tag");
    let (addition, after) = rest.split_once("</script>").expect("the script");
    assert_eq!(format!("{before}<head>{after}"), PAGE);
    let nonce = addition
        .split_once("nonce=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .expect("a nonce")
        .0;
    assert_eq!(nonce.len(), 32, "{nonce}");
    assert_eq!(
        addition,
        format!(
            "<link rel=\"stylesheet\" href=\"/.tollgate/1/hide.css\" \
             referrerpolicy=\"unsafe-url\" nonce=\"{nonce}\">\
             <script src=\"/.tollgate/1/page.js\" referrerpolicy=\"unsafe-url\" \
             nonce=\"{nonce}\" async>"
        )
    );
    nonce.to_string()
}

#[tokio::test]
async fn a_navigation_gets_the_page_with_the_addition() {
    let s = setup().await;
    let mut client = s.client().await;
    let reply = client
        .get(&s.url("/html?gzip"), &[NAVIGATION, BROWSER_ENCODINGS])
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    nonce_of_addition(&reply.body);
    // The server was asked for gzip alone, and the client gets the page decoded, without
    // the headers that described the bytes the server sent.
    assert_eq!(reply.headers["x-accept-encoding"], "gzip");
    for gone in ["content-encoding", "content-length", "accept-ranges"] {
        assert!(!reply.headers.contains_key(gone), "{gone}");
    }
    assert_eq!(reply.headers["content-type"], "text/html; charset=utf-8");
    assert_eq!(reply.headers["etag"], "\"v1\"");
    assert_eq!(s.pages(), 1);

    // A frame's page too, and a page the server does not compress.
    let reply = client
        .get(&s.url("/html"), &[FRAME, BROWSER_ENCODINGS])
        .await;
    nonce_of_addition(&reply.body);
    assert_eq!(s.pages(), 2);
    // A client that takes no gzip is not sent any.
    let reply = client
        .get(
            &s.url("/html?gzip"),
            &[NAVIGATION, ("accept-encoding", "br")],
        )
        .await;
    assert_eq!(reply.headers["x-accept-encoding"], "identity");
    nonce_of_addition(&reply.body);
    s.proxy.stop().await;
}

#[tokio::test]
async fn every_page_gets_its_own_nonce_and_a_long_page_streams_through() {
    let s = setup().await;
    let mut client = s.client().await;
    let url = s.url("/html?gzip&long");
    let first = client.get(&url, &[NAVIGATION, BROWSER_ENCODINGS]).await;
    let second = client.get(&url, &[NAVIGATION, BROWSER_ENCODINGS]).await;
    assert!(first.body.len() > 200 * 1024);
    assert!(
        first
            .body
            .ends_with("paragraph 005999</p>\n</body>\n</html>\n")
    );
    let nonce = |page: &str| {
        let (_, rest) = page.split_once("nonce=\"").unwrap();
        rest.split_once('"').unwrap().0.to_string()
    };
    assert_ne!(nonce(&first.body), nonce(&second.body));
    assert_eq!(
        first.body.replace(&nonce(&first.body), "N"),
        second.body.replace(&nonce(&second.body), "N")
    );
    s.proxy.stop().await;
}

#[tokio::test]
async fn an_http1_client_gets_the_addition_too() {
    let s = setup().await;
    let mut client = s.http1().await;
    let host = ("host", &*format!("{NAME}:{}", s.origin.port()));
    let reply = client
        .get("/html?gzip", &[host, NAVIGATION, BROWSER_ENCODINGS])
        .await;
    nonce_of_addition(&reply.body);
    assert_eq!(reply.headers["transfer-encoding"], "chunked");
    assert!(!reply.headers.contains_key("content-length"));
    // And the connection serves the next request.
    let reply = client.get("/.tollgate/1/page.js", &[host]).await;
    assert_eq!(reply.status, StatusCode::OK);
    s.proxy.stop().await;
}

#[tokio::test]
async fn what_is_not_a_navigation_or_not_a_page_passes_as_it_came() {
    let s = setup().await;
    let mut client = s.client().await;
    let compressed = String::from_utf8_lossy(&gzip(PAGE.as_bytes())).into_owned();

    // A script's request and an app's: the server sees what the client accepts.
    for headers in [&[FETCH, BROWSER_ENCODINGS][..], &[BROWSER_ENCODINGS][..]] {
        let reply = client.get(&s.url("/html?gzip"), headers).await;
        assert_eq!(reply.headers["x-accept-encoding"], "gzip, deflate, br");
        assert_eq!(reply.headers["content-encoding"], "gzip");
        assert_eq!(reply.headers["accept-ranges"], "bytes");
        assert_eq!(reply.body, compressed);
    }
    // A navigation to what is not HTML, to an encoding the proxy did not ask for, for a
    // part of the page, and with a method that gets no page.
    let reply = client
        .get(&s.url("/html?gzip&json"), &[NAVIGATION, BROWSER_ENCODINGS])
        .await;
    assert_eq!(reply.headers["content-encoding"], "gzip");
    assert_eq!(reply.body, compressed);
    let reply = client
        .get(&s.url("/html?br"), &[NAVIGATION, BROWSER_ENCODINGS])
        .await;
    assert_eq!(reply.headers["content-encoding"], "br");
    assert_eq!(reply.body, PAGE);
    let reply = client
        .get(
            &s.url("/html"),
            &[NAVIGATION, BROWSER_ENCODINGS, ("range", "bytes=0-")],
        )
        .await;
    assert_eq!(reply.headers["x-accept-encoding"], "gzip, deflate, br");
    assert_eq!(reply.body, PAGE);
    let put = request("PUT", &s.url("/html"), &[NAVIGATION], "");
    assert_eq!(client.send(put).await.body, PAGE);
    assert_eq!(s.pages(), 0);
    s.proxy.stop().await;
}

#[tokio::test]
async fn a_content_security_policy_admits_the_addition_by_its_nonce() {
    let s = setup().await;
    let mut client = s.client().await;
    let reply = client
        .get(&s.url("/html?csp&gzip"), &[NAVIGATION, BROWSER_ENCODINGS])
        .await;
    let nonce = nonce_of_addition(&reply.body);
    assert_eq!(
        reply.headers["content-security-policy"],
        format!(
            "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; style-src 'self'; \
             script-src-elem 'nonce-abc' 'strict-dynamic' 'nonce-{nonce}'"
        )
        .as_str()
    );

    // A 304 is for the page in the browser's cache, which has the addition: its policy is
    // widened too, and nothing else about it changes.
    let reply = client
        .get(
            &s.url("/html?csp&unmodified"),
            &[NAVIGATION, BROWSER_ENCODINGS, ("if-none-match", "\"v1\"")],
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_MODIFIED);
    let policy = reply.headers["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("; script-src-elem 'nonce-abc' 'strict-dynamic' 'nonce-"));
    assert_eq!(reply.headers["accept-ranges"], "bytes");
    assert_eq!(reply.body, "");

    // Another request's policy is left alone.
    let reply = client.get(&s.url("/html?csp"), &[FETCH]).await;
    assert_eq!(
        reply.headers["content-security-policy"],
        "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; style-src 'self'"
    );
    s.proxy.stop().await;
}

#[tokio::test]
async fn the_proxy_serves_the_stylesheet_and_the_script_itself() {
    let s = setup().await;
    let mut client = s.client().await;

    // The rules for the page's site and the generic ones without a class or id, by the
    // page named in the referrer.
    let page = s.url("/html?a=1");
    let reply = client
        .get(&s.url("/.tollgate/1/hide.css"), &[("referer", &page)])
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["content-type"], "text/css; charset=utf-8");
    assert_eq!(reply.headers["cache-control"], "no-store");
    assert_eq!(reply.headers["x-content-type-options"], "nosniff");
    assert_eq!(
        reply.body,
        ".site-ad{display:none!important}\ndiv[data-ad]{display:none!important}\n"
    );
    // Without a referrer, or with another site's, the page is the origin's front page.
    for headers in [
        &[][..],
        &[("referer", "https://elsewhere.example/plain")][..],
    ] {
        let reply = client.get(&s.url("/.tollgate/1/hide.css"), headers).await;
        assert!(reply.body.starts_with(".site-ad{"), "{}", reply.body);
    }
    // A page exempt from generic rules keeps the ones for its site.
    let plain = s.url("/plain");
    let reply = client
        .get(&s.url("/.tollgate/1/hide.css"), &[("referer", &plain)])
        .await;
    assert_eq!(reply.body, ".site-ad{display:none!important}\n");

    let reply = client.get(&s.url("/.tollgate/1/page.js"), &[]).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.headers["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(reply.headers["cache-control"], "no-store");
    assert!(reply.body.contains("/.tollgate/1/selectors"));

    // None of it reached the server, and none of it counts as the page's traffic.
    assert_eq!(s.origin.requests(), 0);
    assert_eq!(s.proxy.stats().http_requests, 0);
    s.proxy.stop().await;
}

#[tokio::test]
async fn a_page_with_scriptlet_rules_gets_them_before_everything_else() {
    let s = setup().await;
    let mut client = s.client_for(SCRIPTS).await;
    let url = |path: &str| format!("https://{SCRIPTS}:{}{path}", s.origin.port());
    let reply = client
        .get(&url("/html?gzip"), &[NAVIGATION, BROWSER_ENCODINGS])
        .await;
    // Their element is the first thing in the head, and not async.
    let (_, rest) = reply.body.split_once("<head>").unwrap();
    let first = "<script src=\"/.tollgate/1/scriptlets.js\" referrerpolicy=\"unsafe-url\" nonce=\"";
    assert!(rest.starts_with(first), "{rest}");
    let (element, rest) = rest.split_once("</script>").unwrap();
    assert!(!element.contains("async"), "{element}");
    assert!(rest.starts_with("<link rel=\"stylesheet\" href=\"/.tollgate/1/hide.css\""));

    // The script is the page's, by the referrer: the functions and one call for each rule,
    // without the rule only a trusted list may have.
    let page = url("/html?gzip");
    let reply = client
        .get(&url("/.tollgate/1/scriptlets.js"), &[("referer", &page)])
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.headers["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(reply.headers["cache-control"], "no-store");
    assert!(reply.body.starts_with("(function () {\n'use strict';\n"));
    assert!(reply.body.contains("function tollgateSetConstant("));
    assert!(
        reply
            .body
            .contains("tollgateSetConstant(\"ads.enabled\", \"false\")")
    );
    assert!(!reply.body.contains("tollgateTrustedClickElement"));
    assert_eq!(s.origin.requests(), 1);

    // The site's procedural rules come inside the page's script, and the style for what
    // a plain selector picks in its stylesheet.
    let reply = client
        .get(&url("/.tollgate/1/page.js"), &[("referer", &page)])
        .await;
    let rules = concat!(
        r#"})([{"selector":[{"type":"css-selector","arg":".card"},"#,
        r#"{"type":"has-text","arg":"Sponsored"}]},"#,
        r#"{"selector":[{"type":"css-selector","arg":".popup"}],"action":{"type":"remove"}}]);"#
    );
    assert!(reply.body.trim_end().ends_with(rules), "{}", reply.body);
    let reply = client
        .get(&url("/.tollgate/1/hide.css"), &[("referer", &page)])
        .await;
    assert!(reply.body.ends_with("body{overflow: auto !important}\n"));

    // A site without such rules gets no element for them, and an empty script if a page
    // from the browser's cache asks.
    let mut client = s.client().await;
    let reply = client.get(&s.url("/html"), &[NAVIGATION]).await;
    assert!(!reply.body.contains("scriptlets.js"));
    let reply = client.get(&s.url("/.tollgate/1/scriptlets.js"), &[]).await;
    assert_eq!((reply.status, reply.body.as_str()), (StatusCode::OK, ""));
    let reply = client.get(&s.url("/.tollgate/1/page.js"), &[]).await;
    assert!(reply.body.trim_end().ends_with("})(/*PROCEDURAL*/ []);"));
    s.proxy.stop().await;
}

#[tokio::test]
async fn the_proxy_answers_which_generic_rules_a_pages_classes_and_ids_bring() {
    let s = setup().await;
    let mut client = s.client().await;
    let ask = |page: &str, body: &str| {
        let body = body.replace("PAGE", page);
        request("POST", &s.url("/.tollgate/1/selectors"), &[], &body)
    };

    let survey = r#"{"u":"PAGE","c":["generic-ad","article","excepted"],"i":["ad-banner","main"]}"#;
    let reply = client.send(ask(&s.url("/html"), survey)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["content-type"], "application/json");
    assert_eq!(reply.headers["cache-control"], "no-store");
    assert_eq!(reply.headers["access-control-allow-origin"], "*");
    assert_eq!(
        reply.body,
        r##"{"tollgate":1,"hide":["#ad-banner",".generic-ad"],"more":true}"##
    );
    // Names without rules bring nothing, and so does a body without names.
    let reply = client
        .send(ask(
            &s.url("/html"),
            r#"{"u":"PAGE","c":["article"],"i":[]}"#,
        ))
        .await;
    assert_eq!(reply.body, r#"{"tollgate":1,"hide":[],"more":true}"#);
    let reply = client.send(ask("", "{}")).await;
    assert_eq!(reply.body, r#"{"tollgate":1,"hide":[],"more":true}"#);
    // A page exempt from generic rules is told to ask nothing more.
    let reply = client.send(ask(&s.url("/plain"), survey)).await;
    assert_eq!(reply.body, r#"{"tollgate":1,"hide":[],"more":false}"#);
    // Another site's URL is not taken for the page's.
    let reply = client
        .send(ask(
            "https://www.tollgate.test.elsewhere.example/plain",
            survey,
        ))
        .await;
    assert!(reply.body.ends_with(r#""more":true}"#), "{}", reply.body);

    // What is not a survey, and everything else under the prefix, is refused here.
    let reply = client.send(ask("", "not json")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let huge = format!(r#"{{"c":["{}"]}}"#, "x".repeat(1024 * 1024));
    let reply = client.send(ask("", &huge)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    for (method, path) in [
        ("GET", "/.tollgate/1/selectors"),
        ("POST", "/.tollgate/1/hide.css"),
        ("GET", "/.tollgate/2/hide.css"),
        ("GET", "/.tollgate/"),
        ("GET", "/.tollgate/1/page.js/more"),
    ] {
        let reply = client.send(request(method, &s.url(path), &[], "")).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    // A path that only looks like the prefix is the site's.
    let reply = client.get(&s.url("/.tollgates/1/hide.css"), &[]).await;
    assert!(reply.body.starts_with("GET /.tollgates/1/hide.css"));
    assert_eq!(s.origin.requests(), 1);
    s.proxy.stop().await;
}

#[tokio::test]
async fn an_allowlisted_site_is_left_alone() {
    let config = Config {
        allowlist: vec![NAME.to_string()],
        ..Config::default()
    };
    let s = setup_with(config, |_| {}).await;
    let mut client = s.client().await;
    let reply = client
        .get(&s.url("/html?gzip"), &[NAVIGATION, BROWSER_ENCODINGS])
        .await;
    assert_eq!(reply.headers["x-accept-encoding"], "gzip, deflate, br");
    assert_eq!(reply.headers["content-encoding"], "gzip");
    // A page from the browser's cache may still ask.
    let reply = client.get(&s.url("/.tollgate/1/hide.css"), &[]).await;
    assert_eq!((reply.status, reply.body.as_str()), (StatusCode::OK, ""));
    let survey = request(
        "POST",
        &s.url("/.tollgate/1/selectors"),
        &[],
        r#"{"c":["generic-ad"]}"#,
    );
    assert_eq!(
        client.send(survey).await.body,
        r#"{"tollgate":1,"hide":[],"more":false}"#
    );
    assert_eq!(s.pages(), 0);
    s.proxy.stop().await;
}

#[tokio::test]
async fn a_frame_in_an_allowlisted_page_is_left_alone() {
    let config = Config {
        allowlist: vec!["allowed.example".to_string()],
        ..Config::default()
    };
    let s = setup_with(config, |_| {}).await;
    let mut client = s.client().await;
    let around = ("referer", "https://allowed.example/article");
    let reply = client.get(&s.url("/html"), &[FRAME, around]).await;
    assert_eq!(reply.body, PAGE);
    // A navigation from that page is a page of its own.
    let reply = client.get(&s.url("/html"), &[NAVIGATION, around]).await;
    nonce_of_addition(&reply.body);
    s.proxy.stop().await;
}

#[tokio::test]
async fn without_cosmetic_filtering_nothing_is_added_and_the_prefix_stays_the_proxys() {
    let config = Config {
        cosmetic_filtering: false,
        ..Config::default()
    };
    let s = setup_with(config, |_| {}).await;
    let mut client = s.client().await;
    let reply = client
        .get(&s.url("/html?gzip"), &[NAVIGATION, BROWSER_ENCODINGS])
        .await;
    assert_eq!(reply.headers["x-accept-encoding"], "gzip, deflate, br");
    assert_eq!(reply.headers["content-encoding"], "gzip");
    // What a page added to earlier still asks for is not passed on to the server.
    let before = s.origin.requests();
    for path in ["/.tollgate/1/hide.css", "/.tollgate/1/page.js"] {
        let reply = client.get(&s.url(path), &[]).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(s.origin.requests(), before);
    assert_eq!(s.pages(), 0);
    s.proxy.stop().await;
}

#[tokio::test]
async fn nothing_is_added_while_memory_is_short_or_no_lists_are_loaded() {
    // Memory runs short on a connection that is already intercepted: a new one would be
    // passed through.
    static AVAILABLE: AtomicU64 = AtomicU64::new(64 * 1024 * 1024);
    let s = setup_with(Config::default(), |ctx| {
        ctx.available_memory = || Some(AVAILABLE.load(Ordering::SeqCst));
    })
    .await;
    let mut client = s.client().await;
    let reply = client.get(&s.url("/html"), &[NAVIGATION]).await;
    nonce_of_addition(&reply.body);
    AVAILABLE.store(4 * 1024 * 1024, Ordering::SeqCst);
    let reply = client.get(&s.url("/html"), &[NAVIGATION]).await;
    assert_eq!(reply.body, PAGE);
    s.proxy.stop().await;

    let s = setup_with(Config::default(), |ctx| ctx.filter.store(None)).await;
    let mut client = s.client().await;
    let reply = client.get(&s.url("/html"), &[NAVIGATION]).await;
    assert_eq!(reply.body, PAGE);
    let reply = client.get(&s.url("/.tollgate/1/page.js"), &[]).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(s.origin.requests(), 1);
    s.proxy.stop().await;
}

/// How the script that keeps videos from starting begins (`videos.js`).
const VIDEOS_SCRIPT: &str = "// Keeps the videos of a page from starting by themselves.";

/// The first element of the addition, for the scripts that run before the page's own.
const FIRST_ELEMENT: &str =
    "<script src=\"/.tollgate/1/scriptlets.js\" referrerpolicy=\"unsafe-url\" nonce=\"";

#[tokio::test]
async fn with_videos_kept_from_starting_every_page_gets_a_script_before_its_own() {
    let config = Config {
        pause_videos: true,
        ..Config::default()
    };
    let s = setup_with(config, |_| {}).await;

    // A site without scriptlet rules gets the element for them all the same, first and
    // not async, and the script served there is the one for videos.
    let mut client = s.client().await;
    let reply = client.get(&s.url("/html"), &[NAVIGATION]).await;
    let (_, rest) = reply.body.split_once("<head>").unwrap();
    assert!(rest.starts_with(FIRST_ELEMENT), "{rest}");
    let (element, rest) = rest.split_once("</script>").unwrap();
    assert!(!element.contains("async"), "{element}");
    assert!(rest.starts_with("<link rel=\"stylesheet\" href=\"/.tollgate/1/hide.css\""));
    assert_eq!(s.pages(), 1);
    let reply = client.get(&s.url("/.tollgate/1/scriptlets.js"), &[]).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.headers["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert!(reply.body.starts_with(VIDEOS_SCRIPT), "{}", reply.body);
    assert!(reply.body.trim_end().ends_with("})();"));
    assert!(!reply.body.contains("tollgateSetConstant"));

    // A site with scriptlet rules gets its scriptlets after it.
    let mut client = s.client_for(SCRIPTS).await;
    let url = |path: &str| format!("https://{SCRIPTS}:{}{path}", s.origin.port());
    let page = url("/html");
    let reply = client
        .get(&url("/.tollgate/1/scriptlets.js"), &[("referer", &page)])
        .await;
    assert!(reply.body.starts_with(VIDEOS_SCRIPT));
    let (_, scriptlets) = reply
        .body
        .split_once("})();\n(function () {\n'use strict';\n")
        .expect("the page's scriptlets after the script for videos");
    assert!(scriptlets.contains("tollgateSetConstant(\"ads.enabled\", \"false\")"));
    s.proxy.stop().await;
}

#[tokio::test]
async fn videos_are_kept_from_starting_without_cosmetic_filtering_too() {
    let config = Config {
        cosmetic_filtering: false,
        pause_videos: true,
        ..Config::default()
    };
    let s = setup_with(config, |_| {}).await;
    // On the site with scriptlet rules: none of cosmetic filtering comes with it.
    let mut client = s.client_for(SCRIPTS).await;
    let url = |path: &str| format!("https://{SCRIPTS}:{}{path}", s.origin.port());
    let reply = client.get(&url("/html"), &[NAVIGATION]).await;
    let (before, rest) = reply.body.split_once("<head>").unwrap();
    let (element, after) = rest.split_once("</script>").unwrap();
    assert_eq!(format!("{before}<head>{after}"), PAGE);
    assert!(element.starts_with(FIRST_ELEMENT), "{element}");
    assert!(!element.contains("async"), "{element}");

    let page = url("/html");
    let reply = client
        .get(&url("/.tollgate/1/scriptlets.js"), &[("referer", &page)])
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.starts_with(VIDEOS_SCRIPT));
    assert!(!reply.body.contains("tollgateSetConstant"));
    let before = s.origin.requests();
    for path in ["/.tollgate/1/hide.css", "/.tollgate/1/page.js"] {
        let reply = client.get(&url(path), &[]).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(s.origin.requests(), before);
    assert_eq!(
        s.pages(),
        0,
        "a page that nothing was hidden on is not a page cleaned"
    );
    s.proxy.stop().await;
}

#[tokio::test]
async fn an_allowlisted_site_keeps_its_videos_as_they_are() {
    let config = Config {
        allowlist: vec![NAME.to_string()],
        pause_videos: true,
        ..Config::default()
    };
    let s = setup_with(config, |_| {}).await;
    let mut client = s.client().await;
    let reply = client.get(&s.url("/html"), &[NAVIGATION]).await;
    assert_eq!(reply.body, PAGE);
    // A page from the browser's cache may still ask.
    let reply = client.get(&s.url("/.tollgate/1/scriptlets.js"), &[]).await;
    assert_eq!((reply.status, reply.body.as_str()), (StatusCode::OK, ""));
    s.proxy.stop().await;
}
