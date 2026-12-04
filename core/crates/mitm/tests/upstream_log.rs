//! The info lines, which the tunnel's log shows, for failed upstream requests and for
//! passthrough hosts that cannot be dialed: the host is named with the kind of failure, at
//! most once a minute for each. One test function: the logger is process-wide, so the
//! steps must not run in parallel.

mod support;

use std::sync::{Arc, Mutex};

use hyper::StatusCode;
use log::{Level, LevelFilter, Log, Metadata, Record};
use tokio::net::TcpListener;
use tollgate_mitm::CertAuthority;
use tollgate_policy::Config;

use support::client::{get, proxy_try_get};
use support::origin::closed_port;
use support::tls_origin::{ClientAuth, HangUp};
use support::tunnel::{connect, connect_status, http2, send2, tls, tls_config};
use support::{proxy, tls_origin};

/// Keeps the messages this crate logs at info level or above.
struct Capture(Mutex<Vec<String>>);

impl Log for Capture {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Info && metadata.target().starts_with("tollgate_mitm")
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            self.0.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));

/// The lines logged since the last call that start with `upstream ` or `passthrough `.
fn upstream_lines() -> Vec<String> {
    let lines = std::mem::take(&mut *CAPTURE.0.lock().unwrap());
    lines
        .into_iter()
        .filter(|line| line.starts_with("upstream ") || line.starts_with("passthrough "))
        .collect()
}

fn ca(name: &str) -> Arc<CertAuthority> {
    Arc::new(CertAuthority::generate(name).unwrap())
}

#[tokio::test]
async fn failed_upstream_requests_are_logged_at_info_with_their_host() {
    log::set_logger(&CAPTURE).unwrap();
    log::set_max_level(LevelFilter::Debug);
    let origin_ca = ca("Origin CA");
    let tollgate_ca = ca("Tollgate Test CA");
    let ctx = proxy::context(tollgate_ca.clone(), &Config::default(), None);
    let proxy = proxy::start(ctx, tls_origin::trusting(&origin_ca)).await;

    // An app's requests on an intercepted connection to a server whose certificate is for
    // another name get the text 502, and the host is named once.
    let origin = tls_origin::for_name(origin_ca.clone(), "elsewhere.tollgate.test").await;
    let authority = format!("localhost:{}", origin.port());
    let tcp = connect(proxy.addr, &authority).await;
    let client = tls(tcp, tls_config(&[&tollgate_ca], &[b"h2"]), "localhost")
        .await
        .unwrap();
    let mut h2 = http2(client).await;
    let url = format!("https://{authority}/");
    for _ in 0..3 {
        let reply = send2(&mut h2, get(&url, &[])).await;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    }
    let lines = upstream_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let expected = format!("upstream {authority}: certificate rejected (connecting: ");
    assert!(lines[0].starts_with(&expected), "{lines:?}");
    assert!(
        lines[0].contains(r#"certificate not valid for name "localhost""#),
        "{lines:?}"
    );
    assert!(proxy.ctx.policy.learned_pins().is_empty());
    assert_eq!(origin.requests(), 0);

    // An unreachable host, still named with the words log scans look for.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    for _ in 0..2 {
        let url = format!("https://127.0.0.1:{port}/");
        assert!(proxy_try_get(proxy.addr, &url, &[]).await.is_none());
    }
    let lines = upstream_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let expected = format!("upstream 127.0.0.1:{port}: unreachable (");
    assert!(lines[0].starts_with(&expected), "{lines:?}");

    // A server that takes the request and hangs up without answering, as one does that
    // expects of its client something the proxy does not send: the client's request fails
    // the same way, and the host is named once.
    let dropping = tls_origin::hang_up(
        origin_ca.clone(),
        &[b"http/1.1"],
        rustls::DEFAULT_VERSIONS,
        ClientAuth::None,
        HangUp::Reset,
    )
    .await;
    let authority = format!("localhost:{}", dropping.port());
    let url = format!("https://{authority}/");
    for _ in 0..2 {
        let tcp = connect(proxy.addr, &authority).await;
        let client = tls(tcp, tls_config(&[&tollgate_ca], &[b"h2"]), "localhost")
            .await
            .unwrap();
        let mut h2 = http2(client).await;
        assert!(h2.send_request(get(&url, &[])).await.is_err());
    }
    assert_eq!(dropping.requests(), 2);
    let lines = upstream_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let expected = format!("upstream {authority}: closed without a response (");
    assert!(lines[0].starts_with(&expected), "{lines:?}");
    assert!(proxy.ctx.policy.learned_pins().is_empty());

    // A certificate the proxy cannot verify is learned as a pin, which has a line of its
    // own; the failed request is named as well.
    let other = tls_origin::for_name(ca("Other CA"), "localhost").await;
    let authority = format!("localhost:{}", other.port());
    let url = format!("https://{authority}/");
    let tcp = connect(proxy.addr, &authority).await;
    let client = tls(tcp, tls_config(&[&tollgate_ca], &[b"h2"]), "localhost")
        .await
        .unwrap();
    let mut h2 = http2(client).await;
    assert!(h2.send_request(get(&url, &[])).await.is_err());
    let lines = upstream_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let expected = format!("upstream {authority}: failed (connecting: ");
    assert!(lines[0].starts_with(&expected), "{lines:?}");
    assert_eq!(proxy.ctx.policy.learned_pins().len(), 1);

    // A host that is never filtered and cannot be reached: its client sees the connection
    // close, and nothing else would say which host that was.
    let config = Config {
        passthrough: vec!["127.0.0.1".to_string()],
        ..Config::default()
    };
    let ctx = proxy::context(tollgate_ca.clone(), &config, None);
    let direct = proxy::start(ctx, tls_origin::trusting(&origin_ca)).await;
    let port = closed_port().await;
    for _ in 0..2 {
        let (status, tcp) = connect_status(direct.addr, &format!("127.0.0.1:{port}")).await;
        assert_eq!(status, 200);
        let config = tls_config(&[&tollgate_ca, &origin_ca], &[b"h2"]);
        assert!(tls(tcp, config, "www.tollgate.test").await.is_err());
    }
    let lines = upstream_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let expected = format!("passthrough 127.0.0.1:{port}: unreachable (");
    assert!(lines[0].starts_with(&expected), "{lines:?}");
}
