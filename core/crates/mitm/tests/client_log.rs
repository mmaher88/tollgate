//! The info lines, which the tunnel's log shows, for what a client did to its connection
//! that may be an app failing on a host without anything being learned from it: the host
//! is named with what happened, at most once in ten minutes for each. One test function:
//! the logger is process-wide, so the steps must not run in parallel.

mod support;

use std::sync::{Arc, Mutex};

use log::{Level, LevelFilter, Log, Metadata, Record};
use rustls::pki_types::CertificateDer;
use rustls::{CipherSuite, ClientConfig, RootCertStore};
use tollgate_mitm::CertAuthority;
use tollgate_policy::Config;

use support::client::wait_for;
use support::tunnel::{connect, tls, tls_config};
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

fn take() -> Vec<String> {
    std::mem::take(&mut *CAPTURE.0.lock().unwrap())
}

fn ca(name: &str) -> Arc<CertAuthority> {
    Arc::new(CertAuthority::generate(name).unwrap())
}

/// A client that trusts `root` and can only use a cipher suite for RSA certificates over
/// TLS 1.2, which the proxy's leaf (an ECDSA key) cannot serve.
fn rsa_only(root: &CertAuthority) -> Arc<ClientConfig> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(root.cert_der())).unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

#[tokio::test]
async fn what_a_client_does_to_its_connection_is_logged_at_info_with_the_host() {
    log::set_logger(&CAPTURE).unwrap();
    log::set_max_level(LevelFilter::Debug);
    let origin_ca = ca("Origin CA");
    let tollgate_ca = ca("Tollgate Test CA");
    let origin = tls_origin::https(origin_ca.clone(), &[b"h2", b"http/1.1"]).await;
    let target = format!("127.0.0.1:{}", origin.port());
    let ctx = proxy::context(tollgate_ca.clone(), &Config::default(), None);
    let proxy = proxy::start(ctx, tls_origin::trusting(&origin_ca)).await;

    // A client that completes the handshake with our certificate and closes without a
    // request, three times: counted each time, named once.
    let trusting = tls_config(&[&tollgate_ca], &[b"h2", b"http/1.1"]);
    for attempt in 1..=3 {
        let tcp = connect(proxy.addr, &target).await;
        let tls = tls(tcp, trusting.clone(), "quiet.tollgate.test")
            .await
            .unwrap();
        drop(tls);
        wait_for("the abandoned connection to be counted", || {
            proxy.stats().tls_abandoned_after_handshake == attempt
        })
        .await;
    }
    let lines = take();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let start = "quiet.tollgate.test completed the handshake with our certificate and closed ";
    assert!(lines[0].starts_with(start), "{lines:?}");
    assert!(
        lines[0].ends_with(" ms later without a request"),
        "{lines:?}"
    );

    // Another host is named on its own.
    let tcp = connect(proxy.addr, &target).await;
    let tls1 = tls(tcp, trusting.clone(), "other.tollgate.test")
        .await
        .unwrap();
    drop(tls1);
    wait_for("the abandoned connection to be counted", || {
        proxy.stats().tls_abandoned_after_handshake == 4
    })
    .await;
    let lines = take();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("other.tollgate.test completed "),
        "{lines:?}"
    );

    // A client that rejects our certificate with an alert: the first alert teaches
    // nothing and is named, the second makes the host a pin, which has its own line.
    let pinned = tls_config(&[&origin_ca], &[b"h2", b"http/1.1"]);
    let tcp = connect(proxy.addr, &target).await;
    assert!(tls(tcp, pinned.clone(), "app.tollgate.test").await.is_err());
    wait_for("the rejection", || proxy.stats().tls_client_rejections == 1).await;
    assert_eq!(
        take(),
        [
            "app.tollgate.test rejected our certificate with an alert (UnknownCa), which alone \
          does not pass it through"
        ]
    );
    let tcp = connect(proxy.addr, &target).await;
    assert!(tls(tcp, pinned, "app.tollgate.test").await.is_err());
    wait_for("the rejection", || proxy.stats().tls_client_rejections == 2).await;
    assert_eq!(
        take(),
        ["app.tollgate.test rejects our certificate; passing it through from now on"]
    );

    // A client that cannot complete a handshake with the proxy at all, here for want of a
    // cipher suite both have: it fails every time and nothing is learned, so the host is
    // named with the reason, once.
    let narrow = rsa_only(&tollgate_ca);
    for _ in 0..2 {
        let tcp = connect(proxy.addr, &target).await;
        assert!(tls(tcp, narrow.clone(), "old.tollgate.test").await.is_err());
    }
    wait_for("the failed handshakes", || {
        proxy.stats().connections_intercepted == 8
    })
    .await;
    // The line is written when the handshake fails, a moment after the client sees it.
    let mut lines = Vec::new();
    for _ in 0..100 {
        lines.extend(take());
        if !lines.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    lines.extend(take());
    assert_eq!(lines.len(), 1, "{lines:?}");
    let start = "TLS handshake for old.tollgate.test failed: ";
    assert!(lines[0].starts_with(start), "{lines:?}");
    assert_eq!(proxy.ctx.policy.learned_pins().len(), 1);
    assert_eq!(origin.requests(), 0);
}
