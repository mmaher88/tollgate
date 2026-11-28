//! A proxy and a page for a real browser to load through it, for what only a browser can
//! show: that the stylesheet and the script the proxy adds to a page get past the page's
//! Content-Security-Policy and hide what the rules name.
//!
//! `tooling/scripts/browser-check.sh` runs [`serve_the_fixture`] and points Chromium at it.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use tollgate_common::resolve::{LookupFuture, Resolve};
use tollgate_mitm::CertAuthority;
use tollgate_policy::Config;

use support::{proxy, tls_origin};

/// The fixture's site. Every name resolves to the origin (see [`Loopback`]).
const NAME: &str = "www.tollgate.test";

/// One rule for each element of the fixture that is hidden, and the exception for the one
/// that is kept.
const RULES: &str = "\
www.tollgate.test##.site-ad
##div[data-ad]
##.generic-ad
###ad-banner
##.excepted
www.tollgate.test#@#.excepted
##.late-ad
##.toggled-ad
";

/// Resolves every name to 127.0.0.1, where the origin listens.
#[derive(Debug)]
struct Loopback;

impl Resolve for Loopback {
    fn lookup<'a>(&'a self, _host: &'a str) -> LookupFuture<'a> {
        Box::pin(async { vec![IpAddr::V4(Ipv4Addr::LOCALHOST)] })
    }
}

/// Serves until it is killed, and prints `proxy=<address> page=<URL>` once it does. The
/// browser has to accept the proxy's certificates, which are from a CA made here.
#[tokio::test]
#[ignore = "serves until killed; run by tooling/scripts/browser-check.sh"]
async fn serve_the_fixture() {
    let ca = Arc::new(CertAuthority::generate("Tollgate Test CA").unwrap());
    let origin_ca = Arc::new(CertAuthority::generate("Origin CA").unwrap());
    let origin = tls_origin::https(origin_ca.clone(), &[b"h2", b"http/1.1"]).await;
    let ctx = proxy::context(ca, &Config::default(), Some(RULES));
    let mut options = tls_origin::trusting(&origin_ca);
    options.resolver = Some(Arc::new(Loopback));
    let proxy = proxy::start(ctx, options).await;
    println!(
        "proxy={} page=https://{NAME}:{}/fixture",
        proxy.addr,
        origin.port()
    );
    std::future::pending::<()>().await;
}
