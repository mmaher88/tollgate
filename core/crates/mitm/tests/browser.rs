//! A proxy and pages for a real browser to load through it, for what only a browser can
//! show: that the stylesheet and the scripts the proxy adds to a page get past the page's
//! Content-Security-Policy and hide what the rules name, that each scriptlet does on a
//! page what it is there for, and, through a second proxy that is set to do so, that the
//! videos of a page do not start by themselves.
//!
//! `tooling/scripts/browser-check.sh` runs [`serve_the_fixture`] and points Chromium at it.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use tollgate_common::resolve::{LookupFuture, Resolve};
use tollgate_filter::{EngineList, FilterEngine, ListFormat, ListSource};
use tollgate_mitm::CertAuthority;
use tollgate_policy::Config;

use support::{proxy, tls_origin};

/// The fixture's site. Every name resolves to the origin (see [`Loopback`]).
const NAME: &str = "www.tollgate.test";

/// One rule for each element of the fixture that is hidden or changed, and the exception
/// for the one that is kept. The rules for the site alone, from `.card` on, are procedural
/// ones or have an action.
const RULES: &str = "\
www.tollgate.test##.site-ad
##div[data-ad]
##.generic-ad
###ad-banner
##.excepted
www.tollgate.test#@#.excepted
##.late-ad
##.toggled-ad
www.tollgate.test##.card:has-text(Sponsored)
www.tollgate.test##.inner:upward(.wrap)
www.tollgate.test##.lock:style(height: 77px !important)
www.tollgate.test##.pop:has-text(Subscribe):remove()
www.tollgate.test##.gate:remove-class(locked)
www.tollgate.test##.gate:remove-attr(data-locked)
www.tollgate.test##div:matches-attr(\"/^data-spon/\"=\"yes\")
www.tollgate.test##.fixed:matches-css(position: fixed)
www.tollgate.test##.long:min-text-length(40)
www.tollgate.test##:xpath(//div[@id=\"by-xpath\"])
www.tollgate.test##.card:has-text(Promoted) > .body:style(color: rgb(1, 2, 3) !important)
www.tollgate.test##:matches-path(/fixture) .on-path
www.tollgate.test##:matches-path(/elsewhere) .off-path
";

/// The site of the scriptlets page, and one rule for each scriptlet it checks: its scripts
/// (see `support::origin`) do what the rules are to stop or change.
const SCRIPTLET_SITE: &str = "scriptlets.tollgate.test";
const SCRIPTLET_RULES: &str = r#"
##+js(set-constant, tg.flag, true)
##+js(set, tgNoop, noopFunc)
##+js(set-constant, tgText, true)
##+js(set-constant, tg.nested.later.deep, 7)
##+js(trusted-set-constant, tgJson, {"value":{"a":1}})
##+js(aopr, tgAds)
##+js(aopw, tgWrite)
##+js(acs, document.createElement, tgNeedle)
##+js(aost, tgStackProp, tgStackFn)
##+js(nostif, tgTimeoutNeedle)
##+js(nosiif, tgIntervalNeedle)
##+js(nano-stb, tgBoostNeedle, 5000, 0.001)
##+js(nowoif, popup.example)
##+js(aeld, tgevent, tgListenerNeedle)
##+js(noeval-if, tgEvalNeedle)
##+js(no-fetch-if, tgblocked, emptyObj)
##+js(no-xhr-if, tgxhr)
##+js(json-prune, tgAds tgNested.ads tgList.[].ad)
##+js(ra, data-tg-remove)
##+js(rc, tg-remove-class)
##+js(rmnt, script, tgRemoveMe)
##+js(rpnt, script, tgReplaceFrom, tgReplaceTo)
##+js(set-cookie, tgConsent, accepted)
##+js(set-cookie, tgRefused, some-text)
##+js(trusted-set-cookie, tgTrusted, any text!, 1day)
##+js(remove-cookie, tgRemoveCookie)
##+js(set-local-storage-item, tgLocal, true)
##+js(trusted-set-local-storage-item, tgLocalTime, $now$)
##+js(set-session-storage-item, tgSession, emptyObj)
##+js(trusted-click-element, '#tg-first, #tg-second', , 100)
##+js(nowebrtc)
"#;

/// Resolves every name to 127.0.0.1, where the origin listens.
#[derive(Debug)]
struct Loopback;

impl Resolve for Loopback {
    fn lookup<'a>(&'a self, _host: &'a str) -> LookupFuture<'a> {
        Box::pin(async { vec![IpAddr::V4(Ipv4Addr::LOCALHOST)] })
    }
}

/// The site of the videos page; its frames are pages of `frames.tollgate.test`.
const VIDEOS_SITE: &str = "videos.tollgate.test";

/// Serves until it is killed, and prints `proxy=<address> page=<URL> scriptlets=<URL>
/// videos_proxy=<address> videos=<URL>` once it does. The browser has to accept the
/// proxies' certificates, which are from a CA made here.
#[tokio::test]
#[ignore = "serves until killed; run by tooling/scripts/browser-check.sh"]
async fn serve_the_fixture() {
    let ca = Arc::new(CertAuthority::generate("Tollgate Test CA").unwrap());
    let origin_ca = Arc::new(CertAuthority::generate("Origin CA").unwrap());
    let origin = tls_origin::https(origin_ca.clone(), &[b"h2", b"http/1.1"]).await;
    let ctx = proxy::context(ca.clone(), &Config::default(), None);
    // Trusted, as uBlock Origin's own lists are in the app: some of the scriptlets act for
    // the visitor.
    let scriptlet_rules: String = SCRIPTLET_RULES
        .lines()
        .filter(|rule| !rule.is_empty())
        .map(|rule| format!("{SCRIPTLET_SITE}{rule}\n"))
        .collect();
    let rules = format!("{RULES}{scriptlet_rules}");
    let list = EngineList {
        source: ListSource {
            name: "browser",
            text: &rules,
            format: ListFormat::Adblock,
        },
        trusted: true,
    };
    let engine = Arc::new(FilterEngine::from_engine_lists(&[list], false));
    ctx.filter.store(Some(engine.clone()));
    let mut options = tls_origin::trusting(&origin_ca);
    options.resolver = Some(Arc::new(Loopback));
    let proxy = proxy::start(ctx, options).await;

    // The same, set to keep videos from starting: every page it serves has the script.
    let config = Config {
        pause_videos: true,
        ..Config::default()
    };
    let ctx = proxy::context(ca, &config, None);
    ctx.filter.store(Some(engine));
    let mut options = tls_origin::trusting(&origin_ca);
    options.resolver = Some(Arc::new(Loopback));
    let videos_proxy = proxy::start(ctx, options).await;

    println!(
        "proxy={} page=https://{NAME}:{port}/fixture \
         scriptlets=https://{SCRIPTLET_SITE}:{port}/scriptlets \
         videos_proxy={} videos=https://{VIDEOS_SITE}:{port}/videos",
        proxy.addr,
        videos_proxy.addr,
        port = origin.port()
    );
    std::future::pending::<()>().await;
}
