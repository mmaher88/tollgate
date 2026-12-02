//! Cosmetic filtering: hiding what the cosmetic rules of the filter lists (`##selector`)
//! name on a page, such as the frame an ad was in or a cookie notice, and running the
//! scriptlets their `##+js(...)` rules name.
//!
//! A proxy sees a page only as the bytes of its HTML, so it adds a stylesheet and a script
//! to each page a browser navigates to (see [`Page`]), and before them, for a page with
//! scriptlet rules, a script for those. It serves all of them itself, under [`PREFIX`] on
//! the page's own origin (see [`answer`]):
//!
//! - `scriptlets.js` holds the page's scriptlets (see `tollgate_filter`'s `scriptlets`)
//!   and their calls. Its element comes first in the page and is not `async`, so it runs
//!   before any of the page's scripts, which is when a scriptlet has to be in place.
//! - `hide.css` holds the rules for the page's site and the generic rules that are not
//!   keyed by a class or an id, as `selector{display:none!important}`. A stylesheet in the
//!   `<head>` holds rendering back until it has loaded, so what it hides never shows.
//!   It also holds the styles the page's rules give to what a selector picks (`:style()`).
//! - `page.js` (see `page.js`) collects the classes and ids the page uses and posts them to
//!   `selectors`, which answers with the generic rules they bring. A list has tens of
//!   thousands of those, too many to hand to every page. It comes with the page's
//!   procedural rules (`:has-text()`, `:upward()`, `:remove()` and the like), which it
//!   applies as the page changes.
//!
//! Requests under [`PREFIX`] are answered here and never forwarded, so what the script
//! posts stays on the device.
//!
//! The same way into a page carries one thing that is not cosmetic filtering: with
//! `ProxyContext::pause_videos`, `scriptlets.js` begins with `videos.js`, which keeps the
//! page's videos from starting by themselves. Every page gets the element for it then,
//! with or without cosmetic filtering, since it has to run before the page's own scripts
//! do.
//!
//! Not covered: pages loaded over plain `http://` (browsers do not say there which
//! requests are navigations) and pages a service worker builds from files it fetched
//! itself.

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL,
    CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_SECURITY_POLICY,
    CONTENT_SECURITY_POLICY_REPORT_ONLY, CONTENT_TYPE, HeaderName, HeaderValue, RANGE, REFERER,
    X_CONTENT_TYPE_OPTIONS,
};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tollgate_common::stats::Stats;
use tollgate_filter::FilterEngine;

use crate::ProxyContext;
use crate::body::{Body, status};
use crate::filtering::url_host;
use crate::inject::Injected;
use crate::limits::LOW_MEMORY_BYTES;
use crate::{csp, limits};

/// The paths the proxy answers itself on every intercepted origin. The number is the
/// version of what is served there: a page from a browser's cache keeps asking for the
/// version it was given.
pub(crate) const PREFIX: &str = "/.tollgate/";
const SCRIPTLETS_JS: &str = "/.tollgate/1/scriptlets.js";
const HIDE_CSS: &str = "/.tollgate/1/hide.css";
const PAGE_JS: &str = "/.tollgate/1/page.js";
const SELECTORS: &str = "/.tollgate/1/selectors";

/// The script served as `page.js`, with [`PROCEDURAL`] where the page's procedural rules
/// go.
const SCRIPT: &str = include_str!("page.js");
/// The empty list in [`SCRIPT`] that a page's procedural rules take the place of.
const PROCEDURAL: &str = "/*PROCEDURAL*/ []";
/// The script that keeps a page's videos from starting by themselves (see `videos.js`),
/// served at the head of `scriptlets.js`.
const VIDEOS: &str = include_str!("videos.js");

/// Largest body `selectors` reads. The script posts at most 4,000 names of at most 128
/// bytes at a time.
const MAX_SURVEY_BYTES: usize = 1024 * 1024;

/// Headers that describe the body as the server sent it, which no longer hold once the
/// page has an addition (and is no longer compressed).
const BODY_HEADERS: [&str; 4] = ["content-md5", "digest", "content-digest", "repr-digest"];

/// True for a path the proxy answers itself (see [`answer`]).
pub(crate) fn is_endpoint(path: &str) -> bool {
    path.starts_with(PREFIX)
}

/// What the script posts to `selectors`.
#[derive(Deserialize)]
struct Survey {
    /// The page's URL.
    #[serde(default)]
    u: String,
    /// Classes the page uses that it has not asked about yet.
    #[serde(default)]
    c: Vec<String>,
    /// And ids.
    #[serde(default)]
    i: Vec<String>,
}

/// What `selectors` answers.
#[derive(Serialize)]
struct Hide {
    /// Tells the script that the proxy answered and not the site.
    tollgate: u8,
    /// CSS selectors of what to hide.
    hide: Vec<String>,
    /// False when the page should ask nothing more: it is exempt from generic rules.
    more: bool,
}

/// Answers a request under [`PREFIX`] on the origin `authority`, of the host `name`.
/// Without cosmetic filtering, and for any other path or method there, `404`; but
/// `scriptlets.js` is also served when only videos are to be kept from starting.
pub(crate) async fn answer(
    ctx: &ProxyContext,
    name: &str,
    authority: &str,
    request: Request<Incoming>,
) -> Response<Body> {
    let engine = ctx.filter.load();
    let Some(engine) = engine.as_ref().filter(|_| ctx.cosmetic || ctx.pause_videos) else {
        return status(StatusCode::NOT_FOUND);
    };
    // The page a request without a usable URL is taken to come from.
    let home = format!("https://{authority}/");
    let same_site = |url: &str| url_host(url).is_some_and(|host| host.eq_ignore_ascii_case(name));
    let path = request.uri().path();
    // The stylesheet's link and the scriptlets' element ask for the page's whole URL as
    // the referrer.
    let referrer = request
        .headers()
        .get(REFERER)
        .and_then(|referer| referer.to_str().ok())
        .filter(|referer| same_site(referer))
        .unwrap_or(&home);
    if request.method() == Method::GET && path == SCRIPTLETS_JS {
        served(
            "text/javascript; charset=utf-8",
            scriptlets_js(ctx, engine, referrer),
        )
    } else if !ctx.cosmetic {
        status(StatusCode::NOT_FOUND)
    } else if request.method() == Method::GET && path == HIDE_CSS {
        served("text/css; charset=utf-8", hide_css(ctx, engine, referrer))
    } else if request.method() == Method::GET && path == PAGE_JS {
        served(
            "text/javascript; charset=utf-8",
            page_js(ctx, engine, referrer),
        )
    } else if request.method() == Method::POST && path == SELECTORS {
        let body = Limited::new(request.into_body(), MAX_SURVEY_BYTES);
        let Ok(body) = body.collect().await else {
            return status(StatusCode::BAD_REQUEST);
        };
        let Ok(survey) = serde_json::from_slice::<Survey>(&body.to_bytes()) else {
            return status(StatusCode::BAD_REQUEST);
        };
        let page = if same_site(&survey.u) {
            &survey.u
        } else {
            &home
        };
        let hide = generic(ctx, engine, page, &survey);
        let json = serde_json::to_string(&hide).expect("strings, a number and a bool");
        let mut response = served("application/json", json);
        // A frame without an origin of its own (a sandboxed one) reads the answer too.
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        response
    } else {
        status(StatusCode::NOT_FOUND)
    }
}

/// A response the proxy made, which is never cached: the next page load gets the rules of
/// the lists as they are then.
fn served(content_type: &'static str, body: String) -> Response<Body> {
    let body = Full::new(bytes::Bytes::from(body))
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// True when nothing is hidden on `page`: its host is on the allowlist.
fn allowlisted(ctx: &ProxyContext, page: &str) -> bool {
    url_host(page).is_some_and(|host| ctx.policy.is_allowlisted(host))
}

/// What runs before the scripts of the page at `page`: the script that keeps videos from
/// starting by themselves, when that is asked for, and then the page's scriptlets, with
/// cosmetic filtering. Nothing for a page whose host is on the allowlist.
fn scriptlets_js(ctx: &ProxyContext, engine: &FilterEngine, page: &str) -> String {
    if allowlisted(ctx, page) {
        return String::new();
    }
    let mut script = String::new();
    if ctx.pause_videos {
        script.push_str(VIDEOS);
    }
    if ctx.cosmetic {
        script.push_str(&engine.page_cosmetics(page).script);
    }
    script
}

/// The stylesheet for the page at `page`: one rule for each selector, so that a selector
/// the browser does not know costs only itself, and after them the styles the page's rules
/// give to what a selector picks (`:style()`).
fn hide_css(ctx: &ProxyContext, engine: &FilterEngine, page: &str) -> String {
    if allowlisted(ctx, page) {
        return String::new();
    }
    let cosmetics = engine.page_cosmetics(page);
    let mut css = String::new();
    for selector in cosmetics.hide {
        css.push_str(&selector);
        css.push_str("{display:none!important}\n");
    }
    for (selector, declarations) in cosmetics.styles {
        css.push_str(&format!("{selector}{{{declarations}}}\n"));
    }
    css
}

/// The script for the page at `page`: [`SCRIPT`] with the page's procedural rules.
fn page_js(ctx: &ProxyContext, engine: &FilterEngine, page: &str) -> String {
    if allowlisted(ctx, page) {
        return SCRIPT.to_string();
    }
    let rules = engine.page_cosmetics(page).procedural;
    if rules.is_empty() {
        return SCRIPT.to_string();
    }
    // Each rule is a JSON object, and JSON is JavaScript.
    SCRIPT.replacen(PROCEDURAL, &format!("[{}]", rules.join(",")), 1)
}

/// The generic rules that the classes and ids of `survey` bring to the page at `page`.
fn generic(ctx: &ProxyContext, engine: &FilterEngine, page: &str, survey: &Survey) -> Hide {
    let cosmetics = engine.page_cosmetics(page);
    let more = cosmetics.generic && !allowlisted(ctx, page);
    let hide = if more {
        engine.generic_selectors(&survey.c, &survey.i, &cosmetics.exceptions)
    } else {
        Vec::new()
    };
    Hide {
        tollgate: 1,
        hide,
        more,
    }
}

/// A page that gets the stylesheet and the script, or the script that keeps its videos
/// from starting, or both: the response to a browser's navigation, in a tab or in a frame,
/// when it turns out to be HTML.
pub(crate) struct Page {
    url: String,
    /// Lets the added elements through a Content-Security-Policy that works with nonces.
    nonce: String,
}

impl Page {
    /// Decides from a request for `url` whether its response is a page to add to, and if
    /// so asks the server for an encoding the proxy can decode: gzip or none.
    ///
    /// It is one when a browser says that it navigates (`Sec-Fetch-Dest` is `document`,
    /// `iframe` or `frame`; apps' own HTTP clients send no such header) with `GET` or
    /// `POST` and asks for the whole page, the lists are loaded, neither the page's host
    /// nor, for a frame, the host of the page around it is on the allowlist, and memory is
    /// not short.
    pub(crate) fn plan<B>(ctx: &ProxyContext, url: &str, request: &mut Request<B>) -> Option<Page> {
        if !(ctx.cosmetic || ctx.pause_videos) || ctx.filter.load().is_none() {
            return None;
        }
        if !matches!(*request.method(), Method::GET | Method::POST) {
            return None;
        }
        let headers = request.headers();
        let text = |name: &HeaderName| headers.get(name).and_then(|value| value.to_str().ok());
        let dest = headers.get("sec-fetch-dest")?.as_bytes();
        let frame = dest.eq_ignore_ascii_case(b"iframe") || dest.eq_ignore_ascii_case(b"frame");
        if !frame && !dest.eq_ignore_ascii_case(b"document") {
            return None;
        }
        if headers.contains_key(RANGE) {
            return None;
        }
        let around = text(&REFERER).filter(|_| frame).and_then(url_host);
        if [url_host(url), around]
            .into_iter()
            .flatten()
            .any(|host| ctx.policy.is_allowlisted(host))
        {
            return None;
        }
        if (ctx.available_memory)().is_some_and(|bytes| bytes < LOW_MEMORY_BYTES) {
            return None;
        }
        let gzip = text(&ACCEPT_ENCODING).is_some_and(accepts_gzip);
        let mut bytes = [0u8; 16];
        SystemRandom::new().fill(&mut bytes).ok()?;
        let nonce = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let encoding = if gzip { "gzip" } else { "identity" };
        request
            .headers_mut()
            .insert(ACCEPT_ENCODING, HeaderValue::from_static(encoding));
        Some(Page {
            url: url.to_string(),
            nonce,
        })
    }

    /// The response for the client: with the addition when it is an HTML page (see
    /// [`is_page`]) whose encoding the proxy can decode, and unchanged otherwise. A
    /// Content-Security-Policy is widened by what the addition needs (see `crate::csp`),
    /// also on a `304`, whose headers a browser may take for the page it has cached.
    pub(crate) fn apply(self, ctx: &ProxyContext, mut response: Response<Body>) -> Response<Body> {
        if response.status() == StatusCode::NOT_MODIFIED {
            self.widen_policies(response.headers_mut());
            return response;
        }
        if !is_page(&response) {
            return response;
        }
        let gzip = match response.headers().get(CONTENT_ENCODING) {
            None => false,
            Some(coding) => match coding.to_str().map(str::trim) {
                Ok(coding) if coding.eq_ignore_ascii_case("identity") || coding.is_empty() => false,
                Ok(coding)
                    if ["gzip", "x-gzip"]
                        .iter()
                        .any(|c| coding.eq_ignore_ascii_case(c)) =>
                {
                    true
                }
                // The server ignored what the proxy asked for.
                _ => return response,
            },
        };
        let (mut parts, body) = response.into_parts();
        self.widen_policies(&mut parts.headers);
        // The body grows, and is sent on decoded.
        parts.headers.remove(CONTENT_LENGTH);
        parts.headers.remove(CONTENT_ENCODING);
        // And a range of it would no longer be a range of what the server has.
        parts.headers.remove(ACCEPT_RANGES);
        for name in BODY_HEADERS {
            parts.headers.remove(name);
        }
        // The page's scriptlets get an element of their own, and only when there are any:
        // it holds the page's scripts back until it has run. The script that keeps videos
        // from starting is served with them, and every page has that one.
        let cosmetic = ctx.cosmetic;
        let engine = ctx.filter.load();
        let scriptlets = ctx.pause_videos
            || (cosmetic
                && engine
                    .as_ref()
                    .is_some_and(|engine| !engine.page_cosmetics(&self.url).script.is_empty()));
        let stats = ctx.stats.clone();
        let addition = self.addition(scriptlets, cosmetic);
        let body = Injected::new(body, gzip, addition.into(), move || {
            // A page counts as cleaned when it got what cleans it.
            if cosmetic {
                Stats::inc(&stats.cosmetic_pages);
            }
        });
        Response::from_parts(parts, body.boxed_unsync())
    }

    /// The markup added to the page. Short, so that a `<meta charset>` after it stays within
    /// the first 1024 bytes, where browsers look for it; so the page's URL is not in it,
    /// and the requests of its elements name the page by their referrer, in full whatever
    /// the page's referrer policy.
    ///
    /// With `scriptlets`, the element for the page's scriptlets comes first: a script
    /// without `async` runs before anything after it in the page, so before the page's
    /// own scripts. The stylesheet and the script of cosmetic filtering follow when
    /// `cosmetic` is set.
    fn addition(&self, scriptlets: bool, cosmetic: bool) -> String {
        let nonce = &self.nonce;
        let mut addition = String::new();
        if scriptlets {
            addition.push_str(&format!(
                "<script src=\"{SCRIPTLETS_JS}\" referrerpolicy=\"unsafe-url\" \
                 nonce=\"{nonce}\"></script>"
            ));
        }
        if cosmetic {
            addition.push_str(&format!(
                "<link rel=\"stylesheet\" href=\"{HIDE_CSS}\" referrerpolicy=\"unsafe-url\" \
                 nonce=\"{nonce}\"><script src=\"{PAGE_JS}\" referrerpolicy=\"unsafe-url\" \
                 nonce=\"{nonce}\" async></script>"
            ));
        }
        addition
    }

    fn widen_policies(&self, headers: &mut HeaderMap) {
        for name in [CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY_REPORT_ONLY] {
            let policies: Vec<HeaderValue> = headers.get_all(&name).iter().cloned().collect();
            let widened: Vec<Option<HeaderValue>> = policies
                .iter()
                .map(|policy| {
                    let widened = csp::allow(policy.to_str().ok()?, &self.nonce)?;
                    HeaderValue::from_str(&widened).ok()
                })
                .collect();
            if widened.iter().all(Option::is_none) {
                continue;
            }
            headers.remove(&name);
            for (policy, widened) in policies.into_iter().zip(widened) {
                headers.append(&name, widened.unwrap_or(policy));
            }
        }
    }
}

/// True when an `Accept-Encoding` value lists gzip without refusing it (`q=0`).
fn accepts_gzip(accept: &str) -> bool {
    accept.split(',').any(|coding| {
        let mut parts = coding.split(';').map(str::trim);
        let name = parts.next().unwrap_or_default();
        let refused = parts.any(|param| {
            let weight = param
                .strip_prefix("q=")
                .or_else(|| param.strip_prefix("Q="));
            weight.is_some_and(|q| q.parse::<f32>().is_ok_and(|q| q == 0.0))
        });
        (name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip")) && !refused
    })
}

/// True for a response that a browser shows as an HTML page: one with a body, of type
/// `text/html`, that is not a download. XHTML and pages in UTF-16 are left out: the
/// addition is HTML, in ASCII.
fn is_page<B>(response: &Response<B>) -> bool {
    let status = response.status();
    if status.is_informational()
        || matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::PARTIAL_CONTENT
        )
    {
        return false;
    }
    let text = |name: HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_ascii_lowercase)
    };
    let Some(content_type) = text(CONTENT_TYPE) else {
        return false;
    };
    let mut params = content_type.split(';').map(str::trim);
    if params.next() != Some("text/html") {
        return false;
    }
    if params.any(|param| param.starts_with("charset") && param.contains("utf-16")) {
        return false;
    }
    !text(CONTENT_DISPOSITION).is_some_and(|disposition| disposition.starts_with("attachment"))
}

// The scan for the place of the addition never holds back more than a client's HTTP/2
// stream window lets through at once.
const _: () = assert!(crate::inject::SCAN_LIMIT <= limits::H2_STREAM_WINDOW as usize);

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, headers: &[(&str, &str)]) -> Response<()> {
        let mut builder = Response::builder().status(status);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap()
    }

    #[test]
    fn a_page_is_html_with_a_body_that_is_shown() {
        for content_type in [
            "text/html",
            "text/html; charset=utf-8",
            "Text/HTML;charset=ISO-8859-1",
            "text/html ; charset=\"windows-1252\"",
        ] {
            assert!(is_page(&response(200, &[("content-type", content_type)])));
        }
        // Error pages are pages too.
        assert!(is_page(&response(404, &[("content-type", "text/html")])));
        assert!(is_page(&response(503, &[("content-type", "text/html")])));
    }

    #[test]
    fn other_responses_are_not_pages() {
        for content_type in [
            "application/xhtml+xml",
            "text/plain",
            "application/json",
            "text/html-sandboxed",
            "text/html; charset=utf-16",
            "text/html; charset=\"UTF-16LE\"",
            "application/pdf",
        ] {
            assert!(
                !is_page(&response(200, &[("content-type", content_type)])),
                "{content_type}"
            );
        }
        assert!(!is_page(&response(200, &[])));
        for status in [204, 205, 206] {
            assert!(!is_page(&response(
                status,
                &[("content-type", "text/html")]
            )));
        }
        let download = [
            ("content-type", "text/html"),
            ("content-disposition", "Attachment; filename=\"page.html\""),
        ];
        assert!(!is_page(&response(200, &download)));
        let inline = [
            ("content-type", "text/html"),
            ("content-disposition", "inline"),
        ];
        assert!(is_page(&response(200, &inline)));
    }

    #[test]
    fn gzip_is_asked_for_only_when_the_client_takes_it() {
        for accept in [
            "gzip, deflate, br",
            "br;q=1.0, gzip;q=0.8, *;q=0.1",
            "GZIP",
            "x-gzip",
            "deflate,gzip;q=0.001",
        ] {
            assert!(accepts_gzip(accept), "{accept}");
        }
        for accept in [
            "",
            "identity",
            "br, zstd",
            "gzip;q=0",
            "gzip; q=0.0, br",
            "*",
        ] {
            assert!(!accepts_gzip(accept), "{accept}");
        }
    }

    #[test]
    fn the_addition_is_short_and_carries_the_nonce() {
        let page = Page {
            url: "https://example.com/".to_string(),
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
        };
        let nonces = |addition: &str| {
            addition
                .matches("nonce=\"0123456789abcdef0123456789abcdef\"")
                .count()
        };
        let addition = page.addition(false, true);
        assert!(addition.len() < 300, "{}", addition.len());
        assert_eq!(nonces(&addition), 2);
        assert!(addition.is_ascii());
        // With scriptlets, their element comes first, and holds the rest back: no async.
        let with_scriptlets = page.addition(true, true);
        assert!(with_scriptlets.len() < 450, "{}", with_scriptlets.len());
        assert_eq!(nonces(&with_scriptlets), 3);
        assert!(with_scriptlets.starts_with("<script src=\"/.tollgate/1/scriptlets.js\" "));
        assert!(with_scriptlets.ends_with(&addition));
        assert_eq!(with_scriptlets.matches("async").count(), 1);
        // Without cosmetic filtering that element is all there is.
        let alone = page.addition(true, false);
        assert_eq!(format!("{alone}{addition}"), with_scriptlets);
        assert_eq!(nonces(&alone), 1);
        assert!(!alone.contains("async"));
    }

    #[test]
    fn the_script_for_videos_is_one_statement_that_leaves_nothing_behind() {
        // It is served in front of the page's scriptlets, which are a statement of their
        // own: it has to end as one, and to keep its names to itself.
        let script = VIDEOS.trim_end();
        assert!(script.contains("\n(function () {\n  'use strict';\n"));
        assert!(script.ends_with("})();"));
        assert!(VIDEOS.ends_with('\n'));
    }

    #[test]
    fn the_script_has_one_place_for_a_pages_procedural_rules() {
        assert_eq!(SCRIPT.matches(PROCEDURAL).count(), 1);
        assert!(SCRIPT.trim_end().ends_with(&format!("}})({PROCEDURAL});")));
    }

    #[test]
    fn every_policy_header_is_widened_and_the_others_are_kept() {
        let page = Page {
            url: "https://example.com/".to_string(),
            nonce: "N".to_string(),
        };
        let mut headers = HeaderMap::new();
        headers.append(
            "content-security-policy",
            "script-src 'none'".parse().unwrap(),
        );
        headers.append("content-security-policy", "img-src 'self'".parse().unwrap());
        headers.append(
            "content-security-policy-report-only",
            "style-src https://cdn.example".parse().unwrap(),
        );
        headers.append("x-frame-options", "DENY".parse().unwrap());
        page.widen_policies(&mut headers);
        let values = |name: &str| -> Vec<&str> {
            headers
                .get_all(name)
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect()
        };
        assert_eq!(
            values("content-security-policy"),
            [
                "script-src 'none'; script-src-elem 'nonce-N'",
                "img-src 'self'"
            ]
        );
        assert_eq!(
            values("content-security-policy-report-only"),
            ["style-src https://cdn.example; style-src-elem https://cdn.example 'nonce-N'"]
        );
        assert_eq!(values("x-frame-options"), ["DENY"]);
    }
}
