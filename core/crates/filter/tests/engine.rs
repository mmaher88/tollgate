use std::io::Write;

use tollgate_filter::{
    EngineList, FilterEngine, FilterError, ListFormat, ListSource, REGEX_CLEANUP_INTERVAL,
    REGEX_DISCARD_UNUSED, Verdict, rule_counts,
};

fn adblock(text: &str) -> ListSource<'_> {
    ListSource {
        name: "test",
        text,
        format: ListFormat::Adblock,
    }
}

fn engine(rules: &str) -> FilterEngine {
    FilterEngine::from_lists(&[adblock(rules)], false)
}

fn blocked(e: &FilterEngine, url: &str, source: &str, kind: &str) -> bool {
    matches!(e.check(url, source, kind), Verdict::Block { .. })
}

#[test]
fn host_anchor_blocks_the_domain_and_subdomains() {
    let e = engine("||doubleclick.net^\n");
    assert_eq!(
        e.check(
            "https://ad.doubleclick.net/x.js",
            "https://example.com/",
            "script"
        ),
        Verdict::Block { rule: None }
    );
    assert!(blocked(
        &e,
        "https://doubleclick.net/",
        "https://example.com/",
        "image"
    ));
    assert!(!blocked(
        &e,
        "https://notdoubleclick.net/x.js",
        "https://example.com/",
        "script"
    ));
}

#[test]
fn debug_engine_names_the_rule() {
    let e = FilterEngine::from_lists(&[adblock("||doubleclick.net^\n")], true);
    assert_eq!(
        e.check(
            "https://ad.doubleclick.net/x.js",
            "https://example.com/",
            "script"
        ),
        Verdict::Block {
            rule: Some("||doubleclick.net^".into())
        }
    );
}

#[test]
fn exceptions_and_important() {
    let e = engine(
        "/ads.js\n@@||example.com/ads.js\n||ads.example.net^$important\n@@||ads.example.net^\n",
    );
    assert!(!blocked(
        &e,
        "https://example.com/ads.js",
        "https://example.com/",
        "script"
    ));
    assert!(blocked(
        &e,
        "https://other.com/ads.js",
        "https://other.com/",
        "script"
    ));
    assert!(blocked(
        &e,
        "https://ads.example.net/a.js",
        "https://news.com/",
        "script"
    ));
}

#[test]
fn third_party_uses_the_registrable_domain() {
    let e = engine("||tracker.com^$third-party\n||a.github.io^$third-party\n");
    assert!(blocked(
        &e,
        "https://tracker.com/p.gif",
        "https://news.com/",
        "image"
    ));
    assert!(!blocked(
        &e,
        "https://tracker.com/p.gif",
        "https://tracker.com/",
        "image"
    ));
    assert!(!blocked(
        &e,
        "https://cdn.tracker.com/p.gif",
        "https://www.tracker.com/",
        "image"
    ));
    // An empty source counts as third party.
    assert!(blocked(&e, "https://tracker.com/p.gif", "", "image"));
    // The public suffix list makes a.github.io and b.github.io different sites.
    assert!(blocked(
        &e,
        "https://a.github.io/x",
        "https://b.github.io/",
        "script"
    ));
}

#[test]
fn caret_is_a_separator_but_not_a_dot() {
    let e = engine("/banner/*/img^\n");
    for (url, want) in [
        ("https://example.com/banner/300x250/img/ad.gif", true),
        ("https://example.com/banner/300x250/img?x=1", true),
        ("https://example.com/banner/300x250/img", true),
        ("https://example.com/banner/a/b/img/x", true),
        ("https://example.com/banner/300x250/img.png", false),
        ("https://example.com/banner/300x250/images/x", false),
        ("https://example.com/banners/300x250/img/x", false),
    ] {
        assert_eq!(
            blocked(&e, url, "https://example.com/", "image"),
            want,
            "{url}"
        );
    }
}

#[test]
fn type_options_see_our_type_strings() {
    let e = engine(
        "||img.test^$image\n||xhr.test^$xmlhttprequest\n||frame.test^$subdocument\n||css.test^$stylesheet\n\
         ||media.test^$media\n||obj.test^$object\n||ping.test^$ping\n||font.test^$font\n",
    );
    let src = "https://site.example/";
    for (host, kind) in [
        ("img.test", "image"),
        ("xhr.test", "xmlhttprequest"),
        ("frame.test", "sub_frame"),
        ("css.test", "stylesheet"),
        ("media.test", "media"),
        ("obj.test", "object"),
        ("ping.test", "ping"),
        ("font.test", "font"),
    ] {
        let url = format!("https://{host}/a");
        assert!(blocked(&e, &url, src, kind), "{host} as {kind}");
        assert!(!blocked(&e, &url, src, "script"), "{host} as script");
    }
    // A rule without type options also matches documents.
    let e = engine("||ads.test^\n");
    assert!(blocked(&e, "https://ads.test/", "", "document"));
    assert!(blocked(&e, "https://ads.test/", "", "other"));
}

#[test]
fn hosts_lists_block_names_and_subdomains() {
    let text = "0.0.0.0 ads.example.org\n127.0.0.1 localhost\n# comment\nplain.example.net\n";
    let e = FilterEngine::from_lists(
        &[ListSource {
            name: "hosts",
            text,
            format: ListFormat::Hosts,
        }],
        false,
    );
    assert!(blocked(
        &e,
        "https://ads.example.org/x",
        "https://e.com/",
        "script"
    ));
    assert!(blocked(
        &e,
        "https://sub.ads.example.org/x",
        "https://e.com/",
        "script"
    ));
    assert!(blocked(
        &e,
        "https://plain.example.net/x",
        "https://e.com/",
        "script"
    ));
    assert!(!blocked(
        &e,
        "https://localhost/x",
        "https://e.com/",
        "script"
    ));
}

const COSMETIC: &str = "\
##.ad-banner
###sponsor
##div[data-ad]
example.com##.sponsored
example.com,other.test##aside.promo
~example.com##.elsewhere
example.com#@#.ad-banner
quiet.test#@##sponsor
@@||plain.test^$generichide
plain.test##.own-rule
||ads.com^
";

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_page_gets_the_rules_of_its_site_and_the_unkeyed_generic_ones() {
    let e = engine(COSMETIC);
    let page = e.page_cosmetics("https://www.example.com/news?id=1");
    assert_eq!(page.hide, [".sponsored", "aside.promo", "div[data-ad]"]);
    assert!(page.generic);
    let elsewhere = e.page_cosmetics("https://unrelated.test/");
    assert_eq!(elsewhere.hide, ["div[data-ad]"]);
    // The network rule in the same list still blocks.
    assert!(blocked(&e, "https://ads.com/x", "https://e.com/", "script"));
}

#[test]
fn generic_rules_keyed_by_a_class_or_id_are_looked_up_with_the_page_s() {
    let e = engine(COSMETIC);
    let none = Default::default();
    let found = e.generic_selectors(
        &strings(&["ad-banner", "content"]),
        &strings(&["sponsor"]),
        &none,
    );
    assert_eq!(found, ["#sponsor", ".ad-banner"]);
    assert!(
        e.generic_selectors(&strings(&["content"]), &strings(&["main"]), &none)
            .is_empty()
    );
    // A class is not an id, and the other way round.
    assert!(
        e.generic_selectors(&strings(&["sponsor"]), &strings(&["ad-banner"]), &none)
            .is_empty()
    );
}

#[test]
fn a_site_s_exceptions_keep_generic_rules_off_it() {
    let e = engine(COSMETIC);
    let classes = strings(&["ad-banner"]);
    let ids = strings(&["sponsor"]);
    let example = e.page_cosmetics("https://example.com/");
    assert_eq!(
        e.generic_selectors(&classes, &ids, &example.exceptions),
        ["#sponsor"]
    );
    let quiet = e.page_cosmetics("https://quiet.test/");
    assert_eq!(
        e.generic_selectors(&classes, &ids, &quiet.exceptions),
        [".ad-banner"]
    );
}

#[test]
fn a_rule_for_every_site_but_one_is_a_generic_rule_with_an_exception() {
    let e = engine(COSMETIC);
    let classes = strings(&["elsewhere"]);
    let unrelated = e.page_cosmetics("https://unrelated.test/");
    assert_eq!(
        e.generic_selectors(&classes, &[], &unrelated.exceptions),
        [".elsewhere"]
    );
    let example = e.page_cosmetics("https://example.com/");
    assert!(
        e.generic_selectors(&classes, &[], &example.exceptions)
            .is_empty()
    );
}

#[test]
fn generichide_takes_a_page_out_of_generic_hiding() {
    let e = engine(COSMETIC);
    let page = e.page_cosmetics("https://plain.test/page");
    assert!(!page.generic);
    assert_eq!(page.hide, [".own-rule"]);
}

#[test]
fn a_url_the_engine_cannot_parse_gets_nothing_hidden() {
    let e = engine(COSMETIC);
    let page = e.page_cosmetics("not a url");
    assert!(page.hide.is_empty());
    assert!(!page.generic);
}

#[test]
fn a_selector_a_browser_would_reject_is_left_out() {
    let e = engine("example.com##.fine\nexample.com##..broken[\nexample.com##div:has-text(Ad)\n");
    assert_eq!(e.page_cosmetics("https://example.com/").hide, [".fine"]);
}

#[test]
fn cosmetic_rules_survive_engine_dat() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.dat");
    std::fs::write(&path, engine(COSMETIC).serialize()).unwrap();
    let loaded = FilterEngine::load(&path).unwrap();
    assert_eq!(
        loaded.page_cosmetics("https://example.com/").hide,
        [".sponsored", "aside.promo", "div[data-ad]"]
    );
    let none = Default::default();
    assert_eq!(
        loaded.generic_selectors(&strings(&["ad-banner"]), &[], &none),
        [".ad-banner"]
    );
}

const PROCEDURAL: &str = "\
example.com##.card:has-text(Sponsored)
example.com##.inner:upward(2)
example.com##.popup:remove()
example.com##.gate:remove-class(locked)
example.com##body:style(overflow: auto !important)
example.com##.lock:style(height: auto } body { display: none)
example.com##.banner:style(background: url(https://elsewhere.example/x))
example.com##.card:has-text(Promoted) > .body:style(color: red)
other.example##.card:has-text(Elsewhere)
##.generic:has-text(Anywhere)
";

#[test]
fn a_page_gets_its_style_rules_and_its_procedural_rules_apart() {
    let page = engine(PROCEDURAL).page_cosmetics("https://www.example.com/");
    // A style for what a plain selector picks is a stylesheet's work. Declarations that
    // would end the rule they are put in, or load something, are left out.
    assert_eq!(
        page.styles,
        [("body".to_string(), "overflow: auto !important".to_string())]
    );
    // The rest is a script's: picking by more than a selector, and doing more than
    // hiding or styling.
    assert_eq!(
        page.procedural,
        [
            r#"{"selector":[{"type":"css-selector","arg":".card"},{"type":"has-text","arg":"Promoted"},{"type":"css-selector","arg":" > .body"}],"action":{"type":"style","arg":"color: red"}}"#,
            r#"{"selector":[{"type":"css-selector","arg":".card"},{"type":"has-text","arg":"Sponsored"}]}"#,
            r#"{"selector":[{"type":"css-selector","arg":".gate"}],"action":{"type":"remove-class","arg":"locked"}}"#,
            r#"{"selector":[{"type":"css-selector","arg":".inner"},{"type":"upward","arg":"2"}]}"#,
            r#"{"selector":[{"type":"css-selector","arg":".popup"}],"action":{"type":"remove"}}"#,
        ]
    );
    assert!(page.hide.is_empty(), "{:?}", page.hide);
    // Another site gets none of it, and a procedural rule for every site is not taken.
    let elsewhere = engine(PROCEDURAL).page_cosmetics("https://elsewhere.example/");
    assert!(elsewhere.styles.is_empty() && elsewhere.procedural.is_empty());
}

#[test]
fn procedural_rules_survive_engine_dat() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.dat");
    std::fs::write(&path, engine(PROCEDURAL).serialize()).unwrap();
    let loaded = FilterEngine::load(&path).unwrap();
    let page = loaded.page_cosmetics("https://example.com/");
    assert_eq!(page.styles.len(), 1);
    assert_eq!(page.procedural.len(), 5);
}

const SCRIPTLETS: &str = "\
example.com##+js(set-constant, ads.enabled, false)
example.com##+js(aopr, adsBlocked)
example.com##+js(trusted-click-element, button[title=\"Reject all\"], , 500)
example.com##+js(no-such-scriptlet, x)
other.example##+js(nowebrtc)
";

fn trusted(rules: &str) -> FilterEngine {
    let list = EngineList {
        source: adblock(rules),
        trusted: true,
    };
    FilterEngine::from_engine_lists(&[list], false)
}

#[test]
fn a_page_gets_the_script_of_its_scriptlet_rules() {
    let script = engine(SCRIPTLETS)
        .page_cosmetics("https://www.example.com/article")
        .script;
    // One function, with the functions it calls, for each scriptlet the page's rules name
    // (by its name or an alias), and one call for each rule.
    for part in [
        "function tollgateSetConstant(",
        "function tollgateConstant(",
        "function tollgateOnOwner(",
        "function tollgateAbortOnPropertyRead(",
        "function tollgateAbort(",
        "tollgateSetConstant(\"ads.enabled\", \"false\")",
        "tollgateAbortOnPropertyRead(\"adsBlocked\")",
    ] {
        assert_eq!(script.matches(part).count(), 1, "{part}\n{script}");
    }
    // Wrapped, so that it leaves no names on the page.
    assert!(script.starts_with("(function () {\n'use strict';\n"));
    assert!(script.ends_with("})();\n"));
    // Not another site's, not one the engine does not have, and no function unasked for.
    for part in ["tollgateNoWebRTC", "no-such-scriptlet", "tollgatePattern"] {
        assert!(!script.contains(part), "{part}");
    }
}

#[test]
fn a_page_without_scriptlet_rules_gets_no_script() {
    let e = engine(SCRIPTLETS);
    assert_eq!(e.page_cosmetics("https://elsewhere.example/").script, "");
    assert_eq!(e.page_cosmetics("not a url").script, "");
    assert_eq!(
        engine(COSMETIC)
            .page_cosmetics("https://example.com/")
            .script,
        ""
    );
}

#[test]
fn only_a_trusted_list_can_use_the_scriptlets_that_act_for_the_visitor() {
    let call = "tollgateTrustedClickElement(\"button[title=\\\"Reject all\\\"]\", \"\", \"500\")";
    let page = "https://example.com/";
    let script = trusted(SCRIPTLETS).page_cosmetics(page).script;
    assert_eq!(script.matches(call).count(), 1, "{script}");
    assert!(script.contains("function tollgateTrustedClickElement("));
    // The same rules from another list: everything but that one.
    let script = engine(SCRIPTLETS).page_cosmetics(page).script;
    assert!(!script.contains("tollgateTrustedClickElement"), "{script}");
    assert!(script.contains("tollgateSetConstant(\"ads.enabled\", \"false\")"));
    // And a trusted list next to one that is not does not lend it its trust.
    let lists = [
        EngineList::from(adblock(SCRIPTLETS)),
        EngineList {
            source: adblock("example.com##+js(trusted-set-cookie, consent, no)\n"),
            trusted: true,
        },
    ];
    let script = FilterEngine::from_engine_lists(&lists, false)
        .page_cosmetics(page)
        .script;
    assert!(script.contains("tollgateTrustedSetCookie(\"consent\", \"no\")"));
    assert!(!script.contains("tollgateTrustedClickElement"), "{script}");
}

#[test]
fn an_exception_takes_a_scriptlet_off_a_site() {
    let rules = "\
example.com,shop.example##+js(nowebrtc)
example.com##+js(noeval)
shop.example#@#+js(nowebrtc)
news.example##+js(noeval)
news.example#@#+js()
";
    let e = engine(rules);
    let script = |page: &str| e.page_cosmetics(page).script;
    assert!(script("https://example.com/").contains("tollgateNoWebRTC()"));
    assert!(script("https://example.com/").contains("tollgateNoEval()"));
    assert_eq!(script("https://shop.example/"), "");
    // An exception without a name takes all of them off.
    assert_eq!(script("https://news.example/"), "");
}

#[test]
fn scriptlet_rules_survive_engine_dat_and_trust_with_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine.dat");
    std::fs::write(&path, trusted(SCRIPTLETS).serialize()).unwrap();
    let script = FilterEngine::load(&path)
        .unwrap()
        .page_cosmetics("https://example.com/")
        .script;
    for part in [
        "function tollgateTrustedClickElement(",
        "tollgateSetConstant(\"ads.enabled\", \"false\")",
        "tollgateAbortOnPropertyRead(\"adsBlocked\")",
    ] {
        assert!(script.contains(part), "{part}\n{script}");
    }
}

#[test]
fn unparseable_urls_are_allowed() {
    let e = engine("||x.com^\n");
    assert_eq!(e.check("not a url", "", "script"), Verdict::Allow);
    assert_eq!(e.check("https://", "", "script"), Verdict::Allow);
}

#[test]
fn counts_network_and_cosmetic_rules() {
    let text = "! comment\n[Adblock Plus 2.0]\n||a.com^\n##.ad\nexample.com##.x\n/ads.js\n@@||b.com^\n||c.com^$popup\n\n";
    assert_eq!(rule_counts(&[adblock(text)]), (3, 2));
    let hosts = ListSource {
        name: "hosts",
        text: "0.0.0.0 a.example\n127.0.0.1 localhost\n# c\n",
        format: ListFormat::Hosts,
    };
    assert_eq!(rule_counts(&[adblock(text), hosts]), (4, 2));
}

const RULES: &str = "||doubleclick.net^\n/ads.js\n@@||example.com/ads.js\n||tracker.com^$third-party\n/banner/*/img^\n";

const CASES: [(&str, &str, &str); 7] = [
    (
        "https://ad.doubleclick.net/x.js",
        "https://example.com/",
        "script",
    ),
    (
        "https://example.com/ads.js",
        "https://example.com/",
        "script",
    ),
    ("https://other.com/ads.js", "https://other.com/", "script"),
    ("https://tracker.com/p.gif", "https://news.com/", "image"),
    ("https://tracker.com/p.gif", "https://tracker.com/", "image"),
    (
        "https://example.com/banner/1/img/x",
        "https://example.com/",
        "image",
    ),
    (
        "https://example.com/fine.js",
        "https://example.com/",
        "script",
    ),
];

#[test]
fn serialized_engines_load_through_mmap() {
    for debug in [false, true] {
        let e = FilterEngine::from_lists(&[adblock(RULES)], debug);
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&e.serialize()).unwrap();
        let loaded = FilterEngine::load(file.path()).unwrap();
        for (url, source, kind) in CASES {
            assert_eq!(
                loaded.check(url, source, kind),
                e.check(url, source, kind),
                "{url} debug={debug}"
            );
        }
        let blocked_count = CASES
            .iter()
            .filter(|(u, s, k)| blocked(&loaded, u, s, k))
            .count();
        assert_eq!(blocked_count, 4);
    }
}

#[test]
fn load_rejects_bad_files() {
    let missing = std::env::temp_dir().join("tollgate-no-such-engine.dat");
    assert!(matches!(
        FilterEngine::load(&missing),
        Err(FilterError::Io { .. })
    ));

    let mut corrupt = engine("||x.com^\n").serialize();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff;
    for bytes in [b"garbage".to_vec(), corrupt, Vec::new()] {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();
        let err = FilterEngine::load(file.path()).err().unwrap();
        assert!(
            matches!(err, FilterError::Engine(_) | FilterError::Io { .. }),
            "{err:?}"
        );
    }
}

#[test]
fn regex_discard_policy_is_short() {
    assert_eq!(REGEX_CLEANUP_INTERVAL.as_secs(), 10);
    assert_eq!(REGEX_DISCARD_UNUSED.as_secs(), 30);
}

#[test]
fn engine_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<FilterEngine>();
}

#[test]
fn hosts_match_case_insensitively() {
    let e = engine("||ads.tollgate.test^\n||tracker.test^$third-party");
    assert!(blocked(
        &e,
        "http://ADS.Tollgate.Test/banner.js",
        "https://news.example/",
        "script"
    ));
    assert!(blocked(&e, "https://Ads.tollgate.test:8443/x", "", "image"));
    assert!(!blocked(
        &e,
        "https://example.com/ADS.tollgate.test/",
        "",
        "image"
    ));
    // The page host is compared case-insensitively too: $third-party depends on it.
    assert!(!blocked(
        &e,
        "https://tracker.test/x.js",
        "https://TRACKER.Test/page",
        "script"
    ));
    assert!(blocked(
        &e,
        "https://Tracker.test/x.js",
        "https://News.Example/",
        "script"
    ));
}
