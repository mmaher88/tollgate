//! The scriptlets that a list's `##+js(name, arguments)` rules can run on a page: small
//! functions that keep a page from doing something (reading a property, setting a timer,
//! opening a window) or do something for the visitor (set a consent cookie, click a
//! button).
//!
//! The names, aliases and arguments are the ones the lists are written for, uBlock
//! Origin's; the code in `scriptlets/` is Tollgate's own. A file whose name ends in `.js`
//! is a scriptlet, one function that the rule's arguments are passed to as strings. One
//! that ends in `.fn` is a function several scriptlets share. The engine puts the
//! functions a page's rules need, once each, before the calls.
//!
//! A scriptlet marked trusted acts for the visitor on the site, with values the list
//! chooses (any cookie, any click), so only a list that is [`crate::EngineList::trusted`]
//! can use it.

use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// What a trusted list's rules may use and other lists' may not.
pub(crate) const TRUSTED: PermissionMask = PermissionMask::from_bits(1);

struct Entry {
    /// The file in `scriptlets/`, which is also the scriptlet's name.
    name: &'static str,
    source: &'static str,
    /// Other names rules call it by.
    aliases: &'static [&'static str],
    /// The files whose functions it calls.
    needs: &'static [&'static str],
    trusted: bool,
}

macro_rules! entry {
    ($name:literal, $aliases:expr, $needs:expr) => {
        entry!($name, $aliases, $needs, false)
    };
    ($name:literal, $aliases:expr, $needs:expr, $trusted:expr) => {
        Entry {
            name: $name,
            source: include_str!(concat!("scriptlets/", $name)),
            aliases: &$aliases,
            needs: &$needs,
            trusted: $trusted,
        }
    };
}

const PATTERN: &str = "tollgate-pattern.fn";
const OWNER: &str = "tollgate-owner.fn";
const ABORT: &str = "tollgate-abort.fn";
const WATCH: &str = "tollgate-watch.fn";
const WRAP: &str = "tollgate-wrap.fn";
const WHEN: &str = "tollgate-when.fn";
const COOKIE: &str = "tollgate-cookie.fn";
const PLAIN_VALUE: &str = "tollgate-plain-value.fn";
const MOMENT: &str = "tollgate-moment.fn";
const STORAGE: &str = "tollgate-storage.fn";
const CONSTANT: &str = "tollgate-constant.fn";
const TIMER: &str = "tollgate-timer.fn";
const REQUEST_MATCH: &str = "tollgate-request-match.fn";
const FILLER: &str = "tollgate-filler.fn";
const SWEEP: &str = "tollgate-sweep.fn";
const NODE_TEXT: &str = "tollgate-node-text.fn";

const NONE: [&str; 0] = [];

const ENTRIES: &[Entry] = &[
    // Shared functions.
    entry!("tollgate-pattern.fn", NONE, NONE),
    entry!("tollgate-owner.fn", NONE, NONE),
    entry!("tollgate-abort.fn", NONE, NONE),
    entry!("tollgate-watch.fn", NONE, [OWNER]),
    entry!("tollgate-wrap.fn", NONE, NONE),
    entry!("tollgate-when.fn", NONE, NONE),
    entry!("tollgate-cookie.fn", NONE, NONE),
    entry!("tollgate-plain-value.fn", NONE, NONE),
    entry!("tollgate-moment.fn", NONE, NONE),
    entry!("tollgate-storage.fn", NONE, [PATTERN, PLAIN_VALUE, MOMENT]),
    entry!("tollgate-constant.fn", NONE, [OWNER]),
    entry!("tollgate-timer.fn", NONE, [PATTERN, WRAP]),
    entry!("tollgate-request-match.fn", NONE, [PATTERN]),
    entry!("tollgate-filler.fn", NONE, NONE),
    entry!("tollgate-sweep.fn", NONE, [WHEN]),
    entry!("tollgate-node-text.fn", NONE, [PATTERN, WHEN]),
    // Answering a notice for the visitor.
    entry!("set-cookie.js", NONE, [COOKIE, PLAIN_VALUE]),
    entry!("set-cookie-reload.js", NONE, [COOKIE, PLAIN_VALUE]),
    entry!("trusted-set-cookie.js", NONE, [COOKIE, MOMENT], true),
    entry!(
        "trusted-set-cookie-reload.js",
        NONE,
        ["trusted-set-cookie.js"],
        true
    ),
    entry!("remove-cookie.js", ["cookie-remover.js"], [PATTERN]),
    entry!("set-local-storage-item.js", NONE, [STORAGE]),
    entry!("set-session-storage-item.js", NONE, [STORAGE]),
    entry!("trusted-set-local-storage-item.js", NONE, [STORAGE], true),
    entry!("trusted-set-session-storage-item.js", NONE, [STORAGE], true),
    entry!("trusted-click-element.js", NONE, [PATTERN], true),
    // Properties.
    entry!("set-constant.js", ["set.js"], [CONSTANT]),
    entry!(
        "trusted-set-constant.js",
        ["trusted-set.js"],
        [CONSTANT],
        true
    ),
    entry!("abort-on-property-read.js", ["aopr.js"], [ABORT, OWNER]),
    entry!("abort-on-property-write.js", ["aopw.js"], [ABORT, OWNER]),
    entry!(
        "abort-current-script.js",
        ["acs.js", "abort-current-inline-script.js", "acis.js"],
        [ABORT, PATTERN, WATCH]
    ),
    entry!(
        "abort-on-stack-trace.js",
        ["aost.js"],
        [ABORT, PATTERN, WATCH]
    ),
    // Timers, windows, listeners and eval.
    entry!(
        "no-setTimeout-if.js",
        [
            "nostif.js",
            "prevent-setTimeout.js",
            "setTimeout-defuser.js"
        ],
        [TIMER]
    ),
    entry!(
        "no-setInterval-if.js",
        [
            "nosiif.js",
            "prevent-setInterval.js",
            "setInterval-defuser.js"
        ],
        [TIMER]
    ),
    entry!(
        "nano-setTimeout-booster.js",
        ["nano-stb.js", "adjust-setTimeout.js"],
        [TIMER]
    ),
    entry!(
        "nano-setInterval-booster.js",
        ["nano-sib.js", "adjust-setInterval.js"],
        [TIMER]
    ),
    entry!(
        "no-window-open-if.js",
        [
            "nowoif.js",
            "prevent-window-open.js",
            "window.open-defuser.js"
        ],
        [PATTERN, WRAP]
    ),
    entry!(
        "addEventListener-defuser.js",
        ["aeld.js", "prevent-addEventListener.js"],
        [PATTERN, WRAP]
    ),
    entry!("noeval-if.js", ["prevent-eval-if.js"], [PATTERN, WRAP]),
    entry!("noeval.js", NONE, [WRAP]),
    entry!("nowebrtc.js", NONE, NONE),
    // Requests and what they bring.
    entry!(
        "no-fetch-if.js",
        ["prevent-fetch.js"],
        [REQUEST_MATCH, FILLER, WRAP]
    ),
    entry!("no-xhr-if.js", ["prevent-xhr.js"], [REQUEST_MATCH, FILLER]),
    entry!("json-prune.js", NONE, [PATTERN, WRAP]),
    // The page's elements and text.
    entry!("remove-attr.js", ["ra.js"], [SWEEP]),
    entry!("remove-class.js", ["rc.js"], [SWEEP]),
    entry!("remove-node-text.js", ["rmnt.js"], [NODE_TEXT]),
    entry!("replace-node-text.js", ["rpnt.js"], [NODE_TEXT]),
];

/// Every scriptlet and shared function, for [`adblock::Engine::use_resources`].
pub(crate) fn resources() -> Vec<Resource> {
    ENTRIES
        .iter()
        .map(|entry| {
            let shared = entry.name.ends_with(".fn");
            Resource {
                name: entry.name.to_string(),
                aliases: entry
                    .aliases
                    .iter()
                    .map(|alias| alias.to_string())
                    .collect(),
                kind: ResourceType::Mime(if shared {
                    MimeType::FnJavascript
                } else {
                    MimeType::ApplicationJavascript
                }),
                content: STANDARD.encode(entry.source),
                dependencies: entry.needs.iter().map(|need| need.to_string()).collect(),
                permission: if entry.trusted {
                    TRUSTED
                } else {
                    PermissionMask::default()
                },
            }
        })
        .collect()
}

/// Wraps the functions and calls the engine put together for a page, so that they run in
/// strict mode and leave no names behind on the page.
pub(crate) fn wrapped(script: &str) -> String {
    if script.is_empty() {
        return String::new();
    }
    format!("(function () {{\n'use strict';\n{script}}})();\n")
}

/// The names of the scriptlets, without the shared functions, for tests and documentation.
#[cfg(test)]
fn names() -> Vec<&'static str> {
    ENTRIES
        .iter()
        .filter(|entry| entry.name.ends_with(".js"))
        .map(|entry| entry.name)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn every_file_is_one_function_and_every_need_exists() {
        let known: HashSet<&str> = ENTRIES.iter().map(|entry| entry.name).collect();
        let mut called = HashSet::new();
        for entry in ENTRIES {
            // The engine tells a scriptlet that is a function by how its text starts.
            let name = entry
                .source
                .strip_prefix("function ")
                .and_then(|rest| rest.split_once('('))
                .map(|(name, _)| name)
                .unwrap_or_else(|| panic!("{} does not start with a function", entry.name));
            assert!(name.starts_with("tollgate"), "{}", entry.name);
            assert!(called.insert(name), "{name} is defined twice");
            for need in entry.needs {
                assert!(known.contains(need), "{} needs {need}", entry.name);
            }
            for alias in entry.aliases {
                assert!(alias.ends_with(".js"), "{alias}");
                assert!(!known.contains(alias), "{alias}");
            }
        }
    }

    #[test]
    fn a_function_is_listed_as_a_need_wherever_it_is_called() {
        let function = |entry: &Entry| {
            let rest = entry.source.strip_prefix("function ").unwrap();
            rest.split_once('(').unwrap().0.to_string()
        };
        for entry in ENTRIES {
            for other in ENTRIES {
                if other.name == entry.name {
                    continue;
                }
                let called = entry.source.contains(&format!("{}(", function(other)));
                let needed = entry.needs.contains(&other.name);
                assert_eq!(called, needed, "{} and {}", entry.name, other.name);
            }
        }
    }

    #[test]
    fn the_engine_accepts_every_resource() {
        let mut storage = adblock::resources::InMemoryResourceStorage::default();
        for resource in resources() {
            let name = resource.name.clone();
            storage
                .add_resource(resource)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        assert!(names().contains(&"trusted-click-element.js"));
    }

    #[test]
    fn nothing_to_run_stays_nothing() {
        assert_eq!(wrapped(""), "");
        assert!(wrapped("f();\n").starts_with("(function () {\n'use strict';\nf();\n})"));
    }
}
