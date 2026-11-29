//! The adblock engine that checks the URLs the proxy sees and says what to hide on a page.

use std::collections::HashSet;
use std::fs::File;
use std::path::Path;
use std::time::Duration;

use adblock::Engine;
use adblock::cosmetic_filter_cache::ProceduralOrActionFilter;
use adblock::lists::{FilterFormat, FilterSet, ParseOptions, ParsedLine, RuleTypes, parse_filter};
use adblock::regex_manager::RegexManagerDiscardPolicy;
use adblock::request::Request;
use adblock::resources::PermissionMask;

use crate::preprocess::preprocess;
use crate::scriptlets::{self, TRUSTED};
use crate::{EngineList, FilterError, ListFormat, ListSource};

/// How often the engine looks for compiled regexes to discard.
pub const REGEX_CLEANUP_INTERVAL: Duration = Duration::from_secs(10);
/// A compiled regex unused for this long is discarded (adblock's default is 180 s).
pub const REGEX_DISCARD_UNUSED: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// `rule` is the matching rule's text, only known when the engine was built with
    /// `debug = true`; engines loaded from `engine.dat` always give `None`.
    Block {
        rule: Option<String>,
    },
}

/// What the cosmetic rules say about one page (see [`FilterEngine::page_cosmetics`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageCosmetics {
    /// CSS selectors of what to hide on the page, sorted: the rules for its site and the
    /// generic rules that are not keyed by one class or id.
    pub hide: Vec<String>,
    /// The class and id selectors the page is exempt from, for
    /// [`FilterEngine::generic_selectors`].
    pub exceptions: HashSet<String>,
    /// False when a `$generichide` exception takes the page out of generic hiding: `hide`
    /// then holds no generic rule, and [`FilterEngine::generic_selectors`] must not be
    /// asked.
    pub generic: bool,
    /// JavaScript to run on the page before its own scripts, for its scriptlet rules
    /// (`##+js(...)`); empty when it has none. See `crate::scriptlets`.
    pub script: String,
    /// CSS declarations for what a selector picks (`selector:style(declarations)`), as
    /// `(selector, declarations)`, sorted.
    pub styles: Vec<(String, String)>,
    /// The page's procedural rules, which a script has to apply: those that pick elements
    /// by more than a selector (`:has-text()`, `:upward()`, `:matches-css()`, ...) and
    /// those that do more than hide or style (`:remove()`, `:remove-attr()`,
    /// `:remove-class()`). Each is a JSON object, `{"selector": [{"type", "arg"}, ...]}`
    /// with an `"action": {"type", "arg"}` unless it hides; sorted.
    pub procedural: Vec<String>,
}

/// Network rules and cosmetic rules. `Send + Sync`.
pub struct FilterEngine {
    engine: Engine,
}

fn parse_options(format: ListFormat, trusted: bool) -> ParseOptions {
    ParseOptions {
        format: match format {
            ListFormat::Adblock => FilterFormat::Standard,
            ListFormat::Hosts => FilterFormat::Hosts,
        },
        rule_types: RuleTypes::All,
        permissions: if trusted {
            TRUSTED
        } else {
            PermissionMask::default()
        },
    }
}

impl FilterEngine {
    /// Builds an engine from rule text, without the rules a list holds for other blockers
    /// (see `crate::preprocess`). `debug` keeps each rule's text so [`Verdict::Block`] can
    /// name it; it roughly doubles memory, so only the app uses it.
    pub fn from_lists(lists: &[ListSource], debug: bool) -> FilterEngine {
        let lists: Vec<EngineList> = lists.iter().copied().map(EngineList::from).collect();
        FilterEngine::from_engine_lists(&lists, debug)
    }

    /// [`FilterEngine::from_lists`] with lists that may be trusted (see
    /// [`EngineList::trusted`]).
    pub fn from_engine_lists(lists: &[EngineList], debug: bool) -> FilterEngine {
        let mut set = FilterSet::new(debug);
        for list in lists {
            let options = parse_options(list.source.format, list.trusted);
            set.add_filter_list(preprocess(list.source.text).into_owned(), options);
        }
        FilterEngine::wrap(Engine::new_with_filter_set(set))
    }

    /// The `engine.dat` bytes. Only readable by the same adblock version.
    pub fn serialize(&self) -> Vec<u8> {
        self.engine.serialize()
    }

    /// Loads `engine.dat` through a memory map, so the file's pages are clean, file-backed
    /// memory while adblock copies them into its own buffer, instead of a second heap copy.
    pub fn load(path: &Path) -> Result<FilterEngine, FilterError> {
        let io = |source| FilterError::Io {
            path: path.to_path_buf(),
            source,
        };
        let file = File::open(path).map_err(io)?;
        // SAFETY: compile() replaces engine.dat by renaming a new file over it and never
        // writes into an existing file, so the mapped bytes cannot change under us.
        let map = unsafe { memmap2::Mmap::map(&file) }.map_err(io)?;
        let mut engine = Engine::default();
        engine
            .deserialize(&map)
            .map_err(|e| FilterError::Engine(format!("{e:?}")))?;
        drop(map);
        Ok(FilterEngine::wrap(engine))
    }

    /// `request_type` is an adblock type string, see [`crate::request_type`]. A URL the
    /// engine cannot parse is allowed: filtering fails open.
    pub fn check(&self, url: &str, source_url: &str, request_type: &str) -> Verdict {
        let url = lowercase_authority(url);
        let source_url = lowercase_authority(source_url);
        let request = match Request::new(&url, &source_url, request_type, "GET") {
            Ok(request) => request,
            Err(e) => {
                log::debug!("not filtering unparseable request {url:?}: {e:?}");
                return Verdict::Allow;
            }
        };
        let result = self.engine.check_network_request(&request);
        if result.should_block() {
            Verdict::Block {
                rule: result.filter.and_then(|f| f.raw_line),
            }
        } else {
            Verdict::Allow
        }
    }

    /// What the cosmetic rules (`##`, `#@#`) say about the page at `url`: what to hide and
    /// to style, the script of its scriptlet rules and its procedural rules. A URL the
    /// engine cannot parse gets none of them, and no generic rules.
    pub fn page_cosmetics(&self, url: &str) -> PageCosmetics {
        let url = lowercase_authority(url);
        if Request::new(&url, &url, "document", "GET").is_err() {
            return PageCosmetics::default();
        }
        let resources = self.engine.url_cosmetic_resources(&url);
        let mut hide: Vec<String> = resources.hide_selectors.into_iter().collect();
        hide.sort_unstable();
        let mut styles = Vec::new();
        let mut procedural = Vec::new();
        for rule in resources.procedural_actions {
            let Ok(parsed) = serde_json::from_str::<ProceduralOrActionFilter>(&rule) else {
                continue;
            };
            match parsed.as_css() {
                // The engine refuses declarations that could load something (`url()`); a
                // brace would end the rule the declarations are put in.
                Some((_, declarations)) if declarations.contains(['{', '}']) => {}
                Some(style) => styles.push(style),
                None => procedural.push(rule),
            }
        }
        styles.sort_unstable();
        procedural.sort_unstable();
        PageCosmetics {
            hide,
            exceptions: resources.exceptions,
            generic: !resources.generichide,
            script: scriptlets::wrapped(&resources.injected_script),
            styles,
            procedural,
        }
    }

    /// The generic rules keyed by one of these classes or ids, as CSS selectors of what to
    /// hide, sorted: most generic rules name one class or id, and only those of a page's
    /// own classes and ids are worth giving it. `exceptions` is the page's
    /// [`PageCosmetics::exceptions`].
    pub fn generic_selectors(
        &self,
        classes: &[String],
        ids: &[String],
        exceptions: &HashSet<String>,
    ) -> Vec<String> {
        let mut selectors = self
            .engine
            .hidden_class_id_selectors(classes, ids, exceptions);
        selectors.sort_unstable();
        selectors.dedup();
        selectors
    }

    /// The engine with the scriptlets, which are not part of `engine.dat`, and the regex
    /// policy.
    fn wrap(mut engine: Engine) -> FilterEngine {
        engine.use_resources(scriptlets::resources());
        engine.set_regex_discard_policy(RegexManagerDiscardPolicy {
            cleanup_interval: REGEX_CLEANUP_INTERVAL,
            discard_unused_time: REGEX_DISCARD_UNUSED,
        });
        FilterEngine { engine }
    }
}

/// Number of network rules and of cosmetic rules adblock accepts from these lists
/// (comments, unsupported rules and rules for other blockers are not counted).
pub fn rule_counts(lists: &[ListSource]) -> (u64, u64) {
    let (mut network, mut cosmetic) = (0, 0);
    for list in lists {
        let options = parse_options(list.format, false);
        for line in preprocess(list.text).lines() {
            match parse_filter(line, false, options) {
                Ok(ParsedLine::Network(_)) => network += 1,
                Ok(ParsedLine::Cosmetic(_)) => cosmetic += 1,
                _ => {}
            }
        }
    }
    (network, cosmetic)
}

/// Lowercases the scheme and authority of `url`, leaving the path untouched. adblock matches
/// hosts as given, and apps with their own HTTP stack can send uppercase hosts that would
/// otherwise slip past `||host^` rules.
fn lowercase_authority(url: &str) -> std::borrow::Cow<'_, str> {
    let Some(scheme_end) = url.find("://") else {
        return std::borrow::Cow::Borrowed(url);
    };
    let start = scheme_end + 3;
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| start + i);
    if !url[..end].bytes().any(|b| b.is_ascii_uppercase()) {
        return std::borrow::Cow::Borrowed(url);
    }
    let mut lowered = url[..end].to_ascii_lowercase();
    lowered.push_str(&url[end..]);
    std::borrow::Cow::Owned(lowered)
}
