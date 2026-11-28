//! Making room in a page's Content-Security-Policy for what the proxy adds to the page.
//!
//! The proxy adds a stylesheet and a script to a page (see `crate::cosmetic`), both loaded
//! from the page's own origin and both carrying a nonce, and the script posts to that
//! origin. A policy that would refuse one of them is widened for it alone, and by as
//! little as lets it through:
//!
//! - Only the directive for exactly that kind of load is touched: `style-src-elem`,
//!   `script-src-elem` or `connect-src`. Where the policy has none and a wider directive
//!   decides (`style-src`, `script-src`, `default-src`), the narrow one is added with the
//!   wider one's sources, so nothing else the wider one covers changes.
//! - The two elements are let through by the nonce, which admits them and nothing else.
//!   The exception is a directive that allows inline code with `'unsafe-inline'`: a nonce
//!   would switch that off, and break the page, so it gets `'self'` instead, which gives
//!   away nothing there, since inline code may already do anything a file could.
//! - The script's requests cannot carry a nonce and get `'self'`.
//! - A directive that already lets the origin in is left as it is.

/// A kind of load the proxy adds to a page.
#[derive(Clone, Copy, PartialEq)]
enum Load {
    Style,
    Script,
    /// The script's requests.
    Connect,
}

/// For each kind, the directives a browser goes through to find the one that decides, the
/// narrowest first.
const LOADS: [(Load, &[&str]); 3] = [
    (Load::Style, &["style-src-elem", "style-src", "default-src"]),
    (
        Load::Script,
        &["script-src-elem", "script-src", "default-src"],
    ),
    (Load::Connect, &["connect-src", "default-src"]),
];

/// The value of a `Content-Security-Policy` (or `-Report-Only`) header, widened as the
/// module says; `None` when it needs no change. A header may hold several policies,
/// separated by commas: each must allow a load, so each is widened by itself.
pub(crate) fn allow(header: &str, nonce: &str) -> Option<String> {
    let mut changed = false;
    let policies: Vec<String> = header
        .split(',')
        .map(|policy| match allow_in_policy(policy, nonce) {
            Some(widened) => {
                changed = true;
                widened
            }
            None => policy.to_string(),
        })
        .collect();
    changed.then(|| policies.join(","))
}

fn allow_in_policy(policy: &str, nonce: &str) -> Option<String> {
    // (name in lower case, sources), in the policy's order. A browser uses the first
    // directive of a name and ignores later ones.
    let mut directives: Vec<(String, Vec<String>)> = Vec::new();
    for directive in policy.split(';') {
        let mut tokens = directive.split_ascii_whitespace();
        let Some(name) = tokens.next() else { continue };
        let name = name.to_ascii_lowercase();
        if !directives.iter().any(|(seen, _)| *seen == name) {
            directives.push((name, tokens.map(str::to_string).collect()));
        }
    }
    let mut changed = false;
    for (load, fallbacks) in LOADS {
        let Some(deciding) = fallbacks
            .iter()
            .find_map(|name| directives.iter().position(|(seen, _)| seen == name))
        else {
            continue; // nothing restricts this kind of load
        };
        let Some(sources) = widened(&directives[deciding].1, load, nonce) else {
            continue;
        };
        changed = true;
        if directives[deciding].0 == fallbacks[0] {
            directives[deciding].1 = sources;
        } else {
            directives.push((fallbacks[0].to_string(), sources));
        }
    }
    changed.then(|| {
        directives
            .iter()
            .map(|(name, sources)| {
                if sources.is_empty() {
                    name.clone()
                } else {
                    format!("{name} {}", sources.join(" "))
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    })
}

/// `sources` with what lets `load` through, or `None` when they already do.
fn widened(sources: &[String], load: Load, nonce: &str) -> Option<Vec<String>> {
    let has = |keyword: &str| sources.iter().any(|s| s.eq_ignore_ascii_case(keyword));
    let nonces_or_hashes = sources.iter().any(|source| {
        let source = source.to_ascii_lowercase();
        ["'nonce-", "'sha256-", "'sha384-", "'sha512-"]
            .iter()
            .any(|prefix| source.starts_with(prefix))
    });
    // With 'strict-dynamic' a script gets in by nonce or hash only: 'self' and hosts are
    // ignored, and so is 'unsafe-inline'.
    let strict_dynamic = load == Load::Script && has("'strict-dynamic'");
    if !strict_dynamic && ["'self'", "*", "https:", "http:"].iter().any(|s| has(s)) {
        return None;
    }
    // Nonces and hashes switch 'unsafe-inline' off too.
    let inline_allowed = has("'unsafe-inline'") && !nonces_or_hashes && !strict_dynamic;
    let added = if load == Load::Connect || inline_allowed {
        "'self'".to_string()
    } else {
        format!("'nonce-{nonce}'")
    };
    let mut sources: Vec<String> = sources
        .iter()
        .filter(|source| !source.eq_ignore_ascii_case("'none'"))
        .cloned()
        .collect();
    sources.push(added);
    Some(sources)
}

#[cfg(test)]
mod tests {
    use super::allow;

    fn widened(header: &str) -> String {
        allow(header, "N0nce").unwrap_or_else(|| "unchanged".to_string())
    }

    #[test]
    fn a_policy_that_lets_the_origin_in_is_left_alone() {
        for header in [
            "default-src 'self'",
            "script-src 'self' https://cdn.example; style-src 'self' 'unsafe-inline'",
            "script-src 'self' 'nonce-abc'; style-src 'sha256-xyz=' 'self'",
            "default-src *",
            "default-src https: data:",
            "img-src 'none'; frame-ancestors 'none'",
            "upgrade-insecure-requests",
            "",
        ] {
            assert_eq!(widened(header), "unchanged", "{header}");
        }
    }

    #[test]
    fn the_elements_get_in_by_the_nonce() {
        assert_eq!(
            widened("script-src-elem https://cdn.example; style-src-elem 'sha256-xyz='"),
            "script-src-elem https://cdn.example 'nonce-N0nce'; \
             style-src-elem 'sha256-xyz=' 'nonce-N0nce'"
        );
        assert_eq!(
            widened("script-src-elem 'none'; style-src-elem 'NONCE-abc'"),
            "script-src-elem 'nonce-N0nce'; style-src-elem 'NONCE-abc' 'nonce-N0nce'"
        );
    }

    #[test]
    fn strict_dynamic_ignores_the_origin_so_the_script_gets_the_nonce() {
        assert_eq!(
            widened("script-src-elem 'nonce-abc' 'strict-dynamic' 'self' https:"),
            "script-src-elem 'nonce-abc' 'strict-dynamic' 'self' https: 'nonce-N0nce'"
        );
        // Even next to 'unsafe-inline', which 'strict-dynamic' switches off as well.
        assert_eq!(
            widened("script-src-elem 'unsafe-inline' 'strict-dynamic'"),
            "script-src-elem 'unsafe-inline' 'strict-dynamic' 'nonce-N0nce'"
        );
        // It means nothing for a stylesheet.
        assert_eq!(
            widened("style-src-elem 'self' 'strict-dynamic'"),
            "unchanged"
        );
    }

    #[test]
    fn a_directive_that_allows_inline_code_gets_self_and_never_a_nonce() {
        // A nonce would switch 'unsafe-inline' off for the page's own inline code.
        assert_eq!(
            widened("script-src-elem 'unsafe-inline' https://cdn.example"),
            "script-src-elem 'unsafe-inline' https://cdn.example 'self'"
        );
        assert_eq!(
            widened("style-src-elem 'UNSAFE-INLINE' https://fonts.example"),
            "style-src-elem 'UNSAFE-INLINE' https://fonts.example 'self'"
        );
        // Unless a nonce or a hash has switched it off already.
        assert_eq!(
            widened("script-src-elem 'unsafe-inline' 'nonce-abc'"),
            "script-src-elem 'unsafe-inline' 'nonce-abc' 'nonce-N0nce'"
        );
    }

    #[test]
    fn the_scripts_requests_get_self() {
        assert_eq!(
            widened("connect-src https://api.example"),
            "connect-src https://api.example 'self'"
        );
        assert_eq!(widened("connect-src 'none'"), "connect-src 'self'");
        assert_eq!(
            widened("connect-src 'nonce-abc'"),
            "connect-src 'nonce-abc' 'self'"
        );
    }

    #[test]
    fn a_wider_directive_is_copied_for_the_load_instead_of_widened() {
        assert_eq!(
            widened("script-src https://cdn.example; style-src 'unsafe-inline'"),
            "script-src https://cdn.example; style-src 'unsafe-inline'; \
             style-src-elem 'unsafe-inline' 'self'; \
             script-src-elem https://cdn.example 'nonce-N0nce'"
        );
        assert_eq!(
            widened("default-src 'none'; img-src 'self'"),
            "default-src 'none'; img-src 'self'; style-src-elem 'nonce-N0nce'; \
             script-src-elem 'nonce-N0nce'; connect-src 'self'"
        );
        assert_eq!(
            widened("default-src https://cdn.example 'nonce-abc'"),
            "default-src https://cdn.example 'nonce-abc'; \
             style-src-elem https://cdn.example 'nonce-abc' 'nonce-N0nce'; \
             script-src-elem https://cdn.example 'nonce-abc' 'nonce-N0nce'; \
             connect-src https://cdn.example 'nonce-abc' 'self'"
        );
    }

    #[test]
    fn the_narrowest_directive_decides() {
        // script-src would refuse, but script-src-elem lets the origin in.
        assert_eq!(
            widened(
                "script-src 'none'; script-src-elem 'self'; default-src 'none'; \
                     style-src 'self'; connect-src *"
            ),
            "unchanged"
        );
        // default-src would allow, but the narrower ones refuse.
        assert_eq!(
            widened("default-src 'self'; style-src 'none'; connect-src 'none'"),
            "default-src 'self'; style-src 'none'; connect-src 'self'; \
             style-src-elem 'nonce-N0nce'"
        );
    }

    #[test]
    fn each_policy_of_a_header_is_widened_by_itself() {
        assert_eq!(
            widened("script-src-elem 'self', script-src-elem https://cdn.example"),
            "script-src-elem 'self',script-src-elem https://cdn.example 'nonce-N0nce'"
        );
    }

    #[test]
    fn names_are_matched_in_any_case_and_the_first_directive_of_a_name_counts() {
        assert_eq!(
            widened("Script-Src-Elem 'none'; script-src-elem 'self'"),
            "script-src-elem 'nonce-N0nce'"
        );
    }
}
