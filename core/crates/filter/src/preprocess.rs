//! The directives a list uses to hold rules for some blockers only: `!#if condition`,
//! `!#else` and `!#endif`, as in uBlock Origin's lists. To other parsers they are comments,
//! so the engine would take the rules of every branch, those written for another browser
//! included.
//!
//! Tollgate answers as uBlock Origin on a mobile browser that is neither Firefox nor
//! Chromium and cannot filter a page's HTML: `ext_ublock` and `env_mobile` hold, and every
//! other name (`env_firefox`, `env_chromium`, `env_safari`, `ext_ubol`,
//! `cap_html_filtering`, `adguard`, ...) does not. `env_safari` marks rules for uBlock
//! Origin Lite on Safari, which works differently from this proxy.

use std::borrow::Cow;

/// The names that hold for Tollgate.
const HOLDS: [&str; 2] = ["ext_ublock", "env_mobile"];

/// `text` without the rules of the branches that are not for Tollgate. The directives
/// stay, as the comments they are. A list without directives is returned as it is.
pub(crate) fn preprocess(text: &str) -> Cow<'_, str> {
    if !text.contains("!#if") {
        return Cow::Borrowed(text);
    }
    // One entry for each open `!#if`: whether its current branch is kept.
    let mut open: Vec<bool> = Vec::new();
    let mut kept = String::with_capacity(text.len());
    for line in text.lines() {
        let directive = line.trim();
        if let Some(condition) = directive.strip_prefix("!#if ") {
            open.push(holds(condition));
        } else if directive == "!#else" {
            if let Some(branch) = open.last_mut() {
                *branch = !*branch;
            }
        } else if directive == "!#endif" {
            open.pop();
        } else if !open.iter().all(|kept| *kept) {
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    Cow::Owned(kept)
}

/// Whether a condition holds: names, `!name`, joined by `&&` and `||` (`&&` binds
/// tighter), without parentheses, which the lists do not use.
fn holds(condition: &str) -> bool {
    condition.split("||").any(|all| {
        all.split("&&").all(|name| {
            let name = name.trim();
            match name.strip_prefix('!') {
                Some(name) => !HOLDS.contains(&name.trim()),
                None => HOLDS.contains(&name),
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> Vec<&str> {
        // Leaked for the test: the rules outlive the preprocessed text.
        let kept: &'static str = Box::leak(preprocess(text).into_owned().into_boxed_str());
        kept.lines().filter(|line| !line.starts_with('!')).collect()
    }

    #[test]
    fn a_list_without_directives_is_not_copied() {
        let text = "||ads.example^\n! a comment\nexample.com##.ad\n";
        assert!(matches!(preprocess(text), Cow::Borrowed(_)));
    }

    #[test]
    fn only_the_branches_for_tollgate_are_kept() {
        let text = "\
always
!#if env_mobile
mobile
!#endif
!#if env_firefox
firefox
!#else
not-firefox
!#endif
!#if !ext_ubol
not-lite
!#endif
!#if cap_html_filtering
html-filtering
!#else
no-html-filtering
!#endif
!#if env_safari
safari
!#endif
!#if ext_ublock
ublock
!#endif
after
";
        assert_eq!(
            rules(text),
            [
                "always",
                "mobile",
                "not-firefox",
                "not-lite",
                "no-html-filtering",
                "ublock",
                "after"
            ]
        );
    }

    #[test]
    fn branches_nest_and_conditions_combine() {
        let text = "\
!#if env_mobile
outer
!#if env_chromium
inner-chromium
!#else
inner-other
!#endif
!#else
!#if ext_ublock
never
!#endif
!#endif
!#if env_mobile && !env_firefox
both
!#endif
!#if env_firefox || ext_ublock
either
!#endif
!#if env_firefox || env_mobile && env_chromium
neither
!#endif
";
        assert_eq!(rules(text), ["outer", "inner-other", "both", "either"]);
    }

    #[test]
    fn stray_directives_do_not_lose_rules() {
        assert_eq!(
            rules("!#endif\n!#else\nkept\n!#if env_firefox\nlost\n"),
            ["kept"]
        );
        assert_eq!(rules("!#if unknown_name\nlost\n!#endif\nkept\n"), ["kept"]);
    }
}
