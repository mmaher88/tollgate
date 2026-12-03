//! A learned pin that is used is kept: its thirty days count from its last use, noted once
//! a day, so that the app that pins the host does not fail again each time they run out.

use tollgate_policy::{
    Config, Decision, GRACE_SECS, PIN_LIFETIME_SECS, PIN_RENEW_SECS, PassthroughReason, Policy,
    RejectionKind, SHORT_PIN_SECS,
};

const T0: u64 = 1_790_000_000;
const DAY: u64 = 86_400;
/// The age of a connection that an app's certificate check hangs up, in milliseconds.
const PROMPT: u64 = 20;
/// The age of one hung up later.
const LATE: u64 = 1_500;
const LEARNED: Decision = Decision::Passthrough(PassthroughReason::LearnedPin);

fn policy() -> Policy {
    Policy::new(&Config::default(), None).unwrap()
}

fn restored(json: &str) -> Policy {
    Policy::new(&Config::default(), Some(json)).unwrap()
}

/// A policy with `host` learned from two single refusals, and the time it was learned.
fn pinned(host: &str) -> (Policy, u64) {
    let p = policy();
    assert!(p.record_silent_refusal(host, PROMPT, T0));
    let learned = T0 + GRACE_SECS;
    assert!(p.record_silent_refusal(host, PROMPT, learned));
    (p, learned)
}

#[test]
fn a_learned_pin_that_is_used_does_not_run_out() {
    let host = "api.pinned.example";
    let (p, learned) = pinned(host);
    // In use every twenty-nine days, for a year and more.
    let mut last = learned;
    for _ in 0..13 {
        last += 29 * DAY;
        assert_eq!(p.classify_connection(host, last), LEARNED);
    }
    assert!(last > learned + 365 * DAY);
    // It is listed, with the time it was learned.
    assert_eq!(p.learned_pins_at(last), [(host.to_string(), learned)]);
    // Thirty days from its last use.
    assert_eq!(p.classify(host, last + PIN_LIFETIME_SECS - 1), LEARNED);
    assert_eq!(
        p.classify(host, last + PIN_LIFETIME_SECS),
        Decision::Intercept
    );
    assert!(p.learned_pins_at(last + PIN_LIFETIME_SECS).is_empty());
    assert_eq!(
        p.classify_connection(host, last + PIN_LIFETIME_SECS),
        Decision::Intercept
    );
}

#[test]
fn a_pin_that_is_not_used_runs_out_thirty_days_after_it_was_learned() {
    let host = "api.pinned.example";
    let (p, learned) = pinned(host);
    // Asking is not using.
    for days in 1..30 {
        assert_eq!(p.classify(host, learned + days * DAY), LEARNED);
    }
    assert_eq!(
        p.classify_connection(host, learned + PIN_LIFETIME_SECS),
        Decision::Intercept
    );
    // Refused then, it is a learned pin again at once, from that time.
    let again = learned + PIN_LIFETIME_SECS + 5;
    assert!(p.record_silent_refusal(host, PROMPT, again));
    assert_eq!(p.learned_pins(), [(host.to_string(), again)]);
    assert_eq!(p.classify(host, again + PIN_LIFETIME_SECS - 1), LEARNED);
}

#[test]
fn a_use_is_noted_once_a_day() {
    let host = "api.pinned.example";
    let (p, learned) = pinned(host);
    let unused = p.learned_pins_json();
    // On the day it was learned its thirty days have only begun.
    assert_eq!(
        p.classify_connection(host, learned + PIN_RENEW_SECS - 1),
        LEARNED
    );
    assert_eq!(p.learned_pins_json(), unused);
    let first = learned + PIN_RENEW_SECS;
    assert_eq!(p.classify_connection(host, first), LEARNED);
    let used = p.learned_pins_json();
    assert_eq!(
        used,
        format!(
            concat!(
                r#"{{"version":1,"pins":[],"records":[{{"host":"{}","at":{},"level":3,"#,
                r#""strong":false,"lapsed":false,"used_at":{}}}]}}"#
            ),
            host, learned, first
        )
    );
    // The connections of the next day change nothing that is saved.
    for seconds in [1, 60, 3_600, PIN_RENEW_SECS - 1] {
        assert_eq!(p.classify_connection(host, first + seconds), LEARNED);
        assert_eq!(p.learned_pins_json(), used);
    }
    assert_eq!(p.classify_connection(host, first + PIN_RENEW_SECS), LEARNED);
    assert_ne!(p.learned_pins_json(), used);
}

#[test]
fn a_use_is_saved_and_read_back() {
    let host = "api.pinned.example";
    let (p, learned) = pinned(host);
    let used = learned + 20 * DAY;
    assert_eq!(p.classify_connection(host, used), LEARNED);
    let json = p.learned_pins_json();
    let p = restored(&json);
    assert_eq!(p.learned_pins_json(), json);
    // Forty-nine days after it was learned, twenty-nine after it was used.
    assert_eq!(p.classify(host, used + 29 * DAY), LEARNED);
    assert_eq!(
        p.learned_pins_at(used + 29 * DAY),
        [(host.to_string(), learned)]
    );
    assert_eq!(
        p.classify(host, used + PIN_LIFETIME_SECS),
        Decision::Intercept
    );
}

#[test]
fn a_pin_learned_from_alerts_is_kept_by_use_too() {
    let p = policy();
    let host = "api.pinned.example";
    assert!(!p.record_client_rejection(host, RejectionKind::UnknownCa, T0));
    assert!(p.record_client_rejection(host, RejectionKind::UnknownCa, T0 + 1));
    let used = T0 + 1 + 29 * DAY;
    assert_eq!(p.classify_connection(host, used), LEARNED);
    assert_eq!(
        p.learned_pins_json(),
        format!(
            r#"{{"version":1,"pins":[{{"host":"{host}","learned_at":{},"used_at":{used}}}]}}"#,
            T0 + 1
        )
    );
    assert_eq!(p.classify(host, used + PIN_LIFETIME_SECS - 1), LEARNED);
    // Its name in another spelling is the same host.
    assert_eq!(
        p.classify_connection("API.Pinned.Example.", used + 29 * DAY),
        LEARNED
    );
    assert_eq!(p.classify(host, used + 58 * DAY), LEARNED);
}

#[test]
fn a_pin_learned_from_an_upstream_failure_runs_out_although_it_is_used() {
    // A network that intercepts HTTPS can teach a wrong one, for a site in a browser.
    let p = policy();
    let site = "www.site.example";
    assert!(p.learn_upstream_untrusted(site, T0));
    let json = p.learned_pins_json();
    assert_eq!(
        json,
        format!(
            r#"{{"version":1,"pins":[{{"host":"{site}","learned_at":{T0},"upstream":true}}]}}"#
        )
    );
    for p in [p, restored(&json)] {
        for days in 1..30 {
            assert_eq!(p.classify_connection(site, T0 + days * DAY), LEARNED);
        }
        assert_eq!(p.learned_pins_json(), json);
        assert_eq!(
            p.classify_connection(site, T0 + PIN_LIFETIME_SECS),
            Decision::Intercept
        );
    }

    // A use that a file gives for such a pin does not count either.
    let with_use = format!(
        concat!(
            r#"{{"version":1,"pins":[{{"host":"{}","learned_at":{},"used_at":{},"#,
            r#""upstream":true}}]}}"#
        ),
        site,
        T0,
        T0 + 20 * DAY
    );
    let p = restored(&with_use);
    assert_eq!(
        p.classify(site, T0 + PIN_LIFETIME_SECS),
        Decision::Intercept
    );
    assert!(p.learned_pins_at(T0 + PIN_LIFETIME_SECS).is_empty());

    // What the host's own clients teach afterwards is kept by use.
    let p = restored(&json);
    let over = T0 + PIN_LIFETIME_SECS;
    assert!(p.record_silent_refusal(site, PROMPT, over));
    assert_eq!(p.classify_connection(site, over + 29 * DAY), LEARNED);
    assert_eq!(p.classify(site, over + 58 * DAY), LEARNED);
}

#[test]
fn a_minute_of_grace_and_a_day_are_not_kept_by_use() {
    // Those are the times in which a wrong guess is found out.
    let p = policy();
    assert!(p.record_silent_refusal("grace.example", PROMPT, T0));
    for now in [T0, T0 + 1, T0 + 2] {
        p.record_silent_refusal("day.example", LATE, now);
    }
    let json = p.learned_pins_json();
    for seconds in [1, 30, GRACE_SECS - 1] {
        assert_eq!(
            p.classify_connection("grace.example", T0 + seconds),
            LEARNED
        );
    }
    assert_eq!(
        p.classify_connection("grace.example", T0 + GRACE_SECS),
        Decision::Intercept
    );
    for hours in 1..24 {
        let now = T0 + 2 + hours * 3_600;
        assert_eq!(p.classify_connection("day.example", now), LEARNED);
    }
    assert_eq!(
        p.classify_connection("day.example", T0 + 2 + SHORT_PIN_SECS),
        Decision::Intercept
    );
    assert_eq!(p.learned_pins_json(), json);
}

#[test]
fn a_day_that_two_single_refusals_gave_in_an_older_build_is_read_as_a_learned_pin() {
    // What the phone held on 2026-12-03: chatgpt.com, refused twice that afternoon and
    // passed through for a day, and a host whose day had run out and been noted. Each
    // would have failed once more. A day that dense refusals gave stays a day.
    let json = format!(
        concat!(
            r#"{{"version":1,"pins":[],"records":["#,
            r#"{{"host":"app.example","at":{0},"level":2,"strong":false,"lapsed":false}},"#,
            r#"{{"host":"dense.example","at":{0},"level":2,"strong":true,"lapsed":false}},"#,
            r#"{{"host":"over.example","at":{0},"level":2,"strong":false,"lapsed":true}}]}}"#
        ),
        T0
    );
    let p = restored(&json);
    let later = T0 + SHORT_PIN_SECS + 3_600;
    assert_eq!(p.classify("app.example", later), LEARNED);
    assert_eq!(p.classify("over.example", later), LEARNED);
    assert_eq!(p.classify("dense.example", later), Decision::Intercept);
    assert_eq!(
        p.learned_pins_at(later),
        [
            ("app.example".to_string(), T0),
            ("over.example".to_string(), T0)
        ]
    );
    // And they are kept by use from then on.
    assert_eq!(p.classify_connection("app.example", T0 + 29 * DAY), LEARNED);
    assert_eq!(p.classify("app.example", T0 + 58 * DAY), LEARNED);
    assert_eq!(
        p.classify("over.example", T0 + PIN_LIFETIME_SECS),
        Decision::Intercept
    );
    // Saved as the learned pins they are now.
    assert!(p.learned_pins_json().contains(&format!(
        r#"{{"host":"over.example","at":{T0},"level":3,"strong":false,"lapsed":false}}"#
    )));
}

#[test]
fn a_use_noted_while_the_clock_was_ahead_does_not_count() {
    let host = "api.pinned.example";
    let (p, learned) = pinned(host);
    // The date set a year ahead for a moment: the pin has run out by that clock, and a
    // connection then is no use of it.
    let ahead = learned + 365 * DAY;
    assert_eq!(p.classify_connection(host, ahead), Decision::Intercept);
    assert_eq!(p.classify(host, learned + DAY), LEARNED);

    // A use that a file says was noted far ahead of the clock is left out of the count,
    // and the pin lasts as long as it would without it.
    let json = format!(
        concat!(r#"{{"version":1,"pins":[{{"host":"{}","learned_at":{},"used_at":{}}}]}}"#),
        host, learned, ahead
    );
    let p = restored(&json);
    assert_eq!(p.classify(host, learned + PIN_LIFETIME_SECS - 1), LEARNED);
    assert_eq!(
        p.classify(host, learned + PIN_LIFETIME_SECS),
        Decision::Intercept
    );
    // One noted within the hour that a clock may be off by counts.
    assert_eq!(p.classify(host, ahead - 3_600), LEARNED);
    assert_eq!(p.classify(host, ahead - 3_601), Decision::Intercept);
}

#[test]
fn forgetting_a_pin_forgets_its_use() {
    let host = "api.pinned.example";
    let (p, learned) = pinned(host);
    assert_eq!(p.classify_connection(host, learned + 20 * DAY), LEARNED);
    assert_eq!(p.forget_pins(&[host.to_string()]), 1);
    assert_eq!(p.learned_pins_json(), r#"{"version":1,"pins":[]}"#);
    assert_eq!(
        p.classify_connection(host, learned + 20 * DAY + 1),
        Decision::Intercept
    );
    // It starts over with a minute.
    assert!(p.record_silent_refusal(host, PROMPT, learned + 21 * DAY));
    assert!(p.learned_pins().is_empty());
}

#[test]
fn a_host_that_is_never_filtered_anyway_is_no_use_of_a_pin() {
    let host = "api.pinned.example";
    let (learned_first, learned) = pinned(host);
    let json = learned_first.learned_pins_json();
    let config = Config {
        passthrough: vec![host.to_string()],
        ..Config::default()
    };
    let p = Policy::new(&config, Some(&json)).unwrap();
    let user = Decision::Passthrough(PassthroughReason::User);
    assert_eq!(p.classify_connection(host, learned + 20 * DAY), user);
    assert_eq!(p.learned_pins_json(), json);
}
