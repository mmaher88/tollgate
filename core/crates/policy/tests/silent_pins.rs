//! Learning from clients that hang up on our certificate without a TLS alert: by how soon
//! after connecting they do it, how often, and whether any client trusts us for the host.

use tollgate_policy::{
    Config, Decision, GRACE_SECS, PIN_LIFETIME_SECS, PIN_RENEW_SECS, PassthroughReason, Policy,
    REFUSAL_MEMORY_SECS, REJECTION_WINDOW_SECS, RejectionKind, SHORT_PIN_SECS, SILENT_FLOOD_RATIO,
    SILENT_FLOOD_SECONDS, SILENT_FLOOD_SECS, SILENT_HELD_BACK_LOG_SECS,
    SILENT_PROMPT_FLOOD_REFUSALS, SILENT_PROMPT_FLOOD_SECONDS, SILENT_PROMPT_MS, SILENT_REFUSALS,
    TRUST_MEMORY_SECS,
};

const T0: u64 = 1_790_000_000;
/// The age of a connection that an app's certificate check hangs up, in milliseconds.
const PROMPT: u64 = 20;
/// The age of one hung up later: a lost race, a client suspended, a slow check.
const LATE: u64 = 1_500;
/// A pins file with nothing in it.
const NOTHING: &str = r#"{"version":1,"pins":[]}"#;

fn policy() -> Policy {
    Policy::new(&Config::default(), None).unwrap()
}

/// The learned pins.
fn hosts(p: &Policy) -> Vec<String> {
    p.learned_pins().into_iter().map(|(host, _)| host).collect()
}

/// Whether `host` is passed through at `now` for what its clients did.
fn passed(p: &Policy, host: &str, now: u64) -> bool {
    p.classify(host, now) == Decision::Passthrough(PassthroughReason::LearnedPin)
}

/// Late refusals of `host` at `start`, `start + 1` and `start + 2`; the last one learns.
fn three_seconds(p: &Policy, host: &str, start: u64) {
    assert!(!p.record_silent_refusal(host, LATE, start));
    assert!(!p.record_silent_refusal(host, LATE, start + 1));
    assert!(p.record_silent_refusal(host, LATE, start + 2));
}

#[test]
fn the_rules_in_numbers() {
    assert_eq!(SILENT_PROMPT_MS, 300);
    assert_eq!(GRACE_SECS, 60);
    assert_eq!(SHORT_PIN_SECS, 86_400);
    assert_eq!(PIN_LIFETIME_SECS, 2_592_000);
    assert_eq!(PIN_RENEW_SECS, 86_400);
    assert_eq!(REFUSAL_MEMORY_SECS, PIN_LIFETIME_SECS);
    assert_eq!(TRUST_MEMORY_SECS, 604_800);
    assert_eq!(SILENT_REFUSALS, 3);
    assert_eq!(REJECTION_WINDOW_SECS, 600);
    assert_eq!(SILENT_FLOOD_SECS, 60);
    assert_eq!(SILENT_FLOOD_SECONDS, 10);
    assert_eq!(SILENT_PROMPT_FLOOD_SECONDS, 3);
    assert_eq!(SILENT_PROMPT_FLOOD_REFUSALS, 10);
    assert_eq!(SILENT_FLOOD_RATIO, 5);
    assert_eq!(SILENT_HELD_BACK_LOG_SECS, 300);
}

#[test]
fn a_prompt_refusal_of_a_host_nobody_trusts_passes_it_through_for_a_minute() {
    let p = policy();
    let host = "api.pinned.example";
    assert_eq!(p.classify(host, T0), Decision::Intercept);
    assert!(p.record_silent_refusal(host, PROMPT, T0));
    // The app's retry gets through.
    assert!(passed(&p, host, T0));
    // The connections of the same moment that are refused next teach nothing more.
    assert!(!p.record_silent_refusal(host, PROMPT, T0));
    assert!(!p.record_silent_refusal("API.Pinned.Example.", PROMPT, T0 + 1));
    // It is not a learned pin yet, and after a minute it is intercepted again.
    assert!(hosts(&p).is_empty());
    assert!(passed(&p, host, T0 + GRACE_SECS - 1));
    assert_eq!(p.classify(host, T0 + GRACE_SECS), Decision::Intercept);
    // Per host, not per domain.
    assert!(!passed(&p, "www.pinned.example", T0));
    assert!(!p.record_silent_refusal("", PROMPT, T0));
}

#[test]
fn prompt_is_less_than_three_hundred_milliseconds_after_connecting() {
    let p = policy();
    assert!(!p.record_silent_refusal("slow.example", SILENT_PROMPT_MS, T0));
    assert!(!passed(&p, "slow.example", T0));
    assert!(p.record_silent_refusal("quick.example", SILENT_PROMPT_MS - 1, T0));
    assert!(passed(&p, "quick.example", T0));
}

#[test]
fn refused_again_after_its_minute_it_is_a_learned_pin_for_thirty_days() {
    let p = policy();
    let host = "api.pinned.example";
    assert!(p.record_silent_refusal(host, PROMPT, T0));
    // Refused again once the minute is over: a learned pin, for thirty days. Until
    // 2026-12-03 this gave it a day, and the app failed once more the day after.
    let second = T0 + GRACE_SECS + 5;
    assert!(p.record_silent_refusal(host, PROMPT, second));
    assert_eq!(p.learned_pins(), [(host.to_string(), second)]);
    assert!(passed(&p, host, second + SHORT_PIN_SECS));
    assert!(passed(&p, host, second + PIN_LIFETIME_SECS - 1));
    assert!(!passed(&p, host, second + PIN_LIFETIME_SECS));
    // It stays there: not used for thirty days and refused after them, it gets thirty
    // more at once.
    let third = second + PIN_LIFETIME_SECS + 10;
    assert!(p.record_silent_refusal(host, PROMPT, third));
    assert_eq!(p.learned_pins(), [(host.to_string(), third)]);
    assert!(passed(&p, host, third + PIN_LIFETIME_SECS - 1));
}

#[test]
fn the_chatgpt_app_on_the_third_of_december_fails_once_less_for_each_host() {
    // The device log of 2026-12-03, in seconds from 13:00:58. ws.chatgpt.com had been
    // refused once on a day before and was refused again; chatgpt.com was refused for the
    // first time at 13:06:46 and again at 13:40:55, which gave it a day, so that it was
    // due to fail once more the day after.
    let p = policy();
    let (socket, site) = ("ws.assistant.example", "assistant.example");
    let day = 86_400;
    assert!(p.record_silent_refusal(socket, PROMPT, T0 - day));
    assert!(p.record_silent_refusal(socket, PROMPT, T0));
    assert!(p.record_silent_refusal(site, PROMPT, T0 + 348));
    assert!(p.record_silent_refusal(site, PROMPT, T0 + 2_397));
    assert_eq!(hosts(&p), [site, socket]);
    // The app in use on each of the next sixty days: nothing is refused again.
    for days in 1..=60 {
        let now = T0 + days * day;
        for host in [socket, site] {
            let passed = Decision::Passthrough(PassthroughReason::LearnedPin);
            assert_eq!(
                p.classify_connection(host, now),
                passed,
                "{host}, day {days}"
            );
        }
    }
}

#[test]
fn a_host_is_remembered_for_thirty_days_after_its_passthrough_ran_out() {
    // An app opened for a moment, and again a month later: the second refusal still makes
    // its host a learned pin.
    let p = policy();
    let host = "api.pinned.example";
    assert!(p.record_silent_refusal(host, PROMPT, T0));
    let last = T0 + GRACE_SECS + REFUSAL_MEMORY_SECS;
    assert!(p.record_silent_refusal(host, PROMPT, last));
    assert_eq!(hosts(&p), [host]);

    // A second later it is forgotten, and starts over with a minute.
    let p = policy();
    assert!(p.record_silent_refusal(host, PROMPT, T0));
    assert!(p.record_silent_refusal(host, PROMPT, last + 1));
    assert!(hosts(&p).is_empty());
    assert!(!passed(&p, host, last + 1 + GRACE_SECS));
    assert_eq!(
        p.learned_pins_json(),
        format!(
            r#"{{"version":1,"pins":[],"records":[{{"host":"{host}","at":{},"level":1,"strong":false,"lapsed":false}}]}}"#,
            last + 1
        )
    );
}

#[test]
fn late_refusals_in_three_different_seconds_pass_it_through_for_a_day() {
    let p = policy();
    let host = "api.pinned.example";
    assert!(!p.record_silent_refusal(host, LATE, T0));
    assert!(!passed(&p, host, T0));
    assert!(!p.record_silent_refusal(host, LATE, T0 + 1));
    assert!(!passed(&p, host, T0 + 1));
    assert!(p.record_silent_refusal(host, LATE, T0 + 2));
    assert_eq!(p.learned_pins(), [(host.to_string(), T0 + 2)]);
    assert!(passed(&p, host, T0 + 2 + SHORT_PIN_SECS - 1));
    assert!(!passed(&p, host, T0 + 2 + SHORT_PIN_SECS));
    // Already passed through: nothing new.
    assert!(!p.record_silent_refusal(host, LATE, T0 + 3));
    // The same again after the day makes it thirty.
    let next = T0 + 2 + SHORT_PIN_SECS;
    three_seconds(&p, host, next);
    assert!(passed(&p, host, next + 2 + PIN_LIFETIME_SECS - 1));
    assert!(!passed(&p, host, next + 2 + PIN_LIFETIME_SECS));
}

#[test]
fn refusals_within_one_second_count_once() {
    // A client that loses a race hangs up all its connections of that moment together.
    let p = policy();
    for _ in 0..20 {
        assert!(!p.record_silent_refusal("race.example", LATE, T0));
    }
    for _ in 0..20 {
        assert!(!p.record_silent_refusal("race.example", LATE, T0 + 1));
    }
    assert!(hosts(&p).is_empty());
    assert!(!passed(&p, "race.example", T0 + 1));
    assert!(p.record_silent_refusal("race.example", LATE, T0 + 2));
}

#[test]
fn late_refusals_must_fall_within_the_window() {
    let p = policy();
    assert!(!p.record_silent_refusal("slow.example", LATE, T0));
    assert!(!p.record_silent_refusal("slow.example", LATE, T0 + 300));
    assert!(!p.record_silent_refusal("slow.example", LATE, T0 + REJECTION_WINDOW_SECS + 1));
    assert!(hosts(&p).is_empty());
    // The first one is out of the window; the second and third still count.
    assert!(p.record_silent_refusal("slow.example", LATE, T0 + REJECTION_WINDOW_SECS + 2));
}

#[test]
fn a_host_refused_in_two_seconds_per_use_is_learned_on_the_next_use() {
    // The X app's second pinned host on 2026-09-30, from the device log: refused at
    // 14:05:46 and 14:05:50 only. Counted as late refusals, the weaker kind, a second use
    // of the app within ten minutes makes three different seconds.
    let p = policy();
    let host = "upload.x.example";
    assert!(!p.record_silent_refusal(host, LATE, T0 + 46));
    assert!(!p.record_silent_refusal(host, LATE, T0 + 50));
    assert!(hosts(&p).is_empty());
    let next = T0 + 300;
    assert!(p.record_silent_refusal(host, LATE, next + 46));
    assert_eq!(hosts(&p), [host]);
}

#[test]
fn late_refusals_further_apart_than_the_window_teach_nothing() {
    let p = policy();
    let host = "upload.x.example";
    for use_of_the_app in 0..5 {
        let start = T0 + use_of_the_app * (REJECTION_WINDOW_SECS + 60);
        assert!(!p.record_silent_refusal(host, LATE, start + 46));
        assert!(!p.record_silent_refusal(host, LATE, start + 50));
    }
    assert!(hosts(&p).is_empty());
}

#[test]
fn a_trusted_handshake_keeps_the_host_from_being_learned_for_the_window() {
    let p = policy();
    let host = "www.site.example";
    p.record_intercepted_handshake(host, T0);
    // A browser's hang-ups, prompt or not, in many different seconds, a few a minute.
    for second in 1..REJECTION_WINDOW_SECS {
        if second % 13 == 0 {
            let age = if second % 2 == 0 { PROMPT } else { LATE };
            assert!(!p.record_silent_refusal(host, age, T0 + second));
        }
    }
    for at in [T0 + REJECTION_WINDOW_SECS - 1, T0 + REJECTION_WINDOW_SECS] {
        assert!(!p.record_silent_refusal(host, PROMPT, at));
    }
    assert!(hosts(&p).is_empty());
    assert!(!passed(&p, host, T0 + REJECTION_WINDOW_SECS));
    // Once nothing has trusted us for ten minutes, three different seconds are needed, as
    // for late refusals: a single prompt one is not enough for a host a client trusted.
    let later = T0 + REJECTION_WINDOW_SECS + 1;
    assert!(!p.record_silent_refusal(host, PROMPT, later));
    assert!(!passed(&p, host, later));
    assert!(!p.record_silent_refusal(host, PROMPT, later + 1));
    assert!(p.record_silent_refusal(host, PROMPT, later + 2));
    assert_eq!(hosts(&p), [host]);
}

#[test]
fn a_host_some_client_trusted_this_week_gets_no_grace_for_one_refusal() {
    let host = "www.site.example";
    let p = policy();
    p.record_intercepted_handshake(host, T0);
    assert!(!p.record_silent_refusal(host, PROMPT, T0 + TRUST_MEMORY_SECS));
    assert!(!passed(&p, host, T0 + TRUST_MEMORY_SECS));
    // A second later the handshake is forgotten.
    let p = policy();
    p.record_intercepted_handshake(host, T0);
    assert!(p.record_silent_refusal(host, PROMPT, T0 + TRUST_MEMORY_SECS + 1));
    assert!(passed(&p, host, T0 + TRUST_MEMORY_SECS + 1));
}

#[test]
fn a_trusted_handshake_forgets_pending_refusals() {
    let p = policy();
    let host = "www.site.example";
    assert!(!p.record_silent_refusal(host, LATE, T0));
    assert!(!p.record_silent_refusal(host, LATE, T0 + 1));
    p.record_intercepted_handshake(host, T0 + 1);
    assert!(!p.record_silent_refusal(host, LATE, T0 + 2));
    assert!(!p.record_silent_refusal(host, LATE, T0 + 3));
    assert!(hosts(&p).is_empty());
    // Other hosts are not affected.
    three_seconds(&p, "api.pinned.example", T0 + 4);
}

#[test]
fn a_handshake_takes_back_what_single_refusals_taught() {
    // A browser hangs up its first connection to a site it had not been to: a minute of
    // passthrough.
    let p = policy();
    let site = "www.site.example";
    assert!(p.record_silent_refusal(site, PROMPT, T0));
    // A handshake under way then, which completes during the minute, changes nothing.
    p.record_intercepted_handshake(site, T0 + 1);
    assert!(passed(&p, site, T0 + 2));
    assert_ne!(p.learned_pins_json(), NOTHING);
    // After the minute the site is intercepted again, and the browser's handshake takes
    // the refusal back.
    p.record_intercepted_handshake(site, T0 + GRACE_SECS + 10);
    assert_eq!(p.learned_pins_json(), NOTHING);

    // The same after the thirty days that two single refusals made, when nothing used
    // them.
    let p = policy();
    assert!(p.record_silent_refusal(site, PROMPT, T0));
    let second = T0 + GRACE_SECS;
    assert!(p.record_silent_refusal(site, PROMPT, second));
    assert_eq!(hosts(&p), [site]);
    p.record_intercepted_handshake(site, second + PIN_LIFETIME_SECS);
    assert_eq!(p.learned_pins_json(), NOTHING);
    // And the site, which a client trusts now, is not passed through for one refusal.
    let later = second + PIN_LIFETIME_SECS + REJECTION_WINDOW_SECS + 1;
    assert!(!p.record_silent_refusal(site, PROMPT, later));
    assert!(!passed(&p, site, later));
}

#[test]
fn a_handshake_does_not_take_back_what_dense_refusals_taught() {
    // An app pins a host that another client trusts us for: learned from refusals in three
    // different seconds, and kept although that client completes handshakes afterwards.
    let p = policy();
    let host = "graph.meta.example";
    three_seconds(&p, host, T0);
    let after = T0 + 2 + SHORT_PIN_SECS;
    p.record_intercepted_handshake(host, after);
    assert_ne!(p.learned_pins_json(), NOTHING);
    // The app's next refusals, ten minutes after that handshake, move the host up.
    let again = after + REJECTION_WINDOW_SECS + 1;
    three_seconds(&p, host, again);
    assert!(passed(&p, host, again + 2 + PIN_LIFETIME_SECS - 1));
}

#[test]
fn a_browser_that_trusts_us_is_never_learned() {
    // A browser completes handshakes for a site, and hangs up some connections early
    // (preconnects it did not need, races lost to another network). The worst moment in a
    // device log: 7 hang-ups within 2 seconds on two hosts that completed 18 and 2
    // handshakes then. Here each host has 7 hang-ups every 5 seconds for ten minutes,
    // before its handshakes of that moment, as prompt ones and as late ones.
    for age in [PROMPT, LATE] {
        let p = policy();
        for burst in 0..120 {
            let now = T0 + burst * 5;
            for (host, handshakes) in [("www.news.example", 18), ("img.news.example", 2)] {
                for _ in 0..4 {
                    p.record_silent_refusal(host, age, now);
                }
                for _ in 0..3 {
                    p.record_silent_refusal(host, age, now + 1);
                }
                for _ in 0..handshakes {
                    p.record_intercepted_handshake(host, now + 1);
                }
                // The first hang-up of all, when no client had trusted us for the site
                // yet, passes it through for a minute if it was prompt. That is all.
                let grace = age == PROMPT && now + 1 < T0 + GRACE_SECS;
                assert_eq!(passed(&p, host, now + 1), grace, "{host}, burst {burst}");
                assert!(hosts(&p).is_empty());
            }
        }
        // One that hangs up a connection every second and completes one every second.
        let start = T0 + 1_000;
        for second in 0..600 {
            let now = start + second;
            p.record_silent_refusal("api.news.example", age, now);
            p.record_intercepted_handshake("api.news.example", now);
            let grace = age == PROMPT && second < GRACE_SECS;
            assert_eq!(
                passed(&p, "api.news.example", now),
                grace,
                "second {second}"
            );
        }
        assert!(hosts(&p).is_empty());
        // Nothing is left of the minutes of grace either.
        assert_eq!(p.learned_pins_json(), NOTHING);
    }
}

#[test]
fn hosts_refused_at_the_same_time_are_each_learned() {
    // An app opens its hosts together, and so do two apps in use at once: like
    // Instagram's API hosts with the ChatGPT app's (device logs of 2026-11-28 and
    // 2026-11-29; the real ones are bundled), nine hosts on five sites within a second.
    // While refusals on four hosts within ten seconds counted as a common cause, none of
    // these could be learned.
    let apps = [
        "gateway.photos.example",
        "graph.photos.example",
        "i-fallback.photos.example",
        "i.photos.example",
        "test-gateway.photos.example",
        "ios.chat.assistant.example",
        "auth.assistant.example",
        "ab.assistant-app.example",
        "persistent.assistant-static.example",
    ];
    let p = policy();
    for host in apps {
        assert!(p.record_silent_refusal(host, PROMPT, T0), "{host}");
        assert!(passed(&p, host, T0));
    }
    let again = T0 + GRACE_SECS;
    for host in apps {
        assert!(p.record_silent_refusal(host, PROMPT, again), "{host}");
    }
    let mut sorted = apps.to_vec();
    sorted.sort_unstable();
    assert_eq!(hosts(&p), sorted);

    // The same for late refusals: every host is learned in its third second.
    let p = policy();
    for second in 0..2 {
        for host in apps {
            assert!(!p.record_silent_refusal(host, LATE, T0 + second));
        }
    }
    for host in apps {
        assert!(p.record_silent_refusal(host, LATE, T0 + 2), "{host}");
    }
    assert_eq!(hosts(&p), sorted);
}

#[test]
fn the_chatgpt_app_timeline_passes_its_hosts_through() {
    // The ChatGPT app on 2026-11-29, from the device log, under other names (the real
    // ones are bundled since). 12:11:28: its API host is learned after refusals in three
    // seconds; 12:11:36: refusals have hit four of its hosts, and the pin is taken back.
    // Now the first refusal of each host passes it through, and nothing is taken back.
    let p = policy();
    let api = "ios.chat.assistant.example";
    let others = [
        "ab.assistant-app.example",
        "auth.assistant.example",
        "persistent.assistant-static.example",
    ];
    assert!(p.record_silent_refusal(api, PROMPT, T0));
    for host in others {
        assert!(p.record_silent_refusal(host, PROMPT, T0 + 8));
    }
    for host in others.into_iter().chain([api]) {
        assert!(passed(&p, host, T0 + 9), "{host}");
    }

    // 12:13:53, when the pin had been taken back: 14 refusals of the API host in three
    // different seconds, held back since one client had completed a handshake for it a
    // second before. Ten prompt refusals in three seconds, against one handshake, are a
    // flood now.
    let p = policy();
    p.record_intercepted_handshake(api, T0);
    for _ in 0..5 {
        assert!(!p.record_silent_refusal(api, PROMPT, T0 + 1));
    }
    for _ in 0..4 {
        assert!(!p.record_silent_refusal(api, PROMPT, T0 + 2));
    }
    assert!(!passed(&p, api, T0 + 2));
    assert!(p.record_silent_refusal(api, PROMPT, T0 + 3));
    assert_eq!(p.learned_pins(), [(api.to_string(), T0 + 3)]);
    assert!(passed(&p, api, T0 + 3 + SHORT_PIN_SECS - 1));
}

#[test]
fn the_x_app_timeline_passes_its_hosts_through() {
    // The X app for iOS on 2026-09-30, from the device log, in whole seconds. Its API
    // host was refused 13 times within 5 seconds, a second host twice, and a third host,
    // which the app had trusted 7 seconds before, once. Each connection was cancelled
    // within 60 ms of the start of the app's certificate check.
    let p = policy();
    let api = "api.x.example";
    let upload = "upload.x.example";
    let media = "media.x.example";
    let start = T0 + 45;
    // The first refusal of the API host passes it through, where three seconds were
    // needed before; the twelve that followed are not refused any more.
    assert!(p.record_silent_refusal(api, PROMPT, start));
    assert!(p.record_silent_refusal(upload, PROMPT, start + 1));
    p.record_intercepted_handshake(media, start + 2);
    assert!(!p.record_silent_refusal(media, PROMPT, start + 9));
    assert!(passed(&p, api, start + 9));
    assert!(passed(&p, upload, start + 9));
    assert!(!passed(&p, media, start + 9));
    // The app in use a minute later: both become learned pins.
    for host in [api, upload] {
        assert!(p.record_silent_refusal(host, PROMPT, start + 1 + GRACE_SECS));
    }
    assert_eq!(hosts(&p), [api, upload]);
}

#[test]
fn a_wake_or_a_path_change_keeps_what_refusals_taught() {
    // A device log had 854 wakes and path changes in a day. Each used to forget the
    // pending refusals and take back the pins learned from silent refusals in the minute
    // before.
    let p = policy();
    assert!(!p.record_client_rejection("alert.example", RejectionKind::UnknownCa, T0));
    assert!(p.record_client_rejection("alert.example", RejectionKind::UnknownCa, T0 + 1));
    three_seconds(&p, "dense.example", T0);
    assert!(p.record_silent_refusal("grace.example", PROMPT, T0 + 2));
    assert!(!p.record_silent_refusal("pending.example", LATE, T0 + 2));
    assert!(!p.record_silent_refusal("pending.example", LATE, T0 + 3));
    p.on_network_change(T0 + 4);
    assert_eq!(hosts(&p), ["alert.example", "dense.example"]);
    assert!(passed(&p, "grace.example", T0 + 4));
    // The third second after the wake completes the rule.
    assert!(p.record_silent_refusal("pending.example", LATE, T0 + 5));
}

#[test]
fn what_refusals_taught_is_saved_with_its_step_and_pending_refusals_are_not() {
    let p = policy();
    assert!(p.record_silent_refusal("grace.example", PROMPT, T0));
    three_seconds(&p, "day.example", T0);
    assert!(!p.record_client_rejection("pin.example", RejectionKind::UnknownCa, T0));
    assert!(p.record_client_rejection("pin.example", RejectionKind::UnknownCa, T0 + 1));
    assert!(!p.record_silent_refusal("pending.example", LATE, T0 + 10));
    assert!(!p.record_silent_refusal("pending.example", LATE, T0 + 11));
    let json = p.learned_pins_json();
    assert_eq!(
        json,
        format!(
            concat!(
                r#"{{"version":1,"pins":[{{"host":"pin.example","learned_at":{}}}],"#,
                r#""records":[{{"host":"day.example","at":{},"level":2,"strong":true,"lapsed":false}},"#,
                r#"{{"host":"grace.example","at":{},"level":1,"strong":false,"lapsed":false}}]}}"#
            ),
            T0 + 1,
            T0 + 2,
            T0
        )
    );

    let restored = Policy::new(&Config::default(), Some(&json)).unwrap();
    assert_eq!(restored.learned_pins_json(), json);
    assert_eq!(hosts(&restored), ["day.example", "pin.example"]);
    assert!(passed(&restored, "grace.example", T0 + GRACE_SECS - 1));
    assert!(!passed(&restored, "grace.example", T0 + GRACE_SECS));
    assert!(passed(
        &restored,
        "day.example",
        T0 + 2 + SHORT_PIN_SECS - 1
    ));
    assert!(!passed(&restored, "day.example", T0 + 2 + SHORT_PIN_SECS));
    assert!(passed(
        &restored,
        "pin.example",
        T0 + 1 + PIN_LIFETIME_SECS - 1
    ));
    // The pending refusals are gone: the third second does not learn.
    assert!(!restored.record_silent_refusal("pending.example", LATE, T0 + 12));
    // The steps go on from where they were: each is a learned pin when it is refused
    // again.
    assert!(restored.record_silent_refusal("grace.example", PROMPT, T0 + GRACE_SECS));
    assert!(passed(
        &restored,
        "grace.example",
        T0 + GRACE_SECS + PIN_LIFETIME_SECS - 1
    ));
    let next = T0 + 2 + SHORT_PIN_SECS;
    assert!(restored.record_silent_refusal("day.example", PROMPT, next));
    assert!(passed(
        &restored,
        "day.example",
        next + PIN_LIFETIME_SECS - 1
    ));
}

#[test]
fn a_passthrough_that_ran_out_is_no_longer_listed_and_is_kept_for_its_memory() {
    let p = policy();
    three_seconds(&p, "day.example", T0);
    assert_eq!(hosts(&p), ["day.example"]);
    // The owner's list leaves it out as soon as its day is over.
    let over = T0 + 2 + SHORT_PIN_SECS;
    assert_eq!(
        p.learned_pins_at(over - 1),
        [("day.example".to_string(), T0 + 2)]
    );
    assert!(p.learned_pins_at(over).is_empty());
    // The policy notes it the next time a refusal is recorded, and saves it as run out.
    assert!(!p.record_silent_refusal("other.example", LATE, over));
    assert!(hosts(&p).is_empty());
    assert_eq!(
        p.learned_pins_json(),
        format!(
            r#"{{"version":1,"pins":[],"records":[{{"host":"day.example","at":{},"level":2,"strong":true,"lapsed":true}}]}}"#,
            T0 + 2
        )
    );
    // Thirty days after it ran out it is forgotten.
    let forgotten = over + REFUSAL_MEMORY_SECS + 1;
    assert!(!p.record_silent_refusal("other.example", LATE, forgotten - 1));
    assert_ne!(p.learned_pins_json(), NOTHING);
    assert!(!p.record_silent_refusal("other.example", LATE, forgotten));
    assert_eq!(p.learned_pins_json(), NOTHING);
}

#[test]
fn a_pins_file_from_before_the_steps_is_read_as_learned_pins() {
    let json = format!(r#"{{"version":1,"pins":[{{"host":"old.example","learned_at":{T0}}}]}}"#);
    let p = Policy::new(&Config::default(), Some(&json)).unwrap();
    assert_eq!(p.learned_pins(), [("old.example".to_string(), T0)]);
    assert!(passed(&p, "old.example", T0 + PIN_LIFETIME_SECS - 1));
    assert!(!passed(&p, "old.example", T0 + PIN_LIFETIME_SECS));
    assert_eq!(p.learned_pins_json(), json);
    // A record with a step that does not exist is left out; a host in both lists is a pin.
    let json = format!(
        concat!(
            r#"{{"version":1,"pins":[{{"host":"both.example","learned_at":{0}}}],"records":["#,
            r#"{{"host":"both.example","at":{0},"level":1}},"#,
            r#"{{"host":"none.example","at":{0},"level":0}},"#,
            r#"{{"host":"more.example","at":{0},"level":4}}]}}"#
        ),
        T0
    );
    let p = Policy::new(&Config::default(), Some(&json)).unwrap();
    assert_eq!(hosts(&p), ["both.example"]);
    assert!(passed(&p, "both.example", T0 + GRACE_SECS));
    assert!(!passed(&p, "none.example", T0));
    assert!(!passed(&p, "more.example", T0));
}

#[test]
fn forgetting_a_host_forgets_its_step_and_its_pending_refusals() {
    let p = policy();
    three_seconds(&p, "pinned.example", T0);
    assert!(p.record_silent_refusal("grace.example", PROMPT, T0));
    assert!(!p.record_silent_refusal("pending.example", LATE, T0 + 10));
    assert!(!p.record_silent_refusal("pending.example", LATE, T0 + 11));
    let forgotten = [
        "pinned.example".to_string(),
        "Grace.Example.".to_string(),
        "pending.example".to_string(),
    ];
    // One learned pin among them; the minute of grace is not one.
    assert_eq!(p.forget_pins(&forgotten), 1);
    assert_eq!(p.learned_pins_json(), NOTHING);
    assert!(!passed(&p, "grace.example", T0 + 12));
    assert!(!p.record_silent_refusal("pending.example", LATE, T0 + 12));
    // Forgotten hosts start over.
    assert!(p.record_silent_refusal("grace.example", PROMPT, T0 + GRACE_SECS));
    assert!(hosts(&p).is_empty());
    three_seconds(&p, "pinned.example", T0 + 20);
    assert!(!passed(&p, "pinned.example", T0 + 22 + SHORT_PIN_SECS));
}

#[test]
fn an_alert_pin_is_learned_as_before_and_no_handshake_takes_it_back() {
    let p = policy();
    let host = "api.pinned.example";
    // In its minute of grace the host is passed through, so an alert on a connection
    // from before teaches nothing; after it, two alerts make a learned pin for 30 days.
    assert!(p.record_silent_refusal(host, PROMPT, T0));
    assert!(!p.record_client_rejection(host, RejectionKind::BadCertificate, T0 + 1));
    let after = T0 + GRACE_SECS;
    assert!(!p.record_client_rejection(host, RejectionKind::BadCertificate, after));
    assert!(p.record_client_rejection(host, RejectionKind::BadCertificate, after + 1));
    assert!(passed(&p, host, after + PIN_LIFETIME_SECS));
    assert!(!passed(&p, host, after + 1 + PIN_LIFETIME_SECS));
    // Run out and remembered: another client's handshake does not take it back, and the
    // app's next refusal, ten minutes later, gets thirty days at once.
    let over = after + 1 + PIN_LIFETIME_SECS;
    p.record_intercepted_handshake(host, over);
    let again = over + REJECTION_WINDOW_SECS + 1;
    three_seconds(&p, host, again);
    assert!(passed(&p, host, again + 2 + PIN_LIFETIME_SECS - 1));
}

#[test]
fn a_minute_of_grace_keeps_what_was_pending_for_the_host() {
    // The refusal that gave the minute is one of three different seconds.
    let p = policy();
    let host = "api.pinned.example";
    assert!(p.record_silent_refusal(host, PROMPT, T0));
    assert!(!p.record_silent_refusal(host, LATE, T0 + GRACE_SECS));
    assert!(p.record_silent_refusal(host, LATE, T0 + GRACE_SECS + 1));
    // Dense refusals on top of the minute: thirty days.
    assert!(passed(&p, host, T0 + GRACE_SECS + PIN_LIFETIME_SECS));

    // A first alert before the minute still pairs with one after it.
    let p = policy();
    assert!(!p.record_client_rejection(host, RejectionKind::UnknownCa, T0));
    assert!(p.record_silent_refusal(host, PROMPT, T0 + 5));
    let after = T0 + 5 + GRACE_SECS;
    assert!(p.record_client_rejection(host, RejectionKind::UnknownCa, after));
    assert!(passed(&p, host, after + PIN_LIFETIME_SECS - 1));
}

#[test]
fn a_clock_set_back_does_not_stretch_a_passthrough_beyond_its_own_time() {
    let p = policy();
    assert!(p.record_silent_refusal("grace.example", PROMPT, T0));
    three_seconds(&p, "day.example", T0 - 2);
    // Seen from a clock that was set back: the minute of grace counts while it lies at
    // most a minute ahead, the day while it lies at most an hour ahead, as a pin does.
    assert!(passed(&p, "grace.example", T0 - GRACE_SECS));
    assert!(!passed(&p, "grace.example", T0 - GRACE_SECS - 1));
    assert!(passed(&p, "day.example", T0 - 3_600));
    assert!(!passed(&p, "day.example", T0 - 3_601));
}

#[test]
fn many_hosts_refused_once_stay_bounded() {
    let p = policy();
    assert!(!p.record_client_rejection("pin.example", RejectionKind::UnknownCa, T0));
    assert!(p.record_client_rejection("pin.example", RejectionKind::UnknownCa, T0));
    for i in 0..3_000u64 {
        assert!(p.record_silent_refusal(&format!("h{i}.example"), PROMPT, T0 + i));
    }
    let json = p.learned_pins_json();
    assert_eq!(json.matches("\"level\":1").count(), 1_024);
    // The newest are kept, the oldest dropped, and a learned pin never is.
    assert!(json.contains("\"h2999.example\""));
    assert!(!json.contains("\"h0.example\""));
    assert_eq!(hosts(&p), ["pin.example"]);
    assert!(passed(&p, "h2999.example", T0 + 2_999));
    // A learned pin is never dropped for hosts in their minute, and the ones whose minute
    // is over go before the ones still in it.
    let p = policy();
    assert!(p.record_silent_refusal("app.example", PROMPT, T0));
    assert!(p.record_silent_refusal("app.example", PROMPT, T0 + GRACE_SECS));
    for i in 0..1_025u64 {
        assert!(p.record_silent_refusal(&format!("h{i}.example"), PROMPT, T0 + 61 + i));
    }
    let end = T0 + 61 + 1_024;
    assert!(passed(&p, "app.example", end));
    assert_eq!(hosts(&p), ["app.example"]);
    assert!(passed(&p, "h1024.example", end));
    assert!(passed(&p, "h1000.example", end));
    let json = p.learned_pins_json();
    assert_eq!(json.matches("\"level\":1").count(), 1_024);
    assert!(!json.contains("\"h0.example\""));
    assert!(json.contains("\"h1.example\""));
    // Pending late refusals are bounded too, and the newest host's still count.
    let p = policy();
    for i in 0..3_000u64 {
        let host = format!("h{i}.example");
        assert!(!p.record_silent_refusal(&host, LATE, T0 + i));
        assert!(!p.record_silent_refusal(&host, LATE, T0 + i + 1));
    }
    assert!(p.record_silent_refusal("h2999.example", LATE, T0 + 3_001));
    assert_eq!(hosts(&p), ["h2999.example"]);
}
