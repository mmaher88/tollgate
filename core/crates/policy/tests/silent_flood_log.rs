//! The info lines, which the tunnel's log shows, that name a host whose silent refusals
//! the success guard holds back, a host whose silent refusal taught nothing, and a host
//! passed through for what its clients did, with the evidence and for how long. One test
//! function: the logger is process-wide, so the steps must not run in parallel.

use std::sync::Mutex;

use log::{Level, LevelFilter, Log, Metadata, Record};
use tollgate_policy::{
    Config, GRACE_SECS, PIN_RENEW_SECS, Policy, REJECTION_WINDOW_SECS, SILENT_HELD_BACK_LOG_SECS,
    SILENT_NOT_LEARNED_LOG_SECS,
};

const T0: u64 = 1_790_000_000;

/// Keeps the messages this crate logs at info level or above.
struct Capture(Mutex<Vec<String>>);

impl Log for Capture {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Info && metadata.target().starts_with("tollgate_policy")
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            self.0.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));

fn take() -> Vec<String> {
    std::mem::take(&mut *CAPTURE.0.lock().unwrap())
}

/// The age of a connection hung up later than an app's certificate check would, in
/// milliseconds, and of one hung up at once.
const LATE: u64 = 1_500;
const PROMPT: u64 = 20;

/// The line for held-back refusals of `host`.
fn held_back(
    host: &str,
    refusals: [u32; 2],
    prompt: [u32; 2],
    ago: u64,
    handshakes: u32,
) -> String {
    format!(
        "not learning a certificate pin for {host} yet: {} silent refusals in {} different \
         seconds within 60 s ({} of them prompt, in {} seconds), but a client trusted our \
         certificate for it {ago} s ago, with {handshakes} handshakes within 60 s (a flood \
         makes it a pin: 10 prompt refusals in 3 different seconds, or refusals in 10, 5 \
         times the handshakes)",
        refusals[0], refusals[1], prompt[0], prompt[1]
    )
}

/// The line for a silent refusal of `host`, `age_ms` after connecting, that taught nothing
/// since a client completed a handshake for the host `ago` seconds before.
fn trusted(host: &str, age_ms: u64, ago: u64) -> String {
    format!(
        "{host} hung up on our certificate {age_ms} ms after connecting; not learned from, \
         since a client completed a handshake with our certificate for it {ago} s ago (only a \
         flood of hang-ups passes it through then)"
    )
}

/// The line for a silent refusal of `host`, `age_ms` after connecting, that only counts
/// with others for `reason`, the `seconds`th different second of them.
fn counted(host: &str, age_ms: u64, reason: &str, seconds: usize) -> String {
    format!(
        "{host} hung up on our certificate {age_ms} ms after connecting; not passed through \
         for that alone, since {reason} (hang-ups in 3 different seconds within 600 s pass it \
         through: {seconds} so far)"
    )
}

const NOT_PROMPT: &str = "that is not prompt (under 300 ms)";
const TRUSTED_BEFORE: &str = "a client has trusted our certificate for it before";

#[test]
fn what_is_learned_and_what_is_held_back_is_logged() {
    log::set_logger(&CAPTURE).unwrap();
    log::set_max_level(LevelFilter::Debug);
    let p = Policy::new(&Config::default(), None).unwrap();

    // A browser's hang-ups of a moment on a host it trusts us for: the first is named,
    // with why it teaches nothing, and the rest are not.
    let browser = "www.news.example";
    for _ in 0..18 {
        p.record_intercepted_handshake(browser, T0);
    }
    for _ in 0..4 {
        assert!(!p.record_silent_refusal(browser, PROMPT, T0));
    }
    for _ in 0..3 {
        assert!(!p.record_silent_refusal(browser, LATE, T0 + 1));
    }
    assert_eq!(take(), [trusted(browser, PROMPT, 0)]);

    // An app that pins a host another client trusts us for: named at its first refusal,
    // and once more with the counts when its refusals fall in three different seconds
    // within a minute.
    let app = "upload.messenger.example";
    p.record_intercepted_handshake(app, T0);
    for _ in 0..5 {
        assert!(!p.record_silent_refusal(app, LATE, T0 + 10));
    }
    assert!(!p.record_silent_refusal(app, PROMPT, T0 + 11));
    assert_eq!(take(), [trusted(app, LATE, 10)]);
    assert!(!p.record_silent_refusal(app, LATE, T0 + 12));
    assert_eq!(take(), [held_back(app, [7, 3], [1, 1], 12, 1)]);
    // Not again while it goes on, short of a flood.
    for now in T0 + 12..T0 + 19 {
        assert!(!p.record_silent_refusal(app, LATE, now));
    }
    assert!(take().is_empty());
    // Another host is named on its own.
    let other = "graph.meta.example";
    p.record_intercepted_handshake(other, T0 + 20);
    for now in T0 + 20..T0 + 23 {
        assert!(!p.record_silent_refusal(other, PROMPT, now));
    }
    assert_eq!(
        take(),
        [
            trusted(other, PROMPT, 0),
            held_back(other, [3, 3], [3, 3], 2, 1)
        ]
    );

    // The app again SILENT_HELD_BACK_LOG_SECS after its line, not a second sooner.
    let again = T0 + 12 + SILENT_HELD_BACK_LOG_SECS;
    for now in again - 3..again {
        assert!(!p.record_silent_refusal(app, LATE, now));
    }
    assert!(take().is_empty());
    assert!(!p.record_silent_refusal(app, LATE, again));
    assert_eq!(take(), [held_back(app, [4, 4], [0, 0], 312, 0)]);

    // Then a flood: six more different seconds make ten.
    for now in again + 1..again + 6 {
        assert!(!p.record_silent_refusal(app, LATE, now));
    }
    assert!(p.record_silent_refusal(app, LATE, again + 6));
    assert_eq!(
        take(),
        [format!(
            "learned certificate pin for {app} after a flood of 10 silent refusals in 10 \
             different seconds within 60 s (0 of them prompt, in 0 seconds), against 0 \
             handshakes; a client trusted our certificate for it 318 s ago: passing it \
             through for 24 hours"
        )]
    );

    // An app's own host, which no client trusts: its first prompt refusal passes it
    // through for a minute, and the next after that makes it a learned pin.
    let own = "api.pinned.example";
    assert!(p.record_silent_refusal(own, PROMPT, T0));
    assert_eq!(
        take(),
        [format!(
            "{own} hung up on our certificate 20 ms after connecting, and no client has \
             trusted it for that host: passing it through for 60 s, and for longer if it \
             hangs up again after that"
        )]
    );
    let learned = T0 + GRACE_SECS;
    assert!(p.record_silent_refusal(own, PROMPT, learned));
    assert_eq!(
        take(),
        [format!(
            "learned certificate pin for {own}: it hung up on our certificate again, 20 ms \
             after connecting, once its passthrough had run out: passing it through for 30 \
             days"
        )]
    );
    // The app in use: said once a day, when the use is noted.
    p.classify_connection(own, learned + PIN_RENEW_SECS - 1);
    p.classify(own, learned + PIN_RENEW_SECS);
    assert!(take().is_empty());
    p.classify_connection(own, learned + PIN_RENEW_SECS);
    p.classify_connection(own, learned + PIN_RENEW_SECS + 1);
    assert_eq!(
        take(),
        [format!(
            "the learned certificate pin for {own} is still in use: keeping it for 30 days \
             from now"
        )]
    );

    // Late refusals in three different seconds: the first is named with why it does not
    // pass the host through by itself, the third passes it through.
    let slow = "slow.pinned.example";
    for now in T0..T0 + 2 {
        assert!(!p.record_silent_refusal(slow, LATE, now));
    }
    assert_eq!(take(), [counted(slow, LATE, NOT_PROMPT, 1)]);
    assert!(p.record_silent_refusal(slow, LATE, T0 + 2));
    assert_eq!(
        take(),
        [format!(
            "learned certificate pin for {slow} after 3 silent refusals: passing it through \
             for 24 hours"
        )]
    );

    // An app whose certificate check is slow, opened now and then: each refusal is too
    // late to pass its host through and they never fall in three seconds of ten minutes,
    // so nothing is learned. The log names the host, at most once in
    // SILENT_NOT_LEARNED_LOG_SECS.
    let bank = "api.bank.example";
    assert!(!p.record_silent_refusal(bank, 800, T0));
    assert_eq!(take(), [counted(bank, 800, NOT_PROMPT, 1)]);
    assert!(!p.record_silent_refusal(bank, 650, T0 + 30));
    assert!(take().is_empty());
    // The next time the app is opened, both are older than the window.
    let later = T0 + REJECTION_WINDOW_SECS + 31;
    assert!(later >= T0 + SILENT_NOT_LEARNED_LOG_SECS);
    assert!(!p.record_silent_refusal(bank, 900, later));
    assert_eq!(take(), [counted(bank, 900, NOT_PROMPT, 1)]);
    // Not again within the interval, which is counted from the last line.
    assert!(!p.record_silent_refusal(bank, 700, later + SILENT_NOT_LEARNED_LOG_SECS - 1));
    assert!(take().is_empty());

    // A prompt refusal of a host a client trusted us for longer ago than the guard's ten
    // minutes: it counts with others only, and the line says why.
    let shared = "cdn.shared.example";
    p.record_intercepted_handshake(shared, T0);
    let after = T0 + REJECTION_WINDOW_SECS + 1;
    assert!(!p.record_silent_refusal(shared, PROMPT, after));
    assert_eq!(take(), [counted(shared, PROMPT, TRUSTED_BEFORE, 1)]);
    // Late as well, ten minutes on.
    let last = after + SILENT_NOT_LEARNED_LOG_SECS;
    assert!(!p.record_silent_refusal(shared, LATE, last));
    let both = format!("{NOT_PROMPT}, and {TRUSTED_BEFORE}");
    assert_eq!(take(), [counted(shared, LATE, &both, 2)]);
}
