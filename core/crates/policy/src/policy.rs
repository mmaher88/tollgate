//! The interception decision and certificate pin learning.
//!
//! A host whose clients refuse our certificate is passed through for a time. It is learned
//! in three ways, each with its own rule: a client rejects the certificate with a TLS alert
//! ([`Policy::record_client_rejection`]), a client hangs up without an alert after
//! receiving it ([`Policy::record_silent_refusal`]), or the proxy itself cannot trust the
//! upstream server ([`Policy::learn_upstream_untrusted`]).
//!
//! No rule takes back what another learned, and none forgets what a host's clients did
//! because other hosts were refused at the same time, or because the device woke: in the
//! device logs of 2026-11-28 and 2026-11-29 the rules that did so (a burst of refusals on 4
//! hosts within 10 seconds, a wake or a change of network path) took back 8 of the 14 pins
//! learned from silent refusals, every one of them a host an app pinned, and never once
//! kept a wrong pin from being learned. What guards a host instead is what its own clients
//! do: one that completes a handshake with our certificate trusts us.
//!
//! Every `now` argument is wall-clock Unix seconds (`tollgate_common::clock::unix_secs`),
//! because what is learned is saved and must survive a reboot.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

use crate::{Config, HostPattern, PolicyError, bundled_passthrough};

/// Two client rejections of the same host at most this many seconds apart make it a pin.
/// Silent refusals are counted over the same window (see [`SILENT_REFUSALS`]), and a
/// client's completed handshake guards the host for as long.
pub const REJECTION_WINDOW_SECS: u64 = 10 * 60;
/// A learned pin is kept for this long after it was learned, and one that clients' refusals
/// taught for this long after it was last used (see [`PIN_RENEW_SECS`]).
pub const PIN_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;
/// A learned pin that is used does not run out. Each time it ran out, the app that pins
/// the host failed once more before the host was learned again: a device log of 2026-12-03
/// (a problem report from build 83, "Learned pins not working again") has the ChatGPT app
/// failing four times in one afternoon, on three hosts, each of them learned before. So a
/// connection that a learned pin passes through (see [`Policy::classify_connection`]) is
/// noted as its last use, and the pin's [`PIN_LIFETIME_SECS`] count from there. A use is
/// noted only when the last one noted, or the learning, is this long ago: a host in
/// constant use changes what is saved once a day.
///
/// Only what the host's own clients taught is kept this way. A pin learned from an
/// upstream failure runs out as before, since a network that intercepts HTTPS can teach a
/// wrong one, which must not last for as long as the host is visited.
pub const PIN_RENEW_SECS: u64 = 24 * 60 * 60;
/// How long a host is passed through after the weakest evidence that an app pins it: one
/// prompt silent refusal of a host that no client has been seen to trust (see
/// [`SILENT_PROMPT_MS`]). Long enough for the app's retry, also one a person starts by
/// hand, and for the next hosts the app goes on to; short enough that a hang-up with
/// another cause costs the host's filtering for a minute. Refused again once the minute
/// is over, the host is a learned pin, passed through for [`PIN_LIFETIME_SECS`].
pub const GRACE_SECS: u64 = 60;
/// How long a host is passed through the first time refusals are dense enough to learn
/// from (see [`SILENT_REFUSALS`] and [`SILENT_FLOOD_SECS`]). Those can be a client that
/// trusts us and keeps losing a race to another network, so a day keeps an app working
/// through its use, and a wrong guess from lasting a month. Refused again once the day is
/// over, the host is a learned pin.
pub const SHORT_PIN_SECS: u64 = 24 * 60 * 60;
/// A host refused again within this long after its passthrough ran out becomes a learned
/// pin instead of starting over, so an app used for a moment every few days still gets
/// there.
pub const REFUSAL_MEMORY_SECS: u64 = PIN_LIFETIME_SECS;
/// A client's completed handshake with our certificate is remembered for this long, in
/// memory only (the names are those of the sites visited, and are not written to disk): a
/// host any client trusted in that time is not passed through for a single refusal.
pub const TRUST_MEMORY_SECS: u64 = 7 * 24 * 60 * 60;
/// Hosts with a single recent rejection that are remembered at once. Also the most hosts
/// remembered at once with pending silent refusals, with silent refusals counted for a
/// flood, with a recent successful handshake, with a recent held-back log line, and that
/// are passed through for less than a pin's lifetime or remembered after their passthrough
/// ran out.
const MAX_RECENT_REJECTIONS: usize = 1024;
/// The most hosts whose trust is remembered for [`TRUST_MEMORY_SECS`].
const MAX_TRUSTED_HOSTS: usize = 4096;
const PINS_FORMAT_VERSION: u32 = 1;
/// Upstream TLS failures on this many different hosts within [`UPSTREAM_BURST_SECS`] come
/// from the network, not the servers: a captive portal, or a filter that intercepts HTTPS.
pub const UPSTREAM_BURST_HOSTS: usize = 3;
/// See [`UPSTREAM_BURST_HOSTS`].
pub const UPSTREAM_BURST_SECS: u64 = 60;
/// After a burst, upstream failures teach nothing for this long.
pub const UPSTREAM_SUPPRESS_SECS: u64 = 10 * 60;
/// Pins learned from upstream failures this recently are dropped on a network change.
pub const UPSTREAM_RECENT_SECS: u64 = 5 * 60;

/// A silent refusal is prompt when the client hangs up on our certificate less than this
/// long after its `CONNECT` reached the proxy, time the device slept included: it looked
/// at the certificate and gave up at once, as an app's certificate check does (Messenger
/// cancelled about 9 ms after it received our leaf, the X app within 60 ms of starting
/// its check). The other known causes of a hang-up during the handshake cannot be this
/// quick. With Connectivity Assist on, iOS starts a second attempt over cellular only
/// when the attempt through the proxy is not ready after about 350 ms, and cancels the
/// proxied one when the other wins. And a client suspended in its handshake hangs up when
/// the device wakes. A hang-up later than this may be either of those, or an app whose
/// check is slow, and is learned from only under the stricter rules (see
/// [`SILENT_REFUSALS`] and [`SILENT_FLOOD_SECS`]).
pub const SILENT_PROMPT_MS: u64 = 300;
/// Silent refusals of the same host in this many different seconds, all within
/// [`REJECTION_WINDOW_SECS`], make it a pin. Refusals within one second count once: a
/// client that loses a race or is suspended hangs up all its connections of that moment
/// together, while a pinning app keeps retrying and is refused again each time (the X app
/// for iOS hung up 13 times on one host within 5 seconds, Messenger 147 times within 45).
/// The window spans several uses of an app, as the alert rule's does: a pinning app may
/// reach a second host only once or twice each time it is used (the X app hung up on its
/// second pinned host in two seconds only, 4 seconds apart), so a window of a minute would
/// never learn that host, however often the app is opened.
///
/// A client's successful handshake with our certificate for the host keeps it from being
/// learned this way for the same [`REJECTION_WINDOW_SECS`]: that client trusts us, and its
/// hang-ups have other causes. A browser can keep using one connection for minutes without
/// a new handshake, so a shorter guard would let its rare hang-ups add up over the window.
/// Only a flood of refusals overrides this guard (see [`SILENT_FLOOD_SECS`]).
pub const SILENT_REFUSALS: usize = 3;
/// Silent refusals of a host that far outnumber the handshakes clients completed with our
/// certificate for it within this many seconds are a flood: they make the host a pin
/// although a client trusted us for it within [`REJECTION_WINDOW_SECS`]. An app that pins a
/// host other clients trust us for keeps retrying and is refused every time: Messenger
/// cancelled 286 connections to one host in 39 different seconds within a minute, while
/// the Facebook app and Messenger's own notification extension completed handshakes for
/// Meta hosts about once a minute, and the success guard kept the host from being learned.
/// A browser that trusts us hangs up only the connections of a moment (a race lost, the
/// device suspended) and completes more handshakes than it hangs up. The window is short
/// so that a flood is judged against the handshakes of the same minute, not against older
/// trust.
///
/// There are two measures, either of which makes a flood, both needing at least
/// [`SILENT_FLOOD_RATIO`] times as many refusals as handshakes:
///
/// - prompt refusals (see [`SILENT_PROMPT_MS`]) in [`SILENT_PROMPT_FLOOD_SECONDS`]
///   different seconds, at least [`SILENT_PROMPT_FLOOD_REFUSALS`] of them;
/// - refusals of any kind in [`SILENT_FLOOD_SECONDS`] different seconds.
pub const SILENT_FLOOD_SECS: u64 = 60;
/// See [`SILENT_FLOOD_SECS`]. A browser's hang-ups of a moment fall within one or two
/// seconds (7 at most, within 2 seconds, in a device log), while Messenger reached 10
/// different seconds 19 seconds into its refusals.
pub const SILENT_FLOOD_SECONDS: usize = 10;
/// See [`SILENT_FLOOD_SECS`]. Prompt refusals need fewer seconds than the others, since
/// they are not lost races: three, as [`SILENT_REFUSALS`], which is one more than a
/// browser's hang-ups of a moment span. The ChatGPT app gave up before its refusals
/// reached ten different seconds, with 9 and with 14 of them in 3 seconds against one
/// handshake (device logs of 2026-11-28 and 2026-11-29), and was never learned.
pub const SILENT_PROMPT_FLOOD_SECONDS: usize = 3;
/// See [`SILENT_PROMPT_FLOOD_SECONDS`]: more than the most hang-ups a browser was seen to
/// make in a moment (7), so that those, spread over a third second, are still no flood.
pub const SILENT_PROMPT_FLOOD_REFUSALS: u32 = 10;
/// See [`SILENT_FLOOD_SECS`]. Refusals and handshakes are counted in connections. A
/// browser that mostly succeeds stays below 1, and the worst moment in the device log
/// stays below 4 even counted against the quieter host: 7 hang-ups on two hosts that
/// completed 18 and 2 handshakes. Messenger's 286 refusals met at most 2 handshakes for
/// Meta hosts within their minute, and 133 refusals by its tenth different second met 1.
pub const SILENT_FLOOD_RATIO: u32 = 5;
/// Silent refusals of a host that the success guard holds back (see [`SILENT_REFUSALS`])
/// are logged at info level, which the tunnel's log shows, once they fall in
/// [`SILENT_REFUSALS`] different seconds within [`SILENT_FLOOD_SECS`], naming the host and
/// the counts, so that the owner can find which host an app pins; at most once per host in
/// this interval.
pub const SILENT_HELD_BACK_LOG_SECS: u64 = 5 * 60;
/// A silent refusal that teaches nothing is logged at info level, which the tunnel's log
/// shows, with the host, how long after connecting it came and why it was not learned
/// from; at most once per host in this interval. Without the line nothing says which host
/// an app keeps failing on while its refusals are too slow or too few to learn from: the
/// problem report of 2026-12-04, "Instapay not working", counts one silent refusal in two
/// hours and has no line that names its host.
pub const SILENT_NOT_LEARNED_LOG_SECS: u64 = 10 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Intercept,
    Passthrough(PassthroughReason),
}

/// Why a connection is not intercepted. `NotTls`, `Capacity` and `LowMemory` are decided by
/// the proxy, never by [`Policy::classify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassthroughReason {
    MitmDisabled,
    User,
    Bundled,
    LearnedPin,
    NotTls,
    Capacity,
    LowMemory,
}

/// The TLS alerts a client sends when it rejects our certificate. Each kind counts the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionKind {
    UnknownCa,
    BadCertificate,
    CertificateUnknown,
    DecryptError,
}

/// Exact names and `*.` suffixes, matched with hash lookups on the host and its parents.
#[derive(Default)]
struct PatternSet {
    exact: HashSet<String>,
    suffix: HashSet<String>,
}

impl PatternSet {
    fn new<'a>(patterns: impl IntoIterator<Item = &'a HostPattern>) -> PatternSet {
        let mut set = PatternSet::default();
        for p in patterns {
            let target = if p.is_wildcard() {
                &mut set.suffix
            } else {
                &mut set.exact
            };
            target.insert(p.name().to_string());
        }
        set
    }

    /// `key` is a lookup key from [`lookup_key`].
    fn matches(&self, key: &str) -> bool {
        if self.exact.contains(key) {
            return true;
        }
        if self.suffix.is_empty() {
            return false;
        }
        let parents = key.match_indices('.').map(|(i, _)| &key[i + 1..]);
        std::iter::once(key)
            .chain(parents)
            .any(|s| self.suffix.contains(s))
    }
}

static BUNDLED_SET: LazyLock<PatternSet> = LazyLock::new(|| {
    let patterns: Vec<HostPattern> = bundled_passthrough()
        .iter()
        .map(|p| HostPattern::parse(p).expect("bundled patterns are valid"))
        .collect();
    PatternSet::new(&patterns)
});

/// Lowercase, one trailing dot removed, IPv6 brackets removed.
fn lookup_key(host: &str) -> String {
    let host = host.strip_suffix('.').unwrap_or(host);
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host.to_ascii_lowercase()
}

/// A time recorded up to this far in the future still counts; one further ahead was taken
/// while the wall clock was wrong and is treated as expired, so a pin learned then does not
/// outlive its lifetime by the clock error.
const CLOCK_TOLERANCE_SECS: u64 = 60 * 60;

/// Whether `at` lies at most `max_age` seconds before `now` (and not far after it).
fn within(at: u64, now: u64, max_age: u64) -> bool {
    at <= now.saturating_add(CLOCK_TOLERANCE_SECS) && now.saturating_sub(at) <= max_age
}

/// The steps of a host whose clients refuse our certificate: passed through for
/// [`GRACE_SECS`] or for [`SHORT_PIN_SECS`] by what it was first refused with, and as a
/// learned pin for [`PIN_LIFETIME_SECS`] once it is refused again after that.
const GRACE: u8 = 1;
const SHORT_PIN: u8 = 2;
const PIN: u8 = 3;

/// How long a host at `level` is passed through.
fn passthrough_secs(level: u8) -> u64 {
    match level {
        GRACE => GRACE_SECS,
        SHORT_PIN => SHORT_PIN_SECS,
        _ => PIN_LIFETIME_SECS,
    }
}

// The times as [`passthrough_time`] words them.
const _: () = assert!(GRACE_SECS == 60 && SHORT_PIN_SECS == 24 * 3600);
const _: () = assert!(PIN_LIFETIME_SECS == 30 * 24 * 3600);

/// [`passthrough_secs`] for a log line.
fn passthrough_time(level: u8) -> &'static str {
    match level {
        GRACE => "60 s",
        SHORT_PIN => "24 hours",
        _ => "30 days",
    }
}

/// What the refusals of one host have taught: it is passed through from `at` for the time
/// of its `level` (a learned pin that is used, from its last use), and remembered for
/// [`REFUSAL_MEMORY_SECS`] after that, so that the next refusal makes it a learned pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    /// [`GRACE`], [`SHORT_PIN`] or [`PIN`].
    level: u8,
    /// When it was learned, or last moved up.
    at: u64,
    /// Whether any of the evidence was strong: an alert, refusals dense enough to learn
    /// from, or an upstream the proxy cannot trust. Single prompt refusals are weak, and a
    /// client that then completes a handshake for the host takes them back.
    strong: bool,
    /// Whether the passthrough had run out when the policy last looked, which is when it
    /// stops being listed as a learned pin.
    lapsed: bool,
    /// When a client last used the passthrough of a learned pin, as far as that was noted
    /// (see [`PIN_RENEW_SECS`]); 0 while none was.
    used: u64,
    /// Whether it is a pin learned from an upstream failure, which use does not keep.
    upstream: bool,
}

impl Entry {
    /// A learned pin, as an alert makes at once.
    fn pin(at: u64) -> Entry {
        Entry {
            level: PIN,
            at,
            strong: true,
            lapsed: false,
            used: 0,
            upstream: false,
        }
    }

    /// Whether use keeps it: a learned pin that the host's own clients taught.
    fn kept_by_use(self) -> bool {
        self.level == PIN && !self.upstream
    }

    /// The time its passthrough counts from at `now`: when it was learned, or its last
    /// use where use keeps it. A use noted further ahead of the clock than
    /// [`CLOCK_TOLERANCE_SECS`] was noted while the clock was wrong, and does not count.
    fn since(self, now: u64) -> u64 {
        let used = self.used <= now.saturating_add(CLOCK_TOLERANCE_SECS);
        if self.kept_by_use() && used {
            self.at.max(self.used)
        } else {
            self.at
        }
    }

    /// Whether the host is passed through at `now`. A time ahead of the clock counts for
    /// no longer than the step itself lasts, and for [`CLOCK_TOLERANCE_SECS`] at most, so
    /// that a clock set back does not turn a minute of grace into an hour.
    fn live(self, now: u64) -> bool {
        let lasts = passthrough_secs(self.level);
        let since = self.since(now);
        let ahead = since.saturating_sub(now);
        ahead <= CLOCK_TOLERANCE_SECS.min(lasts) && now.saturating_sub(since) < lasts
    }

    /// Whether the passthrough has run out, not so long ago that it is forgotten.
    fn remembered(self, now: u64) -> bool {
        let kept = passthrough_secs(self.level).saturating_add(REFUSAL_MEMORY_SECS);
        !self.live(now) && within(self.since(now), now, kept)
    }

    /// Whether a connection passed through at `now` is to be noted as the last use (see
    /// [`PIN_RENEW_SECS`]).
    fn renews(self, now: u64) -> bool {
        self.kept_by_use() && now.saturating_sub(self.since(now)) >= PIN_RENEW_SECS
    }

    /// Whether the host is listed as a learned pin: passed through for a day or more, and
    /// not seen to have run out.
    fn listed(self) -> bool {
        self.level >= SHORT_PIN && !self.lapsed
    }
}

/// Connections of one host counted per second over the last [`SILENT_FLOOD_SECS`]:
/// (second, count), one entry for each second with any.
#[derive(Default)]
struct PerSecond(Vec<(u64, u32)>);

impl PerSecond {
    /// Counts one connection at `now`, and forgets the seconds no longer within
    /// [`SILENT_FLOOD_SECS`] of it.
    fn add(&mut self, now: u64) {
        self.0.retain(|(at, _)| within(*at, now, SILENT_FLOOD_SECS));
        match self.0.iter_mut().find(|(at, _)| *at == now) {
            Some((_, count)) => *count = count.saturating_add(1),
            None => self.0.push((now, 1)),
        }
    }

    /// The connections, and the different seconds with any, within [`SILENT_FLOOD_SECS`]
    /// of `now`.
    fn count(&self, now: u64) -> (u32, usize) {
        self.0
            .iter()
            .filter(|(at, _)| within(*at, now, SILENT_FLOOD_SECS))
            .fold((0, 0), |(connections, seconds), (_, count)| {
                (connections.saturating_add(*count), seconds + 1)
            })
    }

    /// The last second counted.
    fn last(&self) -> u64 {
        self.0.iter().map(|(at, _)| *at).max().unwrap_or(0)
    }
}

/// The handshakes clients completed with our certificate for one host.
#[derive(Default)]
struct Trusted {
    /// The time of the last one, which guards the host from silent refusals for
    /// [`REJECTION_WINDOW_SECS`].
    last: u64,
    /// Those of the last [`SILENT_FLOOD_SECS`], which a flood of silent refusals must
    /// outnumber.
    recent: PerSecond,
}

/// The silent refusals of one host within the last [`SILENT_FLOOD_SECS`].
#[derive(Default)]
struct Refusals {
    /// Every one.
    all: PerSecond,
    /// The prompt ones among them (see [`SILENT_PROMPT_MS`]).
    prompt: PerSecond,
}

/// A host's silent refusals and completed handshakes within the last [`SILENT_FLOOD_SECS`].
#[derive(Clone, Copy)]
struct FloodCounts {
    refusals: u32,
    /// The different seconds with refusals.
    seconds: usize,
    /// The prompt ones among the refusals.
    prompt: u32,
    /// The different seconds with prompt refusals.
    prompt_seconds: usize,
    handshakes: u32,
}

impl FloodCounts {
    /// Whether the refusals are a flood (see [`SILENT_FLOOD_SECS`]).
    fn is_flood(self) -> bool {
        let outnumber = |refusals: u32| {
            u64::from(refusals) >= u64::from(self.handshakes) * u64::from(SILENT_FLOOD_RATIO)
        };
        let prompt = self.prompt_seconds >= SILENT_PROMPT_FLOOD_SECONDS
            && self.prompt >= SILENT_PROMPT_FLOOD_REFUSALS
            && outnumber(self.prompt);
        prompt || (self.seconds >= SILENT_FLOOD_SECONDS && outnumber(self.refusals))
    }
}

/// Why a silent refusal taught nothing (see [`SILENT_NOT_LEARNED_LOG_SECS`]).
#[derive(Clone, Copy)]
enum NotLearned {
    /// A client completed a handshake with our certificate for the host this many seconds
    /// ago, within [`REJECTION_WINDOW_SECS`]: only a flood of refusals overrides that.
    Trusted(u64),
    /// It counts only with others, towards [`SILENT_REFUSALS`] different seconds, of which
    /// there are `seconds` now: it was not `prompt`, or a client has `trusted` us for the
    /// host within [`TRUST_MEMORY_SECS`], or both.
    Counted {
        prompt: bool,
        trusted: bool,
        seconds: usize,
    },
}

/// A pin learned from an upstream failure.
#[derive(Clone)]
struct UpstreamPin {
    host: String,
    /// When it was learned.
    at: u64,
    /// What the host's clients had taught before, which the pin replaced and taking it
    /// back restores.
    before: Option<Entry>,
}

#[derive(Default)]
struct Learning {
    /// Host to what its clients' refusals taught: whether it is passed through, for how
    /// long, and what is remembered once that has run out.
    entries: HashMap<String, Entry>,
    /// Host to the time of its last rejection that did not make it a pin.
    recent: HashMap<String, u64>,
    /// Pins learned from upstream failures in the last [`UPSTREAM_RECENT_SECS`] of this
    /// session, oldest first, so a burst or a network change can take them back. Not
    /// saved: only fresh pins are taken back.
    upstream: Vec<UpstreamPin>,
    /// Upstream failures teach nothing before this time (after a burst).
    upstream_suppressed_until: Option<u64>,
    /// Host to the different seconds of its silent refusals in the last
    /// [`REJECTION_WINDOW_SECS`], while they have not made it a pin.
    silent_pending: HashMap<String, Vec<u64>>,
    /// Host to its silent refusals in the last [`SILENT_FLOOD_SECS`], whether the success
    /// guard held them back or not, while it is not passed through, to see a flood.
    silent_flood: HashMap<String, Refusals>,
    /// Host to the handshakes clients completed with our certificate for it, kept for
    /// [`REJECTION_WINDOW_SECS`] after the last one.
    trusted: HashMap<String, Trusted>,
    /// Host to the time a client last completed a handshake with our certificate for it,
    /// kept for [`TRUST_MEMORY_SECS`]. Not saved.
    trust_memory: HashMap<String, u64>,
    /// Host to the time its held-back silent refusals were last logged, kept for
    /// [`SILENT_HELD_BACK_LOG_SECS`].
    held_back_logged: HashMap<String, u64>,
    /// Host to the time a silent refusal of it that taught nothing was last logged, kept
    /// for [`SILENT_NOT_LEARNED_LOG_SECS`].
    not_learned_logged: HashMap<String, u64>,
}

impl Learning {
    /// Forgets the hosts whose passthrough ran out longer ago than
    /// [`REFUSAL_MEMORY_SECS`], and notes which of the others have run out.
    fn forget_old(&mut self, now: u64) {
        self.entries
            .retain(|_, entry| entry.live(now) || entry.remembered(now));
        for entry in self.entries.values_mut() {
            entry.lapsed = !entry.live(now);
        }
    }

    /// Whether `host` is passed through at `now` for what its clients did.
    fn passed_through(&self, host: &str, now: u64) -> bool {
        self.entries.get(host).is_some_and(|entry| entry.live(now))
    }

    /// [`Learning::passed_through`] for a connection that is being opened, which keeps a
    /// learned pin (see [`PIN_RENEW_SECS`]).
    fn passes_through(&mut self, host: &str, now: u64) -> bool {
        let Some(entry) = self.entries.get_mut(host) else {
            return false;
        };
        if !entry.live(now) {
            return false;
        }
        if entry.renews(now) {
            log::info!(
                "the learned certificate pin for {host} is still in use: keeping it for {} \
                 from now",
                passthrough_time(PIN)
            );
            entry.used = now;
        }
        true
    }

    /// Forgets what was pending for `host`, which is being learned.
    fn settle(&mut self, host: &str) {
        self.recent.remove(host);
        self.silent_pending.remove(host);
        self.silent_flood.remove(host);
        self.upstream.retain(|pin| pin.host != host);
    }

    /// Makes `host` a learned pin at `now`, as an alert does, or an upstream failure
    /// (`upstream`).
    fn learn_pin(&mut self, host: &str, upstream: bool, now: u64) {
        self.settle(host);
        let pin = Entry {
            upstream,
            ..Entry::pin(now)
        };
        self.entries.insert(host.to_string(), pin);
    }

    /// Passes `host` through from `now` after its clients refused our certificate once
    /// more: as a learned pin when a passthrough of it that ran out is remembered, since
    /// it was refused before and again as soon as it was filtered again, and at the step
    /// `first` otherwise. Returns what it is now.
    fn strike(&mut self, host: &str, first: u8, strong: bool, now: u64) -> Entry {
        let before = self.entries.get(host).copied();
        let before = before.filter(|entry| entry.remembered(now));
        let entry = Entry {
            level: if before.is_some() { PIN } else { first },
            at: now,
            strong: strong || before.is_some_and(|entry| entry.strong),
            lapsed: false,
            used: 0,
            upstream: false,
        };
        // A single refusal passes the host through for a short time only, so what else
        // is pending for it (its refusals in other seconds, a first alert) still counts
        // when that is over.
        if strong {
            self.settle(host);
        }
        if !self.entries.contains_key(host) {
            self.make_room_for_entry(now);
        }
        self.entries.insert(host.to_string(), entry);
        entry
    }

    /// Keeps the hosts that are not passed through for a day or more (those in their
    /// minute of grace, and those remembered after their passthrough ran out) to
    /// [`MAX_RECENT_REJECTIONS`], by dropping the one that matters least: one whose
    /// passthrough ran out before one in its minute, among those the lowest step, and then
    /// the one learned longest ago. A host passed through for a day or more is never
    /// dropped.
    fn make_room_for_entry(&mut self, now: u64) {
        let minor = |entry: &Entry| entry.level < SHORT_PIN || !entry.live(now);
        if self.entries.values().filter(|entry| minor(entry)).count() < MAX_RECENT_REJECTIONS {
            return;
        }
        let least = self
            .entries
            .iter()
            .filter(|(_, entry)| minor(entry))
            .min_by_key(|(_, entry)| (entry.live(now), entry.level, entry.at))
            .map(|(host, _)| host.clone());
        if let Some(least) = least {
            self.entries.remove(&least);
        }
    }

    /// Takes back `pin` if the host's pin is still the one learned from that upstream
    /// failure, and puts back what its clients had taught before.
    fn take_back(&mut self, pin: &UpstreamPin) -> bool {
        let learned = self.entries.get(&pin.host);
        if !learned.is_some_and(|entry| entry.level == PIN && entry.at == pin.at) {
            return false;
        }
        match pin.before {
            Some(before) => self.entries.insert(pin.host.clone(), before),
            None => self.entries.remove(&pin.host),
        };
        true
    }

    /// Whether upstream failures are ignored at `now`. A suppression that lies further
    /// ahead than it can (the wall clock went back) is dropped.
    fn upstream_suppressed(&mut self, now: u64) -> bool {
        match self.upstream_suppressed_until {
            Some(until) if now < until && until - now <= UPSTREAM_SUPPRESS_SECS => true,
            _ => {
                self.upstream_suppressed_until = None;
                false
            }
        }
    }

    /// Counts a silent refusal of `host` at `now` toward a flood. Returns the host's
    /// refusals within [`SILENT_FLOOD_SECS`], this one included, with no handshakes yet.
    fn count_refusal(&mut self, host: &str, prompt: bool, now: u64) -> FloodCounts {
        if !self.silent_flood.contains_key(host) {
            make_room(
                &mut self.silent_flood,
                MAX_RECENT_REJECTIONS,
                |refusals| refusals.all.count(now).1 > 0,
                |refusals| refusals.all.last(),
            );
        }
        let counted = self.silent_flood.entry(host.to_string()).or_default();
        counted.all.add(now);
        if prompt {
            counted.prompt.add(now);
        }
        let (refusals, seconds) = counted.all.count(now);
        let (prompt, prompt_seconds) = counted.prompt.count(now);
        FloodCounts {
            refusals,
            seconds,
            prompt,
            prompt_seconds,
            handshakes: 0,
        }
    }

    /// The handshakes clients completed with our certificate for `host` within
    /// [`SILENT_FLOOD_SECS`] of `now`.
    fn recent_handshakes(&self, host: &str, now: u64) -> u32 {
        self.trusted
            .get(host)
            .map_or(0, |trusted| trusted.recent.count(now).0)
    }

    /// Whether a client completed a handshake with our certificate for `host` within
    /// [`TRUST_MEMORY_SECS`] of `now`.
    fn ever_trusted(&self, host: &str, now: u64) -> bool {
        let last = self.trust_memory.get(host);
        last.is_some_and(|at| within(*at, now, TRUST_MEMORY_SECS))
    }

    /// Logs at info level that the success guard held back the silent refusals of `host`,
    /// trusted at `trusted_at`: once they fall in [`SILENT_REFUSALS`] different seconds
    /// within [`SILENT_FLOOD_SECS`] (what would make a pin without the guard), and at most
    /// once in [`SILENT_HELD_BACK_LOG_SECS`], since a pinning app keeps being refused.
    fn log_held_back(&mut self, host: &str, counts: FloodCounts, trusted_at: u64, now: u64) {
        if counts.seconds < SILENT_REFUSALS {
            return;
        }
        let logged = self.held_back_logged.get(host).copied();
        if logged.is_some_and(|at| within(at, now, SILENT_HELD_BACK_LOG_SECS - 1)) {
            return;
        }
        if logged.is_none() {
            let fresh = |at: &u64| within(*at, now, SILENT_HELD_BACK_LOG_SECS - 1);
            make_room(
                &mut self.held_back_logged,
                MAX_RECENT_REJECTIONS,
                fresh,
                |at| *at,
            );
        }
        self.held_back_logged.insert(host.to_string(), now);
        log::info!(
            "not learning a certificate pin for {host} yet: {} silent refusals in {} different \
             seconds within {SILENT_FLOOD_SECS} s ({} of them prompt, in {} seconds), but a \
             client trusted our certificate for it {} s ago, with {} handshakes within \
             {SILENT_FLOOD_SECS} s (a flood makes it a pin: {SILENT_PROMPT_FLOOD_REFUSALS} \
             prompt refusals in {SILENT_PROMPT_FLOOD_SECONDS} different seconds, or refusals \
             in {SILENT_FLOOD_SECONDS}, {SILENT_FLOOD_RATIO} times the handshakes)",
            counts.refusals,
            counts.seconds,
            counts.prompt,
            counts.prompt_seconds,
            now.saturating_sub(trusted_at),
            counts.handshakes
        );
    }

    /// Says that a silent refusal of `host`, `age_ms` after its `CONNECT`, taught nothing,
    /// and `why`: at info level at most once per host in [`SILENT_NOT_LEARNED_LOG_SECS`],
    /// at debug level otherwise.
    fn log_not_learned(&mut self, host: &str, age_ms: u64, why: NotLearned, now: u64) {
        let line = match why {
            NotLearned::Trusted(ago) => format!(
                "{host} hung up on our certificate {age_ms} ms after connecting; not learned \
                 from, since a client completed a handshake with our certificate for it \
                 {ago} s ago (only a flood of hang-ups passes it through then)"
            ),
            NotLearned::Counted {
                prompt,
                trusted,
                seconds,
            } => {
                let slow = format!("that is not prompt (under {SILENT_PROMPT_MS} ms)");
                let known = "a client has trusted our certificate for it before";
                let reason = match (prompt, trusted) {
                    (false, true) => format!("{slow}, and {known}"),
                    (false, false) => slow,
                    (true, _) => known.to_string(),
                };
                format!(
                    "{host} hung up on our certificate {age_ms} ms after connecting; not \
                     passed through for that alone, since {reason} (hang-ups in \
                     {SILENT_REFUSALS} different seconds within {REJECTION_WINDOW_SECS} s \
                     pass it through: {seconds} so far)"
                )
            }
        };
        let fresh = |at: &u64| within(*at, now, SILENT_NOT_LEARNED_LOG_SECS - 1);
        let logged = self.not_learned_logged.get(host);
        if logged.is_some_and(fresh) {
            return log::debug!("{line}");
        }
        if logged.is_none() {
            make_room(
                &mut self.not_learned_logged,
                MAX_RECENT_REJECTIONS,
                fresh,
                |at| *at,
            );
        }
        self.not_learned_logged.insert(host.to_string(), now);
        log::info!("{line}");
    }
}

/// Makes room for one more host in `map`, which holds at most `most` hosts: when it is
/// full, keeps only the entries `fresh` accepts, then, if it is still full, drops the
/// entry whose time `last` gives is the earliest.
fn make_room<V>(
    map: &mut HashMap<String, V>,
    most: usize,
    fresh: impl Fn(&V) -> bool,
    last: impl Fn(&V) -> u64,
) {
    if map.len() < most {
        return;
    }
    map.retain(|_, value| fresh(value));
    if map.len() < most {
        return;
    }
    let oldest = map
        .iter()
        .min_by_key(|(_, value)| last(value))
        .map(|(host, _)| host.clone());
    if let Some(oldest) = oldest {
        map.remove(&oldest);
    }
}

#[derive(Serialize, Deserialize)]
struct PinsFile {
    version: u32,
    /// The learned pins in force, as they have always been saved.
    pins: Vec<PinEntry>,
    /// The other hosts the policy holds: those passed through for less than a pin's
    /// lifetime, those learned from single refusals alone, and those remembered after
    /// their passthrough ran out. A build from before the steps does not read them, so it
    /// never takes one for a learned pin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    records: Vec<RecordEntry>,
}

#[derive(Serialize, Deserialize)]
struct PinEntry {
    host: String,
    learned_at: u64,
    /// When the pin was last used, if that was noted (see [`PIN_RENEW_SECS`]). A build
    /// from before pins were kept by use does not read it, and lets the pin run out
    /// [`PIN_LIFETIME_SECS`] after it was learned.
    #[serde(default, skip_serializing_if = "is_zero")]
    used_at: u64,
    /// Whether it was learned from an upstream failure.
    #[serde(default, skip_serializing_if = "is_false")]
    upstream: bool,
}

#[derive(Serialize, Deserialize)]
struct RecordEntry {
    host: String,
    at: u64,
    level: u8,
    #[serde(default)]
    strong: bool,
    #[serde(default)]
    lapsed: bool,
    /// As in [`PinEntry`].
    #[serde(default, skip_serializing_if = "is_zero")]
    used_at: u64,
    /// As in [`PinEntry`].
    #[serde(default, skip_serializing_if = "is_false")]
    upstream: bool,
}

// The signatures serde asks of `skip_serializing_if`.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(flag: &bool) -> bool {
    !*flag
}

/// Decides per host whether the proxy intercepts. `Send + Sync`; learning state sits behind
/// a mutex.
pub struct Policy {
    mitm_enabled: bool,
    user: PatternSet,
    allowlist: PatternSet,
    learning: Mutex<Learning>,
}

impl Policy {
    /// Fails if a user passthrough or allowlist pattern is invalid. A learned pins file that cannot be
    /// read is logged and ignored: it is a cache that rebuilds itself.
    pub fn new(config: &Config, learned_pins_json: Option<&str>) -> Result<Policy, PolicyError> {
        let user = parse_patterns(&config.passthrough)?;
        let allowlist = parse_patterns(&config.allowlist)?;
        let entries = learned_pins_json.map(parse_pins).unwrap_or_default();
        Ok(Policy {
            mitm_enabled: config.mitm_enabled,
            user: PatternSet::new(&user),
            allowlist: PatternSet::new(&allowlist),
            learning: Mutex::new(Learning {
                entries,
                ..Learning::default()
            }),
        })
    }

    /// Order: MITM disabled, user passthrough, bundled passthrough, what was learned from
    /// the host's clients (a learned pin, or a shorter passthrough on the way to one),
    /// intercept.
    pub fn classify(&self, host: &str, now: u64) -> Decision {
        self.decide(host, |learning, key| learning.passed_through(key, now))
    }

    /// [`Policy::classify`] for a connection that a client is opening to `host` at `now`.
    /// One that a learned pin passes through is a use of the pin, which keeps it (see
    /// [`PIN_RENEW_SECS`]).
    pub fn classify_connection(&self, host: &str, now: u64) -> Decision {
        self.decide(host, |learning, key| learning.passes_through(key, now))
    }

    /// See [`Policy::classify`]. `learned` says whether what was learned passes the host
    /// with this lookup key through.
    fn decide(&self, host: &str, learned: impl FnOnce(&mut Learning, &str) -> bool) -> Decision {
        if !self.mitm_enabled {
            return Decision::Passthrough(PassthroughReason::MitmDisabled);
        }
        let key = lookup_key(host);
        if self.user.matches(&key) {
            return Decision::Passthrough(PassthroughReason::User);
        }
        if BUNDLED_SET.matches(&key) {
            return Decision::Passthrough(PassthroughReason::Bundled);
        }
        if learned(&mut self.lock(), &key) {
            return Decision::Passthrough(PassthroughReason::LearnedPin);
        }
        Decision::Intercept
    }

    /// Returns true when this rejection made the host a learned pin.
    pub fn record_client_rejection(&self, host: &str, kind: RejectionKind, now: u64) -> bool {
        let key = lookup_key(host);
        if key.is_empty() {
            return false;
        }
        let mut learning = self.lock();
        learning.forget_old(now);
        if learning.passed_through(&key, now) {
            return false;
        }
        match learning.recent.get(&key) {
            Some(&previous) if within(previous, now, REJECTION_WINDOW_SECS) => {
                log::info!("learned certificate pin for {key} after {kind:?}");
                learning.learn_pin(&key, false, now);
                true
            }
            _ => {
                log::debug!("client rejected our certificate for {key}: {kind:?}");
                make_room(
                    &mut learning.recent,
                    MAX_RECENT_REJECTIONS,
                    |at| within(*at, now, REJECTION_WINDOW_SECS),
                    |at| *at,
                );
                learning.recent.insert(key, now);
                false
            }
        }
    }

    /// Makes `host` a learned pin at once because the proxy's TLS client cannot talk to the
    /// upstream server: its certificate could not be verified (for example a missing
    /// intermediate, or a root that only the system trusts), it shares no protocol version
    /// or cipher suite with the proxy, or it requires a client certificate. Such a failure
    /// repeats on every connection, and the client, which can fetch intermediates, trusts
    /// the system roots and may hold the certificate, is the better judge once the
    /// connection is passed through. The pin runs out [`PIN_LIFETIME_SECS`] after it was
    /// learned, whether the host is used or not (see [`PIN_RENEW_SECS`]).
    ///
    /// When the network rather than the server presents the certificate (a captive portal
    /// before login, a filter that intercepts HTTPS), every host fails. So the host that
    /// would make [`UPSTREAM_BURST_HOSTS`] different hosts learned this way within
    /// [`UPSTREAM_BURST_SECS`] is not learned, the others from that window are taken back
    /// (pins learned from clients are kept), and upstream failures teach nothing for
    /// [`UPSTREAM_SUPPRESS_SECS`].
    ///
    /// Returns true when the host became a pin; false when it already was passed through,
    /// `host` is empty, or the failure was part of a burst.
    pub fn learn_upstream_untrusted(&self, host: &str, now: u64) -> bool {
        let key = lookup_key(host);
        if key.is_empty() {
            return false;
        }
        let mut learning = self.lock();
        learning.forget_old(now);
        if learning.passed_through(&key, now) || learning.upstream_suppressed(now) {
            return false;
        }
        learning
            .upstream
            .retain(|pin| within(pin.at, now, UPSTREAM_RECENT_SECS));
        let burst: Vec<UpstreamPin> = learning
            .upstream
            .iter()
            .filter(|pin| within(pin.at, now, UPSTREAM_BURST_SECS))
            .cloned()
            .collect();
        let hosts: HashSet<&str> = burst.iter().map(|pin| pin.host.as_str()).collect();
        if hosts.len() + 1 >= UPSTREAM_BURST_HOSTS {
            let mut taken_back = 0;
            for pin in &burst {
                if learning.take_back(pin) {
                    taken_back += 1;
                }
            }
            learning
                .upstream
                .retain(|pin| !within(pin.at, now, UPSTREAM_BURST_SECS));
            learning.upstream_suppressed_until = Some(now + UPSTREAM_SUPPRESS_SECS);
            log::info!(
                "upstream TLS failed for {UPSTREAM_BURST_HOSTS} hosts within \
                 {UPSTREAM_BURST_SECS} s, so the network probably intercepts HTTPS: took back \
                 {taken_back} learned pins, learning nothing from upstream failures for \
                 {} minutes",
                UPSTREAM_SUPPRESS_SECS / 60
            );
            return false;
        }
        // The host is not passed through, so what it holds is remembered from before.
        let before = learning.entries.get(&key).copied();
        learning.learn_pin(&key, true, now);
        learning.upstream.push(UpstreamPin {
            host: key,
            at: now,
            before,
        });
        true
    }

    /// Records that a client hung up during the TLS handshake for `host` after it was sent
    /// our certificate, without the alert [`Policy::record_client_rejection`] learns from:
    /// the connection ended, or the client sent close_notify. `age_ms` is how long before
    /// that the client's `CONNECT` reached the proxy. An app that pins certificates does
    /// this when it cancels the connection inside its certificate check (the X app for iOS
    /// does), but so does any client that gives up on a connection it no longer needs: one
    /// that lost a race to another network, was suspended, or preconnected. What tells
    /// them apart is whether anything trusts us for the host, and how soon and how often
    /// the hang-ups come:
    ///
    /// - while a client has completed a handshake with our certificate for the host in the
    ///   last [`REJECTION_WINDOW_SECS`] ([`Policy::record_intercepted_handshake`]), that
    ///   client trusts us, as browsers do, and its hang-ups have other causes: only a
    ///   flood of refusals, far more of them than handshakes within [`SILENT_FLOOD_SECS`],
    ///   passes the host through, since a pinning app that shares its host with clients
    ///   that trust us refuses every retry. Refusals the guard holds back are logged at
    ///   info level with the host and the counts (see [`SILENT_HELD_BACK_LOG_SECS`]);
    /// - otherwise refusals in [`SILENT_REFUSALS`] different seconds within
    ///   [`REJECTION_WINDOW_SECS`] pass it through;
    /// - and so does a single one that is prompt (see [`SILENT_PROMPT_MS`]) when no client
    ///   has been seen to trust us for the host at all ([`TRUST_MEMORY_SECS`]), which is
    ///   how an app's own hosts look: the app is refused once, and its retry works.
    ///
    /// The single refusal is the weakest of these, so it passes the host through for
    /// [`GRACE_SECS`] only; the others pass it through for [`SHORT_PIN_SECS`]. A host
    /// that is refused again in any of these ways after its passthrough ran out (and
    /// within [`REFUSAL_MEMORY_SECS`]) is a learned pin, passed through for
    /// [`PIN_LIFETIME_SECS`] and for as long as it is used (see [`PIN_RENEW_SECS`]): it
    /// was refused, worked while it was passed through, and was refused as soon as it was
    /// filtered again. There was a step more until 2026-12-03, a day for the second single
    /// refusal and thirty for the third, and every step is a connection that fails in the
    /// app: the device log of that day has the ChatGPT app failing on `chatgpt.com` at
    /// 13:06 and again at 13:40, with another failure due the day after. A client that
    /// completes a handshake for a host whose passthrough ran out takes back what single
    /// refusals alone had taught.
    /// A single refusal leaves what is pending for the host as it is (its refusals in
    /// other seconds, this one's too, and a first alert), so those still add up once the
    /// minute is over.
    ///
    /// Pending refusals are not saved. Returns true when this refusal made the host pass
    /// through; false when it already did, `host` is empty, or the refusal did not
    /// complete a rule.
    pub fn record_silent_refusal(&self, host: &str, age_ms: u64, now: u64) -> bool {
        let key = lookup_key(host);
        if key.is_empty() {
            return false;
        }
        let mut learning = self.lock();
        learning.forget_old(now);
        if learning.passed_through(&key, now) {
            return false;
        }
        let prompt = age_ms < SILENT_PROMPT_MS;
        let mut counts = learning.count_refusal(&key, prompt, now);
        let trusted = learning.trusted.get(&key).map(|trusted| trusted.last);
        if let Some(trusted_at) = trusted.filter(|at| within(*at, now, REJECTION_WINDOW_SECS)) {
            learning.silent_pending.remove(&key);
            counts.handshakes = learning.recent_handshakes(&key, now);
            if !counts.is_flood() {
                let ago = now.saturating_sub(trusted_at);
                learning.log_not_learned(&key, age_ms, NotLearned::Trusted(ago), now);
                learning.log_held_back(&key, counts, trusted_at, now);
                return false;
            }
            let learned = learning.strike(&key, SHORT_PIN, true, now);
            log::info!(
                "learned certificate pin for {key} after a flood of {} silent refusals in {} \
                 different seconds within {SILENT_FLOOD_SECS} s ({} of them prompt, in {} \
                 seconds), against {} handshakes; a client trusted our certificate for it {} s \
                 ago: passing it through for {}",
                counts.refusals,
                counts.seconds,
                counts.prompt,
                counts.prompt_seconds,
                counts.handshakes,
                now.saturating_sub(trusted_at),
                passthrough_time(learned.level)
            );
            return true;
        }
        if !learning.silent_pending.contains_key(&key) {
            let fresh = |seconds: &Vec<u64>| {
                seconds
                    .iter()
                    .any(|at| within(*at, now, REJECTION_WINDOW_SECS))
            };
            let last = |seconds: &Vec<u64>| seconds.iter().copied().max().unwrap_or(0);
            make_room(
                &mut learning.silent_pending,
                MAX_RECENT_REJECTIONS,
                fresh,
                last,
            );
        }
        let seconds = learning.silent_pending.entry(key.clone()).or_default();
        seconds.retain(|at| within(*at, now, REJECTION_WINDOW_SECS));
        if !seconds.contains(&now) {
            seconds.push(now);
        }
        if seconds.len() >= SILENT_REFUSALS {
            let learned = learning.strike(&key, SHORT_PIN, true, now);
            log::info!(
                "learned certificate pin for {key} after {SILENT_REFUSALS} silent refusals: \
                 passing it through for {}",
                passthrough_time(learned.level)
            );
            return true;
        }
        let trusted = learning.ever_trusted(&key, now);
        if !prompt || trusted {
            let seconds = learning.silent_pending.get(&key).map_or(0, Vec::len);
            let why = NotLearned::Counted {
                prompt,
                trusted,
                seconds,
            };
            learning.log_not_learned(&key, age_ms, why, now);
            return false;
        }
        let learned = learning.strike(&key, GRACE, false, now);
        if learned.level == GRACE {
            log::info!(
                "{key} hung up on our certificate {age_ms} ms after connecting, and no client \
                 has trusted it for that host: passing it through for {}, and for longer if it \
                 hangs up again after that",
                passthrough_time(learned.level)
            );
        } else {
            log::info!(
                "learned certificate pin for {key}: it hung up on our certificate again, \
                 {age_ms} ms after connecting, once its passthrough had run out: passing it \
                 through for {}",
                passthrough_time(learned.level)
            );
        }
        true
    }

    /// Records that a client completed a TLS handshake with our certificate for `host`, so
    /// it trusts us: silent refusals of the host teach nothing for the next
    /// [`REJECTION_WINDOW_SECS`] unless they flood it, those pending are forgotten, and a
    /// single one does not pass the host through for [`TRUST_MEMORY_SECS`] (see
    /// [`Policy::record_silent_refusal`]). The handshake is also counted for
    /// [`SILENT_FLOOD_SECS`], against a flood; the refusals counted for a flood are kept.
    /// What single refusals alone had taught about the host is taken back, once its
    /// passthrough has run out: the client that hung up then had another reason.
    pub fn record_intercepted_handshake(&self, host: &str, now: u64) {
        let key = lookup_key(host);
        if key.is_empty() {
            return;
        }
        let mut learning = self.lock();
        learning.silent_pending.remove(&key);
        let learned = learning.entries.get(&key);
        if learned.is_some_and(|entry| !entry.strong && !entry.live(now)) {
            log::debug!("a client trusts us for {key}: forgot its single refusals");
            learning.entries.remove(&key);
        }
        if !learning.trusted.contains_key(&key) {
            let fresh = |trusted: &Trusted| within(trusted.last, now, REJECTION_WINDOW_SECS);
            make_room(
                &mut learning.trusted,
                MAX_RECENT_REJECTIONS,
                fresh,
                |trusted| trusted.last,
            );
        }
        let trusted = learning.trusted.entry(key.clone()).or_default();
        trusted.last = now;
        trusted.recent.add(now);
        if !learning.trust_memory.contains_key(&key) {
            make_room(
                &mut learning.trust_memory,
                MAX_TRUSTED_HOSTS,
                |at| within(*at, now, TRUST_MEMORY_SECS),
                |at| *at,
            );
        }
        learning.trust_memory.insert(key, now);
    }

    /// Drops the pins learned from upstream failures in the last [`UPSTREAM_RECENT_SECS`]:
    /// a captive portal or filtering network may have caused them without a burst. Call it
    /// when the device wakes or the network path changes (after a portal login, or on
    /// leaving the network). A host that really needs it is learned again on its next
    /// failures. What clients' refusals taught is kept, the refusals still pending too: a
    /// device log had a wake or a path change every 35 seconds at the median (854 in a
    /// day), and what they wiped was the refusals of apps that pin.
    pub fn on_network_change(&self, now: u64) {
        let mut learning = self.lock();
        let upstream = std::mem::take(&mut learning.upstream);
        let mut dropped = 0;
        for pin in upstream {
            if within(pin.at, now, UPSTREAM_RECENT_SECS) && learning.take_back(&pin) {
                dropped += 1;
            }
        }
        if dropped > 0 {
            log::info!(
                "network changed: dropped {dropped} certificate pins learned from upstream \
                 failures in the last {} minutes",
                UPSTREAM_RECENT_SECS / 60
            );
        }
    }

    /// True when `host` matches a user allowlist pattern, so nothing for it is blocked.
    pub fn is_allowlisted(&self, host: &str) -> bool {
        let key = lookup_key(host);
        !key.is_empty() && self.allowlist.matches(&key)
    }

    /// Forgets what was learned about these hosts: learned pins, shorter passthroughs and
    /// what is remembered of them, pending single rejections and pending silent refusals
    /// (those counted for a flood too). Hosts are compared ignoring ASCII case and one
    /// trailing dot. Returns how many learned pins were removed.
    pub fn forget_pins(&self, hosts: &[String]) -> usize {
        let mut learning = self.lock();
        let mut removed = 0;
        for host in hosts {
            let key = lookup_key(host);
            if learning
                .entries
                .get(&key)
                .is_some_and(|entry| entry.listed())
            {
                log::info!("forgot learned certificate pin for {key}");
                removed += 1;
            }
            learning.entries.remove(&key);
            learning.settle(&key);
        }
        removed
    }

    /// Every learned pin as (host, learned_at unix seconds), sorted by host: the hosts
    /// passed through for [`SHORT_PIN_SECS`] or [`PIN_LIFETIME_SECS`], unless the policy
    /// has seen their time run out. A host passed through for [`GRACE_SECS`] is not one.
    pub fn learned_pins(&self) -> Vec<(String, u64)> {
        self.pins_where(|entry| entry.listed())
    }

    /// [`Policy::learned_pins`] for a list shown to the owner at `now`: the ones in force
    /// then. The time of each is when it was learned, which says nothing about how long
    /// it lasts, since a pin that is used is kept (see [`PIN_RENEW_SECS`]): what is listed
    /// is what is passed through.
    pub fn learned_pins_at(&self, now: u64) -> Vec<(String, u64)> {
        self.pins_where(|entry| entry.listed() && entry.live(now))
    }

    fn pins_where(&self, wanted: impl Fn(&Entry) -> bool) -> Vec<(String, u64)> {
        let mut pins: Vec<(String, u64)> = self
            .lock()
            .entries
            .iter()
            .filter(|(_, entry)| wanted(entry))
            .map(|(host, entry)| (host.clone(), entry.at))
            .collect();
        pins.sort();
        pins
    }

    /// `{"version":1,"pins":[{"host":"...","learned_at":...}]}`, sorted by host, with the
    /// learned pins in force. The other hosts the policy holds follow under `"records"`
    /// when there are any, each with its step, time and evidence. Either kind also has
    /// `"used_at"` once a use of it was noted, and `"upstream":true` when an upstream
    /// failure taught it.
    pub fn learned_pins_json(&self) -> String {
        let learning = self.lock();
        let mut entries: Vec<(&String, &Entry)> = learning.entries.iter().collect();
        entries.sort_by_key(|(host, _)| *host);
        let mut file = PinsFile {
            version: PINS_FORMAT_VERSION,
            pins: Vec::new(),
            records: Vec::new(),
        };
        for (host, entry) in entries {
            let host = host.clone();
            if entry.level == PIN && entry.strong && !entry.lapsed {
                file.pins.push(PinEntry {
                    host,
                    learned_at: entry.at,
                    used_at: entry.used,
                    upstream: entry.upstream,
                });
            } else {
                file.records.push(RecordEntry {
                    host,
                    at: entry.at,
                    level: entry.level,
                    strong: entry.strong,
                    lapsed: entry.lapsed,
                    used_at: entry.used,
                    upstream: entry.upstream,
                });
            }
        }
        serde_json::to_string(&file).expect("pins hold only strings and numbers")
    }

    fn lock(&self) -> MutexGuard<'_, Learning> {
        self.learning.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn parse_patterns(patterns: &[String]) -> Result<Vec<HostPattern>, PolicyError> {
    patterns.iter().map(|p| HostPattern::parse(p)).collect()
}

fn parse_pins(json: &str) -> HashMap<String, Entry> {
    match serde_json::from_str::<PinsFile>(json) {
        Ok(file) if file.version == PINS_FORMAT_VERSION => {
            let records = file
                .records
                .into_iter()
                .filter(|record| (GRACE..=PIN).contains(&record.level))
                .map(|record| {
                    // Until 2026-12-03 a second single refusal passed a host through for
                    // a day, and nothing else left this step without strong evidence.
                    // Now it makes a learned pin, and what a build from before saved is
                    // read as one, so that the host does not fail once more for it.
                    let early = record.level == SHORT_PIN && !record.strong;
                    let entry = Entry {
                        level: if early { PIN } else { record.level },
                        at: record.at,
                        strong: record.strong,
                        lapsed: record.lapsed && !early,
                        used: record.used_at,
                        upstream: record.upstream,
                    };
                    (lookup_key(&record.host), entry)
                });
            let pins = file.pins.into_iter().map(|pin| {
                let entry = Entry {
                    used: pin.used_at,
                    upstream: pin.upstream,
                    ..Entry::pin(pin.learned_at)
                };
                (lookup_key(&pin.host), entry)
            });
            // A host in both lists is a learned pin.
            records
                .chain(pins)
                .filter(|(host, _)| !host.is_empty())
                .collect()
        }
        Ok(file) => {
            log::warn!("ignoring learned pins with format version {}", file.version);
            HashMap::new()
        }
        Err(e) => {
            log::warn!("ignoring unreadable learned pins: {e}");
            HashMap::new()
        }
    }
}
