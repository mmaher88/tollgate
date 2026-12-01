//! Lock-free counters shared by dns, mitm and ffi.
//!
//! Counters are independent and only read for display, so every access is `Relaxed`.
//!
//! They do not have to start at zero: the engine sets them to what an earlier engine
//! counted ([`Stats::restore`]), so that a total outlasts the process that began it, and
//! tells what it counted itself with [`StatsSnapshot::since`].

use std::sync::atomic::{AtomicU64, Ordering};

/// Lock-free counters shared by dns, mitm and ffi.
#[derive(Default, Debug)]
pub struct Stats {
    pub dns_queries: AtomicU64,
    pub dns_blocked: AtomicU64,
    pub dns_cache_hits: AtomicU64,
    pub dns_forwarded: AtomicU64,
    pub dns_failed: AtomicU64,
    pub packets_dropped: AtomicU64,
    pub http_requests: AtomicU64,
    pub http_blocked: AtomicU64,
    pub connections_intercepted: AtomicU64,
    pub connections_passthrough: AtomicU64,
    pub tls_client_rejections: AtomicU64,
    pub tls_abandoned_after_handshake: AtomicU64,
    /// Intercepted clients that hung up during the TLS handshake, without an alert, after
    /// our certificate reached them. Pinning apps do; so do clients that no longer need
    /// the connection.
    pub tls_silent_refusals: AtomicU64,
    /// Pages that got the stylesheet and the script of cosmetic filtering.
    pub cosmetic_pages: AtomicU64,
    /// Bytes that passed between clients and the proxy, both ways, on connections the
    /// proxy intercepts: it decrypts and encrypts every one of them twice.
    pub bytes_intercepted: AtomicU64,
    /// The same on connections passed through, which the proxy only copies.
    pub bytes_passthrough: AtomicU64,
    /// Times the upstream and DNS connections were dropped to be made anew: each wake of
    /// the device and each change of network.
    pub connection_resets: AtomicU64,
    /// An estimate of the bytes that were not loaded because a request or a name was
    /// blocked. Nothing measures what was never fetched: every block adds what its kind
    /// typically weighs (see [`saved`]).
    pub bytes_saved: AtomicU64,
}

/// A copy of every counter at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub dns_queries: u64,
    pub dns_blocked: u64,
    pub dns_cache_hits: u64,
    pub dns_forwarded: u64,
    pub dns_failed: u64,
    pub packets_dropped: u64,
    pub http_requests: u64,
    pub http_blocked: u64,
    pub connections_intercepted: u64,
    pub connections_passthrough: u64,
    pub tls_client_rejections: u64,
    pub tls_abandoned_after_handshake: u64,
    pub tls_silent_refusals: u64,
    pub cosmetic_pages: u64,
    pub bytes_intercepted: u64,
    pub bytes_passthrough: u64,
    pub connection_resets: u64,
    pub bytes_saved: u64,
}

/// What a block is taken to have saved, in bytes.
///
/// A blocked request is never made, so nothing can measure what it would have loaded. The
/// figure the app shows is an estimate: each block adds what a response of its kind
/// typically weighs. The sizes are those of the median mobile page in the HTTP Archive's
/// Web Almanac of 2024 (Page Weight), its bytes of each kind divided by its requests of
/// that kind: 558 KB of JavaScript in 22 files, 73 KB of CSS in 8, 111 KB of fonts in 3,
/// 18 KB of HTML in 2. They are meant to be low rather than high:
///
/// - What a blocked script would have gone on to load (an ad script fetches the ads) is
///   not counted at all, since nothing asks for it.
/// - A blocked image counts far less than the median image (22 KB and more): the images
///   that lists block are mostly tracking pixels.
/// - A request of a kind that says nothing about size (a fetch, a beacon, an app's call)
///   counts as one small exchange.
pub mod saved {
    /// A lookup of a blocked name, by a client that looks names up itself: about half of
    /// the TLS handshake that never took place, since most names are looked up twice (for
    /// an IPv4 and for an IPv6 address). What the connection would have carried is not
    /// known and not counted.
    pub const DNS_QUERY: u64 = 2_000;

    /// A blocked request whose kind was not recorded: the requests counted before the
    /// estimate existed (see the counters file).
    pub const REQUEST_OF_UNKNOWN_KIND: u64 = 5_000;

    /// A blocked request of `kind`, one of the adblock request types that
    /// `tollgate_filter::request_type` returns.
    pub fn request(kind: &str) -> u64 {
        match kind {
            "script" => 25_000,
            "font" => 37_000,
            "stylesheet" => 9_000,
            "document" | "sub_frame" => 9_000,
            "image" => 5_000,
            // A blocked video or sound is rare, and an advertisement's is megabytes.
            "media" => 100_000,
            // xmlhttprequest, ping, websocket, object, other.
            _ => 1_000,
        }
    }
}

impl StatsSnapshot {
    /// How many counters there are.
    pub const COUNT: usize = 18;

    /// Every counter with the name it is stored under, in the order of the fields.
    pub fn named(&self) -> [(&'static str, u64); StatsSnapshot::COUNT] {
        [
            ("dns_queries", self.dns_queries),
            ("dns_blocked", self.dns_blocked),
            ("dns_cache_hits", self.dns_cache_hits),
            ("dns_forwarded", self.dns_forwarded),
            ("dns_failed", self.dns_failed),
            ("packets_dropped", self.packets_dropped),
            ("http_requests", self.http_requests),
            ("http_blocked", self.http_blocked),
            ("connections_intercepted", self.connections_intercepted),
            ("connections_passthrough", self.connections_passthrough),
            ("tls_client_rejections", self.tls_client_rejections),
            (
                "tls_abandoned_after_handshake",
                self.tls_abandoned_after_handshake,
            ),
            ("tls_silent_refusals", self.tls_silent_refusals),
            ("cosmetic_pages", self.cosmetic_pages),
            ("bytes_intercepted", self.bytes_intercepted),
            ("bytes_passthrough", self.bytes_passthrough),
            ("connection_resets", self.connection_resets),
            ("bytes_saved", self.bytes_saved),
        ]
    }

    /// The counter stored under `name`, to be written; `None` for a name that is not one
    /// of [`StatsSnapshot::named`].
    pub fn counter_mut(&mut self, name: &str) -> Option<&mut u64> {
        Some(match name {
            "dns_queries" => &mut self.dns_queries,
            "dns_blocked" => &mut self.dns_blocked,
            "dns_cache_hits" => &mut self.dns_cache_hits,
            "dns_forwarded" => &mut self.dns_forwarded,
            "dns_failed" => &mut self.dns_failed,
            "packets_dropped" => &mut self.packets_dropped,
            "http_requests" => &mut self.http_requests,
            "http_blocked" => &mut self.http_blocked,
            "connections_intercepted" => &mut self.connections_intercepted,
            "connections_passthrough" => &mut self.connections_passthrough,
            "tls_client_rejections" => &mut self.tls_client_rejections,
            "tls_abandoned_after_handshake" => &mut self.tls_abandoned_after_handshake,
            "tls_silent_refusals" => &mut self.tls_silent_refusals,
            "cosmetic_pages" => &mut self.cosmetic_pages,
            "bytes_intercepted" => &mut self.bytes_intercepted,
            "bytes_passthrough" => &mut self.bytes_passthrough,
            "connection_resets" => &mut self.connection_resets,
            "bytes_saved" => &mut self.bytes_saved,
            _ => return None,
        })
    }

    /// What was counted between `earlier` and this snapshot: every counter less what it
    /// was then, and zero where it was more (the counters were set back in between).
    pub fn since(&self, earlier: &StatsSnapshot) -> StatsSnapshot {
        let mut counted = StatsSnapshot::default();
        for ((name, now), (_, then)) in self.named().into_iter().zip(earlier.named()) {
            if let Some(counter) = counted.counter_mut(name) {
                *counter = now.saturating_sub(then);
            }
        }
        counted
    }
}

impl Stats {
    /// Every counter, in the order of [`StatsSnapshot::named`].
    fn counters(&self) -> [&AtomicU64; StatsSnapshot::COUNT] {
        [
            &self.dns_queries,
            &self.dns_blocked,
            &self.dns_cache_hits,
            &self.dns_forwarded,
            &self.dns_failed,
            &self.packets_dropped,
            &self.http_requests,
            &self.http_blocked,
            &self.connections_intercepted,
            &self.connections_passthrough,
            &self.tls_client_rejections,
            &self.tls_abandoned_after_handshake,
            &self.tls_silent_refusals,
            &self.cosmetic_pages,
            &self.bytes_intercepted,
            &self.bytes_passthrough,
            &self.connection_resets,
            &self.bytes_saved,
        ]
    }

    /// Sets every counter to what `snapshot` holds: what was counted before this process,
    /// to go on from, or all zeros to begin anew. Whatever other threads count in the
    /// same moment may be kept or lost.
    pub fn restore(&self, snapshot: &StatsSnapshot) {
        for (counter, (_, value)) in self.counters().into_iter().zip(snapshot.named()) {
            counter.store(value, Ordering::Relaxed);
        }
    }

    /// Adds one to a counter, for example `Stats::inc(&stats.dns_queries)`.
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Adds `n` to a counter of bytes.
    pub fn add(counter: &AtomicU64, n: usize) {
        counter.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    /// Adds `bytes` to the estimate of what blocking saved (see [`saved`]).
    pub fn add_saved(&self, bytes: u64) {
        self.bytes_saved.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Reads every counter. Counters are read one by one, so a snapshot taken while other
    /// threads are counting may mix values from slightly different moments.
    pub fn snapshot(&self) -> StatsSnapshot {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        StatsSnapshot {
            dns_queries: get(&self.dns_queries),
            dns_blocked: get(&self.dns_blocked),
            dns_cache_hits: get(&self.dns_cache_hits),
            dns_forwarded: get(&self.dns_forwarded),
            dns_failed: get(&self.dns_failed),
            packets_dropped: get(&self.packets_dropped),
            http_requests: get(&self.http_requests),
            http_blocked: get(&self.http_blocked),
            connections_intercepted: get(&self.connections_intercepted),
            connections_passthrough: get(&self.connections_passthrough),
            tls_client_rejections: get(&self.tls_client_rejections),
            tls_abandoned_after_handshake: get(&self.tls_abandoned_after_handshake),
            tls_silent_refusals: get(&self.tls_silent_refusals),
            cosmetic_pages: get(&self.cosmetic_pages),
            bytes_intercepted: get(&self.bytes_intercepted),
            bytes_passthrough: get(&self.bytes_passthrough),
            connection_resets: get(&self.connection_resets),
            bytes_saved: get(&self.bytes_saved),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A snapshot in which every counter differs: the first holds `base + 1`, the next
    /// `base + 2`, and so on in the order of [`StatsSnapshot::named`].
    fn numbered(base: u64) -> StatsSnapshot {
        let mut snapshot = StatsSnapshot::default();
        for (index, (name, _)) in StatsSnapshot::default().named().into_iter().enumerate() {
            *snapshot.counter_mut(name).expect("a counter of that name") = base + index as u64 + 1;
        }
        snapshot
    }

    #[test]
    fn every_counter_has_a_name_of_its_own() {
        let names: Vec<&str> = StatsSnapshot::default()
            .named()
            .iter()
            .map(|(name, _)| *name)
            .collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), StatsSnapshot::COUNT);
        // Each name writes the counter it reads: no two fields share one.
        let values: Vec<u64> = numbered(0)
            .named()
            .iter()
            .map(|(_, value)| *value)
            .collect();
        assert_eq!(
            values,
            (1..=StatsSnapshot::COUNT as u64).collect::<Vec<_>>()
        );
        assert!(
            StatsSnapshot::default()
                .counter_mut("no_such_counter")
                .is_none()
        );
    }

    #[test]
    fn restored_counters_go_on_from_what_they_were_given() {
        let stats = Stats::default();
        let before = numbered(100);
        stats.restore(&before);
        assert_eq!(stats.snapshot(), before);

        Stats::inc(&stats.dns_blocked);
        Stats::add(&stats.bytes_passthrough, 4096);
        let now = stats.snapshot();
        assert_eq!(now.dns_blocked, before.dns_blocked + 1);
        assert_eq!(now.bytes_passthrough, before.bytes_passthrough + 4096);

        let counted = now.since(&before);
        let expected = StatsSnapshot {
            dns_blocked: 1,
            bytes_passthrough: 4096,
            ..StatsSnapshot::default()
        };
        assert_eq!(counted, expected);
    }

    #[test]
    fn a_block_saves_what_its_kind_weighs() {
        // Every type `tollgate_filter::request_type` can return has a size, and the kinds
        // that carry code or type weigh more than a beacon.
        for kind in [
            "script",
            "image",
            "stylesheet",
            "font",
            "media",
            "document",
            "sub_frame",
            "xmlhttprequest",
            "ping",
            "websocket",
            "object",
            "other",
        ] {
            assert!(saved::request(kind) >= 1_000, "{kind}");
        }
        assert!(saved::request("script") > saved::request("image"));
        assert!(saved::request("image") > saved::request("xmlhttprequest"));
        assert_eq!(
            saved::request("a type of tomorrow"),
            saved::request("other")
        );

        let stats = Stats::default();
        stats.add_saved(saved::request("script"));
        stats.add_saved(saved::DNS_QUERY);
        assert_eq!(stats.snapshot().bytes_saved, 27_000);
    }

    #[test]
    fn counters_set_back_count_from_zero_and_not_below() {
        let stats = Stats::default();
        stats.restore(&numbered(100));
        let before = stats.snapshot();
        stats.restore(&StatsSnapshot::default());
        Stats::inc(&stats.http_blocked);
        assert_eq!(
            stats.snapshot().since(&before),
            StatsSnapshot::default(),
            "less than before is nothing counted, not a number wrapped around"
        );
        assert_eq!(stats.snapshot().http_blocked, 1);
    }
}
