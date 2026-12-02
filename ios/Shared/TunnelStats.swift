import Foundation

/// Counters the tunnel reports to the app. Mirrors the Rust core's `Stats` record plus a
/// few tunnel-side values; sent as JSON because the app and the extension are separate
/// processes.
///
/// The tunnel answers with two of these (`TunnelStatsReply`): what was counted since
/// counting began, which the core keeps in a file from one tunnel process to the next,
/// and what the process that answered counted itself.
struct TunnelStats: Codable, Equatable {
    var dnsQueries: UInt64 = 0
    var dnsBlocked: UInt64 = 0
    var dnsCacheHits: UInt64 = 0
    var dnsForwarded: UInt64 = 0
    var dnsFailed: UInt64 = 0
    var packetsDropped: UInt64 = 0
    var httpRequests: UInt64 = 0
    var httpBlocked: UInt64 = 0
    var connectionsIntercepted: UInt64 = 0
    var connectionsPassthrough: UInt64 = 0
    var tlsClientRejections: UInt64 = 0
    var tlsAbandonedAfterHandshake: UInt64 = 0
    /// Clients that hung up during the TLS handshake, without an alert, after the
    /// certificate reached them: how an app that pins certificates may refuse it.
    var tlsSilentRefusals: UInt64 = 0
    /// Pages that got the stylesheet and the script of cosmetic filtering.
    var cosmeticPages: UInt64 = 0
    /// Bytes the tunnel carried on connections it filters, which it decrypts and encrypts
    /// again, and on connections it passes through, which it only copies.
    var bytesIntercepted: UInt64 = 0
    var bytesPassthrough: UInt64 = 0
    /// Times the tunnel dropped its upstream and DNS connections to make them anew: each
    /// wake of the device and each change of network.
    var connectionResets: UInt64 = 0
    /// An estimate of the bytes that were not loaded because of blocking. What is never
    /// fetched cannot be measured: the core adds, for every block, what a response of its
    /// kind typically weighs. Nil from the tunnel of a build that made no estimate.
    var bytesSaved: UInt64?
    /// Processor time the tunnel process has used since it started, in milliseconds.
    var cpuMillis: UInt64 = 0
    var httpsFilteringActive = false
    var availableMemoryBytes = 0
    /// When the tunnel process that answered was created. Unlike the heartbeat file, it
    /// always comes from the process that is running, so a restart the app did not see
    /// (a jetsam kill and an on-demand restart while the app was suspended) still shows.
    var tunnelStartedAt: Date?
    /// When counting began: when the tunnel first ran, or when the counters were last
    /// reset. Usually long before `tunnelStartedAt`. Nil from a tunnel that has no engine
    /// yet, and from the tunnel of a build that did not keep its counters.
    var countingSince: Date?

    /// The processor time as "1h 02m 03s", "4m 05s" or "12s".
    var cpuTimeText: String {
        let seconds = cpuMillis / 1000
        let (h, m, s) = (seconds / 3600, seconds / 60 % 60, seconds % 60)
        if h > 0 { return String(format: "%lluh %02llum %02llus", h, m, s) }
        if m > 0 { return String(format: "%llum %02llus", m, s) }
        return "\(s)s"
    }

    /// A byte count as "1.2 GB".
    static func dataText(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }
}

/// What the tunnel answers to `TunnelCommand.stats`.
struct TunnelStatsReply: Codable {
    /// Everything counted since counting began (`TunnelStats.countingSince`). These go on
    /// when protection is turned off and on, when the app is updated and when iOS
    /// restarts the tunnel: Home shows them.
    var total: TunnelStats
    /// The same counters for the tunnel process that answered alone, since it started
    /// (`TunnelStats.tunnelStartedAt`): what Diagnostics and a problem report show, where
    /// a count is read against how long that tunnel has been running.
    var session: TunnelStats

    /// The file the core keeps the counters in, in `AppGroup.coreDirectory`. The core
    /// reads and writes it; the app only removes it, to reset the counters while no
    /// tunnel runs.
    static let fileName = "counters.json"
}
