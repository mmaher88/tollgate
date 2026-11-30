import Foundation
import Observation

/// What was blocked in each of the last moments, while the app was open to see it: the
/// difference between one reading of the tunnel's counters and the next. It feeds the
/// meters that show blocking as it happens, and the rings the shield sends out.
///
/// Only what the app watched is here. The totals are the tunnel's own counters, which
/// the core keeps from one start of the tunnel to the next.
@MainActor
@Observable
final class BlockPulse {
    struct Sample: Identifiable, Equatable {
        let id: Int
        var domains: Int
        var requests: Int

        var total: Int { domains + requests }
    }

    /// Two minutes of readings, one every two seconds.
    static let capacity = 60

    /// Oldest first.
    private(set) var samples: [Sample] = []
    /// Goes up with every reading in which something was blocked.
    private(set) var beats = 0

    @ObservationIgnored private var previous: TunnelStats?
    @ObservationIgnored private var previousAt = Date.distantPast
    @ObservationIgnored private var nextID = 0

    init() {
        #if DEBUG
        if Demo.scenario == .protected { showDemo() }
        #endif
    }

    /// Everything blocked in the samples kept.
    var recentTotal: Int {
        samples.reduce(0) { $0 + $1.total }
    }

    /// Takes a reading of the tunnel's counters; nil when the tunnel gave none.
    func record(_ stats: TunnelStats?) {
        #if DEBUG
        // A demo run that asked for stillness keeps the two minutes it was given.
        if Demo.still { return }
        #endif
        let now = Date()
        defer {
            previous = stats
            previousAt = now
        }
        guard let stats, let previous,
              // Another tunnel process counts from zero, and a reading after a long gap (the
              // app was in the background) is not what happened in one moment.
              stats.tunnelStartedAt == previous.tunnelStartedAt,
              now.timeIntervalSince(previousAt) < 6,
              stats.dnsBlocked >= previous.dnsBlocked, stats.httpBlocked >= previous.httpBlocked
        else { return }
        append(domains: Int(clamping: stats.dnsBlocked - previous.dnsBlocked),
               requests: Int(clamping: stats.httpBlocked - previous.httpBlocked))
    }

    /// Forgets everything: the tunnel stopped.
    func reset() {
        samples = []
        previous = nil
    }

    private func append(domains: Int, requests: Int) {
        samples.append(Sample(id: nextID, domains: domains, requests: requests))
        nextID += 1
        if samples.count > Self.capacity { samples.removeFirst(samples.count - Self.capacity) }
        if domains + requests > 0 { beats += 1 }
    }

    #if DEBUG
    /// Two minutes of traffic for a demo run, the same every time.
    private func showDemo() {
        let pattern = [0, 2, 1, 0, 0, 4, 7, 3, 1, 0, 0, 0, 2, 5, 9, 6, 2, 1, 0, 3,
                       1, 0, 0, 0, 1, 2, 0, 6, 11, 8, 4, 2, 0, 0, 1, 3, 2, 0, 0, 5,
                       3, 1, 0, 0, 2, 8, 12, 7, 3, 1, 0, 0, 1, 4, 2, 0, 3, 6, 4, 2]
        for count in pattern {
            append(domains: count - count / 3, requests: count / 3)
        }
        beats = 0
    }
    #endif
}
