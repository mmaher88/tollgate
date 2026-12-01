#if DEBUG
import Foundation
import NetworkExtension

/// A stand-in for everything outside the app's own process: the tunnel, the network and the
/// trust store of iOS. The simulator has no packet tunnel, so without it the app's screens
/// could only be seen on a phone; with it the `screens` workflow walks through them and
/// keeps pictures (see `ios/Screens`). It exists in debug builds for the simulator only: a
/// build that goes to a device does not contain it.
///
/// Launch arguments, which UserDefaults reads as defaults:
///
///     -demo protected|off|setup    the scenario to act out
///     -demoStill YES               nothing moves on its own
enum Demo {
    enum Scenario: String, Sendable {
        /// Everything set up, protection on, traffic flowing.
        case protected
        /// Everything set up, protection turned off.
        case off
        /// A fresh install: no lists yet, the certificate not trusted, protection off.
        case setup
    }

    /// The scenario of this run; nil in a normal run, and always on a device.
    static let scenario: Scenario? = {
        #if targetEnvironment(simulator)
        return UserDefaults.standard.string(forKey: "demo").map { Scenario(rawValue: $0) ?? .protected }
        #else
        return nil
        #endif
    }()

    static var isOn: Bool { scenario != nil }

    /// Repeating animations stand still and the backdrop does not drift, so that a UI test
    /// finds the app idle, and two pictures of one screen come out the same.
    static let still = isOn && UserDefaults.standard.bool(forKey: "demoStill")

    /// Set by "Install profile" in the setup scenario: the next trust check finds the
    /// certificate trusted, as it would after the owner went through Settings.
    @MainActor static var trustOnNextCheck = false

    /// What compiling the built-in lists reports, roughly.
    static let compileReport = CompileReport(
        networkRules: 96_412, cosmeticRules: 58_730, domainEntries: 214_806,
        engineBytes: 9_400_000, domainsBytes: 2_150_000)

    /// Empties the run's directory and writes the settings its scenario starts from. Called
    /// before anything reads them.
    static func prepare() {
        #if targetEnvironment(simulator)
        guard let scenario, let directory = AppGroup.demoContainerURL else { return }
        try? FileManager.default.removeItem(at: directory)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var config = CoreConfig()
        var lists = ListSettings()
        if scenario != .setup {
            config.mitmEnabled = true
            config.allowlist = ["*.shop.example", "*.intranet.example"]
            config.passthrough = ["*.bank.example"]
            lists.custom = [CustomList(name: "Peter Lowe's list",
                                       url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts",
                                       kind: .hosts)]
            lists.myRules = "||ads.example.com^\n@@||cdn.example.org^\n"
        }
        try? config.save()
        try? lists.save()
        // The notice about Connectivity Assist is one the owner answers once. The run with
        // protection on shows Home as it is from then on, the others as it is before.
        UserDefaults.standard.set(scenario == .protected, forKey: ConnectivityAssist.noticeDismissedKey)
        #endif
    }
}

/// The tunnel of a demo run: a status that changes the way the real one does, and answers
/// to the app's commands in the tunnel's own formats, with counters that keep climbing.
@MainActor
final class DemoTunnel {
    private(set) var status: NEVPNStatus
    var onStatus: ((NEVPNStatus) -> Void)?
    var onError: ((String) -> Void)?

    private var stats = TunnelStats()
    private var events: [TunnelEvent] = []
    private var pins: [PinEntry] = []
    private var random = SplitMix(seed: 27)

    init(_ scenario: Demo.Scenario) {
        status = scenario == .protected ? .connected : .disconnected
        if scenario == .protected { seed(running: 5 * 3600 + 12 * 60) }
        let now = UInt64(Date().timeIntervalSince1970)
        if scenario != .setup {
            pins = [
                PinEntry(host: "api.streaming.example", learnedAt: now - 3 * 86_400),
                PinEntry(host: "mobile.bank.example", learnedAt: now - 9 * 86_400),
                PinEntry(host: "sync.notes.example", learnedAt: now - 20 * 3600),
            ]
        }
    }

    // MARK: - Status

    func start() async {
        guard status != .connected else { return }
        set(.connecting)
        try? await Task.sleep(nanoseconds: 1_600_000_000)
        begin()
        set(.connected)
    }

    func stop() async {
        guard status != .disconnected else { return }
        set(.disconnecting)
        try? await Task.sleep(nanoseconds: 600_000_000)
        set(.disconnected)
    }

    func restart() async {
        guard status == .connected else { return }
        set(.disconnecting)
        try? await Task.sleep(nanoseconds: 500_000_000)
        set(.disconnected)
        set(.connecting)
        try? await Task.sleep(nanoseconds: 1_100_000_000)
        begin()
        set(.connected)
    }

    private func set(_ status: NEVPNStatus) {
        self.status = status
        onStatus?(status)
    }

    // MARK: - Commands

    /// What the tunnel would answer; nil while it is not running, as when a message cannot
    /// be delivered.
    func reply(to command: TunnelCommand, payload: Data?) -> Data? {
        guard status == .connected else { return nil }
        switch command {
        case .ping:
            return Data("pong \(coreVersion())".utf8)
        case .stats:
            advance()
            // The stand-in has counted everything itself: its own figures are the totals.
            return try? JSONEncoder().encode(TunnelStatsReply(total: stats, session: stats))
        case .resetStats:
            let fresh = TunnelStats(
                bytesSaved: 0, cpuMillis: stats.cpuMillis, httpsFilteringActive: stats.httpsFilteringActive,
                availableMemoryBytes: stats.availableMemoryBytes,
                tunnelStartedAt: stats.tunnelStartedAt, countingSince: Date())
            stats = fresh
            return Data("ok".utf8)
        case .reloadLists, .clearEvents:
            if command == .clearEvents { events = [] }
            return Data("ok".utf8)
        case .events:
            return try? JSONEncoder().encode(events)
        case .pins:
            return try? JSONEncoder().encode(pins)
        case .forgetPins:
            let hosts = (payload.flatMap { try? JSONDecoder().decode([String].self, from: $0) }) ?? []
            let before = pins.count
            pins.removeAll { hosts.contains($0.host) }
            return Data("\(before - pins.count)".utf8)
        case .probeMemory:
            return Data("probing".utf8)
        }
    }

    // MARK: - Traffic

    /// A tunnel process begins: its uptime and its log start anew, and the counters go on
    /// from where they were, as the core's do from its file.
    private func begin() {
        stats.httpsFilteringActive = CoreConfig.load().mitmEnabled
        stats.availableMemoryBytes = 33_600_000
        stats.tunnelStartedAt = Date()
        stats.cpuMillis = 0
        if stats.countingSince == nil { stats.countingSince = Date() }
        if stats.bytesSaved == nil { stats.bytesSaved = 0 }
        events = []
    }

    /// The counters of a tunnel that has been running for `running` seconds and has been
    /// counting for three days, and the blocks of its last quarter of an hour.
    private func seed(running: TimeInterval) {
        stats = TunnelStats()
        stats.httpsFilteringActive = CoreConfig.load().mitmEnabled
        stats.availableMemoryBytes = 33_600_000
        stats.tunnelStartedAt = Date(timeIntervalSinceNow: -running)
        stats.countingSince = Date(timeIntervalSinceNow: -3 * 86_400)
        events = []
        stats.dnsQueries = 48_213
        stats.dnsBlocked = 9_874
        stats.dnsCacheHits = 20_112
        stats.dnsForwarded = 18_227
        stats.dnsFailed = 21
        stats.httpRequests = 31_562
        stats.httpBlocked = 2_607
        stats.cosmeticPages = 318
        stats.connectionsIntercepted = 6_240
        stats.connectionsPassthrough = 3_912
        stats.tlsClientRejections = 14
        stats.tlsSilentRefusals = 3
        stats.tlsAbandonedAfterHandshake = 58
        stats.bytesIntercepted = 412_000_000
        stats.bytesPassthrough = 1_310_000_000
        stats.bytesSaved = 46_300_000
        stats.connectionResets = 64
        stats.cpuMillis = 41_300
        // The last twenty minutes of blocks: pages loading, with quiet between them.
        var at = UInt64(Date().timeIntervalSince1970) - 3
        for _ in 0..<14 {
            for _ in 0..<Int.random(in: 2...11, using: &random) {
                events.append(block(at: at))
                at -= UInt64.random(in: 0...3, using: &random)
            }
            at -= UInt64.random(in: 20...140, using: &random)
        }
    }

    /// A little more traffic since the last time the app asked. None in a run that asked
    /// for stillness, where two pictures of one screen have to come out the same.
    private func advance() {
        guard !Demo.still else { return }
        let queries = UInt64.random(in: 0...7, using: &random)
        let requests = UInt64.random(in: 0...11, using: &random)
        stats.dnsQueries += queries
        stats.dnsForwarded += queries / 2
        stats.dnsCacheHits += queries - queries / 2
        stats.httpRequests += requests
        stats.connectionsIntercepted += requests / 4
        stats.connectionsPassthrough += requests / 6
        stats.bytesIntercepted += requests * 21_000
        stats.bytesPassthrough += requests * 48_000
        stats.cpuMillis += 3
        let blocks = Int.random(in: 0...9, using: &random) < 6 ? Int.random(in: 1...4, using: &random) : 0
        let now = UInt64(Date().timeIntervalSince1970)
        for _ in 0..<blocks {
            let event = block(at: now)
            if event.kind == .dns { stats.dnsBlocked += 1 } else { stats.httpBlocked += 1 }
            // As the core does: a lookup counts little, a request what its kind weighs.
            stats.bytesSaved = (stats.bytesSaved ?? 0) + (event.kind == .dns ? 2_000 : 9_000)
            events.insert(event, at: 0)
        }
        if events.count > 200 { events.removeLast(events.count - 200) }
    }

    private func block(at unixSecs: UInt64) -> TunnelEvent {
        let page = Self.pages[Int.random(in: 0..<Self.pages.count, using: &random)]
        if Int.random(in: 0...9, using: &random) < 6 {
            let host = Self.domains[Int.random(in: 0..<Self.domains.count, using: &random)]
            return TunnelEvent(unixSecs: unixSecs, kind: .dns, host: host, url: nil, sourceHost: nil)
        }
        let request = Self.requests[Int.random(in: 0..<Self.requests.count, using: &random)]
        return TunnelEvent(unixSecs: unixSecs, kind: .request, host: request.host,
                           url: "https://\(request.host)\(request.path)", sourceHost: page)
    }

    private static let pages = [
        "www.theverge.com", "www.nytimes.com", "www.reddit.com", "www.bbc.com",
        "www.imdb.com", "stackoverflow.com", "www.wired.com", "www.allrecipes.com",
    ]

    private static let domains = [
        "googleads.g.doubleclick.net", "app-measurement.com", "graph.instagram.com",
        "analytics.tiktok.com", "ads.pubmatic.com", "sb.scorecardresearch.com",
        "bat.bing.com", "ib.adnxs.com", "events.mixpanel.com", "api.branch.io",
        "c.amazon-adsystem.com", "firebaselogging-pa.googleapis.com", "ads.mopub.com",
        "settings.crashlytics.com", "px.ads.linkedin.com", "tr.snapchat.com",
    ]

    private static let requests: [(host: String, path: String)] = [
        ("pagead2.googlesyndication.com", "/pagead/js/adsbygoogle.js?client=ca-pub-4821"),
        ("www.google-analytics.com", "/g/collect?v=2&tid=G-7XK2&en=page_view"),
        ("cdn.taboola.com", "/libtrc/network/loader.js"),
        ("static.criteo.net", "/js/ld/publishertag.prebid.js"),
        ("securepubads.g.doubleclick.net", "/tag/js/gpt.js"),
        ("connect.facebook.net", "/en_US/fbevents.js"),
        ("widgets.outbrain.com", "/outbrain.js"),
        ("cdn.cookielaw.org", "/scripttemplates/otSDKStub.js"),
        ("script.hotjar.com", "/modules.84f3.js"),
        ("fastlane.rubiconproject.com", "/a/api/fastlane.json?account_id=11078"),
        ("c.amazon-adsystem.com", "/aax2/apstag.js"),
        ("www.googletagmanager.com", "/gtm.js?id=GTM-K4T9"),
    ]
}

/// A small generator with a seed, so that every demo run shows the same traffic.
private struct SplitMix: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
#endif
