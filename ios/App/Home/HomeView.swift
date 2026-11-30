import NetworkExtension
import SwiftUI

/// Where the Home screen can lead.
enum HomeRoute: Hashable {
    case diagnostics
}

/// The Home screen: the shield and the power button on the aurora, and under them, on glass,
/// what the tunnel has done since it started and what filtering stands on. On an iPhone it
/// is one column that scrolls; with more room the shield lies beside its words, and with a
/// lot of it the shield stays in a column of its own while the tiles scroll beside it.
struct HomeView: View {
    @EnvironmentObject private var tunnel: TunnelController
    @EnvironmentObject private var lists: ListUpdater
    @EnvironmentObject private var certificate: CertificateManager
    @Environment(FilteringModel.self) private var filtering
    @Environment(BlockPulse.self) private var pulse
    @Environment(AppRouter.self) private var router
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @AppStorage(ConnectivityAssist.noticeDismissedKey) private var connectivityAssistNoticeDismissed = false
    @Namespace private var namespace
    /// The width the screen has to lay itself out in; 0 until it is known.
    @State private var width: CGFloat = 0
    /// True once the shield has scrolled out of sight, when the bar says what it said.
    @State private var heroPassed = false

    private enum Arrangement {
        case column
        case banner
        case sideBySide
    }

    private var arrangement: Arrangement {
        if width >= 1000 { return .sideBySide }
        if width >= 700 { return .banner }
        return .column
    }

    private var summary: ProtectionSummary {
        ProtectionSummary(tunnel: tunnel, lists: lists)
    }

    /// Whether the bar repeats what the shield says: once the shield has scrolled away, and
    /// never where it has a column of its own and stays in sight.
    private var barShowsSummary: Bool {
        heroPassed && arrangement != .sideBySide
    }

    var body: some View {
        @Bindable var router = router
        NavigationStack(path: $router.homePath) {
            ZStack {
                // The room there is, taken from a view that has nothing else to do. The
                // layout's own width cannot be asked: it follows from the answer. Beside the
                // shield's column, 0.36 of the width, the tiles got the rest rounded to a
                // whole pixel, the two together came out a fiftieth of a point wider than
                // the screen, the shield's column grew to 0.36 of that, and so on without
                // end: an iPad never drew its first frame.
                Color.clear
                    .onGeometryChange(for: CGFloat.self) { proxy in
                        proxy.size.width.rounded()
                    } action: { newWidth in
                        width = newWidth
                    }
                // Nothing is laid out before the width is known, so that an iPad does not
                // show the iPhone's column for one frame.
                if width > 0 { layout }
            }
            // Before the background, which has to see the real appearance to choose
            // between its day and its night.
            .onAurora()
            .background {
                Aurora(energy: energy)
                    .animation(.smooth(duration: 1.4), value: energy)
                    .ignoresSafeArea()
            }
            .navigationTitle("Home")
            .toolbarTitleDisplayMode(.inline)
            .toolbar { toolbarItems }
            // The bar, and the status bar with it, stand on the aurora like everything else
            // on this screen: light on dark in either appearance.
            .toolbarColorScheme(.dark, for: .navigationBar)
            // At launch, and again whenever Home comes back into sight: a tunnel
            // configuration or a certificate that could not be loaded is tried again, and
            // changes to the lists made in Settings and not applied there are applied.
            .task {
                await tunnel.load()
                await certificate.prepare()
                filtering.enforceTrust()
                AppModel.shared.startRefreshIfNeeded()
                await tunnel.applyPendingListUpdate()
            }
            .navigationDestination(for: HomeRoute.self) { route in
                switch route {
                case .diagnostics:
                    DiagnosticsView()
                        .navigationTransition(.zoom(sourceID: HomeRoute.diagnostics, in: namespace))
                }
            }
        }
    }

    /// How lit the aurora is.
    private var energy: Double {
        switch summary.shield {
        case .on: 1
        case .working: 0.5
        case .off: 0
        }
    }

    // MARK: - Layout

    @ViewBuilder
    private var layout: some View {
        switch arrangement {
        case .column:
            ScrollView {
                VStack(spacing: 26) {
                    // A little over half the width: imposing on a large phone, and on a small
                    // one still leaving the first tile in sight.
                    HomeHero(arrangement: .stacked, shieldWidth: min(250, max(168, width * 0.56)))
                        .padding(.top, 14)
                    // At the largest text sizes a tile needs the whole width.
                    board(columns: dynamicTypeSize.isAccessibilitySize ? 1 : 2)
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 28)
            }
            .onScrollGeometryChange(for: Bool.self) { geometry in
                geometry.contentOffset.y + geometry.contentInsets.top > 300
            } action: { _, passed in
                heroPassed = passed
            }
        case .banner:
            ScrollView {
                VStack(spacing: 28) {
                    HomeHero(arrangement: .banner, shieldWidth: 168)
                        .padding(.top, 18)
                    // Four tiles to a row need about 190 points each.
                    board(columns: min(980, width) - 48 >= 760 ? 4 : 2)
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 28)
                .frame(maxWidth: 980)
                .frame(maxWidth: .infinity)
            }
            .onScrollGeometryChange(for: Bool.self) { geometry in
                geometry.contentOffset.y + geometry.contentInsets.top > 200
            } action: { _, passed in
                heroPassed = passed
            }
        case .sideBySide:
            HStack(spacing: 0) {
                HomeHero(arrangement: .stacked, shieldWidth: 250)
                    .frame(width: min(440, (width * 0.36).rounded()))
                    .frame(maxHeight: .infinity)
                ScrollView {
                    board(columns: width - min(440, (width * 0.36).rounded()) - 32 >= 760 ? 4 : 2)
                        .padding(.trailing, 28)
                        .padding(.leading, 4)
                        .padding(.vertical, 20)
                }
            }
        }
    }

    /// Everything under the shield: notices, the counters while the tunnel runs, the steps
    /// filtering stands on, and the way into Diagnostics.
    private func board(columns: Int) -> some View {
        GlassEffectContainer(spacing: 6) {
            VStack(spacing: TileMetrics.spacing) {
                if let error = tunnel.lastError {
                    NoticeTile(systemImage: "exclamationmark.octagon.fill", color: Palette.requests,
                               title: "", message: error) { EmptyView() }
                }
                if ConnectivityAssist.isAvailable, !connectivityAssistNoticeDismissed {
                    connectivityAssistNotice
                }
                if tunnel.status == .connected {
                    counters(tunnel.stats ?? TunnelStats(), columns: columns)
                }
                if columns >= 4 {
                    HStack(alignment: .top, spacing: TileMetrics.spacing) {
                        FilteringCard()
                        diagnosticsTile
                            .frame(maxWidth: 300)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                } else {
                    FilteringCard()
                    diagnosticsTile
                }
            }
        }
        .animation(.protection, value: tunnel.status == .connected)
        .animation(.settle, value: tunnel.lastError)
        .animation(.settle, value: connectivityAssistNoticeDismissed)
    }

    /// The counters: four to a row, two, or one.
    private func counters(_ stats: TunnelStats, columns: Int) -> some View {
        Grid(horizontalSpacing: TileMetrics.spacing, verticalSpacing: TileMetrics.spacing) {
            if columns >= 4 {
                GridRow {
                    BlockedTile(stats: stats, pulse: pulse).gridCellColumns(2)
                    domainsTile(stats)
                    requestsTile(stats)
                }
                GridRow {
                    pagesTile(stats)
                    ConnectionsTile(stats: stats)
                    DataTile(stats: stats).gridCellColumns(2)
                }
            } else if columns >= 2 {
                GridRow {
                    BlockedTile(stats: stats, pulse: pulse).gridCellColumns(2)
                }
                GridRow {
                    domainsTile(stats)
                    requestsTile(stats)
                }
                GridRow {
                    pagesTile(stats)
                    ConnectionsTile(stats: stats)
                }
                GridRow {
                    DataTile(stats: stats).gridCellColumns(2)
                }
            } else {
                GridRow { BlockedTile(stats: stats, pulse: pulse) }
                GridRow { domainsTile(stats) }
                GridRow { requestsTile(stats) }
                GridRow { pagesTile(stats) }
                GridRow { ConnectionsTile(stats: stats) }
                GridRow { DataTile(stats: stats) }
            }
        }
    }

    private func domainsTile(_ stats: TunnelStats) -> some View {
        CounterTile(title: "Domains", systemImage: "network.slash", value: stats.dnsBlocked,
                    whole: stats.dnsQueries, wholeName: "lookups", color: Palette.domains)
    }

    private func requestsTile(_ stats: TunnelStats) -> some View {
        CounterTile(title: "Requests", systemImage: "xmark.octagon", value: stats.httpBlocked,
                    whole: stats.httpRequests, wholeName: "requests", color: Palette.requests,
                    note: stats.httpsFilteringActive ? nil : "HTTPS filtering is off")
    }

    private func pagesTile(_ stats: TunnelStats) -> some View {
        CounterTile(title: "Pages cleaned", systemImage: "sparkles.rectangle.stack", value: stats.cosmeticPages,
                    color: Palette.mint, note: "Ad frames and cookie notices hidden")
    }

    private var diagnosticsTile: some View {
        Button {
            router.homePath.append(.diagnostics)
        } label: {
            TunnelTile(stats: tunnel.status == .connected ? tunnel.stats : nil)
        }
        .buttonStyle(.plain)
        .matchedTransitionSource(id: HomeRoute.diagnostics, in: namespace)
    }

    /// Asks the owner to turn off Connectivity Assist, which can retry a blocked connection
    /// over cellular data (see `ConnectivityAssist`). Shown on iOS 27 and later until the
    /// owner dismisses it; Settings can show it again.
    private var connectivityAssistNotice: some View {
        NoticeTile(systemImage: "exclamationmark.triangle.fill", color: .orange,
                   title: ConnectivityAssist.title, message: ConnectivityAssist.advice) {
            Button("I turned it off") { connectivityAssistNoticeDismissed = true }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.small)
        }
    }

    // MARK: - Toolbar

    @ToolbarContentBuilder
    private var toolbarItems: some ToolbarContent {
        // What the shield said, once the shield itself has scrolled away.
        ToolbarItem(placement: .principal) {
            HStack(spacing: 7) {
                ShieldMark(state: summary.shield, size: 15)
                Text(summary.title)
                    .font(.headline)
            }
            .onAurora()
            .opacity(barShowsSummary ? 1 : 0)
            .animation(.easeInOut(duration: 0.2), value: barShowsSummary)
            .accessibilityHidden(!barShowsSummary)
        }
        ToolbarItem(placement: .topBarTrailing) {
            Menu {
                Button("Update Filter Lists", systemImage: "arrow.clockwise") {
                    Task {
                        if await lists.update() { await tunnel.listsUpdated() }
                    }
                }
                .disabled(lists.isBusy)
                Button("Diagnostics", systemImage: "waveform.path.ecg") {
                    router.homePath.append(.diagnostics)
                }
            } label: {
                Label("More", systemImage: "ellipsis")
            }
        }
    }
}
