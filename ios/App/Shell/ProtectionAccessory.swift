import SwiftUI

/// What sits above the tab bar: the state of protection at a glance, what the app is busy
/// with (an update of the lists, a restart after a change in Settings), and, while
/// protection is off, the button that turns it on. It cannot turn protection off: that
/// takes the button on Home. A tap anywhere else goes to Home.
///
/// It is the same on every tab, Home included, where it says what the shield says: the
/// tab bar under it is as wide as it is, and a frame that changes its shape from one tab
/// to the next is worse than a word said twice (see `RootView`). An iPad, whose tab bar
/// is at the top, shows it on every tab but Home.
struct ProtectionAccessory: View {
    @EnvironmentObject private var tunnel: TunnelController
    @EnvironmentObject private var lists: ListUpdater
    @Environment(BlockPulse.self) private var pulse
    @Environment(AppRouter.self) private var router
    @Environment(\.tabViewBottomAccessoryPlacement) private var placement
    @Environment(\.colorScheme) private var scheme

    /// Whether the aurora of Home is what shows through the glass: then the words are
    /// light, as everything on the aurora is, also in the light appearance. A screen opened
    /// from Home is on the canvas again.
    private var overAurora: Bool {
        router.tab == .home && router.homePath.isEmpty
    }

    var body: some View {
        let summary = ProtectionSummary(tunnel: tunnel, lists: lists)
        HStack(spacing: 10) {
            ShieldMark(state: summary.shield, size: 17)
            VStack(alignment: .leading, spacing: 0) {
                Text(headline(summary))
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                if placement != .inline, let detail = detail(summary) {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .contentTransition(.numericText())
                }
            }
            Spacer(minLength: 8)
            trailing(summary)
        }
        .padding(.horizontal, 16)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .environment(\.colorScheme, overAurora ? .dark : scheme)
        .contentShape(.rect)
        .onTapGesture { router.tab = .home }
        .animation(.settle, value: summary)
        .animation(.settle, value: lists.isBusy)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityHint("Opens Home")
    }

    private func headline(_ summary: ProtectionSummary) -> String {
        if lists.isBusy, summary.shield != .working { return "Updating filter lists" }
        return summary.title
    }

    private func detail(_ summary: ProtectionSummary) -> String? {
        if lists.isBusy, summary.shield != .working {
            switch lists.state {
            case let .downloading(done, total): return "Downloading \(done + 1) of \(total)"
            default: return "Compiling"
            }
        }
        switch summary.shield {
        case .on:
            guard let stats = tunnel.stats else { return summary.detail }
            return "\((stats.dnsBlocked + stats.httpBlocked).formatted()) blocked"
        case .working:
            return nil
        case .off:
            return tunnel.lastError == nil ? summary.detail : "It could not start. Tap for the reason"
        }
    }

    @ViewBuilder
    private func trailing(_ summary: ProtectionSummary) -> some View {
        if lists.isBusy || summary.shield == .working {
            ProgressView()
        } else if summary.shield == .on {
            PulseMeter(samples: pulse.samples, slots: 16, onAurora: overAurora)
                .frame(width: 62, height: 20)
        } else {
            Button {
                Task { await tunnel.start() }
            } label: {
                Text("Turn On").foregroundStyle(Palette.deepTeal)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .controlSize(.small)
            .tint(Palette.mint)
            .disabled(tunnel.busy)
        }
    }
}
