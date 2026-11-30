import NetworkExtension
import SwiftUI

/// What the Home screen says about protection, from the tunnel's status and the lists.
struct ProtectionSummary: Equatable {
    var shield: ShieldState
    var title: String
    var detail: String

    @MainActor
    init(tunnel: TunnelController, lists: ListUpdater) {
        switch tunnel.status {
        case .connected:
            if !lists.compiled {
                // The tunnel runs, but has nothing to block with yet.
                shield = .working
                title = "Waiting for Lists"
                detail = "On, but the filter lists are not downloaded yet"
            } else {
                shield = .on
                title = "Protected"
                detail = (tunnel.stats?.httpsFilteringActive ?? false)
                    ? "Blocking ad and tracker domains and requests"
                    : "Blocking ad and tracker domains"
            }
        case .connecting:
            shield = .working
            title = "Starting"
            detail = "Protection is starting"
        case .reasserting:
            shield = .working
            title = "Reconnecting"
            detail = "Protection is starting again"
        case .disconnecting:
            shield = .working
            title = "Stopping"
            detail = "Protection is stopping"
        default:
            shield = .off
            title = "Protection Off"
            detail = "Ads and trackers are not blocked"
        }
    }
}

/// The top of the Home screen: the shield, what it means, and the one button that turns
/// protection on and off.
struct HomeHero: View {
    enum Arrangement {
        /// Shield above the words: an iPhone held upright, and the column beside the tiles.
        case stacked
        /// Shield beside the words: wide and not tall.
        case banner
    }

    var arrangement: Arrangement
    var shieldWidth: CGFloat

    @EnvironmentObject private var tunnel: TunnelController
    @EnvironmentObject private var lists: ListUpdater
    @Environment(BlockPulse.self) private var pulse

    var body: some View {
        let summary = ProtectionSummary(tunnel: tunnel, lists: lists)
        Group {
            switch arrangement {
            case .stacked:
                VStack(spacing: 22) {
                    ShieldEmblem(state: summary.shield, pulse: pulse.beats, width: shieldWidth)
                    words(summary, alignment: .center)
                }
            case .banner:
                HStack(spacing: 36) {
                    ShieldEmblem(state: summary.shield, pulse: pulse.beats, width: shieldWidth)
                    words(summary, alignment: .leading)
                }
            }
        }
        .animation(.protection, value: summary)
        .sensoryFeedback(trigger: summary.shield) { _, new in
            new == .on ? .success : new == .off ? .impact(weight: .medium) : nil
        }
    }

    private func words(_ summary: ProtectionSummary, alignment: HorizontalAlignment) -> some View {
        VStack(alignment: alignment, spacing: 16) {
            VStack(alignment: alignment, spacing: 4) {
                Text(summary.title)
                    .font(.system(.largeTitle, design: .rounded, weight: .bold))
                    .id(summary.title)
                    .transition(.blurReplace)
                Text(summary.detail)
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.78))
                    .multilineTextAlignment(alignment == .center ? .center : .leading)
                    .id(summary.detail)
                    .transition(.blurReplace)
                if tunnel.status == .connected, let started = tunnel.stats?.tunnelStartedAt {
                    Label {
                        Text("On for \(Text(started, style: .relative))")
                    } icon: {
                        Image(systemName: "clock")
                    }
                    .font(.footnote.weight(.medium))
                    .monospacedDigit()
                    .labelIconToTitleSpacing(5)
                    .foregroundStyle(.white.opacity(0.6))
                    .padding(.top, 2)
                    .transition(.opacity)
                }
            }
            .shadow(color: .black.opacity(0.25), radius: 8, y: 2)
            .accessibilityElement(children: .combine)

            PowerButton()
        }
    }
}

/// Turns protection on and off: a call to action while it is off, plain glass while it is on.
struct PowerButton: View {
    @EnvironmentObject private var tunnel: TunnelController

    var body: some View {
        Button {
            Task {
                if tunnel.isOn { await tunnel.stop() } else { await tunnel.start() }
            }
        } label: {
            Label(tunnel.isOn ? "Turn Off" : "Turn On", systemImage: "power")
                .font(.headline)
                .labelIconToTitleSpacing(8)
                .foregroundStyle(tunnel.isOn ? Color.white : Palette.deepTeal)
                .padding(.horizontal, 26)
                .frame(minHeight: 52)
                .contentShape(.capsule)
                .glassEffect(.regular.tint(tunnel.isOn ? nil : Palette.mint).interactive(), in: .capsule)
        }
        .buttonStyle(.plain)
        .disabled(tunnel.busy)
        .animation(.protection, value: tunnel.isOn)
        .hoverEffect(.lift)
    }
}
