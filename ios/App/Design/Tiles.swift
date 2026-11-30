import SwiftUI

/// Measures shared by the Home screen's tiles.
enum TileMetrics {
    static let corner: CGFloat = 26
    static let padding: CGFloat = 16
    static let spacing: CGFloat = 12
}

/// A pane of Liquid Glass that holds one thing: a number, a chart, a step to take. Tiles
/// stand on the aurora inside one `GlassEffectContainer`.
struct Tile<Content: View>: View {
    /// A colour that says the tile is about something.
    var tint: Color?
    /// Whether the glass answers a touch, as a button's does: for a tile that is one.
    var interactive: Bool
    var content: Content

    init(tint: Color? = nil, interactive: Bool = false, @ViewBuilder content: () -> Content) {
        self.tint = tint
        self.interactive = interactive
        self.content = content()
    }

    var body: some View {
        content
            .padding(TileMetrics.padding)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            // The whole pane takes a touch, not only what is written on it.
            .contentShape(.rect(cornerRadius: TileMetrics.corner))
            .glassEffect(.regular.tint(tint).interactive(interactive), in: .rect(cornerRadius: TileMetrics.corner))
            // A tile that comes or goes forms out of the glass around it, or melts into it.
            .glassEffectTransition(.materialize)
    }
}

/// The line at the top of a tile: a symbol and what the tile is about.
struct TileHeader: View {
    var title: LocalizedStringKey
    var systemImage: String

    var body: some View {
        Label(title, systemImage: systemImage)
            .font(.caption.weight(.semibold))
            .textCase(.uppercase)
            .labelIconToTitleSpacing(6)
            .foregroundStyle(Color.onAuroraSecondary)
            .lineLimit(1)
            .minimumScaleFactor(0.8)
    }
}

/// A count that rolls from one value to the next.
struct CountText: View {
    var value: UInt64

    var body: some View {
        Text(value, format: .number)
            .monospacedDigit()
            .contentTransition(.numericText(value: Double(value)))
            .animation(.snappy(duration: 0.5), value: value)
    }
}

/// A share of a whole as a slim bar.
struct ShareBar: View {
    /// Between 0 and 1.
    var share: Double
    var color: Color

    var body: some View {
        GeometryReader { geometry in
            ZStack(alignment: .leading) {
                Capsule().fill(.white.opacity(0.14))
                Capsule()
                    .fill(color.gradient)
                    .frame(width: max(geometry.size.height, geometry.size.width * CGFloat(min(max(share, 0), 1))))
            }
        }
        .frame(height: 5)
        .animation(.settle, value: share)
        .accessibilityHidden(true)
    }
}

/// A small coloured square with a symbol, as the rows of the Settings app have.
struct IconBadge: View {
    var systemImage: String
    var color: Color
    var size: CGFloat = 30

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: size * 0.5, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(color.gradient, in: .rect(cornerRadius: size * 0.27))
            .accessibilityHidden(true)
    }
}

/// A short status in a capsule: "Trusted", "Not trusted yet".
struct StatusChip: View {
    var text: LocalizedStringKey
    var systemImage: String
    var color: Color

    var body: some View {
        Label(text, systemImage: systemImage)
            .font(.caption.weight(.semibold))
            .labelIconToTitleSpacing(4)
            .foregroundStyle(color)
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .background(color.opacity(0.16), in: .capsule)
    }
}

extension Color {
    /// Small print on the aurora and on the glass over it. Set, and not left to the
    /// system's secondary style, which on glass over the daytime aurora comes out too
    /// close to the glass.
    static let onAuroraSecondary = Color.white.opacity(0.72)
    static let onAuroraTertiary = Color.white.opacity(0.45)
}

extension View {
    /// The Home screen always shows light text on the aurora, whatever the appearance of
    /// the system, the way a weather app shows white on its sky. Glass and text inside
    /// take the dark appearance.
    func onAurora() -> some View {
        environment(\.colorScheme, .dark)
    }
}
