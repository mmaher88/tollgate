import SwiftUI

// The tiles of the Home screen. Each shows one of the tunnel's counters, in the tunnel's
// own numbers: a total counts from when counting began, which the core keeps from one
// start of the tunnel to the next, and only the meter of the Blocked tile shows what the
// app itself watched go by.

/// Everything blocked since counting began, with a meter of the last two minutes.
struct BlockedTile: View {
    var stats: TunnelStats
    var pulse: BlockPulse

    @ScaledMetric(relativeTo: .largeTitle) private var numberSize = 46

    var body: some View {
        Tile {
            VStack(alignment: .leading, spacing: 8) {
                TileHeader(title: "Blocked", systemImage: "hand.raised.fill")
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    CountText(value: stats.dnsBlocked + stats.httpBlocked)
                        .font(.system(size: numberSize, weight: .bold, design: .rounded))
                        .lineLimit(1)
                        .minimumScaleFactor(0.5)
                    if let since = stats.countingSince ?? stats.tunnelStartedAt {
                        Text("since \(since, format: Self.sinceFormat(since))")
                            .font(.subheadline)
                            .foregroundStyle(Color.onAuroraSecondary)
                            .lineLimit(1)
                    }
                }
                PulseMeter(samples: pulse.samples)
                    .frame(height: 46)
                    .padding(.top, 2)
                Text(recentText)
                    .font(.footnote)
                    .foregroundStyle(Color.onAuroraSecondary)
                    .contentTransition(.numericText())
                    .animation(.snappy, value: pulse.recentTotal)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var recentText: String {
        if pulse.samples.isEmpty { return "Watching for what is blocked next" }
        return "\(pulse.recentTotal.formatted()) in the last two minutes"
    }

    /// The time for a count begun today, the day for an older one, and the year with it
    /// once that is not this year.
    private static func sinceFormat(_ date: Date) -> Date.FormatStyle {
        let calendar = Calendar.current
        if calendar.isDateInToday(date) { return .dateTime.hour().minute() }
        if calendar.isDate(date, equalTo: Date(), toGranularity: .year) {
            return .dateTime.month(.abbreviated).day()
        }
        return .dateTime.month(.abbreviated).day().year()
    }
}

/// What was blocked in each of the last moments, as a row of bars: the newest at the right,
/// a dot where nothing was blocked.
struct PulseMeter: View {
    var samples: [BlockPulse.Sample]
    /// How many moments the meter has room for.
    var slots = BlockPulse.capacity
    /// False where the meter stands on the system's own background and not on the aurora,
    /// and has to be read in the light appearance too.
    var onAurora = true

    var body: some View {
        GeometryReader { geometry in
            let shown = Array(samples.suffix(slots))
            let peak = max(4, shown.map(\.total).max() ?? 0)
            HStack(alignment: .bottom, spacing: 2) {
                // Room for the moments not seen yet, so the bars always start at the right.
                ForEach(0..<max(0, slots - shown.count), id: \.self) { _ in
                    Color.clear.frame(maxWidth: .infinity, maxHeight: 1)
                }
                ForEach(shown) { sample in
                    Capsule()
                        .fill(style(lit: sample.total > 0))
                        .frame(height: max(3, geometry.size.height * CGFloat(sample.total) / CGFloat(peak)))
                        .frame(maxWidth: .infinity)
                }
            }
            .frame(width: geometry.size.width, height: geometry.size.height, alignment: .bottom)
        }
        .animation(.snappy(duration: 0.45), value: samples)
        .accessibilityHidden(true)
    }

    private func style(lit: Bool) -> AnyShapeStyle {
        if onAurora {
            return lit ? AnyShapeStyle(Self.lit) : AnyShapeStyle(.white.opacity(0.22))
        }
        return lit ? AnyShapeStyle(Palette.accent.gradient) : AnyShapeStyle(.tertiary)
    }

    private static let lit = LinearGradient(colors: [Palette.mintPale, Palette.aqua], startPoint: .top, endPoint: .bottom)
}

/// One counter, and its share of what it is a part of.
struct CounterTile: View {
    var title: LocalizedStringKey
    var systemImage: String
    var value: UInt64
    /// What `value` is a part of, such as all DNS queries; nil when there is no such whole.
    var whole: UInt64?
    /// The noun of the whole: "lookups", "requests".
    var wholeName: String = ""
    var color: Color
    /// Shown in place of the share.
    var note: String?

    @ScaledMetric(relativeTo: .title) private var numberSize = 30

    var body: some View {
        Tile {
            VStack(alignment: .leading, spacing: 8) {
                TileHeader(title: title, systemImage: systemImage)
                CountText(value: value)
                    .font(.system(size: numberSize, weight: .semibold, design: .rounded))
                    .lineLimit(1)
                    .minimumScaleFactor(0.5)
                Spacer(minLength: 0)
                if let whole, whole > 0 {
                    ShareBar(share: Double(value) / Double(whole), color: color)
                }
                Text(caption)
                    .font(.footnote)
                    .foregroundStyle(Color.onAuroraSecondary)
                    .lineLimit(2, reservesSpace: true)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var caption: String {
        if let note { return note }
        guard let whole, whole > 0 else { return " " }
        let share = (Double(value) / Double(whole)).formatted(.percent.precision(.fractionLength(0)))
        return "\(share) of \(whole.formatted()) \(wholeName)"
    }
}

/// Connections the tunnel filters against those it passes through untouched, as a ring.
struct ConnectionsTile: View {
    var stats: TunnelStats

    var body: some View {
        Tile {
            VStack(alignment: .leading, spacing: 8) {
                TileHeader(title: "Connections", systemImage: "arrow.left.arrow.right")
                HStack(spacing: 12) {
                    ring
                        .frame(width: 62, height: 62)
                    VStack(alignment: .leading, spacing: 4) {
                        legend("Filtered", stats.connectionsIntercepted, Palette.mint)
                        legend("Passed", stats.connectionsPassthrough, .white.opacity(0.4))
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var filteredShare: Double? {
        let total = stats.connectionsIntercepted + stats.connectionsPassthrough
        return total > 0 ? Double(stats.connectionsIntercepted) / Double(total) : nil
    }

    /// The ring is drawn by hand. As a Swift Charts `SectorMark` chart it brought the app
    /// down at launch on iOS 27.2: Charts trapped on a number that was not finite while
    /// drawing it.
    private var ring: some View {
        ZStack {
            Circle()
                .stroke(.white.opacity(filteredShare == nil ? 0.16 : 0.3), lineWidth: 7)
            if let filteredShare {
                Circle()
                    .trim(from: 0, to: CGFloat(filteredShare))
                    .stroke(Palette.mint, style: StrokeStyle(lineWidth: 7, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                Text(filteredShare, format: .percent.precision(.fractionLength(0)))
                    .font(.system(.footnote, design: .rounded, weight: .semibold))
                    .monospacedDigit()
                    .contentTransition(.numericText(value: filteredShare))
            }
        }
        .padding(3.5)
        .animation(.settle, value: filteredShare)
    }

    private func legend(_ name: LocalizedStringKey, _ count: UInt64, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 5) {
                Circle().fill(color).frame(width: 7, height: 7)
                Text(name).font(.caption).foregroundStyle(Color.onAuroraSecondary)
            }
            CountText(value: count)
                .font(.system(.subheadline, design: .rounded, weight: .semibold))
        }
    }
}

/// The bytes the tunnel carried: on connections it filters, which it decrypts and encrypts
/// again, and on those it only copies. Under them, what blocking kept from being loaded at
/// all: an estimate, and said as one, since what is never fetched has no size to measure
/// (the core counts each block as what its kind typically weighs).
struct DataTile: View {
    var stats: TunnelStats

    var body: some View {
        Tile {
            VStack(alignment: .leading, spacing: 10) {
                TileHeader(title: "Data", systemImage: "arrow.up.arrow.down")
                HStack(alignment: .firstTextBaseline) {
                    amount("Filtered", stats.bytesIntercepted, alignment: .leading)
                    Spacer(minLength: 8)
                    amount("Passed through", stats.bytesPassthrough, alignment: .trailing)
                }
                split
                if let saved = stats.bytesSaved {
                    Text(Self.savedText(saved))
                        .font(.footnote)
                        .foregroundStyle(Color.onAuroraSecondary)
                        .contentTransition(.numericText())
                        .animation(.snappy, value: saved)
                }
                Spacer(minLength: 0)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private static func savedText(_ bytes: UInt64) -> String {
        guard bytes > 0 else { return "Nothing saved by blocking yet" }
        return "An estimated \(TunnelStats.dataText(bytes)) saved by blocking"
    }

    private func amount(_ name: LocalizedStringKey, _ bytes: UInt64, alignment: HorizontalAlignment) -> some View {
        VStack(alignment: alignment, spacing: 0) {
            Text(TunnelStats.dataText(bytes))
                .font(.system(.title3, design: .rounded, weight: .semibold))
                .monospacedDigit()
                .contentTransition(.numericText())
                .animation(.snappy, value: bytes)
            Text(name).font(.caption).foregroundStyle(Color.onAuroraSecondary)
        }
    }

    private var split: some View {
        GeometryReader { geometry in
            let total = stats.bytesIntercepted + stats.bytesPassthrough
            let share = total > 0 ? CGFloat(Double(stats.bytesIntercepted) / Double(total)) : 0.5
            let gap: CGFloat = 3
            let filtered = max(6, (geometry.size.width - gap) * share)
            HStack(spacing: gap) {
                Capsule().fill(Palette.mint.gradient).frame(width: filtered)
                Capsule().fill(.white.opacity(total > 0 ? 0.3 : 0.14))
            }
        }
        .frame(height: 8)
        .animation(.settle, value: stats.bytesIntercepted)
        .accessibilityHidden(true)
    }
}

/// How the tunnel process itself is doing; the way into Diagnostics.
struct TunnelTile: View {
    var stats: TunnelStats?

    /// iOS stops a packet tunnel that uses more memory than this.
    private static let memoryLimit = 50.0 * 1024 * 1024

    var body: some View {
        Tile(interactive: true) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    TileHeader(title: "Tunnel", systemImage: "waveform.path.ecg")
                    Spacer()
                    Image(systemName: "chevron.forward")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(Color.onAuroraTertiary)
                }
                if let stats {
                    HStack(alignment: .firstTextBaseline) {
                        measure("Memory free", ByteCountFormatter.string(fromByteCount: Int64(stats.availableMemoryBytes), countStyle: .memory),
                                alignment: .leading)
                        Spacer(minLength: 8)
                        measure("Processor time", stats.cpuTimeText, alignment: .trailing)
                    }
                    ShareBar(share: Double(stats.availableMemoryBytes) / Self.memoryLimit, color: Palette.sky)
                } else {
                    Text("Build, counters, and reporting a problem")
                        .font(.subheadline)
                        .foregroundStyle(Color.onAuroraSecondary)
                }
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel("Diagnostics")
    }

    private func measure(_ name: LocalizedStringKey, _ value: String, alignment: HorizontalAlignment) -> some View {
        VStack(alignment: alignment, spacing: 0) {
            Text(value)
                .font(.system(.title3, design: .rounded, weight: .semibold))
                .monospacedDigit()
            Text(name).font(.caption).foregroundStyle(Color.onAuroraSecondary)
        }
    }
}

/// Something the owner should know or do, in a tile with a tint.
struct NoticeTile<Actions: View>: View {
    var systemImage: String
    var color: Color
    var title: String
    var message: String
    @ViewBuilder var actions: Actions

    var body: some View {
        Tile {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: systemImage)
                    .font(.title2)
                    .foregroundStyle(color)
                    .symbolRenderingMode(.hierarchical)
                VStack(alignment: .leading, spacing: 6) {
                    if !title.isEmpty {
                        Text(title).font(.headline)
                    }
                    Text(message)
                        .font(.subheadline)
                        .foregroundStyle(Color.onAuroraSecondary)
                        .textSelection(.enabled)
                    actions
                        .padding(.top, 2)
                }
            }
        }
    }
}
