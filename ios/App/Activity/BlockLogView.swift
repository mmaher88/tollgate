import Charts
import SwiftUI
import UIKit

/// Recent blocks from the tunnel, refreshed while the screen is visible: a chart of when
/// they happened, and each of them, newest first. A block can be opened to see all of it
/// and to allow its site.
struct BlockLogView: View {
    @EnvironmentObject private var tunnel: TunnelController
    @State private var events: [TunnelEvent] = []
    @State private var filter: Filter = .all
    @State private var search = ""
    /// Whether the search field is in use; set when a host is chosen from the most blocked,
    /// so that the field shows what the list has been narrowed to.
    @State private var searching = false
    @State private var selected: Row?
    @State private var notice: Notice?
    /// The width there is to lay out in; 0 until it is known.
    @State private var width: CGFloat = 0

    /// From this width on the picture of the blocks stands beside their list, not above it.
    private static let twoPanes: CGFloat = 900

    enum Filter: String, CaseIterable, Identifiable {
        case all = "All"
        case domains = "Domains"
        case requests = "Requests"
        var id: String { rawValue }
    }

    /// What the last action did, shown above the list until it is dismissed.
    private struct Notice: Equatable {
        var text: String
        var failed = false
    }

    private var shown: [TunnelEvent] {
        events.filter { event in
            switch filter {
            case .all: true
            case .domains: event.kind == .dns
            case .requests: event.kind == .request
            }
        }
        .filter { event in
            search.isEmpty
                || event.host.localizedCaseInsensitiveContains(search)
                || (event.url?.localizedCaseInsensitiveContains(search) ?? false)
                || (event.sourceHost?.localizedCaseInsensitiveContains(search) ?? false)
        }
    }

    /// Identical events (A and AAAA blocks of one name in the same second, repeated requests)
    /// collapse into one row, which also keeps the list's ids unique.
    struct Row: Identifiable, Equatable {
        let event: TunnelEvent
        var count: Int
        var id: String { event.id }
    }

    private func rows(of events: [TunnelEvent]) -> [Row] {
        var index: [String: Int] = [:]
        var out: [Row] = []
        for event in events {
            if let i = index[event.id] {
                out[i].count += 1
            } else {
                index[event.id] = out.count
                out.append(Row(event: event, count: 1))
            }
        }
        return out
    }

    var body: some View {
        NavigationStack {
            let visible = shown
            let listed = rows(of: visible)
            ZStack {
                WidthProbe(width: $width)
                if width > 0 {
                    // One list in either arrangement, so that it keeps its place when the
                    // window passes the width at which the arrangement changes (a sidebar
                    // shown, an iPad turned).
                    let wide = width >= Self.twoPanes
                    HStack(alignment: .top, spacing: 0) {
                        if wide {
                            summaryPane(visible)
                                .frame(width: min(440, (width * 0.4).rounded()))
                        }
                        List {
                            if !wide {
                                Section {
                                    filterPicker
                                        .listRowBackground(Color.clear)
                                        .listRowInsets(EdgeInsets())
                                }
                                .listSectionSpacing(.compact)

                                if let notice {
                                    Section {
                                        noticeRow(notice)
                                    }
                                }

                                if tunnel.status == .connected, !visible.isEmpty {
                                    Section {
                                        ActivityChart(events: visible)
                                            .listRowInsets(EdgeInsets(top: 14, leading: 16, bottom: 14, trailing: 16))
                                        let top = MostBlocked.entries(in: visible)
                                        if top.count > 1 {
                                            MostBlocked(entries: top, choose: narrow(to:))
                                        }
                                    }
                                }
                            }

                            blocks(listed)
                        }
                        .scrollContentBackground(.hidden)
                    }
                }
            }
            .background { CanvasBackground() }
            .animation(.snappy, value: listed)
            .animation(.settle, value: notice)
            .navigationTitle("Activity")
            .screenTitle(isTab: true)
            .searchable(text: $search, isPresented: $searching, prompt: "Domain or address")
            .sensoryFeedback(.selection, trigger: filter)
            .toolbar {
                Button("Clear", systemImage: "trash") {
                    Task {
                        await tunnel.clearEvents()
                        events = []
                    }
                }
                .disabled(tunnel.status != .connected)
            }
            .task(id: tunnel.status) {
                while tunnel.status == .connected, !Task.isCancelled {
                    if let latest = await tunnel.events(), latest != events { events = latest }
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                }
            }
            .sheet(item: $selected) { row in
                BlockDetail(event: row.event, count: row.count) { actions(for: row.event) }
            }
        }
    }

    private var filterPicker: some View {
        Picker("Show", selection: $filter) {
            ForEach(Filter.allCases) { Text($0.rawValue).tag($0) }
        }
        .pickerStyle(.segmented)
    }

    /// Searches the list for a host chosen from the most blocked, with the search field
    /// showing what the list has been narrowed to.
    private func narrow(to host: String) {
        search = host
        searching = true
    }

    /// Beside the list in a wide window: the control that narrows the list, what the last
    /// action did, and the picture of the listed blocks. It scrolls on its own, so the
    /// picture stays in sight while the list moves.
    private func summaryPane(_ visible: [TunnelEvent]) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                filterPicker
                if let notice {
                    noticeRow(notice).card()
                }
                if tunnel.status == .connected, !visible.isEmpty {
                    ActivityChart(events: visible).card()
                    let top = MostBlocked.entries(in: visible)
                    if top.count > 1 {
                        MostBlocked(entries: top, choose: narrow(to:)).card()
                    }
                }
            }
            .padding(.leading, 20)
            .padding(.trailing, 4)
            .padding(.vertical, 12)
        }
    }

    /// The blocks themselves, newest first, or what there is to say when there are none.
    @ViewBuilder
    private func blocks(_ listed: [Row]) -> some View {
        if tunnel.status != .connected {
            ContentUnavailableView("Protection is off", systemImage: "shield.slash",
                                   description: Text("Blocks appear here while Tollgate is on."))
                .listRowBackground(Color.clear)
        } else if listed.isEmpty {
            if search.isEmpty {
                ContentUnavailableView("Nothing blocked yet", systemImage: "checkmark.shield",
                                       description: Text("Browse a site with ads and come back."))
                    .listRowBackground(Color.clear)
            } else {
                ContentUnavailableView.search(text: search)
                    .listRowBackground(Color.clear)
            }
        } else {
            Section {
                ForEach(listed) { row in
                    Button {
                        selected = row
                    } label: {
                        EventRow(event: row.event, count: row.count)
                    }
                    .buttonStyle(.plain)
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        if Self.allowable(row.event.host) {
                            Button("Allow", systemImage: "checkmark.shield") { allow(row.event.host) }
                                .tint(.green)
                        }
                    }
                    .swipeActions(edge: .leading) {
                        Button("Copy", systemImage: "doc.on.doc") { copy(row.event) }
                            .tint(Palette.sky)
                    }
                    .contextMenu { actions(for: row.event) }
                }
            } header: {
                Text("Newest first")
            }
        }
    }

    private func noticeRow(_ notice: Notice) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: notice.failed ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(notice.failed ? .orange : .green)
            Text(notice.text)
                .font(.subheadline)
            Spacer(minLength: 8)
            Button("Dismiss", systemImage: "xmark") { self.notice = nil }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
        }
    }

    /// What can be done with a block: allow its host, allow the page it was on, copy it.
    @ViewBuilder
    private func actions(for event: TunnelEvent) -> some View {
        if Self.allowable(event.host) {
            Button("Never block \(event.host)", systemImage: "checkmark.shield") { allow(event.host) }
        }
        if let page = event.sourceHost, page != event.host, Self.allowable(page) {
            Button("Allow everything on \(page)", systemImage: "globe") { allow(page) }
        }
        Button("Copy \(event.url == nil ? "domain" : "address")", systemImage: "doc.on.doc") { copy(event) }
    }

    private func copy(_ event: TunnelEvent) {
        UIPasteboard.general.string = event.url ?? event.host
        selected = nil
    }

    /// Whether `*.host` is a pattern the core accepts; an invalid allowlist entry would stop
    /// the tunnel from starting.
    private static func allowable(_ host: String) -> Bool {
        !host.isEmpty && (try? validateHostPattern(pattern: "*." + host.lowercased())) != nil
    }

    /// Adds `*.host` (the host and its subdomains) to the allowlist and restarts the tunnel.
    private func allow(_ host: String) {
        selected = nil
        let pattern = "*." + host.lowercased()
        guard Self.allowable(host) else {
            notice = Notice(text: "\(host) cannot be added to Allowed sites.", failed: true)
            return
        }
        var config = CoreConfig.load()
        guard !config.allowlist.contains(pattern) else { return }
        config.allowlist.append(pattern)
        do {
            try config.save()
            notice = Notice(text: "\(host) is allowed. Protection restarts to apply it.")
            Task { await tunnel.restartIfRunning() }
        } catch {
            notice = Notice(text: "Could not save: \(error.localizedDescription)", failed: true)
        }
    }
}

// MARK: - Rows

private struct EventRow: View {
    let event: TunnelEvent
    let count: Int

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            IconBadge(systemImage: event.kind == .dns ? "network.slash" : "xmark.octagon.fill",
                      color: event.kind == .dns ? Palette.domains : Palette.requests)
            VStack(alignment: .leading, spacing: 2) {
                Text(event.host)
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let url = event.url {
                    Text(url)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                HStack(spacing: 6) {
                    Text(event.date, style: .time)
                    if let page = event.sourceHost, page != event.host {
                        Text("on \(page)")
                    }
                    if count > 1 {
                        Text("\(count) times")
                    }
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        // A touch counts in the room the list leaves above and below the row as well: a
        // plain button takes touches only where its label is, and a quarter of the height
        // from one row to the next was nobody's.
        .contentShape(Rectangle().inset(by: -12))
    }
}

// MARK: - Chart

/// When the blocks in the list happened: bars over time, domains under requests.
private struct ActivityChart: View {
    var events: [TunnelEvent]

    private struct Bin: Identifiable {
        var start: Date
        var end: Date
        var domains: Int
        var requests: Int
        var id: Date { start }
    }

    /// The bins the events fall into: about thirty of them from the oldest event to now, of
    /// a round length.
    private var bins: [Bin] {
        guard let oldest = events.map(\.unixSecs).min() else { return [] }
        let now = max(UInt64(Date().timeIntervalSince1970), events.map(\.unixSecs).max() ?? 0)
        let span = max(now - oldest, 1)
        let lengths: [UInt64] = [10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21_600, 86_400]
        let length = lengths.first { span / $0 <= 30 } ?? 86_400
        let first = oldest / length
        let count = Int(now / length - first) + 1
        var bins = (0..<count).map { index in
            // A bar takes four fifths of its bin, so that neighbours do not touch.
            let start = TimeInterval((first + UInt64(index)) * length)
            return Bin(start: Date(timeIntervalSince1970: start + TimeInterval(length) * 0.1),
                       end: Date(timeIntervalSince1970: start + TimeInterval(length) * 0.9),
                       domains: 0, requests: 0)
        }
        for event in events {
            let index = Int(event.unixSecs / length - first)
            guard bins.indices.contains(index) else { continue }
            if event.kind == .dns { bins[index].domains += 1 } else { bins[index].requests += 1 }
        }
        return bins
    }

    var body: some View {
        let bars = bins
        let domains = events.filter { $0.kind == .dns }.count
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 0) {
                    Text(events.count, format: .number)
                        .font(.system(.largeTitle, design: .rounded, weight: .bold))
                        .monospacedDigit()
                        .contentTransition(.numericText(value: Double(events.count)))
                    Text(sinceText)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                VStack(alignment: .trailing, spacing: 3) {
                    legend("Domains", domains, Palette.domains)
                    legend("Requests", events.count - domains, Palette.requests)
                }
            }
            Chart(bars) { bin in
                if bin.domains > 0 {
                    RectangleMark(xStart: .value("From", bin.start), xEnd: .value("To", bin.end),
                                  yStart: .value("Blocked", 0), yEnd: .value("Blocked", bin.domains))
                        .foregroundStyle(Palette.domains.gradient)
                        .cornerRadius(2)
                }
                if bin.requests > 0 {
                    RectangleMark(xStart: .value("From", bin.start), xEnd: .value("To", bin.end),
                                  yStart: .value("Blocked", bin.domains), yEnd: .value("Blocked", bin.domains + bin.requests))
                        .foregroundStyle(Palette.requests.gradient)
                        .cornerRadius(2)
                }
            }
            .chartXAxis {
                AxisMarks(values: .automatic(desiredCount: 4)) { _ in
                    AxisGridLine()
                    AxisValueLabel(format: .dateTime.hour().minute())
                }
            }
            .chartYAxis {
                AxisMarks(position: .trailing, values: .automatic(desiredCount: 3))
            }
            .frame(height: 132)
            .animation(.snappy, value: events.count)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(events.count) blocks \(sinceText)")
    }

    private var sinceText: String {
        guard let oldest = events.map(\.date).min() else { return "" }
        return "blocked since \(oldest.formatted(date: .omitted, time: .shortened))"
    }

    private func legend(_ name: LocalizedStringKey, _ count: Int, _ color: Color) -> some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(name)
            Text(count, format: .number).monospacedDigit().foregroundStyle(.primary)
        }
        .font(.caption)
        .foregroundStyle(.secondary)
    }
}

// MARK: - Most blocked

/// The hosts blocked most often among the listed blocks, each with a bar for its share of
/// the first one's count. A tap on one searches the list for it.
private struct MostBlocked: View {
    struct Entry: Identifiable {
        var host: String
        var count: Int
        var kind: TunnelEvent.Kind
        var id: String { host }
    }

    var entries: [Entry]
    var choose: (String) -> Void

    /// The four hosts with the most blocks; among equals, the one in the alphabet first, so
    /// that the order does not change from one reading of the blocks to the next. A single
    /// host is no ranking: show these only when there are two or more.
    static func entries(in events: [TunnelEvent]) -> [Entry] {
        var counts: [String: Entry] = [:]
        for event in events {
            counts[event.host, default: Entry(host: event.host, count: 0, kind: event.kind)].count += 1
        }
        return counts.values
            .sorted { ($0.count, $1.host) > ($1.count, $0.host) }
            .prefix(4)
            .map { $0 }
    }

    var body: some View {
        let most = max(entries.first?.count ?? 1, 1)
        VStack(alignment: .leading, spacing: 10) {
            Text("Most blocked")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
            ForEach(entries) { entry in
                Button {
                    choose(entry.host)
                } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(alignment: .firstTextBaseline) {
                            Text(entry.host)
                                .font(.subheadline)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer(minLength: 8)
                            Text(entry.count, format: .number)
                                .font(.subheadline.weight(.semibold))
                                .monospacedDigit()
                        }
                        GeometryReader { geometry in
                            Capsule()
                                .fill((entry.kind == .dns ? Palette.domains : Palette.requests).gradient)
                                .frame(width: max(4, geometry.size.width * CGFloat(entry.count) / CGFloat(most)))
                        }
                        .frame(height: 4)
                    }
                    // Up to the middle of the gap to the next host.
                    .contentShape(Rectangle().inset(by: -5))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(entry.host), blocked \(entry.count) times")
                .accessibilityHint("Shows its blocks")
            }
        }
        .padding(.vertical, 4)
    }
}

private extension View {
    /// A card on the canvas, of the colour and the corners of a list's rows beside it.
    func card() -> some View {
        padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(uiColor: .secondarySystemGroupedBackground), in: .rect(cornerRadius: 26))
    }
}

// MARK: - Detail

/// Everything about one block, with what can be done about it.
private struct BlockDetail<Actions: View>: View {
    let event: TunnelEvent
    let count: Int
    @ViewBuilder var actions: Actions
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 14) {
                        IconBadge(systemImage: event.kind == .dns ? "network.slash" : "xmark.octagon.fill",
                                  color: event.kind == .dns ? Palette.domains : Palette.requests, size: 44)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.host)
                                .font(.headline)
                                .textSelection(.enabled)
                            Text(event.kind == .dns ? "Its name was not looked up" : "The request was not sent")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }
                if let url = event.url {
                    Section("Address") {
                        Text(url)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                    }
                }
                Section {
                    LabeledContent("Blocked", value: event.date.formatted(date: .abbreviated, time: .standard))
                    if let page = event.sourceHost, page != event.host {
                        LabeledContent("On", value: page)
                    }
                    if count > 1 {
                        LabeledContent("Seen", value: "\(count) times that second")
                    }
                }
                Section {
                    actions
                } footer: {
                    Text("Allowing adds the site and its subdomains to Allowed sites, and protection restarts to apply it.")
                }
            }
            .scrollContentBackground(.hidden)
            .navigationTitle(event.kind == .dns ? "Blocked domain" : "Blocked request")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done", systemImage: "checkmark") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}
