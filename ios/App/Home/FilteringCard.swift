import SwiftUI

/// What filtering stands on, as three steps in one tile: the filter lists, the Tollgate
/// certificate, and HTTPS filtering, which needs the other two. A step that is done shows a
/// check mark; one that is not shows what to do about it.
struct FilteringCard: View {
    @EnvironmentObject private var tunnel: TunnelController
    @EnvironmentObject private var lists: ListUpdater
    @EnvironmentObject private var certificate: CertificateManager
    @Environment(FilteringModel.self) private var filtering

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Tile {
                VStack(alignment: .leading, spacing: 14) {
                    TileHeader(title: "Filtering", systemImage: "line.3.horizontal.decrease")
                    listsStep
                    Divider()
                    certificateStep
                    Divider()
                    httpsStep
                }
            }
            Text("Domain blocking works as soon as protection is on. HTTPS filtering also blocks individual ad requests on sites that serve ads from their own domains; it needs the Tollgate certificate to be installed and trusted. Apple services, banking apps and apps that pin certificates are never filtered.")
                .font(.footnote)
                .foregroundStyle(.white.opacity(0.62))
                .padding(.horizontal, TileMetrics.padding)
        }
        .animation(.settle, value: certificate.trusted)
        .animation(.settle, value: lists.state)
    }

    // MARK: - Filter lists

    private var listsStep: some View {
        Step(done: lists.compiled, systemImage: "list.bullet.rectangle", title: "Filter lists") {
            Button("Update") {
                Task {
                    if await lists.update() { await tunnel.listsUpdated() }
                }
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.small)
            .disabled(lists.isBusy)
        } detail: {
            Text(listsDetail)
                .font(.footnote)
                .foregroundStyle(lists.state.isFailure ? AnyShapeStyle(Palette.requests) : AnyShapeStyle(Color.onAuroraSecondary))
            switch lists.state {
            case let .downloading(done, total):
                ProgressView(value: Double(done), total: Double(max(total, 1)))
                    .tint(Palette.mint)
            case .compiling:
                ProgressView()
                    .progressViewStyle(.linear)
                    .tint(Palette.mint)
            case .idle, .failed:
                EmptyView()
            }
        }
    }

    private var listsDetail: String {
        switch lists.state {
        case let .downloading(done, total): return "Downloading \(done + 1) of \(total)"
        case .compiling: return "Compiling"
        case let .failed(message): return "Update failed: \(message)"
        case .idle:
            if let report = lists.lastReport {
                return "\(report.networkRules.formatted()) request rules, \(report.cosmeticRules.formatted()) page rules, \(report.domainEntries.formatted()) blocked domains"
            }
            if let date = lists.lastUpdated {
                return "Updated \(date.formatted(date: .abbreviated, time: .shortened))"
            }
            return lists.compiled ? "Installed" : "Not downloaded yet"
        }
    }

    // MARK: - Certificate

    private var certificateStep: some View {
        Step(done: certificate.trusted, systemImage: "seal", title: "Certificate") {
            if certificate.trusted {
                StatusChip(text: "Trusted", systemImage: "checkmark", color: Palette.mint)
            } else {
                StatusChip(text: "Not trusted yet", systemImage: "exclamationmark", color: .orange)
            }
        } detail: {
            if !certificate.trusted {
                VStack(alignment: .leading, spacing: 8) {
                    instruction(1, "Tap Install profile and allow the download in Safari. If another browser opens, use Share profile instead, save it to Files and open it there.")
                    instruction(2, "Open Settings, tap Profile Downloaded, then Install.")
                    instruction(3, "Open Settings, General, About, Certificate Trust Settings and turn on Tollgate Root CA.")
                }
                .padding(.top, 2)
                certificateActions
                    .padding(.top, 4)
            }
            if let error = certificate.lastError {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(Palette.requests)
            }
        }
    }

    private func instruction(_ number: Int, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(number, format: .number)
                .font(.caption2.weight(.bold))
                .monospacedDigit()
                .frame(width: 18, height: 18)
                .background(.white.opacity(0.16), in: .circle)
            Text(text)
                .font(.footnote)
                .foregroundStyle(Color.onAuroraSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var certificateActions: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { certificateButtons }
            VStack(alignment: .leading, spacing: 8) { certificateButtons }
        }
        .buttonBorderShape(.capsule)
        .controlSize(.small)
    }

    @ViewBuilder
    private var certificateButtons: some View {
        Button {
            certificate.installProfile()
        } label: {
            Text("Install profile").foregroundStyle(Palette.deepTeal)
        }
        .buttonStyle(.borderedProminent)
        .tint(Palette.mint)
        if let url = certificate.profileURL {
            ShareLink("Share profile instead", item: url)
                .buttonStyle(.bordered)
        }
        Button("Check trust again") {
            Task {
                await certificate.refreshTrust()
                filtering.enforceTrust()
            }
        }
        .buttonStyle(.bordered)
    }

    // MARK: - HTTPS filtering

    /// Can always be turned off; turning on needs a trusted root and compiled lists.
    private var httpsBlocked: Bool {
        !filtering.httpsFiltering && (!certificate.trusted || !lists.compiled)
    }

    private var httpsStep: some View {
        Step(done: filtering.httpsFiltering, systemImage: "lock.shield", title: "HTTPS filtering") {
            Toggle("HTTPS filtering", isOn: Binding(
                get: { filtering.httpsFiltering },
                set: { filtering.setHttpsFiltering($0) }
            ))
            .labelsHidden()
            .tint(Palette.aqua)
            .disabled(httpsBlocked)
        } detail: {
            Text(httpsDetail)
                .font(.footnote)
                .foregroundStyle(Color.onAuroraSecondary)
        }
    }

    private var httpsDetail: String {
        if filtering.httpsFiltering { return "Blocks single requests and hides what ads leave behind on pages" }
        if !certificate.trusted { return "Needs the certificate to be installed and trusted" }
        if !lists.compiled { return "Needs the filter lists" }
        return "Off: only whole domains are blocked"
    }
}

/// One step of the card: a mark that turns into a check when the step is done, a title, a
/// control at the trailing edge and whatever there is to say below.
private struct Step<Trailing: View, Detail: View>: View {
    var done: Bool
    var systemImage: String
    var title: LocalizedStringKey
    @ViewBuilder var trailing: Trailing
    @ViewBuilder var detail: Detail

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: done ? "checkmark.circle.fill" : systemImage)
                .font(.title3)
                .foregroundStyle(done ? Palette.mint : Color.white.opacity(0.75))
                .contentTransition(.symbolEffect(.replace))
                .frame(width: 28, alignment: .center)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .center) {
                    Text(title)
                        .font(.body.weight(.medium))
                    Spacer(minLength: 8)
                    trailing
                }
                .frame(minHeight: 30)
                detail
            }
        }
    }
}
