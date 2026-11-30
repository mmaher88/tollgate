import NetworkExtension
import SwiftUI

/// What the app and the tunnel know about themselves: the build, the tunnel process, its
/// counters that are about the tunnel's own work and not about blocking, and a few probes.
/// Reached from Home and from Settings; "Report a problem" is at the bottom.
struct DiagnosticsView: View {
    @EnvironmentObject private var tunnel: TunnelController
    @Environment(\.scenePhase) private var scenePhase
    @State private var heartbeat: TunnelHeartbeat?

    var body: some View {
        List {
            Section("App") {
                LabeledContent("Core version", value: coreVersion())
                LabeledContent("Build", value: AppBuild.label)
            }

            Section("Tunnel") {
                LabeledContent("Protection", value: tunnel.status.label)
                if let startedAt = tunnel.stats?.tunnelStartedAt ?? heartbeat?.startedAt {
                    LabeledContent("Tunnel started", value: startedAt.formatted(date: .omitted, time: .standard))
                }
                if let stats = tunnel.stats {
                    LabeledContent("Tunnel memory available",
                                   value: ByteCountFormatter.string(fromByteCount: Int64(stats.availableMemoryBytes), countStyle: .memory))
                    LabeledContent("Tunnel processor time", value: stats.cpuTimeText)
                }
            }

            if let stats = tunnel.stats {
                Section("Traffic") {
                    LabeledContent("Data filtered", value: TunnelStats.dataText(stats.bytesIntercepted))
                    LabeledContent("Data passed through", value: TunnelStats.dataText(stats.bytesPassthrough))
                    LabeledContent("DNS queries", value: stats.dnsQueries.formatted())
                    LabeledContent("Connections filtered", value: stats.connectionsIntercepted.formatted())
                    LabeledContent("Connections passed through", value: stats.connectionsPassthrough.formatted())
                    LabeledContent("Connection resets", value: stats.connectionResets.formatted())
                    LabeledContent("DNS failures", value: stats.dnsFailed.formatted())
                }
                Section("Certificate") {
                    LabeledContent("Certificate rejections", value: stats.tlsClientRejections.formatted())
                    LabeledContent("Silent certificate refusals", value: stats.tlsSilentRefusals.formatted())
                }
            }

            Section {
                Button("Ping tunnel", systemImage: "dot.radiowaves.left.and.right") {
                    Task { await tunnel.sendForDisplay(.ping) }
                }
                .disabled(tunnel.status != .connected)
                Button(role: .destructive) {
                    Task { await tunnel.sendForDisplay(.probeMemory) }
                } label: {
                    DestructiveLabel("Probe memory (kills the tunnel)", systemImage: "memorychip")
                }
                .disabled(tunnel.status != .connected)
                if let reply = tunnel.lastReply {
                    LabeledContent("Reply", value: reply)
                }
                Button("Refresh", systemImage: "arrow.clockwise") {
                    heartbeat = TunnelHeartbeat.read()
                    Task { await tunnel.refreshStats() }
                }
            } header: {
                Text("Probes")
            }

            Section {
                NavigationLink {
                    // Opened from here it has a bar with its title, also where this screen
                    // is one that names itself.
                    ReportView().environment(\.isSidebarPlace, false)
                } label: {
                    SettingsLabel(title: "Report a problem", systemImage: "exclamationmark.bubble.fill", color: .red)
                }
            }
        }
        .formScreen(compactTitle: .inline)
        .monospacedDigit()
        .navigationTitle("Diagnostics")
        // The tunnel's heartbeat file, read at every change of status, whenever the app
        // comes to the front, and every two seconds while the tunnel runs: a tunnel
        // restarted while the app was suspended may report the same status before and after.
        .task(id: tunnel.status) {
            heartbeat = TunnelHeartbeat.read()
            await tunnel.refreshStats()
            while tunnel.status == .connected, !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                heartbeat = TunnelHeartbeat.read()
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { heartbeat = TunnelHeartbeat.read() }
        }
    }
}

extension NEVPNStatus {
    var label: String {
        switch self {
        case .invalid: "Not configured"
        case .disconnected: "Off"
        case .connecting: "Starting"
        case .connected: "On"
        case .reasserting: "Reconnecting"
        case .disconnecting: "Stopping"
        @unknown default: "Unknown"
        }
    }
}
