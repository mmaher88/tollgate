import NetworkExtension
import SwiftUI

/// The frame of the app: three tabs, which become a bar at the top or a sidebar where there
/// is room, with the places inside Settings listed in the sidebar as well.
///
/// It reads nothing that changes while the app runs but the selected tab and the width
/// class: every tab's screen is made anew whenever this view's body runs, so the counters,
/// which change every two seconds, are `KeepsCurrent`'s to watch and not this view's.
struct RootView: View {
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var router = AppRouter()
    /// What the owner made of the sidebar and the tab bar on an iPad: which of the
    /// sidebar's places are also in the bar, and the order of the sections.
    @AppStorage("tabs.customization") private var customization: TabViewCustomization

    /// Whether the tab view has a sidebar to offer: on an iPad, in a window wide enough.
    /// A large iPhone on its side is wide enough too, and has none.
    private var hasSidebar: Bool {
        Device.isPad && sizeClass == .regular
    }

    var body: some View {
        @Bindable var router = router
        TabView(selection: $router.tab) {
            // The three tabs stay where they are; the rest can be arranged.
            Tab("Home", systemImage: "shield.lefthalf.filled", value: AppRouter.Tab.home) {
                HomeView().tint(Palette.accent)
            }
            .customizationID("home")
            .customizationBehavior(.disabled, for: .sidebar, .tabBar)
            Tab("Activity", systemImage: "list.bullet.rectangle", value: AppRouter.Tab.activity) {
                BlockLogView().tint(Palette.accent)
            }
            .customizationID("activity")
            .customizationBehavior(.disabled, for: .sidebar, .tabBar)
            Tab("Settings", systemImage: "gearshape", value: AppRouter.Tab.settings) {
                SettingsView().tint(Palette.accent)
            }
            .customizationID("settings")
            .customizationBehavior(.disabled, for: .sidebar, .tabBar)

            // The sections are the sidebar's: they are not in the tab bar at the top of an
            // iPad unless the owner drags one of their places there. Where there is no
            // sidebar there are none, and these places are reached through Settings.
            // Reached from the sidebar a place has no screen before it and nothing that
            // names it, so each says its own name (`sidebarPlace`).
            TabSection("Blocking") {
                Tab("Filter Lists", systemImage: "checklist", value: AppRouter.Tab.filterLists) {
                    NavigationStack { FilterListsView().sidebarPlace("Filter lists") }.tint(Palette.accent)
                }
                .customizationID("filterLists")
                Tab("My Rules", systemImage: "pencil.and.list.clipboard", value: AppRouter.Tab.myRules) {
                    NavigationStack { MyRulesView().sidebarPlace("My rules", inset: 16) }.tint(Palette.accent)
                }
                .customizationID("myRules")
            }
            .customizationID("section.blocking")
            .defaultVisibility(.hidden, for: .tabBar)
            .hidden(!hasSidebar)

            TabSection("Exceptions") {
                Tab("Allowed Sites", systemImage: "checkmark.shield", value: AppRouter.Tab.allowedSites) {
                    NavigationStack { HostListEditor.allowedSites.sidebarPlace("Allowed sites") }.tint(Palette.accent)
                }
                .customizationID("allowedSites")
                Tab("Never Filtered", systemImage: "lock.open", value: AppRouter.Tab.neverFiltered) {
                    NavigationStack { HostListEditor.neverFiltered.sidebarPlace("Never filtered") }.tint(Palette.accent)
                }
                .customizationID("neverFiltered")
                Tab("Learned Pins", systemImage: "pin", value: AppRouter.Tab.learnedPins) {
                    NavigationStack { PinsView().sidebarPlace("Learned pins") }.tint(Palette.accent)
                }
                .customizationID("learnedPins")
            }
            .customizationID("section.exceptions")
            .defaultVisibility(.hidden, for: .tabBar)
            .hidden(!hasSidebar)

            TabSection("Support") {
                Tab("Diagnostics", systemImage: "waveform.path.ecg", value: AppRouter.Tab.diagnostics) {
                    NavigationStack { DiagnosticsView().sidebarPlace("Diagnostics") }.tint(Palette.accent)
                }
                .customizationID("diagnostics")
                Tab("Report a Problem", systemImage: "exclamationmark.bubble", value: AppRouter.Tab.report) {
                    NavigationStack { ReportView().sidebarPlace("Report a problem") }.tint(Palette.accent)
                }
                .customizationID("report")
            }
            .customizationID("section.support")
            .defaultVisibility(.hidden, for: .tabBar)
            .hidden(!hasSidebar)
        }
        .tabViewStyle(.sidebarAdaptable)
        .tabViewCustomization($customization)
        .tabBarMinimizeBehavior(.onScrollDown)
        // A tab bar at the bottom is as wide as the accessory above it, and a short capsule
        // without one. Taken away on Home, the accessory made the bar change its width at
        // every change of tab to or from Home, in the middle of the bar's own animation.
        // So with the bar at the bottom it stays on every tab. With the bar at the top
        // nothing of the bar depends on it, and Home, which says all of it, does without.
        .protectionAccessory(shown: !hasSidebar || router.tab != .home)
        // The frame's own tint; every tab's screens have the app's (see `Palette.chrome`).
        .tint(hasSidebar ? Palette.chrome : Palette.accent)
        .environment(router)
        // A place that only the sidebar lists has no tab to stand on once the window is
        // too narrow for a sidebar; Settings leads to all of them.
        .onChange(of: hasSidebar) { _, hasSidebar in
            if !hasSidebar, router.tab.sidebarOnly { router.tab = .settings }
        }
        .modifier(KeepsCurrent())
    }
}

/// Keeps the app's picture of the world current while it is in front, whichever tab is
/// showing: the tunnel's counters, the trust in the certificate, the age of the lists. What
/// has to happen at launch happens when Home comes into sight (see `HomeView`), which it
/// does at launch.
private struct KeepsCurrent: ViewModifier {
    @EnvironmentObject private var tunnel: TunnelController
    @EnvironmentObject private var certificate: CertificateManager
    @Environment(FilteringModel.self) private var filtering
    @Environment(BlockPulse.self) private var pulse
    @Environment(\.scenePhase) private var scenePhase

    func body(content: Content) -> some View {
        content
            .task(id: tunnel.status) {
                if tunnel.status == .connected {
                    updateListsIfMissing()
                } else {
                    pulse.reset()
                }
            }
            // The counters are read every two seconds while the tunnel runs and the app is
            // in front. Read every time: a tunnel restarted while the app was suspended may
            // report the same status before and after.
            .task(id: Watch(connected: tunnel.status == .connected, active: scenePhase == .active)) {
                guard scenePhase == .active else { return }
                while tunnel.status == .connected, !Task.isCancelled {
                    // Only an answer is a reading: counters left over from before a gap
                    // would make everything blocked meanwhile look like one moment's work.
                    if await tunnel.refreshStats() { pulse.record(tunnel.stats) }
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                }
            }
            .onChange(of: scenePhase) { _, phase in
                guard phase == .active else { return }
                Task {
                    await tunnel.refreshStats()
                    await certificate.refreshTrust()
                    filtering.enforceTrust()
                    updateListsIfMissing()
                    await tunnel.applyPendingListUpdate()
                }
            }
            .onChange(of: certificate.trusted) { _, _ in filtering.enforceTrust() }
    }

    /// What decides whether the counters are being read.
    private struct Watch: Equatable {
        var connected: Bool
        var active: Bool
    }

    /// Downloads the lists when they are missing (offline at first launch, a failed first
    /// attempt) or more than a day old, then hands them to the tunnel. Not awaited: the
    /// download belongs to AppModel, so switching tabs or a tunnel status change does not
    /// cancel it.
    private func updateListsIfMissing() {
        AppModel.shared.startRefreshIfNeeded()
    }
}

private extension View {
    /// Shows `ProtectionAccessory` above the tab bar while `shown`. Before iOS 26.1 an
    /// accessory cannot be taken away again, so there it stays on every tab.
    @ViewBuilder
    func protectionAccessory(shown: Bool) -> some View {
        if #available(iOS 26.1, *) {
            tabViewBottomAccessory(isEnabled: shown) { ProtectionAccessory() }
        } else {
            tabViewBottomAccessory { ProtectionAccessory() }
        }
    }
}

/// The app's own menu, in the menu bar of an iPad and under its keyboard shortcuts.
struct ProtectionCommands: Commands {
    @ObservedObject var tunnel: TunnelController
    @ObservedObject var lists: ListUpdater

    var body: some Commands {
        CommandMenu("Protection") {
            Button(tunnel.isOn ? "Turn Off" : "Turn On") {
                Task {
                    if tunnel.isOn { await tunnel.stop() } else { await tunnel.start() }
                }
            }
            .keyboardShortcut("p", modifiers: [.command, .shift])
            .disabled(tunnel.busy)

            Button("Update Filter Lists") {
                Task {
                    if await lists.update() { await tunnel.listsUpdated() }
                }
            }
            .keyboardShortcut("u", modifiers: .command)
            .disabled(lists.isBusy)
        }
    }
}
