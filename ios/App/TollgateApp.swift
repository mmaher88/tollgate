import BackgroundTasks
import SwiftUI

/// The app's long-lived objects, shared by the UI and the background refresh task.
@MainActor
final class AppModel {
    static let shared = AppModel()

    let tunnel: TunnelController
    let lists = ListUpdater()
    let certificate: CertificateManager
    /// HTTPS filtering as the owner set it, kept in step with the certificate's trust.
    let filtering: FilteringModel
    /// What was blocked in the last moments, for the meters on Home and above the tab bar.
    let pulse = BlockPulse()

    private init() {
        let tunnel = TunnelController()
        let certificate = CertificateManager()
        self.tunnel = tunnel
        self.certificate = certificate
        filtering = FilteringModel(tunnel: tunnel, certificate: certificate)
        #if DEBUG
        if let scenario = Demo.scenario { tunnel.runDemo(DemoTunnel(scenario)) }
        #endif
    }

    /// The refresh in flight, shared by every caller.
    private var refreshTask: Task<Bool, Never>?

    /// Starts refreshing stale or missing lists, or compiling pending settings changes,
    /// then hands the result to the tunnel. Returns the refresh in flight (a new one or the
    /// one already running), or nil when there is nothing to do. The work runs in its own
    /// task, so views going away or the tunnel status changing do not cancel a download;
    /// callers that want to cancel it (the background task) cancel the returned task. A
    /// deadline keeps the uninterruptible compile from starting when a background task is
    /// about to run out of time.
    @discardableResult
    func startRefreshIfNeeded(deadline: Date? = nil) -> Task<Bool, Never>? {
        #if DEBUG
        if Demo.isOn { return nil } // a demo run updates only when asked to
        #endif
        if let refreshTask { return refreshTask }
        guard lists.needsWork, !lists.isBusy else { return nil }
        let task = Task { @MainActor in
            defer { self.refreshTask = nil }
            if tunnel.status == .invalid { await tunnel.load() }
            let compiled: Bool
            if lists.isStale {
                compiled = await lists.update(deadline: deadline)
            } else {
                compiled = await lists.applySettings()
            }
            if compiled { await tunnel.listsUpdated() }
            return compiled
        }
        refreshTask = task
        return task
    }

    /// The background refresh task's work: waits for the refresh and cancels it when the
    /// background task expires.
    func refreshInBackground(deadline: Date) async {
        guard let task = startRefreshIfNeeded(deadline: deadline) else { return }
        _ = await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
    }
}

enum ListRefresh {
    static let identifier = "dev.tollgate.lists-refresh"

    /// Asks iOS to run the refresh task no earlier than `date` (usually
    /// `ListUpdater.nextRefreshDate`). Resubmitting replaces the request.
    static func schedule(at date: Date) {
        let request = BGAppRefreshTaskRequest(identifier: identifier)
        request.earliestBeginDate = date
        try? BGTaskScheduler.shared.submit(request)
    }
}

@main
struct TollgateApp: App {
    @Environment(\.scenePhase) private var scenePhase

    /// Whether this run asked for nothing to move on its own (a demo run does, for the
    /// pictures the `screens` workflow takes).
    private static var still: Bool {
        #if DEBUG
        return Demo.still
        #else
        return false
        #endif
    }

    init() {
        #if DEBUG
        Demo.prepare()
        #endif
        setLogger(logger: OSLogCoreLogger(subsystem: "dev.tollgate.core"), maxLevel: .info)
        // Says in the log file, which a problem report sends, where a run of the app begins.
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "?"
        let commit = Bundle.main.infoDictionary?["TollgateBuildCommit"] as? String ?? "?"
        AppLog(subsystem: "dev.tollgate.app", category: "app")
            .info("launched, build \(build, privacy: .public) (\(commit, privacy: .public))")
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(AppModel.shared.tunnel)
                .environmentObject(AppModel.shared.lists)
                .environmentObject(AppModel.shared.certificate)
                .environment(AppModel.shared.filtering)
                .environment(AppModel.shared.pulse)
                .environment(\.stillness, Self.still)
        }
        .commands {
            if !Probe.without("commands") {
                ProtectionCommands(tunnel: AppModel.shared.tunnel, lists: AppModel.shared.lists)
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { ListRefresh.schedule(at: AppModel.shared.lists.nextRefreshDate) }
        }
        .backgroundTask(.appRefresh(ListRefresh.identifier)) {
            // A follow-up in case this run is cut short; replaced once it finishes.
            ListRefresh.schedule(at: Date(timeIntervalSinceNow: ListUpdater.partialRetry))
            await AppModel.shared.refreshInBackground(deadline: Date().addingTimeInterval(20))
            // After the run, so a failed or partial one is retried with the short backoff.
            let next = await MainActor.run { AppModel.shared.lists.nextRefreshDate }
            ListRefresh.schedule(at: next)
        }
    }
}
