import Observation
import SwiftUI

/// Where in the app the owner is: the tab, and what is open on Home.
@MainActor
@Observable
final class AppRouter {
    enum Tab: Hashable {
        case home
        case activity
        case settings
        // The rest are places inside Settings. Where there is room for a sidebar (an iPad,
        // mostly) each is listed there as a place of its own.
        case filterLists
        case myRules
        case allowedSites
        case neverFiltered
        case learnedPins
        case diagnostics
        case report

        /// Whether the tab only exists in the sidebar, and not in a tab bar.
        var sidebarOnly: Bool {
            switch self {
            case .home, .activity, .settings: false
            default: true
            }
        }
    }

    var tab: Tab = .home
    var homePath: [HomeRoute] = []

    /// Opens Diagnostics from wherever the owner is.
    func showDiagnostics() {
        tab = .home
        if homePath != [.diagnostics] { homePath = [.diagnostics] }
    }
}
