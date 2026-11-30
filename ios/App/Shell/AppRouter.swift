import Observation
import SwiftUI

/// Where in the app the owner is: the tab, and what is open on Home.
///
/// Both are written through bindings, by `TabView` and by `NavigationStack`, and an
/// observable object tells its observers of every write, of the value it already had too.
/// The iPad's tab view writes its selection back while it lays itself out: with plain
/// properties each such write started another pass, and the app never drew a frame. So
/// the setters here keep a value that has not changed to themselves.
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

    var tab: Tab {
        get { selectedTab }
        set {
            Probe.log("tab <- \(newValue), was \(selectedTab)")
            if newValue != selectedTab { selectedTab = newValue }
        }
    }

    var homePath: [HomeRoute] {
        get { pathOnHome }
        set {
            Probe.log("path on Home <- \(newValue), was \(pathOnHome)")
            if newValue != pathOnHome { pathOnHome = newValue }
        }
    }

    private var selectedTab = Tab.home
    private var pathOnHome: [HomeRoute] = []
}
