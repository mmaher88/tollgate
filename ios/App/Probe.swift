import SwiftUI

/// Switches for finding a fault that only shows in the simulator of the `screens` workflow,
/// where nothing can be stepped through: a demo run can leave parts of the interface out
/// (`-demoWithout`, see `Demo`), and say on its console what made its views draw again
/// (`-demoTrace`). `tooling/ci/screens.sh` starts the app once for every part when the app
/// does not get round to drawing. Outside a demo run nothing is left out and nothing is
/// printed.
enum Probe {
    static func without(_ part: String) -> Bool {
        #if DEBUG
        return Demo.without.contains(part)
        #else
        return false
        #endif
    }

    static func log(_ text: @autoclosure () -> String) {
        #if DEBUG
        if Demo.trace { print("probe: \(text())") }
        #endif
    }
}

extension View {
    /// The view with `change` applied, unless this run leaves `part` out.
    @ViewBuilder
    func unless<Changed: View>(_ part: String, @ViewBuilder _ change: (Self) -> Changed) -> some View {
        if Probe.without(part) { self } else { change(self) }
    }

    /// Says on the console what made this view's body run. Called from the body.
    static func traceChanges() {
        #if DEBUG
        if Demo.trace { _printChanges() }
        #endif
    }
}
