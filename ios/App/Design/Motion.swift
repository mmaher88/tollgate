import SwiftUI

extension EnvironmentValues {
    /// True when nothing may move on its own: the backdrop does not drift and nothing
    /// breathes or glints. Set for a demo run that asks for it (`-demoStill YES`); Reduce
    /// Motion has the same effect through `MotionAllowed`.
    @Entry var stillness = false
}

/// Whether decorative, repeating motion may run here: not with Reduce Motion, not in Low
/// Power Mode, where an aurora drifting under glass is not worth its battery, and not in a
/// run that asked for stillness. Changes of state (protection going on, a number counting
/// up) animate either way.
@propertyWrapper
struct MotionAllowed: DynamicProperty {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.stillness) private var stillness

    init() {}

    var wrappedValue: Bool {
        !reduceMotion && !stillness && !ProcessInfo.processInfo.isLowPowerModeEnabled
    }
}

extension Animation {
    /// How the interface answers a change of protection: unhurried, with no overshoot.
    static let protection = Animation.smooth(duration: 0.9)
    /// How content settles when the layout changes.
    static let settle = Animation.spring(duration: 0.5, bounce: 0.18)
}
