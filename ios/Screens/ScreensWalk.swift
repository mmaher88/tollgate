import UIKit
import XCTest

/// Walks through the app's screens in a demo run (the app's `Demo`) and keeps a picture of
/// each. Run by `tooling/ci/screens.sh` in the `screens` workflow, once for every device and
/// appearance; the pictures are how a change to the interface is looked at without a Mac.
///
/// A step that cannot be done (a button that is not there) is written to `notes.txt` beside
/// the pictures and the walk goes on, so that one renamed button does not cost every
/// picture after it.
final class ScreensWalk: XCTestCase {
    @MainActor
    func testWalk() throws {
        continueAfterFailure = true
        let environment = ProcessInfo.processInfo.environment
        let pad = UIDevice.current.userInterfaceIdiom == .pad
        // Where screens.sh asked for the pictures. Should the variable not reach the test,
        // they go to a folder in the home directory of the machine the simulator runs on,
        // named as screens.sh names its folders, and screens.sh looks there too.
        let dark = UIScreen.main.traitCollection.userInterfaceStyle == .dark
        let fallback = (environment["SIMULATOR_HOST_HOME"] ?? NSTemporaryDirectory())
            + "/tollgate-screens/\(pad ? "ipad" : "iphone")-\(dark ? "dark" : "light")"
        let directory = URL(fileURLWithPath: environment["SCREENS_DIR"] ?? fallback, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let walk = Walk(directory: directory)
        defer { walk.finish() }

        // Everything set up, protection on.
        walk.launch("protected")
        walk.shot("home")
        guard walk.answers() else {
            walk.note("the app shows nothing that can be found: it crashed or it is stuck, and the walk ends here")
            return
        }
        walk.scroll()
        walk.shot("home-2")
        walk.scroll()
        walk.shot("home-3")
        if walk.open("Diagnostics") {
            walk.shot("diagnostics")
            walk.scroll()
            walk.shot("diagnostics-2")
            if walk.open("Report a problem", below: 2) {
                walk.shot("report")
                walk.back()
            }
            walk.back()
        }

        walk.tab("Activity")
        walk.shot("activity")
        // The control is the list's first row, and a row that has scrolled away is gone.
        if walk.open("Domains") {
            walk.shot("activity-domains")
            walk.open("All")
        }
        walk.scroll()
        walk.shot("activity-2")
        if walk.openBlock() {
            walk.shot("activity-detail")
            walk.open("Done")
        }

        walk.tab("Settings")
        walk.shot("settings")
        if walk.open("Filter lists") {
            walk.shot("filter-lists")
            walk.scroll()
            walk.shot("filter-lists-2")
            if walk.open("Add a list") {
                walk.shot("add-list")
                walk.open("Cancel")
            }
            walk.back()
        }
        if walk.open("My rules") {
            walk.shot("my-rules")
            walk.back()
        }
        if walk.open("Allowed sites") {
            walk.shot("allowed-sites")
            walk.back()
        }
        if walk.open("Learned certificate pins") {
            walk.shot("learned-pins")
            walk.back()
        }

        // Protection off: what the other tabs show above the tab bar, then turned on.
        walk.launch("off")
        walk.shot("off")
        walk.tab("Settings")
        walk.shot("off-settings")
        walk.tab("Home")
        if walk.open("Turn On") {
            walk.shot("starting", after: 0.3)
            walk.shot("started", after: 3)
        }

        // A fresh install.
        walk.launch("setup")
        walk.shot("setup")
        walk.scroll()
        walk.shot("setup-2")

        // The counters set back to zero: asked first, and Home counts anew from now.
        walk.launch("protected")
        if walk.open("Diagnostics", below: 2), walk.open("Reset counters", below: 3) {
            walk.shot("reset-ask")
            if walk.open("Reset") {
                walk.back()
                walk.shot("reset-home")
            }
        }

        if pad {
            // Upright, the sidebar lies over the screen and leaves once a place is chosen.
            // The bar at the top then names the section the place is in, and the place
            // says its own name, also over rows that pass under it.
            walk.launch("protected")
            if walk.sidebar(shown: true) {
                walk.shot("sidebar")
                if walk.open("Filter Lists") {
                    walk.shot("sidebar-filter-lists")
                    walk.scroll()
                    walk.shot("sidebar-filter-lists-2")
                }
            }
            if walk.sidebar(shown: true), walk.open("My Rules") {
                walk.shot("sidebar-my-rules")
            }
            // A screen opened from such a place has a bar with a title, as anywhere.
            if walk.sidebar(shown: true), walk.open("Diagnostics") {
                walk.shot("sidebar-diagnostics")
                walk.scroll()
                walk.shot("sidebar-diagnostics-2")
                if walk.open("Report a problem", below: 2) {
                    walk.shot("sidebar-diagnostics-report")
                    walk.back()
                }
            }

            // On its side an iPad starts with the sidebar; without it Home is at its widest.
            XCUIDevice.shared.orientation = .landscapeLeft
            walk.launch("protected")
            walk.shot("landscape-home")
            walk.tab("Activity")
            walk.shot("landscape-activity")
            walk.tab("Settings")
            walk.shot("landscape-settings")
            // The sidebar's own entry: the row in Settings is written "Allowed sites".
            if walk.open("Allowed Sites") {
                walk.shot("landscape-allowed-sites")
            }
            walk.tab("Home")
            if walk.sidebar(shown: false) {
                walk.shot("landscape-wide-home")
                walk.tab("Activity")
                walk.shot("landscape-wide-activity")
                walk.sidebar(shown: true)
            }
            walk.launch("off")
            walk.shot("landscape-off")
            XCUIDevice.shared.orientation = .portrait
        } else {
            // A large iPhone on its side is as wide as a small iPad.
            XCUIDevice.shared.orientation = .landscapeLeft
            walk.launch("protected")
            walk.shot("landscape-home")
            walk.scroll()
            walk.shot("landscape-home-2")
            walk.tab("Activity")
            walk.shot("landscape-activity")
            walk.tab("Settings")
            walk.shot("landscape-settings")
            XCUIDevice.shared.orientation = .portrait
        }
    }
}

/// The steps of a walk: launching a scenario, getting around, taking pictures.
@MainActor
private final class Walk {
    private let directory: URL
    private var app = XCUIApplication()
    private var count = 0
    private var notes: [String] = []

    init(directory: URL) {
        self.directory = directory
    }

    /// Starts the app anew in `scenario`, with nothing moving on its own.
    func launch(_ scenario: String, _ more: [String] = []) {
        app.terminate()
        app = XCUIApplication()
        app.launchArguments = ["-demo", scenario, "-demoStill", "YES"] + more
        app.launch()
        if !app.wait(for: .runningForeground, timeout: 30) { note("\(scenario): the app did not come to the foreground") }
        pause(1.5)
    }

    /// Whether the app answers at all: anything of its interface can be found.
    func answers() -> Bool {
        app.buttons.firstMatch.waitForExistence(timeout: 20)
    }

    func shot(_ name: String, after delay: TimeInterval = 0.7) {
        pause(delay)
        count += 1
        let file = directory.appendingPathComponent(String(format: "%02d-%@.png", count, name))
        do {
            try upright(XCUIScreen.main.screenshot().image).write(to: file)
        } catch {
            note("\(name): \(error.localizedDescription)")
        }
    }

    /// The picture as a PNG whose pixels are the right way up. A screenshot of a device on
    /// its side is the screen as it is built, upright, with a note that it is to be shown
    /// turned; not everything that shows a picture reads the note.
    private func upright(_ image: UIImage) throws -> Data {
        let format = UIGraphicsImageRendererFormat()
        format.scale = image.scale
        format.opaque = true
        let drawn = UIGraphicsImageRenderer(size: image.size, format: format).image { _ in
            image.draw(at: .zero)
        }
        guard let data = drawn.pngData() else { throw CocoaError(.fileWriteUnknown) }
        return data
    }

    /// Selects a tab by its title, in the tab bar or, where there is one, the sidebar.
    func tab(_ title: String) {
        for _ in 0..<2 {
            if tapFirst(of: [app.tabBars.buttons[title], app.buttons[title],
                             app.cells.containing(.staticText, identifier: title).element,
                             app.staticTexts[title]],
                        within: 3, scrolling: false) { return }
            // While the content is scrolled the tab bar is folded down to the tab that is
            // showing. Back at the top it opens again.
            app.swipeDown(velocity: .fast)
            app.swipeDown(velocity: .fast)
            pause(0.6)
        }
        note("no tab \(title)")
    }

    /// Taps the first button, link or cell with this label. True when it was there.
    ///
    /// - Parameter below: How many times to move the screen up and look again. A row far
    ///   down a list is not there to be found until the list has been moved to it, and on
    ///   a short screen the last row of Diagnostics is two moves down.
    @discardableResult
    func open(_ label: String, below: Int = 0) -> Bool {
        if tap(label) { return true }
        for _ in 0..<below {
            scroll()
            if tap(label, timeout: 2) { return true }
        }
        note("nothing to open named \(label)")
        return false
    }

    /// Shows or hides the sidebar of an iPad with the tab view's own button, unless it is
    /// that way already. True when the sidebar is now as asked.
    @discardableResult
    func sidebar(shown: Bool) -> Bool {
        // The button in the tab bar opens the sidebar, the one in the sidebar closes it.
        // The first of them does not say which way it is, so the walk has to know.
        let names = shown ? ["ToggleSideBar", "Show Sidebar"] : ["Hide Sidebar", "ToggleSideBar"]
        for name in names where tap(name, timeout: 2) {
            pause(1)
            return true
        }
        // Under a name the walk does not know: say what the buttons here are called.
        let found = app.buttons.allElementsBoundByIndex.prefix(30).map { "\($0.label) [\($0.identifier)]" }
        note("no button to \(shown ? "show" : "hide") the sidebar among: \(found.joined(separator: ", "))")
        return false
    }

    private func tap(_ label: String, timeout: TimeInterval = 4) -> Bool {
        tapFirst(of: [app.buttons[label], app.staticTexts[label], app.switches[label],
                      app.cells.containing(.staticText, identifier: label).element],
                 within: timeout)
    }

    /// Taps the first of `candidates` that is on the screen and can be tapped, looking for
    /// `timeout` seconds; with `scrolling`, scrolls once when one is there but out of sight.
    private func tapFirst(of candidates: [XCUIElement], within timeout: TimeInterval, scrolling: Bool = true) -> Bool {
        let deadline = Date(timeIntervalSinceNow: timeout)
        var scrolled = !scrolling
        repeat {
            for candidate in candidates {
                let element = candidate.firstMatch
                guard element.exists else { continue }
                if element.isHittable {
                    element.tap()
                    pause(0.8)
                    return true
                }
                if !scrolled {
                    scrolled = true
                    app.swipeUp()
                }
            }
            pause(0.25)
        } while Date() < deadline
        return false
    }

    /// Taps a block in Activity's list: the first row in sight that names a time of day,
    /// which the rows of the list do and nothing else that can be tapped does. By its
    /// digits: what stands between a time and its AM is not the space a keyboard types.
    func openBlock() -> Bool {
        let rows = app.buttons.matching(NSPredicate(format: "label MATCHES %@", "(?s).*[0-9]:[0-9][0-9].*"))
        for index in 0..<min(rows.count, 12) {
            let row = rows.element(boundBy: index)
            if row.isHittable {
                row.tap()
                pause(0.8)
                return true
            }
        }
        // By where the rows are, then: the list is the whole screen, or its right side
        // where Activity has two panes. A block that opened has a Done button.
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.75, dy: 0.45)).tap()
        if app.buttons["Done"].waitForExistence(timeout: 3) { return true }
        // Say what the buttons here are called.
        let found = app.buttons.allElementsBoundByIndex.prefix(24).map { "\($0.label) [\($0.identifier)]" }
        note("no block in sight to open among: \(found.joined(separator: ", "))")
        return false
    }

    func back() {
        // By its name first: on an iPad the first button of the bar may be the sidebar's.
        // And not only in the bar: the iPhone that folds keeps the button in the strip at
        // the side of its screen.
        for button in [app.navigationBars.buttons["BackButton"].firstMatch,
                       app.buttons["BackButton"].firstMatch,
                       app.navigationBars.buttons["Back"].firstMatch,
                       app.buttons["Back"].firstMatch,
                       app.navigationBars.buttons.firstMatch] {
            if button.waitForExistence(timeout: 1.5), button.isHittable {
                button.tap()
                pause(0.6)
                return
            }
        }
        // Under a name the walk does not know: say what the buttons here are called.
        let found = app.buttons.allElementsBoundByIndex.prefix(20).map { "\($0.label) [\($0.identifier)]" }
        note("no back button among: \(found.joined(separator: ", "))")
    }

    /// Moves what is on the screen up by half its height: a finger put down low and
    /// lifted high, with no flick at the end. (The app's own swipe did nothing to an
    /// iPhone on its side: the picture after it was the picture before it.)
    func scroll() {
        let from = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.72))
        let to = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.22))
        from.press(forDuration: 0.05, thenDragTo: to, withVelocity: .default, thenHoldForDuration: 0.15)
        pause(0.5)
    }

    func note(_ text: String) {
        notes.append(text)
    }

    func finish() {
        app.terminate()
        let text = notes.isEmpty ? "every step was done\n" : notes.joined(separator: "\n") + "\n"
        try? text.write(to: directory.appendingPathComponent("notes.txt"), atomically: true, encoding: .utf8)
    }

    private func pause(_ seconds: TimeInterval) {
        RunLoop.current.run(until: Date(timeIntervalSinceNow: seconds))
    }
}
