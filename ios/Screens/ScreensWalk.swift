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
        let directory = URL(fileURLWithPath: environment["SCREENS_DIR"] ?? NSTemporaryDirectory() + "tollgate-screens",
                            isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let walk = Walk(directory: directory, pad: UIDevice.current.userInterfaceIdiom == .pad)
        defer { walk.finish() }

        walk.launch("protected")
        walk.shot("home")
        walk.scroll()
        walk.shot("home-2")
        walk.scroll()
        walk.shot("home-3")

        walk.tab("Activity")
        walk.shot("activity")

        walk.tab("Settings")
        walk.shot("settings")
        if walk.open("Filter lists") {
            walk.shot("filter-lists")
            walk.back()
        }

        walk.launch("off")
        walk.shot("home-off")

        walk.launch("setup")
        walk.shot("home-setup")
    }
}

/// The steps of a walk: launching a scenario, getting around, taking pictures.
@MainActor
private final class Walk {
    private let directory: URL
    private let pad: Bool
    private var app = XCUIApplication()
    private var count = 0
    private var notes: [String] = []

    init(directory: URL, pad: Bool) {
        self.directory = directory
        self.pad = pad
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

    func shot(_ name: String) {
        pause(0.7)
        count += 1
        let file = directory.appendingPathComponent(String(format: "%02d-%@.png", count, name))
        do {
            try XCUIScreen.main.screenshot().pngRepresentation.write(to: file)
        } catch {
            note("\(name): \(error.localizedDescription)")
        }
    }

    /// Selects a tab by its title, in the tab bar or, where there is none, the sidebar.
    func tab(_ title: String) {
        for candidate in [app.tabBars.buttons[title], app.buttons[title], app.staticTexts[title]] {
            if candidate.waitForExistence(timeout: 3), candidate.isHittable {
                candidate.tap()
                pause(0.8)
                return
            }
        }
        note("no tab \(title)")
    }

    /// Taps the first button, link or cell with this label. True when it was there.
    @discardableResult
    func open(_ label: String) -> Bool {
        for candidate in [app.buttons[label], app.staticTexts[label], app.cells.containing(.staticText, identifier: label).element] {
            let element = candidate.firstMatch
            if element.waitForExistence(timeout: 3) {
                if !element.isHittable { app.swipeUp() }
                if element.isHittable {
                    element.tap()
                    pause(0.8)
                    return true
                }
            }
        }
        note("nothing to open named \(label)")
        return false
    }

    func back() {
        let button = app.navigationBars.buttons.firstMatch
        if button.waitForExistence(timeout: 3), button.isHittable {
            button.tap()
            pause(0.6)
        } else {
            note("no back button")
        }
    }

    func scroll() {
        app.swipeUp()
        pause(0.4)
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
