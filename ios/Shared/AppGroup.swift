import Foundation

/// The App Group shared by the app and the tunnel extension. The identifier is injected
/// into Info.plist from tooling/config.env when the project is generated.
enum AppGroup {
    static var identifier: String? {
        Bundle.main.object(forInfoDictionaryKey: "TollgateAppGroup") as? String
    }

    static var containerURL: URL? {
        #if DEBUG && targetEnvironment(simulator)
        // A demo run in the simulator (see the app's `Demo`) keeps its files to itself.
        if let demo = demoContainerURL { return demo }
        #endif
        guard let identifier else { return nil }
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier)
    }

    /// Directory the Rust core reads and writes: config.json, ca.pem, ca.key, engine.dat,
    /// domains.bin, learned-pins.json and counters.json. Created on first use.
    static var coreDirectory: URL? {
        guard let base = containerURL else { return nil }
        let directory = base.appendingPathComponent("core", isDirectory: true)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }
}

#if DEBUG && targetEnvironment(simulator)
extension AppGroup {
    /// Where a demo run (`-demo <scenario>` among the launch arguments) keeps what the App
    /// Group holds on a device: a directory of its own, which the run starts by emptying.
    static let demoContainerURL: URL? = {
        guard let scenario = UserDefaults.standard.string(forKey: "demo") else { return nil }
        return FileManager.default.temporaryDirectory
            .appendingPathComponent("demo-\(scenario)", isDirectory: true)
    }()
}
#endif
