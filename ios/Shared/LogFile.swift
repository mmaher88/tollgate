import Foundation

/// Keeps the recent log lines of one process, the app or the tunnel, in a file in the App
/// Group, so that a problem report can include them. The unified log can only be read from
/// a computer, and the tunnel's lines have to outlive the tunnel: a report is often about a
/// tunnel that stopped or was killed.
///
/// Lines are appended as they are logged. When the file passes `limit` it becomes
/// `<name>.1.log` and a new one starts, so between one and two times `limit` is kept.
final class LogFile: @unchecked Sendable {
    /// The file of this process.
    static let shared = LogFile(name: Bundle.main.bundleURL.pathExtension == "appex" ? tunnel : app)

    static let tunnel = "tunnel"
    static let app = "app"
    private static let limit = 256 * 1024

    private let name: String
    /// Everything below is only touched on this queue.
    private let queue = DispatchQueue(label: "dev.tollgate.logfile")
    private var handle: FileHandle?
    private var size = 0
    /// Lines logged while the file could not be opened: after a restart the tunnel can run
    /// before the first unlock, when the shared files cannot be written yet.
    private var waiting: [String] = []
    private let stamp: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()

    private init(name: String) {
        self.name = name
    }

    private static var directory: URL? {
        guard let base = AppGroup.containerURL else { return nil }
        let directory = base.appendingPathComponent("logs", isDirectory: true)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    func append(level: String, category: String, message: String) {
        let date = Date()
        queue.async {
            self.write("\(self.stamp.string(from: date)) \(level) [\(category)] \(message)\n")
        }
    }

    /// Returns once everything logged so far is in the file.
    func flush() {
        queue.sync {}
    }

    /// The end of a process's log, at most `maxBytes` of it, starting at a whole line.
    static func tail(of name: String, maxBytes: Int) -> String {
        guard let directory = Self.directory else { return "" }
        var data = Data()
        for file in ["\(name).1.log", "\(name).log"] {
            if let part = try? Data(contentsOf: directory.appendingPathComponent(file)) {
                data.append(part)
            }
        }
        if data.count > maxBytes {
            data = Data(data.suffix(maxBytes))
            if let newline = data.firstIndex(of: 0x0A) {
                data = Data(data.suffix(from: data.index(after: newline)))
            }
        }
        return String(decoding: data, as: UTF8.self)
    }

    private func write(_ line: String) {
        if handle == nil { open() }
        guard let handle else {
            if waiting.count < 500 { waiting.append(line) }
            return
        }
        var data = Data()
        for earlier in waiting { data.append(Data(earlier.utf8)) }
        waiting.removeAll()
        data.append(Data(line.utf8))
        do {
            try handle.write(contentsOf: data)
        } catch {
            try? handle.close()
            self.handle = nil
            return
        }
        size += data.count
        if size > Self.limit { rotate() }
    }

    private func open() {
        guard let directory = Self.directory else { return }
        let url = directory.appendingPathComponent("\(name).log")
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil)
        }
        guard let handle = try? FileHandle(forWritingTo: url),
              let end = try? handle.seekToEnd()
        else { return }
        size = Int(end)
        self.handle = handle
    }

    private func rotate() {
        guard let directory = Self.directory else { return }
        try? handle?.close()
        handle = nil
        size = 0
        let current = directory.appendingPathComponent("\(name).log")
        let previous = directory.appendingPathComponent("\(name).1.log")
        try? FileManager.default.removeItem(at: previous)
        try? FileManager.default.moveItem(at: current, to: previous)
    }
}
