import os

/// Forwards the Rust core's `log` records to the unified logging system, one category per
/// Rust module target, so `pymobiledevice3 syslog live` shows them with the Swift logs, and
/// to this process's `LogFile`, which a problem report sends.
final class OSLogCoreLogger: CoreLogger {
    private let subsystem: String

    init(subsystem: String) {
        self.subsystem = subsystem
    }

    func log(level: LogLevel, target: String, message: String) {
        let logger = Logger(subsystem: subsystem, category: target)
        let name: String
        switch level {
        case .error:
            logger.error("\(message, privacy: .public)")
            name = "error"
        case .warn:
            logger.warning("\(message, privacy: .public)")
            name = "warn"
        case .info:
            logger.info("\(message, privacy: .public)")
            name = "info"
        case .debug, .trace:
            logger.debug("\(message, privacy: .public)")
            name = "debug"
        }
        LogFile.shared.append(level: name, category: target, message: message)
    }
}
