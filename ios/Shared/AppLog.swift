import os

/// A logger that writes to the unified log, as `os.Logger` does, and to this process's
/// `LogFile`, which a problem report sends. It takes the calls `Logger` takes, a literal
/// with interpolations that may say `privacy:`, so a call reads the same with either.
struct AppLog: Sendable {
    private let logger: Logger
    private let category: String

    init(subsystem: String, category: String) {
        logger = Logger(subsystem: subsystem, category: category)
        self.category = category
    }

    func debug(_ message: Message) {
        logger.debug("\(message.text, privacy: .public)")
        LogFile.shared.append(level: "debug", category: category, message: message.text)
    }

    func info(_ message: Message) {
        logger.info("\(message.text, privacy: .public)")
        LogFile.shared.append(level: "info", category: category, message: message.text)
    }

    func warning(_ message: Message) {
        logger.warning("\(message.text, privacy: .public)")
        LogFile.shared.append(level: "warn", category: category, message: message.text)
    }

    func error(_ message: Message) {
        logger.error("\(message.text, privacy: .public)")
        LogFile.shared.append(level: "error", category: category, message: message.text)
    }

    enum Privacy: Sendable {
        case `public`
        case `private`
    }

    /// The text of a log call. A value marked private is left out of it, as it is left out
    /// of the unified log.
    struct Message: ExpressibleByStringInterpolation, Sendable {
        let text: String

        init(stringLiteral value: String) {
            text = value
        }

        init(stringInterpolation: StringInterpolation) {
            text = stringInterpolation.text
        }

        struct StringInterpolation: StringInterpolationProtocol, Sendable {
            var text = ""

            init(literalCapacity: Int, interpolationCount: Int) {
                text.reserveCapacity(literalCapacity)
            }

            mutating func appendLiteral(_ literal: String) {
                text += literal
            }

            mutating func appendInterpolation<Value>(_ value: Value, privacy: Privacy = .public) {
                text += privacy == .public ? String(describing: value) : "<private>"
            }
        }
    }
}
