import Foundation
import NetworkExtension
import Security
import UIKit

/// A problem report: what the owner wrote, the state of the app and, when asked for, the
/// recent blocks and the logs. `GitHubIssues` files it as an issue on the app's repository,
/// where it is public.
struct ProblemReport {
    var title: String
    /// The text of the issue, in Markdown.
    var body: String
    /// The logs, which are too long for the issue itself and follow it as comments.
    var attachments: [Attachment] = []

    struct Attachment {
        var name: String
        var text: String
    }

    /// The whole report as one text, for the clipboard.
    var text: String {
        var text = "# \(title)\n\n\(body)\n"
        for attachment in attachments {
            text += "\n## \(attachment.name)\n\n````\n\(attachment.text)\n````\n"
        }
        return text
    }

    /// Collects the report. `details` is what the owner wrote.
    @MainActor
    static func make(details: String, includeLogs: Bool, includeActivity: Bool,
                     tunnel: TunnelController, lists: ListUpdater,
                     certificate: CertificateManager) async -> ProblemReport {
        let details = details.trimmingCharacters(in: .whitespacesAndNewlines)
        let firstLine = details.split(separator: "\n").first.map(String.init) ?? "No description"
        var report = ProblemReport(title: "App report: \(firstLine.prefix(72))", body: details)

        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "?"
        let build = info?["CFBundleVersion"] as? String ?? "?"
        let commit = info?["TollgateBuildCommit"] as? String ?? "?"
        let config = CoreConfig.load()
        let settings = ListSettings.load()
        let enabled = FilterLists.defaults.filter { settings.isEnabled($0) }.map(\.name)

        var rows: [(String, String)] = [
            ("App", "\(version), build \(build) (\(commit))"),
            ("Core", coreVersion()),
            ("Device", "\(deviceModel()), iOS \(UIDevice.current.systemVersion)"),
            ("Sent", Date().ISO8601Format()),
            ("Protection", tunnel.status.label),
        ]
        if let error = tunnel.lastError {
            rows.append(("Last error", error))
        }
        let filtering = config.mitmEnabled ? "on" : "off"
        let active = (tunnel.stats?.httpsFilteringActive ?? false) ? ", active in the tunnel" : ""
        rows.append(("HTTPS filtering", filtering + active))
        rows.append(("Cosmetic filtering", config.cosmeticFiltering ? "on" : "off"))
        rows.append(("Videos kept paused", config.pauseVideos ? "on" : "off"))
        rows.append(("Certificate", certificate.evaluated ? (certificate.trusted ? "trusted" : "not trusted") : "not checked"))
        rows.append(("Built-in lists", enabled.isEmpty ? "none" : enabled.joined(separator: ", ")))
        rows.append(("Own lists and rules", "\(settings.custom.count) lists, \(settings.myRules.split(separator: "\n").count) rule lines"))
        rows.append(("Lists compiled", lists.compiled ? "yes, updated \(lists.lastUpdated?.ISO8601Format() ?? "never")" : "no"))
        if !lists.warnings.isEmpty {
            rows.append(("List warnings", lists.warnings.joined(separator: "; ")))
        }
        rows.append(("Exceptions", "\(config.allowlist.count) allowed sites, \(config.passthrough.count) never filtered"))
        if let started = tunnel.stats?.tunnelStartedAt ?? TunnelHeartbeat.read()?.startedAt {
            rows.append(("Tunnel started", started.ISO8601Format()))
        }
        // The counters of the tunnel process that is running, since it started: what a
        // count of failures or resets is read against. The totals, which go on from one
        // start to the next, have a row of their own.
        if let stats = tunnel.sessionStats {
            rows.append(("DNS", "\(stats.dnsQueries) queries, \(stats.dnsBlocked) blocked, \(stats.dnsFailed) failed, \(stats.packetsDropped) packets dropped"))
            rows.append(("Requests", "\(stats.httpRequests) seen, \(stats.httpBlocked) blocked, \(stats.cosmeticPages) pages filtered"))
            rows.append(("Connections", "\(stats.connectionsIntercepted) filtered, \(stats.connectionsPassthrough) passed through"))
            rows.append(("Certificate refusals", "\(stats.tlsClientRejections) rejected, \(stats.tlsSilentRefusals) silent, \(stats.tlsAbandonedAfterHandshake) abandoned"))
            rows.append(("Tunnel work", "\(stats.cpuTimeText) of processor time, \(TunnelStats.dataText(stats.bytesIntercepted)) filtered, \(TunnelStats.dataText(stats.bytesPassthrough)) passed through, \(stats.connectionResets) connection resets"))
            rows.append(("Tunnel memory available", ByteCountFormatter.string(fromByteCount: Int64(stats.availableMemoryBytes), countStyle: .memory)))
        }
        if let total = tunnel.stats, let since = total.countingSince {
            let saved = total.bytesSaved.map { ", an estimated \(TunnelStats.dataText($0)) saved" } ?? ""
            rows.append(("Totals", "\(total.dnsBlocked) domains and \(total.httpBlocked) requests blocked since \(since.ISO8601Format())\(saved)"))
        }
        report.body += "\n\n| | |\n| --- | --- |\n"
        for (name, value) in rows {
            let cell = value.replacingOccurrences(of: "|", with: "\\|").replacingOccurrences(of: "\n", with: " ")
            report.body += "| \(name) | \(cell) |\n"
        }

        if includeActivity, let events = await tunnel.events(), !events.isEmpty {
            report.body += "\n<details><summary>Recent blocks</summary>\n\n```\n"
            for event in events.prefix(60) {
                let what = event.kind == .dns ? "domain  \(event.host)" : "request \(event.url ?? event.host)"
                let source = event.sourceHost.map { " (from \($0))" } ?? ""
                report.body += "\(event.date.ISO8601Format()) \(what)\(source)\n"
            }
            report.body += "```\n\n</details>\n"
        }

        if includeLogs {
            LogFile.shared.flush()
            for (name, bytes) in [(LogFile.tunnel, 120_000), (LogFile.app, 60_000)] {
                let text = LogFile.tail(of: name, maxBytes: bytes)
                if !text.isEmpty {
                    report.attachments.append(Attachment(name: "\(name).log", text: text))
                }
            }
        }
        return report
    }

    /// The hardware identifier, such as "iPhone17,1".
    private static func deviceModel() -> String {
        var system = utsname()
        uname(&system)
        return withUnsafePointer(to: &system.machine) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
    }
}

/// Files problem reports as issues on the app's GitHub repository.
enum GitHubIssues {
    struct Filed {
        var number: Int
        var url: URL
    }

    struct Failure: LocalizedError {
        var errorDescription: String?
    }

    /// "owner/name", from tooling/config.env through Info.plist.
    static var repository: String? {
        Bundle.main.object(forInfoDictionaryKey: "TollgateRepository") as? String
    }

    /// Creates the issue, then adds each log as comments, in parts that fit GitHub's limit
    /// of 65,536 characters for one comment.
    static func file(_ report: ProblemReport, token: String) async throws -> Filed {
        guard let repository = Self.repository, !repository.isEmpty else {
            throw Failure(errorDescription: "This build does not know which repository it reports to.")
        }
        let answer = try await post("repos/\(repository)/issues", ["title": report.title, "body": report.body],
                                    token: token, repository: repository)
        guard let created = try? JSONDecoder().decode(Created.self, from: answer),
              let url = URL(string: created.htmlUrl)
        else { throw Failure(errorDescription: "GitHub's answer was not understood.") }

        for attachment in report.attachments {
            let parts = chunks(of: attachment.text, maxBytes: 58_000)
            for (index, part) in parts.enumerated() {
                let heading = parts.count == 1 ? attachment.name : "\(attachment.name), part \(index + 1) of \(parts.count)"
                _ = try await post("repos/\(repository)/issues/\(created.number)/comments",
                                   ["body": "**\(heading)**\n\n````\n\(part)````"], token: token, repository: repository)
            }
        }
        return Filed(number: created.number, url: url)
    }

    /// Splits text at line ends into parts of at most `maxBytes`.
    static func chunks(of text: String, maxBytes: Int) -> [String] {
        var parts: [String] = []
        var current = ""
        var bytes = 0
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let size = line.utf8.count + 1
            if bytes + size > maxBytes, !current.isEmpty {
                parts.append(current)
                current = ""
                bytes = 0
            }
            current.append(contentsOf: line)
            current.append("\n")
            bytes += size
        }
        if !current.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            parts.append(current)
        }
        return parts
    }

    private struct Created: Decodable {
        let number: Int
        let htmlUrl: String

        enum CodingKeys: String, CodingKey {
            case number
            case htmlUrl = "html_url"
        }
    }

    private struct Refusal: Decodable {
        let message: String?
    }

    private static func post(_ path: String, _ fields: [String: String], token: String,
                             repository: String) async throws -> Data {
        guard let url = URL(string: "https://api.github.com/\(path)") else {
            throw Failure(errorDescription: "The repository name \(repository) is not valid.")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        request.setValue("Tollgate", forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONEncoder().encode(fields)

        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 201 else {
            let message = (try? JSONDecoder().decode(Refusal.self, from: data))?.message
            switch status {
            case 401:
                throw Failure(errorDescription: "GitHub did not accept the token. Create a new one and save it again.")
            case 403, 404:
                throw Failure(errorDescription: "The token may not write issues in \(repository). It needs the Issues permission, set to Read and write, for that repository.")
            case 410:
                throw Failure(errorDescription: "Issues are switched off for \(repository).")
            default:
                throw Failure(errorDescription: "GitHub answered \(status)\(message.map { ": \($0)" } ?? "").")
            }
        }
        return data
    }
}

/// The GitHub token reports are sent with, in the keychain of this device.
enum ReportToken {
    private static var item: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "dev.tollgate.reports",
            kSecAttrAccount as String: "github-token",
        ]
    }

    static func load() -> String? {
        var query = item
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess,
              let data = found as? Data
        else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// Replaces the saved token. False when the keychain refused it.
    static func save(_ token: String) -> Bool {
        delete()
        var attributes = item
        attributes[kSecValueData as String] = Data(token.utf8)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess
    }

    static func delete() {
        SecItemDelete(item as CFDictionary)
    }
}
