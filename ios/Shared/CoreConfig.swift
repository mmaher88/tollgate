import Foundation

/// The part of the Rust core's configuration the app edits. Keys that are not written here
/// take the core's defaults (DoH upstreams, connection limits).
struct CoreConfig: Codable, Equatable {
    /// HTTPS filtering. Stays off until the root certificate is trusted for TLS.
    var mitmEnabled = false
    /// Host patterns that are never decrypted (`example.com` or `*.example.com`).
    var passthrough: [String] = []
    /// Host patterns where nothing is blocked.
    var allowlist: [String] = []
    /// Cosmetic filtering: on pages loaded through HTTPS filtering, what the lists'
    /// cosmetic rules name is hidden (the space an ad left, a cookie notice).
    var cosmeticFiltering = true
    /// On pages loaded through HTTPS filtering, a video does not start by itself: it
    /// starts when it is tapped. Off until it is asked for, as in the core: it changes
    /// how pages behave.
    var pauseVideos = false

    enum CodingKeys: String, CodingKey {
        case mitmEnabled = "mitm_enabled"
        case passthrough
        case allowlist
        case cosmeticFiltering = "cosmetic_filtering"
        case pauseVideos = "pause_videos"
    }

    init() {}

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        mitmEnabled = try container.decodeIfPresent(Bool.self, forKey: .mitmEnabled) ?? false
        passthrough = try container.decodeIfPresent([String].self, forKey: .passthrough) ?? []
        allowlist = try container.decodeIfPresent([String].self, forKey: .allowlist) ?? []
        // On in a config saved before the setting existed, as in the core.
        cosmeticFiltering = try container.decodeIfPresent(Bool.self, forKey: .cosmeticFiltering) ?? true
        pauseVideos = try container.decodeIfPresent(Bool.self, forKey: .pauseVideos) ?? false
    }

    static let fileName = "config.json"

    static var fileURL: URL? {
        AppGroup.coreDirectory?.appendingPathComponent(fileName)
    }

    static func load() -> CoreConfig {
        guard let url = fileURL, let data = try? Data(contentsOf: url),
              let config = try? JSONDecoder().decode(CoreConfig.self, from: data)
        else { return CoreConfig() }
        return config
    }

    func save() throws {
        guard let url = Self.fileURL else { throw CocoaError(.fileNoSuchFile) }
        try JSONEncoder().encode(self).write(to: url, options: .atomic)
    }

    /// The JSON for `Engine(configJson:dataDir:)`. Fails closed: the core's own default for
    /// a missing key is HTTPS filtering on, so the key is always written.
    func json() -> String {
        guard let data = try? JSONEncoder().encode(self) else { return #"{"mitm_enabled":false}"# }
        return String(decoding: data, as: UTF8.self)
    }
}
