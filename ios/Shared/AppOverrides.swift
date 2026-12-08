import Foundation

/// Settings chosen in the app that replace the profile's own values. `nil`
/// keeps the profile's value. Stored in the App Group so the tunnel extension
/// applies them when it starts; the merge itself is the core's, shared with macOS.
struct AppOverrides: Codable, Equatable {
    static let logLevels = ["debug", "info", "warning", "error", "silent"]
    static let tunStacks = ["mixed", "system", "gvisor"]

    var logLevel: String?
    var tunStack: String?
    var ipv6: Bool?
    var sniffing: Bool?
    /// Whether the profile's Tailscale proxies run.
    var tailscale: Bool?
    var adblock: AdblockSettings?
    /// HTTPS decryption; the running tunnel takes changes live.
    var mitm: MitmSettings?
    /// Rewrite modules (clyntis_config::rewrite::Settings).
    var rewrite: RewriteSettings?

    var isEmpty: Bool { self == AppOverrides() }

    private static var url: URL? {
        ProfileStore.sharedContainer()?.appendingPathComponent("overrides.json")
    }

    static func load() -> AppOverrides {
        guard let url, let data = try? Data(contentsOf: url) else { return AppOverrides() }
        return (try? JSONDecoder().decode(AppOverrides.self, from: data)) ?? AppOverrides()
    }

    func save() throws {
        guard let url = Self.url else { throw ClientError.message(L("无法访问共享存储。")) }
        if let logLevel, !Self.logLevels.contains(logLevel) {
            throw ClientError.message(L("无效日志级别「{logLevel}」。", ["logLevel": logLevel]))
        }
        if let tunStack, !Self.tunStacks.contains(tunStack) {
            throw ClientError.message(L("无效 TUN 协议栈「{tunStack}」。", ["tunStack": tunStack]))
        }
        var stored = self
        // The CA lives in its own files (MitmAuthority).
        stored.mitm = mitm?.withoutAuthority
        try JSONEncoder().encode(stored).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    /// These settings with the decryption CA filled in, for the core.
    func withMitmAuthority() -> AppOverrides {
        var copy = self
        copy.mitm = mitm?.withAuthority(MitmAuthority.load())
        return copy
    }

    /// The configuration with these settings applied; unchanged when none is set.
    func applied(to configuration: Data) throws -> Data {
        if isEmpty { return configuration }
        return try CoreSession.applyOverrides(JSONEncoder().encode(self), to: configuration)
    }
}

/// Ad blocking settings; `presets` is kept empty for decoding legacy saved settings.
struct AdblockSettings: Codable, Equatable {
    struct List: Codable, Equatable, Hashable {
        var name: String
        var url: String
        var format: String
    }
    var enabled = true
    var presets: [String] = []
    var custom: [List] = []
    var allow: [String] = []
    /// Legacy no-op option retained for decoding previously saved settings JSON.
    var blockHttpdns: Bool?
    var quicFallback: Bool?
    var dnsAnswer: String?

    /// Everything except the allowlist, which the running core takes live.
    var withoutAllow: AdblockSettings {
        var copy = self
        copy.allow = []
        return copy
    }
}

/// Rewrite modules for decrypted HTTP (clyntis_config::rewrite::Settings).
struct RewriteSettings: Codable, Equatable {
    struct Module: Codable, Equatable, Hashable {
        var name: String
        var url: String
        var enabled = true
    }
    var enabled = true
    var modules: [Module] = []
    /// A module written by hand.
    var custom = ""
}

/// HTTPS decryption settings (clyntis_config::overrides::MitmSettings).
struct MitmSettings: Codable, Equatable {
    var enable = false
    var hostnames: [String] = []
    /// The CA (PEM), filled in from MitmAuthority only on the way to the core.
    var caCert: String?
    var caKey: String?
    /// Also decrypt servers whose certificate names only loosely match;
    /// optional so settings saved before it still decode.
    var lenientUpstream: Bool?
    /// Refuse QUIC (UDP 443) for decrypted hosts so apps fall back to TCP.
    var quicFallback: Bool?

    var withoutAuthority: MitmSettings {
        var copy = self
        copy.caCert = nil
        copy.caKey = nil
        return copy
    }

    func withAuthority(_ authority: MitmAuthority?) -> MitmSettings {
        var copy = self
        copy.caCert = authority?.cert
        copy.caKey = authority?.key
        return copy
    }

    /// The update meta_update_v1 takes to apply these settings live.
    func coreUpdate() throws -> Data {
        var mitm: [String: Any] = [
            "enable": enable,
            "hostname": hostnames.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty },
        ]
        mitm["lenient-upstream"] = lenientUpstream ?? false
        mitm["quic-fallback"] = quicFallback ?? false
        if let caCert { mitm["ca-cert"] = caCert }
        if let caKey { mitm["ca-key"] = caKey }
        return try JSONSerialization.data(withJSONObject: ["mitm": mitm])
    }
}
