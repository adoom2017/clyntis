import Foundation

/// Rules added in the app, matched before every profile's own rules. Stored in
/// the App Group so the tunnel extension applies them when it starts.
enum CustomRules {
    static let maximum = 1000
    static let maxNetworkBytes = 1024 * 1024

    private static var url: URL? {
        ProfileStore.sharedContainer()?.appendingPathComponent("custom-rules.json")
    }

    static func load() -> [String] {
        guard let url, let data = try? Data(contentsOf: url) else { return [] }
        return (try? JSONDecoder().decode([String].self, from: data)) ?? []
    }

    /// Validates each rule with the core, then saves them in order.
    static func save(_ rules: [String]) throws {
        guard let url else { throw ClientError.message(L("无法访问共享存储。")) }
        guard rules.count <= maximum else { throw ClientError.message(L("自定义规则不能超过 {maximum} 条。", ["maximum": maximum])) }
        let rules = rules.map { $0.trimmingCharacters(in: .whitespaces) }
        for (index, rule) in rules.enumerated() {
            do { try CoreSession.validateRule(rule) } catch {
                throw ClientError.message(L("第 {index} 条规则「{rule}」：{localizedDescription}", ["index": index + 1, "rule": rule, "localizedDescription": error.localizedDescription]))
            }
        }
        try JSONEncoder().encode(rules).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    private static var networkURL: URL? {
        ProfileStore.sharedContainer()?.appendingPathComponent("network-defaults.yaml")
    }

    static func networkYaml() throws -> String {
        guard let networkURL else { throw ClientError.message(L("无法访问共享存储。")) }
        do { return try String(contentsOf: networkURL, encoding: .utf8) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile { return "" }
    }

    static func saveNetworkYaml(_ text: String) throws {
        guard let networkURL else { throw ClientError.message(L("无法访问共享存储。")) }
        let normalized = text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "" : text
        guard normalized.utf8.count <= maxNetworkBytes else {
            throw ClientError.message(L("全局网络判断配置不能超过 1 MB。"))
        }
        _ = try CoreSession.applyRules([], to: Data("{}".utf8), networkYaml: normalized)
        try Data(normalized.utf8).write(to: networkURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    /// Validate in context without writing the merged bytes back to the profile.
    static func validateSource(_ configuration: Data) throws {
        let defaults = try networkYaml()
        if defaults.isEmpty {
            try CoreSession.validate(configuration: configuration)
        } else {
            let (merged, _) = try CoreSession.applyRules([], to: configuration, networkYaml: defaults)
            try CoreSession.validate(configuration: merged)
        }
    }

    static func applied(to configuration: Data) throws -> (Data, [CoreSession.SkippedRule]) {
        let rules = load()
        let networkYaml = try networkYaml()
        if rules.isEmpty && networkYaml.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return (configuration, [])
        }
        return try CoreSession.applyRules(rules, to: configuration, networkYaml: networkYaml)
    }
}
