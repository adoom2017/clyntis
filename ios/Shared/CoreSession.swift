import Foundation

// Thread-safe wrapper around a core FFI handle; `close` atomically clears `rawHandle`
// and bounds teardown join time so concurrent IPC callers fail cleanly.
final class CoreSession {
    private let lock = NSLock()
    private var rawHandle: UInt64 = 0

    var handle: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return rawHandle
    }

    private func currentHandle() throws -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        guard rawHandle != 0 else { throw ClientError.message(L("VPN 未连接。")) }
        return rawHandle
    }

    init(configuration: Data, directory: URL, hooks: UnsafePointer<meta_hooks_v1>? = nil) throws {
        guard meta_abi_version_v1() == 1 else { throw ClientError.message(L("内核接口版本不匹配。")) }
        let path = Data(directory.path.utf8)
        var created: UInt64 = 0
        let result = configuration.withUnsafeBytes { config in
            path.withUnsafeBytes { path in
                meta_create_packet_tunnel_v1(
                    config.bindMemory(to: UInt8.self).baseAddress, config.count,
                    path.bindMemory(to: UInt8.self).baseAddress, path.count, hooks, &created)
            }
        }
        try Self.check(result)
        lock.lock()
        rawHandle = created
        lock.unlock()
    }

    deinit { _ = close() }
    func start() throws { try Self.check(meta_start_v1(try currentHandle())) }
    func networkChanged() throws { try Self.check(meta_network_changed_v1(try currentHandle())) }
    func wake() throws { try Self.check(meta_wake_v1(try currentHandle())) }
    /// Queues the network policy update and any egress reconnect together.
    func reportNetwork(_ json: Data, reconnect: Bool) throws {
        let handle = try currentHandle()
        try Self.check(json.withUnsafeBytes {
            meta_report_network_v1(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, reconnect ? 1 : 0)
        })
    }

    @discardableResult
    func close(timeoutMs: UInt64 = 3_000) -> Bool {
        lock.lock()
        let taken = rawHandle
        rawHandle = 0
        lock.unlock()
        guard taken != 0 else { return true }
        // Bounded teardown stops workers and fences callbacks before invalidating context.
        return meta_destroy_bounded_v1(taken, timeoutMs) == META_OK
    }

    /// Downloads missing/expired routing resources into `directory`. Blocking; run
    /// it as an optional cache warmup; connecting never waits for downloads.
    static func prefetchResources(configuration: Data, directory: URL) throws {
        let path = Data(directory.path.utf8)
        let result = configuration.withUnsafeBytes { config in
            path.withUnsafeBytes { path in
                meta_prefetch_resources_v1(config.bindMemory(to: UInt8.self).baseAddress, config.count,
                                           path.bindMemory(to: UInt8.self).baseAddress, path.count)
            }
        }
        try check(result)
    }

    enum ResourceState: UInt32 {
        case current = 0
        /// Present but past an update interval: usable, refresh when convenient.
        case expired = 1
        /// Missing or unusable files are fetched asynchronously after connecting.
        case missing = 2
    }

    /// Whether the routing files `configuration` references are in `directory`
    /// and current. Cheap: no geo data is parsed.
    static func resourceState(configuration: Data, directory: URL) throws -> ResourceState {
        let path = Data(directory.path.utf8)
        var state: UInt32 = 0
        let result = configuration.withUnsafeBytes { config in
            path.withUnsafeBytes { path in
                meta_resources_state_v1(config.bindMemory(to: UInt8.self).baseAddress, config.count,
                                        path.bindMemory(to: UInt8.self).baseAddress, path.count, &state)
            }
        }
        try check(result)
        return ResourceState(rawValue: state) ?? .missing
    }

    /// Throws with the core's reason when `rule` is not a valid custom rule.
    static func validateRule(_ rule: String) throws {
        let bytes = Data(rule.utf8)
        try check(bytes.withUnsafeBytes {
            meta_custom_rule_validate_v1($0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        })
    }

    /// Validates a YAML configuration without creating a core handle or runtime.
    static func validate(configuration: Data) throws {
        try check(configuration.withUnsafeBytes {
            meta_validate_config_v1($0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        })
    }

    struct NodeSummary: Decodable, Hashable, Identifiable {
        let name: String
        let kind: String
        let server: String
        let port: UInt16
        var id: String { name }
    }

    struct SkippedLink: Decodable, Hashable {
        let line: Int
        let scheme: String
        let reason: String
    }

    struct NodesImportResult: Decodable {
        let yaml: String
        let nodes: [NodeSummary]
        let skipped: [SkippedLink]
        let autoRouting: String
    }

    struct TailscaleNodeInput: Encodable {
        let name: String
        let authKey: String
        let controlUrl: String?
        let hostname: String?
        let exitNode: String?
        let acceptRoutes: Bool
        let ephemeral: Bool
        let dialerProxy: String?
    }

    struct ProfileNodes: Decodable {
        let isAuto: Bool
        let autoRouting: String?
        let nodes: [NodeSummary]
        let dialerTargets: [String]

        enum CodingKeys: String, CodingKey {
            case isAuto, autoRouting, nodes, dialerTargets
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            isAuto = try c.decode(Bool.self, forKey: .isAuto)
            autoRouting = try c.decodeIfPresent(String.self, forKey: .autoRouting)
            nodes = try c.decode([NodeSummary].self, forKey: .nodes)
            dialerTargets = try c.decodeIfPresent([String].self, forKey: .dialerTargets) ?? []
        }
    }

    struct NodesExportResult: Decodable {
        let text: String
        let count: Int
        let encrypted: Bool
    }

    static func importNodeLinks(_ text: String, mode: String, password: String? = nil) throws -> NodesImportResult {
        let textData = Data(text.utf8)
        let modeData = Data(mode.utf8)
        let pwData = Data((password ?? "").utf8)
        let data = try textData.withUnsafeBytes { textPtr in
            try modeData.withUnsafeBytes { modePtr in
                try pwData.withUnsafeBytes { pwPtr in
                    try read(limit: 24 * 1024 * 1024) {
                        meta_import_node_links_v1(
                            textPtr.bindMemory(to: UInt8.self).baseAddress, textPtr.count,
                            modePtr.bindMemory(to: UInt8.self).baseAddress, modePtr.count,
                            pwData.isEmpty ? nil : pwPtr.bindMemory(to: UInt8.self).baseAddress, pwData.count,
                            $0, $1, $2)
                    }
                }
            }
        }
        return try JSONDecoder().decode(NodesImportResult.self, from: data)
    }

    static func importTailscaleNode(_ node: TailscaleNodeInput, mode: String) throws -> NodesImportResult {
        let reqData = try JSONEncoder().encode(node)
        let modeData = Data(mode.utf8)
        let data = try reqData.withUnsafeBytes { reqPtr in
            try modeData.withUnsafeBytes { modePtr in
                try read(limit: 24 * 1024 * 1024) {
                    meta_import_tailscale_node_v1(
                        reqPtr.bindMemory(to: UInt8.self).baseAddress, reqPtr.count,
                        modePtr.bindMemory(to: UInt8.self).baseAddress, modePtr.count,
                        $0, $1, $2)
                }
            }
        }
        return try JSONDecoder().decode(NodesImportResult.self, from: data)
    }

    static func profileNodes(configuration: Data) throws -> ProfileNodes {
        let data = try configuration.withUnsafeBytes { configPtr in
            try read(initialCapacity: 8 * 1024, limit: 24 * 1024 * 1024) {
                meta_profile_nodes_v1(
                    configPtr.bindMemory(to: UInt8.self).baseAddress, configPtr.count,
                    $0, $1, $2)
            }
        }
        return try JSONDecoder().decode(ProfileNodes.self, from: data)
    }

    static func addNodeLinks(_ text: String, to configuration: Data, password: String? = nil) throws -> NodesImportResult {
        let textData = Data(text.utf8)
        let pwData = Data((password ?? "").utf8)
        let data = try configuration.withUnsafeBytes { configPtr in
            try textData.withUnsafeBytes { textPtr in
                try pwData.withUnsafeBytes { pwPtr in
                    try read(limit: 24 * 1024 * 1024) {
                        meta_profile_add_links_v1(
                            configPtr.bindMemory(to: UInt8.self).baseAddress, configPtr.count,
                            textPtr.bindMemory(to: UInt8.self).baseAddress, textPtr.count,
                            pwData.isEmpty ? nil : pwPtr.bindMemory(to: UInt8.self).baseAddress, pwData.count,
                            $0, $1, $2)
                    }
                }
            }
        }
        return try JSONDecoder().decode(NodesImportResult.self, from: data)
    }

    static func addTailscaleNode(_ node: TailscaleNodeInput, to configuration: Data) throws -> NodesImportResult {
        let reqData = try JSONEncoder().encode(node)
        let data = try configuration.withUnsafeBytes { configPtr in
            try reqData.withUnsafeBytes { reqPtr in
                try read(limit: 24 * 1024 * 1024) {
                    meta_profile_add_tailscale_v1(
                        configPtr.bindMemory(to: UInt8.self).baseAddress, configPtr.count,
                        reqPtr.bindMemory(to: UInt8.self).baseAddress, reqPtr.count,
                        $0, $1, $2)
                }
            }
        }
        return try JSONDecoder().decode(NodesImportResult.self, from: data)
    }

    static func exportNodeLinks(from configuration: Data, password: String? = nil) throws -> NodesExportResult {
        let pwData = Data((password ?? "").utf8)
        let data = try configuration.withUnsafeBytes { configPtr in
            try pwData.withUnsafeBytes { pwPtr in
                try read(initialCapacity: 8 * 1024, limit: 24 * 1024 * 1024) {
                    meta_export_node_links_v1(
                        configPtr.bindMemory(to: UInt8.self).baseAddress, configPtr.count,
                        pwData.isEmpty ? nil : pwPtr.bindMemory(to: UInt8.self).baseAddress, pwData.count,
                        $0, $1, $2)
                }
            }
        }
        return try JSONDecoder().decode(NodesExportResult.self, from: data)
    }

    static func updateProfileNodes(in configuration: Data, removeNames: [String], autoRouting: String?) throws -> Data {
        struct Request: Encodable {
            let removeNames: [String]
            let autoRouting: String?
        }
        let reqData = try JSONEncoder().encode(Request(removeNames: removeNames, autoRouting: autoRouting))
        return try configuration.withUnsafeBytes { configPtr in
            try reqData.withUnsafeBytes { reqPtr in
                try read(limit: 24 * 1024 * 1024) {
                    meta_profile_update_nodes_v1(
                        configPtr.bindMemory(to: UInt8.self).baseAddress, configPtr.count,
                        reqPtr.bindMemory(to: UInt8.self).baseAddress, reqPtr.count,
                        $0, $1, $2)
                }
            }
        }
    }

    /// Names usable as a rule target in this configuration (DIRECT, REJECT, groups, proxies).
    static func ruleTargets(configuration: Data) throws -> [String] {
        let data = try configuration.withUnsafeBytes { config in
            try read { meta_custom_rule_targets_v1(config.bindMemory(to: UInt8.self).baseAddress, config.count, $0, $1, $2) }
        }
        return try JSONDecoder().decode([String].self, from: data)
    }

    /// The first YAML syntax error in an edited configuration (1-based position).
    struct YAMLProblem: Decodable, Equatable {
        let line: Int
        let column: Int
        let message: String
    }

    /// Nil when `text` parses as a YAML mapping; a failed check counts as none,
    /// since saving validates again.
    static func yamlProblem(in text: String) -> YAMLProblem? {
        let bytes = Data(text.utf8)
        guard let data = try? bytes.withUnsafeBytes({ config in
            try read(initialCapacity: 512) { meta_yaml_check_v1(config.bindMemory(to: UInt8.self).baseAddress, config.count, $0, $1, $2) }
        }) else { return nil }
        return try? JSONDecoder().decode(YAMLProblem?.self, from: data)
    }

    struct SkippedRule: Decodable, Hashable {
        let rule: String
        let reason: String
    }

    /// The configuration with the usable custom rules first, and the rules it cannot use.
    static func applyRules(_ rules: [String], to configuration: Data, networkYaml: String = "") throws -> (Data, [SkippedRule]) {
        struct Applied: Decodable {
            let yaml: String
            let skipped: [SkippedRule]
        }
        struct Input: Encodable {
            let rules: [String]
            let networkYaml: String
        }
        let json = try JSONEncoder().encode(Input(rules: rules, networkYaml: networkYaml))
        let data = try configuration.withUnsafeBytes { config in
            try json.withUnsafeBytes { rules in
                // The merged configuration can be as large as the profile (16 MiB).
                try read(limit: 24 * 1024 * 1024) {
                    meta_custom_rules_apply_v1(config.bindMemory(to: UInt8.self).baseAddress, config.count,
                                               rules.bindMemory(to: UInt8.self).baseAddress, rules.count, $0, $1, $2)
                }
            }
        }
        let applied = try JSONDecoder().decode(Applied.self, from: data)
        return (Data(applied.yaml.utf8), applied.skipped)
    }

    /// The configuration with app settings (`AppOverrides` JSON) applied.
    static func applyOverrides(_ overrides: Data, to configuration: Data) throws -> Data {
        try configuration.withUnsafeBytes { config in
            try overrides.withUnsafeBytes { overrides in
                try read(limit: 24 * 1024 * 1024) {
                    meta_overrides_apply_v1(config.bindMemory(to: UInt8.self).baseAddress, config.count,
                                            overrides.bindMemory(to: UInt8.self).baseAddress, overrides.count, $0, $1, $2)
                }
            }
        }
    }

    /// The Tencent COS object behind `url` (a subscription link, say), or nil.
    static func cosTarget(url: String) -> CosTarget? {
        let bytes = Data(url.utf8)
        guard let data = try? bytes.withUnsafeBytes({ url in
            try read { meta_cos_target_v1(url.bindMemory(to: UInt8.self).baseAddress, url.count, $0, $1, $2) }
        }) else { return nil }
        return try? JSONDecoder().decode(CosTarget?.self, from: data)
    }

    /// Uploads `data` to Tencent COS, replacing the object. Blocks up to 30 s.
    static func cosPut(_ data: Data, to target: CosTarget, secretID: String, secretKey: String) throws {
        struct Request: Encodable {
            struct Credentials: Encodable { let secretId: String; let secretKey: String }
            let target: CosTarget
            let credentials: Credentials
            let contentType = "text/plain; charset=utf-8"
        }
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        let request = try encoder.encode(Request(
            target: target, credentials: .init(secretId: secretID, secretKey: secretKey)))
        try check(request.withUnsafeBytes { request in
            data.withUnsafeBytes { body in
                meta_cos_put_v1(request.bindMemory(to: UInt8.self).baseAddress, request.count,
                                body.bindMemory(to: UInt8.self).baseAddress, body.count)
            }
        })
    }

    /// Buffered core log lines of this process (newline-separated JSON), removed once read.
    static func drainLogs() throws -> Data {
        try read(initialCapacity: 8 * 1024) { meta_drain_logs_v1($0, $1, $2) }
    }

    /// Top-level `ipv6` of the running configuration; the tunnel routes IPv6
    /// only when it is enabled.
    func enablesIPv6() throws -> Bool {
        let handle = try currentHandle()
        var enabled: UInt32 = 0
        try Self.check(meta_config_ipv6_v1(handle, &enabled))
        return enabled != 0
    }

    func snapshot() throws -> Data {
        let handle = try currentHandle()
        return try Self.read { meta_snapshot_v1(handle, $0, $1, $2) }
    }

    /// Whether the core stopped, its connection count and traffic: the cheap
    /// periodic check (the snapshot also serializes the configuration).
    func status() throws -> Data {
        let handle = try currentHandle()
        return try Self.read(initialCapacity: 512) { meta_status_v1(handle, $0, $1, $2) }
    }

    /// Traffic breakdown by destination host and connection, optionally filtered
    /// to `host` in the core before truncation. Uses its own read limit so large
    /// breakdowns never affect periodic `snapshot()` refreshes.
    func trafficDetails(host: String? = nil) throws -> Data {
        let handle = try currentHandle()
        let bytes = Data((host ?? "").utf8)
        return try bytes.withUnsafeBytes { raw in
            try Self.read(limit: 2 * 1024 * 1024) {
                meta_traffic_details_v1(handle, raw.bindMemory(to: UInt8.self).baseAddress, raw.count, $0, $1, $2)
            }
        }
    }

    /// Delay through `name` in milliseconds; blocks, so never call it on the
    /// packet queue. The outcome also lands in the snapshot's `proxies`.
    func probe(_ name: String, timeoutMs: UInt32 = 8000) throws -> UInt32 {
        let handle = try currentHandle()
        let bytes = Data(name.utf8)
        var delay: UInt32 = 0
        let result = bytes.withUnsafeBytes {
            meta_probe_v1(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, timeoutMs, &delay)
        }
        try Self.check(result)
        return delay
    }

    /// Which rule `target` (a domain, address or URL) matches and the node it
    /// would use, as the core's JSON. May resolve the name: never call it on
    /// the packet queue.
    func testRoute(_ target: String, network: String) throws -> Data {
        let handle = try currentHandle()
        let request = try JSONSerialization.data(withJSONObject: ["target": target, "network": network])
        return try request.withUnsafeBytes { request in
            try Self.read {
                meta_test_route_v1(handle, request.bindMemory(to: UInt8.self).baseAddress, request.count, $0, $1, $2)
            }
        }
    }

    /// DNS leak detection as the core's JSON (`audit`, and `test` when
    /// `online`). Online blocks for up to ~30 s: never on the packet queue.
    func dnsLeak(online: Bool) throws -> Data {
        let handle = try currentHandle()
        return try Self.read { meta_dns_leak_v1(handle, online ? 1 : 0, $0, $1, $2) }
    }

    /// Closes connection `id`, or every connection when `id` is nil.
    func closeConnection(_ id: String?) throws {
        let handle = try currentHandle()
        guard let id else {
            try Self.check(meta_close_connections_v1(handle))
            return
        }
        let bytes = Data(id.utf8)
        try Self.check(bytes.withUnsafeBytes {
            meta_close_connection_v1(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        })
    }

    /// The request log after id `after`, as the core's JSON `{requests, next}`.
    func requests(after: UInt64, limit: UInt32 = 300) throws -> Data {
        let handle = try currentHandle()
        return try Self.read(limit: 4 * 1024 * 1024) { meta_requests_v1(handle, after, limit, $0, $1, $2) }
    }

    /// One request log entry with its headers and bodies, as JSON.
    func requestDetail(_ id: UInt64) throws -> Data {
        let handle = try currentHandle()
        return try Self.read(limit: 4 * 1024 * 1024) { meta_request_detail_v1(handle, id, $0, $1, $2) }
    }

    /// The request log as a file: HAR (HTTP requests with headers and
    /// bodies) or, with `csv`, every entry as CSV.
    func exportRequests(csv: Bool) throws -> Data {
        let handle = try currentHandle()
        return try Self.read(limit: 16 * 1024 * 1024) { meta_requests_export_v1(handle, csv ? 1 : 0, $0, $1, $2) }
    }

    func clearRequests() throws { try Self.check(meta_clear_requests_v1(try currentHandle())) }
    func clearMitmBypass() throws { try Self.check(meta_clear_mitm_bypass_v1(try currentHandle())) }

    /// Applies decryption settings (with the CA) without restarting.
    func updateMitm(_ settings: MitmSettings) throws {
        let handle = try currentHandle()
        let data = try settings.coreUpdate()
        try Self.check(data.withUnsafeBytes {
            meta_update_v1(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        })
    }

    /// A new decryption CA as PEM.
    static func generateAuthority() throws -> (cert: String, key: String) {
        let data = try read { meta_mitm_generate_ca_v1($0, $1, $2) }
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: String],
              let cert = object["cert"], let key = object["key"] else {
            throw ClientError.message(L("无法读取内核结果。"))
        }
        return (cert, key)
    }

    /// The CA's description and a server certificate it signs (see
    /// meta_mitm_check_ca_v1), as JSON.
    static func checkAuthority(cert: String, key: String) throws -> Data {
        let request = try JSONSerialization.data(withJSONObject: ["cert": cert, "key": key])
        return try request.withUnsafeBytes { request in
            try read { meta_mitm_check_ca_v1(request.bindMemory(to: UInt8.self).baseAddress, request.count, $0, $1, $2) }
        }
    }

    /// Replaces the ad blocking allowlist without restarting.
    func updateAdblockAllow(_ allow: [String]) throws {
        let handle = try currentHandle()
        let data = try JSONSerialization.data(withJSONObject: ["adblock-allow": allow])
        try Self.check(data.withUnsafeBytes {
            meta_update_v1(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        })
    }

    func updateMode(_ mode: String) throws {
        guard ["rule", "global", "direct"].contains(mode) else { throw ClientError.message(L("无效的代理模式。")) }
        let handle = try currentHandle()
        let data = try JSONSerialization.data(withJSONObject: ["mode": mode])
        let result = data.withUnsafeBytes {
            meta_update_v1(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        }
        try Self.check(result)
    }

    func select(group: String, node: String) throws {
        let handle = try currentHandle()
        let group = Data(group.utf8), node = Data(node.utf8)
        let result = group.withUnsafeBytes { group in
            node.withUnsafeBytes { node in
                meta_select_v1(handle, group.bindMemory(to: UInt8.self).baseAddress, group.count,
                               node.bindMemory(to: UInt8.self).baseAddress, node.count)
            }
        }
        try Self.check(result)
    }

    static func check(_ result: Int32) throws {
        guard result == META_OK else {
            let data = try? read { meta_error_v1($0, $1, $2) }
            throw ClientError.message(data.flatMap { String(data: $0, encoding: .utf8) } ?? L("内核操作失败。"))
        }
    }

    private static func read(initialCapacity: Int = 64 * 1024,
                             limit: Int = 1024 * 1024,
                             _ operation: (UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>) -> Int32) throws -> Data {
        var data = Data(count: initialCapacity)
        for _ in 0..<3 {
            var length = 0
            let result = data.withUnsafeMutableBytes {
                operation($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &length)
            }
            if result == META_OK {
                if length == 0 { return Data() }
                // Avoid pinning a large backing buffer when the payload is much smaller.
                if length < data.count / 2 && data.count > 4096 {
                    return data.withUnsafeBytes { raw in
                        Data(bytes: raw.baseAddress!, count: length)
                    }
                }
                return data.prefix(length)
            }
            guard result == META_BUFFER_TOO_SMALL, length > 0, length <= limit else {
                meta_discard_pending_output_v1()
                throw ClientError.message(L("无法读取内核结果。"))
            }
            data = Data(count: length)
        }
        meta_discard_pending_output_v1()
        throw ClientError.message(L("内核结果变化过快，请重试。"))
    }
}

/// A Tencent COS object: `https://<bucket>.cos.<region>.myqcloud.com/<key>`.
struct CosTarget: Codable, Equatable {
    var bucket: String
    var region: String
    var key: String

    var url: String? {
        guard !bucket.isEmpty, !region.isEmpty, !key.isEmpty else { return nil }
        let path = key.split(separator: "/", omittingEmptySubsequences: false)
            .map { $0.addingPercentEncoding(withAllowedCharacters: .urlUnreserved) ?? String($0) }
            .joined(separator: "/")
        return "https://\(bucket).cos.\(region).myqcloud.com/\(path)"
    }
}

private extension CharacterSet {
    /// RFC 3986 unreserved characters, as COS encodes object keys.
    static let urlUnreserved = CharacterSet(charactersIn:
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
}
