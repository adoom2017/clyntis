import XCTest
import Network
import NetworkExtension
@testable import Clyntis

final class ProfileStoreTests: XCTestCase {
    /// Opt-in: exercise the installed packet tunnel and DNS-over-TCP from an app process.
    func testPhysicalDeviceTunnelTCP() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["CLYNTIS_DEVICE_TUN_TEST"] == "1")
        let identifier = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "ClyntisTunnelIdentifier") as? String)
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = try XCTUnwrap(managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
        }, "Connect this app's VPN once to create a testable configuration")
        let connection = manager.connection
        let startedByTest = connection.status == .disconnected
        defer { if startedByTest, connection.status != .disconnected { connection.stopVPNTunnel() } }
        let startTime = Date()
        if startedByTest {
            try connection.startVPNTunnel(options: [
                "source": "test" as NSObject,
                "tunStack": "mixed" as NSObject
            ])
        }
        for _ in 0..<100 where connection.status != .connected {
            try await Task.sleep(for: .milliseconds(200))
        }
        XCTAssertEqual(connection.status, .connected)
        guard connection.status == .connected else { return }
        for attempt in 0..<4 {
            if attempt != 0 { try await Task.sleep(for: .seconds(11)) }
            XCTAssertEqual(connection.status, .connected)
            await checkTunnelDNSTCP()
            var request = URLRequest(url: try XCTUnwrap(URL(string: "https://www.apple.com/library/test/success.html")))
            request.timeoutInterval = 15
            request.cachePolicy = .reloadIgnoringLocalCacheData
            let session = URLSession(configuration: .ephemeral)
            defer { session.finishTasksAndInvalidate() }
            do {
                let (body, response) = try await session.data(for: request)
                XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
                XCTAssertTrue(String(decoding: body, as: UTF8.self).contains("Success"))
            } catch {
                XCTFail("HTTPS over the packet tunnel: \(error.localizedDescription)")
                break
            }
            XCTAssertEqual(connection.status, .connected)
        }
        if startedByTest {
            connection.stopVPNTunnel()
            for _ in 0..<50 where connection.status != .disconnected {
                try await Task.sleep(for: .milliseconds(200))
            }
            XCTAssertEqual(connection.status, .disconnected)
        }
        // Include only stack and admission diagnostics, never request URLs or credentials.
        let logDate = DateFormatter()
        logDate.locale = Locale(identifier: "en_US_POSIX")
        logDate.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        let startedAt = logDate.string(from: startTime)
        let entries = LogFile.shared.entries(maxBytes: 2 * 1024 * 1024).filter { $0.date >= startedAt }
        let markers = ["TUN packet device has no native TCP loopback", "TUN system TCP stack active", "TUN listener returned no SYN-ACK",
                       "cannot bind TUN system TCP listener", "limiting new connections",
                       "TUN DNS queries and TCP sessions failed", "start: tunnel up", "stop: reason="]
        for entry in entries.filter({ entry in markers.contains(where: entry.message.contains) }).suffix(15) {
            let message = entry.message.components(separatedBy: " last_dns_error=").first ?? ""
            print("TUN diagnostic [\(entry.date)]: \(message.components(separatedBy: " last_tcp_error=").first ?? "")")
        }
    }

    /// Opt-in: exercise domestic and international HTTPS websites plus DNS-over-TCP over the live iOS tunnel.
    func testPhysicalDeviceDomesticAndInternationalWebsites() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["CLYNTIS_DEVICE_TUN_TEST"] == "1")
        let identifier = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "ClyntisTunnelIdentifier") as? String)
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = try XCTUnwrap(managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
        }, "Connect this app's VPN once to create a testable configuration")
        let connection = manager.connection
        let startedByTest = connection.status == .disconnected
        defer { if startedByTest, connection.status != .disconnected { connection.stopVPNTunnel() } }
        let startTime = Date()
        if startedByTest {
            try connection.startVPNTunnel(options: [
                "source": "test" as NSObject,
                "tunStack": "mixed" as NSObject
            ])
        }
        for _ in 0..<100 where connection.status != .connected {
            try await Task.sleep(for: .milliseconds(200))
        }
        XCTAssertEqual(connection.status, .connected)
        guard connection.status == .connected else { return }

        if let session = connection as? NETunnelProviderSession,
           let snapshotData = try? await sendTunnelMessage(["command": "snapshot"], session: session),
           let snapshot = try? JSONSerialization.jsonObject(with: snapshotData) as? [String: Any],
           let config = snapshot["config"] as? [String: Any] {
            let mode = config["mode"] as? String ?? "unknown"
            let logLevel = config["log-level"] as? String ?? "unknown"
            print("Tunnel config: mode=\(mode) log-level=\(logLevel)")
        }

        await checkTunnelDNSTCP()

        let targets: [(group: String, url: String, expectedSubstring: String?)] = [
            ("domestic", "https://www.baidu.com", nil),
            ("domestic", "https://www.qq.com", nil),
            ("domestic", "https://www.bilibili.com", nil),
            ("international", "https://www.apple.com/library/test/success.html", "Success"),
            ("international", "https://www.google.com/generate_204", nil),
            ("international", "https://github.com", nil),
            ("international", "https://www.cloudflare.com/cdn-cgi/trace", nil),
        ]

        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        for target in targets {
            XCTAssertEqual(connection.status, .connected)
            var request = URLRequest(url: try XCTUnwrap(URL(string: target.url)))
            request.timeoutInterval = 15
            request.cachePolicy = .reloadIgnoringLocalCacheData
            let t0 = Date()
            do {
                let (body, response) = try await session.data(for: request)
                let elapsedMs = Int(Date().timeIntervalSince(t0) * 1000)
                let http = try XCTUnwrap(response as? HTTPURLResponse)
                XCTAssertTrue((200...399).contains(http.statusCode), "\(target.url) returned HTTP \(http.statusCode)")
                if let expected = target.expectedSubstring {
                    XCTAssertTrue(String(decoding: body, as: UTF8.self).contains(expected), "\(target.url) missing '\(expected)'")
                }
                XCTAssertEqual(connection.status, .connected)
                let host = URL(string: target.url)?.host ?? target.url
                print("Site check [\(target.group)] \(host): HTTP \(http.statusCode), \(body.count) B, \(elapsedMs) ms")
            } catch {
                XCTFail("Site check [\(target.group)] \(target.url) failed: \(error.localizedDescription)")
            }
        }

        if let providerSession = connection as? NETunnelProviderSession,
           let statusData = try? await sendTunnelMessage(["command": "status"], session: providerSession),
           let status = try? JSONSerialization.jsonObject(with: statusData) as? [String: Any] {
            let up = status["upload"] ?? 0
            let down = status["download"] ?? 0
            let conns = status["connections"] ?? 0
            let stackConfig = status["tun_stack_config"] as? String ?? "unknown"
            let tcpMode = status["tun_tcp_mode"] as? String ?? "unknown"
            let nativeAccepted = status["tun_native_tcp_accepted"] ?? 0
            let smoltcpAccepted = status["tun_smoltcp_tcp_accepted"] ?? 0
            print("Tunnel status: upload=\(up) download=\(down) connections=\(conns) tun_stack_config=\(stackConfig) tun_tcp_mode=\(tcpMode) native_accepted=\(nativeAccepted) smoltcp_accepted=\(smoltcpAccepted)")
            XCTAssertEqual(stackConfig, "mixed")
        }

        if startedByTest {
            connection.stopVPNTunnel()
            for _ in 0..<50 where connection.status != .disconnected {
                try await Task.sleep(for: .milliseconds(200))
            }
            XCTAssertEqual(connection.status, .disconnected)
        }

        let logDate = DateFormatter()
        logDate.locale = Locale(identifier: "en_US_POSIX")
        logDate.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        let startedAt = logDate.string(from: startTime)
        let entries = LogFile.shared.entries(maxBytes: 2 * 1024 * 1024).filter { $0.date >= startedAt }
        let markers = [
            "start: app settings override",
            "start: core started",
            "start: tunnel up",
            "TUN packet device has no native TCP loopback",
            "TUN system TCP stack active",
            "TUN listener returned no SYN-ACK",
            "cannot bind TUN system TCP listener",
            "cannot bind system TCP IPv6 listener",
            "TUN DNS queries and TCP sessions failed",
            "stop: reason="
        ]
        for entry in entries.filter({ entry in markers.contains(where: entry.message.contains) }).suffix(20) {
            let message = entry.message.components(separatedBy: " last_dns_error=").first ?? ""
            print("TUN diagnostic [\(entry.date)]: \(message.components(separatedBy: " last_tcp_error=").first ?? "")")
        }
        for entry in entries.filter({ $0.source == "core" && ($0.message.contains("TUN") || $0.message.contains("TCP")) }).suffix(10) {
            print("Core TUN log [\(entry.date)]: \(entry.message)")
        }
    }

    private func sendTunnelMessage(_ payload: [String: String], session: NETunnelProviderSession) async throws -> Data? {
        let data = try JSONSerialization.data(withJSONObject: payload)
        return try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(data) { response in
                    continuation.resume(returning: response)
                }
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    private func checkTunnelDNSTCP() async {
        let tcp = NWConnection(host: "198.18.0.1", port: 53, using: .tcp)
        let reply = expectation(description: "DNS answer over the physical packet tunnel")
        defer { tcp.cancel() }
        // A IN example.com, with TCP length prefix and a known transaction ID.
        let query = Data([0, 29, 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                          7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1])
        tcp.start(queue: DispatchQueue(label: "clyntis.device-tcp-test"))
        tcp.send(content: query, completion: .contentProcessed { error in
            if let error { XCTFail("DNS write: \(error)") }
        })
        tcp.receive(minimumIncompleteLength: 14, maximumLength: 65535) { data, _, _, error in
            defer { reply.fulfill() }
            guard let data, data.count >= 14 else {
                XCTFail("No TCP DNS response: \(String(describing: error))")
                return
            }
            XCTAssertEqual(Array(data[2..<4]), [0x12, 0x34])
            XCTAssertNotEqual(data[4] & 0x80, 0)
            XCTAssertEqual(data[5] & 0x0f, 0)
            XCTAssertNotEqual(UInt16(data[8]) << 8 | UInt16(data[9]), 0)
        }
        await fulfillment(of: [reply], timeout: 15)
    }

    func testFailedValidationDoesNotPersistCredentials() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try ProfileStore(root: root)
        XCTAssertThrowsError(try store.add(name: "Invalid", configuration: Data("uuid: secret".utf8)) { _, _ in
            throw ClientError.message("invalid")
        })
        XCTAssertTrue(try store.profiles().isEmpty)
    }
    func testSourceBytesSurviveImportAndRemoval() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try ProfileStore(root: root)
        let bytes = Data("# original comments\npassword: secret\n".utf8)
        let profile = try store.add(name: "Source", configuration: bytes) { _, _ in }
        XCTAssertEqual(try store.configuration(for: profile.id), bytes)
        XCTAssertEqual(try store.profiles(), [profile])
        try store.remove(profile)
        XCTAssertTrue(try store.profiles().isEmpty)
    }
    func testTunnelCanOpenMoreThanTheDefaultDescriptors() {
        XCTAssertGreaterThanOrEqual(Diagnostics.raiseFileLimit(to: 4096), 1024)
        let before = Diagnostics.openFileDescriptors()
        let pipes = (0..<300).compactMap { _ -> [Int32]? in
            var fds: [Int32] = [0, 0]
            return pipe(&fds) == 0 ? fds : nil
        }
        defer { pipes.joined().forEach { close($0) } }
        XCTAssertEqual(pipes.count, 300, "the default limit of 256 would refuse these")
        XCTAssertEqual(Diagnostics.openFileDescriptors(), before + 600)
    }

    func testYAMLCheckPointsAtTheFirstError() {
        XCTAssertNil(CoreSession.yamlProblem(in: "mode: rule\nrules: ['MATCH,DIRECT']\n"))
        let problem = CoreSession.yamlProblem(in: "mode: rule\nmode: global\n")
        XCTAssertEqual(problem?.line, 2)
        XCTAssertEqual(problem?.message.hasPrefix("duplicate key"), true)
    }

    func testEditingValidatesAndKeepsTheOldConfigurationOnFailure() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try ProfileStore(root: root)
        let original = Data("mode: rule\nrules: ['MATCH,DIRECT']\n".utf8)
        let profile = try store.add(name: "Edit", configuration: original, source: "https://example.com/c?token=x",
                                    encrypted: true) { _, _ in }
        XCTAssertEqual(profile.sourceHost, "example.com")
        XCTAssertEqual(profile.encrypted, true)
        let validate: (Data, URL) throws -> Void = { bytes, directory in
            try CoreSession(configuration: bytes, directory: directory).close()
        }
        XCTAssertThrowsError(try store.replaceConfiguration(profile.id, with: Data("proxies: [{name: bad, type: socks5}]\n".utf8),
                                                            validate: validate))
        XCTAssertEqual(try store.configuration(for: profile.id), original)
        let edited = Data("mode: global\nrules: ['MATCH,DIRECT']\n".utf8)
        let updated = try store.replaceConfiguration(profile.id, with: edited, validate: validate)
        XCTAssertEqual(try store.configuration(for: profile.id), edited)
        XCTAssertNotNil(updated.updatedAt)
        XCTAssertEqual(try store.rename(profile.id, to: "  Renamed ").name, "Renamed")
        XCTAssertThrowsError(try store.rename(profile.id, to: "   "))
        XCTAssertEqual(try store.profiles().first?.name, "Renamed")
        XCTAssertEqual(try store.profiles().first?.source, "https://example.com/c?token=x")
    }

    func testProfilesWrittenBeforeSourceTrackingStillLoad() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try ProfileStore(root: root)
        let profile = try store.add(name: "Old", configuration: Data("mode: rule\n".utf8)) { _, _ in }
        let legacy = #"{"id":"\#(profile.id.uuidString)","name":"Old","createdAt":700000000}"#
        try Data(legacy.utf8).write(to: store.directory(for: profile.id).appendingPathComponent("profile.json"))
        let loaded = try XCTUnwrap(try store.profiles().first)
        XCTAssertEqual(loaded.name, "Old")
        XCTAssertNil(loaded.source)
        XCTAssertNil(loaded.sourceHost)
    }

    func testCustomRulesValidateAndLeadTheProfile() throws {
        let saved = CustomRules.load()
        defer { try? CustomRules.save(saved) }
        XCTAssertThrowsError(try CustomRules.save(["MATCH,DIRECT"]))
        XCTAssertThrowsError(try CustomRules.save(["NOPE,x,DIRECT"]))
        try CustomRules.save([" DOMAIN-SUFFIX,ads.test,REJECT ", "DOMAIN,x.test,Missing"])
        XCTAssertEqual(CustomRules.load(), ["DOMAIN-SUFFIX,ads.test,REJECT", "DOMAIN,x.test,Missing"])
        let profile = Data("proxy-groups:\n  - {name: Auto, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,Auto\n".utf8)
        XCTAssertEqual(try CoreSession.ruleTargets(configuration: profile), ["DIRECT", "REJECT", "Auto"])
        let (merged, skipped) = try CustomRules.applied(to: profile)
        XCTAssertEqual(skipped.map(\.rule), ["DOMAIN,x.test,Missing"])
        let text = String(decoding: merged, as: UTF8.self)
        let ads = try XCTUnwrap(text.range(of: "DOMAIN-SUFFIX,ads.test,REJECT"))
        let match = try XCTUnwrap(text.range(of: "MATCH,Auto"))
        XCTAssertLessThan(ads.lowerBound, match.lowerBound)
        // The merged profile is a valid tunnel configuration.
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try CoreSession(configuration: merged, directory: root).close()
    }

    func testNetworkDefaultsPersistAcrossProfilesAndFailedEdits() throws {
        let previous = try CustomRules.networkYaml()
        defer { try? CustomRules.saveNetworkYaml(previous) }
        let fragment = "networks: {home: {ssid: SDC}}"
        try CustomRules.saveNetworkYaml(fragment)
        XCTAssertThrowsError(try CustomRules.saveNetworkYaml("rules: []"))
        XCTAssertEqual(try CustomRules.networkYaml(), fragment)
        for (yaml, expected) in [("rules: ['MATCH,DIRECT']", "SDC"), ("networks: {home: {ssid: Other}}", "Other")] {
            let (applied, _) = try CustomRules.applied(to: Data(yaml.utf8))
            XCTAssertTrue(String(decoding: applied, as: UTF8.self).contains("ssid: " + expected))
        }
        try CustomRules.saveNetworkYaml("# commented out\n")
        try CustomRules.saveNetworkYaml("   \n")
        XCTAssertEqual(try CustomRules.networkYaml(), "")
    }

    func testSubscriptionCanReferenceGlobalNetworkWithoutStoringIt() throws {
        let previous = try CustomRules.networkYaml()
        defer { try? CustomRules.saveNetworkYaml(previous) }
        try CustomRules.saveNetworkYaml("networks: {home: {ssid: SDC}}")
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try ProfileStore(root: root)
        let source = "# keep comment\nnetwork-overrides: [{network: '!home', hosts: {pi5: 192.168.2.99}}]\nrules: ['NETWORK-NAME,home,DIRECT', 'MATCH,DIRECT']"
        let bytes = Data(source.utf8)
        let encrypted = try ConfigCrypto.encrypt(bytes, password: "test-password")
        XCTAssertEqual(try ConfigCrypto.decrypt(encrypted, password: "test-password"), bytes)
        let profile = try store.add(name: "Test", configuration: bytes) { data, _ in
            try CustomRules.validateSource(data)
        }
        XCTAssertEqual(try store.configuration(for: profile.id), bytes)
        let bad = Data(source.replacingOccurrences(of: "home", with: "office").utf8)
        XCTAssertThrowsError(try store.replaceConfiguration(profile.id, with: bad) { data, _ in
            try CustomRules.validateSource(data)
        })
        XCTAssertEqual(try store.configuration(for: profile.id), bytes)
        let replacement = Data((source + "\n# refreshed\n").utf8)
        _ = try store.replaceConfiguration(profile.id, with: replacement) { data, _ in
            try CustomRules.validateSource(data)
        }
        XCTAssertEqual(try store.configuration(for: profile.id), replacement)
        try CustomRules.saveNetworkYaml("")
        XCTAssertThrowsError(try CustomRules.validateSource(replacement))
        XCTAssertThrowsError(try ConfigCrypto.decrypt(encrypted, password: "test-password"))
    }

    func testTunnelReadsWhetherTheProfileEnablesIPv6() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        // Absent means the core default (enabled), as in mihomo.
        for (yaml, expected) in [("ipv6: true\n", true), ("ipv6: false\n", false), ("mode: rule\n", true)] {
            let session = try CoreSession(configuration: Data((yaml + "rules: ['MATCH,DIRECT']\n").utf8), directory: root)
            defer { session.close() }
            XCTAssertEqual(try session.enablesIPv6(), expected, yaml)
        }
    }

    func testAppSettingsOverrideTheProfileInTheTunnel() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let profile = Data("ipv6: false\nlog-level: debug\nrules: ['MATCH,DIRECT']\n".utf8)
        XCTAssertEqual(try AppOverrides().applied(to: profile), profile)
        let overrides = AppOverrides(logLevel: "warning", ipv6: true, sniffing: nil)
        let session = try CoreSession(configuration: try overrides.applied(to: profile), directory: root)
        defer { session.close() }
        XCTAssertTrue(try session.enablesIPv6())
        let state = try JSONSerialization.jsonObject(with: session.snapshot()) as? [String: Any]
        XCTAssertEqual((state?["config"] as? [String: Any])?["log-level"] as? String, "warning")
        XCTAssertThrowsError(try AppOverrides(logLevel: "loud").applied(to: profile))
    }

    func testSnapshotCarriesNodeStatusForVLESSAndTailscale() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let yaml = "proxies:\n  - {name: node, type: vless, server: 127.0.0.1, port: 9, uuid: 11111111-1111-4111-8111-111111111111, tls: true}\nrules: ['MATCH,node']\n"
        let session = try CoreSession(configuration: Data(yaml.utf8), directory: root)
        defer { session.close() }
        let object = try JSONSerialization.jsonObject(with: session.snapshot()) as? [String: Any]
        let status = try XCTUnwrap(NodeStatus.decode(object?["proxies"])["node"])
        XCTAssertEqual(status.type, "VLESS")
        XCTAssertEqual(status.server, "127.0.0.1:9")
        XCTAssertEqual(status.security, "tls")
        XCTAssertNil(status.delay)
        XCTAssertEqual(status.summary, "VLESS")
        // Tailscale status as the core serializes it (snake_case keys).
        let tailscale: [String: Any] = ["ts": ["type": "Tailscale", "connections": 0, "tailscale": [
            "state": "running", "name": "me.tail.ts.net", "addresses": ["100.64.0.1"], "home_derp": "sfo", "endpoints": [],
            "peers": [["name": "pi5", "address": "100.104.16.87", "online": true, "path": "direct", "direct": "1.2.3.4:41641",
                       "rtt_ms": 9, "derp": "sfo", "exit_node": false]]]]]
        let ts = try XCTUnwrap(NodeStatus.decode(tailscale)["ts"]?.tailscale)
        XCTAssertEqual(ts.homeDerp, "sfo")
        XCTAssertEqual(ts.peers.first?.pathText, "直连 9 ms")
        XCTAssertEqual(NodeStatus.decode(tailscale)["ts"]?.summary, "已连接 · 1 台在线 · 1 直连")
    }

    func testConnectionsDecodeFromTheCoreSnapshotByTrafficThenNewest() throws {
        let snapshot: [[String: Any]] = [
            ["id": "a", "metadata": ["host": "www.google.com", "port": 443], "network": "tcp",
             "chains": ["vless-vision"], "upload": 10, "download": 2048, "start": "100"],
            ["id": "b", "metadata": ["host": "2001:db8::1", "port": 53], "network": "udp",
             "chains": ["DIRECT"], "upload": 1, "download": 1, "start": "200"],
            ["id": "c", "metadata": ["host": "same-bytes.example", "port": 443], "network": "tcp",
             "chains": ["DIRECT"], "upload": 2, "download": 0, "start": "300"],
        ]
        let list = ConnectionInfo.decode(snapshot)
        XCTAssertEqual(list.map(\.id), ["a", "c", "b"])
        XCTAssertEqual(list[0].target, "www.google.com:443")
        XCTAssertEqual(list[2].target, "[2001:db8::1]:53")
        XCTAssertEqual(list[2].started, Date(timeIntervalSince1970: 200))
        XCTAssertTrue(ConnectionInfo.decode(nil).isEmpty)
    }

    func testAdblockSettingsReachTheCoreAndItsStatus() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root.appendingPathComponent("adblock"), withIntermediateDirectories: true)
        // A fresh cached copy of the custom list: nothing is downloaded.
        try Data("payload:\n  - '+.ads.test'\n".utf8).write(to: root.appendingPathComponent("adblock/testads.list"))
        let overrides = AppOverrides(adblock: AdblockSettings(
            enabled: true,
            custom: [AdblockSettings.List(name: "TestAds", url: "https://example.com/ads.yaml", format: "clash")],
            allow: ["keep.ads.test"]
        ))
        let profile = Data("rules: ['MATCH,DIRECT']\n".utf8)
        let session = try CoreSession(configuration: try overrides.applied(to: profile), directory: root)
        defer { session.close() }
        try session.start()
        let object = try JSONSerialization.jsonObject(with: session.snapshot()) as? [String: Any]
        let status = try XCTUnwrap(AdblockStatus.decode(object?["adblock"]))
        XCTAssertTrue(status.enabled)
        XCTAssertEqual(status.lists.first?.name, "TestAds")
        XCTAssertEqual(status.lists.first?.entries, 1)
        XCTAssertEqual(status.total, 0)
        XCTAssertNoThrow(try session.updateAdblockAllow(["ads.test"]))
        XCTAssertThrowsError(try session.updateAdblockAllow([""]))
    }

    @MainActor
    func testAdblockSummaryExplainsMissingStatistics() throws {
        let model = AppModel()
        XCTAssertEqual(model.adblockSummary, "未开启")
        model.overrides.adblock = AdblockSettings()
        // Turned on in settings, not yet in the running core.
        XCTAssertEqual(model.adblockState, .pending)
        XCTAssertEqual(model.adblockSummary, "重新连接后生效")
        model.adblock = AdblockStatus.decode([
            "enabled": true, "entries": 961, "since": 0, "total": 1234, "dns": 1200, "connections": 34,
            "domains": 20, "lists": [], "top": [], "recent": [
                ["time": 100, "domain": "ads.test", "via": "dns", "count": 5],
                ["time": 90, "domain": "legacy.test", "via": "connection"],
            ],
        ])
        XCTAssertEqual(model.adblock?.recent.first?.count, 5)
        XCTAssertNil(model.adblock?.recent.last?.count)
        let rewrite = try XCTUnwrap(RewriteStatus.decode([
            "enabled": true, "decrypting": true, "rules": 1, "total": 4,
            "hostnames": [], "hits": [:], "modules": [],
            "recent": [
                ["time": 100, "url": "https://ads.test/a", "action": "reject", "module": "ads", "count": 4],
                ["time": 90, "url": "https://ads.test/b", "action": "body", "module": "ads"],
            ],
        ]))
        XCTAssertEqual(rewrite.recent?.first?.count, 4)
        XCTAssertNil(rewrite.recent?.last?.count)
        XCTAssertEqual(model.adblockState, .on)
        XCTAssertEqual(model.adblockSummary, "已拦截 \(1234.formatted()) 次")
    }

    func testLogFileRedactsCredentialsAndRoundTrips() throws {
        let log = LogFile.shared
        log.clear()
        defer { log.clear() }
        log.append(level: "warning", source: "test",
                   message: "user 11111111-2222-4333-8444-555555555555 fetched https://sub.example/x?token=abc\nnext")
        let entry = try XCTUnwrap(log.entries().last)
        XCTAssertEqual(entry.level, "warning")
        XCTAssertEqual(entry.source, "test")
        XCTAssertEqual(entry.message, "user <uuid> fetched https://sub.example/x?… next")
        log.clear()
        XCTAssertTrue(log.entries().isEmpty)
    }

    func testPacketTunnelConfigRejectsUnsupportedProtocols() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        XCTAssertThrowsError(try CoreSession(configuration: Data("proxies: [{name: bad, type: socks5}]\n".utf8), directory: root))
    }

    func testPacketTunnelSessionDisablesListenersAndReportsLivePolicy() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let source = Data("""
        mixed-port: 17891
        authentication: ['user:secret']
        proxy-groups:
          - {name: Route, type: select, proxies: [DIRECT, REJECT]}
        rules: ['MATCH,Route']
        """.utf8)
        let data = try await Task.detached {
            let session = try CoreSession(configuration: source, directory: root)
            defer { session.close() }
            try session.start()
            try session.updateMode("direct")
            try session.select(group: "Route", node: "REJECT")
            return try session.snapshot()
        }.value
        let snapshot = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let config = try XCTUnwrap(snapshot["config"] as? [String: Any])
        XCTAssertEqual(config["mixed-port"] as? Int, 0)
        XCTAssertEqual(config["mode"] as? String, "direct")
        XCTAssertNil(config["authentication"])
        XCTAssertEqual((snapshot["selections"] as? [String: String])?["Route"], "REJECT")
        XCTAssertEqual(snapshot["stopped"] as? Bool, false)
    }

    func testWakeClearsIdlePoolsOnRunningSessionAndFailsAfterClose() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let source = Data("rules: ['MATCH,DIRECT']\n".utf8)
        try await Task.detached {
            let session = try CoreSession(configuration: source, directory: root)
            defer { session.close() }
            try session.start()
            try session.wake()
            session.close()
            XCTAssertThrowsError(try session.wake())
        }.value
    }
}
