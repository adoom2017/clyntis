import Network
import NetworkExtension
import os

private let log = Diagnostics.tunnel
private func memory() -> String { String(format: "%.1f MiB", Diagnostics.footprintMiB()) }

private func coreProgress(_ handle: UInt64) -> String {
    var stats = meta_tunnel_progress_stats_v1()
    guard meta_tunnel_progress_v1(handle, &stats) == META_OK else { return "core progress unavailable" }
    let phase = switch stats.packet_phase {
    case UInt32(META_TUNNEL_PACKET_STOPPED): "stopped"
    case UInt32(META_TUNNEL_PACKET_WAITING): "waiting"
    case UInt32(META_TUNNEL_PACKET_INGRESS): "ingress"
    case UInt32(META_TUNNEL_PACKET_MAINTENANCE): "maintenance"
    case UInt32(META_TUNNEL_PACKET_SMOLTCP): "smoltcp"
    case UInt32(META_TUNNEL_PACKET_SESSIONS): "sessions"
    case UInt32(META_TUNNEL_PACKET_REPLIES): "replies"
    default: "unknown"
    }
    let input = stats.last_input_age_ms == UInt64.max ? "never" : "\(stats.last_input_age_ms) ms ago"
    let output = stats.last_output_age_ms == UInt64.max ? "never" : "\(stats.last_output_age_ms) ms ago"
    let network = stats.network_apply_age_ms == UInt64.max ? "idle" : "\(stats.network_apply_age_ms) ms"
    return "core_packet_phase=\(phase) core_packet_turns=\(stats.packet_turns) "
        + "core_last_input=\(input) core_last_output=\(output) core_network_apply=\(network)"
}

/// The packet_ready context: which tunnel run a notification belongs to, so
/// one from a core the tunnel has since replaced drains nothing. The core
/// sends one per drain, not per packet (see meta_hooks_v1).
private final class PacketWake {
    weak var provider: PacketTunnelProvider?
    let epoch: UUID
    init(provider: PacketTunnelProvider, epoch: UUID) {
        self.provider = provider
        self.epoch = epoch
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: "org.clyntis.ios.packet-tunnel", autoreleaseFrequency: .workItem)
    private let ipcQueue = DispatchQueue(label: "org.clyntis.ios.tunnel-ipc", qos: .userInitiated, autoreleaseFrequency: .workItem)
    private let metricsQueue = DispatchQueue(label: "org.clyntis.ios.tunnel-metrics", qos: .utility, autoreleaseFrequency: .workItem)
    private var core: CoreSession?
    private var epoch = UUID()
    private var wakeEpoch = UUID()
    private var profileID: UUID?
    private var submitGeneration: UInt64 = 0
    private var coreRestarts = 0
    /// Outlives its core: shutdown destroys the core (joining its callbacks)
    /// before a new start replaces it.
    private var packetWake: PacketWake?
    /// Reused by every drain on `queue`; each packet is copied out of it.
    private var packetBuffer = [UInt8](repeating: 0, count: 131_072)
    /// Reused by every submit on `queue` to frame up to `packetBatch` packets.
    private var writeBuffer: [UInt8] = []
    private var drainScheduled = false
    private var inputBlockedSince: TimeInterval?
    private var lastBackpressureCheck: TimeInterval?
    private var inputStallStartTurns: UInt64?
    private var lastSystemWrite: TimeInterval?
    private var monitor: NWPathMonitor?
    private var receivedInitialPath = false
    /// The latest settled system path and the report awaiting its Wi-Fi name.
    private var observedNetwork: NetworkSnapshot?
    private var observedPath: Network.NWPath?
    private var networkReportID: UUID?
    private var networkChangeGeneration: UInt64 = 0
    private var pendingReconnect = false
    private var pendingNetwork: DispatchWorkItem?
    private var ignoredPathUpdates = 0
    /// While iOS reports the device network unusable: since when, the next
    /// probe, how many probes and recoveries ran, and raw updates logged.
    /// See `checkStall`.
    private var stalledSince: Date?
    private var stallCheck: DispatchWorkItem?
    private var stallProbes = 0
    private var stallRecoveries = 0
    private var stallUpdates = 0
    private var probing = false
    /// Whether the profile enables IPv6, and whether the applied settings route it.
    private var profileIPv6 = false
    private var routesIPv6: Bool?
    private var tunStackOverride: String?
    private var healthTimer: DispatchSourceTimer?
    private var logTimer: DispatchSourceTimer?
    private var sleepStarted: Date?
    private let watchdog = TunnelWatchdog()
    /// Packets dropped as malformed; logged at 1, 10, 100… so a flood cannot
    /// fill the log.
    private var droppedPackets = 0

    /// Open descriptors allowed; see `Diagnostics.raiseFileLimit`.
    private static let fileLimit = 4096
    private static let packetBatch = 64
    private static let inputStallDelay: TimeInterval = 5
    private static let backpressureCheckInterval: TimeInterval = 30
    private static let wakeIdlePoolThreshold: TimeInterval = 30
    private static let inetProtocol = NSNumber(value: AF_INET)
    private static let inet6Protocol = NSNumber(value: AF_INET6)

    /// Builds the core session inside nested autorelease pools so intermediate
    /// raw, custom-rule, and override YAML `Data` buffers are freed before
    /// `core.start()` loads routing resources.
    private func createCore(for id: UUID, in store: ProfileStore, hooks: inout meta_hooks_v1, step: inout String) throws -> CoreSession {
        let directory = store.directory(for: id)
        return try autoreleasepool {
            let configuration: Data = try autoreleasepool {
                step = "apply custom rules"
                let withRules: Data = try autoreleasepool {
                    let source = try store.configuration(for: id)
                    let (merged, skipped) = try CustomRules.applied(to: source)
                    if !skipped.isEmpty {
                        log.warning("start: \(skipped.count) custom rule(s) not usable with this profile: "
                                    + skipped.map { "\($0.rule) (\($0.reason))" }.joined(separator: "; "))
                    }
                    return merged
                }
                step = "apply app settings"
                var overrides = AppOverrides.load().withMitmAuthority()
                if let tunStackOverride {
                    overrides.tunStack = tunStackOverride
                }
                let applied = try overrides.applied(to: withRules)
                if !overrides.isEmpty {
                    log.info("start: app settings override the profile: log=\(overrides.logLevel ?? "profile") "
                             + "ipv6=\(overrides.ipv6.map(String.init) ?? "profile") sniffing=\(overrides.sniffing.map(String.init) ?? "profile")")
                }
                return applied
            }
            step = "create core"
            return try CoreSession(configuration: configuration, directory: directory, hooks: &hooks)
        }
    }

    private func makeHooks(wakeEpoch: UUID) -> meta_hooks_v1 {
        var hooks = meta_hooks_v1()
        hooks.size = UInt32(MemoryLayout<meta_hooks_v1>.size)
        hooks.version = 1
        let wake = PacketWake(provider: self, epoch: wakeEpoch)
        self.packetWake = wake
        hooks.context = Unmanaged.passUnretained(wake).toOpaque()
        hooks.packet_ready = { context in
            guard let context else { return }
            let wake = Unmanaged<PacketWake>.fromOpaque(context).takeUnretainedValue()
            guard let provider = wake.provider else { return }
            let wakeEpoch = wake.epoch
            provider.queue.async { provider.drainOnWake(wakeEpoch: wakeEpoch) }
        }
        return hooks
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        // The app passes "source"; iOS starts the tunnel without options when
        // connect-on-demand brings it back (after a crash, a kill or a reboot).
        let source = (options?["source"] as? String) ?? "system (on demand)"
        let files = Diagnostics.raiseFileLimit(to: Self.fileLimit)
        log.info("start: begin source=\(source) memory=\(memory()) fileLimit=\(files)")
        watchdog.reportPreviousSession()
        watchdog.start(watching: queue)
        queue.async {
            var step = "read profile"
            do {
                guard self.core == nil,
                      let config = self.protocolConfiguration as? NETunnelProviderProtocol,
                      let rawID = config.providerConfiguration?["profileID"] as? String,
                      let id = UUID(uuidString: rawID) else {
                    throw ClientError.message(L("缺少有效的 VPN 配置。"))
                }
                log.info("start: profile=\(id.uuidString)")
                self.profileID = id
                self.tunStackOverride = options?["tunStack"] as? String
                step = "open profile store"
                let store = try ProfileStore.shared()
                Self.reportCorePanics(in: store.directory(for: id))
                let wakeEpoch = self.wakeEpoch
                var hooks = self.makeHooks(wakeEpoch: wakeEpoch)
                let core = try self.createCore(for: id, in: store, hooks: &hooks, step: &step)
                self.core = core
                self.watchdog.observeCore(core.handle)
                log.info("start: core created memory=\(memory())")
                self.collectLogs()
                // Like mihomo, claim IPv6 only when the profile enables it, and only
                // while the device network can route it. Claiming it otherwise makes
                // apps believe IPv6 works: they dial IPv6 literals (WeChat avatars,
                // Meituan's HTTPDNS) that fail with "no route" before falling back.
                self.profileIPv6 = try core.enablesIPv6()
                let epoch = self.epoch
                step = "wait for network"
                log.info("start: waiting for the device network")
                self.watchNetwork { path in
                    let ipv6 = self.profileIPv6 && path.supportsIPv6
                    log.info("start: applying network settings ipv6=\(ipv6) (profile=\(self.profileIPv6) network=\(path.supportsIPv6))")
                    self.applySettings(ipv6: ipv6) { error in
                        guard self.epoch == epoch, self.core != nil else {
                            completionHandler(ClientError.message(L("VPN 启动已取消。")))
                            return
                        }
                        if let error {
                            log.error("start: network settings failed: \(Diagnostics.describe(error))")
                            StartFailures.record("network settings: \(error.localizedDescription)")
                            self.shutdown()
                            completionHandler(error)
                            return
                        }
                        // Start the core after setTunnelNetworkSettings so utun
                        // already owns 198.18.0.2 and native TCP can bind IP_BOUND_IF.
                        do {
                            try core.start()
                            log.info("start: core started memory=\(memory())")
                        } catch {
                            log.error("start: failed at start core: \(Diagnostics.describe(error)) memory=\(memory())")
                            StartFailures.record("start core: \(error.localizedDescription)")
                            self.shutdown()
                            completionHandler(error)
                            return
                        }
                        self.readPackets(epoch: epoch)
                        self.scheduleDrain(wakeEpoch: wakeEpoch)
                        self.watchCore()
                        log.info("start: tunnel up memory=\(memory())")
                        StartFailures.clear()
                        completionHandler(nil)
                    }
                }
            } catch {
                log.error("start: failed at \(step): \(Diagnostics.describe(error)) memory=\(memory())")
                StartFailures.record("\(step): \(error.localizedDescription)")
                self.shutdown()
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        log.info("stop: reason=\(reason.rawValue) memory=\(memory())")
        watchdog.stop()
        queue.async {
            self.shutdown()
            completionHandler()
        }
    }

    /// Moves core logs into the shared log file every 60 s while a core exists.
    /// Draining every 5–30 s dirtied a 16 KiB APFS page on each flush and
    /// contributed to iOS daily disk-write limits; 60 s with 10 s leeway
    /// batches lines while keeping the 2000-line core buffer well below capacity.
    private func collectLogs() {
        logTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 60, repeating: 60, leeway: .seconds(10))
        timer.setEventHandler { [weak self] in
            self?.watchdog.track("collect core logs") { Diagnostics.collectCoreLogs() }
        }
        logTimer = timer
        timer.resume()
    }

    private func shutdown() {
        watchdog.stop()
        Diagnostics.collectCoreLogs()
        logTimer?.cancel()
        logTimer = nil
        epoch = UUID()
        wakeEpoch = UUID()
        submitGeneration &+= 1
        profileID = nil
        coreRestarts = 0
        drainScheduled = false
        inputBlockedSince = nil
        lastBackpressureCheck = nil
        inputStallStartTurns = nil
        lastSystemWrite = nil
        droppedPackets = 0
        monitor?.cancel()
        monitor = nil
        receivedInitialPath = false
        pendingNetwork?.cancel()
        pendingNetwork = nil
        observedNetwork = nil
        observedPath = nil
        networkReportID = nil
        networkChangeGeneration = 0
        pendingReconnect = false
        ignoredPathUpdates = 0
        resetStall()
        probing = false
        routesIPv6 = nil
        tunStackOverride = nil
        sleepStarted = nil
        healthTimer?.cancel()
        healthTimer = nil
        core?.close()
        core = nil
    }

    private func readPackets(epoch: UUID) {
        guard core != nil, self.epoch == epoch else { return }
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.queue.async { self.submit(packets, index: 0, epoch: epoch) }
        }
    }

    /// Hands packets to the core. While its input is full the rest wait,
    /// retried after `delay` ms, doubling up to 100 ms: a fixed 2 ms retry
    /// against a stalled core woke the extension 500 times a second.
    private func submit(_ packets: [Data], index: Int, epoch: UUID, generation: UInt64? = nil, delay: Int = 2) {
        let expectedGeneration = generation ?? submitGeneration
        guard self.epoch == epoch, self.submitGeneration == expectedGeneration, let core else { return }
        watchdog.begin("write packets")
        defer { watchdog.end() }
        let finished: Bool = autoreleasepool {
            var index = index
            var nextIndices: [Int] = []
            nextIndices.reserveCapacity(Self.packetBatch)
            while index < packets.count {
                let batchStart = index
                writeBuffer.removeAll(keepingCapacity: true)
                nextIndices.removeAll(keepingCapacity: true)
                while index < packets.count && nextIndices.count < Self.packetBatch {
                    let packet = packets[index]
                    index += 1
                    // One malformed packet must not end the VPN: the core refuses it
                    // with the same error as a stopped core, so drop it here.
                    guard (20...65_535).contains(packet.count),
                          [4, 6].contains(packet[packet.startIndex] >> 4) else {
                        dropped("malformed packet from the system (\(packet.count) bytes)")
                        continue
                    }
                    let len = UInt16(packet.count)
                    writeBuffer.append(UInt8(truncatingIfNeeded: len))
                    writeBuffer.append(UInt8(truncatingIfNeeded: len >> 8))
                    writeBuffer.append(contentsOf: packet)
                    nextIndices.append(index)
                }
                if nextIndices.isEmpty { continue }
                var written = 0
                let result = writeBuffer.withUnsafeBytes {
                    meta_write_packets_v1(core.handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, &written)
                }
                if written > 0 {
                    inputBlockedSince = nil
                    inputStallStartTurns = nil
                }
                if result == META_WOULD_BLOCK {
                    // Keep unread packets rather than silently dropping a saturated batch.
                    let retry = written > 0 ? nextIndices[min(written, nextIndices.count) - 1] : batchStart
                    checkPacketBackpressure(core: core, epoch: epoch, packets: packets, retryIndex: retry)
                    queue.asyncAfter(deadline: .now() + .milliseconds(delay)) {
                        self.submit(packets, index: retry, epoch: epoch, generation: expectedGeneration, delay: min(delay * 2, 100))
                    }
                    return false
                }
                if result != META_OK {
                    self.fail(ClientError.message(L("无法向内核写入 IP 数据包。")))
                    return false
                }
            }
            return true
        }
        if finished {
            inputBlockedSince = nil
            inputStallStartTurns = nil
            readPackets(epoch: epoch)
        }
    }

    private func checkPacketBackpressure(core: CoreSession, epoch: UUID, packets: [Data], retryIndex: Int) {
        let now = ProcessInfo.processInfo.systemUptime
        let since = inputBlockedSince ?? now
        inputBlockedSince = since
        guard now - since >= Self.inputStallDelay,
              lastBackpressureCheck.map({ now - $0 >= Self.backpressureCheckInterval }) ?? true else { return }
        lastBackpressureCheck = now

        var stats = meta_packet_queue_stats_v1()
        var queueDetails = "packet queues unavailable"
        if meta_packet_queues_v1(core.handle, &stats) == META_OK {
            queueDetails = "input_queued=\(stats.input_queued) output_queued=\(stats.output_queued)"
            if stats.output_queued > 0 { scheduleDrain(wakeEpoch: wakeEpoch) }
        }
        var progress = meta_tunnel_progress_stats_v1()
        if meta_tunnel_progress_v1(core.handle, &progress) == META_OK, inputStallStartTurns == nil {
            inputStallStartTurns = progress.packet_turns
        }
        let systemWrite = lastSystemWrite.map { "\(Int(now - $0)) s ago" } ?? "never"
        let path = observedNetwork
        log.warning("core packet input full without progress for \(Int(now - since)) s; \(queueDetails) "
                    + "\(coreProgress(core.handle)) last_system_write=\(systemWrite) "
                    + "path=\(path?.description ?? "unknown") memory=\(memory())")
        // A satisfied Wi-Fi path can still have no usable Internet access.
        // Unsatisfied paths already have their own recovery checks.
        guard path?.usable == true, !probing else { return }
        probeEgress { result in
            guard self.inputBlockedSince == since, self.observedNetwork == path, self.core === core else { return }
            let outcome = result.reachable ? "answered" : "no answer"
            log.warning("packet backpressure egress probe: \(outcome), refused=\(result.refused): \(result)")
            guard result.reachable, ProcessInfo.processInfo.systemUptime - since >= 30 else { return }
            var latest = meta_tunnel_progress_stats_v1()
            guard meta_tunnel_progress_v1(core.handle, &latest) == META_OK else { return }
            if latest.last_input_age_ms >= 30_000 || latest.packet_turns == self.inputStallStartTurns {
                self.recoverStalledCore(stalledCore: core, pendingPackets: packets, retryIndex: retryIndex)
            }
        }
    }

    private func recoverStalledCore(stalledCore: CoreSession, pendingPackets: [Data], retryIndex: Int) {
        guard self.core === stalledCore else { return }
        submitGeneration &+= 1
        Diagnostics.collectCoreLogs()
        watchdog.observeCore(nil)
        self.core = nil
        let joined = stalledCore.close(timeoutMs: 3_000)
        let footprint = Diagnostics.footprintMiB()
        guard joined, coreRestarts < 1, footprint < 30, let id = profileID else {
            log.error("core packet input stalled: cannot restart in-process (joined=\(joined) restarts=\(self.coreRestarts) memory=\(String(format: "%.1f", footprint)) MiB)")
            self.fail(ClientError.message(L("代理内核数据包处理已停滞，请重新连接。")))
            return
        }
        coreRestarts += 1
        log.warning("core packet input stalled: restarting core in-process (attempt \(self.coreRestarts), memory=\(String(format: "%.1f", footprint)) MiB)")
        var step = "open profile store"
        do {
            let store = try ProfileStore.shared()
            let newWakeEpoch = UUID()
            self.wakeEpoch = newWakeEpoch
            self.drainScheduled = false
            self.inputBlockedSince = nil
            self.lastBackpressureCheck = nil
            self.inputStallStartTurns = nil
            var hooks = makeHooks(wakeEpoch: newWakeEpoch)
            let newCore = try createCore(for: id, in: store, hooks: &hooks, step: &step)
            self.core = newCore
            watchdog.observeCore(newCore.handle)
            step = "start core"
            try newCore.start()
            if let path = observedPath, let snapshot = observedNetwork {
                reportNetwork(path, snapshot: snapshot, reconnect: false)
            }
            scheduleDrain(wakeEpoch: newWakeEpoch)
            submit(pendingPackets, index: retryIndex, epoch: self.epoch)
        } catch {
            log.error("core restart failed at \(step): \(Diagnostics.describe(error)) memory=\(memory())")
            self.fail(ClientError.message(L("代理内核数据包处理已停滞，请重新连接。")))
        }
    }

    private func dropped(_ reason: String) {
        droppedPackets += 1
        var power = 1
        while power < droppedPackets { power *= 10 }
        if power == droppedPackets {
            log.warning("dropped \(droppedPackets) packet(s) so far; latest: \(reason)")
        }
    }

    private func scheduleDrain(wakeEpoch: UUID) {
        guard self.wakeEpoch == wakeEpoch, core != nil, !drainScheduled else { return }
        drainScheduled = true
        queue.async { self.drainPackets(wakeEpoch: wakeEpoch) }
    }

    private func drainOnWake(wakeEpoch: UUID) {
        guard self.wakeEpoch == wakeEpoch, core != nil, !drainScheduled else { return }
        drainPackets(wakeEpoch: wakeEpoch)
    }

    /// Drains the core's packets, at most 64 per turn so the queue still
    /// serves uploads and network changes; continues until the core reports
    /// none left, which re-arms its next notification.
    private func drainPackets(wakeEpoch: UUID) {
        guard self.wakeEpoch == wakeEpoch, let core else { return }
        drainScheduled = false
        watchdog.begin("read packets")
        defer { watchdog.end() }
        let shouldContinue: Bool = autoreleasepool {
            var packets: [Data] = [], protocols: [NSNumber] = []
            packets.reserveCapacity(Self.packetBatch)
            protocols.reserveCapacity(Self.packetBatch)
            var length = 0
            var count = 0
            let result = packetBuffer.withUnsafeMutableBytes { buffer -> Int32 in
                let status = meta_read_packets_v1(core.handle, buffer.bindMemory(to: UInt8.self).baseAddress,
                                                  buffer.count, &length, &count, Self.packetBatch)
                guard status == META_OK, count > 0, let base = buffer.baseAddress else {
                    return status
                }
                var offset = 0
                for _ in 0..<count {
                    guard offset + 2 <= length else { break }
                    let pktLen = Int(base.loadUnaligned(fromByteOffset: offset, as: UInt16.self).littleEndian)
                    offset += 2
                    guard offset + pktLen <= length else { break }
                    if pktLen > 0 {
                        let packet = Data(bytes: base.advanced(by: offset), count: pktLen)
                        let version = packet[packet.startIndex] >> 4
                        if version == 4 || version == 6 {
                            packets.append(packet)
                            protocols.append(version == 4 ? Self.inetProtocol : Self.inet6Protocol)
                        } else {
                            dropped("invalid packet from the core (version \(version))")
                        }
                    }
                    offset += pktLen
                }
                return status
            }
            if result == META_WOULD_BLOCK {
                return false
            }
            guard result == META_OK else {
                fail(ClientError.message(L("无法读取内核 IP 数据包。")))
                return false
            }
            if !packets.isEmpty {
                if packetFlow.writePackets(packets, withProtocols: protocols) {
                    lastSystemWrite = ProcessInfo.processInfo.systemUptime
                } else {
                    // The flow refuses while it is being torn down; stopTunnel follows.
                    dropped("the system refused \(packets.count) packet(s)")
                }
            }
            return true
        }
        if shouldContinue { scheduleDrain(wakeEpoch: wakeEpoch) }
    }

    /// Routes for the tunnel; IPv6 only when `ipv6`. Completes on `queue`.
    private func applySettings(ipv6: Bool, completion: @escaping (Error?) -> Void) {
        // There is no single remote VPN server. Keep the outer endpoint separate
        // from the inner NAT peer so replies to the peer stay in packetFlow.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1280
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "198.18.0.1", subnetMask: "255.255.255.255"), .default()]
        settings.ipv4Settings = ipv4
        if ipv6 {
            let v6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::2"], networkPrefixLengths: [126])
            v6.includedRoutes = [NEIPv6Route(destinationAddress: "fdfe:dcba:9876::1", networkPrefixLength: 128), .default()]
            settings.ipv6Settings = v6
        }
        let dns = NEDNSSettings(servers: ["198.18.0.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        setTunnelNetworkSettings(settings) { error in
            self.queue.async {
                if error == nil { self.routesIPv6 = ipv6 }
                completion(error)
            }
        }
    }

    private static let pathSettleDelay: DispatchTimeInterval = .milliseconds(500)

    /// Tells the core about a settled path only when sockets bound to the old
    /// primary interface may no longer work. NWPathMonitor also emits updates
    /// for secondary interfaces (e.g. background Wi-Fi association while cellular
    /// stays primary), IPv6 temporary address rotation, DNS or cost changes;
    /// reconnecting on those tore down healthy active streams.
    private func pathSettled(_ path: Network.NWPath) {
        guard core != nil, receivedInitialPath else { return }
        watchdog.begin("network change")
        defer { watchdog.end() }
        let snapshot = NetworkSnapshot(path)
        let change = observedNetwork.map { snapshot.changes(from: $0) }
            ?? NetworkSnapshot.Change(reasons: ["initial"], needsReconnect: true)
        guard !change.reasons.isEmpty else {
            ignoredPathUpdates += 1
            return
        }
        networkChangeGeneration &+= 1
        let generation = networkChangeGeneration
        pendingReconnect = pendingReconnect || change.needsReconnect
        observedNetwork = snapshot
        observedPath = path
        let line = "network changed: \(change.reasons.joined(separator: ", ")) "
            + "(reconnect=\(change.needsReconnect), \(ignoredPathUpdates) unchanged updates ignored) \(snapshot)"
        // Nothing gets through while iOS reports the network unusable.
        if snapshot.usable { log.info(line) } else { log.warning(line) }
        ignoredPathUpdates = 0
        if snapshot.usable { endStall() } else { beginStall() }
        let ipv6 = profileIPv6 && path.supportsIPv6
        if let routed = routesIPv6, routed != ipv6 {
            let epoch = self.epoch
            applySettings(ipv6: ipv6) { error in
                guard self.epoch == epoch, self.core != nil else { return }
                if let error {
                    log.error("network settings update failed: \(Diagnostics.describe(error))")
                } else {
                    log.info("IPv6 \(ipv6 ? "now routed through the tunnel" : "left on the device network") after network change")
                }
                if self.networkChangeGeneration == generation {
                    self.reportNetwork(path, snapshot: snapshot, reconnect: false)
                }
            }
        } else {
            reportNetwork(path, snapshot: snapshot, reconnect: false)
        }
    }

    /// Queues the settled path and its reconnect on the core worker. The Wi-Fi
    /// name needs the wifi-info entitlement; iOS gives it to a provider whose
    /// VPN configuration is enabled.
    private func reportNetwork(_ path: Network.NWPath, snapshot: NetworkSnapshot, reconnect: Bool) {
        pendingReconnect = pendingReconnect || reconnect
        let reportID = UUID()
        networkReportID = reportID

        let submit: (String?, Bool) -> Bool = { ssid, shouldReconnect in
            guard let core = self.core else { return false }
            var succeeded = false
            self.watchdog.track("submit network update") {
                do {
                    try core.reportNetwork(snapshot.info(for: path, ssid: ssid), reconnect: shouldReconnect)
                    succeeded = true
                } catch {
                    log.warning("network not reported: \(Diagnostics.describe(error))")
                }
            }
            return succeeded
        }

        guard snapshot.primaryKind == "wifi" else {
            if submit(nil, pendingReconnect) {
                pendingReconnect = false
            }
            return
        }

        var initialSubmitted = false
        queue.asyncAfter(deadline: .now() + .milliseconds(500)) { [weak self] in
            guard let self, self.networkReportID == reportID, !initialSubmitted else { return }
            initialSubmitted = true
            if submit(nil, self.pendingReconnect) {
                self.pendingReconnect = false
            }
        }
        NEHotspotNetwork.fetchCurrent { [weak self] network in
            guard let self else { return }
            let ssid = network?.ssid
            self.queue.async {
                // fetchCurrent can return after a subsequent path has settled.
                guard self.networkReportID == reportID else { return }
                if !initialSubmitted {
                    initialSubmitted = true
                    if submit(ssid, self.pendingReconnect) {
                        self.pendingReconnect = false
                    }
                } else if let ssid {
                    _ = submit(ssid, false)
                }
            }
        }
    }

    /// Calls `ready` with the first device path, then reacts to changes. Only
    /// physical interfaces count: this tunnel and other VPNs are `.other`, and
    /// our own IPv6 route must not look like IPv6 connectivity.
    private func watchNetwork(ready: @escaping (Network.NWPath) -> Void) {
        let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other])
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, self.core != nil else { return }
            guard self.receivedInitialPath else {
                self.receivedInitialPath = true
                let snapshot = NetworkSnapshot(path)
                self.observedNetwork = snapshot
                self.observedPath = path
                self.reportNetwork(path, snapshot: snapshot, reconnect: false)
                ready(path)
                return
            }
            // Whether iOS keeps reporting while the network is unusable, and
            // what: unchanged updates are otherwise only counted.
            if self.stalledSince != nil {
                self.stallUpdates += 1
                if self.stallUpdates <= 30 {
                    log.info("path update \(self.stallUpdates) while unusable: \(NetworkSnapshot(path))")
                }
            }
            // A switch emits several updates within a second: settle first, then
            // compare with what the core last adapted to.
            self.pendingNetwork?.cancel()
            let work = DispatchWorkItem { [weak self] in self?.pathSettled(path) }
            self.pendingNetwork = work
            self.queue.asyncAfter(deadline: .now() + Self.pathSettleDelay, execute: work)
        }
        self.monitor?.cancel()
        monitor.start(queue: queue)
        self.monitor = monitor
    }

    // MARK: Recovery while the device network is unusable

    /// Delays before each probe of a stall, in seconds; the last repeats.
    private static let stallProbeDelays = [10, 20, 30, 60, 60, 60, 60, 60, 60, 60, 300]
    /// Recoveries (re-applied settings, a new path monitor) per stall.
    private static let stallRecoveryLimit = 3
    /// How long iOS may refuse this process's sockets (EPIPE) after the
    /// recoveries before the tunnel stops, as reconnecting by hand did.
    private static let refusedRestartAfter: TimeInterval = 120

    /// iOS reported the device network unusable. It usually comes back in
    /// seconds; once it stayed so for 8 minutes while cellular worked, every
    /// socket of this process failing with EPIPE until a reconnect.
    private func beginStall() {
        guard stalledSince == nil else { return }
        stalledSince = Date()
        stallProbes = 0
        stallRecoveries = 0
        stallUpdates = 0
        scheduleStallCheck()
    }

    private func endStall() {
        guard let since = stalledSince else { return }
        log.info("device network usable again after \(Int(Date().timeIntervalSince(since))) s "
                 + "(\(stallProbes) probe(s), \(stallRecoveries) recovery attempt(s), \(stallUpdates) path update(s))")
        resetStall()
    }

    private func resetStall() {
        stallCheck?.cancel()
        stallCheck = nil
        stalledSince = nil
        stallProbes = 0
        stallRecoveries = 0
        stallUpdates = 0
    }

    private func scheduleStallCheck() {
        stallCheck?.cancel()
        let delays = Self.stallProbeDelays
        let delay = delays[min(stallProbes, delays.count - 1)]
        let epoch = self.epoch
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.epoch == epoch else { return }
            self.checkStall()
        }
        stallCheck = work
        queue.asyncAfter(deadline: .now() + .seconds(delay), execute: work)
    }

    private func probeEgress(_ completion: @escaping (EgressProbe.Result) -> Void) {
        probing = true
        let epoch = self.epoch
        EgressProbe.run(queue: queue) { result in
            guard self.epoch == epoch else { return }
            self.probing = false
            completion(result)
        }
    }

    /// Probes the device network, then: it answers, so only the path report is
    /// wrong and the core reconnects; it does not, so re-apply the settings
    /// and restart the path monitor (a few times); iOS still refuses the
    /// sockets after that, so stop the tunnel. A network that is simply gone
    /// is left to come back.
    private func checkStall() {
        guard let since = stalledSince, core != nil else { return }
        guard !probing else {
            scheduleStallCheck()
            return
        }
        stallProbes += 1
        probeEgress { result in
            guard self.stalledSince == since, let core = self.core else { return }
            let elapsed = Date().timeIntervalSince(since)
            if result.reachable {
                log.warning("egress probe \(self.stallProbes): iOS reports the network unusable for \(Int(elapsed)) s "
                            + "but it answers; reconnecting the core: \(result)")
                do { try core.networkChanged() } catch {
                    log.warning("network change not delivered: \(Diagnostics.describe(error))")
                }
                return
            }
            log.warning("egress probe \(self.stallProbes): no answer after \(Int(elapsed)) s unusable "
                        + "refused=\(result.refused): \(result)")
            if self.stallRecoveries < Self.stallRecoveryLimit {
                self.stallRecoveries += 1
                self.recoverEgress()
            } else if result.refused, elapsed >= Self.refusedRestartAfter {
                log.error("iOS has refused the tunnel's sockets for \(Int(elapsed)) s after "
                          + "\(self.stallRecoveries) recoveries; stopping the tunnel")
                self.fail(ClientError.message(L("切换网络后系统一直拒绝 VPN 访问网络，已断开，请重新连接。")))
                return
            }
            self.scheduleStallCheck()
        }
    }

    /// What reconnecting by hand redoes, short of a new process: the tunnel
    /// settings (iOS re-evaluates this extension's routes and policies), a new
    /// path monitor, and the core's sockets.
    private func recoverEgress() {
        let attempt = stallRecoveries, epoch = self.epoch
        log.warning("recovery \(attempt): re-applying network settings and restarting the path monitor")
        reasserting = true
        applySettings(ipv6: routesIPv6 ?? false) { error in
            self.reasserting = false
            guard self.epoch == epoch, let core = self.core else { return }
            if let error {
                log.error("recovery \(attempt): network settings failed: \(Diagnostics.describe(error))")
            }
            self.watchNetwork { _ in }
            do { try core.networkChanged() } catch {
                log.warning("network change not delivered: \(Diagnostics.describe(error))")
            }
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        queue.async {
            self.sleepStarted = Date()
            log.info("sleep memory=\(memory())")
            completionHandler()
        }
    }

    override func wake() {
        queue.async {
            let since = self.sleepStarted
            self.sleepStarted = nil
            guard let since else {
                log.info("wake memory=\(memory())")
                return
            }
            let elapsed = Date().timeIntervalSince(since)
            guard let core = self.core, elapsed >= Self.wakeIdlePoolThreshold else {
                log.info("wake after \(Int(max(0, elapsed)))s sleep memory=\(memory())")
                return
            }
            self.watchdog.track("wake idle pools") {
                do {
                    try core.wake()
                    log.info("wake: cleared idle pools after \(Int(elapsed))s sleep memory=\(memory())")
                } catch {
                    log.warning("wake: idle pool cleanup failed after \(Int(elapsed))s sleep: \(Diagnostics.describe(error)) memory=\(memory())")
                }
            }
        }
    }

    /// Logs core panics recorded by a previous run (`panic.log`, written by the
    /// core's panic hook even when the process died right after).
    private static func reportCorePanics(in directory: URL) {
        let file = directory.appendingPathComponent("panic.log")
        guard let text = try? String(contentsOf: file, encoding: .utf8), !text.isEmpty else { return }
        log.error("start: the core panicked in an earlier run:\n\(text.suffix(8_000))")
        try? FileManager.default.removeItem(at: file)
    }

    private func fail(_ error: Error) {
        log.error("fail: \(Diagnostics.describe(error)) memory=\(memory())")
        shutdown()
        cancelTunnelWithError(error)
    }

    private func watchCore() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 5, repeating: 5)
        var ticks = 0
        timer.setEventHandler { [weak self] in
            guard let self, let core = self.core else { return }
            self.watchdog.begin("health check")
            defer { self.watchdog.end() }
            do {
                let state = try JSONSerialization.jsonObject(with: core.status()) as? [String: Any]
                if state?["stopped"] as? Bool == true {
                    self.fail(ClientError.message(L("代理内核已停止，请重新连接。")))
                    return
                }
                // Memory against the ~50 MiB extension limit, with the load behind it.
                ticks += 1
                if ticks % 6 == 0 {
                    let connections = (state?["connections"] as? NSNumber)?.intValue ?? 0
                    let routineInfo = ticks % 120 == 0
                    // Counting open descriptors scans up to RLIMIT_NOFILE via fcntl; keep it off the packet queue.
                    self.metricsQueue.async {
                        let files = Diagnostics.openFileDescriptors()
                        let limit = Diagnostics.fileLimit()
                        let memMiB = Diagnostics.footprintMiB()
                        let highMem = memMiB >= 35
                        let nearFdLimit = limit > 0 && files * 10 >= limit * 8
                        guard nearFdLimit || highMem || routineInfo else { return }
                        let line = String(format: "running: memory=%.1f MiB connections=%d files=%d/%d",
                                          memMiB, connections, files, limit)
                        // Near the limit new sockets fail; say so above the routine line.
                        if nearFdLimit || highMem { log.warning(line) } else { log.info(line) }
                    }
                }
            } catch { self.fail(error) }
        }
        healthTimer = timer
        timer.resume()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async {
            guard messageData.count <= 16 * 1024, let core = self.core else {
                completionHandler?(try? JSONSerialization.data(withJSONObject: ["error": L("VPN 未连接。")]))
                return
            }
            self.ipcQueue.async {
                do {
                    let message = try JSONDecoder().decode(TunnelMessage.self, from: messageData)
                    switch message.command {
                    case "snapshot": break
                    case "status":
                        completionHandler?(try core.status())
                        return
                    case "traffic-details":
                        completionHandler?(try core.trafficDetails(host: message.host))
                        return
                    case "mode":
                        guard let mode = message.mode else { throw ClientError.message(L("缺少模式。")) }
                        try core.updateMode(mode)
                    case "select":
                        guard let group = message.group, let node = message.node else { throw ClientError.message(L("缺少节点。")) }
                        try core.select(group: group, node: node)
                    case "adblock-allow":
                        try core.updateAdblockAllow(message.allow ?? [])
                    case "mitm":
                        let settings = (message.mitm ?? MitmSettings()).withAuthority(MitmAuthority.load())
                        try core.updateMitm(settings)
                        log.info("mitm: enable=\(settings.enable) hosts=\(settings.hostnames.count)")
                    case "mitm-bypass-clear":
                        try core.clearMitmBypass()
                    case "clear-requests":
                        try core.clearRequests()
                    case "requests":
                        completionHandler?(try core.requests(after: message.after ?? 0))
                        return
                    case "export-requests":
                        completionHandler?(try core.exportRequests(csv: message.format == "csv"))
                        return
                    case "request-detail":
                        guard let id = message.request else { throw ClientError.message(L("缺少请求编号。")) }
                        completionHandler?(try core.requestDetail(id))
                        return
                    case "close":
                        try core.closeConnection(message.id)
                    case "probe":
                        guard let node = message.node else { throw ClientError.message(L("缺少节点。")) }
                        // Seconds of network I/O: off both the packet queue and the IPC queue.
                        // A failed probe is a result too; the snapshot carries it in the node's status.
                        DispatchQueue.global(qos: .utility).async {
                            _ = try? core.probe(node)
                            self.ipcQueue.async {
                                do {
                                    completionHandler?(try core.snapshot())
                                } catch {
                                    completionHandler?(try? JSONSerialization.data(withJSONObject: ["error": error.localizedDescription]))
                                }
                            }
                        }
                        return
                    case "test-route":
                        guard let target = message.target else { throw ClientError.message(L("缺少测试目标。")) }
                        // A rule may resolve the name: off the packet queue.
                        DispatchQueue.global(qos: .userInitiated).async {
                            do {
                                completionHandler?(try core.testRoute(target, network: message.network ?? "tcp"))
                            } catch {
                                completionHandler?(try? JSONSerialization.data(withJSONObject: ["error": error.localizedDescription]))
                            }
                        }
                        return
                    case "dns-leak":
                        let online = message.online ?? false
                        // The online test takes seconds of network I/O: off the packet queue.
                        DispatchQueue.global(qos: .userInitiated).async {
                            do {
                                completionHandler?(try core.dnsLeak(online: online))
                            } catch {
                                completionHandler?(try? JSONSerialization.data(withJSONObject: ["error": error.localizedDescription]))
                            }
                        }
                        return
                    default: throw ClientError.message(L("不支持的内核命令。"))
                    }
                    completionHandler?(try core.snapshot())
                } catch {
                    completionHandler?(try? JSONSerialization.data(withJSONObject: ["error": error.localizedDescription]))
                }
            }
        }
    }
}

/// What a network change must alter before sockets need rebinding: status,
/// the primary physical interface, its IPv4 gateways, IPv4 reachability, and
/// the primary interface's IPv4 addresses. Secondary interfaces and temporary
/// IPv6 address rotations are left out so background interface bring-up does
/// not tear down active streams on the primary interface.
private struct NetworkSnapshot: Equatable, CustomStringConvertible {
    struct Change {
        let reasons: [String]
        let needsReconnect: Bool
    }

    let status: String
    let primaryInterface: String?
    let primaryKind: String?
    let interfaces: [String]
    let gateways: [String]
    let ipv4Gateways: [String]
    let ipv4: Bool
    let ipv6: Bool
    let addresses: [String]
    let ipv6Addresses: [String]

    init(_ path: Network.NWPath) {
        // iOS says why a path is unusable: cellular data turned off for the
        // app, no network at all, ...; part of the status so a new reason is
        // logged as a change.
        status = path.status == .satisfied ? "satisfied" : "\(path.status)(\(Self.reason(path.unsatisfiedReason)))"
        // availableInterfaces still lists this tunnel (utun, `.other`) and may
        // repeat an interface; only distinct physical ones matter.
        var seen = Set<String>()
        let physical = path.availableInterfaces.filter { $0.type != .other && seen.insert($0.name).inserted }
        let primary = physical.first
        primaryInterface = primary.map { "\($0.name)(\(Self.kind($0.type)))" }
        primaryKind = primary.flatMap { interface -> String? in
            switch interface.type {
            case .wifi: "wifi"
            case .cellular: "cellular"
            case .wiredEthernet: "wired"
            default: nil
            }
        }
        interfaces = physical.map { "\($0.name)(\(Self.kind($0.type)))" }
        gateways = path.gateways.map { "\($0)" }.sorted()
        ipv4Gateways = path.gateways.compactMap { endpoint -> String? in
            guard case let .hostPort(host, _) = endpoint, case let .ipv4(address) = host else { return nil }
            return "\(address)"
        }.sorted()
        ipv4 = path.supportsIPv4
        ipv6 = path.supportsIPv6
        addresses = primary.map { Self.ipv4Addresses(on: [$0.name]) } ?? []
        ipv6Addresses = primary.map { Self.globalIPv6Addresses(on: $0.name) } ?? []
    }

    static func == (lhs: NetworkSnapshot, rhs: NetworkSnapshot) -> Bool {
        lhs.status == rhs.status
            && lhs.primaryInterface == rhs.primaryInterface
            && lhs.ipv4Gateways == rhs.ipv4Gateways
            && lhs.ipv4 == rhs.ipv4
            && lhs.ipv6 == rhs.ipv6
            && lhs.addresses == rhs.addresses
    }

    /// Names of the primary-path fields that differ from `old`, and whether
    /// existing connections bound to the old path should be reconnected.
    func changes(from old: NetworkSnapshot) -> Change {
        var reasons: [String] = []
        var needsReconnect = false
        if status != old.status {
            reasons.append("status")
            needsReconnect = true
        }
        if primaryInterface != old.primaryInterface {
            reasons.append("interface")
            needsReconnect = true
        }
        if ipv4Gateways != old.ipv4Gateways {
            reasons.append("gateways")
            needsReconnect = true
        }
        if ipv4 != old.ipv4 {
            reasons.append("ipv4")
            needsReconnect = true
        }
        if addresses != old.addresses {
            reasons.append("addresses")
            needsReconnect = true
        }
        if ipv6 != old.ipv6 {
            reasons.append("ipv6")
        }
        return Change(reasons: reasons, needsReconnect: needsReconnect)
    }

    var description: String {
        "status=\(status) primary=\(primaryInterface ?? "none") interfaces=\(interfaces) "
            + "gateways=\(gateways) ipv4=\(ipv4) ipv6=\(ipv6) addresses=\(addresses)"
    }

    var usable: Bool { status == "satisfied" }

    /// The network as `meta_report_network_v1` takes it: the preferred physical
    /// interface's type, its IPv4/non-link-local-IPv6 addresses, and gateways.
    func info(for path: Network.NWPath, ssid: String?) throws -> Data {
        let gateways: [String] = path.gateways.compactMap { endpoint in
            guard case let .hostPort(host, _) = endpoint else { return nil }
            switch host {
            // Scoped IPv6 (fe80::1%en0) is not an address the core parses.
            case let .ipv4(address): return "\(address)"
            case let .ipv6(address): return "\(address)".split(separator: "%").first.map(String.init)
            default: return nil
            }
        }
        let reportedAddresses = addresses.compactMap { $0.split(separator: "=").last.map(String.init) } + ipv6Addresses
        var info: [String: Any] = [
            "addresses": reportedAddresses,
            "gateways": gateways,
        ]
        info["type"] = primaryKind
        info["ssid"] = ssid
        return try JSONSerialization.data(withJSONObject: info)
    }

    private static func reason(_ reason: Network.NWPath.UnsatisfiedReason) -> String {
        switch reason {
        case .notAvailable: "no-network"
        case .cellularDenied: "cellular-denied"
        case .wifiDenied: "wifi-denied"
        case .localNetworkDenied: "local-network-denied"
        case .vpnInactive: "vpn-inactive"
        @unknown default: "unknown"
        }
    }

    private static func kind(_ type: NWInterface.InterfaceType) -> String {
        switch type {
        case .wifi: "wifi"
        case .cellular: "cellular"
        case .wiredEthernet: "wired"
        case .loopback: "loopback"
        default: "other"
        }
    }

    private static func ipv4Addresses(on names: Set<String>) -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var result: [String] = []
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let name = String(cString: entry.pointee.ifa_name)
            guard names.contains(name), let address = entry.pointee.ifa_addr,
                  address.pointee.sa_family == UInt8(AF_INET) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count),
                           nil, 0, NI_NUMERICHOST) == 0 {
                result.append("\(name)=\(String(cString: host))")
            }
        }
        return result.sorted()
    }

    private static func globalIPv6Addresses(on targetName: String) -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var result: [String] = []
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let name = String(cString: entry.pointee.ifa_name)
            guard name == targetName, let address = entry.pointee.ifa_addr,
                  address.pointee.sa_family == UInt8(AF_INET6),
                  Int(address.pointee.sa_len) >= MemoryLayout<sockaddr_in6>.size else { continue }
            let sin6 = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            let bytes = withUnsafeBytes(of: sin6.sin6_addr) { Array($0) }
            let isAllZeroPrefix = bytes.dropLast().allSatisfy { $0 == 0 }
            if isAllZeroPrefix && (bytes[15] == 0 || bytes[15] == 1) { continue }
            if bytes[0] == 0xff { continue }
            if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count),
                           nil, 0, NI_NUMERICHOST) == 0 {
                if let bare = String(cString: host).split(separator: "%").first.map(String.init),
                   !result.contains(bare) {
                    result.append(bare)
                }
            }
        }
        return result.sorted()
    }
}

/// Watches the tunnel queue from its own queue. Everything on the tunnel
/// queue (packets, timers, log collection) stops together when it blocks, so
/// the watchdog reports what it is stuck in, and keeps a heartbeat file so the
/// next start can tell an exit without `stopTunnel` (a crash or a kill by the
/// system) and when it happened.
private final class TunnelWatchdog {
    private static let isoFormatter = ISO8601DateFormatter()
    private let queue = DispatchQueue(label: "org.clyntis.ios.tunnel-watchdog", autoreleaseFrequency: .workItem)
    private let lock = NSLock()
    private var operation = "starting"
    private var operationSince = TunnelWatchdog.uptime()
    private var pingSentAt: TimeInterval?
    private var reported: TimeInterval?
    private var timer: DispatchSourceTimer?
    private var coreHandle: UInt64?
    private var lastHeartbeatWrite: TimeInterval = 0
    private var lastHeartbeatOperation = ""
    private var lastHeartbeatBlocked = -1
    private let heartbeat = ProfileStore.sharedContainer()?.appendingPathComponent("tunnel-heartbeat.json")

    /// Seconds of uptime, which stands still while the device sleeps. With
    /// wall-clock time a sleep of the extension (iOS suspends it) read as the
    /// queue being blocked for that long when it woke.
    private static func uptime() -> TimeInterval { ProcessInfo.processInfo.systemUptime }

    /// Called on the tunnel queue around work that could block it.
    func begin(_ name: String) {
        lock.lock()
        operation = name
        operationSince = Self.uptime()
        lock.unlock()
    }

    func end() { begin("idle") }

    func track(_ name: String, _ body: () -> Void) {
        begin(name)
        defer { end() }
        body()
    }

    /// Logs how the previous session ended when it never stopped cleanly.
    func reportPreviousSession() {
        guard let heartbeat, let data = try? Data(contentsOf: heartbeat),
              let beat = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        log.warning("start: the previous session ended without stopping (crash or killed by iOS); "
                    + "last heartbeat \(beat["time"] ?? "?") operation=\(beat["operation"] ?? "?") "
                    + "memory=\(beat["memory"] ?? "?") queue_blocked_s=\(beat["blocked"] ?? "?")")
        try? FileManager.default.removeItem(at: heartbeat)
    }

    func start(watching tunnelQueue: DispatchQueue) {
        queue.sync {
            timer?.cancel()
            coreHandle = nil
            lastHeartbeatWrite = 0
            lastHeartbeatOperation = ""
            lastHeartbeatBlocked = -1
            lock.lock()
            pingSentAt = nil
            reported = nil
            lock.unlock()
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + 5, repeating: 5)
            timer.setEventHandler { [weak self] in self?.tick(tunnelQueue) }
            self.timer = timer
            timer.resume()
        }
    }

    func observeCore(_ handle: UInt64?) {
        if handle == nil {
            queue.sync { self.coreHandle = nil }
        } else {
            queue.async { self.coreHandle = handle }
        }
    }

    /// A clean stop: no heartbeat is left for the next start to report.
    func stop() {
        queue.sync {
            timer?.cancel()
            timer = nil
            coreHandle = nil
            if let heartbeat { try? FileManager.default.removeItem(at: heartbeat) }
        }
    }

    private func tick(_ tunnelQueue: DispatchQueue) {
        let now = Self.uptime()
        lock.lock()
        let blocked = pingSentAt.map { now - $0 } ?? 0
        let shouldPing = pingSentAt == nil
        if shouldPing {
            pingSentAt = now
        }
        let operation = self.operation
        let busy = now - operationSince
        let report = blocked > 10 && reported.map { now - $0 >= 30 } ?? true
        if report { reported = now }
        if blocked <= 10 { reported = nil }
        lock.unlock()
        if shouldPing {
            tunnelQueue.async { [weak self] in
                guard let self else { return }
                self.lock.lock()
                self.pingSentAt = nil
                self.lock.unlock()
            }
        }
        let footprint = String(format: "%.1f", Diagnostics.footprintMiB())
        if report {
            let progress = coreHandle.map { " " + coreProgress($0) } ?? ""
            log.warning("tunnel queue blocked for \(Int(blocked)) s in \(operation) (\(Int(busy)) s)"
                        + "\(progress) memory=\(footprint) MiB")
        }
        guard let heartbeat else { return }
        let blockedSeconds = Int(blocked)
        // Only write the heartbeat on initial start or when a real block (> 10 s)
        // is observed (throttled to once every 60 s), and overwrite in place
        // instead of `.atomic` temp-file+rename to stay well below iOS's daily
        // disk-write budget.
        let isInitial = lastHeartbeatWrite == 0
        let shouldWrite = isInitial || (blockedSeconds > 10 && now - lastHeartbeatWrite >= 60)
        guard shouldWrite else { return }
        lastHeartbeatWrite = now
        lastHeartbeatOperation = operation
        lastHeartbeatBlocked = blockedSeconds
        let beat: [String: Any] = [
            "time": Self.isoFormatter.string(from: Date()),
            "operation": operation,
            "memory": footprint,
            "blocked": blockedSeconds,
        ]
        if let data = try? JSONSerialization.data(withJSONObject: beat) {
            try? data.write(to: heartbeat)
        }
    }
}
