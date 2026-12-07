import SwiftUI
import UniformTypeIdentifiers

/// One entry of the core's request log (`meta_requests_v1`).
struct RequestEntry: Decodable, Equatable {
    struct Http: Decodable, Equatable {
        let method: String
        let url: String
        let decrypted: Bool
        let status: Int?
        let contentType: String?
        let requestSize: Int64
        let responseSize: Int64
        let error: String?
        /// Rewrite rules that acted: `action (module)`, comma-separated.
        let rewrite: String?
        /// Structured action kinds of the rewrite rules that acted.
        let rewriteActions: [String]?
        /// Answered locally by a rewrite rule without reaching the server.
        let answered: Bool?
    }
    let id: UInt64
    /// Unix milliseconds.
    let time: Double
    let network: String
    let source: String
    let host: String
    let port: Int
    let rule: String
    let chain: String
    /// rejected, closed or http.
    let status: String
    /// Milliseconds.
    let duration: Double
    let upload: Int64
    let download: Int64
    let connection: String
    let reason: String?
    let requests: Int
    let http: Http?

    var date: Date { Date(timeIntervalSince1970: time / 1000) }
    var target: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
}

struct RequestPage: Decodable {
    let requests: [RequestEntry]
    let next: UInt64
}

struct RequestDetail: Decodable {
    struct Body: Decodable, Equatable {
        let size: Int64
        let truncated: Bool
        let decoded: Bool
        let text: String?
        let base64: String?
    }
    let requestHeaders: [[String]]?
    let responseHeaders: [[String]]?
    let requestBody: Body?
    let responseBody: Body?
}

/// The running core's decryption status (the snapshot's `mitm`).
struct MitmStatus: Decodable, Equatable {
    let enable: Bool
    let active: Bool
    let error: String?
    let bypassed: [String]

    static func decode(_ object: Any?) -> MitmStatus? {
        guard let object, let data = try? JSONSerialization.data(withJSONObject: object) else { return nil }
        return try? JSONDecoder().decode(MitmStatus.self, from: data)
    }
}

private struct Row: Identifiable, Equatable {
    /// The core generation and the entry id: ids start over with a new core.
    let id: String
    let entry: RequestEntry
    let generation: Int
    let searchText: String

    init(id: String, entry: RequestEntry, generation: Int) {
        self.id = id
        self.entry = entry
        self.generation = generation
        self.searchText = "\(entry.host) \(entry.http?.url ?? "") \(entry.rule) \(entry.chain) \(entry.http?.contentType ?? "") \(entry.http?.rewrite ?? "")".lowercased()
    }
}

private enum BlockedSource: String, CaseIterable {
    case all, adblock, rewrite, rule
    var title: String {
        switch self {
        case .all: L("全部")
        case .adblock: L("去广告")
        case .rewrite: L("重写拦截")
        case .rule: L("规则拦截")
        }
    }
}

private struct UnifiedBlockedItem: Identifiable {
    let id: String
    let source: BlockedSource
    /// Unix seconds.
    let time: Double
    let target: String
    let badge: String
    let detail: String
    let count: Int
    let domain: String?
    let row: Row?
}

private func rewriteModuleName(_ name: String) -> String {
    name == "custom" ? L("自定义规则") : name
}

private func duration(_ ms: Double) -> String {
    ms < 1000 ? "\(Int(ms)) ms" : String(format: ms < 10_000 ? "%.1f s" : "%.0f s", ms / 1000)
}

private func bytes(_ value: Int64) -> String {
    value.formatted(.byteCount(style: .binary, spellsOutZero: false))
}

/// Recent requests through the tunnel: connections, refused ones and, for
/// decrypted or plain HTTP hosts, each HTTP request.
struct RequestsView: View {
    enum Filter: String, CaseIterable {
        case all, http, rewritten, rejected, connections
        var title: String {
            switch self {
            case .all: L("全部")
            case .http: "HTTP"
            case .rewritten: L("已重写")
            case .rejected: L("已拦截")
            case .connections: L("连接")
            }
        }
        func matches(_ entry: RequestEntry) -> Bool {
            switch self {
            case .all: true
            case .http: entry.status == "http"
            case .rewritten: entry.http?.rewrite != nil || entry.rule == "Module(REJECT)"
            case .rejected: entry.status == "rejected"
            case .connections: entry.status == "closed"
            }
        }
    }

    @Bindable var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var rows: [Row] = []
    @State private var cursor: UInt64 = 0
    @State private var generation = 0
    @State private var paused = false
    @State private var filter: Filter
    @State private var blockedSource = BlockedSource.all
    @State private var query = ""
    @State private var failure: String?
    @State private var allowFailure: String?

    init(model: AppModel, initialFilter: Filter = .all) {
        self.model = model
        _filter = State(initialValue: initialFilter)
    }

    /// Rows kept in the app; the tunnel keeps 500 itself.
    private static let limit = 2000

    private var visible: [Row] {
        let words = query.lowercased().split(separator: " ").map(String.init)
        return rows.reversed().filter { row in
            guard filter.matches(row.entry) else { return false }
            guard !words.isEmpty else { return true }
            return words.allSatisfy(row.searchText.contains)
        }
    }

    private var blockedItems: [UnifiedBlockedItem] {
        var items: [UnifiedBlockedItem] = []
        let adblockOn = model.adblock?.enabled == true
        let rewriteOn = model.rewrite?.enabled == true
        if adblockOn, let adblock = model.adblock {
            for item in adblock.recent {
                items.append(UnifiedBlockedItem(
                    id: "adblock:\(item.domain):\(item.via)",
                    source: .adblock,
                    time: item.time,
                    target: item.domain,
                    badge: L("去广告"),
                    detail: item.via == "dns" ? "DNS" : L("连接"),
                    count: item.count ?? 1,
                    domain: item.domain,
                    row: nil
                ))
            }
        }
        if rewriteOn, let rewrite = model.rewrite {
            for hit in rewrite.recent ?? [] where isRejectRewriteAction(hit.action) {
                items.append(UnifiedBlockedItem(
                    id: "rewrite:\(hit.module):\(hit.action):\(hit.url)",
                    source: .rewrite,
                    time: hit.time,
                    target: hit.url,
                    badge: rewriteActionLabel(hit.action).title,
                    detail: "\(rewriteModuleName(hit.module)) · \(hit.action)",
                    count: hit.count ?? 1,
                    domain: nil,
                    row: nil
                ))
            }
        }
        var ruleOrder: [String] = []
        var grouped: [String: UnifiedBlockedItem] = [:]
        for row in rows where row.entry.status == "rejected" {
            if adblockOn && row.entry.rule.hasPrefix("Adblock") { continue }
            if rewriteOn && row.entry.rule == "Module(REJECT)" { continue }
            let key = "\(row.entry.host)|\(row.entry.rule)"
            let timeSec = row.entry.time / 1000
            if var existing = grouped[key] {
                let nextTime = max(existing.time, timeSec)
                let nextRow = timeSec >= existing.time ? row : existing.row
                existing = UnifiedBlockedItem(
                    id: existing.id,
                    source: .rule,
                    time: nextTime,
                    target: existing.target,
                    badge: existing.badge,
                    detail: existing.detail,
                    count: existing.count + 1,
                    domain: nil,
                    row: nextRow
                )
                grouped[key] = existing
            } else {
                ruleOrder.append(key)
                grouped[key] = UnifiedBlockedItem(
                    id: "rule:\(key)",
                    source: .rule,
                    time: timeSec,
                    target: row.entry.host,
                    badge: L("规则拦截"),
                    detail: "\(row.entry.rule) · \(row.entry.network.uppercased())",
                    count: 1,
                    domain: nil,
                    row: row
                )
            }
        }
        for key in ruleOrder {
            if let item = grouped[key] { items.append(item) }
        }
        return items.sorted { $0.time > $1.time }
    }

    private var visibleBlocked: [UnifiedBlockedItem] {
        let words = query.lowercased().split(separator: " ").map(String.init)
        return blockedItems.filter { item in
            if blockedSource != .all && item.source != blockedSource { return false }
            guard !words.isEmpty else { return true }
            let text = "\(item.target) \(item.badge) \(item.detail)".lowercased()
            return words.allSatisfy(text.contains)
        }
    }

    var body: some View {
        let visible = self.visible
        let blocked = filter == .rejected ? self.visibleBlocked : []
        List {
            Section {
                NavigationLink { MitmView(model: model) } label: {
                    LabeledContent {
                        Text(mitmSummary)
                    } label: {
                        Label(L("HTTPS 解密"), systemImage: "lock.open")
                    }
                }
            }
            Section {
                Picker(L("筛选"), selection: $filter) {
                    ForEach(Filter.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
                if filter == .rejected {
                    Picker(L("拦截来源"), selection: $blockedSource) {
                        ForEach(BlockedSource.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                }
            }
            if let failure {
                Text(failure).font(.footnote).foregroundStyle(.red)
            }
            if filter == .rejected {
                if !model.connected && blockedItems.isEmpty {
                    ContentUnavailableView(L("未连接"), systemImage: "waveform.badge.magnifyingglass",
                                           description: Text(L("连接后记录经过代理的请求。")))
                } else if blocked.isEmpty {
                    ContentUnavailableView(blockedItems.isEmpty ? L("暂无拦截记录") : L("无匹配结果"),
                                           systemImage: "nosign")
                } else {
                    Section {
                        ForEach(blocked.prefix(500)) { item in
                            blockedRow(item)
                        }
                    } footer: {
                        if blocked.count > 500 {
                            Text(L("显示最近 500 条，共 {count} 条", ["count": blocked.count]))
                        }
                    }
                }
            } else {
                if !model.connected && rows.isEmpty {
                    ContentUnavailableView(L("未连接"), systemImage: "waveform.badge.magnifyingglass",
                                           description: Text(L("连接后记录经过代理的请求。")))
                } else if visible.isEmpty {
                    ContentUnavailableView(rows.isEmpty ? L("暂无请求") : L("无匹配结果"),
                                           systemImage: "waveform.badge.magnifyingglass")
                }
                Section {
                    ForEach(visible.prefix(500)) { row in
                        NavigationLink {
                            RequestDetailView(model: model, entry: row.entry, current: row.generation == generation)
                        } label: {
                            RequestRow(entry: row.entry)
                        }
                    }
                } footer: {
                    if visible.count > 500 {
                        Text(L("显示最近 500 条，共 {count} 条", ["count": visible.count]))
                    }
                }
            }
        }
        .searchable(text: $query, prompt: L("搜索域名、URL 或规则"))
        .navigationTitle(L("抓包"))
        .navigationBarTitleDisplayMode(.inline)
        .alert(L("无法放行"), isPresented: Binding(get: { allowFailure != nil }, set: { if !$0 { allowFailure = nil } })) {
            Button(L("好"), role: .cancel) {}
        } message: { Text(allowFailure ?? "") }
        .toolbar {
            Button(paused ? L("继续") : L("暂停"), systemImage: paused ? "play.fill" : "pause.fill") {
                paused.toggle()
            }
            if model.connected {
                Menu(L("导出"), systemImage: "square.and.arrow.up") {
                    ShareLink(item: RequestExport(csv: false, model: model),
                              preview: SharePreview(L("HAR（HTTP 请求和内容）"))) {
                        Label(L("HAR（HTTP 请求和内容）"), systemImage: "doc.text")
                    }
                    ShareLink(item: RequestExport(csv: true, model: model),
                              preview: SharePreview(L("CSV（全部记录）"))) {
                        Label(L("CSV（全部记录）"), systemImage: "tablecells")
                    }
                }
            }
            Button(L("清空"), systemImage: "trash") {
                Task {
                    if model.connected { try? await model.clearRequests() }
                    rows = []
                }
            }
            .disabled(rows.isEmpty)
        }
        .task(id: model.connected && !paused && scenePhase == .active) {
            guard model.connected, !paused, scenePhase == .active else { return }
            while !Task.isCancelled {
                await poll()
                if filter == .rejected {
                    await model.refreshSnapshot()
                }
                try? await Task.sleep(for: .seconds(1.5))
            }
        }
    }

    @ViewBuilder private func blockedRow(_ item: UnifiedBlockedItem) -> some View {
        let content = HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(item.badge)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.red)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Color.red.opacity(0.12), in: .capsule)
                    Text(item.detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                    if item.count > 1 {
                        Text("×\(item.count)")
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    Text(Date(timeIntervalSince1970: item.time), format: .dateTime.hour().minute().second())
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                Text(item.target)
                    .font(.caption.monospaced())
                    .lineLimit(2)
                    .truncationMode(.middle)
            }
            if item.source == .adblock, let domain = item.domain {
                if model.overrides.adblock?.allow.contains(domain) == true {
                    Text(L("已放行")).font(.caption).foregroundStyle(.green)
                } else {
                    Button(L("放行")) { allow(domain) }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .tint(.green)
                }
            }
        }
        if let row = item.row {
            NavigationLink {
                RequestDetailView(model: model, entry: row.entry, current: row.generation == generation)
            } label: {
                content
            }
        } else if item.source == .adblock, let domain = item.domain {
            content.swipeActions {
                Button(L("放行")) { allow(domain) }.tint(.green)
            }
        } else {
            content
        }
    }

    private func allow(_ domain: String) {
        Task {
            do { try await model.allowAdblock(domain) } catch { allowFailure = error.localizedDescription }
        }
    }

    private var mitmSummary: String {
        guard model.overrides.mitm?.enable == true else { return L("未开启") }
        if let error = model.mitm?.error { return error }
        return model.mitm?.active == true ? L("已开启") : L("重新连接后生效")
    }

    private func poll() async {
        do {
            // A full log arrives in pages.
            for _ in 0..<4 {
                let page = try await model.fetchRequests(after: cursor)
                if page.next < cursor {
                    // A new core: its ids start over. Keep what is shown.
                    generation += 1
                    cursor = 0
                    continue
                }
                cursor = page.next
                if !page.requests.isEmpty {
                    rows += page.requests.map { Row(id: "\(generation):\($0.id)", entry: $0, generation: generation) }
                    if rows.count > Self.limit { rows.removeFirst(rows.count - Self.limit) }
                }
                if page.requests.count < 300 { break }
            }
            failure = nil
        } catch {
            if model.connected { failure = error.localizedDescription }
        }
    }
}

/// The tunnel's request log as a file to share: fetched when the user picks
/// where it goes. HAR opens in Charles, Proxyman and browser tools; CSV in
/// spreadsheets.
private struct RequestExport: Transferable {
    let csv: Bool
    let model: AppModel

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .data) { item in
            let data = try await item.model.exportRequests(csv: item.csv)
            let stamp = Date().formatted(.iso8601.year().month().day().time(includingFractionalSeconds: false)
                .dateSeparator(.omitted).timeSeparator(.omitted).dateTimeSeparator(.standard))
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("clyntis-requests-\(stamp).\(item.csv ? "csv" : "har")")
            try data.write(to: url, options: .atomic)
            return SentTransferredFile(url)
        }
    }
}

private struct RequestRow: View {
    let entry: RequestEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let http = entry.http, let url = URL(string: http.url) {
                Text(url.host() ?? entry.host).font(.subheadline.weight(.medium)).lineLimit(1)
                Text(url.path() + (url.query().map { "?" + $0 } ?? ""))
                    .font(.caption.monospaced()).foregroundStyle(.secondary)
                    .lineLimit(2).truncationMode(.middle)
            } else {
                Text(entry.target).font(.subheadline.monospaced()).lineLimit(1).truncationMode(.middle)
                    .foregroundStyle(entry.status == "rejected" ? .red : .primary)
            }
            HStack(spacing: 6) {
                Text(tag)
                    .font(.caption2.weight(.semibold)).foregroundStyle(.tint)
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(.tint.opacity(0.12), in: .capsule)
                let rewriteInfo = describeRewriteSummary(entry.http?.rewriteActions, rewrite: entry.http?.rewrite)
                Text(state).foregroundStyle(stateColor)
                if entry.http?.answered == true {
                    Text(rewriteInfo?.isReject == true ? L("本地拦截") : L("本地响应"))
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.orange)
                        .padding(.horizontal, 5).padding(.vertical, 1)
                        .background(.orange.opacity(0.14), in: .capsule)
                }
                if let info = rewriteInfo {
                    Text(info.label.isEmpty ? L("已重写") : L("已重写 · {action}", ["action": info.label]))
                        .foregroundStyle(info.isReject ? Color.red : Color.accentColor)
                } else if entry.rule == "Module(REJECT)" {
                    Text(L("模块域名拦截")).foregroundStyle(.red)
                }
                Text("\(entry.rule) → \(entry.chain)").lineLimit(1)
                Spacer()
                Text(entry.date, format: .dateTime.hour().minute().second()).monospacedDigit()
            }
            .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var tag: String {
        guard let http = entry.http else { return entry.network.uppercased() }
        return http.decrypted ? "\(http.method) 🔓" : http.method
    }
    private var state: String {
        if let http = entry.http {
            if let status = http.status { return "\(status) · \(bytes(http.responseSize))" }
            return http.error == nil ? "—" : L("失败")
        }
        if entry.status == "rejected" { return L("已拦截") }
        if entry.requests > 0 { return L("{count} 个请求", ["count": entry.requests]) }
        return bytes(entry.download + entry.upload)
    }
    private var stateColor: Color {
        if entry.status == "rejected" || entry.http?.error != nil || (entry.http?.status ?? 0) >= 400 { return .red }
        return .secondary
    }
}

/// One request: what it asked for, how it was routed, and for HTTP its
/// headers and bodies.
struct RequestDetailView: View {
    @Bindable var model: AppModel
    let entry: RequestEntry
    /// Whether the entry is from the running core (else details are gone).
    let current: Bool
    @State private var detail: RequestDetail?
    @State private var failure: String?
    @State private var confirmBlock = false
    @State private var blocked: String?

    var body: some View {
        List {
            Section {
                if let http = entry.http {
                    Text(http.url).font(.footnote.monospaced()).textSelection(.enabled)
                }
                LabeledContent(L("时间"), value: entry.date.formatted(date: .abbreviated, time: .standard))
                LabeledContent(L("规则"), value: "\(entry.rule) → \(entry.chain)")
                if !entry.source.isEmpty { LabeledContent(L("来源"), value: entry.source) }
                if let status = entry.http?.status {
                    let rewriteInfo = describeRewriteSummary(entry.http?.rewriteActions, rewrite: entry.http?.rewrite)
                    let answeredLabel = rewriteInfo?.isReject == true ? L("本地拦截") : L("本地响应")
                    LabeledContent(L("状态码"), value: entry.http?.answered == true ? "\(status) · \(answeredLabel)" : "\(status)")
                }
                if let type = entry.http?.contentType { LabeledContent(L("内容类型"), value: type) }
                if let rewrite = entry.http?.rewrite { LabeledContent(L("重写"), value: rewrite) }
                if let reason = entry.http?.error ?? entry.reason {
                    LabeledContent(L("结束原因"), value: reason)
                }
                if entry.status != "rejected" { LabeledContent(L("耗时"), value: duration(entry.duration)) }
            }
            Section {
                if let http = entry.http {
                    Button(L("复制 URL"), systemImage: "doc.on.doc") { UIPasteboard.general.string = http.url }
                }
                if entry.chain != "REJECT" {
                    Button(L("屏蔽此域名"), systemImage: "nosign", role: .destructive) { confirmBlock = true }
                }
            } footer: {
                if let blocked { Text(blocked) }
            }
            if entry.http != nil {
                if let failure {
                    Text(failure).font(.footnote).foregroundStyle(.secondary)
                } else if !current {
                    Text(L("内核已重启或记录已被清理，详情不可用。")).font(.footnote).foregroundStyle(.secondary)
                } else if let detail {
                    HeadersSection(title: L("请求头"), headers: detail.requestHeaders)
                    BodySection(title: L("请求内容"), content: detail.requestBody)
                    HeadersSection(title: L("响应头"), headers: detail.responseHeaders)
                    BodySection(title: L("响应内容"), content: detail.responseBody)
                } else {
                    ProgressView()
                }
            }
        }
        .navigationTitle(entry.http.map { "\($0.method) \(entry.host)" } ?? entry.host)
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(L("屏蔽此域名"), isPresented: $confirmBlock, titleVisibility: .visible) {
            Button("DOMAIN,\(entry.host)", role: .destructive) { block(subdomains: false) }
            Button("DOMAIN-SUFFIX,\(entry.host)", role: .destructive) { block(subdomains: true) }
        } message: {
            Text(L("添加为自定义 REJECT 规则，重新连接后生效。"))
        }
        .task {
            guard entry.http != nil, current, model.connected else { return }
            do { detail = try await model.requestDetail(entry.id) }
            catch { failure = error.localizedDescription }
        }
    }

    private func block(subdomains: Bool) {
        do {
            try model.blockDomain(entry.host, subdomains: subdomains)
            blocked = L("已添加规则，重新连接后生效。")
        } catch {
            blocked = error.localizedDescription
        }
    }
}

private struct HeadersSection: View {
    let title: String
    let headers: [[String]]?
    var body: some View {
        Section(title) {
            if let headers, !headers.isEmpty {
                ForEach(Array(headers.enumerated()), id: \.offset) { _, pair in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(pair.first ?? "").font(.caption).foregroundStyle(.secondary)
                        Text(pair.count > 1 ? pair[1] : "").font(.footnote.monospaced()).textSelection(.enabled)
                    }
                }
            } else {
                Text(L("无")).foregroundStyle(.secondary)
            }
        }
    }
}

private struct BodySection: View {
    nonisolated private static let prettyPrintLimit = 256 * 1024
    nonisolated private static let displayCharLimit = 100_000

    let title: String
    let content: RequestDetail.Body?
    @State private var pretty = true
    @State private var prettyText: String?

    private var canPrettyPrint: Bool {
        guard let text = content?.text else { return false }
        return text.utf8.count <= Self.prettyPrintLimit
    }

    private var shown: String {
        guard let body = content else { return "" }
        if let text = body.text {
            if pretty, let prettyText { return prettyText }
            return String(text.prefix(Self.displayCharLimit))
        }
        return L("二进制内容（base64）") + "\n" + String((body.base64 ?? "").prefix(20_000))
    }

    var body: some View {
        Section {
            if let body = content, body.size > 0 {
                Text(shown).font(.caption.monospaced()).textSelection(.enabled)
            } else {
                Text(L("无内容")).foregroundStyle(.secondary)
            }
        } header: {
            HStack {
                Text(title)
                Spacer()
                if canPrettyPrint {
                    Button(pretty ? L("原文") : L("格式化")) { pretty.toggle() }.font(.caption).textCase(nil)
                }
            }
        } footer: {
            if let body = content, body.size > 0 {
                Text([bytes(body.size), body.decoded ? L("已解压") : nil, body.truncated ? L("只保留了开头部分") : nil]
                    .compactMap { $0 }.joined(separator: " · "))
            }
        }
        .task(id: content) {
            prettyText = nil
            guard let text = content?.text, text.utf8.count <= Self.prettyPrintLimit else { return }
            let formatted = await Task.detached(priority: .userInitiated) {
                Self.formatJSON(text)
            }.value
            guard !Task.isCancelled else { return }
            prettyText = formatted
        }
    }

    nonisolated private static func formatJSON(_ text: String) -> String? {
        guard text.utf8.count <= prettyPrintLimit,
              let data = text.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data),
              let formatted = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .withoutEscapingSlashes]),
              let string = String(data: formatted, encoding: .utf8) else {
            return nil
        }
        return String(string.prefix(displayCharLimit))
    }
}

/// HTTPS decryption: the switch, the hosts, and the certificate iOS must
/// trust.
struct MitmView: View {
    @Bindable var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var authority: MitmAuthority?
    @State private var check: MitmAuthority.Check?
    @State private var trusted = false
    @State private var hosts = ""
    @State private var failure: String?
    @State private var confirmRegenerate = false
    @State private var server: ProfileServer?
    @State private var refreshTask: Task<Void, Never>?

    private var settings: MitmSettings { model.overrides.mitm ?? MitmSettings() }

    var body: some View {
        List {
            Section {
                Toggle(L("HTTPS 解密"), isOn: Binding(get: { settings.enable }, set: { on in
                    Task {
                        await run {
                            // Turning it on the first time makes the certificate too.
                            if on && authority == nil { try await generate() }
                            var next = settings
                            next.enable = on
                            try await model.saveMitm(next)
                        }
                    }
                }))
                if settings.enable {
                    LabeledContent(L("状态"), value: status)
                }
            } footer: {
                Text(L("对下面列出的域名做中间人解密，记录完整的 URL、请求头和内容。需要先生成证书并让系统信任它。使用证书固定（pinning）的应用会拒绝解密，这些域名会自动改为直接转发。只在分析时开启，用完关掉。"))
            }
            Section {
                if let check {
                    LabeledContent(L("名称"), value: check.ca.name)
                    LabeledContent("SHA-256", value: String(check.ca.fingerprint.prefix(23)) + "…")
                    LabeledContent(L("系统信任")) {
                        Text(trusted ? L("已信任") : L("未信任")).foregroundStyle(trusted ? Color.green : .red)
                    }
                    if !trusted {
                        Button(L("安装描述文件"), systemImage: "arrow.down.doc") { Task { await install(check) } }
                        Button(L("检查信任状态"), systemImage: "checkmark.shield") { refresh() }
                    }
                    Button(L("重新生成"), systemImage: "arrow.clockwise", role: .destructive) { confirmRegenerate = true }
                } else {
                    Button(L("生成证书"), systemImage: "key") { Task { await run { try await generate() } } }
                }
            } header: {
                Text(L("CA 证书"))
            } footer: {
                if check != nil && !trusted {
                    Text(L("安装：点「安装描述文件」，在 Safari 中允许下载，然后到 设置 → 通用 → VPN 与设备管理 安装。信任：再到 设置 → 通用 → 关于本机 → 证书信任设置，打开它的完全信任。"))
                }
            }
            Section {
                TextEditor(text: $hosts)
                    .font(.footnote.monospaced())
                    .frame(minHeight: 100)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button(L("保存")) {
                    Task {
                        await run {
                            var next = settings
                            next.hostnames = list(hosts)
                            try await model.saveMitm(next)
                        }
                    }
                }
                .disabled(list(hosts) == settings.hostnames)
            } header: {
                Text(L("解密的域名（每行一个）"))
            } footer: {
                Text(L("* 匹配任意字符，以 - 开头表示排除。填 * 会解密所有 HTTPS 流量，不建议长期使用。"))
            }
            Section {
                Toggle(L("宽松校验服务器证书"), isOn: Binding(get: { settings.lenientUpstream ?? false }, set: { on in
                    Task {
                        await run {
                            var next = settings
                            next.lenientUpstream = on
                            try await model.saveMitm(next)
                        }
                    }
                }))
            } footer: {
                Text(L("部分 App 接受域名不完全匹配的证书，如用 *.example.com 访问 a.b.example.com。开启后这类服务器也会解密；证书本身不可信的仍直接转发。立即生效。"))
            }
            Section {
                Toggle(L("强制 QUIC 回退到 TCP"), isOn: Binding(get: { settings.quicFallback ?? false }, set: { on in
                    Task {
                        await run {
                            var next = settings
                            next.quicFallback = on
                            try await model.saveMitm(next)
                        }
                    }
                }))
            } footer: {
                Text(L("拒绝命中解密名单域名的 QUIC（UDP 443）连接，促使支持回退的浏览器或 App 改用 TCP 以便解密；不回退的 App 可能因此无法连接。默认关闭，立即生效。"))
            }
            if let bypassed = model.mitm?.bypassed, !bypassed.isEmpty {
                Section {
                    ForEach(bypassed, id: \.self) { Text($0).font(.footnote.monospaced()) }
                    Button(L("重试这些域名")) { Task { await run { try await model.clearMitmBypass() } } }
                } header: {
                    Text(L("无法解密、已改为直接转发的域名（App 不接受证书，或服务器证书校验不通过）"))
                }
            }
            if let failure {
                Text(failure).font(.footnote).foregroundStyle(.red)
            }
        }
        .navigationTitle(L("HTTPS 解密"))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            hosts = settings.hostnames.joined(separator: "\n")
            refresh()
        }
        // Back from Settings after installing or trusting the certificate.
        .onChange(of: scenePhase) { _, phase in if phase == .active { refresh() } }
        .onDisappear { refreshTask?.cancel() }
        .confirmationDialog(L("重新生成证书？"), isPresented: $confirmRegenerate, titleVisibility: .visible) {
            Button(L("重新生成"), role: .destructive) { Task { await run { try await generate() } } }
        } message: {
            Text(L("旧证书将失效，需要重新安装并信任新证书。"))
        }
    }

    private var status: String {
        if authority == nil { return L("需要先生成证书") }
        if let error = model.mitm?.error { return error }
        if !trusted { return L("证书未被系统信任") }
        if settings.hostnames.isEmpty && model.overrides.rewrite?.enabled != true {
            return L("还没有填写要解密的域名")
        }
        if !model.connected { return L("连接后生效") }
        return model.mitm?.active == true ? L("已开启") : L("重新连接后生效")
    }

    private func list(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "\n" || $0 == "," })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    private func refresh() {
        refreshTask?.cancel()
        refreshTask = Task { await performRefresh() }
    }

    private func performRefresh() async {
        let wasTrusted = trusted
        let result: (authority: MitmAuthority?, check: MitmAuthority.Check?, trusted: Bool) = await Task.detached(priority: .userInitiated) {
            let loaded = MitmAuthority.load()
            let checked = loaded.flatMap { try? $0.check() }
            let isTrusted = checked.map(MitmAuthority.trusted) ?? false
            return (loaded, checked, isTrusted)
        }.value
        guard !Task.isCancelled else { return }
        authority = result.authority
        check = result.check
        trusted = result.trusted
        if trusted && !wasTrusted && model.connected && !(model.mitm?.bypassed.isEmpty ?? true) {
            try? await model.clearMitmBypass()
        }
    }

    private func generate() async throws {
        _ = try await model.generateAuthority()
        await performRefresh()
    }

    private func install(_ check: MitmAuthority.Check) async {
        await run {
            let server = try ProfileServer(profile: try MitmAuthority.profile(check))
            self.server = server
            try await server.open()
        }
    }

    private func run(_ action: () async throws -> Void) async {
        do {
            try await action()
            failure = nil
        } catch {
            failure = error.localizedDescription
        }
    }
}
