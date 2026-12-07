import SwiftUI

/// Rewrite modules as the core loaded them, from the snapshot (`rewrite`).
struct RewriteStatus: Decodable, Equatable {
    struct Skipped: Decodable, Equatable {
        let line: Int
        let text: String
    }
    struct Module: Decodable, Equatable {
        let name: String
        let title: String?
        let rules: Int
        let scripts: Int
        let hostnames: Int
        let reject: Int?
        let skipped: [Skipped]
        let missing: [String]
        let updated: Double?
        let error: String?
        let updateError: String?
    }
    struct Hit: Decodable, Equatable {
        let time: Double
        let url: String
        let action: String
        let module: String
        let count: Int?
    }
    let enabled: Bool
    let decrypting: Bool
    let rules: Int
    let rejectRules: Int?
    let total: Int
    let rejects: Int?
    let rewrites: Int?
    let hostnames: [String]
    let bypassed: [String]?
    let hits: [String: Int]
    let modules: [Module]
    let recent: [Hit]?

    static func decode(_ object: Any?) -> RewriteStatus? {
        guard let object, let data = try? JSONSerialization.data(withJSONObject: object) else { return nil }
        return try? JSONDecoder().decode(RewriteStatus.self, from: data)
    }
}

func isRejectRewriteAction(_ action: String) -> Bool {
    let normalized = action.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return normalized.hasPrefix("reject") || normalized == "module-reject"
}

func rewriteActionLabel(_ action: String) -> (title: String, isReject: Bool) {
    let normalized = action.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let reject = isRejectRewriteAction(normalized)
    let title: String = switch normalized {
    case "module-reject": L("域名拦截")
    case "reject": L("拦截 404")
    case "reject-200": L("拦截 200")
    case "reject-img": L("拦截图片")
    case "reject-dict": L("拦截 JSON")
    case "reject-array": L("拦截数组")
    case "reject-drop": L("断开连接")
    case "302", "307": L("重定向")
    case "mock": L("本地映射")
    case "header": L("请求头改写")
    case "body": L("正文改写")
    case "json": L("JSON 改写")
    case "jq": L("JQ 改写")
    default:
        if normalized == "script" || normalized.hasPrefix("script ") {
            L("脚本改写")
        } else {
            action
        }
    }
    return (title, reject)
}

func describeRewriteSummary(_ actions: [String]?, rewrite: String?) -> (label: String, isReject: Bool)? {
    if let actions, !actions.isEmpty {
        let rejectAction = actions.first(where: isRejectRewriteAction)
        let primary = rejectAction ?? actions[0]
        let info = rewriteActionLabel(primary)
        return (info.title, rejectAction != nil)
    }
    if let rewrite, !rewrite.isEmpty {
        return ("", false)
    }
    return nil
}

/// Surge, Loon and Quantumult X modules that rewrite decrypted HTTP to remove
/// ads: settings, and what the running core loaded.
struct RewriteView: View {
    @Bindable var model: AppModel
    @State private var failure: String?
    @State private var needsReconnect = false
    @State private var addingModule = false

    private var settings: RewriteSettings? { model.overrides.rewrite }
    private var decrypting: Bool { model.overrides.mitm?.enable == true }

    var body: some View {
        List {
            Section {
                Toggle(L("启用重写模块"), isOn: Binding(get: { settings?.enabled ?? false }, set: { on in
                    var next = settings ?? RewriteSettings()
                    next.enabled = on
                    save(next)
                }))
            } footer: {
                Text(decrypting
                     ? L("用 Surge、Loon、Quantumult X 的模块去广告：拦截广告 URL、改写返回内容、运行脚本。模块里的主机名自动加入 HTTPS 解密。")
                     : L("只作用于 HTTPS 解密的流量：先开启 HTTPS 解密并在系统设置里完全信任证书。"))
            }
            if let settings, settings.enabled {
                Section {
                    ForEach(settings.modules, id: \.self) { module in
                        Toggle(isOn: Binding(get: { module.enabled }, set: { on in
                            var next = settings
                            if let index = next.modules.firstIndex(of: module) { next.modules[index].enabled = on }
                            save(next)
                        })) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(module.name)
                                Text(moduleLine(module.name) ?? module.url)
                                    .font(.caption).foregroundStyle(moduleFailed(module.name) ? .red : .secondary)
                                    .lineLimit(2)
                            }
                        }
                        .swipeActions {
                            Button(L("移除"), role: .destructive) {
                                var next = settings
                                next.modules.removeAll { $0 == module }
                                save(next)
                            }
                        }
                    }
                    Button(L("添加模块"), systemImage: "plus") { addingModule = true }
                    NavigationLink {
                        CustomRewriteView(text: settings.custom) { custom in
                            var next = settings
                            next.custom = custom
                            save(next)
                        }
                    } label: {
                        LabeledContent(L("自定义规则"), value: customSummary(settings.custom))
                    }
                } header: {
                    Text(L("模块"))
                } footer: {
                    Text(L("支持 Surge 模块（.sgmodule）、Loon 插件（.plugin）和 Quantumult X 重写。模块和脚本连接时下载，之后每天更新。脚本能读取和修改所匹配请求的内容，只添加信任的来源。"))
                }
            }
            if needsReconnect && model.active {
                Section {
                    Button(L("重新连接以生效")) {
                        Task { await model.reconnect(); needsReconnect = false }
                    }
                    .disabled(model.busy)
                } footer: { Text(L("模块的修改需要重新连接。")) }
            }
            if let failure { Section { Text(failure).foregroundStyle(.red) } }
            statusSection
        }
        .navigationTitle(L("重写模块"))
        .sheet(isPresented: $addingModule) {
            AddModuleView(taken: settings?.modules.map(\.name) ?? []) { module in
                var next = settings ?? RewriteSettings()
                next.modules.append(module)
                save(next)
            }
        }
    }

    @ViewBuilder private var statusSection: some View {
        if let status = model.rewrite, status.enabled {
            let recent = status.recent ?? []
            let rejectCount = status.rejects ?? recent.reduce(0) { $0 + (isRejectRewriteAction($1.action) ? ($1.count ?? 1) : 0) }
            let rewriteCount = status.rewrites ?? max(0, status.total - rejectCount)
            let rejectRules = status.rejectRules ?? status.modules.reduce(0) { $0 + ($1.reject ?? 0) }
            Section {
                LabeledContent(L("总生效次数"), value: status.total.formatted())
                LabeledContent(L("URL / 域名拦截"), value: rejectCount.formatted())
                LabeledContent(L("内容 / 脚本改写"), value: rewriteCount.formatted())
                LabeledContent(L("重写 / 域名规则"), value: "\(status.rules.formatted()) / \(rejectRules.formatted())")
                LabeledContent(L("模块主机名"), value: status.hostnames.count.formatted())
                NavigationLink {
                    RequestsView(model: model, initialFilter: .rejected)
                } label: {
                    Label(L("查看全部拦截记录"), systemImage: "nosign")
                }
                if !status.decrypting {
                    Text(L("HTTPS 解密未开启，模块不生效")).foregroundStyle(.orange)
                }
                ForEach(status.modules.filter { $0.updateError != nil }, id: \.name) { module in
                    if let error = module.updateError {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(displayName(module.name))
                            Text(L("更新失败，仍在使用缓存：{error}", ["error": error]))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            } header: {
                Text(L("本次连接"))
            }
            if let bypassed = status.bypassed, !bypassed.isEmpty {
                Section {
                    ForEach(bypassed, id: \.self) { Text($0).font(.footnote.monospaced()) }
                    Button(L("重试解密")) { Task { try? await model.clearMitmBypass() } }
                } header: {
                    Text(L("无法解密、已改为直接转发的模块域名"))
                } footer: {
                    Text(L("证书校验或解密握手失败，已直接转发。"))
                }
            }
            let nonRejectRecent = recent.filter { !isRejectRewriteAction($0.action) }
            if !nonRejectRecent.isEmpty {
                Section {
                    ForEach(Array(nonRejectRecent.prefix(50).enumerated()), id: \.offset) { _, hit in
                        let info = rewriteActionLabel(hit.action)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(info.title)
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(Color.accentColor)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1)
                                    .background(Color.accentColor.opacity(0.12), in: .capsule)
                                Text(displayName(hit.module))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                if let count = hit.count, count > 1 {
                                    Text("×\(count)")
                                        .font(.caption)
                                        .monospacedDigit()
                                        .foregroundStyle(.secondary)
                                }
                                Text(Date(timeIntervalSince1970: hit.time), format: .dateTime.hour().minute().second())
                                    .font(.caption)
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                            }
                            Text(hit.url)
                                .font(.caption.monospaced())
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .textSelection(.enabled)
                        }
                    }
                } header: {
                    Text(L("最近改写记录"))
                }
            }
            let problems = status.modules.filter { !$0.skipped.isEmpty }
            if !problems.isEmpty {
                Section {
                    ForEach(problems, id: \.name) { module in
                        DisclosureGroup(L("{name}：{count} 行不支持，已跳过", ["name": displayName(module.name), "count": module.skipped.count])) {
                            ForEach(Array(module.skipped.enumerated()), id: \.offset) { _, line in
                                Text("\(line.line): \(line.text)").font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                        }
                    }
                } footer: {
                    Text(L("这些行用到了本应用不支持的功能，其余规则照常生效。"))
                }
            }
        } else if !model.connected && settings?.enabled == true {
            Section {
                Text(L("连接后显示模块的加载情况。")).foregroundStyle(.secondary)
            }
        }
    }

    private func displayName(_ name: String) -> String {
        name == "custom" ? L("自定义规则") : name
    }

    private func moduleFailed(_ name: String) -> Bool {
        guard let info = model.rewrite?.modules.first(where: { $0.name == name }) else { return false }
        return info.error != nil || !info.missing.isEmpty
    }

    private func moduleLine(_ name: String) -> String? {
        guard let info = model.rewrite?.modules.first(where: { $0.name == name }) else { return nil }
        if let error = info.error { return L("不可用：{error}", ["error": error]) }
        var line = L("{rules} 条重写 · {rejects} 条域名拦截 · {scripts} 个脚本 · 生效 {hits} 次", [
            "rules": info.rules, "rejects": info.reject ?? 0, "scripts": info.scripts, "hits": model.rewrite?.hits[name] ?? 0,
        ])
        if !info.missing.isEmpty {
            line += " · " + L("{count} 个脚本下载失败", ["count": info.missing.count])
        }
        return line
    }

    private func customSummary(_ text: String) -> String {
        let lines = text.split(separator: "\n").filter {
            let line = $0.trimmingCharacters(in: .whitespaces)
            return !line.isEmpty && !line.hasPrefix("#")
        }
        return lines.isEmpty ? L("无") : L("{count} 行", ["count": lines.count])
    }

    private func save(_ next: RewriteSettings) {
        do {
            if try model.saveRewrite(next) { needsReconnect = true }
            failure = nil
        } catch { failure = error.localizedDescription }
    }
}

private struct AddModuleView: View {
    let taken: [String]
    let add: (RewriteSettings.Module) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var url = ""

    private var trimmedName: String { name.trimmingCharacters(in: .whitespaces) }
    private var duplicate: Bool { taken.contains(trimmedName) || trimmedName == "custom" }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(L("名称"), text: $name)
                    TextField("https://…", text: $url)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                } footer: {
                    if duplicate { Text(L("已有同名模块。")).foregroundStyle(.red) }
                }
            }
            .navigationTitle(L("添加模块")).navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button(L("取消")) { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L("添加")) {
                        add(.init(name: trimmedName, url: url.trimmingCharacters(in: .whitespaces)))
                        dismiss()
                    }
                    .disabled(trimmedName.isEmpty || trimmedName.count > 64 || duplicate
                              || !(url.hasPrefix("https://") || url.hasPrefix("http://")))
                }
            }
        }
    }
}

private struct CustomRewriteView: View {
    @State var text: String
    let save: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section {
                TextEditor(text: $text)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .frame(minHeight: 260)
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L("用模块的写法，例如："))
                    Text(verbatim: #"""
                    [URL Rewrite]
                    ^https?:\/\/api\.example\.com\/ad - reject-dict
                    [MITM]
                    hostname = api.example.com
                    """#).font(.caption.monospaced())
                }
            }
        }
        .navigationTitle(L("自定义规则")).navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button(L("保存")) { save(text); dismiss() }
            }
        }
    }
}
