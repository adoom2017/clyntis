package org.clyntis.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.clyntis.android.data.AdblockSettings
import org.clyntis.android.data.AppOverrides
import org.clyntis.android.data.Localization.L
import org.clyntis.android.data.RewriteSettings
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.components.LabeledValueRow
import org.clyntis.android.ui.components.NavigationRow
import org.clyntis.android.ui.components.RowDivider
import org.clyntis.android.ui.components.SectionCard
import org.clyntis.android.ui.components.SectionFooter
import org.clyntis.android.ui.components.SectionHeader
import org.clyntis.android.ui.components.StatusPill
import org.clyntis.android.ui.components.ThreeStateRow
import org.clyntis.android.ui.components.formatDateTimeShort
import org.clyntis.android.ui.components.formatTimeHms
import org.clyntis.android.ui.theme.ClyntisColors
import org.clyntis.android.vpn.VpnState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OverridesScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
) {
    val overrides by vm.overrides.collectAsState()
    val vpnState by vm.vpnState.collectAsState()
    val active = vpnState != VpnState.DISCONNECTED
    var errMsg by remember { mutableStateOf<String?>(null) }
    var logMenuOpen by remember { mutableStateOf(false) }

    fun save(next: AppOverrides) {
        runCatching { vm.saveOverrides(next) }.onFailure { errMsg = it.message }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("覆盖配置文件")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (active) {
                Button(onClick = { vm.reconnect() }, modifier = Modifier.fillMaxWidth()) {
                    Text(L("重新连接以生效"))
                }
            }

            SectionCard {
                Box {
                    NavigationRow(
                        title = L("日志级别"),
                        trailing = overrides.logLevel ?: L("跟随配置文件"),
                    ) { logMenuOpen = true }
                    DropdownMenu(expanded = logMenuOpen, onDismissRequest = { logMenuOpen = false }) {
                        DropdownMenuItem(
                            text = { Text(L("跟随配置文件")) },
                            onClick = { logMenuOpen = false; save(overrides.copy(logLevel = null)) },
                        )
                        AppOverrides.LOG_LEVELS.forEach { lvl ->
                            DropdownMenuItem(
                                text = { Text(lvl) },
                                onClick = { logMenuOpen = false; save(overrides.copy(logLevel = lvl)) },
                            )
                        }
                    }
                }
                RowDivider()
                val boolOpts = listOf(null to L("跟随配置文件"), true to L("开启"), false to L("关闭", context = "switch"))
                ThreeStateRow("IPv6", overrides.ipv6, boolOpts) { save(overrides.copy(ipv6 = it)) }
                RowDivider()
                ThreeStateRow(L("域名嗅探"), overrides.sniffing, boolOpts) { save(overrides.copy(sniffing = it)) }
                RowDivider()
                ThreeStateRow("Tailscale", overrides.tailscale, boolOpts) { save(overrides.copy(tailscale = it)) }
            }
            SectionFooter(L("选「跟随配置文件」时使用配置自己的值。debug 日志较多，平时用 info。"))
            if (overrides.tailscale == false) {
                SectionFooter(L("Tailscale 关闭后不连接 tailnet，发往 Tailscale 节点的连接会失败。"))
            }
            if (active) {
                SectionFooter(L("已连接：修改后需要重新连接才会生效。"))
            }
            errMsg?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AdblockScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
    onOpenBlockedRequests: () -> Unit,
) {
    val overrides by vm.overrides.collectAsState()
    val adblock by vm.adblock.collectAsState()
    val runtimeAllow by vm.runtimeAdblockAllow.collectAsState()
    val vpnState by vm.vpnState.collectAsState()
    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val scope = rememberCoroutineScope()

    val settings = overrides.adblock
    var needsReconnect by remember { mutableStateOf(false) }
    var addingList by remember { mutableStateOf(false) }
    var newAllow by remember { mutableStateOf("") }
    var errMsg by remember { mutableStateOf<String?>(null) }

    fun save(next: AdblockSettings) {
        scope.launch {
            runCatching {
                val reconnect = vm.saveAdblock(next)
                if (reconnect) needsReconnect = true
                errMsg = null
            }.onFailure { errMsg = it.message }
        }
    }

    if (addingList) {
        var name by remember { mutableStateOf("") }
        var url by remember { mutableStateOf("") }
        var format by remember { mutableStateOf("clash") }
        var formatMenu by remember { mutableStateOf(false) }
        val validUrl = url.trim().lowercase().let { it.startsWith("http://") || it.startsWith("https://") }
        AlertDialog(
            onDismissRequest = { addingList = false },
            title = { Text(L("添加列表")) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(L("名称")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = url,
                        onValueChange = { url = it },
                        label = { Text("URL") },
                        placeholder = { Text("https://...") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Box {
                        NavigationRow(
                            title = L("格式"),
                            trailing = if (format == "clash") L("Clash 规则集") else if (format == "adguard") "AdGuard" else "hosts",
                        ) { formatMenu = true }
                        DropdownMenu(expanded = formatMenu, onDismissRequest = { formatMenu = false }) {
                            DropdownMenuItem(text = { Text(L("Clash 规则集")) }, onClick = { formatMenu = false; format = "clash" })
                            DropdownMenuItem(text = { Text("hosts") }, onClick = { formatMenu = false; format = "hosts" })
                            DropdownMenuItem(text = { Text("AdGuard") }, onClick = { formatMenu = false; format = "adguard" })
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = name.trim().isNotEmpty() && validUrl,
                    onClick = {
                        val current = settings ?: AdblockSettings()
                        val item = AdblockSettings.AdblockList(name.trim(), url.trim(), format)
                        save(current.copy(enabled = true, custom = current.custom + item))
                        addingList = false
                    },
                ) { Text(L("添加")) }
            },
            dismissButton = {
                TextButton(onClick = { addingList = false }) { Text(L("取消")) }
            },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("去广告")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (needsReconnect) {
                Button(onClick = { vm.reconnect() }, modifier = Modifier.fillMaxWidth()) {
                    Text(L("重新连接以生效"))
                }
                SectionFooter(L("开关和列表的修改需要重新连接。"))
            }

            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(L("启用去广告"), modifier = Modifier.weight(1f))
                    Switch(
                        checked = settings?.enabled ?: false,
                        onCheckedChange = { on ->
                            val current = settings ?: AdblockSettings()
                            save(current.copy(enabled = on))
                        },
                    )
                }
            }
            SectionFooter(L("广告、追踪和统计域名在 DNS 查询时直接拒绝，并优先于所有规则。"))

            if (settings != null && settings.enabled) {
                SectionHeader(L("列表"))
                SectionCard {
                    settings.custom.forEachIndexed { idx, list ->
                        if (idx > 0) RowDivider()
                        val liveInfo = adblock?.lists?.firstOrNull { it.name == list.name }
                        val sub = when {
                            liveInfo?.error != null -> L("不可用：{error}", mapOf("error" to liveInfo.error))
                            liveInfo != null -> {
                                val base = L("{entries} 条", mapOf("entries" to liveInfo.entries))
                                val upd = liveInfo.updated?.let { L(" · 更新于 {date}", mapOf("date" to formatDateTimeShort(it))) } ?: ""
                                base + upd
                            }
                            else -> list.url
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(list.name, style = MaterialTheme.typography.bodyLarge)
                                Text(
                                    sub,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (liveInfo?.error != null) ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(onClick = { save(settings.copy(custom = settings.custom.filterNot { it == list })) }) {
                                Icon(Icons.Filled.Delete, L("移除"), tint = ClyntisColors.DangerRed)
                            }
                        }
                    }
                    if (settings.custom.isNotEmpty()) RowDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth().clickable { addingList = true }.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Filled.Add, null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(8.dp))
                        Text(L("添加列表"), color = MaterialTheme.colorScheme.primary)
                    }
                }

                SectionHeader(L("防绕过"))
                SectionCard {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(L("QUIC 回退到 TCP"))
                            Text(
                                L("拒绝不知道域名的 QUIC，App 改用 TCP 后即可按域名拦截"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Switch(
                            checked = settings.quicFallback ?: true,
                            onCheckedChange = { save(settings.copy(quicFallback = it)) },
                        )
                    }
                    RowDivider()
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(L("拦截应答"))
                        val ans = settings.dnsAnswer ?: "nxdomain"
                        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                            SegmentedButton(
                                selected = ans == "nxdomain",
                                onClick = { save(settings.copy(dnsAnswer = "nxdomain")) },
                                shape = SegmentedButtonDefaults.itemShape(0, 2),
                            ) { Text(L("域名不存在")) }
                            SegmentedButton(
                                selected = ans == "null",
                                onClick = { save(settings.copy(dnsAnswer = "null")) },
                                shape = SegmentedButtonDefaults.itemShape(1, 2),
                            ) { Text("0.0.0.0") }
                        }
                    }
                }
                SectionFooter(L("个别 App 收到「域名不存在」会反复重试，可把拦截应答改为 0.0.0.0。"))

                SectionHeader(L("白名单"))
                SectionCard {
                    settings.allow.forEachIndexed { idx, domain ->
                        if (idx > 0) RowDivider()
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(domain, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                            IconButton(onClick = { save(settings.copy(allow = settings.allow.filterNot { it == domain })) }) {
                                Icon(Icons.Filled.Delete, L("删除"), tint = ClyntisColors.DangerRed)
                            }
                        }
                    }
                    if (settings.allow.isNotEmpty()) RowDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = newAllow,
                            onValueChange = { newAllow = it },
                            placeholder = { Text(L("添加域名，如 wechat.com")) },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(
                            enabled = newAllow.trim().isNotEmpty(),
                            onClick = {
                                val d = newAllow.trim().lowercase()
                                if (d !in settings.allow) {
                                    save(settings.copy(allow = settings.allow + d))
                                }
                                newAllow = ""
                            },
                        ) { Text(L("添加")) }
                    }
                }
                SectionFooter(L("包含子域名；修改后立即生效。"))
            }

            // Statistics
            SectionHeader(L("统计"))
            val status = adblock
            if (status == null) {
                SectionCard {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (settings?.enabled == true && connected) {
                            Text(L("去广告已开启，重新连接后开始拦截并统计。"))
                            Button(onClick = { vm.reconnect() }) { Text(L("重新连接")) }
                        } else {
                            Text(L("连接后显示拦截统计。"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            } else {
                SectionCard {
                    LabeledValueRow(L("拦截次数"), status.total.toString())
                    RowDivider()
                    LabeledValueRow(L("DNS / 连接"), "${status.dns} / ${status.connections}")
                    RowDivider()
                    LabeledValueRow(L("涉及域名"), status.domains.toString())
                    RowDivider()
                    LabeledValueRow(L("规则条数"), status.entries.toString())
                }
                SectionFooter(L("自 {date} 本次连接以来", mapOf("date" to formatDateTimeShort(status.since))))

                if (status.top.isNotEmpty()) {
                    SectionHeader(L("拦截最多"))
                    val allowList = settings?.allow ?: runtimeAllow
                    SectionCard {
                        status.top.forEachIndexed { idx, item ->
                            if (idx > 0) RowDivider()
                            val allowed = item.domain in allowList
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(item.domain, fontFamily = FontFamily.Monospace)
                                    Text(
                                        L("{count} 次", mapOf("count" to item.count)),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (allowed) {
                                    Text(L("已放行"), color = ClyntisColors.ConnectedGreen, style = MaterialTheme.typography.bodySmall)
                                } else {
                                    TextButton(onClick = {
                                        scope.launch {
                                            runCatching { vm.allowAdblock(item.domain) }
                                                .onFailure { errMsg = it.message }
                                        }
                                    }) { Text(L("放行")) }
                                }
                            }
                        }
                    }
                }
                SectionCard {
                    NavigationRow(L("查看全部拦截记录"), onClick = onOpenBlockedRequests)
                }
            }
            errMsg?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
            Spacer(Modifier.height(16.dp))
        }
    }
}

fun isRejectRewriteAction(action: String): Boolean {
    val norm = action.trim().lowercase()
    return norm.startsWith("reject") || norm == "module-reject"
}

fun rewriteActionLabel(action: String): Pair<String, Boolean> {
    val norm = action.trim().lowercase()
    val reject = isRejectRewriteAction(norm)
    val title = when (norm) {
        "module-reject" -> L("域名拦截")
        "reject" -> L("拦截 404")
        "reject-200" -> L("拦截 200")
        "reject-img" -> L("拦截图片")
        "reject-dict" -> L("拦截 JSON")
        "reject-array" -> L("拦截数组")
        "reject-drop" -> L("断开连接")
        "302", "307" -> L("重定向")
        "mock" -> L("本地映射")
        "header" -> L("请求头改写")
        "body" -> L("正文改写")
        "json" -> L("JSON 改写")
        "jq" -> L("JQ 改写")
        else -> if (norm == "script" || norm.startsWith("script ")) L("脚本改写") else action
    }
    return title to reject
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RewriteScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
    onOpenBlockedRequests: () -> Unit,
) {
    val overrides by vm.overrides.collectAsState()
    val rewrite by vm.rewrite.collectAsState()
    val scope = rememberCoroutineScope()

    val settings = overrides.rewrite ?: RewriteSettings(enabled = false)
    var needsReconnect by remember { mutableStateOf(false) }
    var addingModule by remember { mutableStateOf(false) }
    var editingCustom by remember { mutableStateOf(false) }

    fun save(next: RewriteSettings) {
        if (vm.saveRewrite(next)) needsReconnect = true
    }

    if (addingModule) {
        var name by remember { mutableStateOf("") }
        var url by remember { mutableStateOf("") }
        var dialogErr by remember { mutableStateOf<String?>(null) }
        val validUrl = url.trim().lowercase().let { it.startsWith("http://") || it.startsWith("https://") }
        AlertDialog(
            onDismissRequest = { addingModule = false },
            title = { Text(L("添加模块")) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it; dialogErr = null },
                        label = { Text(L("名称")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = url,
                        onValueChange = { url = it },
                        label = { Text("URL") },
                        placeholder = { Text("https://...") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    dialogErr?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = name.trim().length in 1..64 && validUrl,
                    onClick = {
                        val cleanName = name.trim()
                        if (cleanName.equals("custom", ignoreCase = true) ||
                            settings.modules.any { it.name.equals(cleanName, ignoreCase = true) }
                        ) {
                            dialogErr = L("已有同名模块。")
                            return@TextButton
                        }
                        val next = settings.copy(
                            enabled = true,
                            modules = settings.modules + RewriteSettings.RewriteModule(cleanName, url.trim(), true),
                        )
                        save(next)
                        addingModule = false
                    },
                ) { Text(L("添加")) }
            },
            dismissButton = {
                TextButton(onClick = { addingModule = false }) { Text(L("取消")) }
            },
        )
    }

    if (editingCustom) {
        var customText by remember { mutableStateOf(settings.custom) }
        AlertDialog(
            onDismissRequest = { editingCustom = false },
            title = { Text(L("自定义规则")) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(L("用模块的写法，例如："), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        "[URL Rewrite]\n^https://example\\.com/ad - reject\n[MITM]\nhostname = %APPEND% example.com",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = customText,
                        onValueChange = { customText = it },
                        minLines = 7,
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    save(settings.copy(custom = customText))
                    editingCustom = false
                }) { Text(L("保存")) }
            },
            dismissButton = {
                TextButton(onClick = { editingCustom = false }) { Text(L("取消")) }
            },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("重写模块")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (needsReconnect) {
                Button(onClick = { vm.reconnect() }, modifier = Modifier.fillMaxWidth()) {
                    Text(L("重新连接以生效"))
                }
                SectionFooter(L("模块的修改需要重新连接。"))
            }

            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(L("启用重写模块"), modifier = Modifier.weight(1f))
                    Switch(
                        checked = overrides.rewrite?.enabled ?: false,
                        onCheckedChange = { on -> save(settings.copy(enabled = on)) },
                    )
                }
            }
            SectionFooter(
                if (overrides.mitm?.enable == true) {
                    L("用 Surge、Loon、Quantumult X 的模块去广告：拦截广告 URL、改写返回内容、运行脚本。模块里的主机名自动加入 HTTPS 解密。")
                } else {
                    L("只作用于 HTTPS 解密的流量：先开启 HTTPS 解密并在系统设置里信任证书。")
                },
            )

            if (overrides.rewrite?.enabled == true) {
                SectionHeader(L("模块"))
                SectionCard {
                    settings.modules.forEachIndexed { idx, mod ->
                        if (idx > 0) RowDivider()
                        val live = rewrite?.modules?.firstOrNull { it.name == mod.name }
                        val hits = rewrite?.hits?.get(mod.name) ?: 0
                        val sub = when {
                            live?.error != null -> L("不可用：{error}", mapOf("error" to live.error))
                            live != null -> {
                                val base = L(
                                    "{rules} 条重写 · {rejects} 条域名拦截 · {scripts} 个脚本 · 生效 {hits} 次",
                                    mapOf(
                                        "rules" to live.rules,
                                        "rejects" to (live.reject ?: 0),
                                        "scripts" to live.scripts,
                                        "hits" to hits,
                                    ),
                                )
                                if (live.missing.isNotEmpty()) {
                                    "$base · ${L("{count} 个脚本下载失败", mapOf("count" to live.missing.size))}"
                                } else base
                            }
                            else -> mod.url
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(mod.name, style = MaterialTheme.typography.bodyLarge)
                                Text(
                                    sub,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (live?.error != null) ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Switch(
                                checked = mod.enabled,
                                onCheckedChange = { on ->
                                    val updated = settings.modules.map { if (it == mod) it.copy(enabled = on) else it }
                                    save(settings.copy(modules = updated))
                                },
                            )
                            IconButton(onClick = { save(settings.copy(modules = settings.modules.filterNot { it == mod })) }) {
                                Icon(Icons.Filled.Delete, L("移除"), tint = ClyntisColors.DangerRed)
                            }
                        }
                    }
                    if (settings.modules.isNotEmpty()) RowDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth().clickable { addingModule = true }.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Filled.Add, null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(8.dp))
                        Text(L("添加模块"), color = MaterialTheme.colorScheme.primary)
                    }
                    RowDivider()
                    val customLineCount = settings.custom.lineSequence().count {
                        val t = it.trim()
                        t.isNotEmpty() && !t.startsWith("#")
                    }
                    NavigationRow(
                        title = L("自定义规则"),
                        trailing = if (customLineCount == 0) L("无") else L("{count} 行", mapOf("count" to customLineCount)),
                    ) { editingCustom = true }
                }
                SectionFooter(L("支持 Surge 模块（.sgmodule）、Loon 插件（.plugin）和 Quantumult X 重写。模块和脚本连接时下载，之后每天更新。脚本能读取和修改所匹配请求的内容，只添加信任的来源。"))
            }

            // Live Status
            val status = rewrite
            if (status == null) {
                SectionCard {
                    Text(
                        L("连接后显示模块的加载情况。"),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            } else {
                SectionHeader(L("本次连接"))
                if (!status.decrypting) {
                    SectionCard {
                        Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Warning, null, tint = ClyntisColors.WarningOrange)
                            Spacer(Modifier.width(8.dp))
                            Text(L("HTTPS 解密未开启，模块不生效"), color = ClyntisColors.WarningOrange)
                        }
                    }
                }
                SectionCard {
                    LabeledValueRow(L("总生效次数"), status.total.toString())
                    RowDivider()
                    LabeledValueRow(L("URL / 域名拦截"), (status.rejects ?: 0).toString())
                    RowDivider()
                    LabeledValueRow(L("内容 / 脚本改写"), (status.rewrites ?: 0).toString())
                    RowDivider()
                    LabeledValueRow(L("重写 / 域名规则"), "${status.rules} / ${status.rejectRules ?: 0}")
                    RowDivider()
                    LabeledValueRow(L("模块主机名"), status.hostnames.size.toString())
                    RowDivider()
                    NavigationRow(L("查看全部拦截记录"), onClick = onOpenBlockedRequests)
                }

                status.modules.mapNotNull { mod -> mod.updateError?.let { mod.name to it } }.forEach { (name, err) ->
                    Text("$name: ${L("更新失败，仍在使用缓存：{error}", mapOf("error" to err))}", color = ClyntisColors.WarningOrange, style = MaterialTheme.typography.bodySmall)
                }

                val bypassed = status.bypassed.orEmpty()
                if (bypassed.isNotEmpty()) {
                    SectionHeader(L("无法解密、已改为直接转发的模块域名"))
                    SectionCard {
                        bypassed.forEachIndexed { idx, host ->
                            if (idx > 0) RowDivider()
                            Text(host, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(14.dp))
                        }
                        RowDivider()
                        TextButton(
                            onClick = { scope.launch { vm.clearMitmBypass() } },
                            modifier = Modifier.padding(horizontal = 8.dp),
                        ) { Text(L("重试解密")) }
                    }
                }

                val recentRewrites = status.recent.orEmpty().filterNot { isRejectRewriteAction(it.action) }.take(50)
                if (recentRewrites.isNotEmpty()) {
                    SectionHeader(L("最近改写记录"))
                    SectionCard {
                        recentRewrites.forEachIndexed { idx, hit ->
                            if (idx > 0) RowDivider()
                            val (label, _) = rewriteActionLabel(hit.action)
                            val modName = if (hit.module == "custom") L("自定义规则") else hit.module
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    StatusPill(label, ClyntisColors.BrandBlue)
                                    Text(modName, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                                    hit.count?.let { if (it > 1) Text("×$it", style = MaterialTheme.typography.labelSmall) }
                                    Text(formatTimeHms(hit.time), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Text(hit.url, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                }

                status.modules.filter { it.skipped.isNotEmpty() }.forEach { mod ->
                    var expanded by remember { mutableStateOf(false) }
                    SectionCard {
                        Row(
                            modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded }.padding(14.dp),
                        ) {
                            Text(
                                L("{name}：{count} 行不支持，已跳过", mapOf("name" to mod.name, "count" to mod.skipped.size)),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (expanded) {
                            mod.skipped.forEach { sk ->
                                RowDivider()
                                Text("${sk.line}: ${sk.text}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(12.dp))
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}
