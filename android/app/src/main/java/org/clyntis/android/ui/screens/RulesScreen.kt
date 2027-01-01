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
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Public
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
import androidx.compose.runtime.LaunchedEffect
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.clyntis.android.core.DnsLeakResult
import org.clyntis.android.core.RouteTestResult
import org.clyntis.android.core.YAMLProblem
import org.clyntis.android.data.CustomRules
import org.clyntis.android.data.Localization.L
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.components.LabeledValueRow
import org.clyntis.android.ui.components.NavigationRow
import org.clyntis.android.ui.components.RowDivider
import org.clyntis.android.ui.components.SectionCard
import org.clyntis.android.ui.components.SectionFooter
import org.clyntis.android.ui.components.SectionHeader
import org.clyntis.android.ui.components.StatusPill
import org.clyntis.android.ui.components.YamlEditorBox
import org.clyntis.android.ui.theme.ClyntisColors
import org.clyntis.android.vpn.VpnState

private data class RuleParts(
    val type: String,
    val value: String,
    val target: String,
    val noResolve: Boolean,
)

private fun parseRule(raw: String): RuleParts? {
    val parts = raw.split(',').map { it.trim() }
    if (parts.size < 3) return null
    val noResolve = parts.drop(3).any { it.equals("no-resolve", ignoreCase = true) }
    return RuleParts(parts[0].uppercase(), parts[1], parts[2], noResolve)
}

private val RULE_TYPES = listOf(
    "DOMAIN-SUFFIX",
    "DOMAIN",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOSITE",
    "GEOIP",
    "DST-PORT",
    "NETWORK-NAME",
)

private fun ruleTypeLabel(type: String): String = when (type) {
    "DOMAIN-SUFFIX" -> L("域名后缀")
    "DOMAIN" -> L("完整域名")
    "DOMAIN-KEYWORD" -> L("域名关键字")
    "DOMAIN-WILDCARD" -> L("域名通配符")
    "IP-CIDR" -> L("IPv4 段")
    "IP-CIDR6" -> L("IPv6 段")
    "GEOSITE" -> "GeoSite"
    "GEOIP" -> "GeoIP"
    "DST-PORT" -> L("目标端口")
    "NETWORK-NAME" -> L("所在网络")
    else -> type
}

private fun ruleValuePlaceholder(type: String): String = when (type) {
    "DOMAIN-SUFFIX" -> "example.com"
    "DOMAIN" -> "api.example.com"
    "DOMAIN-KEYWORD" -> "google"
    "DOMAIN-WILDCARD" -> "*.example.com"
    "IP-CIDR" -> "192.168.0.0/16"
    "IP-CIDR6" -> "2001:db8::/32"
    "GEOSITE" -> "cn"
    "GEOIP" -> "CN"
    "DST-PORT" -> L("443 或 8000-9000")
    "NETWORK-NAME" -> L("配置 networks 中的名称，如 home")
    else -> ""
}

private fun matchedRuleLabel(matched: String): String = when (matched) {
    "Adblock" -> L("去广告拦截（优先于所有规则）")
    "Adblock(HTTPDNS)" -> L("去广告：HTTPDNS / 加密 DNS 入口")
    "Adblock(IP)" -> L("去广告：列表中的 IP")
    "Adblock(QUIC)" -> L("去广告：没有域名的 QUIC，回退到 TCP")
    "Mode(Global)" -> L("全局模式")
    "Mode(Direct)" -> L("直连模式")
    "Fallback" -> L("没有规则匹配，默认直连")
    else -> matched
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RulesScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
) {
    val vpnState by vm.vpnState.collectAsState()
    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val active = vpnState != VpnState.DISCONNECTED
    val customRules by vm.customRules.collectAsState()
    val selectedId by vm.selectedId.collectAsState()
    val scope = rememberCoroutineScope()

    var skippedMap by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var ruleTargets by remember { mutableStateOf(listOf("DIRECT", "REJECT")) }
    var reorderMode by remember { mutableStateOf(false) }
    var addMenuOpen by remember { mutableStateOf(false) }
    var showAddRule by remember { mutableStateOf(false) }
    var showTextEditor by remember { mutableStateOf(false) }
    var showNetworkEditor by remember { mutableStateOf(false) }
    var errMsg by remember { mutableStateOf<String?>(null) }

    // Route Test state
    var routeTarget by remember { mutableStateOf("") }
    var routeNetwork by remember { mutableStateOf("tcp") }
    var routeTesting by remember { mutableStateOf(false) }
    var routeResult by remember { mutableStateOf<RouteTestResult?>(null) }
    var routeErr by remember { mutableStateOf<String?>(null) }

    // DNS Leak state
    var dnsTesting by remember { mutableStateOf(false) }
    var dnsResult by remember { mutableStateOf<DnsLeakResult?>(null) }
    var dnsErr by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(customRules, selectedId) {
        skippedMap = vm.skippedCustomRules()
        ruleTargets = vm.customRuleTargets()
    }

    LaunchedEffect(connected) {
        if (connected) {
            runCatching { vm.dnsLeak(online = false) }
                .onSuccess { dnsResult = it; dnsErr = null }
                .onFailure { dnsErr = it.message }
        }
    }

    if (showAddRule) {
        var ruleType by remember { mutableStateOf("DOMAIN-SUFFIX") }
        var ruleValue by remember { mutableStateOf("") }
        var target by remember { mutableStateOf(ruleTargets.firstOrNull() ?: "DIRECT") }
        var noResolve by remember { mutableStateOf(false) }
        var dialogErr by remember { mutableStateOf<String?>(null) }
        var typeMenu by remember { mutableStateOf(false) }
        var targetMenu by remember { mutableStateOf(false) }
        val supportsNoResolve = ruleType == "IP-CIDR" || ruleType == "IP-CIDR6" || ruleType == "GEOIP"

        AlertDialog(
            onDismissRequest = { showAddRule = false },
            title = { Text(L("添加规则")) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box {
                        NavigationRow(L("类型"), trailing = ruleTypeLabel(ruleType)) { typeMenu = true }
                        DropdownMenu(expanded = typeMenu, onDismissRequest = { typeMenu = false }) {
                            RULE_TYPES.forEach { t ->
                                DropdownMenuItem(
                                    text = { Text("${ruleTypeLabel(t)} ($t)") },
                                    onClick = { typeMenu = false; ruleType = t },
                                )
                            }
                        }
                    }
                    OutlinedTextField(
                        value = ruleValue,
                        onValueChange = { ruleValue = it; dialogErr = null },
                        label = { Text(ruleValuePlaceholder(ruleType)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Box {
                        NavigationRow(L("目标"), trailing = target) { targetMenu = true }
                        DropdownMenu(expanded = targetMenu, onDismissRequest = { targetMenu = false }) {
                            ruleTargets.forEach { tgt ->
                                DropdownMenuItem(
                                    text = { Text(tgt) },
                                    onClick = { targetMenu = false; target = tgt },
                                )
                            }
                        }
                    }
                    if (supportsNoResolve) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                            Text(L("不解析域名"), modifier = Modifier.weight(1f))
                            Switch(checked = noResolve, onCheckedChange = { noResolve = it })
                        }
                    }
                    dialogErr?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = ruleValue.trim().isNotEmpty(),
                    onClick = {
                        val ruleLine = buildString {
                            append(ruleType).append(',').append(ruleValue.trim()).append(',').append(target)
                            if (supportsNoResolve && noResolve) append(",no-resolve")
                        }
                        scope.launch {
                            runCatching {
                                withContext(Dispatchers.IO) {
                                    vm.saveCustomRules(listOf(ruleLine) + customRules)
                                }
                                showAddRule = false
                            }.onFailure { dialogErr = it.message }
                        }
                    },
                ) { Text(L("添加")) }
            },
            dismissButton = {
                TextButton(onClick = { showAddRule = false }) { Text(L("取消")) }
            },
        )
    }

    if (showTextEditor) {
        var bulkText by remember { mutableStateOf(customRules.joinToString("\n")) }
        var dialogErr by remember { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = { showTextEditor = false },
            title = { Text(L("批量编辑")) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        L("每行一条，格式为「类型,值,目标」，越靠前优先级越高。"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = bulkText,
                        onValueChange = { bulkText = it; dialogErr = null },
                        minLines = 8,
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    dialogErr?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val lines = bulkText.lineSequence()
                        .map { it.trim() }
                        .filter { it.isNotEmpty() && !it.startsWith("#") }
                        .toList()
                    scope.launch {
                        runCatching {
                            withContext(Dispatchers.IO) { vm.saveCustomRules(lines) }
                            showTextEditor = false
                        }.onFailure { dialogErr = it.message }
                    }
                }) { Text(L("保存")) }
            },
            dismissButton = {
                TextButton(onClick = { showTextEditor = false }) { Text(L("取消")) }
            },
        )
    }

    if (showNetworkEditor) {
        var netText by remember { mutableStateOf(CustomRules.networkYaml(vm.rootDir)) }
        var problem by remember { mutableStateOf<YAMLProblem?>(null) }
        var dialogErr by remember { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = { showNetworkEditor = false },
            title = { Text(L("全局网络判断")) },
            text = {
                Column(modifier = Modifier.height(340.dp)) {
                    YamlEditorBox(
                        text = netText,
                        onTextChange = { netText = it; dialogErr = null },
                        problem = problem,
                        onProblemChange = { problem = it },
                        modifier = Modifier.fillMaxSize(),
                    )
                    dialogErr?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                TextButton(enabled = problem == null, onClick = {
                    scope.launch {
                        runCatching {
                            withContext(Dispatchers.IO) { CustomRules.saveNetworkYaml(netText, vm.rootDir) }
                            showNetworkEditor = false
                        }.onFailure { dialogErr = it.message }
                    }
                }) { Text(L("保存")) }
            },
            dismissButton = {
                TextButton(onClick = { showNetworkEditor = false }) { Text(L("取消")) }
            },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("自定义规则")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
                actions = {
                    if (customRules.size > 1) {
                        TextButton(onClick = { reorderMode = !reorderMode }) {
                            Text(if (reorderMode) L("完成") else L("编辑"))
                        }
                    }
                    Box {
                        IconButton(onClick = { addMenuOpen = true }) { Icon(Icons.Filled.Add, null) }
                        DropdownMenu(expanded = addMenuOpen, onDismissRequest = { addMenuOpen = false }) {
                            DropdownMenuItem(text = { Text(L("添加规则")) }, onClick = { addMenuOpen = false; showAddRule = true })
                            DropdownMenuItem(text = { Text(L("批量编辑")) }, onClick = { addMenuOpen = false; showTextEditor = true })
                        }
                    }
                },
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
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (active) {
                Button(onClick = { vm.reconnect() }, modifier = Modifier.fillMaxWidth()) {
                    Text(L("重新连接以生效"))
                }
            }

            // Global Network Conditions
            SectionCard {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showNetworkEditor = true }
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Filled.Public, null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(10.dp))
                    Text(L("全局网络判断"), modifier = Modifier.weight(1f))
                }
            }

            // Route Test
            SectionHeader(L("路由测试"))
            SectionCard {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = routeTarget,
                        onValueChange = { routeTarget = it; routeErr = null },
                        placeholder = { Text(L("域名或 IP，如 www.google.com")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        SegmentedButton(
                            selected = routeNetwork == "tcp",
                            onClick = { routeNetwork = "tcp" },
                            shape = SegmentedButtonDefaults.itemShape(0, 2),
                        ) { Text("TCP") }
                        SegmentedButton(
                            selected = routeNetwork == "udp",
                            onClick = { routeNetwork = "udp" },
                            shape = SegmentedButtonDefaults.itemShape(1, 2),
                        ) { Text("UDP") }
                    }
                    Button(
                        enabled = connected && !routeTesting && routeTarget.trim().isNotEmpty(),
                        onClick = {
                            scope.launch {
                                routeTesting = true
                                routeErr = null
                                runCatching { vm.testRoute(routeTarget.trim(), routeNetwork) }
                                    .onSuccess { routeResult = it }
                                    .onFailure { routeErr = it.message }
                                routeTesting = false
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(if (routeTesting) L("检测中…") else L("测试")) }

                    routeResult?.let { res ->
                        RowDivider()
                        val targetDesc = if (res.ip != null && res.ip != res.host) {
                            "${res.host}:${res.port} (${L("解析为 {ip}", mapOf("ip" to res.ip))})"
                        } else {
                            "${res.host}:${res.port}"
                        }
                        LabeledValueRow(L("目标"), targetDesc, monospaced = true)
                        RowDivider()
                        val ruleLabel = res.rule ?: matchedRuleLabel(res.matched)
                        val ruleMeta = buildString {
                            res.index?.let { append(L("第 {index} 条", mapOf("index" to (it + 1)))) }
                            if (res.rule != null && customRules.contains(res.rule)) {
                                append(L(" · 自定义规则"))
                            }
                        }
                        LabeledValueRow(
                            L("匹配规则"),
                            if (ruleMeta.isNotEmpty()) "$ruleLabel\n$ruleMeta" else ruleLabel,
                            monospaced = res.rule != null,
                        )
                        RowDivider()
                        LabeledValueRow(
                            L("出站节点"),
                            if (res.chain.size > 1) "${res.node}\n${res.chain.joinToString(" → ")}" else res.node,
                            valueColor = if (res.node == "REJECT") ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (res.resolvedLocally && res.node != "DIRECT" && res.node != "REJECT") {
                            Text(
                                L("匹配前已在本地解析域名，存在 DNS 泄露"),
                                color = ClyntisColors.DangerRed,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                    routeErr?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
                }
            }
            if (!connected) {
                SectionFooter(L("连接 VPN 后可测试域名或 IP 会匹配哪条规则、从哪个节点出站。"))
            }

            // DNS Leak Test
            SectionHeader(L("DNS 泄露检测"))
            SectionCard {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (!connected) {
                        Text(L("连接 VPN 后可检测。"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    } else {
                        dnsResult?.let { res ->
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(
                                    imageVector = if (res.audit.leaking) Icons.Filled.Warning else Icons.Filled.CheckCircle,
                                    contentDescription = null,
                                    tint = if (res.audit.leaking) ClyntisColors.DangerRed else ClyntisColors.ConnectedGreen,
                                )
                                val banner = when {
                                    res.audit.leaking -> L("配置检查发现 DNS 泄露风险")
                                    res.audit.findings.isEmpty() -> L("配置检查未发现问题")
                                    else -> L("配置检查未发现泄露，但有以下提示")
                                }
                                Text(banner, style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium))
                            }
                            res.audit.findings.forEach { finding ->
                                val (pillLabel, pillColor) = when (finding.level) {
                                    "risk" -> L("泄露") to ClyntisColors.DangerRed
                                    "warning" -> L("注意") to ClyntisColors.WarningOrange
                                    else -> L("提示") to MaterialTheme.colorScheme.onSurfaceVariant
                                }
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    StatusPill(pillLabel, pillColor)
                                    Text(finding.title, style = MaterialTheme.typography.bodySmall)
                                }
                                Text(finding.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                if (finding.items.isNotEmpty()) {
                                    Text(
                                        finding.items.joinToString(", "),
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelSmall,
                                    )
                                }
                            }
                            res.test?.let { t ->
                                RowDivider()
                                LabeledValueRow(
                                    L("出口 IP"),
                                    t.exit.joinToString("\n") { "${it.ip} (${it.country} · ${it.asn})" }.ifEmpty { L("无") },
                                    monospaced = true,
                                )
                                Text(
                                    if (t.node == "DIRECT") {
                                        L("bash.ws 当前经「{node}」（{matched}）访问，结果反映直连时的情况。", mapOf("node" to t.node, "matched" to t.matched))
                                    } else {
                                        L("bash.ws 当前经「{node}」（{matched}）访问。", mapOf("node" to t.node, "matched" to t.matched))
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                val verdictText = when (t.verdict) {
                                    "leak" -> L("存在泄露：本地上游看到了走代理的域名")
                                    "ok" -> L("未发现泄露")
                                    "direct" -> L("直连，无代理路径可检查")
                                    else -> L("无法判断")
                                }
                                LabeledValueRow(
                                    L("应用访问时的解析器"),
                                    verdictText,
                                    valueColor = if (t.verdict == "leak") ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                t.routed.resolvers.forEach { r ->
                                    Text("${r.ip} · ${r.country} · ${r.asn}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                                }
                                LabeledValueRow(L("内核上游 DNS 的解析器"), "${t.local.resolvers.size}")
                                t.local.resolvers.forEach { r ->
                                    Text("${r.ip} · ${r.country} · ${r.asn}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                        Button(
                            enabled = !dnsTesting,
                            onClick = {
                                scope.launch {
                                    dnsTesting = true
                                    dnsErr = null
                                    runCatching { vm.dnsLeak(online = true) }
                                        .onSuccess { dnsResult = it }
                                        .onFailure { dnsErr = it.message }
                                    dnsTesting = false
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(if (dnsTesting) L("检测中…") else L("在线检测")) }
                        dnsErr?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
            SectionFooter(L("配置检查在本地完成；在线检测会向 bash.ws 发送随机域名，并暴露出口和解析器的 IP。"))

            // Custom Rules List
            SectionHeader(L("自定义规则"))
            if (customRules.isEmpty()) {
                SectionCard {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(L("还没有自定义规则"), style = MaterialTheme.typography.bodyLarge)
                        Text(
                            L("自定义规则对所有配置生效，并优先于配置自带的规则。"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            } else {
                SectionCard {
                    customRules.forEachIndexed { idx, rawRule ->
                        if (idx > 0) RowDivider()
                        val parts = parseRule(rawRule)
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = parts?.value ?: rawRule,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                                parts?.let { p ->
                                    val desc = ruleTypeLabel(p.type) + if (p.noResolve) " ${L("· 不解析域名")}" else ""
                                    Text(desc, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                skippedMap[rawRule]?.let { reason ->
                                    Text(
                                        L("{reason}，当前配置下不生效", mapOf("reason" to reason)),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = ClyntisColors.DangerRed,
                                    )
                                }
                            }
                            parts?.let {
                                Text(it.target, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            if (reorderMode) {
                                IconButton(
                                    enabled = idx > 0,
                                    onClick = {
                                        val next = customRules.toMutableList()
                                        val item = next.removeAt(idx)
                                        next.add(idx - 1, item)
                                        scope.launch { runCatching { withContext(Dispatchers.IO) { vm.saveCustomRules(next) } }.onFailure { errMsg = it.message } }
                                    },
                                ) { Icon(Icons.Filled.ArrowUpward, null) }
                                IconButton(
                                    enabled = idx < customRules.lastIndex,
                                    onClick = {
                                        val next = customRules.toMutableList()
                                        val item = next.removeAt(idx)
                                        next.add(idx + 1, item)
                                        scope.launch { runCatching { withContext(Dispatchers.IO) { vm.saveCustomRules(next) } }.onFailure { errMsg = it.message } }
                                    },
                                ) { Icon(Icons.Filled.ArrowDownward, null) }
                            }
                            IconButton(onClick = {
                                val next = customRules.toMutableList().apply { removeAt(idx) }
                                scope.launch { runCatching { withContext(Dispatchers.IO) { vm.saveCustomRules(next) } }.onFailure { errMsg = it.message } }
                            }) {
                                Icon(Icons.Filled.Delete, contentDescription = L("删除"), tint = ClyntisColors.DangerRed)
                            }
                        }
                    }
                }
                SectionFooter(L("越靠前优先级越高；点「编辑」可调整顺序。"))
            }
            errMsg?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
            Spacer(Modifier.height(16.dp))
        }
    }
}
