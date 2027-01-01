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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.clyntis.android.core.NodesImportResult
import org.clyntis.android.core.ProfileNodes
import org.clyntis.android.core.TailscaleNodeInput
import org.clyntis.android.data.Localization.L
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.components.NavigationRow
import org.clyntis.android.ui.components.RowDivider
import org.clyntis.android.ui.components.SectionCard
import org.clyntis.android.ui.components.SectionFooter
import org.clyntis.android.ui.components.SectionHeader
import org.clyntis.android.ui.components.copyToClipboard
import org.clyntis.android.ui.components.readClipboardText
import org.clyntis.android.ui.components.shareText
import org.clyntis.android.ui.theme.ClyntisColors

private fun isV2EncryptedLinks(raw: String): Boolean {
    val compact = raw.filterNot { it.isWhitespace() }
    return compact.length >= 24 && !raw.contains("://") && compact.startsWith("Q0xZTlRJ")
}

private fun needsPasswordField(raw: String): Boolean {
    val trimmed = raw.trim()
    return trimmed.isNotEmpty() && !trimmed.contains("://")
}

@Composable
private fun TailscaleNodeFields(
    name: String,
    onNameChange: (String) -> Unit,
    authKey: String,
    onAuthKeyChange: (String) -> Unit,
    exitNode: String,
    onExitNodeChange: (String) -> Unit,
    acceptRoutes: Boolean,
    onAcceptRoutesChange: (Boolean) -> Unit,
    ephemeral: Boolean,
    onEphemeralChange: (Boolean) -> Unit,
    hostname: String,
    onHostnameChange: (String) -> Unit,
    controlUrl: String,
    onControlUrlChange: (String) -> Unit,
    dialerTargets: List<String> = emptyList(),
    dialerProxy: String = "",
    onDialerProxyChange: ((String) -> Unit)? = null,
) {
    var advancedExpanded by remember { mutableStateOf(false) }

    SectionCard {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedTextField(
                value = name,
                onValueChange = onNameChange,
                label = { Text(L("节点名称（可选）")) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = authKey,
                onValueChange = onAuthKeyChange,
                label = { Text(L("Auth Key（tskey-auth-...）")) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = exitNode,
                onValueChange = onExitNodeChange,
                label = { Text(L("出口节点（可选，留空仅访问 Tailnet）")) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            if (dialerTargets.isNotEmpty() && onDialerProxyChange != null) {
                var expanded by remember { mutableStateOf(false) }
                Box {
                    NavigationRow(
                        title = L("前置代理"),
                        trailing = dialerProxy.ifEmpty { L("直连（不使用代理）") },
                        onClick = { expanded = true },
                    )
                    DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                        DropdownMenuItem(
                            text = { Text(L("直连（不使用代理）")) },
                            onClick = { expanded = false; onDialerProxyChange("") },
                        )
                        dialerTargets.forEach { target ->
                            DropdownMenuItem(
                                text = { Text(target) },
                                onClick = { expanded = false; onDialerProxyChange(target) },
                            )
                        }
                    }
                }
            }

            TextButton(onClick = { advancedExpanded = !advancedExpanded }) {
                Text(L("高级选项"))
            }

            if (advancedExpanded) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text(L("接收子网路由"), modifier = Modifier.weight(1f))
                    Switch(checked = acceptRoutes, onCheckedChange = onAcceptRoutesChange)
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text(L("临时节点"), modifier = Modifier.weight(1f))
                    Switch(checked = ephemeral, onCheckedChange = onEphemeralChange)
                }
                OutlinedTextField(
                    value = hostname,
                    onValueChange = onHostnameChange,
                    label = { Text(L("设备主机名（可选）")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = controlUrl,
                    onValueChange = onControlUrlChange,
                    label = { Text(L("控制服务器 URL（可选）")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QuickAddNodesScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var sourceType by remember { mutableStateOf("links") } // "links" | "tailscale"
    var links by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var profileName by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("whitelist") }

    // Tailscale fields
    var tsName by remember { mutableStateOf("") }
    var tsAuthKey by remember { mutableStateOf("") }
    var tsExitNode by remember { mutableStateOf("") }
    var tsAcceptRoutes by remember { mutableStateOf(true) }
    var tsEphemeral by remember { mutableStateOf(false) }
    var tsHostname by remember { mutableStateOf("") }
    var tsControlUrl by remember { mutableStateOf("") }

    var working by remember { mutableStateOf(false) }
    var errMsg by remember { mutableStateOf<String?>(null) }
    var skippedResult by remember { mutableStateOf<NodesImportResult?>(null) }

    skippedResult?.let { res ->
        AlertDialog(
            onDismissRequest = { skippedResult = null; onBack() },
            title = { Text(L("部分链接已跳过")) },
            text = {
                Text(
                    L(
                        "已导入 {count} 个节点，跳过 {skipped} 条不支持或无效的链接。",
                        mapOf("count" to res.nodes.size, "skipped" to res.skipped.size),
                    ),
                )
            },
            confirmButton = {
                TextButton(onClick = { skippedResult = null; onBack() }) { Text(L("知道了")) }
            },
        )
    }

    val showPassword = sourceType == "links" && needsPasswordField(links)
    val requirePassword = showPassword && isV2EncryptedLinks(links)
    val canSubmit = !working && when (sourceType) {
        "links" -> links.trim().isNotEmpty() && (!requirePassword || password.isNotEmpty())
        else -> tsAuthKey.trim().isNotEmpty()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("快速添加节点")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
                actions = {
                    TextButton(
                        enabled = canSubmit,
                        onClick = {
                            scope.launch {
                                working = true
                                errMsg = null
                                runCatching {
                                    if (sourceType == "links") {
                                        val res = vm.importNodeLinks(links, mode, profileName.take(100), password.takeIf { showPassword })
                                        if (res.skipped.isNotEmpty()) skippedResult = res else onBack()
                                    } else {
                                        val input = TailscaleNodeInput(
                                            name = tsName.trim(),
                                            authKey = tsAuthKey.trim(),
                                            controlUrl = tsControlUrl.trim().takeIf { it.isNotEmpty() },
                                            hostname = tsHostname.trim().takeIf { it.isNotEmpty() },
                                            exitNode = tsExitNode.trim().takeIf { it.isNotEmpty() },
                                            acceptRoutes = tsAcceptRoutes,
                                            ephemeral = tsEphemeral,
                                        )
                                        vm.importTailscaleNode(input, mode, profileName.take(100))
                                        onBack()
                                    }
                                }.onFailure { errMsg = it.message }
                                working = false
                            }
                        },
                    ) { Text(L("导入")) }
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
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = sourceType == "links",
                    onClick = { sourceType = "links"; errMsg = null },
                    shape = SegmentedButtonDefaults.itemShape(0, 2),
                ) { Text(L("节点链接")) }
                SegmentedButton(
                    selected = sourceType == "tailscale",
                    onClick = { sourceType = "tailscale"; errMsg = null },
                    shape = SegmentedButtonDefaults.itemShape(1, 2),
                ) { Text("Tailscale") }
            }

            if (sourceType == "links") {
                SectionCard {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = links,
                            onValueChange = { links = it; errMsg = null },
                            label = { Text(L("节点链接")) },
                            placeholder = { Text("vless://...\nhysteria2://...") },
                            minLines = 5,
                            textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                            keyboardOptions = KeyboardOptions(
                                capitalization = KeyboardCapitalization.None,
                                autoCorrectEnabled = false,
                                keyboardType = KeyboardType.Ascii,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedButton(onClick = { readClipboardText(context)?.let { links = it } }) {
                            Text(L("从剪贴板粘贴"))
                        }
                        if (showPassword) {
                            OutlinedTextField(
                                value = password,
                                onValueChange = { password = it },
                                label = { Text(if (requirePassword) L("解密密码") else L("解密密码（可选）")) },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Text(
                                text = if (requirePassword) L("检测到加密节点链接，请输入密码解密。") else L("未加密的 Base64 订阅可留空。"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            } else {
                TailscaleNodeFields(
                    name = tsName, onNameChange = { tsName = it },
                    authKey = tsAuthKey, onAuthKeyChange = { tsAuthKey = it },
                    exitNode = tsExitNode, onExitNodeChange = { tsExitNode = it },
                    acceptRoutes = tsAcceptRoutes, onAcceptRoutesChange = { tsAcceptRoutes = it },
                    ephemeral = tsEphemeral, onEphemeralChange = { tsEphemeral = it },
                    hostname = tsHostname, onHostnameChange = { tsHostname = it },
                    controlUrl = tsControlUrl, onControlUrlChange = { tsControlUrl = it },
                )
            }

            SectionCard {
                OutlinedTextField(
                    value = profileName,
                    onValueChange = { profileName = it.take(100) },
                    label = { Text(L("名称")) },
                    placeholder = { Text(L("留空则使用首个节点名称")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().padding(14.dp),
                )
            }

            if (sourceType == "links" || tsExitNode.trim().isNotEmpty()) {
                SectionCard {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(L("自动分流模式"), style = MaterialTheme.typography.labelLarge)
                        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                            SegmentedButton(
                                selected = mode == "whitelist",
                                onClick = { mode = "whitelist" },
                                shape = SegmentedButtonDefaults.itemShape(0, 2),
                            ) { Text(L("白名单（推荐）")) }
                            SegmentedButton(
                                selected = mode == "blacklist",
                                onClick = { mode = "blacklist" },
                                shape = SegmentedButtonDefaults.itemShape(1, 2),
                            ) { Text(L("黑名单")) }
                        }
                    }
                }
                SectionFooter(
                    if (mode == "whitelist") L("国内与局域网直连，其余流量全部走代理，无需手写规则。")
                    else L("仅海外站点列表走代理，其余流量默认直连，更省代理流量。"),
                )
            } else {
                SectionFooter(L("未填写出口节点时，仅 100.64.0.0/10 与 *.ts.net 流量走 Tailscale，其余流量直连。"))
            }

            errMsg?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileNodesScreen(
    vm: AppViewModel,
    profileId: String,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val busy by vm.busy.collectAsState()
    val scope = rememberCoroutineScope()

    var info by remember { mutableStateOf<ProfileNodes?>(null) }
    var working by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var errMsg by remember { mutableStateOf<String?>(null) }
    var showAddLinks by remember { mutableStateOf(false) }
    var showAddTailscale by remember { mutableStateOf(false) }
    var showExportLinks by remember { mutableStateOf(false) }

    suspend fun refresh() {
        runCatching { vm.profileNodes(profileId) }
            .onSuccess { info = it }
            .onFailure { errMsg = it.message }
    }

    LaunchedEffect(profileId) { refresh() }

    if (showAddLinks) {
        var linksText by remember { mutableStateOf("") }
        var password by remember { mutableStateOf("") }
        var dialogErr by remember { mutableStateOf<String?>(null) }
        var adding by remember { mutableStateOf(false) }
        val showPw = needsPasswordField(linksText)
        val reqPw = showPw && isV2EncryptedLinks(linksText)
        AlertDialog(
            onDismissRequest = { if (!adding) showAddLinks = false },
            title = { Text(L("添加节点链接")) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = linksText,
                        onValueChange = { linksText = it; dialogErr = null },
                        minLines = 4,
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    TextButton(onClick = { readClipboardText(context)?.let { linksText = it } }) {
                        Text(L("从剪贴板粘贴"))
                    }
                    if (showPw) {
                        OutlinedTextField(
                            value = password,
                            onValueChange = { password = it },
                            label = { Text(if (reqPw) L("解密密码") else L("解密密码（可选）")) },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    dialogErr?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !adding && linksText.trim().isNotEmpty() && (!reqPw || password.isNotEmpty()),
                    onClick = {
                        scope.launch {
                            adding = true
                            runCatching {
                                val res = vm.addNodeLinks(profileId, linksText, password.takeIf { showPw })
                                statusMsg = if (res.skipped.isNotEmpty()) {
                                    L("已添加 {count} 个节点，跳过 {skipped} 条", mapOf("count" to res.nodes.size, "skipped" to res.skipped.size))
                                } else {
                                    L("已添加 {count} 个节点", mapOf("count" to res.nodes.size))
                                }
                                showAddLinks = false
                                refresh()
                            }.onFailure { dialogErr = it.message }
                            adding = false
                        }
                    },
                ) { Text(L("添加")) }
            },
            dismissButton = {
                TextButton(enabled = !adding, onClick = { showAddLinks = false }) { Text(L("取消")) }
            },
        )
    }

    if (showAddTailscale) {
        var name by remember { mutableStateOf("") }
        var authKey by remember { mutableStateOf("") }
        var exitNode by remember { mutableStateOf("") }
        var acceptRoutes by remember { mutableStateOf(true) }
        var ephemeral by remember { mutableStateOf(false) }
        var hostname by remember { mutableStateOf("") }
        var controlUrl by remember { mutableStateOf("") }
        var dialer by remember { mutableStateOf("") }
        var dialogErr by remember { mutableStateOf<String?>(null) }
        var adding by remember { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { if (!adding) showAddTailscale = false },
            title = { Text(L("添加 Tailscale 节点")) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TailscaleNodeFields(
                        name = name, onNameChange = { name = it },
                        authKey = authKey, onAuthKeyChange = { authKey = it },
                        exitNode = exitNode, onExitNodeChange = { exitNode = it },
                        acceptRoutes = acceptRoutes, onAcceptRoutesChange = { acceptRoutes = it },
                        ephemeral = ephemeral, onEphemeralChange = { ephemeral = it },
                        hostname = hostname, onHostnameChange = { hostname = it },
                        controlUrl = controlUrl, onControlUrlChange = { controlUrl = it },
                        dialerTargets = info?.dialerTargets.orEmpty(),
                        dialerProxy = dialer,
                        onDialerProxyChange = { dialer = it },
                    )
                    dialogErr?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !adding && authKey.trim().isNotEmpty(),
                    onClick = {
                        scope.launch {
                            adding = true
                            runCatching {
                                vm.addTailscaleNode(
                                    profileId,
                                    TailscaleNodeInput(
                                        name = name.trim(),
                                        authKey = authKey.trim(),
                                        controlUrl = controlUrl.trim().takeIf { it.isNotEmpty() },
                                        hostname = hostname.trim().takeIf { it.isNotEmpty() },
                                        exitNode = exitNode.trim().takeIf { it.isNotEmpty() },
                                        acceptRoutes = acceptRoutes,
                                        ephemeral = ephemeral,
                                        dialerProxy = dialer.takeIf { it.isNotEmpty() },
                                    ),
                                )
                                statusMsg = L("已添加 Tailscale 节点")
                                showAddTailscale = false
                                refresh()
                            }.onFailure { dialogErr = it.message }
                            adding = false
                        }
                    },
                ) { Text(L("添加")) }
            },
            dismissButton = {
                TextButton(enabled = !adding, onClick = { showAddTailscale = false }) { Text(L("取消")) }
            },
        )
    }

    if (showExportLinks) {
        ExportNodeLinksDialog(vm = vm, profileId = profileId, onDismiss = { showExportLinks = false })
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("节点与自动分流")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        val current = info
        if (current == null) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                if (errMsg != null) Text(errMsg!!, color = ClyntisColors.DangerRed) else CircularProgressIndicator()
            }
            return@Scaffold
        }

        val lockLastDelete = (current.isAuto || current.nodes.all { it.kind == "tailscale" }) && current.nodes.size <= 1
        val canExport = current.nodes.any { it.kind == "vless" || it.kind == "hysteria2" }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (current.isAuto) {
                SectionCard {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(L("自动分流模式"), style = MaterialTheme.typography.labelLarge)
                        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                            SegmentedButton(
                                selected = current.autoRouting == "whitelist",
                                onClick = {
                                    scope.launch {
                                        working = true
                                        runCatching {
                                            vm.updateProfileNodes(profileId, emptyList(), "whitelist")
                                            statusMsg = L("分流模式已更新")
                                            refresh()
                                        }.onFailure { errMsg = it.message }
                                        working = false
                                    }
                                },
                                shape = SegmentedButtonDefaults.itemShape(0, 2),
                            ) { Text(L("白名单（推荐）")) }
                            SegmentedButton(
                                selected = current.autoRouting == "blacklist",
                                onClick = {
                                    scope.launch {
                                        working = true
                                        runCatching {
                                            vm.updateProfileNodes(profileId, emptyList(), "blacklist")
                                            statusMsg = L("分流模式已更新")
                                            refresh()
                                        }.onFailure { errMsg = it.message }
                                        working = false
                                    }
                                },
                                shape = SegmentedButtonDefaults.itemShape(1, 2),
                            ) { Text(L("黑名单")) }
                        }
                    }
                }
            } else {
                SectionFooter(L("此配置已定义自定义 rules，自动分流模式不会生效。"))
            }

            SectionHeader(L("节点列表"))
            SectionCard {
                current.nodes.forEachIndexed { idx, node ->
                    if (idx > 0) RowDivider()
                    val serverDesc = when {
                        node.server.isEmpty() -> node.kind
                        node.port == 0 -> "${node.kind} · ${node.server}"
                        else -> "${node.kind} · ${node.server}:${node.port}"
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(node.name, style = MaterialTheme.typography.bodyLarge)
                            Text(serverDesc, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        IconButton(
                            enabled = !working && !busy && !lockLastDelete,
                            onClick = {
                                scope.launch {
                                    working = true
                                    runCatching {
                                        vm.updateProfileNodes(profileId, listOf(node.name), null)
                                        statusMsg = L("节点已移除")
                                        refresh()
                                    }.onFailure { errMsg = it.message }
                                    working = false
                                }
                            },
                        ) {
                            Icon(
                                Icons.Filled.Delete,
                                contentDescription = L("删除"),
                                tint = if (!working && !busy && !lockLastDelete) ClyntisColors.DangerRed else MaterialTheme.colorScheme.surfaceVariant,
                            )
                        }
                    }
                }
            }

            SectionCard {
                NavigationRow(L("添加节点链接")) { showAddLinks = true }
                RowDivider()
                NavigationRow(L("添加 Tailscale 节点")) { showAddTailscale = true }
                if (canExport) {
                    RowDivider()
                    NavigationRow(L("导出节点链接")) { showExportLinks = true }
                }
            }

            statusMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = ClyntisColors.ConnectedGreen) }
            errMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = ClyntisColors.DangerRed) }
        }
    }
}

@Composable
private fun ExportNodeLinksDialog(
    vm: AppViewModel,
    profileId: String,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var encrypt by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var exportedText by remember { mutableStateOf("") }
    var exportedCount by remember { mutableStateOf(0) }
    var errMsg by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(encrypt) {
        if (!encrypt) {
            runCatching { vm.exportNodeLinks(profileId, null) }
                .onSuccess { exportedText = it.text; exportedCount = it.count; errMsg = null }
                .onFailure { errMsg = it.message }
        } else {
            exportedText = ""
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(L("导出节点链接")) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text(L("使用密码加密"), modifier = Modifier.weight(1f))
                    Switch(checked = encrypt, onCheckedChange = { encrypt = it })
                }
                if (encrypt) {
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text(L("密码")) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it },
                        label = { Text(L("确认密码")) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        isError = confirmPassword.isNotEmpty() && password != confirmPassword,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        enabled = password.isNotEmpty() && password == confirmPassword,
                        onClick = {
                            scope.launch {
                                runCatching {
                                    val res = vm.exportNodeLinks(profileId, password)
                                    exportedText = res.text
                                    exportedCount = res.count
                                    copyToClipboard(context, "Clyntis Nodes", res.text, L("已复制加密节点链接"))
                                }.onFailure { errMsg = it.message }
                            }
                        },
                    ) { Text(L("生成并复制加密链接")) }
                    Text(
                        L("加密后的链接可直接粘贴到「快速添加节点」或「添加节点链接」中，输入密码即可解密导入。"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (exportedText.isNotEmpty()) {
                    OutlinedTextField(
                        value = exportedText,
                        onValueChange = {},
                        readOnly = true,
                        maxLines = 6,
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 11.sp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = {
                            copyToClipboard(
                                context,
                                "Clyntis Nodes",
                                exportedText,
                                L("已复制 {count} 个节点链接", mapOf("count" to exportedCount)),
                            )
                        }) { Text(L("复制链接")) }
                        TextButton(onClick = {
                            shareText(context, L("导出节点链接"), exportedText)
                        }) { Text(L("分享")) }
                    }
                }
                errMsg?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(L("完成")) }
        },
    )
}
