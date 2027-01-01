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
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.clyntis.android.core.CoreSession
import org.clyntis.android.core.CosTarget
import org.clyntis.android.core.YAMLProblem
import org.clyntis.android.data.Localization
import org.clyntis.android.data.Localization.L
import org.clyntis.android.data.Profile
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.components.ConfigPasswordDialog
import org.clyntis.android.ui.components.LabeledValueRow
import org.clyntis.android.ui.components.NavigationRow
import org.clyntis.android.ui.components.RowDivider
import org.clyntis.android.ui.components.SectionCard
import org.clyntis.android.ui.components.SectionFooter
import org.clyntis.android.ui.components.SectionHeader
import org.clyntis.android.ui.components.YamlEditorBox
import org.clyntis.android.ui.components.copyToClipboard
import org.clyntis.android.ui.components.formatDateTimeShort
import org.clyntis.android.ui.theme.ClyntisColors
import org.clyntis.android.vpn.VpnState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfilesScreen(
    vm: AppViewModel,
    onOpenRules: () -> Unit,
    onOpenOverrides: () -> Unit,
    onOpenAdblock: () -> Unit,
    onOpenMitm: () -> Unit,
    onOpenRewrite: () -> Unit,
    onOpenCosSettings: () -> Unit,
    onOpenProfileDetail: (String) -> Unit,
    onPickFile: () -> Unit,
    onOpenQuickAddNodes: () -> Unit,
    onOpenRemoteImport: () -> Unit,
    onExportEncrypted: (Profile) -> Unit,
    onPublishCos: (Profile) -> Unit,
) {
    val profiles by vm.profiles.collectAsState()
    val selectedId by vm.selectedId.collectAsState()
    val vpnState by vm.vpnState.collectAsState()
    val busy by vm.busy.collectAsState()
    val customRules by vm.customRules.collectAsState()
    val overrides by vm.overrides.collectAsState()
    val autoReconnect by vm.autoReconnect.collectAsState()
    val selectedLanguage by Localization.selectedLanguage.collectAsState()
    val scope = rememberCoroutineScope()

    val active = vpnState != VpnState.DISCONNECTED
    var addMenuExpanded by remember { mutableStateOf(false) }
    var langMenuExpanded by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("配置")) },
                actions = {
                    Box {
                        IconButton(enabled = !busy, onClick = { addMenuExpanded = true }) {
                            Icon(Icons.Filled.Add, contentDescription = null)
                        }
                        DropdownMenu(expanded = addMenuExpanded, onDismissRequest = { addMenuExpanded = false }) {
                            DropdownMenuItem(
                                text = { Text(L("快速添加节点")) },
                                onClick = { addMenuExpanded = false; onOpenQuickAddNodes() },
                            )
                            DropdownMenuItem(
                                text = { Text(L("从文件导入")) },
                                onClick = { addMenuExpanded = false; onPickFile() },
                            )
                            DropdownMenuItem(
                                text = { Text(L("从链接导入")) },
                                onClick = { addMenuExpanded = false; onOpenRemoteImport() },
                            )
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
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            SectionCard {
                NavigationRow(L("自定义规则"), trailing = customRules.size.toString(), onClick = onOpenRules)
                RowDivider()
                NavigationRow(
                    L("覆盖配置文件"),
                    trailing = if (overrides.isEmpty) L("跟随配置") else L("已修改"),
                    onClick = onOpenOverrides,
                )
                RowDivider()
                NavigationRow(
                    L("去广告"),
                    trailing = if (overrides.adblock?.enabled == true) L("已开启") else L("未开启"),
                    onClick = onOpenAdblock,
                )
                RowDivider()
                NavigationRow(
                    L("HTTPS 解密"),
                    trailing = if (overrides.mitm?.enable == true) L("已开启") else L("未开启"),
                    onClick = onOpenMitm,
                )
                RowDivider()
                NavigationRow(
                    L("重写模块"),
                    trailing = if (overrides.rewrite?.enabled == true) L("已开启") else L("未开启"),
                    onClick = onOpenRewrite,
                )
            }
            SectionFooter(L("对所有配置生效，优先于配置文件自身的规则和设置"))

            SectionCard {
                NavigationRow(L("远程发布"), onClick = onOpenCosSettings)
            }
            SectionFooter(L("「发布」把加密后的配置上传到腾讯云 COS"))

            SectionCard {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(L("断开后自动重连"), modifier = Modifier.weight(1f))
                    Switch(checked = autoReconnect, onCheckedChange = { vm.setAutoReconnect(it) })
                }
            }
            SectionFooter(L("VPN 意外断开（异常退出、被系统结束或重启设备）后自动重新连接。在 App 内手动断开不会触发。"))

            SectionCard {
                val langLabel = when (selectedLanguage) {
                    "zh" -> "中文"
                    "en" -> "English"
                    else -> L("跟随系统")
                }
                Box {
                    NavigationRow(L("语言"), trailing = langLabel) {
                        langMenuExpanded = true
                    }
                    DropdownMenu(expanded = langMenuExpanded, onDismissRequest = { langMenuExpanded = false }) {
                        DropdownMenuItem(
                            text = { Text(L("跟随系统")) },
                            onClick = { langMenuExpanded = false; Localization.setLanguage("system") },
                        )
                        DropdownMenuItem(
                            text = { Text("中文") },
                            onClick = { langMenuExpanded = false; Localization.setLanguage("zh") },
                        )
                        DropdownMenuItem(
                            text = { Text("English") },
                            onClick = { langMenuExpanded = false; Localization.setLanguage("en") },
                        )
                    }
                }
            }

            SectionHeader(L("配置"))
            if (profiles.isEmpty()) {
                SectionCard {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(L("还没有配置"), style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(6.dp))
                        Text(
                            L("点右上角 + 粘贴节点链接自动分流，或导入 Clash YAML 文件 / 链接"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            } else {
                SectionCard {
                    profiles.forEachIndexed { idx, profile ->
                        if (idx > 0) RowDivider()
                        var menuOpen by remember { mutableStateOf(false) }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !active && !busy) { vm.selectProfile(profile.id) }
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        profile.name,
                                        style = MaterialTheme.typography.bodyLarge,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    if (profile.id == selectedId) {
                                        Spacer(Modifier.width(6.dp))
                                        Icon(
                                            Icons.Filled.Check,
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                }
                                Text(
                                    "${profile.sourceHost ?: L("本地文件")} · ${formatDateTimeShort(profile.createdAt)}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(onClick = { onOpenProfileDetail(profile.id) }) {
                                Icon(Icons.Filled.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            }
                            Box {
                                IconButton(onClick = { menuOpen = true }) {
                                    Icon(Icons.Filled.MoreVert, contentDescription = null)
                                }
                                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                                    DropdownMenuItem(
                                        text = { Text(L("加密导出")) },
                                        leadingIcon = { Icon(Icons.Filled.Lock, null) },
                                        onClick = { menuOpen = false; onExportEncrypted(profile) },
                                    )
                                    DropdownMenuItem(
                                        text = { Text(L("发布到 COS")) },
                                        leadingIcon = { Icon(Icons.Filled.CloudUpload, null) },
                                        onClick = { menuOpen = false; onPublishCos(profile) },
                                    )
                                    DropdownMenuItem(
                                        text = { Text(L("删除"), color = ClyntisColors.DangerRed) },
                                        leadingIcon = { Icon(Icons.Filled.Delete, null, tint = ClyntisColors.DangerRed) },
                                        enabled = !active && !busy,
                                        onClick = {
                                            menuOpen = false
                                            scope.launch { vm.removeProfile(profile) }
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
                if (active) {
                    SectionFooter(L("断开后才能切换或删除配置"))
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileDetailScreen(
    vm: AppViewModel,
    profileId: String,
    onBack: () -> Unit,
    onOpenNodes: (String) -> Unit,
    onOpenEditor: (String) -> Unit,
    onExportEncrypted: (Profile) -> Unit,
    onPublishCos: (Profile) -> Unit,
) {
    val profiles by vm.profiles.collectAsState()
    val selectedId by vm.selectedId.collectAsState()
    val vpnState by vm.vpnState.collectAsState()
    val busy by vm.busy.collectAsState()
    val scope = rememberCoroutineScope()

    val profile = profiles.firstOrNull { it.id == profileId }
    val active = vpnState != VpnState.DISCONNECTED
    val inUse = active && selectedId == profileId

    var nameText by remember(profile?.id) { mutableStateOf(profile?.name ?: "") }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var errMsg by remember { mutableStateOf<String?>(null) }
    var updating by remember { mutableStateOf(false) }
    var askingPassword by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }

    if (profile == null) {
        LaunchedEffect(Unit) { onBack() }
        return
    }

    if (askingPassword) {
        ConfigPasswordDialog(
            title = L("从链接更新"),
            message = L("此链接的配置已加密，输入密码后更新。"),
            confirmActionLabel = L("更新"),
            onDismiss = { askingPassword = false },
            onConfirm = { pw ->
                var fail: String? = null
                runCatching {
                    vm.updateFromSource(profile, pw)
                    statusMsg = L("已从链接更新")
                    askingPassword = false
                }.onFailure { fail = it.message }
                fail
            },
        )
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(L("删除「{name}」？", mapOf("name" to profile.name))) },
            text = { Text(L("配置及其路由资源将从本机删除。")) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = false
                    scope.launch {
                        vm.removeProfile(profile)
                        onBack()
                    }
                }) { Text(L("删除"), color = ClyntisColors.DangerRed) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) { Text(L("取消")) }
            },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(profile.name) },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) }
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
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = nameText,
                        onValueChange = { nameText = it; errMsg = null },
                        label = { Text(L("名称")) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        enabled = nameText.trim() != profile.name,
                        onClick = {
                            scope.launch {
                                runCatching {
                                    vm.renameProfile(profile, nameText)
                                    statusMsg = L("已保存")
                                }.onFailure {
                                    errMsg = it.message
                                    nameText = profile.name
                                }
                            }
                        },
                    ) { Text(L("保存")) }
                }
            }

            SectionCard {
                LabeledValueRow(L("来源"), profile.sourceHost ?: L("本地文件"))
                if (profile.encrypted == true) {
                    RowDivider()
                    LabeledValueRow(L("内容"), L("已加密"))
                }
                RowDivider()
                LabeledValueRow(L("导入时间"), formatDateTimeShort(profile.createdAt))
                profile.updatedAt?.let { updatedAt ->
                    RowDivider()
                    LabeledValueRow(L("更新时间"), formatDateTimeShort(updatedAt))
                }
            }

            SectionCard {
                NavigationRow(L("节点与自动分流")) { onOpenNodes(profile.id) }
                RowDivider()
                NavigationRow(L("查看与编辑配置")) { onOpenEditor(profile.id) }
                if (profile.source != null) {
                    RowDivider()
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !updating) {
                                errMsg = null
                                statusMsg = null
                                if (profile.encrypted == true) {
                                    askingPassword = true
                                } else {
                                    scope.launch {
                                        updating = true
                                        runCatching {
                                            vm.updateFromSource(profile, null)
                                            statusMsg = L("已从链接更新")
                                        }.onFailure { errMsg = it.message }
                                        updating = false
                                    }
                                }
                            }
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(L("从链接更新"), modifier = Modifier.weight(1f), color = MaterialTheme.colorScheme.primary)
                        if (updating) CircularProgressIndicator(modifier = Modifier.height(18.dp))
                    }
                }
                RowDivider()
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = selectedId != profile.id && !active && !busy) {
                            vm.selectProfile(profile.id)
                        }
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                ) {
                    Text(
                        L("使用此配置"),
                        color = if (selectedId == profile.id || active || busy) {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        } else {
                            MaterialTheme.colorScheme.primary
                        },
                    )
                }
                RowDivider()
                NavigationRow(L("加密导出")) { onExportEncrypted(profile) }
                RowDivider()
                NavigationRow(L("发布到 COS")) { onPublishCos(profile) }
            }
            if (inUse) {
                SectionFooter(L("连接中修改的内容会在重新连接后生效"))
            }

            statusMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            errMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = ClyntisColors.DangerRed) }

            Button(
                onClick = { confirmDelete = true },
                enabled = !inUse && !busy,
                colors = ButtonDefaults.buttonColors(containerColor = ClyntisColors.DangerRed),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(L("删除配置"))
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConfigEditorScreen(
    vm: AppViewModel,
    profileId: String,
    onBack: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var original by remember { mutableStateOf("") }
    var text by remember { mutableStateOf("") }
    var loaded by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<YAMLProblem?>(null) }
    var saveError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(profileId) {
        runCatching { vm.configurationText(profileId) }
            .onSuccess {
                original = it
                text = it
                loaded = true
            }
            .onFailure { saveError = it.message }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("配置内容")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
                actions = {
                    val canSave = loaded && !saving && text != original && problem == null
                    TextButton(
                        enabled = canSave,
                        onClick = {
                            scope.launch {
                                saving = true
                                saveError = null
                                runCatching {
                                    vm.saveConfiguration(text, profileId)
                                    original = text
                                    saved = true
                                }.onFailure { saveError = it.message }
                                saving = false
                            }
                        },
                    ) {
                        if (saving) {
                            CircularProgressIndicator(modifier = Modifier.height(16.dp))
                        } else if (saved && text == original) {
                            Text(L("已保存"))
                        } else {
                            Text(L("保存"))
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
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            saveError?.let {
                Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall)
            }
            YamlEditorBox(
                text = text,
                onTextChange = { text = it; saved = false; saveError = null },
                problem = problem,
                onProblemChange = { problem = it },
                modifier = Modifier.fillMaxSize(),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RemoteImportScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var url by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var errMsg by remember { mutableStateOf<String?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("从链接导入")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
                actions = {
                    TextButton(
                        enabled = !working && url.trim().isNotEmpty(),
                        onClick = {
                            scope.launch {
                                working = true
                                errMsg = null
                                runCatching {
                                    vm.importFromUrl(url, name.takeIf { it.isNotBlank() }, password.takeIf { it.isNotEmpty() })
                                    onBack()
                                }.onFailure { errMsg = it.message }
                                working = false
                            }
                        },
                    ) {
                        Text(if (working) L("正在导入…") else L("导入"))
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
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SectionCard {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = url,
                        onValueChange = { url = it; errMsg = null },
                        label = { Text(L("配置链接")) },
                        placeholder = { Text("https://...") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("${L("名称")} (${L("可选")})") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it; errMsg = null },
                        label = { Text("${L("解密密码")} (${L("可选")})") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text(
                        L("仅用于加密配置，不会保存"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            errMsg?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CosSettingsScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
) {
    val existing = remember { vm.cosStore.loadCredentials() }
    var secretId by remember { mutableStateOf(existing?.secretId ?: "") }
    var secretKey by remember { mutableStateOf("") }
    var hasSaved by remember { mutableStateOf(existing != null) }
    var errMsg by remember { mutableStateOf<String?>(null) }
    var savedMsg by remember { mutableStateOf<String?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("远程发布")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SectionHeader(L("腾讯云 COS"))
            SectionCard {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = secretId,
                        onValueChange = { secretId = it; errMsg = null; savedMsg = null },
                        label = { Text("SecretId") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = secretKey,
                        onValueChange = { secretKey = it; errMsg = null; savedMsg = null },
                        label = {
                            Text(
                                if (hasSaved) L("SecretKey（已保存，留空则不修改）") else "SecretKey",
                            )
                        },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            enabled = secretId.trim().isNotEmpty(),
                            onClick = {
                                if (!hasSaved && secretKey.trim().isEmpty()) {
                                    errMsg = L("请填写 SecretKey。")
                                    return@Button
                                }
                                vm.cosStore.saveCredentials(secretId, secretKey)
                                hasSaved = vm.cosStore.hasSavedCredentials()
                                secretKey = ""
                                savedMsg = L("已保存")
                            },
                        ) { Text(L("保存")) }
                        if (hasSaved) {
                            OutlinedButton(
                                onClick = {
                                    vm.cosStore.deleteCredentials()
                                    secretId = ""
                                    secretKey = ""
                                    hasSaved = false
                                },
                            ) { Text(L("删除密钥"), color = ClyntisColors.DangerRed) }
                        }
                    }
                }
            }
            SectionFooter(L("建议使用只授予该存储桶 PutObject 权限的子用户密钥。密钥只经过本机 Keystore 加密存储。"))
            savedMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = ClyntisColors.ConnectedGreen) }
            errMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = ClyntisColors.DangerRed) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CosPublishScreen(
    vm: AppViewModel,
    profile: Profile,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val savedTarget = remember(profile.id) {
        vm.cosStore.loadTarget(profile.id)
            ?: profile.source?.let { runCatching { CoreSession.cosTarget(it) }.getOrNull() }
    }
    var bucket by remember { mutableStateOf(savedTarget?.bucket ?: "") }
    var region by remember { mutableStateOf(savedTarget?.region ?: "") }
    var key by remember { mutableStateOf(savedTarget?.key ?: "") }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var publishedUrl by remember { mutableStateOf<String?>(null) }
    var errMsg by remember { mutableStateOf<String?>(null) }

    val hasCreds = vm.cosStore.hasSavedCredentials()
    val mismatch = confirmPassword.isNotEmpty() && password != confirmPassword
    val canPublish = hasCreds && !working &&
        bucket.isNotBlank() && region.isNotBlank() && key.isNotBlank() &&
        password.isNotEmpty() && password == confirmPassword

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("发布到 COS")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
                actions = {
                    TextButton(
                        enabled = canPublish,
                        onClick = {
                            scope.launch {
                                working = true
                                errMsg = null
                                val target = CosTarget(bucket.trim(), region.trim(), key.trim())
                                runCatching {
                                    vm.publishToCos(profile.id, target, password)
                                    publishedUrl = target.url
                                }.onFailure { errMsg = it.message }
                                working = false
                            }
                        },
                    ) { Text(L("发布")) }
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
            if (!hasCreds) {
                Text(L("尚未保存 COS 密钥。"), color = ClyntisColors.WarningOrange)
            }
            SectionCard {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = bucket,
                        onValueChange = { bucket = it },
                        label = { Text(L("存储桶，如 examplebucket-1250000000")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = region,
                        onValueChange = { region = it },
                        label = { Text(L("地域，如 ap-shanghai")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = key,
                        onValueChange = { key = it },
                        label = { Text(L("文件路径，如 config/home.txt")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text(L("加密密码")) },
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
                        isError = mismatch,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (mismatch) {
                        Text(L("两次输入的密码不一致"), color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            SectionFooter(L("加密后上传并覆盖同名文件，订阅了该地址的设备下次更新即拿到新配置。"))
            publishedUrl?.let { url ->
                SectionCard {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(L("已发布"), color = ClyntisColors.ConnectedGreen, style = MaterialTheme.typography.labelLarge)
                        Text(url, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        TextButton(onClick = { copyToClipboard(context, "COS URL", url, L("已复制")) }) {
                            Text(L("复制链接"))
                        }
                    }
                }
            }
            errMsg?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
        }
    }
}
