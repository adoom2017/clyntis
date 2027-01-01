package org.clyntis.android.ui

import android.content.Intent
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Public
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import org.clyntis.android.core.RequestEntry
import org.clyntis.android.data.Localization
import org.clyntis.android.data.Localization.L
import org.clyntis.android.data.Profile
import org.clyntis.android.ui.components.ConfigPasswordDialog
import org.clyntis.android.ui.screens.AdblockScreen
import org.clyntis.android.ui.screens.ConfigEditorScreen
import org.clyntis.android.ui.screens.ConnectionScreen
import org.clyntis.android.ui.screens.ConnectionsScreen
import org.clyntis.android.ui.screens.CosPublishScreen
import org.clyntis.android.ui.screens.CosSettingsScreen
import org.clyntis.android.ui.screens.LogScreen
import org.clyntis.android.ui.screens.MitmScreen
import org.clyntis.android.ui.screens.NodeDetailScreen
import org.clyntis.android.ui.screens.NodesScreen
import org.clyntis.android.ui.screens.OverridesScreen
import org.clyntis.android.ui.screens.ProfileDetailScreen
import org.clyntis.android.ui.screens.ProfileNodesScreen
import org.clyntis.android.ui.screens.ProfilesScreen
import org.clyntis.android.ui.screens.QuickAddNodesScreen
import org.clyntis.android.ui.screens.RemoteImportScreen
import org.clyntis.android.ui.screens.RequestDetailScreen
import org.clyntis.android.ui.screens.RequestFilter
import org.clyntis.android.ui.screens.RequestsScreen
import org.clyntis.android.ui.screens.RewriteScreen
import org.clyntis.android.ui.screens.RulesScreen
import org.clyntis.android.ui.screens.TrafficDetailsScreen
import org.clyntis.android.vpn.VpnState

private sealed interface Route {
    data object Home : Route
    data object TrafficDetails : Route
    data object Connections : Route
    data class Adblock(val returnToRequests: Boolean = false) : Route
    data class Requests(val initialFilter: RequestFilter = RequestFilter.ALL) : Route
    data class RequestDetail(val entry: RequestEntry, val currentGeneration: Boolean) : Route
    data object Mitm : Route
    data object Rules : Route
    data object Overrides : Route
    data object Rewrite : Route
    data object CosSettings : Route
    data class ProfileDetail(val id: String) : Route
    data class ProfileNodes(val id: String) : Route
    data class ConfigEditor(val id: String) : Route
    data object QuickAddNodes : Route
    data object RemoteImport : Route
    data class CosPublish(val profile: Profile) : Route
    data class NodeDetail(val name: String) : Route
}

@Composable
fun ClyntisRoot(
    vm: AppViewModel,
    onPickImportFile: () -> Unit,
    onCreateEncryptedExport: (suggestedName: String, bytes: ByteArray) -> Unit,
    onLaunchCaInstall: (Intent) -> Unit,
) {
    val resolvedLanguage by Localization.resolvedLanguage.collectAsState()
    val error by vm.error.collectAsState()
    val vpnState by vm.vpnState.collectAsState()
    val pendingEncrypted by vm.pendingEncryptedImport.collectAsState()
    val lifecycleOwner = LocalLifecycleOwner.current
    val lifecycleState by lifecycleOwner.lifecycle.currentStateFlow.collectAsState()

    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val isResumed = lifecycleState.isAtLeast(Lifecycle.State.RESUMED)

    // Foreground status polling every 2 seconds while connected
    LaunchedEffect(connected, isResumed) {
        if (!connected || !isResumed) return@LaunchedEffect
        vm.refreshSnapshot()
        while (isActive && connected && isResumed) {
            delay(2000L)
            vm.refreshStatus()
        }
    }

    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val tabStacks = remember {
        listOf(
            mutableStateListOf<Route>(Route.Home),
            mutableStateListOf<Route>(Route.Home),
            mutableStateListOf<Route>(Route.Home),
            mutableStateListOf<Route>(Route.Home),
        )
    }

    var exportingProfile by remember { mutableStateOf<Profile?>(null) }

    key(resolvedLanguage) {
        error?.let { errText ->
            AlertDialog(
                onDismissRequest = { vm.clearError() },
                title = { Text("Clyntis") },
                text = { Text(errText) },
                confirmButton = {
                    TextButton(onClick = { vm.clearError() }) { Text(L("知道了")) }
                },
            )
        }

        pendingEncrypted?.let { pending ->
            ConfigPasswordDialog(
                title = L("导入加密配置"),
                message = L("此文件已加密，输入密码后导入。"),
                confirmActionLabel = L("导入"),
                requireConfirmation = false,
                onDismiss = { vm.dismissPendingEncryptedImport() },
                onConfirm = { pw ->
                    var fail: String? = null
                    runCatching { vm.confirmEncryptedImport(pw) }.onFailure { fail = it.message }
                    fail
                },
            )
        }

        exportingProfile?.let { prof ->
            ConfigPasswordDialog(
                title = L("加密导出"),
                message = L("导入此文件时需要输入该密码。"),
                confirmActionLabel = L("导出"),
                requireConfirmation = true,
                onDismiss = { exportingProfile = null },
                onConfirm = { pw ->
                    var fail: String? = null
                    runCatching {
                        val encrypted = vm.encryptedConfiguration(prof.id, pw)
                        exportingProfile = null
                        onCreateEncryptedExport("${prof.name}.txt", encrypted)
                    }.onFailure { fail = it.message }
                    fail
                },
            )
        }

        val currentStack = tabStacks[selectedTab]
        val currentRoute = currentStack.last()

        fun push(route: Route) {
            currentStack.add(route)
        }

        fun pop() {
            if (currentStack.size > 1) {
                currentStack.removeAt(currentStack.lastIndex)
            }
        }

        BackHandler(enabled = currentStack.size > 1) { pop() }

        Scaffold(
            contentWindowInsets = WindowInsets(0, 0, 0, 0),
            bottomBar = {
                if (currentRoute == Route.Home) {
                    NavigationBar {
                        NavigationBarItem(
                            selected = selectedTab == 0,
                            onClick = { selectedTab = 0 },
                            icon = { Icon(Icons.Filled.Public, null) },
                            label = { Text(L("连接", context = "tab")) },
                        )
                        NavigationBarItem(
                            selected = selectedTab == 1,
                            onClick = { selectedTab = 1 },
                            icon = { Icon(Icons.Filled.Layers, null) },
                            label = { Text(L("配置")) },
                        )
                        NavigationBarItem(
                            selected = selectedTab == 2,
                            onClick = { selectedTab = 2 },
                            icon = { Icon(Icons.Filled.Hub, null) },
                            label = { Text(L("节点")) },
                        )
                        NavigationBarItem(
                            selected = selectedTab == 3,
                            onClick = { selectedTab = 3 },
                            icon = { Icon(Icons.AutoMirrored.Filled.Article, null) },
                            label = { Text(L("日志")) },
                        )
                    }
                }
            },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                when (currentRoute) {
                    Route.Home -> when (selectedTab) {
                        0 -> ConnectionScreen(
                            vm = vm,
                            onOpenTrafficDetails = { push(Route.TrafficDetails) },
                            onOpenConnections = { push(Route.Connections) },
                            onOpenAdblock = { push(Route.Adblock()) },
                            onOpenRequests = { push(Route.Requests(RequestFilter.ALL)) },
                        )
                        1 -> ProfilesScreen(
                            vm = vm,
                            onOpenRules = { push(Route.Rules) },
                            onOpenOverrides = { push(Route.Overrides) },
                            onOpenAdblock = { push(Route.Adblock()) },
                            onOpenMitm = { push(Route.Mitm) },
                            onOpenRewrite = { push(Route.Rewrite) },
                            onOpenCosSettings = { push(Route.CosSettings) },
                            onOpenProfileDetail = { id -> push(Route.ProfileDetail(id)) },
                            onPickFile = onPickImportFile,
                            onOpenQuickAddNodes = { push(Route.QuickAddNodes) },
                            onOpenRemoteImport = { push(Route.RemoteImport) },
                            onExportEncrypted = { p -> exportingProfile = p },
                            onPublishCos = { p -> push(Route.CosPublish(p)) },
                        )
                        2 -> NodesScreen(
                            vm = vm,
                            onOpenNodeDetail = { name -> push(Route.NodeDetail(name)) },
                        )
                        else -> LogScreen(
                            vm = vm,
                            isVisible = isResumed && selectedTab == 3 && currentRoute == Route.Home,
                        )
                    }
                    Route.TrafficDetails -> TrafficDetailsScreen(vm = vm, onBack = { pop() })
                    Route.Connections -> ConnectionsScreen(vm = vm, onBack = { pop() })
                    is Route.Adblock -> AdblockScreen(
                        vm = vm,
                        onBack = { pop() },
                        onOpenBlockedRequests = { push(Route.Requests(RequestFilter.REJECTED)) },
                    )
                    is Route.Requests -> RequestsScreen(
                        vm = vm,
                        initialFilter = currentRoute.initialFilter,
                        onBack = { pop() },
                        onOpenMitm = { push(Route.Mitm) },
                        onOpenDetail = { entry, isCur -> push(Route.RequestDetail(entry, isCur)) },
                    )
                    is Route.RequestDetail -> RequestDetailScreen(
                        vm = vm,
                        entry = currentRoute.entry,
                        isCurrentGeneration = currentRoute.currentGeneration,
                        onBack = { pop() },
                    )
                    Route.Mitm -> MitmScreen(
                        vm = vm,
                        onBack = { pop() },
                        onLaunchCaInstall = onLaunchCaInstall,
                    )
                    Route.Rules -> RulesScreen(vm = vm, onBack = { pop() })
                    Route.Overrides -> OverridesScreen(vm = vm, onBack = { pop() })
                    Route.Rewrite -> RewriteScreen(
                        vm = vm,
                        onBack = { pop() },
                        onOpenBlockedRequests = { push(Route.Requests(RequestFilter.REJECTED)) },
                    )
                    Route.CosSettings -> CosSettingsScreen(vm = vm, onBack = { pop() })
                    is Route.ProfileDetail -> ProfileDetailScreen(
                        vm = vm,
                        profileId = currentRoute.id,
                        onBack = { pop() },
                        onOpenNodes = { id -> push(Route.ProfileNodes(id)) },
                        onOpenEditor = { id -> push(Route.ConfigEditor(id)) },
                        onExportEncrypted = { p -> exportingProfile = p },
                        onPublishCos = { p -> push(Route.CosPublish(p)) },
                    )
                    is Route.ProfileNodes -> ProfileNodesScreen(vm = vm, profileId = currentRoute.id, onBack = { pop() })
                    is Route.ConfigEditor -> ConfigEditorScreen(vm = vm, profileId = currentRoute.id, onBack = { pop() })
                    Route.QuickAddNodes -> QuickAddNodesScreen(vm = vm, onBack = { pop() })
                    Route.RemoteImport -> RemoteImportScreen(vm = vm, onBack = { pop() })
                    is Route.CosPublish -> CosPublishScreen(vm = vm, profile = currentRoute.profile, onBack = { pop() })
                    is Route.NodeDetail -> NodeDetailScreen(vm = vm, nodeName = currentRoute.name, onBack = { pop() })
                }
            }
        }
    }
}
