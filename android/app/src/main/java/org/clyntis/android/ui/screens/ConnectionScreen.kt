package org.clyntis.android.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.clyntis.android.core.TrafficDetails
import org.clyntis.android.data.Localization.L
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.components.LabeledValueRow
import org.clyntis.android.ui.components.NavigationRow
import org.clyntis.android.ui.components.RowDivider
import org.clyntis.android.ui.components.SectionCard
import org.clyntis.android.ui.components.SectionFooter
import org.clyntis.android.ui.components.SectionHeader
import org.clyntis.android.ui.components.StatusPill
import org.clyntis.android.ui.components.formatBinaryBytes
import org.clyntis.android.ui.components.formatDateTimeShort
import org.clyntis.android.ui.components.formatElapsed
import org.clyntis.android.ui.theme.ClyntisColors
import org.clyntis.android.vpn.VpnState
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionScreen(
    vm: AppViewModel,
    onOpenTrafficDetails: () -> Unit,
    onOpenConnections: () -> Unit,
    onOpenAdblock: () -> Unit,
    onOpenRequests: () -> Unit,
) {
    val vpnState by vm.vpnState.collectAsState()
    val busy by vm.busy.collectAsState()
    val startPending by vm.startPending.collectAsState()
    val phase by vm.phase.collectAsState()
    val profiles by vm.profiles.collectAsState()
    val selectedId by vm.selectedId.collectAsState()
    val upload by vm.upload.collectAsState()
    val download by vm.download.collectAsState()
    val connectionCount by vm.connectionCount.collectAsState()
    val mode by vm.mode.collectAsState()
    val currentNetworks by vm.currentNetworks.collectAsState()
    val overrides by vm.overrides.collectAsState()
    val adblock by vm.adblock.collectAsState()

    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val active = vpnState != VpnState.DISCONNECTED
    val selected = profiles.firstOrNull { it.id == selectedId }
    val haptic = LocalHapticFeedback.current

    LaunchedEffect(connected) {
        if (connected) {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(title = { Text("Clyntis") })
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentAlignment = Alignment.TopCenter,
        ) {
            Column(
                modifier = Modifier
                    .widthIn(max = 620.dp)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                // Hero Power Card
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    colors = androidx.compose.material3.CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                    ),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 32.dp, horizontal = 20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        val buttonEnabled = !busy && !startPending && (active || selected != null)
                        val showProgress = busy || startPending || (active && !connected)
                        Box(
                            modifier = Modifier
                                .size(104.dp)
                                .clip(CircleShape)
                                .background(
                                    if (connected) ClyntisColors.BrandBlue
                                    else MaterialTheme.colorScheme.surfaceVariant,
                                )
                                .clickable(enabled = buttonEnabled) { vm.toggleConnection() },
                            contentAlignment = Alignment.Center,
                        ) {
                            if (showProgress) {
                                CircularProgressIndicator(
                                    color = if (connected) Color.White else MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(36.dp),
                                )
                            } else {
                                Icon(
                                    imageVector = Icons.Filled.PowerSettingsNew,
                                    contentDescription = if (active) L("断开 VPN") else L("连接 VPN"),
                                    tint = if (connected) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(44.dp),
                                )
                            }
                        }

                        Spacer(Modifier.height(16.dp))
                        Text(
                            text = vm.statusText(),
                            style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.SemiBold),
                            color = if (connected) ClyntisColors.ConnectedGreen else MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(4.dp))
                        val subtitle = phase
                            ?: (if (startPending) L("正在等待系统启动 VPN…") else null)
                            ?: selected?.name
                            ?: L("未选择配置")
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                // 3-Column Stat Cards
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    StatCard(
                        title = L("上传"),
                        value = formatBinaryBytes(upload),
                        modifier = Modifier.weight(1f),
                        onClick = onOpenTrafficDetails,
                    )
                    StatCard(
                        title = L("下载"),
                        value = formatBinaryBytes(download),
                        modifier = Modifier.weight(1f),
                        onClick = onOpenTrafficDetails,
                    )
                    StatCard(
                        title = L("连接"),
                        value = connectionCount.toString(),
                        modifier = Modifier.weight(1f),
                        onClick = onOpenConnections,
                    )
                }

                // Conditional Live Cards
                if (connected) {
                    // Remember dependency on adblock so card text updates live
                    @Suppress("UNUSED_VARIABLE")
                    val _ab = adblock
                    SectionCard {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(onClick = onOpenAdblock)
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Block,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(L("去广告"), modifier = Modifier.weight(1f))
                            Text(
                                text = vm.adblockSummaryText(),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        RowDivider()
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(onClick = onOpenRequests)
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = Icons.Filled.GraphicEq,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(L("抓包"), modifier = Modifier.weight(1f))
                            Text(
                                text = if (overrides.mitm?.enable == true) L("HTTPS 解密已开启") else L("查看请求"),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        currentNetworks?.let { nets ->
                            RowDivider()
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Wifi,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(20.dp),
                                )
                                Spacer(Modifier.width(10.dp))
                                Text(L("当前网络"), modifier = Modifier.weight(1f))
                                Text(
                                    text = if (nets.isEmpty()) L("未匹配") else nets.joinToString("、"),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }

                // Routing Mode Picker
                SectionCard {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(
                            text = L("路由模式"),
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(10.dp))
                        val modes = listOf(
                            "rule" to L("规则"),
                            "global" to L("全局"),
                            "direct" to L("直连"),
                        )
                        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                            modes.forEachIndexed { idx, (key, label) ->
                                SegmentedButton(
                                    selected = mode == key,
                                    onClick = { vm.setMode(key) },
                                    enabled = connected && !busy,
                                    shape = SegmentedButtonDefaults.itemShape(idx, modes.size),
                                ) {
                                    Text(label)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StatCard(
    title: String,
    value: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            horizontalAlignment = Alignment.Start,
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium.copy(
                    fontWeight = FontWeight.SemiBold,
                    fontFeatureSettings = "tnum",
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TrafficDetailsScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
) {
    val vpnState by vm.vpnState.collectAsState()
    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val scope = rememberCoroutineScope()

    var details by remember { mutableStateOf<TrafficDetails?>(null) }
    var search by remember { mutableStateOf("") }
    var viewMode by remember { mutableIntStateOf(0) } // 0 = hosts, 1 = connections
    var selectedHost by remember { mutableStateOf<String?>(null) }
    var requestSeq by remember { mutableIntStateOf(0) }
    var loading by remember { mutableStateOf(true) }

    val activeHost = if (viewMode == 1) selectedHost else null

    suspend fun loadOnce(hostFilter: String?) {
        val seq = ++requestSeq
        runCatching { vm.fetchTrafficDetails(hostFilter) }
            .onSuccess { res ->
                if (seq == requestSeq) {
                    details = res
                    loading = false
                }
            }
            .onFailure {
                loading = false
            }
    }

    LaunchedEffect(connected, activeHost) {
        if (!connected) {
            loading = false
            return@LaunchedEffect
        }
        loadOnce(activeHost)
        while (isActive && connected) {
            delay(2000L)
            loadOnce(activeHost)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("流量详情")) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null)
                    }
                },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        val d = details
        if (!connected && d == null) {
            Box(
                modifier = Modifier.fillMaxSize().padding(padding),
                contentAlignment = Alignment.Center,
            ) {
                Text(L("连接后显示流量详情"), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            return@Scaffold
        }
        if (d == null && loading) {
            Box(
                modifier = Modifier.fillMaxSize().padding(padding),
                contentAlignment = Alignment.Center,
            ) {
                CircularProgressIndicator()
            }
            return@Scaffold
        }
        if (d == null) return@Scaffold

        val trimmed = search.trim().lowercase()
        val totalTraffic = (d.uploadTotal + d.downloadTotal).coerceAtLeast(1L)

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = { Text(L("搜索目标、规则或代理")) },
                    leadingIcon = { Icon(Icons.Filled.Search, null) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                )
            }

            item {
                SectionCard {
                    LabeledValueRow(L("总流量"), formatBinaryBytes(d.uploadTotal + d.downloadTotal))
                    RowDivider()
                    LabeledValueRow(L("下载"), formatBinaryBytes(d.downloadTotal))
                    RowDivider()
                    LabeledValueRow(L("上传"), formatBinaryBytes(d.uploadTotal))
                    RowDivider()
                    LabeledValueRow(
                        L("连接"),
                        L("活跃 {active} / 共 {total}", mapOf("active" to d.activeConnections, "total" to d.totalConnections)),
                    )
                }
                val sinceStr = formatDateTimeShort(d.since.toDouble())
                val footer = if (d.hostsEvicted == true) {
                    L("自 {since} 起，当前保留 {hosts} 个主要目标（其余归入「其他目标」）", mapOf("since" to sinceStr, "hosts" to d.totalHosts))
                } else {
                    L("自 {since} 起，共统计 {hosts} 个目标", mapOf("since" to sinceStr, "hosts" to d.totalHosts))
                }
                SectionFooter(footer)
            }

            item {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    SegmentedButton(
                        selected = viewMode == 0,
                        onClick = { viewMode = 0 },
                        shape = SegmentedButtonDefaults.itemShape(0, 2),
                    ) { Text(L("按目标")) }
                    SegmentedButton(
                        selected = viewMode == 1,
                        onClick = { viewMode = 1 },
                        shape = SegmentedButtonDefaults.itemShape(1, 2),
                    ) { Text(L("按连接")) }
                }
            }

            if (viewMode == 0) {
                val filteredHosts = d.hosts.filter { h ->
                    trimmed.isEmpty() ||
                        h.host.lowercase().contains(trimmed) ||
                        h.rule.lowercase().contains(trimmed) ||
                        h.chains.any { it.lowercase().contains(trimmed) }
                }
                if (filteredHosts.isEmpty() && d.otherUpload + d.otherDownload == 0L) {
                    item {
                        Text(
                            L("暂无流量记录"),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                } else {
                    items(filteredHosts, key = { it.host }) { host ->
                        val share = host.total.toDouble() / totalTraffic.toDouble() * 100.0
                        val shareText = if (host.total > 0 && share < 0.1) "<0.1%" else String.format(Locale.US, "%.1f%%", share)
                        SectionCard(
                            modifier = Modifier.clickable {
                                selectedHost = host.host
                                viewMode = 1
                            },
                        ) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        text = host.host,
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                                        modifier = Modifier.weight(1f),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = "${formatBinaryBytes(host.total)} · $shareText",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                val fraction = if (host.total > 0L) {
                                    (host.total.toFloat() / totalTraffic.toFloat()).coerceIn(0.02f, 1f)
                                } else 0f
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(4.dp)
                                        .clip(RoundedCornerShape(2.dp))
                                        .background(MaterialTheme.colorScheme.surfaceVariant),
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .fillMaxWidth(fraction)
                                            .height(4.dp)
                                            .background(ClyntisColors.BrandBlue),
                                    )
                                }
                                val chainText = host.chains.joinToString(" → ")
                                Text(
                                    text = if (host.rule.isNotEmpty()) "${host.rule} → $chainText" else chainText,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                                    Text(
                                        "↓ ${formatBinaryBytes(host.download)}  ↑ ${formatBinaryBytes(host.upload)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Text(
                                        if (host.activeConnections > 0) {
                                            L("活跃 {active} / 共 {total}", mapOf("active" to host.activeConnections, "total" to host.totalConnections))
                                        } else {
                                            L("{count} 个连接", mapOf("count" to host.totalConnections))
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }

                    val otherTotal = d.otherUpload + d.otherDownload
                    if (trimmed.isEmpty() && otherTotal > 0L) {
                        val share = otherTotal.toDouble() / totalTraffic.toDouble() * 100.0
                        val shareText = if (share < 0.1) "<0.1%" else String.format(Locale.US, "%.1f%%", share)
                        item {
                            SectionCard {
                                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row {
                                        Text(L("其他目标"), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                                        Text("${formatBinaryBytes(otherTotal)} · $shareText", style = MaterialTheme.typography.bodySmall)
                                    }
                                    Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                                        Text(
                                            "↓ ${formatBinaryBytes(d.otherDownload)}  ↑ ${formatBinaryBytes(d.otherUpload)}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        Text(
                                            L("{count} 个连接", mapOf("count" to d.otherConnections)),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                selectedHost?.let { filterHost ->
                    item {
                        SectionCard {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    L("目标：{host}", mapOf("host" to filterHost)),
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = { selectedHost = null }) {
                                    Text(L("显示全部"))
                                }
                            }
                        }
                    }
                }

                val connMatchesHost = activeHost == null ||
                    TrafficDetails.normalizeHost(d.connectionHost ?: "") == TrafficDetails.normalizeHost(activeHost)
                if (!connMatchesHost) {
                    item {
                        Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator()
                        }
                    }
                } else {
                    val filteredConns = d.connections.filter { c ->
                        trimmed.isEmpty() ||
                            c.target.lowercase().contains(trimmed) ||
                            c.network.lowercase().contains(trimmed) ||
                            c.rule.lowercase().contains(trimmed) ||
                            c.chains.any { it.lowercase().contains(trimmed) }
                    }
                    items(filteredConns, key = { it.id }) { conn ->
                        SectionCard {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Text(
                                            text = conn.target,
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.bodyMedium,
                                            modifier = Modifier.weight(1f, fill = false),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        StatusPill(
                                            text = if (conn.active) L("活跃") else L("已结束"),
                                            color = if (conn.active) ClyntisColors.BrandBlue else MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        StatusPill(
                                            text = conn.network.uppercase(),
                                            color = MaterialTheme.colorScheme.secondary,
                                        )
                                    }
                                    Text(
                                        text = conn.chains.joinToString(" → "),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = "${formatBinaryBytes(conn.total)}  ·  ↓ ${formatBinaryBytes(conn.download)}  ↑ ${formatBinaryBytes(conn.upload)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (conn.active) {
                                    IconButton(onClick = {
                                        scope.launch {
                                            runCatching {
                                                vm.closeConnection(conn.id)
                                                loadOnce(activeHost)
                                            }
                                        }
                                    }) {
                                        Icon(Icons.Filled.Close, contentDescription = L("关闭"), tint = ClyntisColors.DangerRed)
                                    }
                                }
                            }
                        }
                    }
                    val matchingActive = d.matchingActiveConnections ?: 0
                    val returnedActive = d.connections.count { it.active }
                    val matchingClosed = d.matchingClosedConnections ?: 0L
                    val returnedClosed = d.connections.count { !it.active }
                    if (matchingActive > returnedActive) {
                        item {
                            SectionFooter(L("活跃连接按流量显示前 {shown} / {total} 条", mapOf("shown" to returnedActive, "total" to matchingActive)))
                        }
                    }
                    if (matchingClosed > returnedClosed) {
                        item {
                            SectionFooter(L("已结束连接仅保留高流量记录，显示 {shown} / {total} 条", mapOf("shown" to returnedClosed, "total" to matchingClosed)))
                        }
                    }
                }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionsScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
) {
    val vpnState by vm.vpnState.collectAsState()
    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val connections by vm.connections.collectAsState()
    val scope = rememberCoroutineScope()
    var search by remember { mutableStateOf("") }
    var confirmCloseAll by remember { mutableStateOf(false) }

    LaunchedEffect(connected) {
        if (!connected) return@LaunchedEffect
        vm.refreshSnapshot()
        while (isActive && connected) {
            delay(2000L)
            vm.refreshSnapshot()
        }
    }

    val trimmed = search.trim().lowercase()
    val filtered = remember(connections, trimmed) {
        if (trimmed.isEmpty()) connections
        else connections.filter { c ->
            c.metadata.host.lowercase().contains(trimmed) ||
                c.chains.any { it.lowercase().contains(trimmed) }
        }
    }

    if (confirmCloseAll) {
        AlertDialog(
            onDismissRequest = { confirmCloseAll = false },
            title = { Text(L("关闭全部 {count} 个连接？", mapOf("count" to connections.size))) },
            confirmButton = {
                TextButton(onClick = {
                    confirmCloseAll = false
                    scope.launch { runCatching { vm.closeConnection(null) } }
                }) {
                    Text(L("全部关闭"), color = ClyntisColors.DangerRed)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmCloseAll = false }) { Text(L("取消")) }
            },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("连接（{count}）", mapOf("count" to connections.size))) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, null)
                    }
                },
                actions = {
                    if (connections.isNotEmpty()) {
                        TextButton(onClick = { confirmCloseAll = true }) {
                            Text(L("全部关闭"), color = ClyntisColors.DangerRed)
                        }
                    }
                    IconButton(onClick = { scope.launch { vm.refreshSnapshot() } }) {
                        Icon(Icons.Filled.Refresh, contentDescription = null)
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
                .padding(horizontal = 16.dp),
        ) {
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                placeholder = { Text(L("搜索目标或代理链")) },
                leadingIcon = { Icon(Icons.Filled.Search, null) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            )
            if (!connected) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(L("连接后显示网络连接"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            } else if (filtered.isEmpty()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(L("当前没有打开的连接"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(filtered, key = { it.id }) { conn ->
                        SectionCard {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Text(
                                            text = conn.target,
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.bodyMedium,
                                            modifier = Modifier.weight(1f, fill = false),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        StatusPill(conn.network.uppercase(), MaterialTheme.colorScheme.primary)
                                    }
                                    Text(
                                        text = conn.chains.joinToString(" → "),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                                        Text(
                                            "↓ ${formatBinaryBytes(conn.download)}  ↑ ${formatBinaryBytes(conn.upload)}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        conn.startedMillis?.let { ms ->
                                            Text(
                                                formatElapsed(ms),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                                IconButton(onClick = {
                                    scope.launch { runCatching { vm.closeConnection(conn.id) } }
                                }) {
                                    Icon(Icons.Filled.Close, contentDescription = L("关闭"), tint = ClyntisColors.DangerRed)
                                }
                            }
                        }
                    }
                    item { Spacer(Modifier.height(16.dp)) }
                }
            }
        }
    }
}
