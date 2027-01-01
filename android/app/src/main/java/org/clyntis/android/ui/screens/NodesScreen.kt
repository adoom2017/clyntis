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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.clyntis.android.core.BuiltinOutbound
import org.clyntis.android.core.NodeStatus
import org.clyntis.android.core.ProxyGroup
import org.clyntis.android.data.Localization.L
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.components.LabeledValueRow
import org.clyntis.android.ui.components.RowDivider
import org.clyntis.android.ui.components.SectionCard
import org.clyntis.android.ui.components.SectionFooter
import org.clyntis.android.ui.components.SectionHeader
import org.clyntis.android.ui.components.StatusPill
import org.clyntis.android.ui.components.delayColor
import org.clyntis.android.ui.components.formatDateTimeShort
import org.clyntis.android.ui.theme.ClyntisColors
import org.clyntis.android.vpn.VpnState

private fun groupTypeText(type: String): String = when (type) {
    "select" -> L("手动")
    "url-test" -> L("自动")
    "fallback" -> L("故障转移")
    "load-balance" -> L("负载均衡")
    else -> type
}

private fun nodeSummary(status: NodeStatus): Pair<String, Boolean> {
    val ts = status.tailscale
    if (ts != null) {
        val stateText = when (ts.state) {
            "running" -> L("已连接")
            "error" -> L("连接失败")
            "disabled" -> L("已关闭")
            else -> L("连接中")
        }
        if (ts.state != "running") {
            return stateText to (ts.state == "error")
        }
        val base = L("{stateText} · {onlinePeers} 台在线", mapOf("stateText" to stateText, "onlinePeers" to ts.onlinePeers))
        val suffix = if (ts.directPeers > 0) L(" · {directPeers} 直连", mapOf("directPeers" to ts.directPeers)) else ""
        return (base + suffix) to false
    }
    val parts = buildList {
        if (status.type.isNotEmpty()) add(status.type)
        if (status.connections > 0) add(L("{connections} 连接", mapOf("connections" to status.connections)))
    }
    return parts.joinToString(" · ") to false
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NodesScreen(
    vm: AppViewModel,
    onOpenNodeDetail: (String) -> Unit,
) {
    val vpnState by vm.vpnState.collectAsState()
    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val busy by vm.busy.collectAsState()
    val groups by vm.groups.collectAsState()
    val proxies by vm.proxies.collectAsState()
    val nodeStatus by vm.nodeStatus.collectAsState()
    val probing by vm.probing.collectAsState()
    val nodesView by vm.nodesView.collectAsState()
    val scope = rememberCoroutineScope()

    LaunchedEffect(connected) {
        if (connected) vm.refreshSnapshot()
    }

    val effectiveView = if (groups.isEmpty()) "proxies" else nodesView
    val hasProbeable = proxies.any { nodeStatus[it]?.probeable == true }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("节点")) },
                actions = {
                    if (effectiveView == "proxies" && connected && hasProbeable) {
                        TextButton(enabled = probing.isEmpty(), onClick = { vm.probeAll() }) {
                            Icon(Icons.Filled.Bolt, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(L("测速"))
                        }
                    }
                    if (connected) {
                        IconButton(onClick = { scope.launch { vm.refreshSnapshot() } }) {
                            Icon(Icons.Filled.Refresh, contentDescription = null)
                        }
                    }
                },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        if (!connected) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                Text(L("连接后可选择节点"), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            return@Scaffold
        }
        if (groups.isEmpty() && proxies.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                Text(L("当前配置未定义节点"), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            return@Scaffold
        }

        val groupMap = remember(groups) { groups.associateBy { it.name } }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (groups.isNotEmpty()) {
                item {
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
                        SegmentedButton(
                            selected = effectiveView == "groups",
                            onClick = { vm.setNodesView("groups") },
                            shape = SegmentedButtonDefaults.itemShape(0, 2),
                        ) { Text(L("代理组 {count}", mapOf("count" to groups.size))) }
                        SegmentedButton(
                            selected = effectiveView == "proxies",
                            onClick = { vm.setNodesView("proxies") },
                            shape = SegmentedButtonDefaults.itemShape(1, 2),
                        ) { Text(L("节点 {count}", mapOf("count" to proxies.size))) }
                    }
                }
            }

            if (effectiveView == "groups") {
                items(groups, key = { it.name }) { group ->
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(group.name, style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                            Text(groupTypeText(group.type), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        val policyMembers = group.nodes.filter { BuiltinOutbound.parse(it) != null || groupMap.containsKey(it) }
                        val proxyMembers = group.nodes.filter { BuiltinOutbound.parse(it) == null && !groupMap.containsKey(it) }
                        SectionCard {
                            if (policyMembers.isNotEmpty() && proxyMembers.isNotEmpty()) {
                                Text(
                                    "${L("策略")} ${policyMembers.size}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                                )
                            }
                            policyMembers.forEachIndexed { idx, name ->
                                if (idx > 0) RowDivider()
                                PolicyMemberRow(
                                    name = name,
                                    subGroup = groupMap[name],
                                    selected = group.selected == name,
                                    enabled = !busy && connected,
                                    onClick = { vm.selectProxy(group.name, name) },
                                )
                            }
                            if (policyMembers.isNotEmpty() && proxyMembers.isNotEmpty()) {
                                RowDivider()
                                Text(
                                    "${L("节点")} ${proxyMembers.size}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                                )
                            }
                            proxyMembers.forEachIndexed { idx, name ->
                                if (idx > 0) RowDivider()
                                val status = nodeStatus[name]
                                val summary = status?.let { nodeSummary(it) }
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable(enabled = !busy && connected) { vm.selectProxy(group.name, name) }
                                        .padding(horizontal = 16.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(name, style = MaterialTheme.typography.bodyLarge)
                                        summary?.let { (text, isErr) ->
                                            Text(
                                                text,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = if (isErr) ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                    if (group.selected == name) {
                                        Icon(Icons.Filled.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                item {
                    SectionCard {
                        proxies.forEachIndexed { idx, name ->
                            if (idx > 0) RowDivider()
                            val status = nodeStatus[name]
                            val isProbing = probing.contains(name)
                            val delayText = when {
                                status?.delay != null -> "${status.delay} ms"
                                status?.error != null && status.tailscale == null -> L("超时")
                                else -> null
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable(enabled = status?.probeable == true && !isProbing) {
                                        vm.probe(name)
                                    }
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(name, style = MaterialTheme.typography.bodyLarge)
                                    status?.let {
                                        val (sum, isErr) = nodeSummary(it)
                                        Text(
                                            sum,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (isErr) ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                                if (isProbing) {
                                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                                } else if (delayText != null) {
                                    Text(
                                        text = delayText,
                                        style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                                        color = delayColor(status?.delay),
                                    )
                                }
                                IconButton(onClick = { onOpenNodeDetail(name) }) {
                                    Icon(Icons.Filled.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                }
                            }
                        }
                    }
                    SectionFooter(L("点按节点测试延迟。"))
                }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun PolicyMemberRow(
    name: String,
    subGroup: ProxyGroup?,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val builtin = BuiltinOutbound.parse(name)
    val icon = when {
        subGroup != null -> Icons.Filled.Layers
        builtin == BuiltinOutbound.REJECT -> Icons.Filled.Block
        else -> Icons.AutoMirrored.Filled.ArrowForward
    }
    val tint = if (builtin == BuiltinOutbound.REJECT) ClyntisColors.DangerRed else MaterialTheme.colorScheme.primary
    val subtitle = when {
        subGroup != null -> {
            val base = "${L("代理组")} · ${groupTypeText(subGroup.type)}"
            if (subGroup.selected != null) "$base · ${L("当前 {value}", mapOf("value" to subGroup.selected))}" else base
        }
        builtin == BuiltinOutbound.REJECT -> L("拒绝连接")
        else -> L("直连，不经过代理")
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(name, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (selected) {
            Icon(Icons.Filled.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NodeDetailScreen(
    vm: AppViewModel,
    nodeName: String,
    onBack: () -> Unit,
) {
    val nodeStatusMap by vm.nodeStatus.collectAsState()
    val probing by vm.probing.collectAsState()
    val scope = rememberCoroutineScope()
    val status = nodeStatusMap[nodeName]
    val isProbing = probing.contains(nodeName)

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("{name} 状态", mapOf("name" to nodeName))) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
                actions = {
                    IconButton(onClick = { scope.launch { vm.refreshSnapshot() } }) {
                        Icon(Icons.Filled.Refresh, null)
                    }
                },
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        if (status == null) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                Text(L("连接后显示节点状态"), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            return@Scaffold
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SectionCard {
                LabeledValueRow(L("类型"), status.type)
                RowDivider()
                LabeledValueRow(L("当前连接"), status.connections.toString())
                status.server?.let { RowDivider(); LabeledValueRow(L("服务器"), it, monospaced = true) }
                status.network?.let { RowDivider(); LabeledValueRow(L("传输"), it) }
                status.security?.let { RowDivider(); LabeledValueRow(L("安全"), it.uppercase()) }
                status.flow?.let { RowDivider(); LabeledValueRow("Flow", it) }
                status.udp?.let { RowDivider(); LabeledValueRow("UDP", if (it) L("开启") else L("关闭", context = "switch")) }
            }

            if (status.probeable) {
                SectionHeader(L("延迟"))
                SectionCard {
                    val lastText = when {
                        status.delay != null -> "${status.delay} ms"
                        status.error != null -> status.error
                        else -> L("尚未测速")
                    }
                    val lastColor = when {
                        status.delay != null -> delayColor(status.delay)
                        status.error != null -> ClyntisColors.DangerRed
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    LabeledValueRow(L("最近一次"), lastText, valueColor = lastColor)
                    status.checked?.let { ts ->
                        RowDivider()
                        LabeledValueRow(L("测试时间"), formatDateTimeShort(ts))
                    }
                }
                Button(
                    enabled = !isProbing,
                    onClick = { vm.probe(nodeName) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (isProbing) L("测速中…") else L("测试延迟"))
                }
            }

            status.tailscale?.let { ts ->
                SectionHeader("Tailscale")
                SectionCard {
                    val stText = when (ts.state) {
                        "running" -> L("已连接")
                        "error" -> L("连接失败")
                        "disabled" -> L("已关闭")
                        else -> L("连接中")
                    }
                    LabeledValueRow(
                        L("状态"),
                        stText,
                        valueColor = if (ts.state == "error") ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    ts.error?.let { err ->
                        RowDivider()
                        Text(err, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(14.dp))
                    }
                    ts.name?.let { RowDivider(); LabeledValueRow(L("本机名称"), it, monospaced = true) }
                    ts.addresses.forEach { addr ->
                        RowDivider()
                        LabeledValueRow(L("地址"), addr, monospaced = true)
                    }
                    ts.homeDerp?.let { RowDivider(); LabeledValueRow(L("DERP 主区域"), it) }
                    RowDivider()
                    LabeledValueRow(
                        L("公网候选"),
                        if (ts.endpoints.isEmpty()) L("无") else ts.endpoints.joinToString("\n"),
                        monospaced = true,
                    )
                }

                SectionHeader(L("节点（{onlinePeers}/{count} 在线）", mapOf("onlinePeers" to ts.onlinePeers, "count" to ts.peers.size)))
                SectionCard {
                    ts.peers.forEachIndexed { idx, peer ->
                        if (idx > 0) RowDivider()
                        val pathText = when (peer.path) {
                            "direct" -> L("直连") + (peer.rttMs?.let { " $it ms" } ?: "")
                            "derp" -> L("中继") + (peer.derp?.let { " $it" } ?: "")
                            else -> if (peer.online == true) L("空闲") else L("离线")
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(if (peer.online == true) ClyntisColors.ConnectedGreen else MaterialTheme.colorScheme.surfaceVariant),
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(peer.name, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    if (peer.exitNode) StatusPill(L("出口"), ClyntisColors.BrandBlue)
                                }
                                val meta = listOfNotNull(peer.address, peer.os, peer.direct).joinToString(" · ")
                                if (meta.isNotEmpty()) {
                                    Text(meta, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                            Text(
                                text = pathText,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (peer.path == "direct") ClyntisColors.ConnectedGreen else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}
