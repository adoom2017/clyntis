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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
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
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.clyntis.android.core.MitmAuthorityCheck
import org.clyntis.android.core.RequestDetail
import org.clyntis.android.core.RequestEntry
import org.clyntis.android.data.Localization.L
import org.clyntis.android.data.MitmAuthority
import org.clyntis.android.data.MitmSettings
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.components.LabeledValueRow
import org.clyntis.android.ui.components.NavigationRow
import org.clyntis.android.ui.components.RowDivider
import org.clyntis.android.ui.components.SectionCard
import org.clyntis.android.ui.components.SectionFooter
import org.clyntis.android.ui.components.SectionHeader
import org.clyntis.android.ui.components.StatusPill
import org.clyntis.android.ui.components.copyToClipboard
import org.clyntis.android.ui.components.formatBinaryBytes
import org.clyntis.android.ui.components.formatTimeHms
import org.clyntis.android.ui.components.shareFile
import org.clyntis.android.ui.theme.ClyntisColors
import org.clyntis.android.vpn.VpnState
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

enum class RequestFilter { ALL, HTTP, REWRITTEN, REJECTED, CLOSED }
private enum class BlockedSource { ALL, ADBLOCK, REWRITE, RULE }

private data class RequestRowItem(
    val id: String,
    val entry: RequestEntry,
    val generation: Int,
    val searchText: String,
)

private data class UnifiedBlockedItem(
    val id: String,
    val source: BlockedSource,
    val time: Double,
    val target: String,
    val detail: String,
    val count: Int,
    val allowDomain: String?,
    val entryRow: RequestRowItem?,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RequestsScreen(
    vm: AppViewModel,
    initialFilter: RequestFilter = RequestFilter.ALL,
    onBack: () -> Unit,
    onOpenMitm: () -> Unit,
    onOpenDetail: (RequestEntry, Boolean) -> Unit,
) {
    val context = LocalContext.current
    val vpnState by vm.vpnState.collectAsState()
    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val overrides by vm.overrides.collectAsState()
    val mitmStatus by vm.mitm.collectAsState()
    val adblockStatus by vm.adblock.collectAsState()
    val rewriteStatus by vm.rewrite.collectAsState()
    val runtimeAllow by vm.runtimeAdblockAllow.collectAsState()
    val scope = rememberCoroutineScope()

    var filter by remember { mutableStateOf(initialFilter) }
    var blockedSource by remember { mutableStateOf(BlockedSource.ALL) }
    var paused by remember { mutableStateOf(false) }
    var search by remember { mutableStateOf("") }
    var cursor by remember { mutableStateOf(0L) }
    var generation by remember { mutableIntStateOf(0) }
    var rows by remember { mutableStateOf<List<RequestRowItem>>(emptyList()) }
    var exportMenuOpen by remember { mutableStateOf(false) }

    suspend fun pollOnce() {
        var nextCursor = cursor
        var gen = generation
        val added = mutableListOf<RequestRowItem>()
        for (pageIdx in 0 until 4) {
            val page = runCatching { vm.fetchRequests(nextCursor) }.getOrNull() ?: break
            if (page.next < nextCursor) {
                gen++
                nextCursor = 0L
                val resetPage = runCatching { vm.fetchRequests(0L) }.getOrNull() ?: break
                for (entry in resetPage.requests) {
                    added.add(
                        RequestRowItem(
                            id = "$gen-${entry.id}",
                            entry = entry,
                            generation = gen,
                            searchText = "${entry.host} ${entry.http?.url.orEmpty()} ${entry.rule} ${entry.chain} ${entry.http?.contentType.orEmpty()} ${entry.http?.rewrite.orEmpty()}".lowercase(),
                        ),
                    )
                }
                nextCursor = resetPage.next
                if (resetPage.requests.size < 300) break
                continue
            }
            for (entry in page.requests) {
                added.add(
                    RequestRowItem(
                        id = "$gen-${entry.id}",
                        entry = entry,
                        generation = gen,
                        searchText = "${entry.host} ${entry.http?.url.orEmpty()} ${entry.rule} ${entry.chain} ${entry.http?.contentType.orEmpty()} ${entry.http?.rewrite.orEmpty()}".lowercase(),
                    ),
                )
            }
            nextCursor = page.next
            if (page.requests.size < 300) break
        }
        if (gen != generation) {
            generation = gen
            rows = added.asReversed().take(2000)
        } else if (added.isNotEmpty()) {
            rows = (added.asReversed() + rows).take(2000)
        }
        cursor = nextCursor
    }

    LaunchedEffect(connected, paused, filter) {
        if (!connected || paused) return@LaunchedEffect
        while (isActive && connected && !paused) {
            pollOnce()
            if (filter == RequestFilter.REJECTED) {
                vm.refreshSnapshot()
            }
            delay(1500L)
        }
    }

    val mitmSummary = when {
        overrides.mitm?.enable != true -> L("未开启")
        mitmStatus?.active == true -> L("已开启")
        mitmStatus?.error != null -> L("失败")
        else -> L("重新连接后生效")
    }

    val words = search.trim().lowercase().split(Regex("\\s+")).filter { it.isNotEmpty() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("抓包")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null) } },
                actions = {
                    IconButton(onClick = { paused = !paused }) {
                        Icon(if (paused) Icons.Filled.PlayArrow else Icons.Filled.Pause, contentDescription = if (paused) L("继续") else L("暂停"))
                    }
                    if (connected) {
                        Box {
                            IconButton(onClick = { exportMenuOpen = true }) {
                                Icon(Icons.Filled.Share, contentDescription = null)
                            }
                            DropdownMenu(expanded = exportMenuOpen, onDismissRequest = { exportMenuOpen = false }) {
                                DropdownMenuItem(
                                    text = { Text(L("HAR（HTTP 请求和内容）")) },
                                    onClick = {
                                        exportMenuOpen = false
                                        scope.launch {
                                            runCatching { vm.exportRequests(csv = false) }
                                                .onSuccess { shareFile(context, it, "application/json") }
                                                .onFailure { vm.setError(it.message) }
                                        }
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text(L("CSV（全部记录）")) },
                                    onClick = {
                                        exportMenuOpen = false
                                        scope.launch {
                                            runCatching { vm.exportRequests(csv = true) }
                                                .onSuccess { shareFile(context, it, "text/csv") }
                                                .onFailure { vm.setError(it.message) }
                                        }
                                    },
                                )
                            }
                        }
                        IconButton(onClick = {
                            scope.launch {
                                runCatching { vm.clearRequests() }
                                rows = emptyList()
                                cursor = 0L
                            }
                        }) {
                            Icon(Icons.Filled.Delete, contentDescription = L("清空"))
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
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SectionCard(modifier = Modifier.padding(top = 6.dp)) {
                NavigationRow(L("HTTPS 解密"), trailing = mitmSummary, onClick = onOpenMitm)
            }

            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                placeholder = { Text(L("搜索域名、URL 或规则")) },
                leadingIcon = { Icon(Icons.Filled.Search, null) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                val filterItems = listOf(
                    RequestFilter.ALL to L("全部"),
                    RequestFilter.HTTP to "HTTP",
                    RequestFilter.REWRITTEN to L("已重写"),
                    RequestFilter.REJECTED to L("已拦截"),
                    RequestFilter.CLOSED to L("连接"),
                )
                filterItems.forEachIndexed { idx, (f, label) ->
                    SegmentedButton(
                        selected = filter == f,
                        onClick = { filter = f },
                        shape = SegmentedButtonDefaults.itemShape(idx, filterItems.size),
                    ) { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
            }

            if (filter == RequestFilter.REJECTED) {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    val srcItems = listOf(
                        BlockedSource.ALL to L("全部"),
                        BlockedSource.ADBLOCK to L("去广告"),
                        BlockedSource.REWRITE to L("重写拦截"),
                        BlockedSource.RULE to L("规则拦截"),
                    )
                    srcItems.forEachIndexed { idx, (src, label) ->
                        SegmentedButton(
                            selected = blockedSource == src,
                            onClick = { blockedSource = src },
                            shape = SegmentedButtonDefaults.itemShape(idx, srcItems.size),
                        ) { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    }
                }

                val allowList = overrides.adblock?.allow ?: runtimeAllow
                val unified = remember(adblockStatus, rewriteStatus, rows, blockedSource, words) {
                    val list = mutableListOf<UnifiedBlockedItem>()
                    if (blockedSource == BlockedSource.ALL || blockedSource == BlockedSource.ADBLOCK) {
                        adblockStatus?.recent.orEmpty().forEachIndexed { idx, item ->
                            list.add(
                                UnifiedBlockedItem(
                                    id = "ab-$idx-${item.domain}",
                                    source = BlockedSource.ADBLOCK,
                                    time = item.time,
                                    target = item.domain,
                                    detail = item.via,
                                    count = item.count ?: 1,
                                    allowDomain = item.domain,
                                    entryRow = null,
                                ),
                            )
                        }
                    }
                    if (blockedSource == BlockedSource.ALL || blockedSource == BlockedSource.REWRITE) {
                        rewriteStatus?.recent.orEmpty().filter { isRejectRewriteAction(it.action) }.forEachIndexed { idx, hit ->
                            val (label, _) = rewriteActionLabel(hit.action)
                            list.add(
                                UnifiedBlockedItem(
                                    id = "rw-$idx-${hit.url}",
                                    source = BlockedSource.REWRITE,
                                    time = hit.time,
                                    target = hit.url,
                                    detail = "$label · ${hit.module}",
                                    count = hit.count ?: 1,
                                    allowDomain = null,
                                    entryRow = null,
                                ),
                            )
                        }
                    }
                    if (blockedSource == BlockedSource.ALL || blockedSource == BlockedSource.RULE) {
                        rows.filter { it.entry.status == "rejected" }.forEach { row ->
                            val e = row.entry
                            if (adblockStatus?.enabled == true && e.rule.startsWith("Adblock", ignoreCase = true)) return@forEach
                            if (rewriteStatus?.enabled == true && e.rule == "Module(REJECT)") return@forEach
                            list.add(
                                UnifiedBlockedItem(
                                    id = "rl-${row.id}",
                                    source = BlockedSource.RULE,
                                    time = e.time / 1000.0,
                                    target = e.http?.url ?: e.target,
                                    detail = e.rule.ifEmpty { e.chain },
                                    count = 1,
                                    allowDomain = null,
                                    entryRow = row,
                                ),
                            )
                        }
                    }
                    list.filter { item ->
                        words.isEmpty() || words.all { w ->
                            item.target.lowercase().contains(w) || item.detail.lowercase().contains(w)
                        }
                    }.sortedByDescending { it.time }.take(500)
                }

                if (unified.isEmpty()) {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text(L("暂无拦截记录"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                } else {
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(unified, key = { it.id }) { item ->
                            SectionCard(
                                modifier = Modifier.clickable(enabled = item.entryRow != null) {
                                    item.entryRow?.let { onOpenDetail(it.entry, it.generation == generation) }
                                },
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            val badge = when (item.source) {
                                                BlockedSource.ADBLOCK -> L("去广告")
                                                BlockedSource.REWRITE -> L("重写拦截")
                                                else -> L("规则拦截")
                                            }
                                            StatusPill(badge, ClyntisColors.DangerRed)
                                            Text(item.detail, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                                            if (item.count > 1) Text("×${item.count}", style = MaterialTheme.typography.labelSmall)
                                            Text(formatTimeHms(item.time), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                        }
                                        Text(item.target, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                    }
                                    item.allowDomain?.let { dom ->
                                        if (dom in allowList) {
                                            Text(L("已放行"), color = ClyntisColors.ConnectedGreen, style = MaterialTheme.typography.labelSmall)
                                        } else {
                                            TextButton(onClick = { scope.launch { runCatching { vm.allowAdblock(dom) } } }) {
                                                Text(L("放行"))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        item { Spacer(Modifier.height(16.dp)) }
                    }
                }
            } else {
                val filteredRows = remember(rows, filter, words) {
                    rows.filter { row ->
                        val e = row.entry
                        val matchFilter = when (filter) {
                            RequestFilter.ALL -> true
                            RequestFilter.HTTP -> e.http != null
                            RequestFilter.REWRITTEN -> e.http?.rewrite != null || e.rule == "Module(REJECT)"
                            RequestFilter.REJECTED -> e.status == "rejected"
                            RequestFilter.CLOSED -> e.status == "closed"
                        }
                        matchFilter && (words.isEmpty() || words.all { row.searchText.contains(it) })
                    }
                }

                if (!connected && rows.isEmpty()) {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text(L("连接后记录经过代理的请求。"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                } else if (filteredRows.isEmpty()) {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text(if (words.isEmpty()) L("暂无请求") else L("无匹配结果"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                } else {
                    val displayed = filteredRows.take(500)
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(displayed, key = { it.id }) { row ->
                            val e = row.entry
                            SectionCard(
                                modifier = Modifier.clickable { onOpenDetail(e, row.generation == generation) },
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        val pill = when {
                                            e.http?.decrypted == true -> "${e.http.method} 🔓"
                                            e.http != null -> e.http.method
                                            else -> e.network.uppercase()
                                        }
                                        StatusPill(pill, if (e.status == "rejected") ClyntisColors.DangerRed else ClyntisColors.BrandBlue)
                                        Text(
                                            text = e.http?.url ?: e.target,
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (e.status == "rejected") ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurface,
                                            modifier = Modifier.weight(1f),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(formatTimeHms(e.time / 1000.0), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Text(
                                            text = if (e.rule.isNotEmpty()) "${e.rule} → ${e.chain}" else e.chain,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.weight(1f),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        if (e.http?.answered == true) {
                                            StatusPill(L(if (e.http.status == 200) "本地响应" else "本地拦截"), ClyntisColors.WarningOrange)
                                        }
                                        val stateStr = when {
                                            e.http?.status != null -> "${e.http.status} · ${formatBinaryBytes(e.http.responseSize)}"
                                            e.status == "rejected" -> L("已拦截")
                                            e.requests > 0 -> L("{count} 个请求", mapOf("count" to e.requests))
                                            else -> formatBinaryBytes(e.download + e.upload)
                                        }
                                        val isBad = e.status == "rejected" || (e.http?.status ?: 0) >= 400 || e.http?.error != null
                                        Text(
                                            stateStr,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (isBad) ClyntisColors.DangerRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    e.http?.rewrite?.takeIf { it.isNotEmpty() }?.let { rw ->
                                        Text(
                                            L("已重写 · {action}", mapOf("action" to rw)),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = ClyntisColors.BrandBlue,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                        if (filteredRows.size > 500) {
                            item {
                                SectionFooter(L("显示最近 500 条，共 {count} 条", mapOf("count" to filteredRows.size)))
                            }
                        }
                        item { Spacer(Modifier.height(16.dp)) }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RequestDetailScreen(
    vm: AppViewModel,
    entry: RequestEntry,
    isCurrentGeneration: Boolean,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val vpnState by vm.vpnState.collectAsState()
    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val scope = rememberCoroutineScope()

    var detail by remember { mutableStateOf<RequestDetail?>(null) }
    var detailErr by remember { mutableStateOf<String?>(null) }
    var blockDialog by remember { mutableStateOf(false) }
    var blockFeedback by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(entry.id) {
        if (entry.http != null && isCurrentGeneration && connected) {
            runCatching { vm.requestDetail(entry.id) }
                .onSuccess { detail = it }
                .onFailure { detailErr = L("内核已重启或记录已被清理，详情不可用。") }
        }
    }

    if (blockDialog) {
        AlertDialog(
            onDismissRequest = { blockDialog = false },
            title = { Text(L("屏蔽此域名")) },
            text = { Text(L("添加为自定义 REJECT 规则，重新连接后生效。")) },
            confirmButton = {
                TextButton(onClick = {
                    blockDialog = false
                    scope.launch {
                        vm.blockDomain(entry.host, includeSubdomains = true)
                        blockFeedback = L("已添加规则，重新连接后生效。")
                    }
                }) { Text("DOMAIN-SUFFIX,${entry.host}") }
            },
            dismissButton = {
                TextButton(onClick = {
                    blockDialog = false
                    scope.launch {
                        vm.blockDomain(entry.host, includeSubdomains = false)
                        blockFeedback = L("已添加规则，重新连接后生效。")
                    }
                }) { Text("DOMAIN,${entry.host}") }
            },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(entry.host) },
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
            SectionCard {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(entry.http?.url ?: entry.target, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                }
                RowDivider()
                LabeledValueRow(L("时间"), formatTimeHms(entry.time / 1000.0))
                RowDivider()
                LabeledValueRow(L("匹配规则"), if (entry.rule.isNotEmpty()) "${entry.rule} → ${entry.chain}" else entry.chain)
                RowDivider()
                LabeledValueRow(L("来源"), entry.source, monospaced = true)
                entry.http?.status?.let { code ->
                    RowDivider()
                    LabeledValueRow(
                        L("状态码"),
                        if (entry.http.answered == true) "$code · ${L("本地响应")}" else code.toString(),
                    )
                }
                entry.http?.contentType?.let { RowDivider(); LabeledValueRow(L("内容类型"), it) }
                entry.http?.rewrite?.let { RowDivider(); LabeledValueRow(L("重写"), it) }
                (entry.http?.error ?: entry.reason)?.let { RowDivider(); LabeledValueRow(L("结束原因"), it) }
                if (entry.status != "rejected") {
                    RowDivider()
                    val durText = if (entry.duration >= 1000) String.format(Locale.US, "%.2f s", entry.duration / 1000.0) else "${entry.duration.toInt()} ms"
                    LabeledValueRow(L("耗时"), durText)
                }
            }

            SectionCard {
                entry.http?.let { http ->
                    Row(
                        modifier = Modifier.fillMaxWidth().clickable {
                            copyToClipboard(context, "URL", http.url, L("已复制"))
                        }.padding(16.dp),
                    ) { Text(L("复制 URL"), color = MaterialTheme.colorScheme.primary) }
                    if (entry.chain != "REJECT") RowDivider()
                }
                if (entry.chain != "REJECT") {
                    Row(
                        modifier = Modifier.fillMaxWidth().clickable { blockDialog = true }.padding(16.dp),
                    ) { Text(L("屏蔽此域名"), color = ClyntisColors.DangerRed) }
                }
            }
            blockFeedback?.let { Text(it, color = ClyntisColors.ConnectedGreen, style = MaterialTheme.typography.bodySmall) }

            detailErr?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall) }

            detail?.let { d ->
                HeadersCard(L("请求头"), d.requestHeaders)
                BodyCard(L("请求内容"), d.requestBody)
                HeadersCard(L("响应头"), d.responseHeaders)
                BodyCard(L("响应内容"), d.responseBody)
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun HeadersCard(title: String, headers: List<List<String>>?) {
    if (headers.isNullOrEmpty()) return
    SectionHeader(title)
    SectionCard {
        headers.forEachIndexed { idx, pair ->
            if (idx > 0) RowDivider()
            val name = pair.getOrNull(0) ?: ""
            val value = pair.getOrNull(1) ?: ""
            Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)) {
                Text(name, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                Text(value, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun BodyCard(title: String, body: RequestDetail.Body?) {
    if (body == null) return
    var pretty by remember { mutableStateOf(true) }
    var prettyJson by remember(body) { mutableStateOf<String?>(null) }

    LaunchedEffect(body) {
        val raw = body.text
        if (raw != null && raw.toByteArray(Charsets.UTF_8).size <= 256 * 1024) {
            prettyJson = withContext(Dispatchers.Default) {
                val trimmed = raw.trim()
                when {
                    trimmed.startsWith("{") -> runCatching { JSONObject(trimmed).toString(2) }.getOrNull()
                    trimmed.startsWith("[") -> runCatching { JSONArray(trimmed).toString(2) }.getOrNull()
                    else -> null
                }
            }
        }
    }

    SectionHeader(title)
    SectionCard {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (prettyJson != null) {
                SingleChoiceSegmentedButtonRow {
                    SegmentedButton(selected = pretty, onClick = { pretty = true }, shape = SegmentedButtonDefaults.itemShape(0, 2)) { Text(L("格式化")) }
                    SegmentedButton(selected = !pretty, onClick = { pretty = false }, shape = SegmentedButtonDefaults.itemShape(1, 2)) { Text(L("原文")) }
                }
            }
            val displayText = when {
                body.text != null -> {
                    val chosen = if (pretty && prettyJson != null) prettyJson!! else body.text
                    if (chosen.length > 100_000) chosen.take(100_000) else chosen
                }
                body.base64 != null -> {
                    val b64 = if (body.base64.length > 20_000) body.base64.take(20_000) else body.base64
                    "${L("二进制内容（base64）")}\n$b64"
                }
                else -> L("无内容")
            }
            Text(displayText, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        }
    }
    val meta = buildList {
        add(formatBinaryBytes(body.size))
        if (body.decoded) add(L("已解压"))
        if (body.truncated) add(L("只保留了开头部分"))
    }.joinToString(" · ")
    SectionFooter(meta)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MitmScreen(
    vm: AppViewModel,
    onBack: () -> Unit,
    onLaunchCaInstall: (android.content.Intent) -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val overrides by vm.overrides.collectAsState()
    val mitmStatus by vm.mitm.collectAsState()
    val vpnState by vm.vpnState.collectAsState()
    val connected = vpnState == VpnState.CONNECTED || vpnState == VpnState.RECONNECTING
    val scope = rememberCoroutineScope()

    val settings = overrides.mitm ?: MitmSettings()
    var hostnamesText by remember(settings.hostnames) { mutableStateOf(settings.hostnames.joinToString("\n")) }
    var caCheck by remember { mutableStateOf<MitmAuthorityCheck?>(null) }
    var caTrusted by remember { mutableStateOf(false) }
    var confirmRegen by remember { mutableStateOf(false) }
    var errMsg by remember { mutableStateOf<String?>(null) }

    fun refreshAuthority(clearBypassIfNewlyTrusted: Boolean = false) {
        scope.launch {
            val wasTrusted = caTrusted
            val check = withContext(Dispatchers.IO) { runCatching { MitmAuthority.check(vm.rootDir) }.getOrNull() }
            caCheck = check
            val nowTrusted = if (check != null) {
                withContext(Dispatchers.IO) { MitmAuthority.trusted(check) }
            } else false
            caTrusted = nowTrusted
            if (clearBypassIfNewlyTrusted && !wasTrusted && nowTrusted && connected && !mitmStatus?.bypassed.isNullOrEmpty()) {
                runCatching { vm.clearMitmBypass() }
            }
        }
    }

    LaunchedEffect(Unit) { refreshAuthority(clearBypassIfNewlyTrusted = false) }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                refreshAuthority(clearBypassIfNewlyTrusted = true)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    if (confirmRegen) {
        AlertDialog(
            onDismissRequest = { confirmRegen = false },
            title = { Text(L("重新生成证书？")) },
            text = { Text(L("旧证书将失效，需要重新安装并信任新证书。")) },
            confirmButton = {
                TextButton(onClick = {
                    confirmRegen = false
                    scope.launch {
                        runCatching { vm.generateAuthority(); refreshAuthority() }.onFailure { errMsg = it.message }
                    }
                }) { Text(L("重新生成"), color = ClyntisColors.DangerRed) }
            },
            dismissButton = { TextButton(onClick = { confirmRegen = false }) { Text(L("取消")) } },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("HTTPS 解密")) },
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
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(L("HTTPS 解密"), modifier = Modifier.weight(1f))
                    Switch(
                        checked = settings.enable,
                        onCheckedChange = { on ->
                            scope.launch {
                                runCatching {
                                    if (on && MitmAuthority.load(vm.rootDir) == null) {
                                        vm.generateAuthority()
                                        refreshAuthority()
                                    }
                                    vm.saveMitm(settings.copy(enable = on))
                                }.onFailure { errMsg = it.message }
                            }
                        },
                    )
                }
                if (settings.enable) {
                    RowDivider()
                    val statusDesc = when {
                        caCheck == null -> L("需要先生成证书") to ClyntisColors.DangerRed
                        mitmStatus?.error != null -> mitmStatus!!.error!! to ClyntisColors.DangerRed
                        !caTrusted -> L("证书未被系统信任") to ClyntisColors.WarningOrange
                        settings.hostnames.isEmpty() && overrides.rewrite?.enabled != true -> L("还没有填写要解密的域名") to MaterialTheme.colorScheme.onSurfaceVariant
                        !connected -> L("连接后生效") to MaterialTheme.colorScheme.onSurfaceVariant
                        mitmStatus?.active == true -> L("已开启") to ClyntisColors.ConnectedGreen
                        else -> L("重新连接后生效") to MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    LabeledValueRow(L("状态"), statusDesc.first, valueColor = statusDesc.second)
                }
            }
            SectionFooter(L("对下面列出的域名做中间人解密，记录完整的 URL、请求头和内容。需要先生成证书并让系统信任它。使用证书固定（pinning）的应用会拒绝解密，这些域名会自动改为直接转发。只在分析时开启，用完关掉。"))

            // CA Certificate
            SectionHeader(L("CA 证书"))
            SectionCard {
                val check = caCheck
                if (check == null) {
                    Row(
                        modifier = Modifier.fillMaxWidth().clickable {
                            scope.launch { runCatching { vm.generateAuthority(); refreshAuthority() }.onFailure { errMsg = it.message } }
                        }.padding(16.dp),
                    ) { Text(L("生成证书"), color = MaterialTheme.colorScheme.primary) }
                } else {
                    LabeledValueRow(L("名称"), check.ca.name)
                    RowDivider()
                    LabeledValueRow("SHA-256", check.ca.fingerprint.take(23) + "…", monospaced = true)
                    RowDivider()
                    LabeledValueRow(
                        L("系统信任"),
                        if (caTrusted) L("已信任") else L("未信任"),
                        valueColor = if (caTrusted) ClyntisColors.ConnectedGreen else ClyntisColors.DangerRed,
                    )
                    if (!caTrusted) {
                        RowDivider()
                        Row(
                            modifier = Modifier.fillMaxWidth().clickable {
                                MitmAuthority.createInstallIntent(check)?.let(onLaunchCaInstall)
                            }.padding(16.dp),
                        ) { Text(L("安装 CA 证书"), color = MaterialTheme.colorScheme.primary) }
                        RowDivider()
                        Row(
                            modifier = Modifier.fillMaxWidth().clickable {
                                MitmAuthority.exportCertificateFile(check, context.cacheDir)?.let {
                                    shareFile(context, it, "application/x-x509-ca-cert")
                                }
                            }.padding(16.dp),
                        ) { Text(L("导出证书文件"), color = MaterialTheme.colorScheme.primary) }
                        RowDivider()
                        Row(
                            modifier = Modifier.fillMaxWidth().clickable { refreshAuthority(clearBypassIfNewlyTrusted = true) }.padding(16.dp),
                        ) { Text(L("检查信任状态"), color = MaterialTheme.colorScheme.primary) }
                    }
                    RowDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth().clickable { confirmRegen = true }.padding(16.dp),
                    ) { Text(L("重新生成"), color = ClyntisColors.DangerRed) }
                }
            }
            SectionFooter(L("安装：点「安装 CA 证书」按系统提示完成安装（或在系统 设置 → 安全/加密与凭据 → 安装证书 → CA 证书 中选择导出的证书文件）。"))

            // Hostnames
            SectionHeader(L("解密的域名（每行一个）"))
            SectionCard {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = hostnamesText,
                        onValueChange = { hostnamesText = it },
                        minLines = 4,
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    val parsedHosts = hostnamesText.split('\n', ',')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                    Button(
                        enabled = parsedHosts != settings.hostnames,
                        onClick = {
                            scope.launch {
                                runCatching { vm.saveMitm(settings.copy(hostnames = parsedHosts)) }.onFailure { errMsg = it.message }
                            }
                        },
                    ) { Text(L("保存")) }
                }
            }
            SectionFooter(L("* 匹配任意字符，以 - 开头表示排除。填 * 会解密所有 HTTPS 流量，不建议长期使用。"))

            // Toggles
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(L("宽松校验服务器证书"))
                        Text(
                            L("部分 App 接受域名不完全匹配的证书，如用 *.example.com 访问 a.b.example.com。开启后这类服务器也会解密；证书本身不可信的仍直接转发。立即生效。"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = settings.lenientUpstream ?: false,
                        onCheckedChange = { on -> scope.launch { vm.saveMitm(settings.copy(lenientUpstream = on)) } },
                    )
                }
                RowDivider()
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(L("强制 QUIC 回退到 TCP"))
                        Text(
                            L("拒绝命中解密名单域名的 QUIC（UDP 443）连接，促使支持回退的浏览器或 App 改用 TCP 以便解密；不回退的 App 可能因此无法连接。默认关闭，立即生效。"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = settings.quicFallback ?: false,
                        onCheckedChange = { on -> scope.launch { vm.saveMitm(settings.copy(quicFallback = on)) } },
                    )
                }
            }

            // Bypassed domains
            val bypassed = mitmStatus?.bypassed.orEmpty()
            if (bypassed.isNotEmpty()) {
                SectionHeader(L("无法解密、已改为直接转发的域名（App 不接受证书，或服务器证书校验不通过）"))
                SectionCard {
                    bypassed.forEachIndexed { idx, host ->
                        if (idx > 0) RowDivider()
                        Text(host, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(14.dp))
                    }
                    RowDivider()
                    OutlinedButton(
                        onClick = { scope.launch { vm.clearMitmBypass() } },
                        modifier = Modifier.padding(12.dp),
                    ) { Text(L("重试这些域名")) }
                }
            }

            errMsg?.let { Text(it, color = ClyntisColors.DangerRed, style = MaterialTheme.typography.bodySmall) }
            Spacer(Modifier.height(16.dp))
        }
    }
}
