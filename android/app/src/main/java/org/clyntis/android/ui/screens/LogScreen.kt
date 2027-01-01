package org.clyntis.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FilterList
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.clyntis.android.data.Localization.L
import org.clyntis.android.data.LogEntry
import org.clyntis.android.data.LogFile
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.components.SectionCard
import org.clyntis.android.ui.components.SectionFooter
import org.clyntis.android.ui.components.shareFile
import org.clyntis.android.ui.theme.ClyntisColors

private enum class LogLevelFilter { ALL, INFO, WARNING, ERROR }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LogScreen(
    vm: AppViewModel,
    isVisible: Boolean,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val logFile = vm.diagnostics.logFile

    var entries by remember { mutableStateOf<List<LogEntry>>(emptyList()) }
    var lastStamp by remember { mutableStateOf<LogFile.Stamp?>(null) }
    var filter by remember { mutableStateOf(LogLevelFilter.ALL) }
    var search by remember { mutableStateOf("") }
    var filterMenuOpen by remember { mutableStateOf(false) }

    suspend fun reload(force: Boolean = false) {
        val currentStamp = withContext(Dispatchers.IO) { logFile.currentStamp() }
        if (force || currentStamp != lastStamp) {
            val loaded = withContext(Dispatchers.IO) { logFile.entries() }
            entries = loaded
            lastStamp = currentStamp
        }
    }

    LaunchedEffect(isVisible) {
        if (!isVisible) return@LaunchedEffect
        reload(force = true)
        while (isActive && isVisible) {
            delay(2000L)
            reload(force = false)
        }
    }

    val query = search.trim().lowercase()
    val filtered = remember(entries, filter, query) {
        entries.filter { e ->
            val levelOk = when (filter) {
                LogLevelFilter.ALL -> true
                LogLevelFilter.INFO -> e.level != "debug"
                LogLevelFilter.WARNING -> e.level == "warning" || e.level == "error"
                LogLevelFilter.ERROR -> e.level == "error"
            }
            val queryOk = query.isEmpty() ||
                e.message.lowercase().contains(query) ||
                e.source.lowercase().contains(query)
            levelOk && queryOk
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(L("日志")) },
                actions = {
                    Box {
                        IconButton(onClick = { filterMenuOpen = true }) {
                            Icon(Icons.Filled.FilterList, contentDescription = L("级别"))
                        }
                        DropdownMenu(expanded = filterMenuOpen, onDismissRequest = { filterMenuOpen = false }) {
                            DropdownMenuItem(text = { Text(L("全部")) }, onClick = { filterMenuOpen = false; filter = LogLevelFilter.ALL })
                            DropdownMenuItem(text = { Text(L("信息")) }, onClick = { filterMenuOpen = false; filter = LogLevelFilter.INFO })
                            DropdownMenuItem(text = { Text(L("警告")) }, onClick = { filterMenuOpen = false; filter = LogLevelFilter.WARNING })
                            DropdownMenuItem(text = { Text(L("错误")) }, onClick = { filterMenuOpen = false; filter = LogLevelFilter.ERROR })
                        }
                    }
                    IconButton(onClick = { scope.launch { reload(force = true) } }) {
                        Icon(Icons.Filled.Refresh, contentDescription = null)
                    }
                    IconButton(onClick = {
                        scope.launch {
                            val file = withContext(Dispatchers.IO) { logFile.export(context.cacheDir) }
                            shareFile(context, file, "text/plain")
                        }
                    }) {
                        Icon(Icons.Filled.Share, contentDescription = null)
                    }
                    IconButton(onClick = {
                        scope.launch {
                            withContext(Dispatchers.IO) { logFile.clear() }
                            entries = emptyList()
                            lastStamp = null
                        }
                    }) {
                        Icon(Icons.Filled.Delete, contentDescription = L("清空"))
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
                placeholder = { Text(L("搜索日志")) },
                leadingIcon = { Icon(Icons.Filled.Search, null) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            )

            if (filtered.isEmpty()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        if (entries.isEmpty()) L("暂无日志") else L("无匹配日志"),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                val displayed = filtered.take(500)
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(displayed, key = { it.id }) { item ->
                        SectionCard {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    val timeShort = if (item.timestampText.length > 11) item.timestampText.substring(11) else item.timestampText
                                    Text(
                                        timeShort,
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Text(
                                        item.source,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.weight(1f),
                                    )
                                    val levelColor = when (item.level) {
                                        "error" -> ClyntisColors.DangerRed
                                        "warning" -> ClyntisColors.WarningOrange
                                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                    Text(
                                        item.level.uppercase(),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = levelColor,
                                    )
                                }
                                Text(
                                    item.message,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                    }
                    if (filtered.size > 500) {
                        item {
                            SectionFooter(L("显示最近 500 条，共 {count} 条", mapOf("count" to filtered.size)))
                        }
                    }
                    item { Spacer(Modifier.height(16.dp)) }
                }
            }
        }
    }
}
