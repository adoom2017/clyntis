package org.clyntis.android.ui

import android.app.Application
import android.content.Intent
import android.net.VpnService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import org.clyntis.android.ClyntisApp
import org.clyntis.android.core.CoreException
import org.clyntis.android.core.CoreSession
import org.clyntis.android.core.CoreSnapshot
import org.clyntis.android.core.CoreStatus
import org.clyntis.android.core.CosTarget
import org.clyntis.android.core.DnsLeakResult
import org.clyntis.android.core.NodeStatus
import org.clyntis.android.core.NodesExportResult
import org.clyntis.android.core.NodesImportResult
import org.clyntis.android.core.ProfileNodes
import org.clyntis.android.core.ProxyGroup
import org.clyntis.android.core.RequestDetail
import org.clyntis.android.core.RequestPage
import org.clyntis.android.core.RouteTestResult
import org.clyntis.android.core.SkippedRule
import org.clyntis.android.core.TailscaleNodeInput
import org.clyntis.android.core.ConnectionInfo
import org.clyntis.android.core.AdblockStatus
import org.clyntis.android.core.MitmStatus
import org.clyntis.android.core.RewriteStatus
import org.clyntis.android.core.TrafficDetails
import org.clyntis.android.data.AdblockSettings
import org.clyntis.android.data.AppOverrides
import org.clyntis.android.data.ConfigCrypto
import org.clyntis.android.data.CosCredentials
import org.clyntis.android.data.CosStore
import org.clyntis.android.data.CustomRules
import org.clyntis.android.data.Localization.L
import org.clyntis.android.data.MitmAuthority
import org.clyntis.android.data.MitmSettings
import org.clyntis.android.data.Profile
import org.clyntis.android.data.RemoteConfigImporter
import org.clyntis.android.data.RewriteSettings
import org.clyntis.android.vpn.ClyntisVpnService
import org.clyntis.android.vpn.TunnelController
import org.clyntis.android.vpn.VpnState
import java.io.File

data class PendingEncryptedImport(
    val name: String,
    val data: ByteArray,
)

enum class AdblockEffectiveState { OFF, ACTIVE, PENDING }

class AppViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as ClyntisApp
    val rootDir: File = app.rootDir
    val store = app.profileStore
    val diagnostics = app.diagnostics
    val cosStore = CosStore(app)
    private val prefs = app.prefs
    private val json = Json { ignoreUnknownKeys = true }

    private val _profiles = MutableStateFlow<List<Profile>>(emptyList())
    val profiles: StateFlow<List<Profile>> = _profiles.asStateFlow()

    private val _selectedId = MutableStateFlow<String?>(null)
    val selectedId: StateFlow<String?> = _selectedId.asStateFlow()

    val vpnState: StateFlow<VpnState> = TunnelController.state
    val phase: StateFlow<String?> = TunnelController.phase

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _startPending = MutableStateFlow(false)
    val startPending: StateFlow<Boolean> = _startPending.asStateFlow()

    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()

    private val _upload = MutableStateFlow(0L)
    val upload: StateFlow<Long> = _upload.asStateFlow()

    private val _download = MutableStateFlow(0L)
    val download: StateFlow<Long> = _download.asStateFlow()

    private val _connectionCount = MutableStateFlow(0)
    val connectionCount: StateFlow<Int> = _connectionCount.asStateFlow()

    private val _mode = MutableStateFlow("rule")
    val mode: StateFlow<String> = _mode.asStateFlow()

    private val _groups = MutableStateFlow<List<ProxyGroup>>(emptyList())
    val groups: StateFlow<List<ProxyGroup>> = _groups.asStateFlow()

    private val _proxies = MutableStateFlow<List<String>>(emptyList())
    val proxies: StateFlow<List<String>> = _proxies.asStateFlow()

    private val _nodeStatus = MutableStateFlow<Map<String, NodeStatus>>(emptyMap())
    val nodeStatus: StateFlow<Map<String, NodeStatus>> = _nodeStatus.asStateFlow()

    private val _connections = MutableStateFlow<List<ConnectionInfo>>(emptyList())
    val connections: StateFlow<List<ConnectionInfo>> = _connections.asStateFlow()

    private val _adblock = MutableStateFlow<AdblockStatus?>(null)
    val adblock: StateFlow<AdblockStatus?> = _adblock.asStateFlow()

    private val _runtimeAdblockAllow = MutableStateFlow<List<String>>(emptyList())
    val runtimeAdblockAllow: StateFlow<List<String>> = _runtimeAdblockAllow.asStateFlow()

    private val _mitm = MutableStateFlow<MitmStatus?>(null)
    val mitm: StateFlow<MitmStatus?> = _mitm.asStateFlow()

    private val _rewrite = MutableStateFlow<RewriteStatus?>(null)
    val rewrite: StateFlow<RewriteStatus?> = _rewrite.asStateFlow()

    private val _currentNetworks = MutableStateFlow<List<String>?>(null)
    val currentNetworks: StateFlow<List<String>?> = _currentNetworks.asStateFlow()

    private val _probing = MutableStateFlow<Set<String>>(emptySet())
    val probing: StateFlow<Set<String>> = _probing.asStateFlow()

    private val _customRules = MutableStateFlow<List<String>>(emptyList())
    val customRules: StateFlow<List<String>> = _customRules.asStateFlow()

    private val _overrides = MutableStateFlow(AppOverrides())
    val overrides: StateFlow<AppOverrides> = _overrides.asStateFlow()

    private val _autoReconnect = MutableStateFlow(prefs.getBoolean(ClyntisApp.KEY_AUTO_RECONNECT, false))
    val autoReconnect: StateFlow<Boolean> = _autoReconnect.asStateFlow()

    private val _nodesView = MutableStateFlow(prefs.getString(ClyntisApp.KEY_NODES_VIEW, "groups") ?: "groups")
    val nodesView: StateFlow<String> = _nodesView.asStateFlow()

    private val _pendingEncryptedImport = MutableStateFlow<PendingEncryptedImport?>(null)
    val pendingEncryptedImport: StateFlow<PendingEncryptedImport?> = _pendingEncryptedImport.asStateFlow()

    private var startTimeoutJob: Job? = null
    private var requestPermissionLauncher: ((Intent) -> Unit)? = null

    init {
        load()
        viewModelScope.launch {
            TunnelController.state.collect { st ->
                if (st != VpnState.DISCONNECTED) {
                    endStartWait()
                }
                if (st == VpnState.DISCONNECTED) {
                    stopRetryingFailedStarts()
                    clearLiveTelemetry()
                }
            }
        }
        viewModelScope.launch {
            TunnelController.lastError.collect { msg ->
                if (!msg.isNullOrBlank()) {
                    _error.value = msg
                    TunnelController.clearError()
                }
            }
        }
    }

    fun attachVpnPermissionRequester(requester: (Intent) -> Unit) {
        requestPermissionLauncher = requester
    }

    fun load() {
        viewModelScope.launch {
            try {
                _customRules.value = CustomRules.load(rootDir)
                _overrides.value = AppOverrides.load(rootDir)
                val list = withContext(Dispatchers.IO) { store.profiles() }
                _profiles.value = list
                val saved = prefs.getString(ClyntisApp.KEY_SELECTED_PROFILE, null)
                val activeId = TunnelController.activeProfileId.value
                val targetId = activeId?.takeIf { id -> list.any { it.id == id } }
                    ?: saved?.takeIf { id -> list.any { it.id == id } }
                    ?: list.firstOrNull()?.id
                _selectedId.value = targetId
                if (targetId != null) {
                    prefs.edit().putString(ClyntisApp.KEY_SELECTED_PROFILE, targetId).apply()
                }
            } catch (t: Throwable) {
                diagnostics.logError("app", "load: ${t.message}")
                _error.value = t.message
            }
        }
    }

    fun selectedProfile(): Profile? = _profiles.value.firstOrNull { it.id == _selectedId.value }

    fun isConnected(): Boolean =
        vpnState.value == VpnState.CONNECTED || vpnState.value == VpnState.RECONNECTING

    fun isActive(): Boolean = vpnState.value != VpnState.DISCONNECTED

    fun statusText(): String = when (vpnState.value) {
        VpnState.CONNECTED -> L("已连接")
        VpnState.CONNECTING -> L("正在连接")
        VpnState.DISCONNECTING -> L("正在断开")
        VpnState.RECONNECTING -> L("正在重连")
        VpnState.DISCONNECTED -> L("未连接")
    }

    fun clearError() {
        _error.value = null
    }

    fun setError(message: String?) {
        _error.value = message
    }

    fun selectProfile(id: String) {
        if (isActive() || _busy.value) return
        _selectedId.value = id
        prefs.edit().putString(ClyntisApp.KEY_SELECTED_PROFILE, id).apply()
    }

    fun setAutoReconnect(enabled: Boolean) {
        _autoReconnect.value = enabled
        prefs.edit().putBoolean(ClyntisApp.KEY_AUTO_RECONNECT, enabled).apply()
    }

    fun setNodesView(view: String) {
        _nodesView.value = view
        prefs.edit().putString(ClyntisApp.KEY_NODES_VIEW, view).apply()
    }

    fun toggleConnection() {
        if (_busy.value || _startPending.value) return
        if (isActive()) {
            disconnect()
            return
        }
        val selected = selectedProfile()
        if (selected == null) {
            _error.value = L("请先导入配置。")
            return
        }
        val prepareIntent = VpnService.prepare(app)
        if (prepareIntent != null) {
            val launcher = requestPermissionLauncher
            if (launcher != null) {
                launcher(prepareIntent)
            } else {
                _error.value = L("未授予 VPN 权限，连接已取消。")
            }
            return
        }
        startTunnelWithValidation(selected)
    }

    fun onVpnPermissionResult(granted: Boolean) {
        if (!granted) {
            _error.value = L("未授予 VPN 权限，连接已取消。")
            return
        }
        val selected = selectedProfile() ?: return
        startTunnelWithValidation(selected)
    }

    private fun startTunnelWithValidation(selected: Profile) {
        viewModelScope.launch {
            if (_busy.value || _startPending.value) return@launch
            _busy.value = true
            try {
                withContext(Dispatchers.IO) {
                    val raw = store.configuration(selected.id)
                    val (withRules, skipped) = CustomRules.applied(raw, rootDir)
                    if (skipped.isNotEmpty()) {
                        diagnostics.logWarning("app", "connect: ${skipped.size} custom rule(s) skipped")
                    }
                    val merged = _overrides.value.withMitmAuthority(rootDir).applied(withRules)
                    CoreSession.validate(merged)
                    diagnostics.collectCoreLogs()
                }
                ClyntisVpnService.start(app, selected.id, source = "app")
                awaitSystemStart()
            } catch (t: Throwable) {
                diagnostics.logError("app", "connect failed: ${t.message}")
                _error.value = t.message
            } finally {
                _busy.value = false
            }
        }
    }

    fun disconnect() {
        viewModelScope.launch {
            if (_busy.value) return@launch
            _busy.value = true
            endStartWait()
            try {
                ClyntisVpnService.stop(app)
            } finally {
                _busy.value = false
            }
        }
    }

    fun reconnect() {
        val selected = selectedProfile() ?: return
        viewModelScope.launch {
            if (_busy.value) return@launch
            _busy.value = true
            try {
                ClyntisVpnService.stop(app)
                var waited = 0
                while (vpnState.value != VpnState.DISCONNECTED && waited < 50) {
                    delay(100L)
                    waited++
                }
                withContext(Dispatchers.IO) {
                    val raw = store.configuration(selected.id)
                    val (withRules, _) = CustomRules.applied(raw, rootDir)
                    val merged = _overrides.value.withMitmAuthority(rootDir).applied(withRules)
                    CoreSession.validate(merged)
                }
                ClyntisVpnService.start(app, selected.id, source = "app")
                awaitSystemStart()
            } catch (t: Throwable) {
                _error.value = t.message
            } finally {
                _busy.value = false
            }
        }
    }

    private fun awaitSystemStart() {
        _startPending.value = true
        startTimeoutJob?.cancel()
        startTimeoutJob = viewModelScope.launch {
            delay(10_000L)
            if (_startPending.value && vpnState.value == VpnState.DISCONNECTED) {
                _startPending.value = false
                diagnostics.logWarning("app", "VPN did not leave disconnected state within 10s")
                _error.value = L("系统还没有启动 VPN，请稍候或检查系统 VPN 设置。")
            }
        }
    }

    private fun endStartWait() {
        _startPending.value = false
        startTimeoutJob?.cancel()
        startTimeoutJob = null
    }

    private fun stopRetryingFailedStarts() {
        val failures = diagnostics.recentStartFailures(300.0)
        if (failures.size >= 3 && _autoReconnect.value) {
            setAutoReconnect(false)
            diagnostics.clearStartFailures()
            val reason = failures.lastOrNull()?.reason ?: ""
            _error.value = L(
                "VPN 连续 {count} 次启动失败，已暂停自动重连：{reason}",
                mapOf("count" to failures.size, "reason" to reason),
            )
        }
    }

    private fun clearLiveTelemetry() {
        _upload.value = 0L
        _download.value = 0L
        _connectionCount.value = 0
        _groups.value = emptyList()
        _proxies.value = emptyList()
        _nodeStatus.value = emptyMap()
        _connections.value = emptyList()
        _adblock.value = null
        _runtimeAdblockAllow.value = emptyList()
        _currentNetworks.value = null
        _mitm.value = null
        _rewrite.value = null
    }

    suspend fun refreshStatus() {
        if (!isConnected()) return
        runCatching {
            val bytes = TunnelController.statusBytes()
            val st = withContext(Dispatchers.Default) {
                json.decodeFromString<CoreStatus>(bytes.toString(Charsets.UTF_8))
            }
            st.error?.let { throw CoreException(it) }
            if (st.stopped == true) throw CoreException(L("内核已停止，请重新连接。"))
            _upload.value = st.upload ?: 0L
            _download.value = st.download ?: 0L
            _connectionCount.value = st.connections ?: 0
        }
    }

    suspend fun refreshSnapshot() {
        if (!isConnected()) return
        runCatching {
            val bytes = TunnelController.snapshotBytes()
            applySnapshot(bytes)
        }.onFailure { err ->
            if (err !is CancellationException) {
                diagnostics.logWarning("app", "snapshot failed: ${err.message}")
            }
        }
    }

    private suspend fun applySnapshot(bytes: ByteArray) {
        val (snap, sortedConnections) = withContext(Dispatchers.Default) {
            val decoded = json.decodeFromString<CoreSnapshot>(bytes.toString(Charsets.UTF_8))
            decoded to ConnectionInfo.sorted(decoded.connections.orEmpty())
        }
        snap.error?.let { throw CoreException(it) }
        if (snap.stopped == true) throw CoreException(L("内核已停止，请重新连接。"))
        _upload.value = snap.upload ?: 0L
        _download.value = snap.download ?: 0L
        _connectionCount.value = sortedConnections.size
        _connections.value = sortedConnections
        _adblock.value = snap.adblock
        _mitm.value = snap.mitm
        _rewrite.value = snap.rewrite
        snap.config?.let { cfg ->
            _mode.value = cfg.mode ?: "rule"
            val selections = snap.selections.orEmpty()
            _groups.value = cfg.proxyGroups.orEmpty().map { g ->
                ProxyGroup(
                    name = g.name,
                    type = g.type ?: "",
                    nodes = g.proxies,
                    selected = selections[g.name],
                )
            }
            _proxies.value = cfg.proxies.orEmpty().map { it.name }
        }
        _nodeStatus.value = snap.proxies.orEmpty()
        _currentNetworks.value = if (snap.network?.defined == true) {
            snap.network.networks.orEmpty()
        } else {
            null
        }
    }

    fun setMode(newMode: String) {
        if (!isConnected() || _busy.value) return
        viewModelScope.launch {
            _busy.value = true
            try {
                applySnapshot(TunnelController.setMode(newMode))
            } catch (t: Throwable) {
                _error.value = t.message
            } finally {
                _busy.value = false
            }
        }
    }

    fun selectProxy(group: String, node: String) {
        if (!isConnected() || _busy.value) return
        viewModelScope.launch {
            _busy.value = true
            try {
                applySnapshot(TunnelController.select(group, node))
            } catch (t: Throwable) {
                _error.value = t.message
            } finally {
                _busy.value = false
            }
        }
    }

    fun probe(node: String) {
        if (!isConnected() || _probing.value.contains(node)) return
        viewModelScope.launch {
            _probing.value = _probing.value + node
            try {
                applySnapshot(TunnelController.probe(node))
            } catch (_: Throwable) {
            } finally {
                _probing.value = _probing.value - node
            }
        }
    }

    fun probeAll() {
        val targets = _proxies.value.filter { name ->
            _nodeStatus.value[name]?.probeable == true
        }
        if (!isConnected() || targets.isEmpty()) return
        viewModelScope.launch {
            val sem = Semaphore(2)
            coroutineScope {
                targets.map { node ->
                    async {
                        sem.withPermit {
                            if (!isConnected() || _probing.value.contains(node)) return@withPermit
                            _probing.value = _probing.value + node
                            try {
                                applySnapshot(TunnelController.probe(node))
                            } catch (_: Throwable) {
                            } finally {
                                _probing.value = _probing.value - node
                            }
                        }
                    }
                }.awaitAll()
            }
        }
    }

    suspend fun fetchTrafficDetails(host: String? = null): TrafficDetails {
        val bytes = TunnelController.trafficDetailsBytes(host)
        return withContext(Dispatchers.Default) {
            json.decodeFromString(bytes.toString(Charsets.UTF_8))
        }
    }

    suspend fun closeConnection(id: String?) {
        applySnapshot(TunnelController.closeConnection(id))
    }

    suspend fun testRoute(target: String, network: String): RouteTestResult {
        val bytes = TunnelController.testRouteBytes(target, network)
        return withContext(Dispatchers.Default) {
            json.decodeFromString(bytes.toString(Charsets.UTF_8))
        }
    }

    suspend fun dnsLeak(online: Boolean): DnsLeakResult {
        val bytes = TunnelController.dnsLeakBytes(online)
        return withContext(Dispatchers.Default) {
            json.decodeFromString(bytes.toString(Charsets.UTF_8))
        }
    }

    suspend fun fetchRequests(after: Long): RequestPage {
        val bytes = TunnelController.requestsBytes(after)
        return withContext(Dispatchers.Default) {
            json.decodeFromString(bytes.toString(Charsets.UTF_8))
        }
    }

    suspend fun requestDetail(id: Long): RequestDetail {
        val bytes = TunnelController.requestDetailBytes(id)
        return withContext(Dispatchers.Default) {
            json.decodeFromString(bytes.toString(Charsets.UTF_8))
        }
    }

    suspend fun exportRequests(csv: Boolean): File {
        val bytes = TunnelController.exportRequestsBytes(csv)
        val ext = if (csv) "csv" else "har"
        val out = File(app.cacheDir, "clyntis-requests-${System.currentTimeMillis() / 1000L}.$ext")
        withContext(Dispatchers.IO) { out.writeBytes(bytes) }
        return out
    }

    suspend fun clearRequests() {
        applySnapshot(TunnelController.clearRequests())
    }

    // Profile CRUD
    fun handlePickedFile(name: String, bytes: ByteArray) {
        if (bytes.isEmpty() || bytes.size > RemoteConfigImporter.MAXIMUM_ENCRYPTED_BYTES) {
            _error.value = L("配置为空或超过大小限制。")
            return
        }
        if (ConfigCrypto.looksEncrypted(bytes)) {
            _pendingEncryptedImport.value = PendingEncryptedImport(name = name, data = bytes)
            return
        }
        viewModelScope.launch {
            runCatching {
                importConfiguration(name, bytes)
            }.onFailure { _error.value = it.message }
        }
    }

    fun dismissPendingEncryptedImport() {
        _pendingEncryptedImport.value = null
    }

    suspend fun confirmEncryptedImport(password: String) {
        val pending = _pendingEncryptedImport.value ?: return
        val decrypted = withContext(Dispatchers.IO) {
            ConfigCrypto.decrypt(pending.data, password, rootDir)
        }
        importConfiguration(pending.name, decrypted)
        _pendingEncryptedImport.value = null
    }

    suspend fun importConfiguration(
        name: String,
        data: ByteArray,
        source: String? = null,
        encrypted: Boolean? = null,
    ): Profile {
        val added = withContext(Dispatchers.IO) {
            store.add(
                name = name,
                configuration = data,
                source = source,
                encrypted = encrypted,
            ) { bytes, _ ->
                CustomRules.validateSource(bytes, rootDir)
            }
        }
        reloadProfiles(selectNewId = if (!isActive()) added.id else null)
        return added
    }

    suspend fun importFromUrl(url: String, name: String?, password: String?): Profile {
        val imported = withContext(Dispatchers.IO) {
            RemoteConfigImporter.fetch(url, name, password, rootDir)
        }
        return importConfiguration(
            name = imported.name,
            data = imported.data,
            source = imported.sourceUrl,
            encrypted = imported.encrypted,
        )
    }

    suspend fun importNodeLinks(
        text: String,
        mode: String,
        name: String,
        password: String?,
    ): NodesImportResult {
        val result = withContext(Dispatchers.IO) {
            CoreSession.importNodeLinks(text, mode, password)
        }
        val profileName = name.trim().takeIf { it.isNotEmpty() }
            ?: result.nodes.firstOrNull()?.name
            ?: L("我的节点")
        importConfiguration(profileName, result.yaml.toByteArray(Charsets.UTF_8))
        return result
    }

    suspend fun importTailscaleNode(
        input: TailscaleNodeInput,
        mode: String,
        name: String,
    ): NodesImportResult {
        val result = withContext(Dispatchers.IO) {
            CoreSession.importTailscaleNode(input, mode)
        }
        val profileName = name.trim().takeIf { it.isNotEmpty() }
            ?: result.nodes.firstOrNull()?.name
            ?: "Tailscale"
        importConfiguration(profileName, result.yaml.toByteArray(Charsets.UTF_8))
        return result
    }

    suspend fun updateFromSource(profile: Profile, password: String? = null): Profile {
        val url = profile.source ?: throw CoreException(L("此配置不是从链接导入的。"))
        val imported = withContext(Dispatchers.IO) {
            RemoteConfigImporter.fetch(url, profile.name, password, rootDir)
        }
        val updated = withContext(Dispatchers.IO) {
            store.replaceConfiguration(profile.id, imported.data) { bytes, _ ->
                CustomRules.validateSource(bytes, rootDir)
            }
        }
        reloadProfiles()
        return updated
    }

    suspend fun renameProfile(profile: Profile, to: String): Profile {
        val updated = withContext(Dispatchers.IO) { store.rename(profile.id, to) }
        reloadProfiles()
        return updated
    }

    suspend fun configurationText(profileId: String): String = withContext(Dispatchers.IO) {
        store.configuration(profileId).toString(Charsets.UTF_8)
    }

    suspend fun saveConfiguration(text: String, profileId: String) {
        withContext(Dispatchers.IO) {
            store.replaceConfiguration(profileId, text.toByteArray(Charsets.UTF_8)) { bytes, _ ->
                CustomRules.validateSource(bytes, rootDir)
            }
        }
        reloadProfiles()
    }

    suspend fun removeProfile(profile: Profile) {
        if (isActive() || _busy.value) return
        withContext(Dispatchers.IO) { store.remove(profile.id) }
        reloadProfiles()
    }

    suspend fun profileNodes(profileId: String): ProfileNodes = withContext(Dispatchers.IO) {
        CoreSession.profileNodes(store.configuration(profileId))
    }

    suspend fun addNodeLinks(profileId: String, text: String, password: String?): NodesImportResult {
        val result = withContext(Dispatchers.IO) {
            val existing = store.configuration(profileId)
            val res = CoreSession.addNodeLinks(existing, text, password)
            store.replaceConfiguration(profileId, res.yaml.toByteArray(Charsets.UTF_8)) { bytes, _ ->
                CustomRules.validateSource(bytes, rootDir)
            }
            res
        }
        reloadProfiles()
        return result
    }

    suspend fun addTailscaleNode(profileId: String, input: TailscaleNodeInput): NodesImportResult {
        val result = withContext(Dispatchers.IO) {
            val existing = store.configuration(profileId)
            val res = CoreSession.addTailscaleNode(existing, input)
            store.replaceConfiguration(profileId, res.yaml.toByteArray(Charsets.UTF_8)) { bytes, _ ->
                CustomRules.validateSource(bytes, rootDir)
            }
            res
        }
        reloadProfiles()
        return result
    }

    suspend fun exportNodeLinks(profileId: String, password: String?): NodesExportResult =
        withContext(Dispatchers.IO) {
            CoreSession.exportNodeLinks(store.configuration(profileId), password)
        }

    suspend fun updateProfileNodes(
        profileId: String,
        removeNames: List<String>,
        autoRouting: String?,
    ) {
        withContext(Dispatchers.IO) {
            val existing = store.configuration(profileId)
            val next = CoreSession.updateProfileNodes(existing, removeNames, autoRouting)
            store.replaceConfiguration(profileId, next) { bytes, _ ->
                CustomRules.validateSource(bytes, rootDir)
            }
        }
        reloadProfiles()
    }

    suspend fun encryptedConfiguration(profileId: String, password: String): ByteArray =
        withContext(Dispatchers.IO) {
            val plain = store.configuration(profileId)
            ConfigCrypto.encrypt(plain, password, rootDir)
        }

    suspend fun publishToCos(profileId: String, target: CosTarget, password: String) {
        val creds = cosStore.loadCredentials()
            ?: throw CoreException(L("请先在「配置 → 远程发布」中填写腾讯云 COS 的 SecretId 和 SecretKey。"))
        withContext(Dispatchers.IO) {
            val encrypted = ConfigCrypto.encrypt(store.configuration(profileId), password, rootDir)
            CoreSession.cosPut(target, creds.secretId, creds.secretKey, encrypted)
            cosStore.saveTarget(profileId, target)
        }
    }

    // Custom Rules & Network Defaults
    suspend fun customRuleTargets(): List<String> {
        val profile = selectedProfile() ?: return listOf("DIRECT", "REJECT")
        return withContext(Dispatchers.IO) {
            runCatching {
                CoreSession.ruleTargets(store.configuration(profile.id))
            }.getOrDefault(listOf("DIRECT", "REJECT"))
        }
    }

    suspend fun skippedCustomRules(): Map<String, String> {
        val profile = selectedProfile() ?: return emptyMap()
        if (_customRules.value.isEmpty()) return emptyMap()
        return withContext(Dispatchers.IO) {
            runCatching {
                val (_, skipped) = CustomRules.applied(store.configuration(profile.id), rootDir)
                skipped.associate { it.rule to it.reason }
            }.getOrDefault(emptyMap())
        }
    }

    fun saveCustomRules(rules: List<String>) {
        CustomRules.save(rules, rootDir)
        _customRules.value = CustomRules.load(rootDir)
    }

    suspend fun blockDomain(host: String, includeSubdomains: Boolean) {
        val prefix = if (includeSubdomains) "DOMAIN-SUFFIX" else "DOMAIN"
        val rule = "$prefix,$host,REJECT"
        val next = listOf(rule) + _customRules.value.filterNot { it == rule }
        withContext(Dispatchers.IO) { saveCustomRules(next) }
    }

    // Overrides / Adblock / MITM / Rewrite
    fun saveOverrides(next: AppOverrides) {
        AppOverrides.save(next, rootDir)
        _overrides.value = next
    }

    fun adblockSummaryState(): AdblockEffectiveState {
        if (isConnected()) {
            if (_adblock.value?.enabled == true) return AdblockEffectiveState.ACTIVE
            if (_overrides.value.adblock?.enabled == true) return AdblockEffectiveState.PENDING
            return AdblockEffectiveState.OFF
        }
        return if (_overrides.value.adblock?.enabled == true) AdblockEffectiveState.ACTIVE else AdblockEffectiveState.OFF
    }

    fun adblockSummaryText(): String = when (adblockSummaryState()) {
        AdblockEffectiveState.ACTIVE -> L("已拦截 {value} 次", mapOf("value" to (_adblock.value?.total ?: 0)))
        AdblockEffectiveState.PENDING -> L("重新连接后生效")
        AdblockEffectiveState.OFF -> L("未开启")
    }

    suspend fun saveAdblock(next: AdblockSettings): Boolean {
        val previous = _overrides.value.adblock
        val onlyAllowChanged = previous != null &&
            previous.withoutAllow == next.withoutAllow &&
            _adblock.value?.enabled == true
        val updated = _overrides.value.copy(adblock = next)
        saveOverrides(updated)
        if (onlyAllowChanged && isConnected()) {
            applySnapshot(TunnelController.updateAdblockAllow(next.allow))
            return false
        }
        return isActive()
    }

    suspend fun allowAdblock(domain: String) {
        val clean = domain.trim().lowercase()
        if (clean.isEmpty()) return
        val currentSettings = _overrides.value.adblock
        if (currentSettings != null) {
            if (clean in currentSettings.allow) return
            val next = currentSettings.copy(allow = currentSettings.allow + clean)
            saveAdblock(next)
            return
        }
        if (clean in _runtimeAdblockAllow.value) return
        val nextRuntime = _runtimeAdblockAllow.value + clean
        _runtimeAdblockAllow.value = nextRuntime
        if (isConnected()) {
            applySnapshot(TunnelController.updateAdblockAllow(nextRuntime))
        }
    }

    suspend fun saveMitm(next: MitmSettings) {
        val updated = _overrides.value.copy(mitm = next)
        saveOverrides(updated)
        if (isConnected()) {
            val full = next.copy(
                caCert = MitmAuthority.load(rootDir)?.certPem,
                caKey = MitmAuthority.load(rootDir)?.keyPem,
            )
            applySnapshot(TunnelController.updateMitm(full))
        }
    }

    suspend fun generateAuthority() {
        withContext(Dispatchers.IO) { MitmAuthority.generate(rootDir) }
        val current = _overrides.value.mitm
        if (current != null && isConnected()) {
            saveMitm(current)
        }
    }

    suspend fun clearMitmBypass() {
        if (!isConnected()) return
        applySnapshot(TunnelController.clearMitmBypass())
    }

    fun saveRewrite(next: RewriteSettings): Boolean {
        saveOverrides(_overrides.value.copy(rewrite = next))
        return isActive()
    }

    private suspend fun reloadProfiles(selectNewId: String? = null) {
        val list = withContext(Dispatchers.IO) { store.profiles() }
        _profiles.value = list
        if (selectNewId != null) {
            _selectedId.value = selectNewId
            prefs.edit().putString(ClyntisApp.KEY_SELECTED_PROFILE, selectNewId).apply()
        } else if (_selectedId.value == null || list.none { it.id == _selectedId.value }) {
            val fallback = list.firstOrNull()?.id
            _selectedId.value = fallback
            prefs.edit().putString(ClyntisApp.KEY_SELECTED_PROFILE, fallback).apply()
        }
    }
}
