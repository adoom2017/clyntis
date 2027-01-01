package org.clyntis.android.vpn

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.clyntis.android.core.CoreException
import org.clyntis.android.core.CoreSession
import org.clyntis.android.data.Localization.L
import org.clyntis.android.data.MitmAuthority
import org.clyntis.android.data.MitmSettings
import java.io.File
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

enum class VpnState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    DISCONNECTING,
}

object TunnelController {
    private val lock = ReentrantLock()
    private var session: CoreSession? = null
    private var rootDir: File? = null

    private val _state = MutableStateFlow(VpnState.DISCONNECTED)
    val state: StateFlow<VpnState> = _state.asStateFlow()

    private val _activeProfileId = MutableStateFlow<String?>(null)
    val activeProfileId: StateFlow<String?> = _activeProfileId.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private val _phase = MutableStateFlow<String?>(null)
    val phase: StateFlow<String?> = _phase.asStateFlow()

    fun attachSession(core: CoreSession, dir: File, profileId: String) {
        lock.withLock {
            session = core
            rootDir = dir
        }
        _activeProfileId.value = profileId
        _lastError.value = null
    }

    fun detachSession(expected: CoreSession? = null) {
        lock.withLock {
            if (expected == null || session === expected) {
                session = null
            }
        }
    }

    fun setState(newState: VpnState, phaseText: String? = null) {
        _state.value = newState
        _phase.value = phaseText
        if (newState == VpnState.DISCONNECTED) {
            _activeProfileId.value = null
        }
    }

    fun clearError() {
        _lastError.value = null
    }

    fun reportFailure(message: String) {
        _lastError.value = message
        setState(VpnState.DISCONNECTED, null)
    }

    private fun requireSession(): Pair<CoreSession, File> = lock.withLock {
        val s = session ?: throw CoreException(L("VPN 未连接。"))
        val dir = rootDir ?: throw CoreException(L("VPN 会话不可用。"))
        s to dir
    }

    suspend fun snapshotBytes(): ByteArray = withContext(Dispatchers.IO) {
        requireSession().first.snapshotBytes()
    }

    suspend fun statusBytes(): ByteArray = withContext(Dispatchers.IO) {
        requireSession().first.statusBytes()
    }

    suspend fun trafficDetailsBytes(host: String? = null): ByteArray = withContext(Dispatchers.IO) {
        requireSession().first.trafficDetailsBytes(host)
    }

    suspend fun setMode(mode: String): ByteArray = withContext(Dispatchers.IO) {
        val core = requireSession().first
        core.updateMode(mode)
        core.snapshotBytes()
    }

    suspend fun select(group: String, node: String): ByteArray = withContext(Dispatchers.IO) {
        val core = requireSession().first
        core.select(group, node)
        core.snapshotBytes()
    }

    suspend fun closeConnection(id: String?): ByteArray = withContext(Dispatchers.IO) {
        val core = requireSession().first
        core.closeConnection(id)
        core.snapshotBytes()
    }

    suspend fun probe(node: String): ByteArray = withContext(Dispatchers.IO) {
        val core = requireSession().first
        runCatching { core.probe(node, timeoutMs = 8_000) }
        core.snapshotBytes()
    }

    suspend fun testRouteBytes(target: String, network: String = "tcp"): ByteArray =
        withContext(Dispatchers.IO) {
            requireSession().first.testRouteBytes(target, network)
        }

    suspend fun dnsLeakBytes(online: Boolean): ByteArray = withContext(Dispatchers.IO) {
        requireSession().first.dnsLeakBytes(online)
    }

    suspend fun updateAdblockAllow(allow: List<String>): ByteArray = withContext(Dispatchers.IO) {
        val core = requireSession().first
        core.updateAdblockAllow(allow)
        core.snapshotBytes()
    }

    suspend fun updateMitm(settings: MitmSettings): ByteArray = withContext(Dispatchers.IO) {
        val (core, dir) = requireSession()
        val auth = MitmAuthority.load(dir)
        val full = settings.copy(caCert = auth?.certPem, caKey = auth?.keyPem)
        core.updateJson(full.coreUpdateJson())
        core.snapshotBytes()
    }

    suspend fun clearMitmBypass(): ByteArray = withContext(Dispatchers.IO) {
        val core = requireSession().first
        core.clearMitmBypass()
        core.snapshotBytes()
    }

    suspend fun requestsBytes(after: Long): ByteArray = withContext(Dispatchers.IO) {
        requireSession().first.requestsBytes(after, 300)
    }

    suspend fun requestDetailBytes(id: Long): ByteArray = withContext(Dispatchers.IO) {
        requireSession().first.requestDetailBytes(id)
    }

    suspend fun exportRequestsBytes(csv: Boolean): ByteArray = withContext(Dispatchers.IO) {
        requireSession().first.exportRequestsBytes(csv)
    }

    suspend fun clearRequests(): ByteArray = withContext(Dispatchers.IO) {
        val core = requireSession().first
        core.clearRequests()
        core.snapshotBytes()
    }
}
