package org.clyntis.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import org.clyntis.android.ClyntisApp
import org.clyntis.android.MainActivity
import org.clyntis.android.R
import org.clyntis.android.core.CoreException
import org.clyntis.android.core.CoreSession
import org.clyntis.android.core.CoreStatus
import org.clyntis.android.core.VpnProtector
import org.clyntis.android.data.AppOverrides
import org.clyntis.android.data.CustomRules
import org.clyntis.android.data.Diagnostics
import org.clyntis.android.data.Localization.L
import org.clyntis.android.data.ProfileStore
import java.io.File

class ClyntisVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunnelMutex = Mutex()
    private var activeJob: Job? = null
    private var logJob: Job? = null
    private var healthJob: Job? = null
    private var stallJob: Job? = null
    private var ipv6ReconfigureJob: Job? = null

    @Volatile
    private var core: CoreSession? = null
    @Volatile
    private var tunPfd: ParcelFileDescriptor? = null
    @Volatile
    private var networkMonitor: NetworkMonitor? = null
    @Volatile
    private var currentProfileId: String? = null
    @Volatile
    private var currentMergedYaml: ByteArray? = null
    @Volatile
    private var currentProfileDir: File? = null
    @Volatile
    private var profileIPv6: Boolean = false
    @Volatile
    private var routesIPv6: Boolean = false
    @Volatile
    private var stopping: Boolean = false

    private var sleepStartedElapsedMs: Long = 0L
    private var stallCount: Int = 0
    private var stallStartedElapsedMs: Long = 0L
    private var stallProbeAttempts: Int = 0
    private var wakeReceiver: BroadcastReceiver? = null

    private lateinit var store: ProfileStore
    private lateinit var diagnostics: Diagnostics

    override fun onCreate() {
        super.onCreate()
        val app = applicationContext as ClyntisApp
        store = app.profileStore
        diagnostics = app.diagnostics
        ensureNotificationChannel()
        registerWakeReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnSession(userRequested = true)
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                val profileId = intent?.getStringExtra(EXTRA_PROFILE_ID)
                    ?: getSharedPreferences(ClyntisApp.PREFS_NAME, Context.MODE_PRIVATE)
                        .getString(ClyntisApp.KEY_SELECTED_PROFILE, null)
                val source = intent?.getStringExtra(EXTRA_SOURCE) ?: "system"
                if (profileId.isNullOrBlank()) {
                    diagnostics.logError("tunnel", "start ignored: missing profileID")
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForegroundWithNotification(L("正在连接"), profileNameFor(profileId))
                startVpnSession(profileId, source)
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        diagnostics.logWarning("tunnel", "VPN permission revoked by system")
        stopVpnSession(userRequested = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterWakeReceiver()
        teardownCoreAndTun()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startVpnSession(profileId: String, source: String) {
        activeJob?.cancel()
        stopping = false
        TunnelController.setState(VpnState.CONNECTING)
        activeJob = serviceScope.launch {
            var step = "prepare"
            try {
                diagnostics.logInfo("tunnel", "start: source=$source profile=$profileId")
                val profileDir = store.directory(profileId)
                if (!profileDir.isDirectory) {
                    throw CoreException(L("缺少有效的 VPN 配置。"))
                }
                reportCorePanics(profileDir)

                step = "load configuration"
                val rawYaml = store.configuration(profileId)
                val (withRules, skipped) = CustomRules.applied(rawYaml, store.rootDirectory)
                if (skipped.isNotEmpty()) {
                    diagnostics.logWarning("tunnel", "start: ${skipped.size} custom rule(s) skipped")
                }
                val overrides = AppOverrides.load(store.rootDirectory)
                    .withMitmAuthority(store.rootDirectory)
                val mergedBytes = overrides.applied(withRules)

                currentProfileId = profileId
                currentProfileDir = profileDir
                currentMergedYaml = mergedBytes

                step = "create core"
                val session = CoreSession(mergedBytes, profileDir, VpnProtector { fd -> protect(fd) })
                core = session
                TunnelController.attachSession(session, store.rootDirectory, profileId)

                profileIPv6 = session.enablesIPv6()
                val monitor = NetworkMonitor(this@ClyntisVpnService, serviceScope) { snapshot, diff ->
                    handleNetworkSettled(snapshot, diff)
                }
                networkMonitor = monitor
                val initialNet = monitor.currentSnapshot()
                routesIPv6 = profileIPv6 && initialNet.ipv6

                step = "establish TUN"
                val pfd = establishTun(routesIPv6)
                tunPfd = pfd
                session.setTunFd(pfd.fd)

                step = "start core"
                session.start()
                session.reportNetwork(initialNet.toFactsPayload(), reconnect = false)
                monitor.start(initial = initialNet)

                diagnostics.clearStartFailures()
                TunnelController.setState(VpnState.CONNECTED)
                updateNotification(L("已连接"), profileNameFor(profileId))
                diagnostics.logInfo(
                    "tunnel",
                    "started: ipv6=$routesIPv6 iface=${initialNet.primaryInterface ?: "none"} kind=${initialNet.primaryKind ?: "none"}",
                )

                startTimers(session)
            } catch (t: Throwable) {
                val msg = t.message ?: L("内核操作失败。")
                diagnostics.logError("tunnel", "start failed at $step: $msg")
                diagnostics.recordStartFailure("$step: $msg")
                teardownCoreAndTun()
                TunnelController.reportFailure(msg)
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    private fun stopVpnSession(userRequested: Boolean) {
        if (stopping) return
        stopping = true
        TunnelController.setState(VpnState.DISCONNECTING)
        diagnostics.logInfo("tunnel", "stop requested (user=$userRequested)")
        activeJob?.cancel()
        teardownCoreAndTun()
        TunnelController.setState(VpnState.DISCONNECTED)
        stopForegroundCompat()
        stopSelf()
    }

    private fun teardownCoreAndTun() {
        ipv6ReconfigureJob?.cancel()
        ipv6ReconfigureJob = null
        logJob?.cancel()
        logJob = null
        healthJob?.cancel()
        healthJob = null
        stallJob?.cancel()
        stallJob = null
        networkMonitor?.stop()
        networkMonitor = null

        diagnostics.collectCoreLogs()

        val activeCore = core
        core = null
        TunnelController.detachSession(activeCore)
        if (activeCore != null) {
            val joined = activeCore.close(3_000L)
            if (!joined) {
                diagnostics.logWarning("tunnel", "core stop timed out after 3000ms; detached")
            }
        }

        val activePfd = tunPfd
        tunPfd = null
        if (activePfd != null) {
            runCatching { activePfd.close() }
        }
    }

    private fun establishTun(ipv6: Boolean): ParcelFileDescriptor {
        val builder = Builder()
            .setSession("Clyntis")
            .setMtu(1280)
            .addAddress("198.18.0.2", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.1")
            .setBlocking(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        if (ipv6) {
            builder.addAddress("fdfe:dcba:9876::2", 126)
            builder.addRoute("::", 0)
        }
        return builder.establish() ?: throw CoreException(L("无法建立系统 VPN 虚拟网卡。"))
    }

    private fun startTimers(session: CoreSession) {
        logJob?.cancel()
        logJob = serviceScope.launch {
            while (isActive && !stopping) {
                delay(60_000L)
                diagnostics.collectCoreLogs()
            }
        }

        healthJob?.cancel()
        healthJob = serviceScope.launch {
            var tick = 0
            val json = Json { ignoreUnknownKeys = true }
            while (isActive && !stopping && core === session) {
                delay(5_000L)
                tick++
                val statusResult = runCatching {
                    val bytes = session.statusBytes()
                    json.decodeFromString<CoreStatus>(bytes.toString(Charsets.UTF_8))
                }
                val st = statusResult.getOrNull()
                if (st?.stopped == true) {
                    val reason = L("代理内核已停止，请重新连接。")
                    diagnostics.logError("tunnel", "health: core stopped unexpectedly")
                    teardownCoreAndTun()
                    TunnelController.reportFailure(reason)
                    stopForegroundCompat()
                    stopSelf()
                    break
                }
                if (tick % 6 == 0) {
                    val mem = diagnostics.memoryRssMiB()
                    val fds = diagnostics.openFileDescriptors()
                    if (mem >= 200 || fds >= 3000) {
                        diagnostics.logWarning(
                            "tunnel",
                            "metrics high: rss=${mem}MiB connections=${st?.connections ?: 0} fds=$fds",
                        )
                    } else if (tick % 120 == 0) {
                        diagnostics.logInfo(
                            "tunnel",
                            "running: rss=${mem}MiB connections=${st?.connections ?: 0} fds=$fds",
                        )
                    }
                }
            }
        }
    }

    private suspend fun handleNetworkSettled(snapshot: NetworkSnapshot, diff: NetworkSnapshot.Diff) {
        tunnelMutex.withLock {
            if (stopping) return
            val session = core ?: return

            if (!snapshot.usable) {
                beginStallMonitor()
            } else {
                endStallMonitor()
            }

            val shouldReconnect = diff.needsReconnect && snapshot.usable
            if (diff.needsReconnect || diff.significant) {
                if (shouldReconnect) {
                    TunnelController.setState(VpnState.RECONNECTING)
                }
                diagnostics.logInfo(
                    "tunnel",
                    "network update: usable=${snapshot.usable} iface=${snapshot.primaryInterface} kind=${snapshot.primaryKind} reconnect=$shouldReconnect",
                )
                runCatching {
                    session.reportNetwork(snapshot.toFactsPayload(), reconnect = shouldReconnect)
                }.onFailure { err ->
                    diagnostics.logWarning("tunnel", "reportNetwork failed: ${err.message}")
                }
                if (!stopping && core === session && shouldReconnect) {
                    TunnelController.setState(VpnState.CONNECTED)
                }
            }

            if (!snapshot.usable) {
                ipv6ReconfigureJob?.cancel()
                ipv6ReconfigureJob = null
                return
            }

            val targetIPv6 = profileIPv6 && snapshot.ipv6
            if (targetIPv6 == routesIPv6) {
                ipv6ReconfigureJob?.cancel()
                ipv6ReconfigureJob = null
                return
            }

            ipv6ReconfigureJob?.cancel()
            ipv6ReconfigureJob = serviceScope.launch {
                delay(IPV6_RECONFIGURE_DEBOUNCE_MS)
                tunnelMutex.withLock {
                    if (stopping || core !== session) return@withLock
                    val latest = networkMonitor?.currentSnapshot() ?: return@withLock
                    if (!latest.usable) return@withLock
                    val finalIPv6 = profileIPv6 && latest.ipv6
                    if (finalIPv6 != routesIPv6) {
                        diagnostics.logInfo("tunnel", "network IPv6 settled: $routesIPv6 -> $finalIPv6; reconfiguring TUN")
                        recreateSessionWithTun(finalIPv6, latest)
                    }
                }
            }
        }
    }

    private fun recreateSessionWithTun(ipv6: Boolean, snapshot: NetworkSnapshot) {
        val merged = currentMergedYaml ?: return
        val profileDir = currentProfileDir ?: return
        val profileId = currentProfileId ?: return
        TunnelController.setState(VpnState.RECONNECTING)

        val oldCore = core
        core = null
        TunnelController.detachSession(oldCore)
        oldCore?.close(3_000L)

        val oldPfd = tunPfd
        tunPfd = null

        try {
            val newPfd = establishTun(ipv6)
            tunPfd = newPfd
            runCatching { oldPfd?.close() }
            routesIPv6 = ipv6

            val newCore = CoreSession(merged, profileDir, VpnProtector { fd -> protect(fd) })
            core = newCore
            TunnelController.attachSession(newCore, store.rootDirectory, profileId)
            newCore.setTunFd(newPfd.fd)
            newCore.start()
            newCore.reportNetwork(snapshot.toFactsPayload(), reconnect = false)
            startTimers(newCore)
            TunnelController.setState(VpnState.CONNECTED)
        } catch (t: Throwable) {
            runCatching { oldPfd?.close() }
            val msg = t.message ?: L("无法建立系统 VPN 虚拟网卡。")
            diagnostics.logError("tunnel", "reconfigure TUN failed: $msg")
            teardownCoreAndTun()
            TunnelController.reportFailure(msg)
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun beginStallMonitor() {
        if (stallJob != null) return
        stallStartedElapsedMs = SystemClock.elapsedRealtime()
        stallProbeAttempts = 0
        stallCount = 0
        diagnostics.logWarning("tunnel", "network became unusable; starting egress stall monitor")

        stallJob = serviceScope.launch {
            val scheduleSec = longArrayOf(10, 20, 30, 60, 60, 60, 60, 60, 60, 60, 300)
            while (isActive && !stopping) {
                val delaySec = scheduleSec[minOf(stallProbeAttempts, scheduleSec.lastIndex)]
                stallProbeAttempts++
                delay(delaySec * 1000L)
                if (stopping) break
                val session = core ?: break
                val probeResult = EgressProbe.probe(this@ClyntisVpnService)
                if (probeResult.reachable) {
                    diagnostics.logInfo("tunnel", "egress probe succeeded despite unusable monitor; reconnecting core")
                    runCatching { session.networkChanged() }
                    break
                }
                if (stallCount < STALL_RECOVERY_LIMIT) {
                    stallCount++
                    diagnostics.logWarning("tunnel", "stall recovery #$stallCount: triggering networkChanged")
                    runCatching { session.networkChanged() }
                } else {
                    val elapsedMs = SystemClock.elapsedRealtime() - stallStartedElapsedMs
                    if (probeResult.refused && elapsedMs >= REFUSED_RESTART_AFTER_MS) {
                        val msg = L("切换网络后系统一直拒绝 VPN 访问网络，已断开，请重新连接。")
                        diagnostics.logError("tunnel", "egress persistently refused after network change")
                        teardownCoreAndTun()
                        TunnelController.reportFailure(msg)
                        stopForegroundCompat()
                        stopSelf()
                        break
                    }
                }
            }
            stallJob = null
        }
    }

    private fun endStallMonitor() {
        if (stallJob != null) {
            stallJob?.cancel()
            stallJob = null
            stallCount = 0
            diagnostics.logInfo("tunnel", "network usable again; cleared stall monitor")
        }
    }

    private fun reportCorePanics(profileDir: File) {
        val panicFile = File(profileDir, "panic.log")
        if (!panicFile.isFile) return
        val content = runCatching { panicFile.readText(Charsets.UTF_8) }.getOrNull().orEmpty()
        panicFile.delete()
        if (content.isNotBlank()) {
            val tail = if (content.length > 8000) content.takeLast(8000) else content
            diagnostics.logError("tunnel", "previous core panic: $tail")
        }
    }

    private fun registerWakeReceiver() {
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                val action = intent?.action ?: return
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                val idleNow = pm?.isDeviceIdleMode == true
                when (action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        if (sleepStartedElapsedMs == 0L) {
                            sleepStartedElapsedMs = SystemClock.elapsedRealtime()
                        }
                    }
                    PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                        if (idleNow) {
                            sleepStartedElapsedMs = SystemClock.elapsedRealtime()
                        } else {
                            maybeWakeCore()
                        }
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        if (!idleNow) maybeWakeCore()
                    }
                }
            }
        }
        wakeReceiver = receiver
        ContextCompat.registerReceiver(this, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    private fun unregisterWakeReceiver() {
        wakeReceiver?.let { runCatching { unregisterReceiver(it) } }
        wakeReceiver = null
    }

    private fun maybeWakeCore() {
        val started = sleepStartedElapsedMs
        sleepStartedElapsedMs = 0L
        if (started == 0L) return
        val elapsedMs = SystemClock.elapsedRealtime() - started
        if (elapsedMs >= WAKE_IDLE_POOL_THRESHOLD_MS) {
            core?.let { session ->
                serviceScope.launch {
                    diagnostics.logInfo("tunnel", "woke after ${elapsedMs / 1000}s; clearing idle pools")
                    runCatching { session.wake() }
                }
            }
        }
    }

    private fun profileNameFor(profileId: String): String =
        runCatching { store.profiles().firstOrNull { it.id == profileId }?.name }.getOrNull() ?: "Clyntis"

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "Clyntis VPN",
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    setShowBadge(false)
                }
                nm.createNotificationChannel(ch)
            }
        }
    }

    private fun buildNotification(statusText: String, profileName: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ClyntisVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_tile)
            .setContentTitle("Clyntis · $statusText")
            .setContentText(profileName)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, L("断开 VPN"), stopIntent)
            .build()
    }

    private fun startForegroundWithNotification(statusText: String, profileName: String) {
        val notification = buildNotification(statusText, profileName)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(statusText: String, profileName: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildNotification(statusText, profileName))
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    companion object {
        const val ACTION_START = "org.clyntis.android.action.START_VPN"
        const val ACTION_STOP = "org.clyntis.android.action.STOP_VPN"
        const val EXTRA_PROFILE_ID = "profile_id"
        const val EXTRA_SOURCE = "source"

        private const val CHANNEL_ID = "clyntis_vpn"
        private const val NOTIFICATION_ID = 1001
        private const val STALL_RECOVERY_LIMIT = 3
        private const val REFUSED_RESTART_AFTER_MS = 120_000L
        private const val WAKE_IDLE_POOL_THRESHOLD_MS = 30_000L
        private const val IPV6_RECONFIGURE_DEBOUNCE_MS = 2_500L

        fun start(context: Context, profileId: String, source: String = "app") {
            val intent = Intent(context, ClyntisVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PROFILE_ID, profileId)
                putExtra(EXTRA_SOURCE, source)
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, ClyntisVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}
