package org.clyntis.android.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.clyntis.android.core.NetworkFactsPayload
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

data class NetworkSnapshot(
    val usable: Boolean,
    val primaryInterface: String?,
    val primaryKind: String?,
    val ipv4: Boolean,
    val ipv6: Boolean,
    val ipv4Addresses: List<String>,
    val ipv6Addresses: List<String>,
    val ipv4Gateways: List<String>,
    val ipv6Gateways: List<String>,
    val ssid: String?,
) {
    data class Diff(
        val needsReconnect: Boolean,
        val ipv6Changed: Boolean,
        val significant: Boolean,
    )

    fun diffFrom(previous: NetworkSnapshot?): Diff {
        if (previous == null) {
            return Diff(needsReconnect = true, ipv6Changed = false, significant = true)
        }
        val needsReconnect = usable != previous.usable ||
            primaryInterface != previous.primaryInterface ||
            ipv4Gateways != previous.ipv4Gateways ||
            ipv4 != previous.ipv4 ||
            ipv4Addresses != previous.ipv4Addresses
        val ipv6Changed = ipv6 != previous.ipv6
        return Diff(
            needsReconnect = needsReconnect,
            ipv6Changed = ipv6Changed,
            significant = needsReconnect || ipv6Changed || ssid != previous.ssid,
        )
    }

    fun toFactsPayload(): NetworkFactsPayload {
        val addrs = (ipv4Addresses + ipv6Addresses).distinct()
        val gws = (ipv4Gateways + ipv6Gateways).distinct()
        return NetworkFactsPayload(
            type = primaryKind,
            ssid = if (primaryKind == "wifi") ssid else null,
            addresses = addrs.takeIf { it.isNotEmpty() },
            gateways = gws.takeIf { it.isNotEmpty() },
        )
    }
}

class NetworkMonitor(
    private val context: Context,
    private val scope: CoroutineScope,
    private val onSettled: suspend (snapshot: NetworkSnapshot, diff: NetworkSnapshot.Diff) -> Unit,
) {
    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var settleJob: Job? = null
    private val lock = Any()
    private val activeNetworks = linkedMapOf<Network, Pair<NetworkCapabilities, LinkProperties>>()
    private var lastReported: NetworkSnapshot? = null

    fun currentSnapshot(): NetworkSnapshot {
        val active = synchronized(lock) { selectBestLocked() } ?: return currentFromSystem()
        return buildSnapshot(active.first, active.second)
    }

    fun start(initial: NetworkSnapshot? = null) {
        stop()
        lastReported = initial
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                refreshNetwork(network)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                synchronized(lock) {
                    val lp = activeNetworks[network]?.second ?: cm.getLinkProperties(network)
                    if (lp != null) activeNetworks[network] = caps to lp
                }
                scheduleSettle()
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                synchronized(lock) {
                    val caps = activeNetworks[network]?.first ?: cm.getNetworkCapabilities(network)
                    if (caps != null) activeNetworks[network] = caps to linkProperties
                }
                scheduleSettle()
            }

            override fun onLost(network: Network) {
                synchronized(lock) {
                    activeNetworks.remove(network)
                }
                scheduleSettle()
            }

            override fun onUnavailable() {
                scheduleSettle()
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        callback = cb
        cm.registerNetworkCallback(request, cb)
    }

    fun stop() {
        settleJob?.cancel()
        settleJob = null
        callback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        callback = null
        synchronized(lock) { activeNetworks.clear() }
        lastReported = null
    }

    private fun refreshNetwork(network: Network) {
        val caps = cm.getNetworkCapabilities(network)
        val lp = cm.getLinkProperties(network)
        synchronized(lock) {
            if (caps != null && lp != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                activeNetworks[network] = caps to lp
            }
        }
        scheduleSettle()
    }

    private fun scheduleSettle() {
        settleJob?.cancel()
        settleJob = scope.launch {
            delay(SETTLE_DELAY_MS)
            val next = currentSnapshot()
            val prev = lastReported
            val diff = next.diffFrom(prev)
            if (diff.significant) {
                lastReported = next
                onSettled(next, diff)
            }
        }
    }

    private fun selectBestLocked(): Pair<NetworkCapabilities, LinkProperties>? {
        val entries = activeNetworks.values.filter { (caps, _) ->
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
        if (entries.isEmpty()) return null
        return entries.maxByOrNull { (caps, _) ->
            var score = 0
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 100
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) score += 30
            else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) score += 20
            else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) score += 10
            score
        }
    }

    @Suppress("DEPRECATION")
    private fun currentFromSystem(): NetworkSnapshot {
        val candidates = cm.allNetworks
            .mapNotNull { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@mapNotNull null
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return@mapNotNull null
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
                val lp = cm.getLinkProperties(net) ?: return@mapNotNull null
                caps to lp
            }
        val best = candidates.maxByOrNull { (caps, _) ->
            var score = 0
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 100
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) score += 30
            else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) score += 20
            else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) score += 10
            score
        } ?: return NetworkSnapshot(
            usable = false,
            primaryInterface = null,
            primaryKind = null,
            ipv4 = false,
            ipv6 = false,
            ipv4Addresses = emptyList(),
            ipv6Addresses = emptyList(),
            ipv4Gateways = emptyList(),
            ipv6Gateways = emptyList(),
            ssid = null,
        )
        return buildSnapshot(best.first, best.second)
    }

    private fun buildSnapshot(caps: NetworkCapabilities, lp: LinkProperties): NetworkSnapshot {
        val kind = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "wired"
            else -> null
        }

        val v4Addrs = mutableListOf<String>()
        val v6Addrs = mutableListOf<String>()
        for (la in lp.linkAddresses) {
            val addr = la.address
            if (addr is Inet4Address) {
                addr.hostAddress?.let { v4Addrs.add(it) }
            } else if (addr is Inet6Address && isGlobalIPv6(addr)) {
                stripScope(addr.hostAddress)?.let { v6Addrs.add(it) }
            }
        }

        val v4Gws = mutableListOf<String>()
        val v6Gws = mutableListOf<String>()
        for (route in lp.routes) {
            val gw = route.gateway ?: continue
            if (route.isDefaultRoute) {
                if (gw is Inet4Address) {
                    gw.hostAddress?.let { v4Gws.add(it) }
                } else if (gw is Inet6Address && !gw.isAnyLocalAddress && !gw.isLoopbackAddress) {
                    stripScope(gw.hostAddress)?.let { v6Gws.add(it) }
                }
            }
        }

        val hasV4 = v4Addrs.isNotEmpty() || v4Gws.isNotEmpty()
        val hasV6 = v6Addrs.isNotEmpty() || v6Gws.isNotEmpty()
        val usable = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            (hasV4 || hasV6)

        val ssid = if (kind == "wifi") readWifiSsid(caps) else null

        return NetworkSnapshot(
            usable = usable,
            primaryInterface = lp.interfaceName,
            primaryKind = kind,
            ipv4 = hasV4,
            ipv6 = hasV6,
            ipv4Addresses = v4Addrs.distinct(),
            ipv6Addresses = v6Addrs.distinct(),
            ipv4Gateways = v4Gws.distinct(),
            ipv6Gateways = v6Gws.distinct(),
            ssid = ssid,
        )
    }

    @Suppress("DEPRECATION")
    private fun readWifiSsid(caps: NetworkCapabilities): String? {
        val raw = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            (caps.transportInfo as? WifiInfo)?.ssid
        } else {
            wifiManager?.connectionInfo?.ssid
        } ?: return null
        val cleaned = raw.trim().removeSurrounding("\"")
        if (cleaned.isEmpty() || cleaned.equals("<unknown ssid>", ignoreCase = true)) {
            return null
        }
        return cleaned
    }

    companion object {
        const val SETTLE_DELAY_MS = 500L

        private fun isGlobalIPv6(addr: Inet6Address): Boolean {
            return !addr.isAnyLocalAddress &&
                !addr.isLoopbackAddress &&
                !addr.isLinkLocalAddress &&
                !addr.isMulticastAddress &&
                !addr.isSiteLocalAddress
        }

        private fun stripScope(raw: String?): String? {
            if (raw.isNullOrEmpty()) return null
            val pct = raw.indexOf('%')
            return if (pct >= 0) raw.substring(0, pct) else raw
        }
    }
}
