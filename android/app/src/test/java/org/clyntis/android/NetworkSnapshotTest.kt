package org.clyntis.android

import org.clyntis.android.vpn.NetworkSnapshot
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkSnapshotTest {
    private fun sample(
        usable: Boolean = true,
        iface: String? = "wlan0",
        kind: String? = "wifi",
        ipv4: Boolean = true,
        ipv6: Boolean = false,
        v4Addrs: List<String> = listOf("192.168.1.10"),
        v6Addrs: List<String> = emptyList(),
        v4Gws: List<String> = listOf("192.168.1.1"),
        v6Gws: List<String> = emptyList(),
        ssid: String? = "HomeWiFi",
    ) = NetworkSnapshot(usable, iface, kind, ipv4, ipv6, v4Addrs, v6Addrs, v4Gws, v6Gws, ssid)

    @Test
    fun ipv6ToggleAloneDoesNotTriggerReconnect() {
        val before = sample(ipv6 = false)
        val after = sample(ipv6 = true, v6Addrs = listOf("2409::1"))
        val diff = after.diffFrom(before)
        assertFalse(diff.needsReconnect)
        assertTrue(diff.ipv6Changed)
        assertTrue(diff.significant)
    }

    @Test
    fun wifiToCellularTriggersReconnect() {
        val wifi = sample(iface = "wlan0", kind = "wifi", v4Addrs = listOf("192.168.1.10"))
        val cell = sample(iface = "rmnet_data0", kind = "cellular", v4Addrs = listOf("10.1.2.3"), v4Gws = emptyList(), ssid = null)
        val diff = cell.diffFrom(wifi)
        assertTrue(diff.needsReconnect)
        assertTrue(diff.significant)
    }

    @Test
    fun identicalSnapshotIsInsignificant() {
        val s1 = sample()
        val s2 = sample()
        val diff = s2.diffFrom(s1)
        assertFalse(diff.needsReconnect)
        assertFalse(diff.ipv6Changed)
        assertFalse(diff.significant)
    }

    @Test
    fun transientOfflineToCellularReconnectsOnlyWhenUsable() {
        val wifi = sample(iface = "wlan0", kind = "wifi", ipv6 = true, v6Addrs = listOf("2409::1"))
        val offline = sample(
            usable = false,
            iface = null,
            kind = null,
            ipv4 = false,
            ipv6 = false,
            v4Addrs = emptyList(),
            v4Gws = emptyList(),
            ssid = null,
        )
        val offlineDiff = offline.diffFrom(wifi)
        assertTrue(offlineDiff.needsReconnect)
        assertFalse(offlineDiff.needsReconnect && offline.usable)

        val cellV4Only = sample(
            usable = true,
            iface = "rmnet_data0",
            kind = "cellular",
            ipv6 = false,
            v4Addrs = listOf("10.1.2.3"),
            v4Gws = emptyList(),
            ssid = null,
        )
        val cellDiff = cellV4Only.diffFrom(offline)
        assertTrue(cellDiff.needsReconnect)
        assertTrue(cellDiff.needsReconnect && cellV4Only.usable)

        val cellDualStack = cellV4Only.copy(ipv6 = true, ipv6Addresses = listOf("240e::1"))
        val v6Diff = cellDualStack.diffFrom(cellV4Only)
        assertFalse(v6Diff.needsReconnect)
        assertTrue(v6Diff.ipv6Changed)
    }
}
