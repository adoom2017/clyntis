package org.clyntis.android

import android.content.Context
import android.net.VpnService
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.Request
import org.clyntis.android.core.CoreSnapshot
import org.clyntis.android.core.CoreStatus
import org.clyntis.android.core.DnsLeakResult
import org.clyntis.android.core.RequestPage
import org.clyntis.android.core.RouteTestResult
import org.clyntis.android.core.TrafficDetails
import org.clyntis.android.data.ProfileStore
import org.clyntis.android.vpn.ClyntisVpnService
import org.clyntis.android.vpn.TunnelController
import org.clyntis.android.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class DeviceVpnInstrumentedTest {
    private val json = Json { ignoreUnknownKeys = true }

    private fun resolveProfileId(context: Context): String {
        val store = ProfileStore(context.filesDir)
        val profiles = store.profiles()
        assertTrue("Expected at least one saved profile on device", profiles.isNotEmpty())
        val prefs = context.getSharedPreferences(ClyntisApp.PREFS_NAME, Context.MODE_PRIVATE)
        val selected = prefs.getString(ClyntisApp.KEY_SELECTED_PROFILE, null)
        return selected?.takeIf { id -> profiles.any { it.id == id } } ?: profiles.first().id
    }

    private suspend fun waitForState(target: VpnState, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (TunnelController.state.value == target) return true
            delay(200L)
        }
        return TunnelController.state.value == target
    }

    @Test
    fun fullVpnLifecycleTrafficAndApiChecks() = runBlocking {
        val args = InstrumentationRegistry.getArguments()
        Assume.assumeTrue(
            "Opt-in via -e clyntisDeviceVpnTest true",
            args.getString("clyntisDeviceVpnTest") == "true",
        )

        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val profileId = resolveProfileId(context)
        assertNull("VPN permission must already be granted on device", VpnService.prepare(context))

        if (TunnelController.state.value != VpnState.DISCONNECTED) {
            ClyntisVpnService.stop(context)
            assertTrue("Timed out stopping pre-existing VPN", waitForState(VpnState.DISCONNECTED, 10_000L))
        }

        ClyntisVpnService.start(context, profileId, source = "device-test")
        try {
            assertTrue(
                "Timed out waiting for CONNECTED (state=${TunnelController.state.value}, err=${TunnelController.lastError.value})",
                waitForState(VpnState.CONNECTED, 15_000L),
            )

            // Wait past NetworkMonitor settle window (500ms) to ensure no spurious reconnect/drop.
            delay(1_500L)
            assertEquals(VpnState.CONNECTED, TunnelController.state.value)

            val status = json.decodeFromString<CoreStatus>(
                TunnelController.statusBytes().toString(Charsets.UTF_8),
            )
            assertFalse(status.stopped == true)

            val initialSnapshot = json.decodeFromString<CoreSnapshot>(
                TunnelController.snapshotBytes().toString(Charsets.UTF_8),
            )
            assertNotNull(initialSnapshot.config)

            val googleRoute = json.decodeFromString<RouteTestResult>(
                TunnelController.testRouteBytes("www.google.com", "tcp").toString(Charsets.UTF_8),
            )
            assertTrue("Expected non-empty node for google route", googleRoute.node.isNotEmpty())
            val baiduRoute = json.decodeFromString<RouteTestResult>(
                TunnelController.testRouteBytes("www.baidu.com", "tcp").toString(Charsets.UTF_8),
            )
            assertTrue("Expected non-empty node for baidu route", baiduRoute.node.isNotEmpty())
            Log.i(TAG, "route google=${googleRoute.node} baidu=${baiduRoute.node}")

            val dnsAudit = json.decodeFromString<DnsLeakResult>(
                TunnelController.dnsLeakBytes(online = false).toString(Charsets.UTF_8),
            )
            assertNotNull(dnsAudit.audit)

            val client = OkHttpClient.Builder()
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(15, TimeUnit.SECONDS)
                .callTimeout(20, TimeUnit.SECONDS)
                .build()

            client.newCall(Request.Builder().url("https://www.google.com/generate_204").build()).execute().use { resp ->
                assertEquals("Google 204 expected", 204, resp.code)
            }
            client.newCall(Request.Builder().url("https://www.baidu.com/").build()).execute().use { resp ->
                assertEquals("Baidu 200 expected", 200, resp.code)
            }
            Log.i(TAG, "HTTP probes over VPN succeeded (google=204, baidu=200)")

            val probeableName = initialSnapshot.proxies.orEmpty().entries
                .firstOrNull { it.value.probeable }?.key
            if (probeableName != null) {
                val probedSnap = json.decodeFromString<CoreSnapshot>(
                    TunnelController.probe(probeableName).toString(Charsets.UTF_8),
                )
                val delayMs = probedSnap.proxies.orEmpty()[probeableName]?.delay
                Log.i(TAG, "probed node delayMs=$delayMs")
            }

            val traffic = json.decodeFromString<TrafficDetails>(
                TunnelController.trafficDetailsBytes(null).toString(Charsets.UTF_8),
            )
            assertTrue("Expected recorded traffic > 0", traffic.uploadTotal + traffic.downloadTotal > 0L)
            assertTrue("Expected non-empty hosts list", traffic.hosts.isNotEmpty())

            val page = json.decodeFromString<RequestPage>(
                TunnelController.requestsBytes(0L).toString(Charsets.UTF_8),
            )
            assertTrue("Expected captured request entries", page.requests.isNotEmpty())

            val csv = TunnelController.exportRequestsBytes(csv = true)
            assertTrue("Expected non-empty CSV export", csv.isNotEmpty())
            val har = TunnelController.exportRequestsBytes(csv = false)
            assertTrue("Expected non-empty HAR export", har.isNotEmpty())

            val globalSnap = json.decodeFromString<CoreSnapshot>(
                TunnelController.setMode("global").toString(Charsets.UTF_8),
            )
            assertEquals("global", globalSnap.config?.mode)
            val ruleSnap = json.decodeFromString<CoreSnapshot>(
                TunnelController.setMode("rule").toString(Charsets.UTF_8),
            )
            assertEquals("rule", ruleSnap.config?.mode)
        } finally {
            ClyntisVpnService.stop(context)
            assertTrue("Timed out waiting for DISCONNECTED", waitForState(VpnState.DISCONNECTED, 10_000L))
        }
    }

    @Test
    fun holdVpnForExternalNetworkSwitchTest() = runBlocking {
        val args = InstrumentationRegistry.getArguments()
        val holdSec = args.getString("clyntisHoldSeconds")?.toLongOrNull()
        Assume.assumeTrue(
            "Opt-in via -e clyntisHoldSeconds <seconds>",
            holdSec != null && holdSec > 0L,
        )

        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val profileId = resolveProfileId(context)
        assertNull("VPN permission must already be granted on device", VpnService.prepare(context))

        if (TunnelController.state.value != VpnState.DISCONNECTED) {
            ClyntisVpnService.stop(context)
            assertTrue(waitForState(VpnState.DISCONNECTED, 10_000L))
        }

        ClyntisVpnService.start(context, profileId, source = "device-switch-test")
        try {
            assertTrue(
                "Timed out waiting for CONNECTED",
                waitForState(VpnState.CONNECTED, 15_000L),
            )
            Log.i(TAG, "holding VPN connected for ${holdSec}s for network switch test")
            delay(holdSec!! * 1000L)
            val stateAfter = TunnelController.state.value
            assertTrue(
                "VPN unexpectedly dropped during hold: $stateAfter (err=${TunnelController.lastError.value})",
                stateAfter == VpnState.CONNECTED || stateAfter == VpnState.RECONNECTING,
            )
        } finally {
            ClyntisVpnService.stop(context)
            assertTrue("Timed out waiting for DISCONNECTED", waitForState(VpnState.DISCONNECTED, 10_000L))
        }
    }

    companion object {
        private const val TAG = "ClyntisDeviceTest"
    }
}
