package org.clyntis.android

import kotlinx.serialization.encodeToString
import org.clyntis.android.data.AdblockSettings
import org.clyntis.android.data.AppOverrides
import org.clyntis.android.data.MitmSettings
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AppOverridesTest {
    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun overridesStripsCaAuthorityOnDiskAndEmitsKebabCaseForLiveUpdate() {
        val mitm = MitmSettings(
            enable = true,
            hostnames = listOf(" *.example.com ", ""),
            caCert = "CERT_PEM",
            caKey = "KEY_PEM",
            lenientUpstream = true,
            quicFallback = false,
        )
        val ov = AppOverrides(
            logLevel = "info",
            ipv6 = true,
            adblock = AdblockSettings(enabled = true, allow = listOf("a.com"), dnsAnswer = "null"),
            mitm = mitm,
        )
        AppOverrides.save(ov, tempFolder.root)
        val loaded = AppOverrides.load(tempFolder.root)
        assertNull(loaded.mitm?.caCert)
        assertNull(loaded.mitm?.caKey)
        assertEquals("null", loaded.adblock?.dnsAnswer)

        val liveObj = JSONObject(mitm.coreUpdateJson()).getJSONObject("mitm")
        assertTrue(liveObj.getBoolean("enable"))
        assertTrue(liveObj.getBoolean("lenient-upstream"))
        assertFalse(liveObj.getBoolean("quic-fallback"))
        assertEquals(1, liveObj.getJSONArray("hostname").length())
        assertEquals("*.example.com", liveObj.getJSONArray("hostname").getString(0))
        assertEquals("CERT_PEM", liveObj.getString("ca-cert"))
        assertEquals("KEY_PEM", liveObj.getString("ca-key"))
    }

    @Test
    fun adblockWithoutAllowDiffersOnlyWhenNonAllowChanges() {
        val a = AdblockSettings(enabled = true, allow = listOf("a.com"), dnsAnswer = "nxdomain")
        val b = a.copy(allow = listOf("a.com", "b.com"))
        assertEquals(a.withoutAllow, b.withoutAllow)
    }

    @Test
    fun camelCaseStorageEncodingMatchesIos() {
        val encoded = AppOverrides.json.encodeToString(
            AppOverrides(logLevel = "debug", tunStack = "mixed"),
        )
        val obj = JSONObject(encoded)
        assertEquals("debug", obj.getString("logLevel"))
        assertEquals("mixed", obj.getString("tunStack"))
    }
}
