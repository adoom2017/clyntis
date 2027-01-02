package org.clyntis.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.clyntis.android.core.CoreSession
import org.clyntis.android.core.NativeBridge
import org.clyntis.android.data.AdblockSettings
import org.clyntis.android.data.AppOverrides
import org.clyntis.android.data.ConfigCrypto
import org.clyntis.android.data.MitmSettings
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class NativeBridgeInstrumentedTest {
    @Test
    fun abiAndConfigValidationWorkOnDevice() {
        assertEquals(1, NativeBridge.nativeAbiVersion())

        val validYaml = "mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n".toByteArray()
        CoreSession.validate(validYaml)

        assertNull(CoreSession.yamlProblem("mode: rule\n"))
        assertNotNull(CoreSession.yamlProblem("a: [1, 2\n"))

        CoreSession.validateRule("DOMAIN-SUFFIX,example.com,DIRECT")
    }

    @Test
    fun boringSslMitmAndConfigCryptoRoundTripOnDevice() {
        val ca = CoreSession.generateAuthority()
        assertTrue(ca.cert.contains("BEGIN CERTIFICATE"))
        assertTrue(ca.key.contains("BEGIN PRIVATE KEY"))

        val check = CoreSession.checkAuthority(ca.cert, ca.key)
        assertTrue(check.ca.fingerprint.isNotEmpty())
        assertTrue(check.caDer.isNotEmpty())
        assertTrue(check.leaf.isNotEmpty())

        val yaml = "mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n".toByteArray()
        val encrypted = ConfigCrypto.encrypt(yaml, "device-test-pass", null)
        assertTrue(ConfigCrypto.looksEncrypted(encrypted))
        val decrypted = ConfigCrypto.decrypt(encrypted, "device-test-pass", null)
        assertArrayEquals(yaml, decrypted)

        val merged = AppOverrides(
            mitm = MitmSettings(enable = false),
            adblock = AdblockSettings(enabled = false),
        ).applied(yaml)
        CoreSession.validate(merged)
    }
}
