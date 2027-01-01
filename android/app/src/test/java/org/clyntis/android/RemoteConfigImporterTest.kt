package org.clyntis.android

import org.clyntis.android.core.CoreException
import org.clyntis.android.data.ConfigCrypto
import org.clyntis.android.data.RemoteConfigImporter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RemoteConfigImporterTest {
    @Test
    fun validatesHttpsAndLoopbackHttpOnly() {
        assertEquals(
            "https://example.com/sub.yaml",
            RemoteConfigImporter.validatedUrl("https://example.com/sub.yaml"),
        )
        assertEquals(
            "http://127.0.0.1:8080/a.yaml",
            RemoteConfigImporter.validatedUrl("http://127.0.0.1:8080/a.yaml"),
        )
        assertEquals(
            "http://localhost:8080/a.yaml",
            RemoteConfigImporter.validatedUrl("http://localhost:8080/a.yaml"),
        )
    }

    @Test
    fun rejectsPlainHttpAndEmbeddedCredentials() {
        for (bad in listOf(
            "http://example.com/sub.yaml",
            "https://user:pass@example.com/sub.yaml",
            "ftp://example.com/sub.yaml",
            "not a url",
        )) {
            var threw = false
            try {
                RemoteConfigImporter.validatedUrl(bad)
            } catch (_: CoreException) {
                threw = true
            }
            assertTrue("Expected failure for $bad", threw)
        }
    }

    @Test
    fun looksEncryptedDetectsBase64Payload() {
        assertTrue(ConfigCrypto.looksEncrypted("Q0xZTlRJU0UxMjM0NTY3ODkw".toByteArray()))
        assertFalse(ConfigCrypto.looksEncrypted("mixed-port: 7890\n".toByteArray()))
        assertFalse(ConfigCrypto.looksEncrypted("short".toByteArray()))
    }
}
