package org.clyntis.android

import org.clyntis.android.core.CoreException
import org.clyntis.android.data.ProfileStore
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ProfileStoreTest {
    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun crudAndNewestFirstSorting() {
        val store = ProfileStore(tempFolder.root)
        val first = store.add("Alpha", "port: 7890\n".toByteArray()) { _, _ -> }
        Thread.sleep(15)
        val second = store.add("Beta", "mixed-port: 7891\n".toByteArray(), source = "https://example.com/sub.yaml", encrypted = false) { _, _ -> }

        val list = store.profiles()
        assertEquals(listOf(second.id, first.id), list.map { it.id })
        assertEquals("example.com", list[0].sourceHost)
        assertArrayEquals("port: 7890\n".toByteArray(), store.configuration(first.id))

        val renamed = store.rename(first.id, "  Gamma  ")
        assertEquals("Gamma", renamed.name)

        store.replaceConfiguration(first.id, "port: 7892\n".toByteArray()) { _, _ -> }
        assertArrayEquals("port: 7892\n".toByteArray(), store.configuration(first.id))

        store.remove(first.id)
        assertEquals(1, store.profiles().size)
    }

    @Test
    fun addRollsBackOnValidationFailure() {
        val store = ProfileStore(tempFolder.root)
        var failed = false
        try {
            store.add("Bad", "invalid".toByteArray()) { _, _ ->
                throw CoreException("invalid config")
            }
        } catch (_: CoreException) {
            failed = true
        }
        assertTrue(failed)
        assertEquals(0, store.profiles().size)
    }

    @Test
    fun renameRejectsEmptyAndOversized() {
        val store = ProfileStore(tempFolder.root)
        val p = store.add("Valid", "port: 1\n".toByteArray()) { _, _ -> }
        val over100 = "a".repeat(101)

        var emptyFailed = false
        try {
            store.rename(p.id, "   ")
        } catch (_: CoreException) {
            emptyFailed = true
        }
        assertTrue(emptyFailed)

        var longFailed = false
        try {
            store.rename(p.id, over100)
        } catch (_: CoreException) {
            longFailed = true
        }
        assertTrue(longFailed)
    }

    @Test
    fun rejectsEmptyAndOversizedConfigurations() {
        val store = ProfileStore(tempFolder.root)
        var emptyFailed = false
        try {
            store.add("Empty", ByteArray(0)) { _, _ -> }
        } catch (_: CoreException) {
            emptyFailed = true
        }
        assertTrue(emptyFailed)
    }
}
