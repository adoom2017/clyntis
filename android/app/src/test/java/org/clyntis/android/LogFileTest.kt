package org.clyntis.android

import org.clyntis.android.data.LogFile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class LogFileTest {
    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun redactsUuidsAndUrlQueries() {
        val msg = "connect https://sub.example.com/path?token=secret#frag id=550e8400-e29b-41d4-a716-446655440000"
        val redacted = LogFile.redact(msg)
        assertTrue(redacted.contains("https://sub.example.com/path?…"))
        assertTrue(redacted.contains("<uuid>"))
        assertTrue(!redacted.contains("secret"))
        assertTrue(!redacted.contains("550e8400"))
    }

    @Test
    fun parsesNewestFirstAndDetectsStampChangeAndExportsOldestFirst() {
        val log = LogFile(tempFolder.root)
        val s0 = log.currentStamp()
        log.append("info", "app", "first line", timestampMs = 1_700_000_000_000L)
        Thread.sleep(10)
        log.append("error", "core", "second line", timestampMs = 1_700_000_001_000L)
        val s1 = log.currentStamp()
        assertNotEquals(s0, s1)

        val entries = log.entries()
        assertEquals(2, entries.size)
        assertEquals("second line", entries[0].message)
        assertEquals("error", entries[0].level)
        assertEquals("first line", entries[1].message)

        val exported = log.export(tempFolder.newFolder("export")).readText()
        val lines = exported.trim().lines()
        assertEquals(2, lines.size)
        assertTrue(lines[0].endsWith("first line"))
        assertTrue(lines[1].endsWith("second line"))
    }
}
