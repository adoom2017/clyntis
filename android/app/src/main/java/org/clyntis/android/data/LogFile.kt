package org.clyntis.android.data

import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class LogEntry(
    val id: String,
    val timestampText: String,
    val level: String,
    val source: String,
    val message: String,
)

class LogFile(val rootDir: File) {
    data class Record(
        val level: String,
        val source: String,
        val message: String,
        val timestampMs: Long = System.currentTimeMillis(),
    )

    data class Stamp(
        val modifiedMillis: Long,
        val length: Long,
    )

    private val lock = ReentrantLock()
    private val logsDir = File(rootDir, "Logs")
    private val activeFile = File(logsDir, "clyntis.log")

    private val timeFormat = ThreadLocal.withInitial {
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
    }
    private val exportFormat = ThreadLocal.withInitial {
        SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US)
    }

    fun append(level: String, source: String, message: String, timestampMs: Long = System.currentTimeMillis()) {
        appendBatch(listOf(Record(level, source, message, timestampMs)))
    }

    fun appendBatch(records: List<Record>) {
        if (records.isEmpty()) return
        val sb = StringBuilder()
        for (rec in records) {
            val formattedTime = timeFormat.get()!!.format(Date(rec.timestampMs))
            val cleanMsg = redact(rec.message).replace('\n', ' ').replace('\r', ' ')
            sb.append(formattedTime)
                .append('\t')
                .append(rec.level)
                .append('\t')
                .append(rec.source)
                .append('\t')
                .append(cleanMsg)
                .append('\n')
        }
        val payload = sb.toString().toByteArray(Charsets.UTF_8)
        lock.withLock {
            if (!logsDir.exists()) logsDir.mkdirs()
            if (activeFile.exists() && activeFile.length() > MAX_FILE_BYTES) {
                rotateLocked()
            }
            FileOutputStream(activeFile, true).use { it.write(payload) }
        }
    }

    private fun rotateLocked() {
        val oldest = rotatedFile(MAX_ROTATED)
        if (oldest.exists()) oldest.delete()
        for (i in (MAX_ROTATED - 1) downTo 1) {
            val src = rotatedFile(i)
            val dst = rotatedFile(i + 1)
            if (src.exists()) src.renameTo(dst)
        }
        if (activeFile.exists()) {
            activeFile.renameTo(rotatedFile(1))
        }
    }

    private fun rotatedFile(index: Int): File = File(logsDir, "clyntis.$index.log")

    fun currentStamp(): Stamp? = lock.withLock {
        if (!activeFile.exists()) return null
        Stamp(activeFile.lastModified(), activeFile.length())
    }

    fun entries(maxBytes: Int = 512 * 1024): List<LogEntry> = lock.withLock {
        val files = buildList {
            if (activeFile.isFile) add(activeFile)
            for (i in 1..MAX_ROTATED) {
                val rf = rotatedFile(i)
                if (rf.isFile) add(rf)
            }
        }
        if (files.isEmpty()) return emptyList()

        val collectedLines = mutableListOf<String>()
        var remaining = maxBytes
        for (file in files) {
            if (remaining <= 0) break
            val len = file.length()
            if (len <= 0L) continue
            val toRead = minOf(len, remaining.toLong()).toInt()
            val offset = len - toRead
            val bytes = ByteArray(toRead)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(offset)
                raf.readFully(bytes)
            }
            remaining -= toRead
            val chunk = bytes.toString(Charsets.UTF_8)
            var lines = chunk.split('\n').filter { it.isNotEmpty() }
            if (offset > 0 && lines.isNotEmpty()) {
                lines = lines.drop(1)
            }
            // Keep newest-first within each file as we iterate newest-to-oldest files.
            collectedLines.addAll(lines.asReversed())
        }

        collectedLines.mapIndexedNotNull { idx, line ->
            val parts = line.split('\t', limit = 4)
            if (parts.size < 4) return@mapIndexedNotNull null
            LogEntry(
                id = "${parts[0]}-$idx",
                timestampText = parts[0],
                level = parts[1],
                source = parts[2],
                message = parts[3],
            )
        }
    }

    fun clear() {
        lock.withLock {
            activeFile.delete()
            for (i in 1..MAX_ROTATED) {
                rotatedFile(i).delete()
            }
        }
    }

    fun export(cacheDir: File): File = lock.withLock {
        if (!cacheDir.exists()) cacheDir.mkdirs()
        val outName = "clyntis-${exportFormat.get()!!.format(Date())}.log"
        val outFile = File(cacheDir, outName)
        val filesOldestFirst = buildList {
            for (i in MAX_ROTATED downTo 1) {
                val rf = rotatedFile(i)
                if (rf.isFile) add(rf)
            }
            if (activeFile.isFile) add(activeFile)
        }
        FileOutputStream(outFile, false).use { out ->
            val buf = ByteArray(64 * 1024)
            for (file in filesOldestFirst) {
                file.inputStream().use { input ->
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        out.write(buf, 0, n)
                    }
                }
            }
        }
        outFile
    }

    companion object {
        const val MAX_FILE_BYTES = 4L * 1024 * 1024
        const val MAX_ROTATED = 5

        private val UUID_REGEX =
            Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        private val URL_QUERY_REGEX =
            Regex("""(https?://[^\s?#]+)[?#]\S*""")

        fun redact(text: String): String {
            var out = text
            if (out.contains('-')) {
                out = UUID_REGEX.replace(out, "<uuid>")
            }
            if (out.contains("://")) {
                out = URL_QUERY_REGEX.replace(out) { "${it.groupValues[1]}?…" }
            }
            return out
        }
    }
}
