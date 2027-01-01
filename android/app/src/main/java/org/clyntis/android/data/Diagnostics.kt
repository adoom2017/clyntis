package org.clyntis.android.data

import android.util.Log
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.clyntis.android.core.CoreSession
import java.io.File

class Diagnostics(val rootDir: File) {
    val logFile = LogFile(rootDir)

    fun logInfo(source: String, message: String) {
        Log.i("Clyntis/$source", message)
        logFile.append("info", source, message)
    }

    fun logWarning(source: String, message: String) {
        Log.w("Clyntis/$source", message)
        logFile.append("warning", source, message)
    }

    fun logError(source: String, message: String) {
        Log.e("Clyntis/$source", message)
        logFile.append("error", source, message)
    }

    fun collectCoreLogs() {
        val lines = runCatching { CoreSession.drainLogs() }.getOrDefault(emptyList())
        if (lines.isEmpty()) return
        val nowMs = System.currentTimeMillis()
        val records = lines.map { line ->
            val tsMs = line.time?.let { (it * 1000.0).toLong() } ?: nowMs
            LogFile.Record(
                level = line.type ?: "info",
                source = "core",
                message = line.payload,
                timestampMs = tsMs,
            )
        }
        logFile.appendBatch(records)
    }

    fun openFileDescriptors(): Int =
        File("/proc/self/fd").listFiles()?.size ?: -1

    fun memoryRssMiB(): Int = runCatching {
        val line = File("/proc/self/status").useLines { lines ->
            lines.firstOrNull { it.startsWith("VmRSS:") }
        } ?: return@runCatching -1
        val kb = line.removePrefix("VmRSS:").trim().substringBefore(' ').toIntOrNull()
            ?: return@runCatching -1
        kb / 1024
    }.getOrDefault(-1)

    @Serializable
    data class FailureEntry(
        val time: Double,
        val reason: String,
    )

    private val failuresFile = File(rootDir, "tunnel-start-failures.json")
    private val json = Json { ignoreUnknownKeys = true }

    fun recordStartFailure(reason: String) {
        val existing = loadStartFailures().toMutableList()
        existing.add(FailureEntry(time = System.currentTimeMillis() / 1000.0, reason = reason))
        val trimmed = existing.takeLast(10)
        ProfileStore.atomicWrite(
            failuresFile,
            json.encodeToString(trimmed).toByteArray(Charsets.UTF_8),
        )
    }

    fun clearStartFailures() {
        if (failuresFile.exists()) failuresFile.delete()
    }

    fun recentStartFailures(withinSeconds: Double): List<FailureEntry> {
        val cutoff = System.currentTimeMillis() / 1000.0 - withinSeconds
        return loadStartFailures().filter { it.time >= cutoff }
    }

    private fun loadStartFailures(): List<FailureEntry> {
        if (!failuresFile.isFile) return emptyList()
        return runCatching {
            json.decodeFromString<List<FailureEntry>>(failuresFile.readText(Charsets.UTF_8))
        }.getOrDefault(emptyList())
    }
}
