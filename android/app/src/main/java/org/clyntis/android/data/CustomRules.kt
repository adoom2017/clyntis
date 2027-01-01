package org.clyntis.android.data

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.clyntis.android.core.CoreException
import org.clyntis.android.core.CoreSession
import org.clyntis.android.core.SkippedRule
import org.clyntis.android.data.Localization.L
import java.io.File

object CustomRules {
    const val MAXIMUM = 1000
    const val MAX_NETWORK_BYTES = 1024 * 1024

    private val json = Json { ignoreUnknownKeys = true }

    private fun rulesFile(rootDir: File): File = File(rootDir, "custom-rules.json")
    private fun networkFile(rootDir: File): File = File(rootDir, "network-defaults.yaml")

    fun load(rootDir: File): List<String> {
        val f = rulesFile(rootDir)
        if (!f.isFile) return emptyList()
        return runCatching {
            json.decodeFromString<List<String>>(f.readText(Charsets.UTF_8))
        }.getOrDefault(emptyList())
    }

    fun save(rules: List<String>, rootDir: File) {
        if (rules.size > MAXIMUM) {
            throw CoreException(L("自定义规则不能超过 {maximum} 条。", mapOf("maximum" to MAXIMUM)))
        }
        val cleaned = rules.map { it.trim() }
        for ((index, rule) in cleaned.withIndex()) {
            try {
                CoreSession.validateRule(rule)
            } catch (t: Throwable) {
                throw CoreException(
                    L(
                        "第 {index} 条规则「{rule}」：{localizedDescription}",
                        mapOf(
                            "index" to (index + 1),
                            "rule" to rule,
                            "localizedDescription" to (t.message ?: ""),
                        ),
                    ),
                )
            }
        }
        val bytes = json.encodeToString(cleaned).toByteArray(Charsets.UTF_8)
        ProfileStore.atomicWrite(rulesFile(rootDir), bytes)
    }

    fun networkYaml(rootDir: File): String {
        val f = networkFile(rootDir)
        if (!f.isFile) return ""
        return f.readText(Charsets.UTF_8)
    }

    fun saveNetworkYaml(text: String, rootDir: File) {
        val normalized = if (text.trim().isEmpty()) "" else text
        val bytes = normalized.toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_NETWORK_BYTES) {
            throw CoreException(L("全局网络判断配置不能超过 1 MB。"))
        }
        if (normalized.isNotEmpty()) {
            CoreSession.applyRules(emptyList(), "{}".toByteArray(Charsets.UTF_8), normalized)
        }
        ProfileStore.atomicWrite(networkFile(rootDir), bytes)
    }

    fun validateSource(configuration: ByteArray, rootDir: File) {
        val defaults = networkYaml(rootDir)
        if (defaults.isEmpty()) {
            CoreSession.validate(configuration)
        } else {
            val (merged, _) = CoreSession.applyRules(emptyList(), configuration, defaults)
            CoreSession.validate(merged)
        }
    }

    fun applied(toConfiguration: ByteArray, rootDir: File): Pair<ByteArray, List<SkippedRule>> {
        val rules = load(rootDir)
        val defaults = networkYaml(rootDir)
        if (rules.isEmpty() && defaults.isEmpty()) {
            return toConfiguration to emptyList()
        }
        return CoreSession.applyRules(rules, toConfiguration, defaults)
    }
}
