package org.clyntis.android.data

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.clyntis.android.core.CoreException
import org.clyntis.android.core.CoreSession
import org.clyntis.android.data.Localization.L
import java.io.File

@Serializable
data class AdblockSettings(
    var enabled: Boolean = true,
    var presets: List<String> = emptyList(),
    var custom: List<AdblockList> = emptyList(),
    var allow: List<String> = emptyList(),
    var blockHttpdns: Boolean? = null,
    var quicFallback: Boolean? = null,
    var dnsAnswer: String? = null,
) {
    @Serializable
    data class AdblockList(
        val name: String,
        val url: String,
        val format: String,
    )

    val withoutAllow: AdblockSettings
        get() = copy(allow = emptyList())
}

@Serializable
data class RewriteSettings(
    var enabled: Boolean = true,
    var modules: List<RewriteModule> = emptyList(),
    var custom: String = "",
) {
    @Serializable
    data class RewriteModule(
        val name: String,
        val url: String,
        var enabled: Boolean = true,
    )
}

@Serializable
data class MitmSettings(
    var enable: Boolean = false,
    var hostnames: List<String> = emptyList(),
    var caCert: String? = null,
    var caKey: String? = null,
    var lenientUpstream: Boolean? = null,
    var quicFallback: Boolean? = null,
) {
    val withoutAuthority: MitmSettings
        get() = copy(caCert = null, caKey = null)

    fun coreUpdateJson(): String {
        val mitmObj = buildJsonObject {
            put("enable", enable)
            put(
                "hostname",
                JsonArray(
                    hostnames.map { it.trim() }
                        .filter { it.isNotEmpty() }
                        .map { JsonPrimitive(it) },
                ),
            )
            lenientUpstream?.let { put("lenient-upstream", it) }
            quicFallback?.let { put("quic-fallback", it) }
            caCert?.let { put("ca-cert", it) }
            caKey?.let { put("ca-key", it) }
        }
        return JsonObject(mapOf("mitm" to mitmObj)).toString()
    }
}

@Serializable
data class AppOverrides(
    var logLevel: String? = null,
    var tunStack: String? = null,
    var ipv6: Boolean? = null,
    var sniffing: Boolean? = null,
    var tailscale: Boolean? = null,
    var adblock: AdblockSettings? = null,
    var mitm: MitmSettings? = null,
    var rewrite: RewriteSettings? = null,
) {
    val isEmpty: Boolean
        get() = this == AppOverrides()

    fun applied(toConfiguration: ByteArray): ByteArray {
        if (isEmpty) return toConfiguration
        val encoded = json.encodeToString(this).toByteArray(Charsets.UTF_8)
        return CoreSession.applyOverrides(encoded, toConfiguration)
    }

    fun withMitmAuthority(rootDir: File): AppOverrides {
        val currentMitm = mitm ?: return this
        val auth = MitmAuthority.load(rootDir) ?: return this
        return copy(
            mitm = currentMitm.copy(
                caCert = auth.certPem,
                caKey = auth.keyPem,
            ),
        )
    }

    companion object {
        val LOG_LEVELS = listOf("debug", "info", "warning", "error", "silent")
        val TUN_STACKS = listOf("mixed", "system", "gvisor")

        @OptIn(ExperimentalSerializationApi::class)
        val json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            explicitNulls = false
        }

        private fun file(rootDir: File): File = File(rootDir, "overrides.json")

        fun load(rootDir: File): AppOverrides {
            val f = file(rootDir)
            if (!f.isFile) return AppOverrides()
            return runCatching {
                json.decodeFromString<AppOverrides>(f.readText(Charsets.UTF_8))
            }.getOrDefault(AppOverrides())
        }

        fun save(overrides: AppOverrides, rootDir: File) {
            overrides.logLevel?.let { level ->
                if (level !in LOG_LEVELS) {
                    throw CoreException(L("无效日志级别「{logLevel}」。", mapOf("logLevel" to level)))
                }
            }
            val sanitized = overrides.copy(mitm = overrides.mitm?.withoutAuthority)
            val bytes = json.encodeToString(sanitized).toByteArray(Charsets.UTF_8)
            ProfileStore.atomicWrite(file(rootDir), bytes)
        }
    }
}
