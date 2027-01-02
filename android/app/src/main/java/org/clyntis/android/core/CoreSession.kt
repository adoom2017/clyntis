package org.clyntis.android.core

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.clyntis.android.data.Localization.L
import java.io.File
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class CoreSession(
    configuration: ByteArray,
    directory: File,
    protector: VpnProtector,
) {
    private val lock = ReentrantLock()
    private var rawHandle: Long = 0L

    init {
        if (NativeBridge.nativeAbiVersion() != 1) {
            throw CoreException(L("内核接口版本不匹配。"))
        }
        val dirBytes = directory.absolutePath.toByteArray(Charsets.UTF_8)
        val created = NativeBridge.nativeCreatePacketTunnel(configuration, dirBytes, protector)
        lock.withLock {
            rawHandle = created
        }
    }

    val handle: Long
        get() = lock.withLock { rawHandle }

    private fun currentHandle(): Long = lock.withLock {
        if (rawHandle == 0L) throw CoreException(L("VPN 未连接。"))
        rawHandle
    }

    fun setTunFd(fd: Int) {
        NativeBridge.nativeSetTunFd(currentHandle(), fd)
    }

    fun start() {
        NativeBridge.nativeStart(currentHandle())
    }

    fun networkChanged() {
        NativeBridge.nativeNetworkChanged(currentHandle())
    }

    fun wake() {
        NativeBridge.nativeWake(currentHandle())
    }

    fun reportNetwork(facts: NetworkFactsPayload, reconnect: Boolean) {
        val bytes = json.encodeToString(facts).toByteArray(Charsets.UTF_8)
        NativeBridge.nativeReportNetwork(currentHandle(), bytes, reconnect)
    }

    fun enablesIPv6(): Boolean = NativeBridge.nativeConfigIpv6(currentHandle())

    fun snapshotBytes(): ByteArray = NativeBridge.nativeSnapshot(currentHandle())

    fun statusBytes(): ByteArray = NativeBridge.nativeStatus(currentHandle())

    fun trafficDetailsBytes(host: String? = null): ByteArray {
        val hostBytes = host?.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8)
        return NativeBridge.nativeTrafficDetails(currentHandle(), hostBytes)
    }

    fun probe(name: String, timeoutMs: Int = 8_000): Int =
        NativeBridge.nativeProbe(currentHandle(), name.toByteArray(Charsets.UTF_8), timeoutMs)

    fun testRouteBytes(target: String, network: String = "tcp"): ByteArray {
        val payload = buildJsonObject {
            put("target", target)
            put("network", network)
        }
        return NativeBridge.nativeTestRoute(
            currentHandle(),
            payload.toString().toByteArray(Charsets.UTF_8)
        )
    }

    fun dnsLeakBytes(online: Boolean): ByteArray =
        NativeBridge.nativeDnsLeak(currentHandle(), online)

    fun closeConnection(id: String? = null) {
        NativeBridge.nativeCloseConnection(
            currentHandle(),
            id?.toByteArray(Charsets.UTF_8)
        )
    }

    fun requestsBytes(after: Long = 0L, limit: Int = 300): ByteArray =
        NativeBridge.nativeRequests(currentHandle(), after, limit)

    fun requestDetailBytes(id: Long): ByteArray =
        NativeBridge.nativeRequestDetail(currentHandle(), id)

    fun exportRequestsBytes(csv: Boolean): ByteArray =
        NativeBridge.nativeExportRequests(currentHandle(), if (csv) 1 else 0)

    fun clearRequests() {
        NativeBridge.nativeClearRequests(currentHandle())
    }

    fun clearMitmBypass() {
        NativeBridge.nativeClearMitmBypass(currentHandle())
    }

    fun updateJson(jsonText: String) {
        NativeBridge.nativeUpdate(currentHandle(), jsonText.toByteArray(Charsets.UTF_8))
    }

    fun updateMode(mode: String) {
        if (mode !in listOf("rule", "global", "direct")) {
            throw CoreException(L("无效的代理模式。"))
        }
        val payload = buildJsonObject { put("mode", mode) }
        updateJson(payload.toString())
    }

    fun updateAdblockAllow(allow: List<String>) {
        val payload = buildJsonObject {
            put("adblock-allow", JsonArray(allow.map { JsonPrimitive(it) }))
        }
        updateJson(payload.toString())
    }

    fun select(group: String, node: String) {
        NativeBridge.nativeSelect(
            currentHandle(),
            group.toByteArray(Charsets.UTF_8),
            node.toByteArray(Charsets.UTF_8)
        )
    }

    fun tunnelProgress(): LongArray? {
        val h = lock.withLock { rawHandle }
        if (h == 0L) return null
        return NativeBridge.nativeTunnelProgress(h)
    }

    fun close(timeoutMs: Long = 3_000L): Boolean {
        val taken = lock.withLock {
            val h = rawHandle
            rawHandle = 0L
            h
        }
        if (taken == 0L) return true
        return NativeBridge.nativeDestroyBounded(taken, timeoutMs)
    }

    companion object {
        @OptIn(ExperimentalSerializationApi::class)
        val json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = false
            explicitNulls = false
        }

        @OptIn(ExperimentalSerializationApi::class)
        private val jsonWithDefaults = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            explicitNulls = false
        }

        fun prefetchResources(configuration: ByteArray, directory: File) {
            NativeBridge.nativePrefetchResources(
                configuration,
                directory.absolutePath.toByteArray(Charsets.UTF_8)
            )
        }

        fun resourceState(configuration: ByteArray, directory: File): ResourceState {
            val code = NativeBridge.nativeResourceState(
                configuration,
                directory.absolutePath.toByteArray(Charsets.UTF_8)
            )
            return ResourceState.fromCode(code)
        }

        fun validateRule(rule: String) {
            NativeBridge.nativeValidateRule(rule.toByteArray(Charsets.UTF_8))
        }

        fun validate(configuration: ByteArray) {
            NativeBridge.nativeValidateConfig(configuration)
        }

        fun yamlProblem(text: String): YAMLProblem? {
            val raw = NativeBridge.nativeYamlCheck(text.toByteArray(Charsets.UTF_8))
                .toString(Charsets.UTF_8)
                .trim()
            if (raw.isEmpty() || raw == "null") return null
            return json.decodeFromString<YAMLProblem>(raw)
        }

        fun ruleTargets(configuration: ByteArray): List<String> {
            val raw = NativeBridge.nativeRuleTargets(configuration).toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }

        fun applyRules(
            rules: List<String>,
            configuration: ByteArray,
            networkYaml: String = "",
        ): Pair<ByteArray, List<SkippedRule>> {
            val payload = buildJsonObject {
                put("rules", JsonArray(rules.map { JsonPrimitive(it) }))
                put("networkYaml", networkYaml)
            }
            val raw = NativeBridge.nativeApplyRules(
                configuration,
                payload.toString().toByteArray(Charsets.UTF_8)
            ).toString(Charsets.UTF_8)
            val result = json.decodeFromString<ApplyRulesResult>(raw)
            return result.yaml.toByteArray(Charsets.UTF_8) to result.skipped
        }

        fun applyOverrides(overridesJson: ByteArray, configuration: ByteArray): ByteArray =
            NativeBridge.nativeApplyOverrides(configuration, overridesJson)

        fun decryptConfigV2(
            ciphertext: ByteArray,
            password: String,
            networkYaml: ByteArray?,
        ): ByteArray = NativeBridge.nativeDecryptConfigV2(
            ciphertext,
            password.toByteArray(Charsets.UTF_8),
            networkYaml
        )

        fun encryptConfigV2(
            plaintext: ByteArray,
            password: String,
            networkYaml: ByteArray?,
        ): ByteArray = NativeBridge.nativeEncryptConfigV2(
            plaintext,
            password.toByteArray(Charsets.UTF_8),
            networkYaml
        )

        fun importNodeLinks(
            text: String,
            mode: String,
            password: String?,
        ): NodesImportResult {
            val pwBytes = password?.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8)
            val raw = NativeBridge.nativeImportNodeLinks(
                text.toByteArray(Charsets.UTF_8),
                mode.toByteArray(Charsets.UTF_8),
                pwBytes
            ).toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }

        fun importTailscaleNode(input: TailscaleNodeInput, mode: String): NodesImportResult {
            val req = jsonWithDefaults.encodeToString(input).toByteArray(Charsets.UTF_8)
            val raw = NativeBridge.nativeImportTailscaleNode(
                req,
                mode.toByteArray(Charsets.UTF_8)
            ).toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }

        fun profileNodes(configuration: ByteArray): ProfileNodes {
            val raw = NativeBridge.nativeProfileNodes(configuration).toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }

        fun addNodeLinks(
            configuration: ByteArray,
            text: String,
            password: String?,
        ): NodesImportResult {
            val pwBytes = password?.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8)
            val raw = NativeBridge.nativeProfileAddLinks(
                configuration,
                text.toByteArray(Charsets.UTF_8),
                pwBytes
            ).toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }

        fun addTailscaleNode(
            configuration: ByteArray,
            input: TailscaleNodeInput,
        ): NodesImportResult {
            val req = jsonWithDefaults.encodeToString(input).toByteArray(Charsets.UTF_8)
            val raw = NativeBridge.nativeProfileAddTailscale(configuration, req)
                .toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }

        fun exportNodeLinks(
            configuration: ByteArray,
            password: String?,
        ): NodesExportResult {
            val pwBytes = password?.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8)
            val raw = NativeBridge.nativeExportNodeLinks(configuration, pwBytes)
                .toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }

        fun updateProfileNodes(
            configuration: ByteArray,
            removeNames: List<String>,
            autoRouting: String?,
        ): ByteArray {
            val payload = buildJsonObject {
                put("removeNames", JsonArray(removeNames.map { JsonPrimitive(it) }))
                put("autoRouting", autoRouting?.let { JsonPrimitive(it) } ?: JsonNull)
            }
            return NativeBridge.nativeProfileUpdateNodes(
                configuration,
                payload.toString().toByteArray(Charsets.UTF_8)
            )
        }

        fun cosTarget(url: String): CosTarget? {
            val raw = NativeBridge.nativeCosTarget(url.toByteArray(Charsets.UTF_8))
                .toString(Charsets.UTF_8)
                .trim()
            if (raw.isEmpty() || raw == "null") return null
            return json.decodeFromString<CosTarget>(raw)
        }

        fun cosPut(
            target: CosTarget,
            secretId: String,
            secretKey: String,
            data: ByteArray,
        ) {
            val req = buildJsonObject {
                put("target", buildJsonObject {
                    put("bucket", target.bucket)
                    put("region", target.region)
                    put("key", target.key)
                })
                put("credentials", buildJsonObject {
                    put("secret_id", secretId)
                    put("secret_key", secretKey)
                })
                put("content_type", "text/plain; charset=utf-8")
            }
            NativeBridge.nativeCosPut(req.toString().toByteArray(Charsets.UTF_8), data)
        }

        fun drainLogs(): List<CoreLogLine> {
            val bytes = NativeBridge.nativeDrainLogs()
            if (bytes.isEmpty()) return emptyList()
            val text = bytes.toString(Charsets.UTF_8)
            val out = mutableListOf<CoreLogLine>()
            for (line in text.lineSequence()) {
                val trimmed = line.trim()
                if (trimmed.isEmpty()) continue
                runCatching { json.decodeFromString<CoreLogLine>(trimmed) }
                    .getOrNull()
                    ?.let { out.add(it) }
            }
            return out
        }

        fun generateAuthority(): MitmGeneratedCa {
            val raw = NativeBridge.nativeGenerateMitmCa().toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }

        fun checkAuthority(certPem: String, keyPem: String): MitmAuthorityCheck {
            val req = buildJsonObject {
                put("cert", certPem)
                put("key", keyPem)
            }
            val raw = NativeBridge.nativeCheckMitmCa(req.toString().toByteArray(Charsets.UTF_8))
                .toString(Charsets.UTF_8)
            return json.decodeFromString(raw)
        }
    }
}
