package org.clyntis.android.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class CoreStatus(
    val error: String? = null,
    val stopped: Boolean? = null,
    val connections: Int? = null,
    val upload: Long? = null,
    val download: Long? = null,
)

@Serializable
data class CoreSnapshot(
    val error: String? = null,
    val stopped: Boolean? = null,
    val upload: Long? = null,
    val download: Long? = null,
    val connections: List<ConnectionInfo>? = null,
    val selections: Map<String, String>? = null,
    val proxies: Map<String, NodeStatus>? = null,
    val adblock: AdblockStatus? = null,
    val mitm: MitmStatus? = null,
    val rewrite: RewriteStatus? = null,
    val config: SnapshotConfig? = null,
    val network: SnapshotNetwork? = null,
) {
    @Serializable
    data class SnapshotConfig(
        val mode: String? = null,
        @SerialName("proxy-groups") val proxyGroups: List<Group>? = null,
        val proxies: List<ProxyRef>? = null,
    ) {
        @Serializable
        data class Group(
            val name: String,
            val type: String? = null,
            val proxies: List<String> = emptyList(),
        )

        @Serializable
        data class ProxyRef(
            val name: String,
        )
    }

    @Serializable
    data class SnapshotNetwork(
        val defined: Boolean? = null,
        val networks: List<String>? = null,
    )
}

data class ProxyGroup(
    val name: String,
    val type: String,
    val nodes: List<String>,
    val selected: String?,
)

enum class BuiltinOutbound {
    DIRECT,
    REJECT;

    companion object {
        fun parse(name: String): BuiltinOutbound? = when (name.uppercase()) {
            "DIRECT", "PASS" -> DIRECT
            else -> if (name.uppercase().startsWith("REJECT")) REJECT else null
        }
    }
}

@Serializable
data class NodeStatus(
    val type: String = "",
    val connections: Int = 0,
    val delay: Int? = null,
    val error: String? = null,
    val checked: Double? = null,
    val server: String? = null,
    val network: String? = null,
    val security: String? = null,
    val flow: String? = null,
    val udp: Boolean? = null,
    val tailscale: TailscaleStatus? = null,
) {
    val probeable: Boolean
        get() = type == "VLESS" || type == "Hysteria2"
}

@Serializable
data class TailscaleStatus(
    val state: String = "",
    val error: String? = null,
    val name: String? = null,
    val addresses: List<String> = emptyList(),
    @SerialName("home_derp") val homeDerp: String? = null,
    val endpoints: List<String> = emptyList(),
    val peers: List<TailscalePeer> = emptyList(),
) {
    val onlinePeers: Int get() = peers.count { it.online == true }
    val directPeers: Int get() = peers.count { it.path == "direct" }
}

@Serializable
data class TailscalePeer(
    val name: String = "",
    val address: String? = null,
    val os: String? = null,
    val online: Boolean? = null,
    val path: String = "",
    val direct: String? = null,
    @SerialName("rtt_ms") val rttMs: Int? = null,
    val derp: String? = null,
    @SerialName("exit_node") val exitNode: Boolean = false,
)

@Serializable
data class ConnectionInfo(
    val id: String,
    val metadata: Metadata,
    val network: String = "",
    val chains: List<String> = emptyList(),
    val rule: String? = null,
    val upload: Long = 0L,
    val download: Long = 0L,
    val start: String = "0",
) {
    @Serializable
    data class Metadata(
        val host: String = "",
        val port: Int = 0,
    )

    val target: String
        get() = if (metadata.host.contains(":")) "[${metadata.host}]:${metadata.port}"
        else "${metadata.host}:${metadata.port}"

    val startedMillis: Long?
        get() = start.toDoubleOrNull()?.let { (it * 1000.0).toLong() }

    companion object {
        fun sorted(list: List<ConnectionInfo>): List<ConnectionInfo> =
            list.sortedWith(
                compareByDescending<ConnectionInfo> { it.download + it.upload }
                    .thenByDescending { it.startedMillis ?: Long.MIN_VALUE }
                    .thenBy { it.id }
            )
    }
}

@Serializable
data class HostTraffic(
    val host: String,
    val upload: Long = 0L,
    val download: Long = 0L,
    val activeConnections: Int = 0,
    val totalConnections: Long = 0L,
    val chains: List<String> = emptyList(),
    val rule: String = "",
    val lastSeen: Long = 0L,
) {
    val total: Long get() = upload + download
}

@Serializable
data class ConnectionTraffic(
    val id: String,
    val host: String,
    val port: Int,
    val network: String,
    val chains: List<String> = emptyList(),
    val rule: String = "",
    val source: String = "",
    val upload: Long = 0L,
    val download: Long = 0L,
    val start: Long = 0L,
    val duration: Long = 0L,
    val active: Boolean = false,
) {
    val target: String
        get() = if (host.contains(":")) "[$host]:$port" else "$host:$port"
    val total: Long get() = upload + download
}

@Serializable
data class TrafficDetails(
    val since: Long = 0L,
    val uploadTotal: Long = 0L,
    val downloadTotal: Long = 0L,
    val activeConnections: Int = 0,
    val totalConnections: Long = 0L,
    val totalHosts: Int = 0,
    val hostsEvicted: Boolean? = null,
    val connectionHost: String? = null,
    val matchingActiveConnections: Int? = null,
    val matchingClosedConnections: Long? = null,
    val retainedClosedConnections: Int? = null,
    val closedConnectionCap: Int? = null,
    val hosts: List<HostTraffic> = emptyList(),
    val otherUpload: Long = 0L,
    val otherDownload: Long = 0L,
    val otherConnections: Long = 0L,
    val connections: List<ConnectionTraffic> = emptyList(),
) {
    companion object {
        fun normalizeHost(host: String): String = host.lowercase().trimEnd('.')
    }
}

@Serializable
data class AdblockStatus(
    val enabled: Boolean = false,
    val entries: Int = 0,
    val since: Double = 0.0,
    val total: Int = 0,
    val dns: Int = 0,
    val connections: Int = 0,
    val domains: Int = 0,
    val lists: List<ListInfo> = emptyList(),
    val top: List<Top> = emptyList(),
    val recent: List<Blocked> = emptyList(),
) {
    @Serializable
    data class ListInfo(
        val name: String,
        val entries: Int = 0,
        val updated: Double? = null,
        val error: String? = null,
    )

    @Serializable
    data class Top(
        val domain: String,
        val count: Int,
    )

    @Serializable
    data class Blocked(
        val time: Double,
        val domain: String,
        val via: String,
        val count: Int? = null,
    )
}

@Serializable
data class RewriteStatus(
    val enabled: Boolean = false,
    val decrypting: Boolean = false,
    val rules: Int = 0,
    val rejectRules: Int? = null,
    val total: Int = 0,
    val rejects: Int? = null,
    val rewrites: Int? = null,
    val hostnames: List<String> = emptyList(),
    val bypassed: List<String>? = null,
    val hits: Map<String, Int> = emptyMap(),
    val modules: List<Module> = emptyList(),
    val recent: List<Hit>? = null,
) {
    @Serializable
    data class Skipped(
        val line: Int,
        val text: String,
    )

    @Serializable
    data class Module(
        val name: String,
        val title: String? = null,
        val rules: Int = 0,
        val scripts: Int = 0,
        val hostnames: Int = 0,
        val reject: Int? = null,
        val skipped: List<Skipped> = emptyList(),
        val missing: List<String> = emptyList(),
        val updated: Double? = null,
        val error: String? = null,
        val updateError: String? = null,
    )

    @Serializable
    data class Hit(
        val time: Double,
        val url: String,
        val action: String,
        val module: String,
        val count: Int? = null,
    )
}

@Serializable
data class MitmStatus(
    val enable: Boolean = false,
    val active: Boolean = false,
    val error: String? = null,
    val bypassed: List<String> = emptyList(),
)

@Serializable
data class RequestEntry(
    val id: Long,
    val time: Double,
    val network: String = "",
    val source: String = "",
    val host: String = "",
    val port: Int = 0,
    val rule: String = "",
    val chain: String = "",
    val status: String = "",
    val duration: Double = 0.0,
    val upload: Long = 0L,
    val download: Long = 0L,
    val connection: String = "",
    val reason: String? = null,
    val requests: Int = 0,
    val http: Http? = null,
) {
    @Serializable
    data class Http(
        val method: String = "",
        val url: String = "",
        val decrypted: Boolean = false,
        val status: Int? = null,
        val contentType: String? = null,
        val requestSize: Long = 0L,
        val responseSize: Long = 0L,
        val error: String? = null,
        val rewrite: String? = null,
        val rewriteActions: List<String>? = null,
        val answered: Boolean? = null,
    )

    val target: String
        get() = if (host.contains(":")) "[$host]:$port" else "$host:$port"
}

@Serializable
data class RequestPage(
    val requests: List<RequestEntry> = emptyList(),
    val next: Long = 0L,
)

@Serializable
data class RequestDetail(
    val requestHeaders: List<List<String>>? = null,
    val responseHeaders: List<List<String>>? = null,
    val requestBody: Body? = null,
    val responseBody: Body? = null,
) {
    @Serializable
    data class Body(
        val size: Long = 0L,
        val truncated: Boolean = false,
        val decoded: Boolean = false,
        val text: String? = null,
        val base64: String? = null,
    )
}

@Serializable
data class RouteTestResult(
    val host: String = "",
    val port: Int = 0,
    val network: String = "tcp",
    val ip: String? = null,
    val rule: String? = null,
    val index: Int? = null,
    val matched: String = "",
    val chain: List<String> = emptyList(),
    val node: String = "",
    @SerialName("resolved_locally") val resolvedLocally: Boolean = false,
)

@Serializable
data class DnsLeakResult(
    val audit: Audit,
    val test: Test? = null,
) {
    @Serializable
    data class Finding(
        val level: String = "info",
        val code: String = "",
        val title: String = "",
        val detail: String = "",
        val items: List<String> = emptyList(),
    )

    @Serializable
    data class Audit(
        val leaking: Boolean = false,
        val findings: List<Finding> = emptyList(),
    )

    @Serializable
    data class Server(
        val ip: String = "",
        val country: String = "",
        val asn: String = "",
    )

    @Serializable
    data class Probe(
        val resolvers: List<Server> = emptyList(),
        val error: String? = null,
    )

    @Serializable
    data class Test(
        val exit: List<Server> = emptyList(),
        val node: String = "",
        val matched: String = "",
        val verdict: String = "unknown",
        val routed: Probe = Probe(),
        val local: Probe = Probe(),
    )
}

@Serializable
data class NodeSummary(
    val name: String,
    val kind: String,
    val server: String,
    val port: Int,
)

@Serializable
data class SkippedLink(
    val line: Int,
    val scheme: String,
    val reason: String,
)

@Serializable
data class NodesImportResult(
    val yaml: String,
    val nodes: List<NodeSummary> = emptyList(),
    val skipped: List<SkippedLink> = emptyList(),
    val autoRouting: String = "whitelist",
)

@Serializable
data class TailscaleNodeInput(
    val name: String,
    val authKey: String,
    val controlUrl: String? = null,
    val hostname: String? = null,
    val exitNode: String? = null,
    val acceptRoutes: Boolean = true,
    val ephemeral: Boolean = false,
    val dialerProxy: String? = null,
)

@Serializable
data class ProfileNodes(
    val isAuto: Boolean = false,
    val autoRouting: String? = null,
    val nodes: List<NodeSummary> = emptyList(),
    val dialerTargets: List<String> = emptyList(),
)

@Serializable
data class NodesExportResult(
    val text: String = "",
    val count: Int = 0,
    val encrypted: Boolean = false,
)

@Serializable
data class YAMLProblem(
    val line: Int,
    val column: Int,
    val message: String,
)

@Serializable
data class SkippedRule(
    val rule: String,
    val reason: String,
)

@Serializable
data class ApplyRulesResult(
    val yaml: String,
    val skipped: List<SkippedRule> = emptyList(),
)

@Serializable
data class CosTarget(
    val bucket: String,
    val region: String,
    val key: String,
) {
    val url: String
        get() {
            val encodedPath = key.split('/')
                .joinToString("/") { encodeRfc3986Segment(it) }
            return "https://$bucket.cos.$region.myqcloud.com/$encodedPath"
        }

    companion object {
        private fun encodeRfc3986Segment(segment: String): String {
            val bytes = segment.toByteArray(Charsets.UTF_8)
            val sb = StringBuilder(bytes.size)
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                val unreserved = (c in 'A'.code..'Z'.code) ||
                    (c in 'a'.code..'z'.code) ||
                    (c in '0'.code..'9'.code) ||
                    c == '-'.code || c == '.'.code || c == '_'.code || c == '~'.code
                if (unreserved) {
                    sb.append(c.toChar())
                } else {
                    sb.append('%')
                    val hex = "0123456789ABCDEF"
                    sb.append(hex[(c ushr 4) and 0xF])
                    sb.append(hex[c and 0xF])
                }
            }
            return sb.toString()
        }
    }
}

enum class ResourceState(val code: Int) {
    CURRENT(0),
    EXPIRED(1),
    MISSING(2);

    companion object {
        fun fromCode(code: Int): ResourceState =
            entries.firstOrNull { it.code == code } ?: MISSING
    }
}

@Serializable
data class NetworkFactsPayload(
    val type: String? = null,
    val ssid: String? = null,
    val addresses: List<String>? = null,
    val gateways: List<String>? = null,
)

@Serializable
data class CoreLogLine(
    val time: Double? = null,
    val type: String? = null,
    val payload: String = "",
)

@Serializable
data class MitmGeneratedCa(
    val cert: String,
    val key: String,
)

@Serializable
data class MitmAuthorityCheck(
    val ca: Info,
    val caDer: String,
    val leaf: String,
    val host: String,
) {
    @Serializable
    data class Info(
        val name: String,
        val fingerprint: String,
        val thumbprint: String? = null,
        val notAfter: String,
    )
}
