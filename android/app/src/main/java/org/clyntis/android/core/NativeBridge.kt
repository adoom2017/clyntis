package org.clyntis.android.core

class CoreException(message: String) : Exception(message)

fun interface VpnProtector {
    fun protect(fd: Int): Boolean
}

object NativeBridge {
    init {
        System.loadLibrary("c++_shared")
        System.loadLibrary("clyntis_ffi")
        System.loadLibrary("clyntis_jni")
    }

    @JvmStatic
    external fun nativeAbiVersion(): Int

    @JvmStatic
    external fun nativeCreatePacketTunnel(
        configBytes: ByteArray,
        directoryBytes: ByteArray,
        protector: VpnProtector
    ): Long

    @JvmStatic
    external fun nativeSetTunFd(handle: Long, fd: Int)

    @JvmStatic
    external fun nativeStart(handle: Long)

    @JvmStatic
    external fun nativeDestroyBounded(handle: Long, timeoutMs: Long): Boolean

    @JvmStatic
    external fun nativeNetworkChanged(handle: Long)

    @JvmStatic
    external fun nativeWake(handle: Long)

    @JvmStatic
    external fun nativeReportNetwork(handle: Long, jsonBytes: ByteArray, reconnect: Boolean)

    @JvmStatic
    external fun nativeConfigIpv6(handle: Long): Boolean

    @JvmStatic
    external fun nativeSnapshot(handle: Long): ByteArray

    @JvmStatic
    external fun nativeStatus(handle: Long): ByteArray

    @JvmStatic
    external fun nativeTrafficDetails(handle: Long, hostBytes: ByteArray?): ByteArray

    @JvmStatic
    external fun nativeUpdate(handle: Long, jsonBytes: ByteArray)

    @JvmStatic
    external fun nativeSelect(handle: Long, groupBytes: ByteArray, nodeBytes: ByteArray)

    @JvmStatic
    external fun nativeCloseConnection(handle: Long, idBytes: ByteArray?)

    @JvmStatic
    external fun nativeProbe(handle: Long, nameBytes: ByteArray, timeoutMs: Int): Int

    @JvmStatic
    external fun nativeTestRoute(handle: Long, jsonBytes: ByteArray): ByteArray

    @JvmStatic
    external fun nativeDnsLeak(handle: Long, online: Boolean): ByteArray

    @JvmStatic
    external fun nativeRequests(handle: Long, after: Long, limit: Int): ByteArray

    @JvmStatic
    external fun nativeRequestDetail(handle: Long, id: Long): ByteArray

    @JvmStatic
    external fun nativeExportRequests(handle: Long, format: Int): ByteArray

    @JvmStatic
    external fun nativeClearRequests(handle: Long)

    @JvmStatic
    external fun nativeClearMitmBypass(handle: Long)

    @JvmStatic
    external fun nativeTunnelProgress(handle: Long): LongArray?

    @JvmStatic
    external fun nativeValidateConfig(configBytes: ByteArray)

    @JvmStatic
    external fun nativeYamlCheck(configBytes: ByteArray): ByteArray

    @JvmStatic
    external fun nativeValidateRule(ruleBytes: ByteArray)

    @JvmStatic
    external fun nativeRuleTargets(configBytes: ByteArray): ByteArray

    @JvmStatic
    external fun nativeApplyRules(configBytes: ByteArray, rulesJsonBytes: ByteArray): ByteArray

    @JvmStatic
    external fun nativeApplyOverrides(configBytes: ByteArray, overridesJsonBytes: ByteArray): ByteArray

    @JvmStatic
    external fun nativeDecryptConfigV2(
        configBytes: ByteArray,
        passwordBytes: ByteArray,
        networkYamlBytes: ByteArray?
    ): ByteArray

    @JvmStatic
    external fun nativeEncryptConfigV2(
        configBytes: ByteArray,
        passwordBytes: ByteArray,
        networkYamlBytes: ByteArray?
    ): ByteArray

    @JvmStatic
    external fun nativeImportNodeLinks(
        textBytes: ByteArray,
        modeBytes: ByteArray,
        passwordBytes: ByteArray?
    ): ByteArray

    @JvmStatic
    external fun nativeImportTailscaleNode(
        requestBytes: ByteArray,
        modeBytes: ByteArray
    ): ByteArray

    @JvmStatic
    external fun nativeProfileNodes(configBytes: ByteArray): ByteArray

    @JvmStatic
    external fun nativeProfileAddLinks(
        configBytes: ByteArray,
        textBytes: ByteArray,
        passwordBytes: ByteArray?
    ): ByteArray

    @JvmStatic
    external fun nativeProfileAddTailscale(
        configBytes: ByteArray,
        requestBytes: ByteArray
    ): ByteArray

    @JvmStatic
    external fun nativeExportNodeLinks(
        configBytes: ByteArray,
        passwordBytes: ByteArray?
    ): ByteArray

    @JvmStatic
    external fun nativeProfileUpdateNodes(
        configBytes: ByteArray,
        requestBytes: ByteArray
    ): ByteArray

    @JvmStatic
    external fun nativeCosTarget(urlBytes: ByteArray): ByteArray

    @JvmStatic
    external fun nativeCosPut(requestBytes: ByteArray, dataBytes: ByteArray)

    @JvmStatic
    external fun nativeDrainLogs(): ByteArray

    @JvmStatic
    external fun nativeGenerateMitmCa(): ByteArray

    @JvmStatic
    external fun nativeCheckMitmCa(jsonBytes: ByteArray): ByteArray

    @JvmStatic
    external fun nativeResourceState(configBytes: ByteArray, directoryBytes: ByteArray): Int

    @JvmStatic
    external fun nativePrefetchResources(configBytes: ByteArray, directoryBytes: ByteArray)
}
