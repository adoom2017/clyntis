package org.clyntis.android.data

import okhttp3.OkHttpClient
import okhttp3.Request
import org.clyntis.android.BuildConfig
import org.clyntis.android.core.CoreException
import org.clyntis.android.data.Localization.L
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URI
import java.util.concurrent.TimeUnit

data class ImportedRemoteConfig(
    val name: String,
    val sourceUrl: String,
    val data: ByteArray,
    val encrypted: Boolean,
)

object RemoteConfigImporter {
    const val MAXIMUM_PLAINTEXT_BYTES = 16 * 1024 * 1024
    const val MAXIMUM_ENCRYPTED_BYTES = 24 * 1024 * 1024

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .cache(null)
            .cookieJar(okhttp3.CookieJar.NO_COOKIES)
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .callTimeout(60, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    fun validatedUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        val uri = runCatching { URI(trimmed) }.getOrNull()
            ?: throw CoreException(L("请输入 HTTPS 配置链接。"))
        if (!uri.userInfo.isNullOrEmpty()) {
            throw CoreException(L("请输入 HTTPS 配置链接。"))
        }
        val scheme = uri.scheme?.lowercase() ?: ""
        val host = uri.host?.lowercase() ?: ""
        if (host.isEmpty()) {
            throw CoreException(L("请输入 HTTPS 配置链接。"))
        }
        val allowed = when (scheme) {
            "https" -> true
            "http" -> isLoopbackHost(host)
            else -> false
        }
        if (!allowed) {
            throw CoreException(L("请输入 HTTPS 配置链接。"))
        }
        return uri.toASCIIString()
    }

    fun isLoopbackHost(host: String): Boolean {
        val h = host.lowercase().trim('[', ']')
        return h == "localhost" || h == "::1" || h == "127.0.0.1" || h.startsWith("127.")
    }

    fun fetch(
        rawUrl: String,
        name: String?,
        password: String?,
        rootDir: File,
    ): ImportedRemoteConfig {
        val cleanUrl = validatedUrl(rawUrl)
        val hasPassword = !password.isNullOrEmpty()
        val maxBytes = if (hasPassword) MAXIMUM_ENCRYPTED_BYTES else MAXIMUM_PLAINTEXT_BYTES

        val request = Request.Builder()
            .url(cleanUrl)
            .header("User-Agent", "Clyntis/${BuildConfig.VERSION_NAME} Android")
            .header("Cache-Control", "no-store")
            .build()

        client.newCall(request).execute().use { response ->
            val finalUrl = response.request.url.toString()
            validatedUrl(finalUrl)
            if (!response.isSuccessful) {
                throw CoreException(
                    L("配置下载失败（HTTP {statusCode}）。", mapOf("statusCode" to response.code)),
                )
            }
            val body = response.body ?: throw CoreException(L("服务器未返回有效配置文件。"))
            val contentLength = body.contentLength()
            if (contentLength > maxBytes.toLong()) {
                throw CoreException(L("远程配置文件超过大小限制。"))
            }

            val rawBytes = ByteArrayOutputStream()
            body.byteStream().use { input ->
                val buf = ByteArray(64 * 1024)
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    total += read
                    if (total > maxBytes) {
                        throw CoreException(L("远程配置文件超过大小限制。"))
                    }
                    rawBytes.write(buf, 0, read)
                }
            }

            val downloaded = rawBytes.toByteArray()
            if (downloaded.isEmpty()) {
                throw CoreException(L("远程配置文件为空。"))
            }

            val encrypted = hasPassword || ConfigCrypto.looksEncrypted(downloaded)
            if (!hasPassword && ConfigCrypto.looksEncrypted(downloaded)) {
                throw CoreException(L("配置已加密，请填写密码。"))
            }

            val yamlBytes = if (hasPassword) {
                try {
                    ConfigCrypto.decrypt(downloaded, password!!, rootDir)
                } catch (_: Throwable) {
                    throw CoreException(L("解密或配置校验失败，请检查密码和文件格式。"))
                }
            } else {
                downloaded
            }

            if (yamlBytes.isEmpty() || yamlBytes.size > MAXIMUM_PLAINTEXT_BYTES) {
                throw CoreException(L("远程配置文件超过大小限制。"))
            }

            val resolvedName = name?.trim()?.takeIf { it.isNotEmpty() }
                ?: response.request.url.pathSegments.lastOrNull { it.isNotBlank() }
                    ?.substringBeforeLast('.')
                    ?.takeIf { it.isNotBlank() }
                ?: L("远程配置")

            return ImportedRemoteConfig(
                name = resolvedName.take(100),
                sourceUrl = cleanUrl,
                data = yamlBytes,
                encrypted = encrypted,
            )
        }
    }
}
