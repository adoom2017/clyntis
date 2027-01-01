package org.clyntis.android.data

import android.content.Intent
import android.security.KeyChain
import android.util.Base64
import org.clyntis.android.core.CoreSession
import org.clyntis.android.core.MitmAuthorityCheck
import org.clyntis.android.core.MitmGeneratedCa
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class StoredAuthority(
    val certPem: String,
    val keyPem: String,
)

object MitmAuthority {
    private fun certFile(rootDir: File): File = File(rootDir, "mitm-ca.pem")
    private fun keyFile(rootDir: File): File = File(rootDir, "mitm-ca.key")

    fun load(rootDir: File): StoredAuthority? {
        val cert = certFile(rootDir)
        val key = keyFile(rootDir)
        if (!cert.isFile || !key.isFile) return null
        val certPem = cert.readText(Charsets.UTF_8)
        val keyPem = key.readText(Charsets.UTF_8)
        if (certPem.isBlank() || keyPem.isBlank()) return null
        return StoredAuthority(certPem = certPem, keyPem = keyPem)
    }

    fun generate(rootDir: File): StoredAuthority {
        val generated: MitmGeneratedCa = CoreSession.generateAuthority()
        ProfileStore.atomicWrite(keyFile(rootDir), generated.key.toByteArray(Charsets.UTF_8))
        ProfileStore.atomicWrite(certFile(rootDir), generated.cert.toByteArray(Charsets.UTF_8))
        return StoredAuthority(certPem = generated.cert, keyPem = generated.key)
    }

    fun check(rootDir: File): MitmAuthorityCheck? {
        val auth = load(rootDir) ?: return null
        return CoreSession.checkAuthority(auth.certPem, auth.keyPem)
    }

    fun trusted(check: MitmAuthorityCheck): Boolean {
        return runCatching {
            val factory = CertificateFactory.getInstance("X.509")
            val leafBytes = Base64.decode(check.leaf, Base64.DEFAULT)
            val caBytes = Base64.decode(check.caDer, Base64.DEFAULT)
            val leafCert = factory.generateCertificate(ByteArrayInputStream(leafBytes)) as X509Certificate
            val caCert = factory.generateCertificate(ByteArrayInputStream(caBytes)) as X509Certificate

            // 1) Check default platform TrustManager (respects network_security_config user anchors).
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            val trustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            if (trustManager != null) {
                val trustedByDefault = runCatching {
                    trustManager.checkServerTrusted(arrayOf(leafCert, caCert), "RSA")
                    true
                }.getOrDefault(false)
                if (trustedByDefault) return@runCatching true
            }

            // 2) Fallback: check AndroidCAStore for user-installed CA certificate directly.
            val androidStore = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            val aliases = androidStore.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val stored = androidStore.getCertificate(alias) as? X509Certificate ?: continue
                if (stored.encoded.contentEquals(caCert.encoded)) {
                    return@runCatching true
                }
            }
            false
        }.getOrDefault(false)
    }

    fun createInstallIntent(check: MitmAuthorityCheck): Intent? {
        val caBytes = runCatching { Base64.decode(check.caDer, Base64.DEFAULT) }.getOrNull()
            ?: return null
        @Suppress("DEPRECATION")
        return KeyChain.createInstallIntent().apply {
            putExtra(KeyChain.EXTRA_CERTIFICATE, caBytes)
            putExtra(KeyChain.EXTRA_NAME, check.ca.name.ifBlank { "Clyntis CA" })
        }
    }

    fun exportCertificateFile(check: MitmAuthorityCheck, cacheDir: File): File? {
        val caBytes = runCatching { Base64.decode(check.caDer, Base64.DEFAULT) }.getOrNull()
            ?: return null
        val outFile = File(cacheDir, "clyntis-ca.crt")
        outFile.writeBytes(caBytes)
        return outFile
    }
}
