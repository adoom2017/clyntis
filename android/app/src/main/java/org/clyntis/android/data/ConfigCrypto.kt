package org.clyntis.android.data

import org.clyntis.android.core.CoreSession
import java.io.File

object ConfigCrypto {
    private fun isBase64Byte(b: Byte): Boolean =
        (b in 'A'.code.toByte()..'Z'.code.toByte()) ||
            (b in 'a'.code.toByte()..'z'.code.toByte()) ||
            (b in '0'.code.toByte()..'9'.code.toByte()) ||
            b == '+'.code.toByte() ||
            b == '/'.code.toByte() ||
            b == '='.code.toByte()

    private fun isAsciiWhitespace(b: Byte): Boolean =
        b == ' '.code.toByte() ||
            b == '\n'.code.toByte() ||
            b == '\r'.code.toByte() ||
            b == '\t'.code.toByte()

    fun looksEncrypted(data: ByteArray): Boolean {
        var count = 0
        for (byte in data) {
            if (isAsciiWhitespace(byte)) continue
            if (!isBase64Byte(byte)) return false
            count++
        }
        return count >= 16
    }

    fun decrypt(ciphertext: ByteArray, password: String, rootDir: File?): ByteArray {
        val networkYaml = rootDir
            ?.let { CustomRules.networkYaml(it) }
            ?.takeIf { it.isNotEmpty() }
            ?.toByteArray(Charsets.UTF_8)
        return CoreSession.decryptConfigV2(ciphertext, password, networkYaml)
    }

    fun encrypt(plaintext: ByteArray, password: String, rootDir: File?): ByteArray {
        val networkYaml = rootDir
            ?.let { CustomRules.networkYaml(it) }
            ?.takeIf { it.isNotEmpty() }
            ?.toByteArray(Charsets.UTF_8)
        return CoreSession.encryptConfigV2(plaintext, password, networkYaml)
    }
}
