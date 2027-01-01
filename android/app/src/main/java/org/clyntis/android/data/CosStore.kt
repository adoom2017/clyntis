package org.clyntis.android.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.clyntis.android.core.CosTarget
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class CosCredentials(
    val secretId: String,
    val secretKey: String,
)

class CosStore(context: Context) {
    private val secretPrefs = context.getSharedPreferences("clyntis_cos_secrets", Context.MODE_PRIVATE)
    private val targetPrefs = context.getSharedPreferences("clyntis_cos_targets", Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    fun loadCredentials(): CosCredentials? {
        val id = secretPrefs.getString("secret_id", null) ?: return null
        val encKey = secretPrefs.getString("secret_key_enc", null) ?: return null
        val iv = secretPrefs.getString("secret_key_iv", null) ?: return null
        val key = runCatching { decrypt(encKey, iv) }.getOrNull() ?: return null
        if (id.isEmpty() || key.isEmpty()) return null
        return CosCredentials(id, key)
    }

    fun hasSavedCredentials(): Boolean = loadCredentials() != null

    fun saveCredentials(secretId: String, secretKey: String) {
        val cleanId = secretId.trim()
        val finalKey = secretKey.trim().ifEmpty {
            loadCredentials()?.secretKey ?: ""
        }
        if (cleanId.isEmpty() || finalKey.isEmpty()) return
        val (cipherB64, ivB64) = encrypt(finalKey)
        secretPrefs.edit()
            .putString("secret_id", cleanId)
            .putString("secret_key_enc", cipherB64)
            .putString("secret_key_iv", ivB64)
            .apply()
    }

    fun deleteCredentials() {
        secretPrefs.edit().clear().apply()
    }

    fun loadTarget(profileId: String): CosTarget? {
        val raw = targetPrefs.getString("cosTarget.$profileId", null) ?: return null
        return runCatching { json.decodeFromString<CosTarget>(raw) }.getOrNull()
    }

    fun saveTarget(profileId: String, target: CosTarget) {
        targetPrefs.edit()
            .putString("cosTarget.$profileId", json.encodeToString(target))
            .apply()
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun encrypt(plain: String): Pair<String, String> {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val encrypted = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(encrypted, Base64.NO_WRAP) to
            Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
    }

    private fun decrypt(cipherB64: String, ivB64: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val spec = GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP))
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), spec)
        val decrypted = cipher.doFinal(Base64.decode(cipherB64, Base64.NO_WRAP))
        return decrypted.toString(Charsets.UTF_8)
    }

    companion object {
        private const val KEY_ALIAS = "org.clyntis.android.cos.key"
    }
}
