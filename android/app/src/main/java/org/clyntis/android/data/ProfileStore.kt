package org.clyntis.android.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.clyntis.android.core.CoreException
import org.clyntis.android.data.Localization.L
import java.io.File
import java.net.URI
import java.util.UUID

@Serializable
data class Profile(
    val id: String,
    var name: String,
    val createdAt: Double,
    var source: String? = null,
    var encrypted: Boolean? = null,
    var updatedAt: Double? = null,
) {
    val uuid: UUID get() = UUID.fromString(id)
    val sourceHost: String?
        get() = source?.let { raw ->
            runCatching { URI(raw).host }.getOrNull()?.takeIf { it.isNotEmpty() }
        }
}

class ProfileStore(val rootDirectory: File) {
    private val profilesRoot: File = File(rootDirectory, "Profiles")

    init {
        if (!profilesRoot.exists() && !profilesRoot.mkdirs()) {
            throw CoreException(L("无法访问共享存储。"))
        }
    }

    fun directory(id: String): File = File(profilesRoot, id)

    fun profiles(): List<Profile> {
        val dirs = profilesRoot.listFiles() ?: return emptyList()
        val list = mutableListOf<Profile>()
        for (dir in dirs) {
            if (!dir.isDirectory) continue
            val parsed = runCatching { UUID.fromString(dir.name) }.getOrNull() ?: continue
            val metaFile = File(dir, "profile.json")
            if (!metaFile.isFile) continue
            val profile = json.decodeFromString<Profile>(metaFile.readText(Charsets.UTF_8))
            if (!profile.id.equals(parsed.toString(), ignoreCase = true)) {
                throw CoreException(L("配置索引与目录不一致。"))
            }
            list.add(profile)
        }
        return list.sortedByDescending { it.createdAt }
    }

    fun configuration(id: String): ByteArray {
        val file = File(directory(id), "config.yaml")
        if (!file.isFile) {
            throw CoreException(L("配置为空或超过 16 MiB。"))
        }
        val length = file.length()
        if (length <= 0L || length > MAXIMUM_BYTES.toLong()) {
            throw CoreException(L("配置为空或超过 16 MiB。"))
        }
        return file.readBytes()
    }

    fun add(
        name: String,
        configuration: ByteArray,
        source: String? = null,
        encrypted: Boolean? = null,
        validate: (ByteArray, File) -> Unit,
    ): Profile {
        if (configuration.isEmpty() || configuration.size > MAXIMUM_BYTES) {
            throw CoreException(L("配置为空或超过 16 MiB。"))
        }
        val cleanName = normalizedName(name)
        val id = UUID.randomUUID().toString().uppercase()
        val folder = directory(id)
        if (!folder.mkdirs()) {
            throw CoreException(L("无法访问共享存储。"))
        }
        try {
            validate(configuration, folder)
            val nowSec = System.currentTimeMillis() / 1000.0
            val profile = Profile(
                id = id,
                name = cleanName,
                createdAt = nowSec,
                source = source,
                encrypted = if (source != null) encrypted else null,
                updatedAt = null,
            )
            atomicWrite(File(folder, "config.yaml"), configuration)
            atomicWrite(
                File(folder, "profile.json"),
                json.encodeToString(profile).toByteArray(Charsets.UTF_8),
            )
            return profile
        } catch (t: Throwable) {
            folder.deleteRecursively()
            throw t
        }
    }

    fun replaceConfiguration(
        id: String,
        with: ByteArray,
        validate: (ByteArray, File) -> Unit,
    ): Profile {
        if (with.isEmpty() || with.size > MAXIMUM_BYTES) {
            throw CoreException(L("配置为空或超过 16 MiB。"))
        }
        val folder = directory(id)
        val metaFile = File(folder, "profile.json")
        if (!metaFile.isFile) {
            throw CoreException(L("配置索引与目录不一致。"))
        }
        val existing = json.decodeFromString<Profile>(metaFile.readText(Charsets.UTF_8))
        validate(with, folder)
        val updated = existing.copy(updatedAt = System.currentTimeMillis() / 1000.0)
        atomicWrite(File(folder, "config.yaml"), with)
        atomicWrite(metaFile, json.encodeToString(updated).toByteArray(Charsets.UTF_8))
        return updated
    }

    fun rename(id: String, to: String): Profile {
        val cleanName = normalizedName(to)
        val folder = directory(id)
        val metaFile = File(folder, "profile.json")
        val existing = json.decodeFromString<Profile>(metaFile.readText(Charsets.UTF_8))
        val updated = existing.copy(name = cleanName)
        atomicWrite(metaFile, json.encodeToString(updated).toByteArray(Charsets.UTF_8))
        return updated
    }

    fun remove(id: String) {
        val folder = directory(id)
        if (folder.exists()) {
            folder.deleteRecursively()
        }
    }

    companion object {
        const val MAXIMUM_BYTES = 16 * 1024 * 1024

        val json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }

        fun normalizedName(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > 100) {
                throw CoreException(L("名称不能为空且不超过 100 个字符。"))
            }
            return trimmed
        }

        fun atomicWrite(target: File, bytes: ByteArray) {
            val parent = target.parentFile ?: throw CoreException(L("无法访问共享存储。"))
            if (!parent.exists() && !parent.mkdirs()) {
                throw CoreException(L("无法访问共享存储。"))
            }
            val temp = File(parent, "${target.name}.${UUID.randomUUID()}.tmp")
            try {
                temp.writeBytes(bytes)
                if (!temp.renameTo(target)) {
                    target.writeBytes(bytes)
                    temp.delete()
                }
            } catch (t: Throwable) {
                temp.delete()
                throw t
            }
        }
    }
}
