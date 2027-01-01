package org.clyntis.android

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import org.clyntis.android.data.RemoteConfigImporter
import org.clyntis.android.ui.AppViewModel
import org.clyntis.android.ui.ClyntisRoot
import org.clyntis.android.ui.theme.ClyntisTheme
import java.io.ByteArrayOutputStream

class MainActivity : ComponentActivity() {
    private val vm: AppViewModel by viewModels()
    private var pendingExportBytes: ByteArray? = null

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            vm.onVpnPermissionResult(result.resultCode == Activity.RESULT_OK)
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    private val caInstallLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { _ -> }

    private val openDocumentLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            uri ?: return@registerForActivityResult
            val name = displayName(uri)
                .substringBeforeLast('.')
                .ifBlank { "profile" }
            val bytes = readCappedBytes(uri, RemoteConfigImporter.MAXIMUM_ENCRYPTED_BYTES)
            if (bytes != null) {
                vm.handlePickedFile(name, bytes)
            }
        }

    private val createDocumentLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri: Uri? ->
            val bytes = pendingExportBytes
            pendingExportBytes = null
            if (uri != null && bytes != null) {
                runCatching {
                    contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                }.onFailure {
                    vm.setError(it.message)
                }
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        vm.attachVpnPermissionRequester { intent ->
            vpnPermissionLauncher.launch(intent)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        setContent {
            ClyntisTheme {
                ClyntisRoot(
                    vm = vm,
                    onPickImportFile = {
                        openDocumentLauncher.launch(
                            arrayOf(
                                "text/plain",
                                "application/json",
                                "application/x-yaml",
                                "text/yaml",
                                "*/*",
                            ),
                        )
                    },
                    onCreateEncryptedExport = { suggestedName, bytes ->
                        pendingExportBytes = bytes
                        createDocumentLauncher.launch(suggestedName)
                    },
                    onLaunchCaInstall = { intent ->
                        caInstallLauncher.launch(intent)
                    },
                )
            }
        }
    }

    private fun displayName(uri: Uri): String {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val value = cursor.getString(idx)
                        if (!value.isNullOrBlank()) return value
                    }
                }
            }
        return uri.lastPathSegment ?: "profile"
    }

    private fun readCappedBytes(uri: Uri, maxBytes: Int): ByteArray? {
        return runCatching {
            contentResolver.openInputStream(uri)?.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(64 * 1024)
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    total += read
                    if (total > maxBytes) {
                        return@runCatching ByteArray(0)
                    }
                    out.write(buf, 0, read)
                }
                out.toByteArray()
            } ?: ByteArray(0)
        }.getOrNull()
    }
}
