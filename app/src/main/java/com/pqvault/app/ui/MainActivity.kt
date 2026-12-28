package com.pqvault.app.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.pqvault.app.R
import com.pqvault.app.notify.SyncNotifications
import com.pqvault.app.diagnostics.DiagnosticLog
import com.pqvault.app.ui.screens.FidoScanScreen
import com.pqvault.app.ui.screens.HybridRequestScreen
import com.pqvault.app.ui.screens.ImportVaultScreen
import com.pqvault.app.ui.screens.OnboardingScreen
import com.pqvault.app.ui.screens.PairingCodeScreen
import com.pqvault.app.ui.screens.PairingScanScreen
import com.pqvault.app.ui.screens.SettingsScreen
import com.pqvault.app.ui.screens.UnlockScreen
import com.pqvault.app.ui.screens.VaultScreen
import com.pqvault.app.ui.theme.PqVaultTheme
import kotlinx.coroutines.delay

class MainActivity : AppCompatActivity() {

    private val model: VaultViewModel by viewModels()
    private var pendingFidoLink: String? = null
    private val diagnostics by lazy { DiagnosticLog(this) }

    private val vaultFilePicker = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri -> uri?.let(model::prepareVaultImport) }

    private val diagnosticFilePicker = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain"),
    ) { uri ->
        if (uri != null) {
            runCatching {
                contentResolver.openOutputStream(uri, "wt")?.use {
                    it.write(diagnostics.snapshot().toByteArray(Charsets.UTF_8))
                } ?: error("No output stream")
            }.onSuccess {
                Toast.makeText(this, R.string.diagnostics_exported, Toast.LENGTH_SHORT).show()
            }.onFailure {
                Toast.makeText(this, R.string.diagnostics_export_failed, Toast.LENGTH_LONG).show()
            }
        }
    }

    private val sshKeyFilePicker = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val content = model.takeSshKeyExport()
        if (uri != null && content != null) {
            runCatching {
                contentResolver.openOutputStream(uri, "wt")?.use {
                    it.write(content.toByteArray(Charsets.US_ASCII))
                } ?: error("No output stream")
            }.onSuccess {
                Toast.makeText(this, R.string.ssh_key_file_exported, Toast.LENGTH_LONG).show()
            }.onFailure {
                Toast.makeText(this, R.string.ssh_key_file_export_failed, Toast.LENGTH_LONG).show()
            }
        }
    }

    private val notificationPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* Denied is survivable: sync still works, the user just is not told about it. */ }

    private val bluetoothAdvertisePermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        val link = pendingFidoLink
        pendingFidoLink = null
        if (granted && link != null) model.openFidoLink(link) else model.onFidoPermissionDenied()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SyncNotifications(this).ensureChannels()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        setContent {
            PqVaultTheme {
                Surface(
                    modifier = Modifier
                        .fillMaxSize()
                        // Android 15 enforces edge-to-edge, so content would otherwise
                        // slide under the status and navigation bars.
                        .safeDrawingPadding(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    val state by model.state.collectAsStateWithLifecycle()

                    // Consume Android's button and predictive-back gesture only while
                    // there is an in-app destination to pop. At a root screen the
                    // system keeps its normal behaviour and leaves the activity.
                    BackHandler(
                        enabled = state.overlay != VaultViewModel.Overlay.None ||
                            state.screen == VaultViewModel.Screen.Settings,
                    ) {
                        if (state.overlay != VaultViewModel.Overlay.None) {
                            model.closeOverlay()
                        } else {
                            model.closeSettings()
                        }
                    }

                    // Transient banners clear themselves so they do not pile up; the
                    // security alert deliberately does not, and must be dismissed.
                    LaunchedEffect(state.message, state.error) {
                        if (state.message != null || state.error != null) {
                            delay(4000)
                            model.dismissMessages()
                        }
                    }

                    when (state.screen) {
                        VaultViewModel.Screen.Loading -> Unit

                        VaultViewModel.Screen.Onboarding -> OnboardingScreen(
                            state = state,
                            onCreate = model::createVault,
                            onRestore = model::restoreVault,
                            onScanPairingCode = model::startPairingScan,
                            onImportVault = { vaultFilePicker.launch(arrayOf("*/*")) },
                        )

                        VaultViewModel.Screen.Locked -> UnlockScreen(
                            state = state,
                            onUnlock = model::unlock,
                            onBiometricUnlock = { model.unlockWithBiometrics(this@MainActivity) },
                            onDismissSecurityAlert = model::dismissSecurityAlert,
                        )

                        VaultViewModel.Screen.Vault -> VaultScreen(
                            state = state,
                            onSync = model::syncNow,
                            onScanFido = model::startFidoScan,
                            onLock = model::lock,
                            onSettings = model::openSettings,
                            onConfirmDelete = model::confirmDelete,
                            onCancelDelete = model::cancelDelete,
                            onDelete = model::deleteEntry,
                            onAcceptRemoteVersion = model::acceptRemoteVersion,
                            onDismissSecurityAlert = model::dismissSecurityAlert,
                            onCopySshKey = { id -> model.sshPublicKey(id)?.let(::copySshPublicKey) },
                            onExportSshKey = { id -> model.beginSshKeyExport(id)?.let(sshKeyFilePicker::launch) },
                            onRenewBiometrics = { model.enableBiometrics(this@MainActivity) },
                            onPostponeBiometricRenewal = model::postponeBiometricRenewal,
                            onDisableBiometrics = model::disableBiometrics,
                        )

                        VaultViewModel.Screen.Settings -> SettingsScreen(
                            state = state,
                            onBack = model::closeSettings,
                            onSave = model::saveSettings,
                            onEnableBiometrics = { model.enableBiometrics(this@MainActivity) },
                            onDisableBiometrics = model::disableBiometrics,
                            onEnrollDevice = model::enrollThisDevice,
                            onRevokeDevice = model::revokeDevice,
                            onToggleBrowser = model::toggleBrowser,
                            onShowPairingCode = model::showPairingCode,
                            onScanPairingCode = model::startPairingScan,
                            onAutoLockChange = model::setAutoLockSeconds,
                            onImportVault = { vaultFilePicker.launch(arrayOf("*/*")) },
                            diagnosticLog = diagnostics::snapshot,
                            diagnosticsAreEnabled = diagnostics::isEnabled,
                            onDiagnosticsEnabledChange = diagnostics::setEnabled,
                            onExportDiagnostics = { diagnosticFilePicker.launch("pqvault-diagnostics.log") },
                            onClearDiagnostics = diagnostics::clear,
                        )
                    }

                    // Pairing draws over whatever screen is showing rather than replacing
                    // it, so cancelling returns exactly where the user was.
                    when (state.overlay) {
                        VaultViewModel.Overlay.None -> Unit
                        VaultViewModel.Overlay.PairingCode -> PairingCodeScreen(
                            content = state.pairingCode,
                            onClose = model::closeOverlay,
                        )
                        VaultViewModel.Overlay.PairingScan -> PairingScanScreen(
                            error = state.pairingError,
                            onScanned = model::onPairingCodeScanned,
                            onClose = model::closeOverlay,
                        )
                        VaultViewModel.Overlay.FidoScan -> FidoScanScreen(
                            error = state.fidoScanError,
                            scanGeneration = state.scanGeneration,
                            onScanned = model::openFidoCode,
                            onClose = model::closeOverlay,
                        )
                        VaultViewModel.Overlay.Hybrid -> HybridRequestScreen(
                            state = state,
                            onApprove = { model.approveHybrid(this@MainActivity, it) },
                            onReject = model::rejectHybrid,
                            onClose = model::closeOverlay,
                        )
                        VaultViewModel.Overlay.ImportVault -> ImportVaultScreen(
                            state = state,
                            onImport = model::importVault,
                            onClose = model::closeOverlay,
                        )
                    }
                }
            }
        }

        handleFidoIntent(intent)
    }

    /**
     * Every touch, key press and trackball event lands here before it reaches a view, so
     * it is the cheapest honest definition of "the user is still using the app" and what
     * the idle lock counts from.
     */
    override fun onUserInteraction() {
        super.onUserInteraction()
        model.touch()
    }

    override fun onResume() {
        super.onResume()
        // Coming back from the background is the case the ticking timer can miss: the
        // process may have been frozen for hours with its coroutines suspended, so the
        // deadline is re-checked against the clock rather than trusted to have fired.
        model.onResumed()
    }

    private fun copySshPublicKey(line: String) {
        getSystemService(ClipboardManager::class.java)
            ?.setPrimaryClip(ClipData.newPlainText(getString(R.string.ssh_public_key_label), line))
        model.sshPublicKeyCopied()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleFidoIntent(intent)
    }

    private fun handleFidoIntent(intent: Intent) {
        val link = intent.dataString?.takeIf {
            intent.action == Intent.ACTION_VIEW && it.startsWith("fido:/", ignoreCase = true)
        } ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_ADVERTISE) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            pendingFidoLink = link
            bluetoothAdvertisePermission.launch(Manifest.permission.BLUETOOTH_ADVERTISE)
        } else {
            model.openFidoLink(link)
        }
    }
}
