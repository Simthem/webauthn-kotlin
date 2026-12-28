package com.pqvault.app.ui

import android.app.Application
import android.net.Uri
import android.provider.OpenableColumns
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.pqvault.app.R
import com.pqvault.app.data.SecureSettings
import com.pqvault.app.data.VaultRepository
import com.pqvault.app.hybrid.HybridSession
import com.pqvault.app.hybrid.HybridApprovalPolicy
import com.pqvault.app.notify.SyncNotifications
import com.pqvault.app.pairing.PairingPayload
import com.pqvault.app.provider.InstalledBrowsers
import com.pqvault.app.security.BiometricVaultLock
import com.pqvault.app.security.HybridUserVerification
import com.pqvault.app.sync.VaultSyncWorker
import com.pqvault.core.format.VaultFile
import com.pqvault.core.hybrid.Ctap2Protocol
import com.pqvault.core.hybrid.FidoQrCode
import com.pqvault.core.hybrid.RemoteRequestPolicy
import com.pqvault.core.model.CoseAlgorithm
import com.pqvault.core.model.PasskeyEntry
import com.pqvault.core.ssh.OpenSshKeys
import com.pqvault.core.sync.VaultSyncEngine
import com.pqvault.core.webauthn.SoftwareAuthenticator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

class VaultViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = VaultRepository.get(application)
    private val settingsStore = SecureSettings(application)
    private val biometrics = BiometricVaultLock(application)
    private val hybridVerification = HybridUserVerification(application)
    private val authenticator = SoftwareAuthenticator()
    private var hybridSession: HybridSession? = null
    private var pendingFidoCode: String? = null
    private var pendingImportUri: Uri? = null
    private var pendingSshExport: String? = null

    enum class Screen { Loading, Onboarding, Locked, Vault, Settings }

    enum class Overlay { None, PairingCode, PairingScan, FidoScan, Hybrid, ImportVault }

    enum class HybridPhase { Connecting, WaitingForComputer, Securing, Approval, Complete, Error }

    data class HybridPrompt(
        val request: Ctap2Protocol.Request,
        val candidates: List<PasskeyEntry> = emptyList(),
        val hasExistingAccount: Boolean = false,
        val algorithm: CoseAlgorithm? = null,
    ) {
        val ssh: Boolean get() = RemoteRequestPolicy.isSsh(request)
    }

    data class DeviceRow(val deviceId: String, val label: String, val isThisDevice: Boolean)

    data class UiState(
        val screen: Screen = Screen.Loading,
        val entries: List<PasskeyEntry> = emptyList(),
        val settings: SecureSettings.Settings = SecureSettings.Settings(),
        val busy: Boolean = false,
        val message: String? = null,
        val error: String? = null,
        /** Set when the remote vault failed its integrity checks; deliberately sticky. */
        val securityAlert: String? = null,
        /**
         * True when the alert is a version rollback, the one refusal a restored-from-
         * backup server produces and that the user can legitimately accept. A bad
         * signature or an unknown signer never gets that option.
         */
        val securityAlertRecoverable: Boolean = false,
        val biometricsAvailable: Boolean = false,
        val biometricsEnrolled: Boolean = false,
        /** Biometric unlock is wanted but its key is unusable. */
        val biometricsNeedRenewal: Boolean = false,
        val biometricRenewalPostponed: Boolean = false,
        val deviceEnrolled: Boolean = false,
        val devices: List<DeviceRow> = emptyList(),
        val browsers: List<InstalledBrowsers.Browser> = emptyList(),
        val trustedBrowsers: Set<String> = emptySet(),
        val overlay: Overlay = Overlay.None,
        val pairingCode: String = "",
        val pairingError: String? = null,
        val fidoScanError: String? = null,
        val scanGeneration: Int = 0,
        val hybridPhase: HybridPhase = HybridPhase.Connecting,
        val hybridPrompt: HybridPrompt? = null,
        val hybridError: String? = null,
        /** The entry a delete confirmation is currently open for. */
        val pendingDeletion: PasskeyEntry? = null,
        /** True when this device is paired to a server but holds no vault yet. */
        val canRestore: Boolean = false,
        val importFileName: String = "",
        val importError: String? = null,
    )

    private fun string(id: Int, vararg args: Any): String =
        getApplication<Application>().getString(id, *args)

    private fun plural(id: Int, quantity: Int, vararg args: Any): String =
        getApplication<Application>().resources.getQuantityString(id, quantity, *args)

    private fun describe(cause: VaultSyncEngine.Outcome.Untrusted): String =
        VaultRepository.describe(getApplication(), cause)

    private fun describe(reason: VaultSyncEngine.Outcome.Failure): String =
        VaultRepository.describe(getApplication(), reason)

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    init {
        refresh()
        // The vault can now close on its own when it goes idle, and nothing else would
        // tell the UI: without this the vault screen keeps showing a list it can no
        // longer read.
        viewModelScope.launch {
            repository.unlockedState.collect { refresh() }
        }
    }

    /** Defers the idle lock. Wired to every touch the activity sees. */
    fun touch() = repository.touch()

    /**
     * Locks immediately if the app came back after the idle deadline had passed, and
     * reloads the list otherwise: the provider and the sync worker change the vault while
     * this screen is in the background, and a passkey just created from a browser or an
     * app must show on return.
     */
    fun onResumed() {
        viewModelScope.launch {
            repository.lockIfIdle()
            refresh()
        }
    }

    private var environmentRefresh: Job? = null

    /**
     * Brings the state back in line with the repository, in two steps.
     *
     * The screen and the passkey list are taken here, on the main thread, where the
     * vault's lists are changed and are therefore safe to read. Everything else costs
     * real time on a phone (three settings reads and an identity read, each a Keystore
     * decryption, plus a signing-certificate digest for every installed browser) and used
     * to run here too, freezing the list for tens of milliseconds on every return to the
     * app, just as the user started to scroll. It now runs on the IO dispatcher, and a
     * newer refresh cancels an older one still running so stale values never land last.
     */
    private fun refresh() {
        val initialised = repository.isInitialised
        val enrolledDevices = repository.enrolledDeviceIds()
        val deviceRecords = repository.enrolledDevices()
        _state.update {
            it.copy(
                screen = when {
                    !initialised -> Screen.Onboarding
                    !repository.isUnlocked -> Screen.Locked
                    else -> Screen.Vault
                },
                entries = repository.allEntries().sortedBy { entry -> entry.rpId },
                biometricRenewalPostponed = it.biometricRenewalPostponed && repository.isUnlocked,
            )
        }

        environmentRefresh?.cancel()
        environmentRefresh = viewModelScope.launch {
            val environment = withContext(Dispatchers.IO) {
                val settings = settingsStore.load()
                Environment(
                    settings = settings,
                    biometricsAvailable = biometrics.isAvailable(),
                    biometricsEnrolled = biometrics.isEnrolled(),
                    biometricsNeedRenewal = biometrics.needsRenewal(),
                    thisDeviceId = repository.thisDeviceId(),
                    browsers = InstalledBrowsers.detect(getApplication()),
                    trustedBrowsers = InstalledBrowsers.packagesIn(settings.privilegedBrowserAllowlist),
                )
            }
            _state.update {
                it.copy(
                    settings = environment.settings,
                    biometricsAvailable = environment.biometricsAvailable,
                    biometricsEnrolled = environment.biometricsEnrolled,
                    biometricsNeedRenewal = environment.biometricsNeedRenewal,
                    deviceEnrolled = environment.thisDeviceId?.let { id -> id in enrolledDevices } ?: false,
                    devices = deviceRecords.map { record ->
                        DeviceRow(record.deviceId, record.label, record.deviceId == environment.thisDeviceId)
                    },
                    canRestore = !initialised && environment.settings.webdavBaseUrl.isNotBlank(),
                    browsers = environment.browsers,
                    trustedBrowsers = environment.trustedBrowsers,
                )
            }
        }
    }

    private class Environment(
        val settings: SecureSettings.Settings,
        val biometricsAvailable: Boolean,
        val biometricsEnrolled: Boolean,
        val biometricsNeedRenewal: Boolean,
        val thisDeviceId: String?,
        val browsers: List<InstalledBrowsers.Browser>,
        val trustedBrowsers: Set<String>,
    )

    /**
     * Trusting a browser stores its package *and* the fingerprint read from the installed
     * APK right now, so a later update signed by a different key stops matching instead of
     * silently inheriting the trust.
     */
    fun toggleBrowser(packageName: String, trusted: Boolean) {
        val current = _state.value
        val next = if (trusted) {
            current.trustedBrowsers + packageName
        } else {
            current.trustedBrowsers - packageName
        }
        val allowlist = InstalledBrowsers.buildAllowlist(
            current.browsers.filter { it.packageName in next },
        )
        val saved = settingsStore.update { it.copy(privilegedBrowserAllowlist = allowlist) }
        _state.update { it.copy(trustedBrowsers = next, settings = saved) }
    }

    fun showPairingCode() {
        _state.update {
            it.copy(
                overlay = Overlay.PairingCode,
                pairingCode = PairingPayload.encode(settingsStore.load()),
            )
        }
    }

    fun startPairingScan() =
        _state.update { it.copy(overlay = Overlay.PairingScan, pairingError = null) }

    fun startFidoScan() =
        _state.update {
            it.copy(
                overlay = Overlay.FidoScan,
                fidoScanError = null,
                scanGeneration = it.scanGeneration + 1,
            )
        }

    fun closeOverlay() {
        if (_state.value.overlay == Overlay.Hybrid) hybridSession?.close()
        if (_state.value.overlay == Overlay.FidoScan) pendingFidoCode = null
        if (_state.value.overlay == Overlay.ImportVault) pendingImportUri = null
        hybridSession = null
        _state.update {
            it.copy(
                overlay = Overlay.None,
                pairingError = null,
                fidoScanError = null,
                hybridPrompt = null,
                hybridError = null,
                importFileName = "",
                importError = null,
            )
        }
    }

    fun prepareVaultImport(uri: Uri) {
        pendingImportUri = uri
        val name = runCatching {
            getApplication<Application>().contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
        }.getOrNull() ?: "vault.pqvault"
        _state.update {
            it.copy(
                overlay = Overlay.ImportVault,
                importFileName = name,
                importError = null,
            )
        }
    }

    fun importVault(passphrase: String) {
        val uri = pendingImportUri
        if (uri == null) {
            _state.update { it.copy(importError = string(R.string.import_read_failed)) }
            return
        }
        if (passphrase.isEmpty()) {
            _state.update { it.copy(importError = string(R.string.restore_needs_passphrase)) }
            return
        }

        viewModelScope.launch {
            _state.update { it.copy(busy = true, importError = null) }
            val bytes = try {
                withContext(Dispatchers.IO) { readImport(uri) }
            } catch (failure: Exception) {
                _state.update {
                    it.copy(
                        busy = false,
                        importError = string(
                            R.string.import_read_failed_detail,
                            failure.message ?: string(R.string.import_read_failed),
                        ),
                    )
                }
                return@launch
            }
            if (bytes == null) {
                _state.update { it.copy(busy = false, importError = string(R.string.import_too_large)) }
                return@launch
            }

            val chars = passphrase.toCharArray()
            val outcome = try {
                repository.importVault(bytes, chars)
            } finally {
                chars.fill('\u0000')
                bytes.fill(0)
            }
            when (outcome) {
                is VaultRepository.ImportOutcome.Success -> {
                    pendingImportUri = null
                    _state.update {
                        it.copy(
                            busy = false,
                            overlay = Overlay.None,
                            importFileName = "",
                            importError = null,
                            message = plural(
                                R.plurals.import_success,
                                outcome.importedEntries,
                                outcome.importedEntries,
                            ),
                        )
                    }
                    refresh()
                }
                is VaultRepository.ImportOutcome.WrongPassphrase ->
                    _state.update { it.copy(busy = false, importError = string(R.string.wrong_passphrase)) }
                is VaultRepository.ImportOutcome.Locked ->
                    _state.update { it.copy(busy = false, importError = string(R.string.unlock_first)) }
                is VaultRepository.ImportOutcome.TooLarge ->
                    _state.update { it.copy(busy = false, importError = string(R.string.import_too_large)) }
                is VaultRepository.ImportOutcome.Untrusted ->
                    _state.update { it.copy(busy = false, importError = outcome.reason) }
                is VaultRepository.ImportOutcome.Failed ->
                    _state.update {
                        it.copy(
                            busy = false,
                            importError = string(R.string.import_failed, outcome.message),
                        )
                    }
            }
        }
    }

    /** Returns null instead of allocating beyond the import limit. */
    private fun readImport(uri: Uri): ByteArray? {
        val resolver = getApplication<Application>().contentResolver
        val input = resolver.openInputStream(uri) ?: error(string(R.string.import_read_failed))
        return input.use {
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            var total = 0
            while (true) {
                val read = it.read(buffer)
                if (read < 0) break
                total += read
                if (total > VaultFile.MAX_FILE_BYTES) return null
                output.write(buffer, 0, read)
            }
            output.toByteArray()
        }
    }

    fun onPairingCodeScanned(text: String) {
        when (val result = PairingPayload.decode(text)) {
            is PairingPayload.ParseResult.Valid -> {
                // A pairing code is only a QR code, and anyone can print one. The address
                // it carries gets the same check as one typed in settings, or a forged code
                // could point sync at a plain-HTTP server and the app password with it.
                validateWebdavUrl(result.payload.webdavBaseUrl.trim())?.let { problem ->
                    _state.update { it.copy(pairingError = problem) }
                    return
                }
                val paired = settingsStore.update { PairingPayload.applyTo(it, result.payload) }
                VaultSyncWorker.schedule(getApplication())
                _state.update {
                    it.copy(
                        overlay = Overlay.None,
                        settings = paired,
                        message = string(R.string.pairing_success),
                    )
                }
            }
            is PairingPayload.ParseResult.Expired ->
                _state.update { it.copy(pairingError = string(R.string.pairing_expired)) }
            is PairingPayload.ParseResult.NotAPairingCode ->
                _state.update { it.copy(pairingError = string(R.string.pairing_invalid)) }
        }
    }

    /** A `fido:` deep link, which any app or web page can open. */
    fun openFidoLink(text: String) {
        val underWay = hybridSession != null &&
            _state.value.hybridPhase !in setOf(HybridPhase.Complete, HybridPhase.Error)
        if (!HybridApprovalPolicy.acceptsExternalLink(underWay, pendingFidoCode != null)) {
            _state.update { it.copy(message = string(R.string.hybrid_link_ignored)) }
            return
        }
        openFidoCode(text)
    }

    /** Accepts both the in-app camera result and, through [openFidoLink], a deep link. */
    fun openFidoCode(text: String) {
        val payload = FidoQrCode.parse(text)
        if (payload == null) {
            _state.update {
                it.copy(
                    fidoScanError = string(R.string.hybrid_invalid_code),
                    scanGeneration = it.scanGeneration + 1,
                )
            }
            return
        }
        if (!repository.isUnlocked) {
            pendingFidoCode = text
            _state.update { it.copy(message = string(R.string.hybrid_unlock_to_continue)) }
            return
        }
        beginHybridSession(payload)
    }

    fun onFidoPermissionDenied() {
        pendingFidoCode = null
        _state.update { it.copy(error = string(R.string.hybrid_permissions_denied)) }
    }

    fun approveHybrid(activity: FragmentActivity, credentialId: String? = null) {
        if (_state.value.busy) return
        val prompt = _state.value.hybridPrompt ?: return
        val request = prompt.request
        viewModelScope.launch {
            _state.update { it.copy(busy = true, hybridError = null) }
            val subject = when (request) {
                is Ctap2Protocol.Request.MakeCredential ->
                    if (prompt.ssh) string(R.string.hybrid_ssh_subject, request.rpId) else request.rpId
                is Ctap2Protocol.Request.GetAssertion ->
                    if (prompt.ssh) string(R.string.hybrid_ssh_subject, request.rpId) else request.rpId
                Ctap2Protocol.Request.ListSshKeys -> string(R.string.hybrid_ssh_list_subject)
                else -> return@launch
            }
            val verified = if (HybridApprovalPolicy.shouldVerify(request, hybridVerification.isAvailable)) {
                when (val result = hybridVerification.verify(activity, subject)) {
                    HybridUserVerification.Result.Verified -> true
                    HybridUserVerification.Result.Cancelled -> {
                        _state.update { it.copy(busy = false) }
                        return@launch
                    }
                    is HybridUserVerification.Result.Failed -> {
                        _state.update { it.copy(busy = false, hybridError = result.message) }
                        return@launch
                    }
                }
            } else {
                false
            }

            // The computer or the user may cancel while Android's verification prompt is
            // open. Never create or update a credential for a request that has gone away.
            if (_state.value.hybridPrompt !== prompt || hybridSession == null) {
                _state.update { it.copy(busy = false) }
                return@launch
            }

            val chosen = prompt.candidates.firstOrNull { it.credentialId == credentialId }
                ?: prompt.candidates.singleOrNull()
            val allowed = when (request) {
                is Ctap2Protocol.Request.MakeCredential -> RemoteRequestPolicy.mayCreate(request, verified)
                is Ctap2Protocol.Request.GetAssertion ->
                    chosen == null || RemoteRequestPolicy.maySign(request, chosen, verified)
                Ctap2Protocol.Request.ListSshKeys -> RemoteRequestPolicy.mayList(verified)
            }
            if ((HybridApprovalPolicy.requiresVerification(request) && !verified) || !allowed) {
                hybridSession?.respond(Ctap2Protocol.error(Ctap2Protocol.STATUS_UNSUPPORTED_OPTION))
                _state.update {
                    it.copy(
                        busy = false,
                        hybridPhase = HybridPhase.Error,
                        hybridError = string(
                            if (prompt.ssh) R.string.hybrid_ssh_uv_unavailable else R.string.hybrid_uv_unavailable,
                        ),
                        hybridPrompt = null,
                    )
                }
                return@launch
            }

            runCatching {
                when (request) {
                    is Ctap2Protocol.Request.MakeCredential -> {
                        val registration = RemoteRequestPolicy.register(
                            authenticator = authenticator,
                            request = request,
                            algorithm = prompt.algorithm ?: error(string(R.string.provider_no_algorithm)),
                            verified = verified,
                        )
                        repository.upsert(registration.entry)
                        Ctap2Protocol.makeCredentialResponse(registration)
                    }
                    is Ctap2Protocol.Request.GetAssertion -> {
                        val entry = chosen ?: error(string(R.string.provider_no_passkey))
                        // The prompt's copy may be minutes old: sign from the stored one.
                        val assertion = repository.signAssertion(entry.credentialId) {
                            check(RemoteRequestPolicy.maySign(request, it, verified)) {
                                string(R.string.hybrid_uv_unavailable)
                            }
                            authenticator.getAssertion(
                                entry = it,
                                clientDataHash = request.clientDataHash,
                                userVerified = verified,
                            )
                        } ?: error(
                            string(
                                if (repository.isUnlocked) {
                                    R.string.provider_no_passkey
                                } else {
                                    R.string.vault_locked_error
                                },
                            ),
                        )
                        Ctap2Protocol.getAssertionResponse(
                            assertion = assertion,
                            entry = assertion.updatedEntry,
                            includeUser = request.allowedCredentialIds.isEmpty(),
                            includeIdentifyingInformation = verified,
                        )
                    }
                    Ctap2Protocol.Request.ListSshKeys ->
                        Ctap2Protocol.sshKeyListResponse(RemoteRequestPolicy.residentSshKeys(repository.allEntries()))
                }
            }.onSuccess { response ->
                hybridSession?.respond(response)
                refresh()
                _state.update {
                    it.copy(
                        busy = false,
                        hybridPhase = HybridPhase.Complete,
                        hybridPrompt = null,
                    )
                }
            }.onFailure { failure ->
                val full = failure is VaultFile.VaultTooLargeException
                hybridSession?.respond(
                    Ctap2Protocol.error(
                        if (full) Ctap2Protocol.STATUS_KEY_STORE_FULL else Ctap2Protocol.STATUS_OPERATION_DENIED,
                    ),
                )
                _state.update {
                    it.copy(
                        busy = false,
                        hybridPhase = HybridPhase.Error,
                        hybridError = if (full) {
                            string(R.string.vault_full)
                        } else {
                            failure.message ?: string(R.string.hybrid_failed)
                        },
                        hybridPrompt = null,
                    )
                }
            }
        }
    }

    fun rejectHybrid() {
        hybridSession?.respond(Ctap2Protocol.error(Ctap2Protocol.STATUS_OPERATION_DENIED))
        _state.update {
            it.copy(
                hybridPhase = HybridPhase.Error,
                hybridError = string(R.string.hybrid_rejected),
                hybridPrompt = null,
            )
        }
    }

    private fun beginHybridSession(payload: FidoQrCode.Payload) {
        hybridSession?.close()
        _state.update {
            it.copy(
                overlay = Overlay.Hybrid,
                fidoScanError = null,
                hybridPhase = HybridPhase.Connecting,
                hybridPrompt = null,
                hybridError = null,
            )
        }

        lateinit var started: HybridSession
        started = HybridSession(
            context = getApplication(),
            qr = payload,
            userVerificationAvailable = hybridVerification.isAvailable,
            listener = object : HybridSession.Listener {
                override fun onStatus(status: HybridSession.Status) {
                    if (hybridSession !== started) return
                    _state.update {
                        it.copy(
                            hybridPhase = when (status) {
                                HybridSession.Status.Connecting -> HybridPhase.Connecting
                                HybridSession.Status.WaitingForComputer -> HybridPhase.WaitingForComputer
                                HybridSession.Status.SecuringConnection -> HybridPhase.Securing
                                HybridSession.Status.WaitingForApproval -> HybridPhase.Approval
                            },
                        )
                    }
                }

                override fun onRequest(request: Ctap2Protocol.Request) {
                    if (hybridSession !== started) return
                    handleHybridRequest(request)
                }

                override fun onFinished() {
                    if (hybridSession !== started) return
                    _state.update {
                        if (it.hybridPhase == HybridPhase.Error) it else {
                            it.copy(hybridPhase = HybridPhase.Complete, hybridPrompt = null)
                        }
                    }
                }

                override fun onError(message: String) {
                    if (hybridSession !== started) return
                    _state.update {
                        it.copy(
                            hybridPhase = HybridPhase.Error,
                            hybridError = string(R.string.hybrid_failed_detail, message),
                            hybridPrompt = null,
                        )
                    }
                }
            },
        )
        hybridSession = started
        started.start()
    }

    private fun handleHybridRequest(request: Ctap2Protocol.Request) {
        val ssh = RemoteRequestPolicy.isSsh(request)
        when (request) {
            is Ctap2Protocol.Request.MakeCredential -> {
                val existing = repository.entriesFor(request.rpId)
                when (val admission = RemoteRequestPolicy.admit(request, existing, hybridVerification.isAvailable)) {
                    is RemoteRequestPolicy.Creation.Refused -> refuseHybridRequest(admission.refusal, ssh)
                    is RemoteRequestPolicy.Creation.Allowed -> _state.update {
                        it.copy(
                            hybridPhase = HybridPhase.Approval,
                            hybridPrompt = HybridPrompt(
                                request,
                                hasExistingAccount = HybridApprovalPolicy.hasExistingAccount(request, existing),
                                algorithm = admission.algorithm,
                            ),
                        )
                    }
                }
            }
            is Ctap2Protocol.Request.GetAssertion -> {
                if (!request.userPresence) {
                    // Probes for a key handle get the same answer as an unknown one, silently.
                    hybridSession?.respond(Ctap2Protocol.error(Ctap2Protocol.STATUS_NO_CREDENTIALS))
                    _state.update { it.copy(hybridPhase = HybridPhase.Securing) }
                    return
                }
                val existing = repository.entriesFor(request.rpId)
                when (val selection = RemoteRequestPolicy.select(request, existing, hybridVerification.isAvailable)) {
                    is RemoteRequestPolicy.Assertion.Refused -> refuseHybridRequest(selection.refusal, ssh)
                    is RemoteRequestPolicy.Assertion.Allowed -> _state.update {
                        it.copy(
                            hybridPhase = HybridPhase.Approval,
                            hybridPrompt = HybridPrompt(request, selection.candidates),
                        )
                    }
                }
            }
            Ctap2Protocol.Request.ListSshKeys -> {
                val keys = RemoteRequestPolicy.residentSshKeys(repository.allEntries())
                when {
                    !hybridVerification.isAvailable ->
                        refuseHybridRequest(RemoteRequestPolicy.Refusal.VERIFICATION_UNAVAILABLE, ssh = true)
                    keys.isEmpty() -> failHybridRequest(
                        Ctap2Protocol.STATUS_NO_CREDENTIALS,
                        string(R.string.hybrid_ssh_no_resident_key),
                    )
                    else -> _state.update {
                        it.copy(hybridPhase = HybridPhase.Approval, hybridPrompt = HybridPrompt(request, keys))
                    }
                }
            }
            else -> Unit
        }
    }

    private fun refuseHybridRequest(refusal: RemoteRequestPolicy.Refusal, ssh: Boolean) {
        failHybridRequest(
            refusal.status,
            string(
                when (refusal) {
                    RemoteRequestPolicy.Refusal.NO_ALGORITHM -> R.string.provider_no_algorithm
                    RemoteRequestPolicy.Refusal.EXCLUDED ->
                        if (ssh) R.string.hybrid_ssh_key_exists else R.string.hybrid_credential_exists
                    RemoteRequestPolicy.Refusal.VERIFICATION_UNAVAILABLE ->
                        if (ssh) R.string.hybrid_ssh_uv_unavailable else R.string.hybrid_uv_unavailable
                    RemoteRequestPolicy.Refusal.NO_CREDENTIALS ->
                        if (ssh) R.string.hybrid_ssh_no_key else R.string.provider_no_passkey
                },
            ),
        )
    }

    private fun failHybridRequest(status: Int, message: String) {
        hybridSession?.respond(Ctap2Protocol.error(status))
        _state.update {
            it.copy(
                hybridPhase = HybridPhase.Error,
                hybridError = message,
                hybridPrompt = null,
            )
        }
    }

    private fun resumePendingFidoCode() {
        if (!repository.isUnlocked) return
        pendingFidoCode?.also {
            pendingFidoCode = null
            openFidoCode(it)
        }
    }

    fun dismissMessages() = _state.update { it.copy(message = null, error = null) }

    fun dismissSecurityAlert() =
        _state.update { it.copy(securityAlert = null, securityAlertRecoverable = false) }

    /**
     * The user has looked at the refusal and decided the server is legitimately behind,
     * which is what a restore from backup looks like from here. Only the rollback case
     * offers this, and only from an explicit tap.
     */
    fun acceptRemoteVersion() {
        viewModelScope.launch {
            repository.acceptRemoteVersion()
            _state.update {
                it.copy(
                    securityAlert = null,
                    securityAlertRecoverable = false,
                    message = string(R.string.security_alert_accepted),
                )
            }
            refresh()
        }
    }

    fun openSettings() = _state.update { it.copy(screen = Screen.Settings) }

    fun closeSettings() = _state.update {
        it.copy(screen = if (repository.isUnlocked) Screen.Vault else Screen.Locked)
    }

    /**
     * Pulls down the vault this device was paired to, rather than creating a new one.
     *
     * On success it enrols the device and pushes straight away: an enrolment that stays
     * on this phone is worth nothing, since background sync needs the *server* copy to
     * list this device as a recipient.
     */
    fun restoreVault(passphrase: String) {
        if (passphrase.isEmpty()) {
            _state.update { it.copy(error = string(R.string.restore_needs_passphrase)) }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null) }
            val chars = passphrase.toCharArray()
            val outcome = repository.restoreFromRemote(chars)
            chars.fill('\u0000')

            when (outcome) {
                is VaultRepository.RestoreOutcome.Success -> {
                    repository.enrollThisDevice()
                    _state.update { it.copy(busy = false, message = string(R.string.restore_success)) }
                    refresh()
                    syncNow()
                    resumePendingFidoCode()
                }
                is VaultRepository.RestoreOutcome.NotFound ->
                    _state.update { it.copy(busy = false, error = string(R.string.restore_not_found)) }
                is VaultRepository.RestoreOutcome.WrongPassphrase ->
                    _state.update { it.copy(busy = false, error = string(R.string.wrong_passphrase)) }
                is VaultRepository.RestoreOutcome.NotConfigured ->
                    _state.update { it.copy(busy = false, error = string(R.string.no_webdav_configured)) }
                is VaultRepository.RestoreOutcome.AlreadyInitialised ->
                    _state.update { it.copy(busy = false) }
                is VaultRepository.RestoreOutcome.Untrusted ->
                    _state.update {
                        it.copy(busy = false, securityAlert = outcome.reason, securityAlertRecoverable = false)
                    }
                is VaultRepository.RestoreOutcome.Failed ->
                    _state.update {
                        it.copy(busy = false, error = string(R.string.restore_failed, outcome.message))
                    }
            }
        }
    }

    fun setAutoLockSeconds(seconds: Int) {
        val updated = settingsStore.update { it.copy(autoLockSeconds = seconds) }
        repository.touch()
        _state.update { it.copy(settings = updated, message = string(R.string.settings_saved)) }
    }

    fun createVault(passphrase: String, confirmation: String) {
        if (passphrase.length < MIN_PASSPHRASE) {
            _state.update { it.copy(error = string(R.string.passphrase_too_short, MIN_PASSPHRASE)) }
            return
        }
        if (passphrase != confirmation) {
            _state.update { it.copy(error = string(R.string.passphrase_mismatch)) }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null) }
            val chars = passphrase.toCharArray()
            runCatching { repository.create(chars) }
                .onSuccess {
                    SyncNotifications(getApplication()).ensureChannels()
                    _state.update { it.copy(busy = false, message = string(R.string.vault_created)) }
                    refresh()
                    resumePendingFidoCode()
                }
                .onFailure { e ->
                    _state.update { it.copy(busy = false, error = e.message ?: string(R.string.vault_create_failed)) }
                }
            chars.fill('\u0000')
        }
    }

    fun unlock(passphrase: String) {
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null) }
            val chars = passphrase.toCharArray()
            val outcome = repository.unlock(chars)
            chars.fill('\u0000')
            when (outcome) {
                is VaultRepository.UnlockOutcome.Success -> {
                    _state.update { it.copy(busy = false) }
                    refresh()
                    resumePendingFidoCode()
                }
                is VaultRepository.UnlockOutcome.WrongPassphrase ->
                    _state.update { it.copy(busy = false, error = string(R.string.wrong_passphrase)) }
                is VaultRepository.UnlockOutcome.NotInitialised -> {
                    _state.update { it.copy(busy = false) }
                    refresh()
                }
                is VaultRepository.UnlockOutcome.Untrusted ->
                    _state.update {
                        it.copy(busy = false, securityAlert = outcome.reason, securityAlertRecoverable = false)
                    }
            }
        }
    }

    fun unlockWithBiometrics(activity: FragmentActivity) {
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null) }
            when (val result = biometrics.unlock(activity)) {
                is BiometricVaultLock.UnlockResult.Success -> {
                    val outcome = repository.unlockWithMasterKey(result.masterKey)
                    result.masterKey.fill(0)
                    _state.update {
                        when (outcome) {
                            is VaultRepository.UnlockOutcome.WrongPassphrase ->
                                it.copy(busy = false, error = string(R.string.biometric_outdated))
                            is VaultRepository.UnlockOutcome.Untrusted ->
                                it.copy(
                                    busy = false,
                                    securityAlert = outcome.reason,
                                    securityAlertRecoverable = false,
                                )
                            else -> it.copy(busy = false)
                        }
                    }
                    refresh()
                    if (outcome is VaultRepository.UnlockOutcome.Success) resumePendingFidoCode()
                }
                is BiometricVaultLock.UnlockResult.InvalidatedByNewBiometric ->
                    _state.update {
                        it.copy(
                            busy = false,
                            error = string(R.string.biometric_invalidated),
                        )
                    }
                is BiometricVaultLock.UnlockResult.Cancelled ->
                    _state.update { it.copy(busy = false) }
                is BiometricVaultLock.UnlockResult.NotEnrolled ->
                    _state.update { it.copy(busy = false, error = string(R.string.biometric_not_configured)) }
                is BiometricVaultLock.UnlockResult.Failed ->
                    _state.update { it.copy(busy = false, error = result.message) }
            }
        }
    }

    fun enableBiometrics(activity: FragmentActivity) {
        val masterKey = repository.masterKeyForBiometricWrap()
        if (masterKey == null) {
            _state.update { it.copy(error = string(R.string.unlock_first)) }
            return
        }
        // One prompt at a time: a cancelled one leaves the offer for the next unlock.
        postponeBiometricRenewal()
        viewModelScope.launch {
            try {
                when (val result = biometrics.enroll(activity, masterKey)) {
                    is BiometricVaultLock.UnlockResult.Success -> {
                        result.masterKey.fill(0)
                        _state.update { it.copy(message = string(R.string.biometric_enabled)) }
                        refresh()
                    }
                    is BiometricVaultLock.UnlockResult.Cancelled -> refresh()
                    is BiometricVaultLock.UnlockResult.Failed -> {
                        _state.update { it.copy(error = result.message) }
                        refresh()
                    }
                    else -> Unit
                }
            } finally {
                // This is a copy of the vault master key. Whatever happened above, it has
                // no business outliving this call.
                masterKey.fill(0)
            }
        }
    }

    /** Asked again after the next unlock. */
    fun postponeBiometricRenewal() {
        _state.update { it.copy(biometricRenewalPostponed = true) }
    }

    fun disableBiometrics() {
        biometrics.clearEnrollment()
        _state.update { it.copy(message = string(R.string.biometric_disabled)) }
        refresh()
    }

    fun lock() {
        viewModelScope.launch {
            hybridSession?.close()
            hybridSession = null
            _state.update {
                it.copy(
                    overlay = Overlay.None,
                    hybridPrompt = null,
                    hybridError = null,
                )
            }
            repository.lockNow()
            refresh()
        }
    }

    /** Names the entry the user asked to delete, or null when nothing is pending. */
    fun confirmDelete(credentialId: String) = _state.update {
        it.copy(pendingDeletion = it.entries.firstOrNull { entry -> entry.credentialId == credentialId })
    }

    fun cancelDelete() = _state.update { it.copy(pendingDeletion = null) }

    /** The `authorized_keys` line of an SSH key, with `verify-required`. Null for a website passkey. */
    fun sshPublicKey(credentialId: String): String? =
        sshEntry(credentialId)?.let { OpenSshKeys.verifyRequiredLine(it, SSH_KEY_COMMENT) }

    fun sshPublicKeyCopied() = _state.update { it.copy(message = string(R.string.ssh_public_key_copied)) }

    /** Remembers which key the document picker is saving and returns the file name to offer. */
    fun beginSshKeyExport(credentialId: String): String? = sshEntry(credentialId)?.let {
        pendingSshExport = credentialId
        OpenSshKeys.keyFileName(it)
    }

    /** The key handle file to place in ~/.ssh on another computer. It holds no private key. */
    fun takeSshKeyExport(): String? = pendingSshExport?.let { credentialId ->
        pendingSshExport = null
        sshEntry(credentialId)?.let { OpenSshKeys.keyFile(it, SSH_KEY_COMMENT) }
    }

    private fun sshEntry(credentialId: String): PasskeyEntry? =
        repository.entry(credentialId)?.takeIf(OpenSshKeys::isSshKey)

    fun deleteEntry(credentialId: String) {
        viewModelScope.launch {
            repository.delete(credentialId)
            _state.update { it.copy(pendingDeletion = null, message = string(R.string.passkey_deleted)) }
            refresh()
        }
    }

    fun saveSettings(settings: SecureSettings.Settings) {
        val url = settings.webdavBaseUrl.trim()
        if (url.isNotEmpty()) {
            val problem = validateWebdavUrl(url)
            if (problem != null) {
                _state.update { it.copy(error = problem) }
                return
            }
        }
        settingsStore.save(settings)
        if (settings.webdavBaseUrl.isNotBlank()) {
            VaultSyncWorker.schedule(getApplication())
        } else {
            VaultSyncWorker.cancel(getApplication())
        }
        _state.update { it.copy(settings = settings, message = string(R.string.settings_saved)) }
    }

    /**
     * Returns why this URL cannot be used, or null when it is fine.
     *
     * Plain HTTP is refused rather than warned about: WebDAV here authenticates with
     * HTTP Basic, so an http:// server would put the app password on the wire in
     * base64 on every single sync. Android blocks the request anyway, but it does so
     * with a transport error long after the user has left this screen.
     */
    private fun validateWebdavUrl(url: String): String? {
        val parsed = runCatching { java.net.URI(url) }.getOrNull()
            ?: return string(R.string.webdav_url_malformed)
        return when {
            parsed.scheme == null || parsed.host.isNullOrBlank() ->
                string(R.string.webdav_url_malformed)
            !parsed.scheme.equals("https", ignoreCase = true) ->
                string(R.string.webdav_url_needs_https)
            else -> null
        }
    }

    fun syncNow(passphrase: String) {
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null) }
            val chars = passphrase.toCharArray()
            val outcome = repository.sync(chars)
            chars.fill('\u0000')
            _state.update { it.withSyncOutcome(outcome) }
            refresh()
        }
    }

    /**
     * Manual sync that uses this device's enrolled key, so the user is not asked for the
     * passphrase they already typed to unlock.
     */
    fun syncNow() {
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null) }
            val outcome = repository.syncUnattended()
            _state.update { it.withSyncOutcome(outcome) }
            // The repository adopts the vault the sync produced, so there is nothing
            // stale left behind and no reason to make the user unlock again.
            refresh()
        }
    }

    /**
     * What the user is told after a sync. The vault version number stays out of it: it
     * grows by one on every save on every device, and a four- or five-digit counter
     * tells nobody anything. The rollback warnings still quote it, because there the
     * two numbers are the evidence.
     */
    private fun UiState.withSyncOutcome(outcome: VaultSyncEngine.Outcome): UiState = when (outcome) {
        is VaultSyncEngine.Outcome.Created ->
            copy(busy = false, message = string(R.string.sync_uploaded))
        is VaultSyncEngine.Outcome.Pushed ->
            copy(busy = false, message = string(R.string.sync_pushed))
        is VaultSyncEngine.Outcome.Merged ->
            copy(
                busy = false,
                message = if (outcome.conflicts.isEmpty()) {
                    string(R.string.sync_merged)
                } else {
                    plural(R.plurals.sync_merged_conflicts, outcome.conflicts.size, outcome.conflicts.size)
                },
            )
        is VaultSyncEngine.Outcome.RemoteUntrusted ->
            copy(
                busy = false,
                securityAlert = describe(outcome.cause),
                securityAlertRecoverable = outcome.cause is VaultSyncEngine.Outcome.Untrusted.Rollback,
            )
        is VaultSyncEngine.Outcome.RemoteUnreadable ->
            copy(busy = false, error = string(R.string.sync_remote_unreadable))
        is VaultSyncEngine.Outcome.Failed ->
            copy(busy = false, error = describe(outcome.reason))
    }

    fun revokeDevice(deviceId: String, passphrase: String) {
        viewModelScope.launch {
            _state.update { it.copy(busy = true, error = null) }
            val chars = passphrase.toCharArray()
            val outcome = repository.revokeDevice(deviceId, chars)
            chars.fill('\u0000')
            _state.update {
                when (outcome) {
                    is VaultRepository.RevokeOutcome.Success -> it.copy(
                        busy = false,
                        message = plural(R.plurals.device_revoked, outcome.exposed, outcome.exposed) +
                            if (outcome.pushed) "" else " " + string(R.string.device_revoked_pending),
                    )
                    VaultRepository.RevokeOutcome.WrongPassphrase ->
                        it.copy(busy = false, error = string(R.string.wrong_passphrase))
                    VaultRepository.RevokeOutcome.Locked -> it.copy(busy = false, error = string(R.string.unlock_first))
                    VaultRepository.RevokeOutcome.ThisDevice ->
                        it.copy(busy = false, error = string(R.string.device_revoke_self))
                    is VaultRepository.RevokeOutcome.Failed -> it.copy(busy = false, error = outcome.message)
                }
            }
            refresh()
        }
    }

    fun enrollThisDevice() {
        viewModelScope.launch {
            if (repository.enrollThisDevice()) {
                _state.update { it.copy(message = string(R.string.device_enrolled_message)) }
            } else {
                _state.update { it.copy(error = string(R.string.unlock_first)) }
            }
            refresh()
        }
    }

    private companion object {
        const val MIN_PASSPHRASE = 12
        const val SSH_KEY_COMMENT = "pq-vault"
    }

    override fun onCleared() {
        hybridSession?.close()
        hybridSession = null
        super.onCleared()
    }
}
