package com.pqvault.app.data

import android.content.Context
import android.os.SystemClock
import android.util.AtomicFile
import com.pqvault.app.R
import com.pqvault.app.notify.SyncNotifications
import com.pqvault.app.security.BiometricVaultLock
import com.pqvault.app.sync.OkHttpWebDavClient
import com.pqvault.core.UnlockedVault
import com.pqvault.core.Vault
import com.pqvault.core.format.Base64Url
import com.pqvault.core.format.VaultFile
import com.pqvault.core.model.DeviceRecord
import com.pqvault.core.model.PasskeyEntry
import com.pqvault.core.sync.VaultSyncEngine
import com.pqvault.core.sync.WebDavClient
import com.pqvault.core.webauthn.SoftwareAuthenticator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File

/**
 * Owns the on-device vault file and the unlocked state derived from it.
 *
 * Process-wide singleton because the credential provider service, the sync worker and the
 * UI all need the same unlocked vault; two copies would race and lose passkeys. The mutex
 * serialises every operation that reads or writes the file.
 */
class VaultRepository private constructor(private val context: Context) {

    private val mutex = Mutex()
    private val settings = SecureSettings(context)
    private val deviceIdentity = DeviceIdentity(context)
    private val notifications = SyncNotifications(context)

    private var unlocked: UnlockedVault? = null

    /**
     * Its own scope rather than a caller's: the auto-lock timer has to outlive whatever
     * unlocked the vault. The credential provider can unlock it from a transient activity
     * that finishes a second later, and the vault would then sit open in memory with
     * nothing left running to close it.
     */
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var autoLockJob: Job? = null

    @Volatile
    private var lastActivityAt: Long = 0

    /** elapsedRealtime of the last passphrase or biometric unlock, 0 once locked. */
    @Volatile
    private var verifiedAt: Long = 0

    private val _unlockedState = MutableStateFlow(false)

    /** Emits false when the vault closes, including when it closes by itself. */
    val unlockedState: StateFlow<Boolean> = _unlockedState.asStateFlow()

    val vaultFile: File get() = File(context.filesDir, "vault.pqvault")

    val isInitialised: Boolean get() = vaultFile.exists()

    val isUnlocked: Boolean get() = unlocked != null

    sealed class UnlockOutcome {
        object Success : UnlockOutcome()
        object WrongPassphrase : UnlockOutcome()
        object NotInitialised : UnlockOutcome()
        class Untrusted(val reason: String) : UnlockOutcome()
    }

    sealed class RestoreOutcome {
        object Success : RestoreOutcome()

        /** No vault at that path yet, so this device is the one that creates it. */
        object NotFound : RestoreOutcome()
        object WrongPassphrase : RestoreOutcome()
        object NotConfigured : RestoreOutcome()
        object AlreadyInitialised : RestoreOutcome()
        class Untrusted(val reason: String) : RestoreOutcome()
        class Failed(val message: String) : RestoreOutcome()
    }

    sealed class RevokeOutcome {
        /** [exposed] credentials must be replaced. [pushed] is false until a sync uploads it. */
        class Success(val exposed: Int, val pushed: Boolean) : RevokeOutcome()
        object WrongPassphrase : RevokeOutcome()
        object Locked : RevokeOutcome()
        object ThisDevice : RevokeOutcome()
        class Failed(val message: String) : RevokeOutcome()
    }

    sealed class ImportOutcome {
        /** A file became the local vault, or its live passkeys were merged into it. */
        class Success(val importedEntries: Int, val replacedVault: Boolean) : ImportOutcome()
        object WrongPassphrase : ImportOutcome()
        object Locked : ImportOutcome()
        object TooLarge : ImportOutcome()
        class Untrusted(val reason: String) : ImportOutcome()
        class Failed(val message: String) : ImportOutcome()
    }

    suspend fun create(passphrase: CharArray): Unit = mutex.withLock {
        val vault = Vault.create(passphrase)
        // Enrol straight away: without a device recipient there is no way to merge in the
        // background, and asking for the passphrase on every sync is not sync.
        val identity = runCatching { deviceIdentity.loadOrCreate() }
            .getOrElse { deviceIdentity.recreate() }
        vault.enrollDevice(identity.deviceId, android.os.Build.MODEL ?: "this device", identity.keyPair.publicKey)
        val bytes = vault.serialize()
        writeVaultAtomically(bytes)
        // A new vault shares nothing with whatever was here before, so the whole synced
        // history goes with it. Carrying over a watermark from the old vault would have
        // the first sync read the server's copy of the *new* one as a rollback.
        settings.update {
            it.copy(
                pinnedSigningKey = Base64Url.encode(vault.signingPublicKeyEncoded),
                localVersion = vault.vaultVersion,
                lastSeenVersion = 0,
                lastSyncEtag = "",
            )
        }
        unlocked = vault
        onUnlocked()
    }

    /**
     * Brings down the vault that already exists on the server.
     *
     * This is the other half of pairing and it was missing: scanning a pairing code
     * copied the server coordinates across but nothing ever fetched the vault, so the
     * second device sat on the onboarding screen and the only thing it could do was
     * create a second, unrelated vault pointing at the same file.
     *
     * The passphrase is required because a pairing code deliberately does not carry it,
     * and this device holds no key of its own until it has been enrolled.
     */
    suspend fun restoreFromRemote(passphrase: CharArray): RestoreOutcome = mutex.withLock {
        if (vaultFile.exists()) return RestoreOutcome.AlreadyInitialised
        val current = settings.load()
        if (current.webdavBaseUrl.isEmpty()) return RestoreOutcome.NotConfigured

        val dav = OkHttpWebDavClient(
            baseUrl = current.webdavBaseUrl,
            username = current.webdavUsername,
            appPassword = current.webdavAppPassword,
        )
        val remote = when (val result = dav.get(current.remotePath)) {
            is WebDavClient.GetResult.NotFound -> return RestoreOutcome.NotFound
            is WebDavClient.GetResult.Error -> return RestoreOutcome.Failed(result.message)
            is WebDavClient.GetResult.Found -> result
        }

        val pinned = current.pinnedSigningKey.takeIf { it.isNotEmpty() }?.let(Base64Url::decode)
        val opened = Vault.open(remote.bytes, passphrase, pinned, lastSeenVersion = 0)
        val success = when (opened) {
            is Vault.OpenResult.Success -> opened
            is Vault.OpenResult.WrongPassphrase,
            is Vault.OpenResult.NoMatchingRecipient,
            -> return RestoreOutcome.WrongPassphrase
            is Vault.OpenResult.UnknownSigner ->
                return RestoreOutcome.Untrusted(context.getString(R.string.untrusted_signer))
            is Vault.OpenResult.SignatureInvalid ->
                return RestoreOutcome.Untrusted(context.getString(R.string.untrusted_signature))
            is Vault.OpenResult.Malformed ->
                return RestoreOutcome.Untrusted(context.getString(R.string.untrusted_malformed, opened.reason))
            is Vault.OpenResult.Rollback ->
                return RestoreOutcome.Untrusted(context.getString(R.string.untrusted_signer))
        }

        // The pairing code carried a digest rather than the key itself. Checking it here
        // is why it was carried: it makes this a vault the other device vouched for,
        // rather than whatever the server chose to hand back.
        if (!signerMatchesPinnedDigest(current, success.signingPublicKey)) {
            success.vault.close()
            return RestoreOutcome.Untrusted(context.getString(R.string.untrusted_signer))
        }

        writeVaultAtomically(remote.bytes)
        settings.update {
            it.copy(
                pinnedSigningKey = Base64Url.encode(success.signingPublicKey),
                lastSyncEtag = remote.etag.orEmpty(),
                lastSeenVersion = success.vault.vaultVersion,
                localVersion = success.vault.vaultVersion,
            )
        }
        unlocked = success.vault
        onUnlocked()
        RestoreOutcome.Success
    }

    /**
     * Imports a user-selected .pqvault file.
     *
     * With no local vault, the fully validated file becomes the local vault and this
     * device is enrolled before it is persisted. With an existing unlocked vault, only
     * live passkey entries are merged: the imported file cannot revoke local devices,
     * change the local signing identity, or replay foreign tombstones.
     */
    suspend fun importVault(fileBytes: ByteArray, passphrase: CharArray): ImportOutcome =
        mutex.withLock {
            if (fileBytes.size > VaultFile.MAX_FILE_BYTES) return ImportOutcome.TooLarge

            val opened = try {
                Vault.open(
                    fileBytes = fileBytes,
                    passphrase = passphrase,
                    pinnedSigningKey = null,
                    lastSeenVersion = 0,
                )
            } catch (failure: RuntimeException) {
                return ImportOutcome.Failed(failure.message ?: "vault import failed")
            }
            val imported = when (opened) {
                is Vault.OpenResult.Success -> opened
                is Vault.OpenResult.WrongPassphrase,
                is Vault.OpenResult.NoMatchingRecipient,
                -> return ImportOutcome.WrongPassphrase
                is Vault.OpenResult.SignatureInvalid ->
                    return ImportOutcome.Untrusted(context.getString(R.string.untrusted_signature))
                is Vault.OpenResult.UnknownSigner ->
                    return ImportOutcome.Untrusted(context.getString(R.string.untrusted_signer))
                is Vault.OpenResult.Rollback ->
                    return ImportOutcome.Untrusted(
                        context.getString(
                            R.string.untrusted_rollback,
                            opened.fileVersion,
                            opened.lastSeenVersion,
                        ),
                    )
                is Vault.OpenResult.Malformed ->
                    return ImportOutcome.Untrusted(
                        context.getString(R.string.untrusted_malformed, opened.reason),
                    )
            }

            if (!vaultFile.exists()) {
                val importedVault = imported.vault
                try {
                    val identity = runCatching { deviceIdentity.loadOrCreate() }
                        .getOrElse { deviceIdentity.recreate() }
                    importedVault.enrollDevice(
                        identity.deviceId,
                        android.os.Build.MODEL ?: "this device",
                        identity.keyPair.publicKey,
                    )
                    val bytes = importedVault.serialize()
                    writeVaultAtomically(bytes)
                    settings.update {
                        it.copy(
                            pinnedSigningKey = Base64Url.encode(imported.signingPublicKey),
                            pinnedSigningKeyDigest = "",
                            localVersion = importedVault.vaultVersion,
                            lastSeenVersion = 0,
                            lastSyncEtag = "",
                        )
                    }
                    unlocked = importedVault
                    onUnlocked()
                    return ImportOutcome.Success(importedVault.entries.size, replacedVault = true)
                } catch (failure: Exception) {
                    importedVault.close()
                    return ImportOutcome.Failed(failure.message ?: "vault import failed")
                }
            }

            val local = unlocked
            if (local == null) {
                imported.vault.close()
                return ImportOutcome.Locked
            }

            try {
                // Worked out first and applied in one change, so a merge that no longer
                // fits in a vault file is undone as a whole rather than half kept.
                val merges = imported.vault.entries.mapNotNull { candidate ->
                    val deletion = local.tombstones
                        .filter { it.credentialId == candidate.credentialId }
                        .maxByOrNull { it.deletedAt }
                    if (deletion != null && deletion.deletedAt >= candidate.updatedAt) return@mapNotNull null

                    val current = local.find(candidate.credentialId)
                    val merged = when {
                        current == null -> candidate
                        candidate.updatedAt > current.updatedAt ->
                            candidate.copy(signCount = maxOf(candidate.signCount, current.signCount))
                        else -> current.copy(signCount = maxOf(candidate.signCount, current.signCount))
                    }
                    merged.takeIf { it != current }
                }

                if (merges.isNotEmpty()) {
                    writeVaultAtomically(local.serializeChange { merges.forEach(::addOrReplace) })
                    rememberVersion(local)
                    touch()
                }
                return ImportOutcome.Success(merges.size, replacedVault = false)
            } catch (failure: VaultFile.VaultTooLargeException) {
                return ImportOutcome.TooLarge
            } catch (failure: Exception) {
                return ImportOutcome.Failed(failure.message ?: "vault import failed")
            } finally {
                imported.vault.close()
            }
        }

    private fun writeVaultAtomically(bytes: ByteArray) {
        val atomic = AtomicFile(vaultFile)
        val output = atomic.startWrite()
        try {
            output.write(bytes)
            atomic.finishWrite(output)
        } catch (failure: Throwable) {
            atomic.failWrite(output)
            throw failure
        }
    }

    suspend fun unlock(passphrase: CharArray): UnlockOutcome = mutex.withLock {
        if (!vaultFile.exists()) return UnlockOutcome.NotInitialised
        val current = settings.load()
        val result = Vault.open(
            fileBytes = vaultFile.readBytes(),
            passphrase = passphrase,
            pinnedSigningKey = current.pinnedSigningKey.takeIf { it.isNotEmpty() }?.let(Base64Url::decode),
            lastSeenVersion = current.localWatermark,
        )
        applyOpenResult(result, current)
    }

    /** Unlocks using a master key recovered from the biometric wrap. */
    suspend fun unlockWithMasterKey(masterKey: ByteArray): UnlockOutcome = mutex.withLock {
        if (!vaultFile.exists()) return UnlockOutcome.NotInitialised
        val current = settings.load()
        val result = Vault.openWithMasterKey(
            fileBytes = vaultFile.readBytes(),
            masterKey = masterKey,
            pinnedSigningKey = current.pinnedSigningKey.takeIf { it.isNotEmpty() }?.let(Base64Url::decode),
            lastSeenVersion = current.localWatermark,
        )
        applyOpenResult(result, current).also {
            // The biometric wrap holds a key this vault no longer uses.
            if (it is UnlockOutcome.WrongPassphrase) BiometricVaultLock(context).expireEnrollment()
        }
    }

    private fun applyOpenResult(
        result: Vault.OpenResult,
        current: SecureSettings.Settings,
    ): UnlockOutcome = when (result) {
        is Vault.OpenResult.Success -> {
            if (!signerMatchesPinnedDigest(current, result.signingPublicKey)) {
                result.vault.close()
                UnlockOutcome.Untrusted(context.getString(R.string.untrusted_signer))
            } else {
                unlocked = result.vault
                verifiedAt = SystemClock.elapsedRealtime()
                if (current.pinnedSigningKey.isEmpty()) {
                    // Trust on first use: pin the signer now so every later open can
                    // detect a substituted vault.
                    settings.update { it.copy(pinnedSigningKey = Base64Url.encode(result.signingPublicKey)) }
                }
                onUnlocked()
                UnlockOutcome.Success
            }
        }
        is Vault.OpenResult.WrongPassphrase,
        is Vault.OpenResult.NoMatchingRecipient,
        -> UnlockOutcome.WrongPassphrase
        is Vault.OpenResult.Rollback -> UnlockOutcome.Untrusted(
            context.getString(R.string.untrusted_rollback, result.fileVersion, result.lastSeenVersion),
        )
        is Vault.OpenResult.SignatureInvalid ->
            UnlockOutcome.Untrusted(context.getString(R.string.untrusted_signature))
        is Vault.OpenResult.UnknownSigner ->
            UnlockOutcome.Untrusted(context.getString(R.string.untrusted_signer))
        is Vault.OpenResult.Malformed ->
            UnlockOutcome.Untrusted(context.getString(R.string.untrusted_malformed, result.reason))
    }

    /**
     * Fire-and-forget lock, for callers with no coroutine of their own.
     *
     * It goes through the same mutex as everything else rather than nulling the field on
     * the spot: closing the vault zeroes the master key, and doing that underneath a save
     * already in flight would write a file encrypted with zeroes.
     */
    fun lock() {
        scope.launch { lockNow() }
    }

    suspend fun lockNow(): Unit = mutex.withLock { closeUnlocked() }

    private fun closeUnlocked() {
        autoLockJob?.cancel()
        autoLockJob = null
        unlocked?.close()
        unlocked = null
        verifiedAt = 0
        _unlockedState.value = false
    }

    /**
     * True when the vault was opened by the user, with the passphrase or a biometric,
     * within the last few seconds. The credential provider unlocks from one activity and
     * signs from the next, and this lets the second one count the unlock the user has
     * just gone through instead of prompting them again. Anything older than that is an
     * open vault, not a verified user.
     */
    fun verifiedRecently(): Boolean {
        val at = verifiedAt
        return isUnlocked && at != 0L && SystemClock.elapsedRealtime() - at <= FRESH_VERIFICATION_MS
    }

    /**
     * Records that the user is still there, deferring the auto-lock.
     *
     * Cheap enough to call from every touch event: it writes one long.
     */
    fun touch() {
        lastActivityAt = System.currentTimeMillis()
    }

    /** Locks straight away if the idle deadline has already passed, used on resume. */
    suspend fun lockIfIdle() {
        val idleMillis = settings.load().autoLockSeconds * 1000L
        if (idleMillis <= 0) return
        mutex.withLock {
            if (unlocked != null && System.currentTimeMillis() - lastActivityAt >= idleMillis) {
                closeUnlocked()
            }
        }
    }

    private fun onUnlocked() {
        touch()
        _unlockedState.value = true
        startAutoLock()
    }

    /**
     * Closes the vault once it has gone unused for the configured time.
     *
     * The loop re-reads the deadline every pass instead of sleeping for the whole
     * interval, so touching the screen genuinely postpones the lock and a change to the
     * setting takes effect without having to lock and unlock first.
     */
    private fun startAutoLock() {
        autoLockJob?.cancel()
        autoLockJob = scope.launch {
            while (isActive) {
                val idleMillis = settings.load().autoLockSeconds * 1000L
                if (idleMillis <= 0) {
                    // "Never" keeps polling rather than ending the job. Ending it would
                    // mean that turning the timer back on in settings did nothing until
                    // the next unlock, which is the one moment the user is not watching.
                    delay(AUTO_LOCK_POLL_MS)
                    continue
                }
                val remaining = idleMillis - (System.currentTimeMillis() - lastActivityAt)
                if (remaining <= 0) {
                    lockNow()
                    return@launch
                }
                delay(remaining.coerceAtMost(AUTO_LOCK_POLL_MS))
            }
        }
    }

    /**
     * Listing is passive: the system queries the provider whenever any app raises a
     * credential picker, so counting it as activity would hold the vault open on
     * somebody else's schedule. Actually using a passkey does count, below.
     */
    fun entriesFor(rpId: String): List<PasskeyEntry> = unlocked?.findByRpId(rpId).orEmpty()

    fun entry(credentialId: String): PasskeyEntry? {
        // Reached only when the user has picked this credential to sign with, which is
        // real use of the vault even with no screen of ours in front of them.
        touch()
        return unlocked?.find(credentialId)
    }

    fun allEntries(): List<PasskeyEntry> = unlocked?.entries.orEmpty()

    /**
     * Throws [VaultFile.VaultTooLargeException] when the vault cannot take one more
     * passkey. The vault in memory and the file on disk are then both left as they were.
     */
    suspend fun upsert(entry: PasskeyEntry): Unit = mutex.withLock {
        val vault = unlocked ?: return
        touch()
        writeVaultAtomically(vault.serializeChange { addOrReplace(entry) })
        rememberVersion(vault)
    }

    /**
     * Signs from the passkey as stored now and saves its raised counter before the
     * signature is handed back, all under the vault lock: two sign-ins at once each get
     * their own counter. Null when the vault is locked or the passkey is gone.
     *
     * @throws VaultFile.VaultTooLargeException as [upsert] does.
     */
    suspend fun signAssertion(
        credentialId: String,
        sign: (PasskeyEntry) -> SoftwareAuthenticator.Assertion,
    ): SoftwareAuthenticator.Assertion? = mutex.withLock {
        val vault = unlocked ?: return null
        if (vault.find(credentialId) == null) return null
        touch()
        var assertion: SoftwareAuthenticator.Assertion? = null
        writeVaultAtomically(vault.serializeChange { assertion = recordAssertion(credentialId, sign) })
        rememberVersion(vault)
        assertion
    }

    suspend fun delete(credentialId: String): Unit = mutex.withLock {
        val vault = unlocked ?: return
        touch()
        writeVaultAtomically(vault.serializeChange { delete(credentialId) })
        rememberVersion(vault)
    }

    /**
     * Records a local write. It must raise `localVersion` only: the server has not seen
     * these bytes, so treating this counter as the remote watermark would make the
     * server's genuine copy read as a rollback on the next sync and jam it for good.
     */
    private fun rememberVersion(vault: UnlockedVault) {
        settings.update { it.copy(localVersion = vault.vaultVersion) }
    }


    /**
     * The devices the open vault lists. Cheap, and meant for the main thread: that is
     * where the vault's lists are changed in place, so reading them there is safe.
     */
    fun enrolledDeviceIds(): Set<String> = unlocked?.devices?.mapTo(HashSet()) { it.deviceId }.orEmpty()

    /** The enrolled devices, for the same callers as [enrolledDeviceIds]. */
    fun enrolledDevices(): List<DeviceRecord> = unlocked?.devices?.toList().orEmpty()

    /**
     * Revokes another device: both vault keys are rotated, so the copy it holds opens
     * nothing written from now on, and the result is pushed straight away when a server
     * is configured. A failed push stays pending and goes out with the next sync.
     */
    suspend fun revokeDevice(deviceId: String, passphrase: CharArray): RevokeOutcome = mutex.withLock {
        val vault = unlocked ?: return RevokeOutcome.Locked
        if (deviceIdentity.exists() && runCatching { deviceIdentity.loadOrCreate().deviceId }.getOrNull() == deviceId) {
            return RevokeOutcome.ThisDevice
        }
        val configured = settings.load().webdavBaseUrl.isNotEmpty()
        // Rotating from the server's latest copy avoids racing a revocation made elsewhere.
        if (configured) syncLocked(vault, passphrase)
        val bytes = try {
            vault.serializeChange { if (!revokeDevice(deviceId, passphrase)) throw PassphraseRefused() }
        } catch (_: PassphraseRefused) {
            return RevokeOutcome.WrongPassphrase
        } catch (failure: Exception) {
            return RevokeOutcome.Failed(failure.message ?: "revocation failed")
        }
        writeVaultAtomically(bytes)
        rememberVersion(vault)
        // The biometric wrap holds the retired vault key.
        BiometricVaultLock(context).expireEnrollment()
        val pushed = configured && syncLocked(vault, passphrase) is VaultSyncEngine.Outcome.Written
        RevokeOutcome.Success(vault.exposedEntries().size, pushed)
    }

    /**
     * This device's id, or null without a readable identity. It decrypts through the
     * Keystore and decodes an ML-KEM key on the way, which is no work for the main thread.
     */
    fun thisDeviceId(): String? = if (!deviceIdentity.exists()) {
        null
    } else {
        runCatching { deviceIdentity.loadOrCreate().deviceId }.getOrNull()
    }

    /** Adds this device as a recipient of an already-unlocked vault. */
    suspend fun enrollThisDevice(): Boolean = mutex.withLock {
        val vault = unlocked ?: return false
        val identity = runCatching { deviceIdentity.loadOrCreate() }
            .getOrElse { deviceIdentity.recreate() }
        writeVaultAtomically(
            vault.serializeChange {
                enrollDevice(
                    identity.deviceId,
                    android.os.Build.MODEL ?: "this device",
                    identity.keyPair.publicKey,
                )
            },
        )
        rememberVersion(vault)
        true
    }

    /**
     * Unattended sync, used by the background worker.
     *
     * Opens the local vault and the remote one with this device's KEM key rather than the
     * passphrase, so it can run with the screen off.
     */
    suspend fun syncUnattended(): VaultSyncEngine.Outcome = mutex.withLock {
        val current = settings.load()
        if (current.webdavBaseUrl.isEmpty()) {
            return failure(R.string.no_webdav_configured, permanent = true)
        }
        if (!vaultFile.exists()) {
            return failure(R.string.sync_no_local_vault, permanent = true)
        }
        if (!deviceIdentity.exists()) {
            return failure(R.string.device_not_enrolled, permanent = true)
        }

        // Never regenerate here: an unattended worker replacing the identity would
        // un-enrol the phone behind the user's back and leave sync failing forever.
        val identity = runCatching { deviceIdentity.loadOrCreate() }.getOrElse {
            return failure(R.string.sync_device_identity_lost, permanent = true)
        }
        val pinned = current.pinnedSigningKey.takeIf { it.isNotEmpty() }?.let(Base64Url::decode)

        // The worker may run with the vault locked, so it opens its own copy rather than
        // relying on whatever the UI happens to have open.
        val localOpen = Vault.openWithDeviceKey(
            fileBytes = vaultFile.readBytes(),
            deviceId = identity.deviceId,
            devicePrivateKey = identity.keyPair.privateKey,
            devicePublicKey = identity.keyPair.publicKey,
            pinnedSigningKey = pinned,
            lastSeenVersion = current.localWatermark,
        )
        val localVault = when (localOpen) {
            is Vault.OpenResult.Success -> localOpen.vault
            // Almost always this device's identity being newer than the vault copy that
            // enrolled it, which re-enrolling fixes, so say that rather than "failed".
            else -> return failure(R.string.sync_device_key_rejected, permanent = true)
        }

        val engine = VaultSyncEngine(
            dav = OkHttpWebDavClient(
                baseUrl = current.webdavBaseUrl,
                username = current.webdavUsername,
                appPassword = current.webdavAppPassword,
            ),
            remotePath = current.remotePath,
            unlockRemote = { bytes, lastSeen ->
                Vault.openWithDeviceKey(
                    fileBytes = bytes,
                    deviceId = identity.deviceId,
                    devicePrivateKey = identity.keyPair.privateKey,
                    devicePublicKey = identity.keyPair.publicKey,
                    pinnedSigningKey = pinned,
                    lastSeenVersion = lastSeen,
                )
            },
        )

        val outcome = engine.sync(
            local = localVault,
            lastSyncEtag = current.lastSyncEtag.takeIf { it.isNotEmpty() },
            lastSeenVersion = current.lastSeenVersion,
        )
        reportOutcome(outcome, localVault)

        if (outcome is VaultSyncEngine.Outcome.Written) {
            // The file on disk is now the merged version, which makes any vault already
            // open in this process stale. Left alone, the next passkey saved from the UI
            // would serialise that stale copy back over the merge and quietly drop
            // whatever the other device had contributed. Adopting the vault the sync just
            // produced keeps the app unlocked and correct; only when nothing was open do
            // we close it.
            val stale = unlocked
            if (stale != null) {
                stale.close()
                unlocked = localVault
                _unlockedState.value = true
            } else {
                localVault.close()
            }
        } else {
            localVault.close()
        }
        outcome
    }

    /**
     * Pushes and pulls the vault. Requires the passphrase because the remote copy has to
     * be opened before it can be merged, and the local unlocked key does not necessarily
     * open a vault whose key was rotated elsewhere.
     */
    suspend fun sync(passphrase: CharArray): VaultSyncEngine.Outcome = mutex.withLock {
        val vault = unlocked ?: return failure(R.string.vault_locked_error)
        syncLocked(vault, passphrase)
    }

    private suspend fun syncLocked(vault: UnlockedVault, passphrase: CharArray): VaultSyncEngine.Outcome {
        val current = settings.load()
        if (current.webdavBaseUrl.isEmpty()) {
            return failure(R.string.no_webdav_configured, permanent = true)
        }

        val pinned = current.pinnedSigningKey.takeIf { it.isNotEmpty() }?.let(Base64Url::decode)
        val engine = VaultSyncEngine(
            dav = OkHttpWebDavClient(
                baseUrl = current.webdavBaseUrl,
                username = current.webdavUsername,
                appPassword = current.webdavAppPassword,
            ),
            remotePath = current.remotePath,
            unlockRemote = { bytes, lastSeen -> Vault.open(bytes, passphrase, pinned, lastSeen) },
        )

        val outcome = engine.sync(
            local = vault,
            lastSyncEtag = current.lastSyncEtag.takeIf { it.isNotEmpty() },
            lastSeenVersion = current.lastSeenVersion,
        )

        reportOutcome(outcome, vault)
        return outcome
    }

    /**
     * True unless a pairing code pinned a digest that this signing key does not match.
     *
     * Returns true when nothing was pinned, which is trust on first use and the caller's
     * business rather than this function's.
     */
    private fun signerMatchesPinnedDigest(
        current: SecureSettings.Settings,
        signingPublicKey: ByteArray,
    ): Boolean {
        // Once a key is pinned it is the stronger check, and it follows key rotations.
        if (current.pinnedSigningKeyDigest.isEmpty() || current.pinnedSigningKey.isNotEmpty()) return true
        val actual = Base64Url.encode(
            java.security.MessageDigest.getInstance("SHA-256").digest(signingPublicKey),
        )
        return actual == current.pinnedSigningKeyDigest
    }

    private fun failure(messageId: Int, permanent: Boolean = false) = VaultSyncEngine.Outcome.Failed(
        VaultSyncEngine.Outcome.Failure.Reported(context.getString(messageId)),
        permanent = permanent,
    )

    private fun reportOutcome(outcome: VaultSyncEngine.Outcome, vault: UnlockedVault) {
        val entryCount = vault.entries.size
        if (outcome is VaultSyncEngine.Outcome.Written) persistAfterSync(outcome, vault.signingPublicKeyEncoded)
        when (outcome) {
            is VaultSyncEngine.Outcome.Created,
            is VaultSyncEngine.Outcome.Pushed,
            -> notifications.syncSucceeded(entryCount, merged = false)
            is VaultSyncEngine.Outcome.Merged -> {
                notifications.syncSucceeded(entryCount, merged = true)
                notifications.conflictsResolved(outcome.conflicts)
            }
            is VaultSyncEngine.Outcome.RemoteUntrusted ->
                notifications.remoteUntrusted(describe(context, outcome.cause))
            is VaultSyncEngine.Outcome.RemoteUnreadable ->
                notifications.syncFailed(context.getString(R.string.sync_remote_unreadable))
            is VaultSyncEngine.Outcome.Failed ->
                notifications.syncFailed(describe(context, outcome.reason))
        }
    }

    private fun persistAfterSync(written: VaultSyncEngine.Outcome.Written, signingKey: ByteArray) {
        // Store the exact bytes that were uploaded. Re-serialising here would bump the
        // version again and leave the local file ahead of the server, which the next
        // sync would correctly report as a rollback.
        writeVaultAtomically(written.bytes)
        // The key is pinned only once the server holds it, so a rotation still waiting to
        // be pushed can merge with the copy it replaces.
        val key = Base64Url.encode(signingKey)
        val rotated = settings.load().pinnedSigningKey.let { it.isNotEmpty() && it != key }
        settings.update {
            it.copy(
                pinnedSigningKey = key,
                pinnedSigningKeyDigest = if (rotated) "" else it.pinnedSigningKeyDigest,
                lastSyncEtag = written.etag.orEmpty(),
                lastSeenVersion = written.version,
                localVersion = written.version,
            )
        }
        if (rotated) BiometricVaultLock(context).expireEnrollment()
    }

    /**
     * Takes whatever the server currently holds as the new rollback reference.
     *
     * The anti-replay check has no way to tell a malicious replay from a server that was
     * legitimately restored from backup, so when it fires the user is the only one who
     * can say which happened. Without this the app has told them something is wrong and
     * offered no way forward, which is a dead end rather than a security control.
     * Clearing the watermark is explicit, theirs, and never automatic; the pinned
     * signing key still refuses a vault that is not theirs, and the next sync merges
     * instead of overwriting.
     */
    suspend fun acceptRemoteVersion(): Unit = mutex.withLock {
        settings.update { it.copy(lastSeenVersion = 0, lastSyncEtag = "") }
    }

    fun masterKeyForBiometricWrap(): ByteArray? = unlocked?.exportMasterKeyForLocalWrapping()

    /**
     * The rollback watermark for the *local* file. Normally just `localVersion`, but a
     * settings file written before that field existed leaves it at zero, so the last
     * synced version stands in until the next local write.
     */
    private val SecureSettings.Settings.localWatermark: Long
        get() = maxOf(localVersion, lastSeenVersion)

    private class PassphraseRefused : Exception()

    companion object {
        /**
         * How often the idle timer wakes up. Short enough that the lock lands close to
         * the deadline the user chose, long enough to be invisible on a battery graph.
         */
        private const val AUTO_LOCK_POLL_MS = 15_000L
        private const val FRESH_VERIFICATION_MS = 30_000L

        // The instance holds the *application* context, taken in get() below, so it
        // lives exactly as long as the process does and leaks nothing. Lint cannot see
        // that from the field declaration alone.
        @Volatile
        @Suppress("StaticFieldLeak")
        private var instance: VaultRepository? = null

        fun get(context: Context): VaultRepository =
            instance ?: synchronized(this) {
                instance ?: VaultRepository(context.applicationContext).also { instance = it }
            }

        /**
         * Turns a sync engine verdict into text for this device's language.
         *
         * The engine module has no resources, so it reports facts and the wording happens
         * here. Doing it any other way is how an English sentence ends up in the middle of
         * a French screen.
         */
        fun describe(context: Context, cause: VaultSyncEngine.Outcome.Untrusted): String = when (cause) {
            is VaultSyncEngine.Outcome.Untrusted.Rollback ->
                context.getString(R.string.sync_untrusted_rollback, cause.fileVersion, cause.lastSeenVersion)
            is VaultSyncEngine.Outcome.Untrusted.SignatureInvalid ->
                context.getString(R.string.sync_untrusted_signature)
            is VaultSyncEngine.Outcome.Untrusted.UnknownSigner ->
                context.getString(R.string.sync_untrusted_signer)
            is VaultSyncEngine.Outcome.Untrusted.Malformed ->
                context.getString(R.string.sync_untrusted_malformed, cause.reason)
        }

        fun describe(context: Context, reason: VaultSyncEngine.Outcome.Failure): String = when (reason) {
            is VaultSyncEngine.Outcome.Failure.Reported -> reason.text
            is VaultSyncEngine.Outcome.Failure.RemoteReadFailed ->
                context.getString(R.string.sync_read_failed, reason.detail)
            is VaultSyncEngine.Outcome.Failure.RemoteCreateFailed ->
                context.getString(R.string.sync_create_failed, reason.detail)
            is VaultSyncEngine.Outcome.Failure.RemoteWriteFailed ->
                context.getString(R.string.sync_write_failed, reason.detail)
            is VaultSyncEngine.Outcome.Failure.Contended ->
                context.getString(R.string.sync_contended, reason.attempts)
            VaultSyncEngine.Outcome.Failure.TooLarge -> context.getString(R.string.vault_full)
        }
    }
}
