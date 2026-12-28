package com.pqvault.app.security

import android.content.Context
import android.content.ContextWrapper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.common.truth.Truth.assertThat
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import org.junit.After
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** The states of the biometric wrap that need no prompt. Refuses to run over a real one. */
@RunWith(AndroidJUnit4::class)
class BiometricRenewalTest {

    private val target = InstrumentationRegistry.getInstrumentation().targetContext
    private val directory = File(target.cacheDir, "biometric-renewal-test")
    private val lock = BiometricVaultLock(
        object : ContextWrapper(target) {
            override fun getApplicationContext(): Context = this
            override fun getFilesDir(): File = directory
        },
    )
    private val wrapped = File(directory, "biometric_unlock.bin")
    private val refused = File(directory, "biometric_unlock.refused")
    private var started = false

    @Before
    fun prepare() {
        assumeFalse("biometric unlock is in use on this device", BiometricVaultLock(target).isEnrolled())
        started = true
        directory.mkdirs()
        lock.clearEnrollment()
    }

    @After
    fun clean() {
        if (!started) return
        lock.clearEnrollment()
        directory.deleteRecursively()
    }

    private fun createKey() {
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).apply {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build(),
            )
        }.generateKey()
    }

    private fun hasKey() = KeyStore.getInstance(KEYSTORE).apply { load(null) }.containsAlias(ALIAS)

    @Test
    fun nothingIsOfferedWhenTheUserNeverTurnedItOnOrTurnedItOff() {
        lock.expireEnrollment()
        assertThat(lock.needsRenewal()).isFalse()
        wrapped.writeBytes(WRAP)
        lock.clearEnrollment()
        assertThat(lock.isEnrolled()).isFalse()
        assertThat(lock.needsRenewal()).isFalse()
    }

    @Test
    fun aKeyRotationKeepsTheChoiceButNotTheKey() {
        createKey()
        wrapped.writeBytes(WRAP)
        lock.expireEnrollment()
        assertThat(wrapped.length()).isEqualTo(0)
        assertThat(hasKey()).isFalse()
        assertThat(lock.isEnrolled()).isFalse()
        assertThat(lock.needsRenewal()).isTrue()
    }

    @Test
    fun aKeyRefusedOnceIsKeptWhenTheKeystoreAcceptsItAgain() {
        createKey()
        wrapped.writeBytes(WRAP)
        refused.createNewFile()
        assertThat(lock.needsRenewal()).isFalse()
        assertThat(refused.exists()).isFalse()
        assertThat(lock.isEnrolled()).isTrue()
        assertThat(hasKey()).isTrue()
    }

    @Test
    fun aKeyThatIsStillRefusedIsOfferedForRenewal() {
        wrapped.writeBytes(WRAP)
        refused.createNewFile()
        assertThat(lock.needsRenewal()).isTrue()
        assertThat(lock.needsRenewal()).isTrue()
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "pqvault_biometric_unlock"

        /** A 12 byte IV followed by some ciphertext. */
        val WRAP = ByteArray(61) { if (it == 0) 12 else 0 }
    }
}
