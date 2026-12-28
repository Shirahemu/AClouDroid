package app.acloudroid.suite.securestorage

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class AeadCiphertext(
    val iv: ByteArray,
    val ciphertextWithTag: ByteArray,
)

/**
 * Non-sensitive internal crypto failure marker. Intentionally carries no message or cause
 * chain so raw Keystore/JCA error text cannot leak upward.
 */
internal class AeadCryptoException : Exception()

internal interface AeadCipherProvider {
    @Throws(AeadCryptoException::class)
    fun encrypt(
        plaintext: ByteArray,
        buildAad: (iv: ByteArray) -> ByteArray,
    ): AeadCiphertext

    @Throws(AeadCryptoException::class)
    fun decrypt(
        iv: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray

    @Throws(AeadCryptoException::class)
    fun deleteKey()

    @Throws(AeadCryptoException::class)
    fun hasKey(): Boolean
}

/**
 * Real Android Keystore AES-256-GCM provider.
 *
 * - Per-app hardware/TEE-backed key scoped to the calling application UID and [keyAlias].
 * - `setRandomizedEncryptionRequired(true)` enforces a fresh Keystore-generated 12-byte IV
 *   on every encryption call and rejects caller-supplied IVs.
 * - Never exports key material, never shares keys across apps, and fails closed if the key
 *   is unavailable, missing on decrypt, or permanently invalidated.
 */
internal class AndroidKeystoreAeadProvider(
    private val keyAlias: String,
) : AeadCipherProvider {
    private val keyLock = Any()

    override fun encrypt(
        plaintext: ByteArray,
        buildAad: (iv: ByteArray) -> ByteArray,
    ): AeadCiphertext = synchronized(keyLock) {
        try {
            val secretKey = getOrCreateKeyLocked()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            if (iv == null || iv.size != SessionEnvelope.GCM_IV_BYTES) {
                throw AeadCryptoException()
            }
            val aad = buildAad(iv)
            cipher.updateAAD(aad)
            val ciphertextWithTag = cipher.doFinal(plaintext)
            if (ciphertextWithTag == null || ciphertextWithTag.size < SessionEnvelope.GCM_TAG_BYTES) {
                throw AeadCryptoException()
            }
            AeadCiphertext(iv = iv.copyOf(), ciphertextWithTag = ciphertextWithTag)
        } catch (e: AeadCryptoException) {
            throw e
        } catch (_: Exception) {
            throw AeadCryptoException()
        }
    }

    override fun decrypt(
        iv: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray = synchronized(keyLock) {
        if (iv.size != SessionEnvelope.GCM_IV_BYTES ||
            ciphertextWithTag.size < SessionEnvelope.GCM_TAG_BYTES
        ) {
            throw AeadCryptoException()
        }
        try {
            val secretKey = getExistingKeyLocked() ?: throw AeadCryptoException()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            val spec = GCMParameterSpec(SessionEnvelope.GCM_TAG_BITS, iv)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
            cipher.updateAAD(aad)
            cipher.doFinal(ciphertextWithTag) ?: throw AeadCryptoException()
        } catch (e: AeadCryptoException) {
            throw e
        } catch (_: Exception) {
            throw AeadCryptoException()
        }
    }

    override fun deleteKey() = synchronized(keyLock) {
        try {
            val keyStore = loadAndroidKeyStore()
            if (keyStore.containsAlias(keyAlias)) {
                keyStore.deleteEntry(keyAlias)
            }
            if (keyStore.containsAlias(keyAlias)) {
                throw AeadCryptoException()
            }
        } catch (e: AeadCryptoException) {
            throw e
        } catch (_: Exception) {
            throw AeadCryptoException()
        }
    }

    override fun hasKey(): Boolean = synchronized(keyLock) {
        try {
            loadAndroidKeyStore().containsAlias(keyAlias)
        } catch (_: Exception) {
            throw AeadCryptoException()
        }
    }

    private fun getOrCreateKeyLocked(): SecretKey {
        val keyStore = loadAndroidKeyStore()
        if (keyStore.containsAlias(keyAlias)) {
            val entry = keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
                ?: throw AeadCryptoException()
            return entry.secretKey ?: throw AeadCryptoException()
        }
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE_PROVIDER,
        )
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey() ?: throw AeadCryptoException()
    }

    private fun getExistingKeyLocked(): SecretKey? {
        val keyStore = loadAndroidKeyStore()
        if (!keyStore.containsAlias(keyAlias)) return null
        val entry = keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
            ?: throw AeadCryptoException()
        return entry.secretKey ?: throw AeadCryptoException()
    }

    private fun loadAndroidKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply { load(null) }

    companion object {
        private const val ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_SIZE_BITS = 256
    }
}
