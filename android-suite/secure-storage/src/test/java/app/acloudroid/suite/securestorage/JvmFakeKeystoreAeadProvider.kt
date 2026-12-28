package app.acloudroid.suite.securestorage

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * **JVM TEST FAKE ONLY** — simulates Android Keystore AES-256-GCM behavior and fault modes on
 * host JVM unit tests (`src/test`).
 *
 * This fake is intentionally isolated to `src/test` and is NEVER compiled into production code.
 * Real `AndroidKeyStore` TEE/binder behavior is verified separately in `src/androidTest`.
 */
internal class JvmFakeKeystoreAeadProvider : AeadCipherProvider {
    private val lock = Any()
    private val random = SecureRandom()
    private var key: SecretKey? = null

    @Volatile var unavailable: Boolean = false
    @Volatile var keyInvalidated: Boolean = false
    @Volatile var failNextEncrypt: Boolean = false
    @Volatile var failNextDecrypt: Boolean = false
    @Volatile var failNextDelete: Boolean = false

    var keyGenerationCount: Int = 0
        private set

    var decryptCallCount: Int = 0
        private set

    var deleteKeyCallCount: Int = 0
        private set

    override fun hasKey(): Boolean = synchronized(lock) {
        if (unavailable) throw AeadCryptoException()
        key != null
    }

    fun hasKeyUnchecked(): Boolean = synchronized(lock) { key != null }

    fun revokeKeyExternally() = synchronized(lock) {
        key = null
    }

    fun invalidateKey() = synchronized(lock) {
        keyInvalidated = true
    }

    override fun encrypt(
        plaintext: ByteArray,
        buildAad: (iv: ByteArray) -> ByteArray,
    ): AeadCiphertext = synchronized(lock) {
        if (unavailable) throw AeadCryptoException()
        if (failNextEncrypt) {
            failNextEncrypt = false
            throw AeadCryptoException()
        }
        if (keyInvalidated && key != null) {
            throw AeadCryptoException()
        }
        val secretKey = key ?: generateKeyLocked()
        try {
            val iv = ByteArray(SessionEnvelope.GCM_IV_BYTES)
            random.nextBytes(iv)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val spec = GCMParameterSpec(SessionEnvelope.GCM_TAG_BITS, iv)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec)
            val aad = buildAad(iv)
            cipher.updateAAD(aad)
            val ciphertextWithTag = cipher.doFinal(plaintext)
            AeadCiphertext(iv = iv, ciphertextWithTag = ciphertextWithTag)
        } catch (_: Exception) {
            throw AeadCryptoException()
        }
    }

    override fun decrypt(
        iv: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray = synchronized(lock) {
        decryptCallCount += 1
        if (unavailable) throw AeadCryptoException()
        if (failNextDecrypt) {
            failNextDecrypt = false
            throw AeadCryptoException()
        }
        if (keyInvalidated) throw AeadCryptoException()
        val secretKey = key ?: throw AeadCryptoException()
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val spec = GCMParameterSpec(SessionEnvelope.GCM_TAG_BITS, iv)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
            cipher.updateAAD(aad)
            cipher.doFinal(ciphertextWithTag)
        } catch (_: Exception) {
            throw AeadCryptoException()
        }
    }

    override fun deleteKey() = synchronized(lock) {
        deleteKeyCallCount += 1
        if (unavailable) throw AeadCryptoException()
        if (failNextDelete) {
            failNextDelete = false
            throw AeadCryptoException()
        }
        key = null
        keyInvalidated = false
    }

    private fun generateKeyLocked(): SecretKey {
        val generator = KeyGenerator.getInstance("AES")
        generator.init(256, random)
        val generated = generator.generateKey()
        key = generated
        keyGenerationCount += 1
        return generated
    }
}
