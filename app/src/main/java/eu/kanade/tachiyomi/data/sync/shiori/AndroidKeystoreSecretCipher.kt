package eu.kanade.tachiyomi.data.sync.shiori

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * [SecretCipher] whose AES-256-GCM key is generated inside Android Keystore and
 * never leaves it. StrongBox is preferred when the device has a secure element;
 * TEE-backed Keystore is the fallback. User authentication is not required so
 * background sync keeps working without a prompt.
 */
class AndroidKeystoreSecretCipher(
    private val alias: String = DEFAULT_ALIAS,
) : SecretCipher {

    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }

    // KMK -->
    /**
     * Where the Keystore key backing this cipher lives. Resolved without creating
     * the key: [KeystoreBacking.SOFTWARE] means an existing key that is not
     * hardware-backed, [KeystoreBacking.UNKNOWN] means there is no key yet or it
     * could not be inspected.
     */
    val keyBacking: KeystoreBacking
        get() {
            val key = existingKey() ?: return KeystoreBacking.UNKNOWN
            return runCatching {
                val keyInfo = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                    .getKeySpec(key, KeyInfo::class.java) as KeyInfo
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    KeystoreBacking.fromSecurityLevel(keyInfo.securityLevel)
                } else {
                    @Suppress("DEPRECATION")
                    KeystoreBacking.fromInsideSecureHardware(keyInfo.isInsideSecureHardware)
                }
            }.getOrDefault(KeystoreBacking.UNKNOWN)
        }
    // KMK <--

    override fun encrypt(plaintext: ByteArray): String =
        AesGcmSecretCipher(getOrCreateKey()).encrypt(plaintext)

    override fun decrypt(envelope: String): ByteArray {
        val key = existingKey() ?: error("Android Keystore key '$alias' is missing")
        return AesGcmSecretCipher(key).decrypt(envelope)
    }

    private fun existingKey(): SecretKey? =
        (keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.secretKey

    private fun getOrCreateKey(): SecretKey {
        existingKey()?.let { return it }
        synchronized(this) {
            existingKey()?.let { return it }
            return generateKey()
        }
    }

    private fun generateKey(): SecretKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generateStrongBoxKey()
            } catch (_: Exception) {
                // The device has no usable secure element; fall back to TEE-backed Keystore.
                runCatching { keyStore.deleteEntry(alias) }
            }
        }
        return generateKey(keySpecBuilder().build())
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun generateStrongBoxKey(): SecretKey =
        generateKey(keySpecBuilder().setIsStrongBoxBacked(true).build())

    private fun keySpecBuilder(): KeyGenParameterSpec.Builder =
        KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(KEY_SIZE_BITS)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)

    private fun generateKey(spec: KeyGenParameterSpec): SecretKey =
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            .apply { init(spec) }
            .generateKey()

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_SIZE_BITS = 256
        const val DEFAULT_ALIAS = "shiori_root_key_kek"
    }
}

// KMK -->
enum class KeystoreBacking {
    HARDWARE,
    SOFTWARE,
    UNKNOWN,
    ;

    companion object {
        // KeyProperties.SECURITY_LEVEL_* values, kept as plain ints so the
        // classification can be unit-tested on the JVM.
        private const val SECURITY_LEVEL_SOFTWARE = 0
        private const val SECURITY_LEVEL_TRUSTED_ENVIRONMENT = 1
        private const val SECURITY_LEVEL_STRONGBOX = 2

        fun fromSecurityLevel(securityLevel: Int): KeystoreBacking = when (securityLevel) {
            SECURITY_LEVEL_TRUSTED_ENVIRONMENT, SECURITY_LEVEL_STRONGBOX -> HARDWARE
            SECURITY_LEVEL_SOFTWARE -> SOFTWARE
            else -> UNKNOWN
        }

        fun fromInsideSecureHardware(insideSecureHardware: Boolean): KeystoreBacking =
            if (insideSecureHardware) HARDWARE else SOFTWARE
    }
}
// KMK <--
