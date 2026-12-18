package eu.kanade.tachiyomi.data.sync.shiori

import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import org.junit.jupiter.api.Test
import java.util.Base64
import javax.crypto.spec.SecretKeySpec

class AesGcmSecretCipherTest {

    private fun key(byte: Byte) = SecretKeySpec(ByteArray(32) { byte }, "AES")

    @Test
    fun `round-trips plaintext through an opaque envelope`() {
        val cipher = AesGcmSecretCipher(key(1))
        val plaintext = "JYSJ2WHHMZJF3ZTTT28R5NK4FHAW9KZ3"

        val envelope = cipher.encrypt(plaintext.toByteArray())

        envelope shouldNotBe plaintext
        envelope shouldNotContain "JYSJ2WHHMZJF3ZTTT28R5NK4FHAW9KZ3"
        cipher.decrypt(envelope).decodeToString() shouldBe plaintext
    }

    @Test
    fun `randomized IV makes repeated encryptions differ`() {
        val cipher = AesGcmSecretCipher(key(1))
        val plaintext = "same secret".toByteArray()

        cipher.encrypt(plaintext) shouldNotBe cipher.encrypt(plaintext)
    }

    @Test
    fun `wrong key cannot decrypt`() {
        val envelope = AesGcmSecretCipher(key(1)).encrypt("secret".toByteArray())

        runCatching { AesGcmSecretCipher(key(2)).decrypt(envelope) }.isFailure.shouldBeTrue()
    }

    @Test
    fun `tampered ciphertext cannot decrypt`() {
        val cipher = AesGcmSecretCipher(key(1))
        val raw = Base64.getUrlDecoder().decode(cipher.encrypt("secret".toByteArray()))
        raw[raw.lastIndex] = (raw[raw.lastIndex].toInt() xor 1).toByte()
        val tampered = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)

        runCatching { cipher.decrypt(tampered) }.isFailure.shouldBeTrue()
    }

    @Test
    fun `malformed and unknown-version envelopes are rejected`() {
        val cipher = AesGcmSecretCipher(key(1))

        runCatching { cipher.decrypt("") }.isFailure.shouldBeTrue()
        runCatching { cipher.decrypt("not base64!") }.isFailure.shouldBeTrue()
        runCatching { cipher.decrypt(Base64.getUrlEncoder().encodeToString(ByteArray(4))) }
            .isFailure.shouldBeTrue()

        val valid = Base64.getUrlDecoder().decode(cipher.encrypt("secret".toByteArray()))
        val wrongVersion = valid.copyOf().apply { this[0] = 99 }
        runCatching {
            cipher.decrypt(Base64.getUrlEncoder().withoutPadding().encodeToString(wrongVersion))
        }.isFailure.shouldBeTrue()
    }
}
