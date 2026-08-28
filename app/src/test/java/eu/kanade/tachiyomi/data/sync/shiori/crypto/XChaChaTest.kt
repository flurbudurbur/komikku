package eu.kanade.tachiyomi.data.sync.shiori.crypto

import io.kotest.matchers.shouldBe
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.util.encoders.Hex
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.security.SecureRandom

/**
 * [HChaCha20][XChaCha.hChaCha20] against the published
 * draft-irtf-cfrg-xchacha test vector, plus AEAD round-trip coverage for
 * [XChaCha]. The code comment on `hChaCha20` claimed this was "checked by
 * hand" — PLAN.md item 1 asks for that to become a real assertion.
 *
 * Vector source: draft-irtf-cfrg-xchacha's HChaCha20 test vector, as
 * vendored in the `chacha20` Rust crate's own test suite
 * (`chacha20-0.9.1/src/xchacha.rs::hchacha20_tests::test_vector`) — the
 * same crate shiori-rs's server uses, so this is a real interop check, not
 * just an internal consistency one.
 */
class XChaChaTest {

    @Test
    fun `hChaCha20 matches the draft-irtf-cfrg-xchacha test vector`() {
        val key = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        val input = Hex.decode("000000090000004a0000000031415927")
        val expected = Hex.decode("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")

        val actual = XChaCha.hChaCha20(key, input)

        Hex.toHexString(actual) shouldBe Hex.toHexString(expected)
    }

    @Test
    fun `seal then open round-trips`() {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val nonce = ByteArray(24).also { SecureRandom().nextBytes(it) }
        val aad = "header".toByteArray()
        val plaintext = "a Tachiyomi-shaped backup protobuf, in spirit".toByteArray()

        val sealed = XChaCha.seal(key, nonce, aad, plaintext)
        val opened = XChaCha.open(key, nonce, aad, sealed)

        opened shouldBe plaintext
    }

    @Test
    fun `wrong key fails authentication`() {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val otherKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val nonce = ByteArray(24).also { SecureRandom().nextBytes(it) }
        val sealed = XChaCha.seal(key, nonce, ByteArray(0), "secret".toByteArray())

        assertThrows<InvalidCipherTextException> { XChaCha.open(otherKey, nonce, ByteArray(0), sealed) }
    }

    @Test
    fun `tampered aad fails authentication`() {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val nonce = ByteArray(24).also { SecureRandom().nextBytes(it) }
        val sealed = XChaCha.seal(key, nonce, "aad-a".toByteArray(), "secret".toByteArray())

        assertThrows<InvalidCipherTextException> { XChaCha.open(key, nonce, "aad-b".toByteArray(), sealed) }
    }

    @Test
    fun `tampered ciphertext fails authentication`() {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val nonce = ByteArray(24).also { SecureRandom().nextBytes(it) }
        val sealed = XChaCha.seal(key, nonce, ByteArray(0), "secret".toByteArray())
        sealed[0] = (sealed[0].toInt() xor 0x01).toByte()

        assertThrows<InvalidCipherTextException> { XChaCha.open(key, nonce, ByteArray(0), sealed) }
    }
}
