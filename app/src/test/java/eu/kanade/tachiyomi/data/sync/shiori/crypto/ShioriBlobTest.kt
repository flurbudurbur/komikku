package eu.kanade.tachiyomi.data.sync.shiori.crypto

import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.security.SecureRandom

/**
 * Mirrors shiori-core's own `blob.rs` test suite for the
 * compress -> pad -> encrypt pipeline (PLAN.md item 1). Round-trip and
 * property tests only — no fixed ciphertext vector is committed upstream
 * (nonces are random per encryption by design), so cross-implementation
 * confidence for the AEAD layer itself comes from [XChaChaTest]'s draft
 * vector; this file locks down the blob framing built on top of it.
 */
class ShioriBlobTest {

    private fun randomKey() = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private fun randomNonce() = ByteArray(24).also { SecureRandom().nextBytes(it) }

    @Test
    fun `seal then open round-trips`() {
        val key = randomKey()
        val plaintext = "a Tachiyomi-shaped backup protobuf, in spirit".toByteArray()
        val blob = ShioriBlob.seal(key, randomNonce(), plaintext)
        ShioriBlob.open(key, blob) shouldBe plaintext
    }

    @Test
    fun `seal then open round-trips empty plaintext`() {
        val key = randomKey()
        val blob = ShioriBlob.seal(key, randomNonce(), ByteArray(0))
        ShioriBlob.open(key, blob) shouldBe ByteArray(0)
    }

    @Test
    fun `padded sizes land on 4KiB boundaries`() {
        for (len in listOf(0, 1, 100, 4091, 4092, 4096, 4097, 20_000)) {
            val data = ByteArray(len) { 0x42 }
            val padded = ShioriBlob.pad(data)
            (padded.size % ShioriBlob.PAD_BOUNDARY) shouldBe 0
            ShioriBlob.unpad(padded) shouldBe data
        }
    }

    @Test
    fun `header is exactly HEADER_LEN bytes and starts with SHR1`() {
        val key = randomKey()
        val nonce = randomNonce()
        val blob = ShioriBlob.encrypt(key, nonce, ShioriBlob.pad(ShioriBlob.compress("hi".toByteArray())))
        (blob.size >= ShioriBlob.HEADER_LEN) shouldBe true
        String(blob.copyOfRange(0, 4), Charsets.US_ASCII) shouldBe "SHR1"
        blob[4] shouldBe 1 // format v1
        blob[5] shouldBe 1 // suite XChaCha20-Poly1305
        blob.copyOfRange(6, ShioriBlob.HEADER_LEN) shouldBe nonce
    }

    @Test
    fun `every single-byte header mutation fails decryption`() {
        val key = randomKey()
        val padded = ShioriBlob.pad(ShioriBlob.compress("hello".toByteArray()))
        val blob = ShioriBlob.encrypt(key, randomNonce(), padded)

        for (i in 0 until ShioriBlob.HEADER_LEN) {
            for (delta in listOf(1, 0x80, 0xff)) {
                val mutated = blob.copyOf()
                mutated[i] = (mutated[i].toInt() xor delta).toByte()
                if (mutated[i] == blob[i]) continue
                assertThrows<ShioriBlob.BlobException>("header byte $i mutated by $delta should fail") {
                    ShioriBlob.decrypt(key, mutated)
                }
            }
        }
    }

    @Test
    fun `wrong key fails decryption`() {
        val key = randomKey()
        val otherKey = randomKey()
        val blob = ShioriBlob.seal(key, randomNonce(), "secret".toByteArray())
        assertThrows<ShioriBlob.BlobException> { ShioriBlob.open(otherKey, blob) }
    }

    @Test
    fun `truncated blob is rejected`() {
        val key = randomKey()
        val blob = ShioriBlob.seal(key, randomNonce(), "secret".toByteArray())
        assertThrows<ShioriBlob.BlobException> {
            ShioriBlob.decrypt(key, blob.copyOfRange(0, ShioriBlob.HEADER_LEN - 1))
        }
    }

    @Test
    fun `bad magic is rejected`() {
        val key = randomKey()
        val blob = ShioriBlob.seal(key, randomNonce(), "secret".toByteArray())
        blob[0] = 'X'.code.toByte()
        assertThrows<ShioriBlob.BlobException> { ShioriBlob.decrypt(key, blob) }
    }

    @Test
    fun `compression actually shrinks repetitive data`() {
        val data = ByteArray(10_000) { 'a'.code.toByte() }
        val compressed = ShioriBlob.compress(data)
        (compressed.size < data.size / 5) shouldBe true
        ShioriBlob.decompress(compressed) shouldBe data
    }

    @Test
    fun `same plaintext with different nonces produces different ciphertext`() {
        val key = randomKey()
        val plaintext = "same plaintext".toByteArray()
        val a = ShioriBlob.seal(key, randomNonce(), plaintext)
        val b = ShioriBlob.seal(key, randomNonce(), plaintext)
        a shouldNotBe b
    }
}
