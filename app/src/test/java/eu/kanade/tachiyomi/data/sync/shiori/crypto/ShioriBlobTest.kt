package eu.kanade.tachiyomi.data.sync.shiori.crypto

import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.security.SecureRandom

/**
 * Mirrors shiori-core's own `blob.rs` test suite for the
 * compress -> pad -> encrypt pipeline (PLAN.md item 1). Round-trip and
 * property tests plus the committed v2 interop fixture
 * (`src/test/resources/shiori/v2.json`, generated from shiori's v2 branch)
 * cover both directions of zstd and AEAD interop.
 */
// KMK -->
class ShioriBlobTest {

    private fun randomKey() = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private fun randomNonce() = ByteArray(24).also { SecureRandom().nextBytes(it) }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun sealV1(dataKey: ByteArray, nonce: ByteArray, plaintext: ByteArray, legacyPadding: Boolean = false): ByteArray {
        val compressed = ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZLIB)
        val padded = if (legacyPadding) {
            val out = ByteArray(ShioriBlob.PAD_BOUNDARY)
            java.nio.ByteBuffer.wrap(out, 0, 4).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(compressed.size)
            compressed.copyInto(out, 4)
            out
        } else {
            ShioriBlob.pad(compressed)
        }
        val header = ByteArray(ShioriBlob.HEADER_LEN_V1)
        "SHR1".toByteArray(Charsets.US_ASCII).copyInto(header, 0)
        header[4] = ShioriBlob.FORMAT_V1
        header[5] = ShioriBlob.SUITE_XCHACHA20POLY1305
        nonce.copyInto(header, 6)
        return header + XChaCha.seal(dataKey, nonce, header, padded)
    }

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
    fun `padded sizes follow bucket boundaries`() {
        for ((len, expectedBoundary) in listOf(
            0 to 256,
            1 to 256,
            251 to 256,
            252 to 256,
            253 to 256,
            4092 to 256,
            4093 to 512,
            65_532 to 512,
            65_533 to 4096,
            200_000 to 4096,
        )) {
            val data = ByteArray(len) { 0x42 }
            val unpaddedLen = 4 + len
            ShioriBlob.padBoundary(unpaddedLen) shouldBe expectedBoundary
            val padded = ShioriBlob.padBuckets(data)
            (padded.size % expectedBoundary) shouldBe 0
            (padded.size >= unpaddedLen) shouldBe true
            (padded.size - unpaddedLen < expectedBoundary) shouldBe true
            ShioriBlob.unpad(padded) shouldBe data
        }
    }

    @Test
    fun `padme padded lengths match the published values`() {
        for ((unpadded, expected) in listOf(
            4 to 256,
            255 to 256,
            256 to 256,
            257 to 272,
            274 to 288,
            512 to 512,
            1024 to 1024,
            1025 to 1088,
        )) {
            ShioriBlob.padmePaddedLen(unpadded) shouldBe expected
        }

        for (len in listOf(0, 251, 252, 253, 270, 508, 1020, 1021)) {
            val data = ByteArray(len) { 0x42 }
            val padded = ShioriBlob.pad(data)
            padded.size shouldBe ShioriBlob.padmePaddedLen(4 + len)
            ShioriBlob.unpad(padded) shouldBe data
        }
    }

    @Test
    fun `padme overhead stays at or below six percent`() {
        for (unpadded in 256..200_000) {
            val padded = ShioriBlob.padmePaddedLen(unpadded)
            (padded >= unpadded) shouldBe true
            ((padded - unpadded) * 16 <= unpadded) shouldBe true
        }
        for (unpadded in listOf(1 shl 20, (1 shl 24) + 1)) {
            val padded = ShioriBlob.padmePaddedLen(unpadded)
            (padded >= unpadded) shouldBe true
            ((padded.toLong() - unpadded) * 16 <= unpadded) shouldBe true
        }
    }

    @Test
    fun `padding setting dispatches between Padme buckets and fixed size`() {
        val data = ByteArray(253) { 0x42 }
        ShioriBlob.padForSetting(data, ShioriBlob.PADDING_PADME).size shouldBe 272
        ShioriBlob.padForSetting(data, ShioriBlob.PADDING_BUCKETS).size shouldBe 512
        ShioriBlob.padForSetting(data, 64 * 1024).size shouldBe
            64 * 1024 - ShioriBlob.HEADER_LEN_V2 - ShioriBlob.AEAD_TAG_LEN
        ShioriBlob.padForSetting(data, 0) shouldBe ShioriBlob.pad(data)
        ShioriBlob.padForSetting(data, -1) shouldBe ShioriBlob.padBuckets(data)
    }

    @Test
    fun `unpad accepts legacy 4KiB envelope`() {
        val data = "sealed before adaptive buckets".toByteArray()
        val padded = ByteArray(ShioriBlob.PAD_BOUNDARY)
        java.nio.ByteBuffer.wrap(padded, 0, 4).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(data.size)
        data.copyInto(padded, 4)
        ShioriBlob.unpad(padded) shouldBe data
    }

    @Test
    fun `header is 31 bytes, format 2, zstd codec, and starts with SHR1`() {
        val key = randomKey()
        val nonce = randomNonce()
        val blob = ShioriBlob.seal(key, nonce, "hi".toByteArray())
        (blob.size >= ShioriBlob.HEADER_LEN_V2) shouldBe true
        String(blob.copyOfRange(0, 4), Charsets.US_ASCII) shouldBe "SHR1"
        blob[4] shouldBe ShioriBlob.FORMAT_V2
        blob[5] shouldBe ShioriBlob.SUITE_XCHACHA20POLY1305
        blob[6] shouldBe ShioriBlob.CODEC_ZSTD
        blob.copyOfRange(7, ShioriBlob.HEADER_LEN_V2) shouldBe nonce
    }

    @Test
    fun `every single-byte header mutation fails decryption`() {
        val key = randomKey()
        val blob = ShioriBlob.seal(key, randomNonce(), "hello".toByteArray())

        for (i in 0 until ShioriBlob.HEADER_LEN_V2) {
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
    fun `codec byte swap and unknown codec fail`() {
        val key = randomKey()
        val blob = ShioriBlob.seal(key, randomNonce(), "codec byte is AAD".toByteArray())
        blob[6] shouldBe ShioriBlob.CODEC_ZSTD

        val swapped = blob.copyOf()
        swapped[6] = ShioriBlob.CODEC_ZLIB
        assertThrows<ShioriBlob.BlobException> { ShioriBlob.decrypt(key, swapped) }

        val unknown = blob.copyOf()
        unknown[6] = 0x7f
        val error = assertThrows<ShioriBlob.BlobException> { ShioriBlob.decrypt(key, unknown) }
        error.message shouldBe "unsupported compression codec 127"
    }

    @Test
    fun `v1 blob still opens with implicit zlib`() {
        val key = randomKey()
        val plaintext = "a format-1 zlib blob that predates the codec byte".toByteArray()
        val blob = sealV1(key, randomNonce(), plaintext)
        blob[4] shouldBe ShioriBlob.FORMAT_V1
        ShioriBlob.open(key, blob) shouldBe plaintext
    }

    @Test
    fun `v1 blob with repetitive data and legacy padding still opens`() {
        val key = randomKey()
        val plaintext = ByteArray(50_000) { 'z'.code.toByte() }
        val blob = sealV1(key, randomNonce(), plaintext, legacyPadding = true)
        ShioriBlob.open(key, blob) shouldBe plaintext
    }

    @Test
    fun `v2 blob with zlib codec round-trips`() {
        val key = randomKey()
        val nonce = randomNonce()
        val plaintext = "explicit codec, not inferred from the format byte".toByteArray()
        val compressed = ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZLIB)
        val padded = ShioriBlob.pad(compressed)
        val blob = ShioriBlob.encrypt(key, nonce, ShioriBlob.CODEC_ZLIB, padded)
        blob[4] shouldBe ShioriBlob.FORMAT_V2
        blob[6] shouldBe ShioriBlob.CODEC_ZLIB
        ShioriBlob.open(key, blob) shouldBe plaintext
    }

    @Test
    fun `v2 small blob lands on small boundary and shrinks repetitive data`() {
        val key = randomKey()
        val plaintext = ByteArray(10_000) { 'a'.code.toByte() }
        val blob = ShioriBlob.seal(key, randomNonce(), plaintext)

        val ciphertextLen = blob.size - ShioriBlob.HEADER_LEN_V2
        val paddedLen = ciphertextLen - 16
        (paddedLen % 256) shouldBe 0
        paddedLen shouldBe 256
        (paddedLen < plaintext.size) shouldBe true
        ShioriBlob.open(key, blob) shouldBe plaintext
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
            ShioriBlob.decrypt(key, blob.copyOfRange(0, ShioriBlob.HEADER_LEN_V2 - 1))
        }
        assertThrows<ShioriBlob.BlobException> {
            ShioriBlob.decrypt(key, blob.copyOfRange(0, ShioriBlob.HEADER_LEN_V1 - 1))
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
    fun `zstd compression actually shrinks repetitive data`() {
        val data = ByteArray(10_000) { 'a'.code.toByte() }
        val compressed = ShioriBlob.compress(data, ShioriBlob.CODEC_ZSTD)
        (compressed.size < data.size / 5) shouldBe true
        ShioriBlob.decompress(compressed, ShioriBlob.CODEC_ZSTD) shouldBe data
    }

    @Test
    fun `same plaintext with different nonces produces different ciphertext`() {
        val key = randomKey()
        val plaintext = "same plaintext".toByteArray()
        val a = ShioriBlob.seal(key, randomNonce(), plaintext)
        val b = ShioriBlob.seal(key, randomNonce(), plaintext)
        a shouldNotBe b
    }

    @Test
    fun `fixed-size padding produces exactly the requested full blob size`() {
        val key = randomKey()
        for (fixedBlobSize in listOf(64 * 1024, 256 * 1024)) {
            val plaintext = "a library backup small enough for a fixed blob".toByteArray()
            val nonce = randomNonce()
            val blob = ShioriBlob.seal(key, nonce, plaintext, fixedBlobSize)
            blob.size shouldBe fixedBlobSize
            ShioriBlob.open(key, blob) shouldBe plaintext

            val padded = ShioriBlob.decrypt(key, blob)
            padded.size shouldBe fixedBlobSize - ShioriBlob.HEADER_LEN_V2 - ShioriBlob.AEAD_TAG_LEN
            ShioriBlob.unpad(padded) shouldBe ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZSTD)
        }
    }

    @Test
    fun `fixed-size padding accepts the tightest fitting blob`() {
        val data = ByteArray(128) { 0x42 }
        val exact = ShioriBlob.HEADER_LEN_V2 + ShioriBlob.AEAD_TAG_LEN + 4 + data.size
        val padded = ShioriBlob.padForBlobSize(data, exact)
        padded.size shouldBe 4 + data.size
        ShioriBlob.unpad(padded) shouldBe data
    }

    @Test
    fun `fixed-size padding rejects data that does not fit`() {
        val data = ByteArray(1024) { 0x42 }
        val error = assertThrows<ShioriBlob.BlobException> {
            ShioriBlob.padForBlobSize(data, 256)
        }
        error.message.orEmpty() shouldContain "does not fit a fixed 256-byte blob"
    }

    @Test
    fun `zero fixed size falls back to default Padme padding`() {
        val data = ByteArray(1024) { 0x42 }
        ShioriBlob.padForBlobSize(data, 0) shouldBe ShioriBlob.pad(data)
        ShioriBlob.padForBlobSize(data, 0).size shouldBe ShioriBlob.padmePaddedLen(4 + data.size)
    }

    @Test
    fun `default seal uses Padme padding`() {
        val key = randomKey()
        val nonce = randomNonce()
        val plaintext = ByteArray(300).also { SecureRandom().nextBytes(it) }
        val compressed = ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZSTD)
        val expectedPaddedLen = ShioriBlob.padmePaddedLen(4 + compressed.size)
        expectedPaddedLen shouldNotBe ShioriBlob.padBuckets(compressed).size

        val blob = ShioriBlob.seal(key, nonce, plaintext)
        blob.size shouldBe ShioriBlob.HEADER_LEN_V2 + ShioriBlob.AEAD_TAG_LEN + expectedPaddedLen
        ShioriBlob.open(key, blob) shouldBe plaintext
    }

    @Test
    fun `interop fixture from shiori v2 opens and zstd matches both directions`() {
        val json = Json.parseToJsonElement(
            javaClass.classLoader!!.getResourceAsStream("shiori/v2.json")!!.bufferedReader().readText(),
        ).jsonObject

        fun hexField(name: String) = hexToBytes(json[name]!!.jsonPrimitive.content)
        val key = hexField("data_key_hex")
        val nonce = hexField("nonce_hex")
        val line = hexField("plaintext_line_hex")
        val repeats = json["plaintext_repeats"]!!.jsonPrimitive.int
        val plaintext = ByteArray(line.size * repeats)
        for (i in 0 until repeats) line.copyInto(plaintext, i * line.size)

        val rustZstd = hexField("zstd_compressed_hex")
        val rustBlob = hexField("sealed_blob_hex")
        val kotlinZstd = hexField("kotlin_zstd_hex")

        ShioriBlob.decompress(rustZstd, ShioriBlob.CODEC_ZSTD) shouldBe plaintext
        rustBlob[4] shouldBe ShioriBlob.FORMAT_V2
        rustBlob[6] shouldBe ShioriBlob.CODEC_ZSTD
        rustBlob.copyOfRange(7, ShioriBlob.HEADER_LEN_V2) shouldBe nonce
        ShioriBlob.unpad(ShioriBlob.decrypt(key, rustBlob)) shouldBe rustZstd
        ShioriBlob.open(key, rustBlob) shouldBe plaintext

        // zstd-kmp's level-3 frame matches shiori's Rust zstd frame byte for byte.
        ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZSTD) shouldBe kotlinZstd
        ShioriBlob.decompress(kotlinZstd, ShioriBlob.CODEC_ZSTD) shouldBe plaintext
    }
}
// KMK <--
