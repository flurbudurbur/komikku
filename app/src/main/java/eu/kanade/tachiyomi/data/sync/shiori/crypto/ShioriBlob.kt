package eu.kanade.tachiyomi.data.sync.shiori.crypto

import io.airlift.compress.zstd.ZstdInputStream
import io.airlift.compress.zstd.ZstdOutputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.Deflater
import java.util.zip.Inflater

/**
 * Blob wire format: compress -> pad -> encrypt, and the reverse.
 * Direct transcription of shiori-core's `blob.rs` — see
 * shiori-rs/docs/03-crypto.md#payload-encryption. Everything the server
 * stores is opaque except the 30- or 31-byte header.
 */
object ShioriBlob {
    // KMK -->
    private val MAGIC = byteArrayOf('S'.code.toByte(), 'H'.code.toByte(), 'R'.code.toByte(), '1'.code.toByte())
    const val FORMAT_V1: Byte = 1
    const val FORMAT_V2: Byte = 2
    const val SUITE_XCHACHA20POLY1305: Byte = 0x01
    const val CODEC_ZLIB: Byte = 0x01
    const val CODEC_ZSTD: Byte = 0x02
    const val HEADER_LEN_V1 = 4 + 1 + 1 + 24
    const val HEADER_LEN_V2 = 4 + 1 + 1 + 1 + 24
    const val HEADER_LEN = HEADER_LEN_V2
    const val PAD_BOUNDARY = 4096

    private const val PAD_BOUNDARY_SMALL = 256
    private const val PAD_BOUNDARY_MEDIUM = 512
    private const val PAD_SMALL_MAX = 4 * 1024
    private const val PAD_MEDIUM_MAX = 64 * 1024

    // io.airlift.compress.zstd's ZstdOutputStream compresses at its default
    // level, which is 3 — the same level shiori-core's ZSTD_LEVEL pins.
    const val ZSTD_LEVEL = 3

    class BlobException(message: String) : Exception(message)

    private data class Header(
        val format: Byte,
        val suite: Byte,
        val codec: Byte,
        val nonce: ByteArray,
        val length: Int,
    )

    private fun headerBytes(codec: Byte, nonce: ByteArray): ByteArray {
        val out = ByteArray(HEADER_LEN_V2)
        MAGIC.copyInto(out, 0)
        out[4] = FORMAT_V2
        out[5] = SUITE_XCHACHA20POLY1305
        out[6] = codec
        nonce.copyInto(out, 7)
        return out
    }

    /** Parses and validates the header; format 1 implies the zlib codec. */
    private fun parseHeader(blob: ByteArray): Header {
        if (blob.size < HEADER_LEN_V1) throw BlobException("blob shorter than the header")
        if (!blob.copyOfRange(0, 4).contentEquals(MAGIC)) throw BlobException("bad magic bytes")
        val format = blob[4]
        val suite = blob[5]
        return when (format) {
            FORMAT_V1 -> {
                if (suite != SUITE_XCHACHA20POLY1305) {
                    throw BlobException("unsupported AEAD suite ${suite.toStringUnsigned()}")
                }
                Header(
                    format = format,
                    suite = suite,
                    codec = CODEC_ZLIB,
                    nonce = blob.copyOfRange(6, HEADER_LEN_V1),
                    length = HEADER_LEN_V1,
                )
            }
            FORMAT_V2 -> {
                if (blob.size < HEADER_LEN_V2) throw BlobException("blob shorter than the header")
                if (suite != SUITE_XCHACHA20POLY1305) {
                    throw BlobException("unsupported AEAD suite ${suite.toStringUnsigned()}")
                }
                val codec = blob[6]
                if (codec != CODEC_ZLIB && codec != CODEC_ZSTD) {
                    throw BlobException("unsupported compression codec ${codec.toStringUnsigned()}")
                }
                Header(
                    format = format,
                    suite = suite,
                    codec = codec,
                    nonce = blob.copyOfRange(7, HEADER_LEN_V2),
                    length = HEADER_LEN_V2,
                )
            }
            else -> throw BlobException("unsupported blob format version ${format.toStringUnsigned()}")
        }
    }

    private fun Byte.toStringUnsigned(): Int = toInt() and 0xff

    /**
     * Encrypt already-compressed-and-padded plaintext into a format-2 blob.
     * [nonce] must be fresh random 24 bytes per call.
     */
    fun encrypt(dataKey: ByteArray, nonce: ByteArray, codec: Byte, paddedPlaintext: ByteArray): ByteArray {
        if (codec != CODEC_ZLIB && codec != CODEC_ZSTD) {
            throw BlobException("unsupported compression codec ${codec.toStringUnsigned()}")
        }
        val header = headerBytes(codec, nonce)
        val ciphertext = XChaCha.seal(dataKey, nonce, header, paddedPlaintext)
        return header + ciphertext
    }

    /** Decrypt and authenticate the full wire format back to padded plaintext. */
    fun decrypt(dataKey: ByteArray, blob: ByteArray): ByteArray = decryptWithHeader(dataKey, blob).second

    private fun decryptWithHeader(dataKey: ByteArray, blob: ByteArray): Pair<Header, ByteArray> {
        val header = parseHeader(blob)
        val headerBytes = blob.copyOfRange(0, header.length)
        val ciphertext = blob.copyOfRange(header.length, blob.size)
        val plaintext = try {
            XChaCha.open(dataKey, header.nonce, headerBytes, ciphertext)
        } catch (e: Exception) {
            throw BlobException("AEAD authentication failed (wrong key, or the blob was tampered with)")
        }
        return header to plaintext
    }

    /**
     * Prefix with a 4-byte little-endian length, then zero-pad to the adaptive
     * bucket boundary. Order matters: this must run *after* compression, so
     * padding masks the compressed size, not the raw size.
     */
    fun pad(data: ByteArray): ByteArray {
        val unpaddedLen = 4 + data.size
        val boundary = padBoundary(unpaddedLen)
        val paddedLen = ((unpaddedLen + boundary - 1) / boundary).coerceAtLeast(1) * boundary
        val out = ByteArray(paddedLen)
        ByteBuffer.wrap(out, 0, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(data.size)
        data.copyInto(out, 4)
        return out
    }

    /** Boundary for an envelope of [unpaddedLen] bytes: 256 B up to 4 KiB, 512 B up to 64 KiB, 4 KiB above. */
    internal fun padBoundary(unpaddedLen: Int): Int = when {
        unpaddedLen <= PAD_SMALL_MAX -> PAD_BOUNDARY_SMALL
        unpaddedLen <= PAD_MEDIUM_MAX -> PAD_BOUNDARY_MEDIUM
        else -> PAD_BOUNDARY
    }

    fun unpad(padded: ByteArray): ByteArray {
        if (padded.size < 4) throw BlobException("padding envelope is corrupt")
        val len = ByteBuffer.wrap(padded, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        if (len < 0 || 4 + len > padded.size) throw BlobException("padding envelope is corrupt")
        return padded.copyOfRange(4, 4 + len)
    }

    /**
     * zlib (RFC 1950) — matches Rust's `flate2::{read::ZlibEncoder,...}`,
     * *not* raw deflate and *not* gzip. [Deflater]'s default constructor
     * (no `nowrap`) already produces zlib framing.
     */
    private fun zlibCompress(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION)
        deflater.setInput(data)
        deflater.finish()
        val out = ByteArrayOutputStream(data.size)
        val buf = ByteArray(4096)
        while (!deflater.finished()) {
            val n = deflater.deflate(buf)
            out.write(buf, 0, n)
        }
        deflater.end()
        return out.toByteArray()
    }

    private fun zlibDecompress(data: ByteArray): ByteArray {
        val inflater = Inflater()
        inflater.setInput(data)
        val out = ByteArrayOutputStream(data.size * 2)
        val buf = ByteArray(4096)
        try {
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n == 0 && inflater.needsInput()) break
                out.write(buf, 0, n)
            }
        } catch (e: Exception) {
            throw BlobException("decompression failed")
        } finally {
            inflater.end()
        }
        return out.toByteArray()
    }

    private fun zstdCompress(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        try {
            ZstdOutputStream(out).use { it.write(data) }
        } catch (e: Exception) {
            throw BlobException("compression failed")
        }
        return out.toByteArray()
    }

    private fun zstdDecompress(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        try {
            ZstdInputStream(ByteArrayInputStream(data)).use { input ->
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n > 0) out.write(buf, 0, n)
                }
            }
        } catch (e: Exception) {
            throw BlobException("decompression failed")
        }
        return out.toByteArray()
    }

    fun compress(data: ByteArray, codec: Byte = CODEC_ZLIB): ByteArray = when (codec) {
        CODEC_ZLIB -> zlibCompress(data)
        CODEC_ZSTD -> zstdCompress(data)
        else -> throw BlobException("unsupported compression codec ${codec.toStringUnsigned()}")
    }

    fun decompress(data: ByteArray, codec: Byte = CODEC_ZLIB): ByteArray = when (codec) {
        CODEC_ZLIB -> zlibDecompress(data)
        CODEC_ZSTD -> zstdDecompress(data)
        else -> throw BlobException("unsupported compression codec ${codec.toStringUnsigned()}")
    }

    /** The full client-side pipeline: zstd compress, then pad, then encrypt as format 2. */
    fun seal(dataKey: ByteArray, nonce: ByteArray, plaintext: ByteArray): ByteArray {
        val compressed = compress(plaintext, CODEC_ZSTD)
        val padded = pad(compressed)
        return encrypt(dataKey, nonce, CODEC_ZSTD, padded)
    }

    /**
     * The full client-side pipeline in reverse: decrypt (verifying the
     * AEAD tag), unpad, decompress with the codec named in the header.
     * Format 1 blobs remain readable and use zlib. Never trust a blob's
     * contents before this returns successfully.
     */
    fun open(dataKey: ByteArray, blob: ByteArray): ByteArray {
        val (header, padded) = decryptWithHeader(dataKey, blob)
        val compressed = unpad(padded)
        return decompress(compressed, header.codec)
    }
    // KMK <--
}
