package eu.kanade.tachiyomi.data.sync.shiori.crypto

import com.squareup.zstd.okio.zstdCompress
import com.squareup.zstd.okio.zstdDecompress
import okio.Buffer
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
    const val AEAD_TAG_LEN = 16
    const val PADDING_PADME = 0
    const val PADDING_BUCKETS = -1

    private const val PAD_BOUNDARY_SMALL = 256
    private const val PAD_BOUNDARY_MEDIUM = 512
    private const val PAD_SMALL_MAX = 4 * 1024
    private const val PAD_MEDIUM_MAX = 64 * 1024
    private const val PADME_MIN_LEN = 256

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
     * Padmé padded length for an unpadded envelope of [unpaddedLen] bytes:
     * clamped to at least 256, rounded up to a multiple of 2^(E-S), where
     * E = floor(log2 L) and S = floor(log2 E) + 1.
     */
    fun padmePaddedLen(unpaddedLen: Int): Int {
        val len = unpaddedLen.coerceAtLeast(PADME_MIN_LEN)
        val e = 31 - Integer.numberOfLeadingZeros(len)
        val s = 31 - Integer.numberOfLeadingZeros(e) + 1
        val multiple = 1 shl (e - s)
        return ((len + multiple - 1) / multiple) * multiple
    }

    private fun envelope(data: ByteArray, paddedLen: Int): ByteArray {
        val out = ByteArray(paddedLen)
        ByteBuffer.wrap(out, 0, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(data.size)
        data.copyInto(out, 4)
        return out
    }

    /**
     * Prefix with a 4-byte little-endian length, then zero-pad. Order matters:
     * this must run *after* compression, so padding masks the compressed size,
     * not the raw size. A positive [fixedPaddedSize] pads the envelope to
     * exactly that many bytes; zero uses Padmé padding.
     */
    fun pad(data: ByteArray, fixedPaddedSize: Int = 0): ByteArray {
        val unpaddedLen = 4 + data.size
        val paddedLen = if (fixedPaddedSize > 0) {
            if (unpaddedLen > fixedPaddedSize) {
                throw BlobException("padding target $fixedPaddedSize bytes is shorter than the $unpaddedLen-byte envelope")
            }
            fixedPaddedSize
        } else {
            padmePaddedLen(unpaddedLen)
        }
        return envelope(data, paddedLen)
    }

    /** Pad to the legacy adaptive size buckets. */
    fun padBuckets(data: ByteArray): ByteArray {
        val unpaddedLen = 4 + data.size
        val boundary = padBoundary(unpaddedLen)
        val paddedLen = ((unpaddedLen + boundary - 1) / boundary).coerceAtLeast(1) * boundary
        return envelope(data, paddedLen)
    }

    /**
     * Pad the compressed envelope so the full wire blob (header + ciphertext
     * + Poly1305 tag) is exactly [fixedBlobSize] bytes. Zero falls back to
     * the default Padmé padding.
     */
    fun padForBlobSize(data: ByteArray, fixedBlobSize: Int): ByteArray {
        if (fixedBlobSize == 0) return pad(data)
        val paddedSize = fixedBlobSize - HEADER_LEN_V2 - AEAD_TAG_LEN
        if (paddedSize < 4 + data.size) {
            throw BlobException(
                "compressed data (${data.size} bytes) does not fit a fixed $fixedBlobSize-byte blob; " +
                    "choose a larger fixed padding size or Padmé / adaptive size buckets in settings",
            )
        }
        return pad(data, paddedSize)
    }

    /**
     * Apply a stored padding preference: 0 uses Padmé, -1 uses adaptive size
     * buckets, positive values are a fixed full wire blob size.
     */
    fun padForSetting(data: ByteArray, paddingSize: Int): ByteArray = when {
        paddingSize <= PADDING_BUCKETS -> padBuckets(data)
        paddingSize == PADDING_PADME -> pad(data)
        else -> padForBlobSize(data, paddingSize)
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

    // OkioZstd uses libzstd's default compression level, which is 3 — the same
    // level shiori-core's ZSTD_LEVEL pins.
    private fun zstdCompress(data: ByteArray): ByteArray {
        val out = Buffer()
        val input = Buffer().write(data)
        try {
            out.zstdCompress().use { sink -> sink.write(input, data.size.toLong()) }
        } catch (e: Exception) {
            throw BlobException("compression failed")
        }
        return out.readByteArray()
    }

    private fun zstdDecompress(data: ByteArray): ByteArray {
        return try {
            val out = Buffer()
            Buffer().write(data).zstdDecompress().use { source ->
                var read = source.read(out, 8192)
                while (read != -1L) {
                    read = source.read(out, 8192)
                }
            }
            out.readByteArray()
        } catch (e: Exception) {
            throw BlobException("decompression failed")
        }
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
    fun seal(dataKey: ByteArray, nonce: ByteArray, plaintext: ByteArray, paddingSize: Int = 0): ByteArray {
        val compressed = compress(plaintext, CODEC_ZSTD)
        val padded = padForSetting(compressed, paddingSize)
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
