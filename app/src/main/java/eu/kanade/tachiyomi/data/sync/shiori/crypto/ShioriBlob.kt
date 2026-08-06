package eu.kanade.tachiyomi.data.sync.shiori.crypto

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.Deflater
import java.util.zip.Inflater

/**
 * Blob wire format: compress -> pad -> encrypt, and the reverse.
 * Direct transcription of shiori-core's `blob.rs` — see
 * shiori-rs/docs/03-crypto.md#payload-encryption. Everything the server
 * stores is opaque except the 30-byte header.
 */
object ShioriBlob {
    private val MAGIC = byteArrayOf('S'.code.toByte(), 'H'.code.toByte(), 'R'.code.toByte(), '1'.code.toByte())
    private const val FORMAT_V1: Byte = 1
    private const val SUITE_XCHACHA20POLY1305: Byte = 0x01
    const val HEADER_LEN = 4 + 1 + 1 + 24
    const val PAD_BOUNDARY = 4096

    class BlobException(message: String) : Exception(message)

    private fun headerBytes(nonce: ByteArray): ByteArray {
        val out = ByteArray(HEADER_LEN)
        MAGIC.copyInto(out, 0)
        out[4] = FORMAT_V1
        out[5] = SUITE_XCHACHA20POLY1305
        nonce.copyInto(out, 6)
        return out
    }

    /** Parses and validates the header, returning the 24-byte nonce. */
    private fun parseHeaderNonce(blob: ByteArray): ByteArray {
        if (blob.size < HEADER_LEN) throw BlobException("blob shorter than the $HEADER_LEN-byte header")
        if (!blob.copyOfRange(0, 4).contentEquals(MAGIC)) throw BlobException("bad magic bytes")
        if (blob[4] != FORMAT_V1) throw BlobException("unsupported blob format version ${blob[4]}")
        if (blob[5] != SUITE_XCHACHA20POLY1305) throw BlobException("unsupported AEAD suite ${blob[5]}")
        return blob.copyOfRange(6, HEADER_LEN)
    }

    /**
     * Encrypt already-compressed-and-padded plaintext into the full wire
     * format. [nonce] must be fresh random 24 bytes per call.
     */
    fun encrypt(dataKey: ByteArray, nonce: ByteArray, paddedPlaintext: ByteArray): ByteArray {
        val header = headerBytes(nonce)
        val ciphertext = XChaCha.seal(dataKey, nonce, header, paddedPlaintext)
        return header + ciphertext
    }

    /** Decrypt and authenticate the full wire format back to padded plaintext. */
    fun decrypt(dataKey: ByteArray, blob: ByteArray): ByteArray {
        val nonce = parseHeaderNonce(blob)
        val header = blob.copyOfRange(0, HEADER_LEN)
        val ciphertext = blob.copyOfRange(HEADER_LEN, blob.size)
        return try {
            XChaCha.open(dataKey, nonce, header, ciphertext)
        } catch (e: Exception) {
            throw BlobException("AEAD authentication failed (wrong key, or the blob was tampered with)")
        }
    }

    /**
     * Prefix with a 4-byte little-endian length, then zero-pad to the next
     * 4 KiB boundary. Order matters: this must run *after* compression, so
     * padding masks the compressed size, not the raw size.
     */
    fun pad(data: ByteArray): ByteArray {
        val unpaddedLen = 4 + data.size
        val paddedLen = ((unpaddedLen + PAD_BOUNDARY - 1) / PAD_BOUNDARY).coerceAtLeast(1) * PAD_BOUNDARY
        val out = ByteArray(paddedLen)
        ByteBuffer.wrap(out, 0, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(data.size)
        data.copyInto(out, 4)
        return out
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
    fun compress(data: ByteArray): ByteArray {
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

    fun decompress(data: ByteArray): ByteArray {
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

    /** The full client-side pipeline: compress, then pad, then encrypt. */
    fun seal(dataKey: ByteArray, nonce: ByteArray, plaintext: ByteArray): ByteArray {
        val compressed = compress(plaintext)
        val padded = pad(compressed)
        return encrypt(dataKey, nonce, padded)
    }

    /**
     * The full client-side pipeline in reverse: decrypt (verifying the
     * AEAD tag), unpad, decompress. Never trust a blob's contents before
     * this returns successfully.
     */
    fun open(dataKey: ByteArray, blob: ByteArray): ByteArray {
        val padded = decrypt(dataKey, blob)
        val compressed = unpad(padded)
        return decompress(compressed)
    }
}
