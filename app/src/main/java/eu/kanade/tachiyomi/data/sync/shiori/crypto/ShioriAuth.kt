package eu.kanade.tachiyomi.data.sync.shiori.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.nio.charset.StandardCharsets

/**
 * Canonical request string, signing, and signature-header encoding.
 * Direct transcription of shiori-core's `auth.rs` — see
 * shiori-rs/docs/04-api.md#request-authentication. Canonicalization is the
 * #1 source of real-world signature bugs, so this is the *only* place that
 * builds the string — never re-implement this shape ad hoc elsewhere.
 */
object ShioriAuth {
    private const val CONTEXT_LINE = "shiori-request/v1"

    /**
     * `{CONTEXT_LINE}\n{METHOD}\n{PATH}\n{TIMESTAMP}\n{NONCE}\n{SHA256_BODY_HEX}`,
     * lines joined with `\n`, no trailing newline. [path] must be path-only
     * (no host, no query). Empty body hashes to the well-known
     * `e3b0c442...`.
     */
    fun canonicalString(method: String, path: String, timestamp: Long, nonceB64: String, body: ByteArray): String {
        val bodyHash = sha256Hex(body)
        return "$CONTEXT_LINE\n${method.uppercase()}\n$path\n$timestamp\n$nonceB64\n$bodyHash"
    }

    fun sign(
        signingKey: Ed25519PrivateKeyParameters,
        method: String,
        path: String,
        timestamp: Long,
        nonceB64: String,
        body: ByteArray,
    ): ByteArray {
        val message = canonicalString(method, path, timestamp, nonceB64, body).toByteArray(StandardCharsets.UTF_8)
        val signer = Ed25519Signer()
        signer.init(true, signingKey)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    /** Wire encoding of a signature: `v1:` + base64url(no padding) of the raw 64 bytes. */
    fun encodeSignature(signature: ByteArray): String = "v1:${B64.encode(signature)}"

    private fun sha256Hex(data: ByteArray): String {
        val digest = SHA256Digest()
        digest.update(data, 0, data.size)
        val out = ByteArray(digest.digestSize)
        digest.doFinal(out, 0)
        return out.joinToString("") { "%02x".format(it) }
    }
}
