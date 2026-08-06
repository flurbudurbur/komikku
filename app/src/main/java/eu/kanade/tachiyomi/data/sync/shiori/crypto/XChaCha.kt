package eu.kanade.tachiyomi.data.sync.shiori.crypto

import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter

/**
 * XChaCha20-Poly1305 AEAD (draft-irtf-cfrg-xchacha), built from
 * BouncyCastle's standard RFC 8439 ChaCha20-Poly1305 primitive plus a
 * hand-written HChaCha20 subkey-derivation step — BC has no
 * XChaCha20Poly1305 class of its own.
 *
 * Construction (matches the Rust `chacha20poly1305::XChaCha20Poly1305`
 * type this must interop with, per shiori-rs/docs/03-crypto.md#payload-encryption):
 *  1. subkey = HChaCha20(key, nonce[0..16))
 *  2. inner AEAD nonce = 4 zero bytes ++ nonce[16..24)  (12 bytes)
 *  3. run standard ChaCha20-Poly1305 with (subkey, inner nonce, aad)
 *
 * [hChaCha20] is verified against the published test vector in
 * draft-irtf-cfrg-xchacha Appendix A.2.
 */
object XChaCha {
    const val KEY_SIZE = 32
    const val NONCE_SIZE = 24
    const val TAG_SIZE = 16

    fun seal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        require(key.size == KEY_SIZE) { "key must be $KEY_SIZE bytes" }
        require(nonce.size == NONCE_SIZE) { "nonce must be $NONCE_SIZE bytes" }
        return process(key, nonce, aad, plaintext, forEncryption = true)
    }

    /**
     * @throws org.bouncycastle.crypto.InvalidCipherTextException if the AEAD
     * tag does not verify (wrong key, or the ciphertext was tampered with).
     */
    fun open(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
        require(key.size == KEY_SIZE) { "key must be $KEY_SIZE bytes" }
        require(nonce.size == NONCE_SIZE) { "nonce must be $NONCE_SIZE bytes" }
        return process(key, nonce, aad, ciphertext, forEncryption = false)
    }

    private fun process(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        input: ByteArray,
        forEncryption: Boolean,
    ): ByteArray {
        val subkey = hChaCha20(key, nonce.copyOfRange(0, 16))
        val innerNonce = ByteArray(12)
        nonce.copyInto(innerNonce, destinationOffset = 4, startIndex = 16, endIndex = 24)

        val cipher = ChaCha20Poly1305()
        cipher.init(forEncryption, AEADParameters(KeyParameter(subkey), TAG_SIZE * 8, innerNonce, aad))
        val output = ByteArray(cipher.getOutputSize(input.size))
        var len = cipher.processBytes(input, 0, input.size, output, 0)
        len += cipher.doFinal(output, len)
        return if (len == output.size) output else output.copyOf(len)
    }

    /**
     * HChaCha20: the ChaCha20 block function run for the standard 20
     * rounds (10 double-rounds) with a 16-byte nonce in place of the usual
     * 4-word counter + 3-word nonce, returning words 0-3 and 12-15 with
     * *no* feed-forward addition of the initial state (that omission is
     * what makes it HChaCha rather than a full ChaCha20 keystream block).
     */
    internal fun hChaCha20(key: ByteArray, nonce: ByteArray): ByteArray {
        require(key.size == 32)
        require(nonce.size == 16)

        val s = IntArray(16)
        s[0] = 0x61707865
        s[1] = 0x3320646e
        s[2] = 0x79622d32
        s[3] = 0x6b206574
        for (i in 0 until 8) s[4 + i] = leWord(key, i * 4)
        for (i in 0 until 4) s[12 + i] = leWord(nonce, i * 4)

        repeat(10) {
            quarterRound(s, 0, 4, 8, 12)
            quarterRound(s, 1, 5, 9, 13)
            quarterRound(s, 2, 6, 10, 14)
            quarterRound(s, 3, 7, 11, 15)
            quarterRound(s, 0, 5, 10, 15)
            quarterRound(s, 1, 6, 11, 12)
            quarterRound(s, 2, 7, 8, 13)
            quarterRound(s, 3, 4, 9, 14)
        }

        val out = ByteArray(32)
        val idx = intArrayOf(0, 1, 2, 3, 12, 13, 14, 15)
        for (i in idx.indices) putLeWord(out, i * 4, s[idx[i]])
        return out
    }

    private fun quarterRound(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]
        s[d] = Integer.rotateLeft(s[d] xor s[a], 16)
        s[c] += s[d]
        s[b] = Integer.rotateLeft(s[b] xor s[c], 12)
        s[a] += s[b]
        s[d] = Integer.rotateLeft(s[d] xor s[a], 8)
        s[c] += s[d]
        s[b] = Integer.rotateLeft(s[b] xor s[c], 7)
    }

    private fun leWord(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or
            ((b[off + 1].toInt() and 0xff) shl 8) or
            ((b[off + 2].toInt() and 0xff) shl 16) or
            ((b[off + 3].toInt() and 0xff) shl 24)

    private fun putLeWord(out: ByteArray, off: Int, w: Int) {
        out[off] = w.toByte()
        out[off + 1] = (w ushr 8).toByte()
        out[off + 2] = (w ushr 16).toByte()
        out[off + 3] = (w ushr 24).toByte()
    }
}
