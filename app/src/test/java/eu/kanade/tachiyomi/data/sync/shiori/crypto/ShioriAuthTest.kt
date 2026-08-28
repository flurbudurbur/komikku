package eu.kanade.tachiyomi.data.sync.shiori.crypto

import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.jupiter.api.Test
import java.security.SecureRandom

/**
 * Mirrors shiori-core's own `auth.rs` test suite so the Kotlin
 * transcription of the canonical string / signing scheme stays provably in
 * sync with the server (PLAN.md item 1). No cross-language signature
 * vector is committed upstream, so this asserts the same properties the
 * Rust suite does: exact canonical string shape, sign-then-verify round
 * trips (independently verified via BouncyCastle's own [Ed25519Signer] in
 * verify mode, not just [ShioriAuth.sign] trusting itself), and every
 * covered field actually breaking verification when changed.
 */
class ShioriAuthTest {

    private fun signingKey() = RootKey.generate(SecureRandom()).derive().signingKey

    private fun verify(
        publicKey: org.bouncycastle.crypto.params.Ed25519PublicKeyParameters,
        method: String,
        path: String,
        timestamp: Long,
        nonceB64: String,
        body: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val message = ShioriAuth.canonicalString(method, path, timestamp, nonceB64, body).toByteArray(Charsets.UTF_8)
        val verifier = Ed25519Signer()
        verifier.init(false, publicKey)
        verifier.update(message, 0, message.size)
        return verifier.verifySignature(signature)
    }

    @Test
    fun `canonical string has the exact spec shape`() {
        val s = ShioriAuth.canonicalString("get", "/v1/sync", 1, "n", ByteArray(0))
        s shouldBe "shiori-request/v1\nGET\n/v1/sync\n1\nn\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }

    @Test
    fun `empty body hashes to the well-known sha256`() {
        val s = ShioriAuth.canonicalString("GET", "/v1/sync", 1, "n", ByteArray(0))
        s.endsWith("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") shouldBe true
    }

    @Test
    fun `sign then verify round-trips`() {
        val sk = signingKey()
        val pk = sk.generatePublicKey()
        val signature = ShioriAuth.sign(sk, "PUT", "/v1/sync", 1_730_000_000, "3q2-7_pQx8mZk1vN4rT6cA", "{}".toByteArray())
        verify(pk, "PUT", "/v1/sync", 1_730_000_000, "3q2-7_pQx8mZk1vN4rT6cA", "{}".toByteArray(), signature) shouldBe true
    }

    @Test
    fun `changing any covered field breaks verification`() {
        val sk = signingKey()
        val pk = sk.generatePublicKey()
        val method = "PUT"
        val path = "/v1/sync"
        val ts = 1_730_000_000L
        val nonce = "3q2-7_pQx8mZk1vN4rT6cA"
        val body = "{\"a\":1}".toByteArray()
        val signature = ShioriAuth.sign(sk, method, path, ts, nonce, body)

        verify(pk, "POST", path, ts, nonce, body, signature) shouldBe false
        verify(pk, method, "/v1/account", ts, nonce, body, signature) shouldBe false
        verify(pk, method, path, ts + 1, nonce, body, signature) shouldBe false
        verify(pk, method, path, ts, "different-nonce-value", body, signature) shouldBe false
        verify(pk, method, path, ts, nonce, "{\"a\":2}".toByteArray(), signature) shouldBe false
    }

    @Test
    fun `signature wire encoding round-trips`() {
        val sk = signingKey()
        val signature = ShioriAuth.sign(sk, "GET", "/v1/sync", 1, "n", ByteArray(0))
        val encoded = ShioriAuth.encodeSignature(signature)
        encoded.startsWith("v1:") shouldBe true
        val decoded = B64.decode(encoded.removePrefix("v1:"))
        decoded shouldBe signature
    }

    @Test
    fun `method is uppercased in the canonical string`() {
        val lower = ShioriAuth.canonicalString("put", "/v1/sync", 1, "n", ByteArray(0))
        val upper = ShioriAuth.canonicalString("PUT", "/v1/sync", 1, "n", ByteArray(0))
        lower shouldBe upper
    }

    @Test
    fun `different bodies hash differently`() {
        val a = ShioriAuth.canonicalString("PUT", "/v1/sync", 1, "n", "a".toByteArray())
        val b = ShioriAuth.canonicalString("PUT", "/v1/sync", 1, "n", "b".toByteArray())
        a shouldNotBe b
    }
}
