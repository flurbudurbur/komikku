package eu.kanade.tachiyomi.data.sync.shiori.crypto

import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.jupiter.api.Test
import java.security.SecureRandom

/**
 * Mirrors shiori-core's own `auth.rs` test suite so the Kotlin
 * transcription of the canonical string / signing scheme stays provably in
 * sync with the server (PLAN.md item 1). No cross-language signature
 * vector is committed upstream, so this asserts the same properties the
 * Rust suite does: exact canonical string shape, origin normalization,
 * sign-then-verify round trips (independently verified via BouncyCastle's
 * own [Ed25519Signer] in verify mode, not just [ShioriAuth.sign] trusting
 * itself), and every covered field actually breaking verification when
 * changed.
 */
// KMK -->
class ShioriAuthTest {

    private fun signingKey() = RootKey.generate(SecureRandom()).derive().signingKey

    private fun origin(scheme: String, authority: String): ShioriAuth.Origin =
        ShioriAuth.Origin.parse(scheme, authority) ?: error("valid test origin")

    private fun verify(
        publicKey: Ed25519PublicKeyParameters,
        origin: ShioriAuth.Origin,
        method: String,
        path: String,
        timestamp: Long,
        nonceB64: String,
        body: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val message = ShioriAuth.canonicalString(origin, method, path, timestamp, nonceB64, body)
            .toByteArray(Charsets.UTF_8)
        val verifier = Ed25519Signer()
        verifier.init(false, publicKey)
        verifier.update(message, 0, message.size)
        return verifier.verifySignature(signature)
    }

    private fun legacyV1Signature(sk: Ed25519PrivateKeyParameters, body: ByteArray): ByteArray {
        val digest = SHA256Digest()
        digest.update(body, 0, body.size)
        val hash = ByteArray(digest.digestSize)
        digest.doFinal(hash, 0)
        val hex = hash.joinToString("") { "%02x".format(it) }
        val v1 = "shiori-request/v1\nPUT\n/v2/sync\n1730000000\nn\n$hex"
        val message = v1.toByteArray(Charsets.UTF_8)
        val signer = Ed25519Signer()
        signer.init(true, sk)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    @Test
    fun `canonical string has the pinned v2 layout`() {
        val s = ShioriAuth.canonicalString(
            origin("https", "Sync.Example.com:443"),
            "put",
            "/v2/sync",
            1_730_000_000,
            "3q2-7_pQx8mZk1vN4rT6cA",
            "{}".toByteArray(),
        )
        s shouldBe "shiori-request/v2\nhttps\nsync.example.com\nPUT\n/v2/sync\n1730000000\n" +
            "3q2-7_pQx8mZk1vN4rT6cA\n44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    }

    @Test
    fun `origin normalizes case and default ports`() {
        origin("HTTPS", "Sync.Example.com:443").authority shouldBe "sync.example.com"
        origin("http", "EXAMPLE.com:80").authority shouldBe "example.com"
        origin("https", "example.com:8443").authority shouldBe "example.com:8443"
        origin("http", "[::1]:8080").authority shouldBe "[::1]:8080"
        origin("http", "[0:0:0:0:0:0:0:1]").authority shouldBe "[::1]"
        origin("HTTPS", "example.com").scheme shouldBe "https"
    }

    @Test
    fun `origin rejects malformed or unsafe authorities`() {
        val cases = listOf(
            "ftp" to "example.com",
            "https" to "",
            "https" to "exa mple.com",
            "https" to "user@example.com",
            "https" to "example.com/path",
            "https" to "example.com:",
            "https" to "example.com:0",
            "https" to "example.com:99999",
            "https" to "example.com:44a",
            "https" to "::1",
            "https" to "[::1",
            "https" to "[::1]x",
            "https" to "[not-ipv6]",
            "https" to "exa\nmple.com",
            "https" to "example.com\\path",
            "https" to "example.com?query",
            "https" to "example.com#frag",
        )
        for ((scheme, authority) in cases) {
            ShioriAuth.Origin.parse(scheme, authority) shouldBe null
        }
    }

    @Test
    fun `empty body hashes to the well-known sha256`() {
        val s = ShioriAuth.canonicalString(origin("http", "localhost"), "GET", "/v2/sync", 1, "n", ByteArray(0))
        s.endsWith("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") shouldBe true
    }

    @Test
    fun `sign then verify round-trips`() {
        val sk = signingKey()
        val pk = sk.generatePublicKey()
        val o = origin("https", "sync.example.com")
        val signature = ShioriAuth.sign(
            sk,
            o,
            "PUT",
            "/v2/sync",
            1_730_000_000,
            "3q2-7_pQx8mZk1vN4rT6cA",
            "{}".toByteArray(),
        )
        verify(pk, o, "PUT", "/v2/sync", 1_730_000_000, "3q2-7_pQx8mZk1vN4rT6cA", "{}".toByteArray(), signature) shouldBe true
    }

    @Test
    fun `changing any covered field breaks verification`() {
        val sk = signingKey()
        val pk = sk.generatePublicKey()
        val o = origin("https", "sync.example.com")
        val method = "PUT"
        val path = "/v2/sync"
        val ts = 1_730_000_000L
        val nonce = "3q2-7_pQx8mZk1vN4rT6cA"
        val body = "{\"a\":1}".toByteArray()
        val signature = ShioriAuth.sign(sk, o, method, path, ts, nonce, body)

        verify(pk, o, "POST", path, ts, nonce, body, signature) shouldBe false
        verify(pk, o, method, "/v2/account", ts, nonce, body, signature) shouldBe false
        verify(pk, o, method, path, ts + 1, nonce, body, signature) shouldBe false
        verify(pk, o, method, path, ts, "different-nonce-value", body, signature) shouldBe false
        verify(pk, o, method, path, ts, nonce, "{\"a\":2}".toByteArray(), signature) shouldBe false

        for (other in listOf(
            origin("http", "sync.example.com"),
            origin("https", "other.example.com"),
            origin("https", "sync.example.com:8443"),
        )) {
            verify(pk, other, method, path, ts, nonce, body, signature) shouldBe false
        }
        verify(
            pk,
            origin("https", "SYNC.example.com:443"),
            method,
            path,
            ts,
            nonce,
            body,
            signature,
        ) shouldBe true
    }

    @Test
    fun `a previous v1 signature does not verify under v2`() {
        val sk = signingKey()
        val pk = sk.generatePublicKey()
        val body = "{}".toByteArray()
        val v1 = legacyV1Signature(sk, body)
        verify(
            pk,
            origin("https", "sync.example.com"),
            "PUT",
            "/v2/sync",
            1_730_000_000,
            "n",
            body,
            v1,
        ) shouldBe false
    }

    @Test
    fun `signature wire encoding round-trips`() {
        val sk = signingKey()
        val signature = ShioriAuth.sign(sk, origin("http", "localhost"), "GET", "/v2/sync", 1, "n", ByteArray(0))
        val encoded = ShioriAuth.encodeSignature(signature)
        encoded.startsWith("v2:") shouldBe true
        val decoded = B64.decode(encoded.removePrefix("v2:"))
        decoded shouldBe signature
    }

    @Test
    fun `method is uppercased in the canonical string`() {
        val lower = ShioriAuth.canonicalString(origin("https", "example.com"), "put", "/v2/sync", 1, "n", ByteArray(0))
        val upper = ShioriAuth.canonicalString(origin("https", "example.com"), "PUT", "/v2/sync", 1, "n", ByteArray(0))
        lower shouldBe upper
    }

    @Test
    fun `different bodies hash differently`() {
        val a = ShioriAuth.canonicalString(origin("https", "example.com"), "PUT", "/v2/sync", 1, "n", "a".toByteArray())
        val b = ShioriAuth.canonicalString(origin("https", "example.com"), "PUT", "/v2/sync", 1, "n", "b".toByteArray())
        a shouldNotBe b
    }
}
// KMK <--
