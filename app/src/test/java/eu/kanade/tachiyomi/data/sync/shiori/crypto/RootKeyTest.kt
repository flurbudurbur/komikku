package eu.kanade.tachiyomi.data.sync.shiori.crypto

import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNot
import io.kotest.matchers.string.beEmpty
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Test
import java.security.SecureRandom
import java.util.Base64

/**
 * Interop coverage for [RootKey] against `shiori-core`'s own test suite
 * (`shiori-rs/main/crates/shiori-core/src/keys.rs`) and its committed
 * conformance vector (`test-vectors/v1.json`, vendored here as
 * `src/test/resources/shiori/v1.json`). A mismatch here means this
 * transcription silently disagrees with the real server about
 * `account_id` / keys / `K_data` — see PLAN.md item 1.
 */
class RootKeyTest {

    // Crockford base32: 0-9 then A-Z minus I, L, O, U.
    private val alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /**
     * The committed conformance vector: any implementation of shiori's key
     * derivation, in any language, must reproduce these exact outputs from
     * this exact root key (shiori-core keys.rs `committed_conformance_vector`).
     */
    @Test
    fun `matches the committed conformance vector`() {
        val json = Json.parseToJsonElement(
            javaClass.classLoader!!.getResourceAsStream("shiori/v1.json")!!.bufferedReader().readText(),
        ).jsonObject

        val rootKey = RootKey.parse(json["root_key"]!!.jsonPrimitive.content).getOrThrow()
        val derived = rootKey.derive()

        derived.accountIdHex shouldBe json["account_id"]!!.jsonPrimitive.content
        b64(derived.publicKey.encoded) shouldBe json["ed25519_public_key_b64"]!!.jsonPrimitive.content
        b64(derived.signingKey.encoded) shouldBe json["ed25519_signing_key_bytes_b64"]!!.jsonPrimitive.content
        b64(derived.dataKey) shouldBe json["k_data_b64"]!!.jsonPrimitive.content
    }

    @Test
    fun `derivation is deterministic`() {
        val key = RootKey.generate(SecureRandom())
        val a = key.derive()
        val b = key.derive()
        a.accountIdHex shouldBe b.accountIdHex
        b64(a.signingKey.encoded) shouldBe b64(b.signingKey.encoded)
        b64(a.dataKey) shouldBe b64(b.dataKey)
    }

    @Test
    fun `generate then parse round-trips`() {
        val key = RootKey.generate(SecureRandom())
        val parsed = RootKey.parse(key.canonicalString()).getOrThrow()
        parsed.canonicalString() shouldBe key.canonicalString()
    }

    @Test
    fun `parse tolerates lowercase, separators, and I L O lookalikes`() {
        val key = RootKey.generate(SecureRandom())
        val canonical = key.canonicalString()

        RootKey.parse(canonical.lowercase()).getOrThrow().canonicalString() shouldBe canonical
        RootKey.parse(canonical.chunked(4).joinToString("-")).getOrThrow().canonicalString() shouldBe canonical
        RootKey.parse(canonical.toCharArray().joinToString(" ")).getOrThrow().canonicalString() shouldBe canonical

        val withLookalikes = canonical.map { c ->
            when (c) {
                '1' -> listOf('I', 'L', '1').random()
                '0' -> listOf('O', '0').random()
                else -> c
            }
        }.joinToString("")
        RootKey.parse(withLookalikes).getOrThrow().canonicalString() shouldBe canonical
    }

    /**
     * shiori-core `every_single_char_mutation_fails_the_check_character`:
     * every single-symbol mutation of a valid key must fail the Damm check.
     */
    @Test
    fun `every single-char mutation fails the check character`() {
        repeat(20) {
            val key = RootKey.generate(SecureRandom())
            val canonical = key.canonicalString()
            for (i in canonical.indices) {
                for (replacement in alphabet) {
                    if (replacement == canonical[i]) continue
                    val mutated = canonical.toCharArray().also { it[i] = replacement }.concatToString()
                    RootKey.parse(mutated).isFailure shouldBe true
                }
            }
        }
    }

    /** shiori-core `adjacent_transpositions_are_caught`. */
    @Test
    fun `adjacent transpositions of distinct symbols are caught`() {
        repeat(50) {
            val key = RootKey.generate(SecureRandom())
            val canonical = key.canonicalString().toCharArray()
            for (i in 0 until 31) {
                if (canonical[i] == canonical[i + 1]) continue
                val mutated = canonical.copyOf()
                val tmp = mutated[i]
                mutated[i] = mutated[i + 1]
                mutated[i + 1] = tmp
                RootKey.parse(mutated.concatToString()).isFailure shouldBe true
            }
        }
    }

    @Test
    fun `parse rejects wrong length`() {
        RootKey.parse("ABCD").isFailure shouldBe true
    }

    @Test
    fun `canonical string is never blank`() {
        RootKey.generate(SecureRandom()).canonicalString() shouldNot beEmpty()
    }

    private fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}
