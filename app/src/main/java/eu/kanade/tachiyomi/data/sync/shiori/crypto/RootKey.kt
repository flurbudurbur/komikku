package eu.kanade.tachiyomi.data.sync.shiori.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import java.nio.charset.StandardCharsets
import java.security.SecureRandom

/**
 * A Shiori root key in its canonical, on-device form: 31 random Crockford
 * base32 payload symbols plus one Damm-style check symbol. Direct Kotlin
 * transcription of shiori-core's `keys.rs` — see
 * shiori-rs/docs/03-crypto.md#key-format and #key-derivation.
 *
 * The root key *is* the account (R9 in shiori-rs/docs/01-requirements.md):
 * never log it, never send it anywhere. Only [derive] output (account id,
 * public key) is safe to transmit.
 */
class RootKey private constructor(
    private val payload: ByteArray, // 31 canonical uppercase ASCII bytes
    private val check: Byte,
) {
    companion object {
        // Crockford base32: 0-9 then A-Z minus I, L, O, U.
        private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
        private val KDF_SALT = "shiori/v1/kdf-salt".toByteArray(StandardCharsets.US_ASCII)
        private val INFO_ACCOUNT_ID = "shiori/v1/account-id".toByteArray(StandardCharsets.US_ASCII)
        private val INFO_AUTH_SEED = "shiori/v1/auth-seed".toByteArray(StandardCharsets.US_ASCII)
        private val INFO_DATA_KEY = "shiori/v1/data-key".toByteArray(StandardCharsets.US_ASCII)

        // GF(2^5) doubling, reduction polynomial x^5 + x^2 + 1.
        private fun mul2(x: Int): Int {
            val shifted = (x shl 1) and 0b11111
            return if (x and 0b10000 != 0) shifted xor 0b00101 else shifted
        }

        private fun op(x: Int, y: Int): Int = mul2(x) xor y

        private fun valueOf(symbol: Char): Int? {
            val idx = ALPHABET.indexOf(symbol)
            return if (idx < 0) null else idx
        }

        private fun symbolOf(value: Int): Char = ALPHABET[value]

        /** Fold 31 payload values into a check value (spec: generate). */
        private fun checkValue(payloadValues: IntArray): Int {
            var c = 0
            for (v in payloadValues) c = op(c, v)
            return mul2(c)
        }

        /** Fold all 32 values; the key is valid iff this returns 0 (spec: verify). */
        private fun foldAll(values: IntArray): Int {
            var d = 0
            for (v in values) d = op(d, v)
            return d
        }

        /** Generate a fresh key from the platform CSPRNG — never a user-chosen value. */
        fun generate(random: SecureRandom = SecureRandom()): RootKey {
            val raw = ByteArray(31)
            random.nextBytes(raw)
            val payloadValues = IntArray(31)
            val payload = ByteArray(31)
            for (i in 0 until 31) {
                val v = raw[i].toInt() and 0b11111
                payloadValues[i] = v
                payload[i] = symbolOf(v).code.toByte()
            }
            val check = symbolOf(checkValue(payloadValues)).code.toByte()
            return RootKey(payload, check)
        }

        /**
         * Parse and validate user input: strips separators/whitespace,
         * uppercases, maps I/L->1 and O->0, requires exactly 32 alphabet
         * characters, and verifies the check character — all before
         * anything touches the network (shiori-rs docs/06-client.md step 4).
         */
        fun parse(input: String): Result<RootKey> {
            val chars = StringBuilder(32)
            for (raw in input) {
                if (raw.isWhitespace() || raw == '-') continue
                val mapped = when (val upper = raw.uppercaseChar()) {
                    'I', 'L' -> '1'
                    'O' -> '0'
                    else -> upper
                }
                chars.append(mapped)
            }

            if (chars.length != 32) {
                return Result.failure(
                    IllegalArgumentException("Key must decode to exactly 32 symbols, found ${chars.length}"),
                )
            }

            val values = IntArray(32)
            for (i in 0 until 32) {
                values[i] = valueOf(chars[i])
                    ?: return Result.failure(
                        IllegalArgumentException("Key contains a character outside the Crockford base32 alphabet"),
                    )
            }

            if (foldAll(values) != 0) {
                return Result.failure(
                    IllegalArgumentException("Check character does not match — the key was mistyped"),
                )
            }

            val payload = ByteArray(31) { chars[it].code.toByte() }
            val check = chars[31].code.toByte()
            return Result.success(RootKey(payload, check))
        }
    }

    /** The 31 canonical ASCII payload bytes — the exact HKDF input material. */
    fun ikm(): ByteArray = payload.copyOf()

    // KMK -->
    /**
     * Zeroes the key payload. Best effort only: Strings made by [canonicalString],
     * GC copies and derived Ed25519 key internals cannot be wiped here.
     */
    fun clear() {
        payload.fill(0)
    }
    // KMK <--

    /** Bare 32-character canonical form, no separators — what gets stored/entered. */
    fun canonicalString(): String {
        val out = payload.copyOf(32)
        out[31] = check
        return String(out, StandardCharsets.US_ASCII)
    }

    /** Derives everything the client and server ever compute from the root key. */
    fun derive(): DerivedKeys {
        // KMK -->
        val accountIdFull = hkdfExpand(INFO_ACCOUNT_ID, 32)
        val authSeed = hkdfExpand(INFO_AUTH_SEED, 32)
        val dataKey = hkdfExpand(INFO_DATA_KEY, 32)
        var keys: DerivedKeys? = null
        try {
            val accountId = accountIdFull.copyOf(16)
            val signingKey = Ed25519PrivateKeyParameters(authSeed, 0)
            val derived = DerivedKeys(accountId = accountId, signingKey = signingKey, dataKey = dataKey)
            keys = derived
            return derived
        } finally {
            accountIdFull.fill(0)
            authSeed.fill(0)
            if (keys == null) dataKey.fill(0)
        }
        // KMK <--
    }

    private fun hkdfExpand(info: ByteArray, length: Int): ByteArray {
        // KMK -->
        val ikm = ikm()
        try {
            val generator = HKDFBytesGenerator(SHA256Digest())
            generator.init(HKDFParameters(ikm, KDF_SALT, info))
            val out = ByteArray(length)
            generator.generateBytes(out, 0, length)
            return out
        } finally {
            ikm.fill(0)
        }
        // KMK <--
    }

    // Never print the key material itself, even in Debug (R9's spirit).
    override fun toString(): String = "RootKey(<redacted>)"
}

/**
 * Everything derived from a [RootKey]. [signingKey] and [dataKey] must
 * never leave the client (R9); [accountId] and [publicKey] are what the
 * server sees.
 */
class DerivedKeys(
    val accountId: ByteArray, // 16 bytes
    val signingKey: Ed25519PrivateKeyParameters,
    val dataKey: ByteArray, // 32 bytes
) {
    val publicKey: Ed25519PublicKeyParameters by lazy { signingKey.generatePublicKey() }

    // KMK -->
    /** Zeroes [dataKey]. The Ed25519 private key's internals are not reachable through BouncyCastle. */
    fun clear() {
        dataKey.fill(0)
    }
    // KMK <--

    /** 32 lowercase hex chars — the wire form of `account_id` (shiori-rs docs/04-api.md conventions). */
    val accountIdHex: String by lazy { accountId.joinToString("") { "%02x".format(it) } }
}
