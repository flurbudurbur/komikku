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
    // KMK -->
    private const val CONTEXT_LINE = "shiori-request/v2"

    /**
     * The origin a request is bound to: an `http`/`https` scheme and a
     * normalized `host[:port]` authority (lowercase, default port omitted,
     * IPv6 literals bracketed and compressed). Both sides of the signature
     * normalize through [parse], so `Host: Sync.Example.com:443` on an https
     * request matches a signature built for `sync.example.com`.
     */
    data class Origin(val scheme: String, val authority: String) {
        companion object {
            fun parse(scheme: String, authority: String): Origin? {
                val normalizedScheme: String
                val defaultPort: Int
                when {
                    scheme.equals("http", ignoreCase = true) -> {
                        normalizedScheme = "http"
                        defaultPort = 80
                    }
                    scheme.equals("https", ignoreCase = true) -> {
                        normalizedScheme = "https"
                        defaultPort = 443
                    }
                    else -> return null
                }

                val trimmed = authority.trim()
                if (trimmed.isEmpty() ||
                    trimmed.any {
                        it.isWhitespace() || it.isISOControl() || it in "/\\@?#"
                    }
                ) {
                    return null
                }

                val host: String
                val portText: String?
                if (trimmed.startsWith("[")) {
                    val rest = trimmed.substring(1)
                    val close = rest.indexOf(']')
                    if (close < 0) return null
                    val addr = parseIpv6(rest.substring(0, close)) ?: return null
                    val after = rest.substring(close + 1)
                    portText = when (after) {
                        "" -> null
                        else -> {
                            if (!after.startsWith(":")) return null
                            after.substring(1)
                        }
                    }
                    host = "[${formatIpv6(addr)}]"
                } else {
                    val colon = trimmed.indexOf(':')
                    if (colon >= 0) {
                        if (trimmed.indexOf(':', colon + 1) >= 0) return null
                        host = trimmed.substring(0, colon)
                        portText = trimmed.substring(colon + 1)
                    } else {
                        host = trimmed
                        portText = null
                    }
                    if (host.isEmpty() ||
                        !host.all { (it.isLetterOrDigit() && it.code < 128) || it == '-' || it == '.' || it == '_' }
                    ) {
                        return null
                    }
                    return finish(normalizedScheme, host.lowercase(), portText, defaultPort)
                }
                return finish(normalizedScheme, host, portText, defaultPort)
            }

            private fun finish(scheme: String, host: String, portText: String?, defaultPort: Int): Origin? {
                val port: Int? = when {
                    portText == null -> null
                    portText.isEmpty() || !portText.all { it in '0'..'9' } -> return null
                    else -> portText.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
                }
                val authority = if (port == null || port == defaultPort) host else "$host:$port"
                return Origin(scheme, authority)
            }

            private fun parseIpv6(input: String): IntArray? {
                if (input.isEmpty()) return null
                val doubleColon = input.indexOf("::")
                if (doubleColon >= 0 && input.indexOf("::", doubleColon + 1) >= 0) return null
                val groups: List<Int>
                if (doubleColon < 0) {
                    groups = parseGroups(input, allowIpv4 = true) ?: return null
                    if (groups.size != 8) return null
                    return groups.toIntArray()
                }
                val head = parseGroups(input.substring(0, doubleColon), allowIpv4 = false) ?: return null
                val tail = parseGroups(input.substring(doubleColon + 2), allowIpv4 = true) ?: return null
                if (head.size + tail.size > 7) return null
                val out = IntArray(8)
                head.forEachIndexed { i, v -> out[i] = v }
                tail.forEachIndexed { i, v -> out[8 - tail.size + i] = v }
                return out
            }

            private fun parseGroups(input: String, allowIpv4: Boolean): List<Int>? {
                if (input.isEmpty()) return emptyList()
                val tokens = input.split(':')
                val out = mutableListOf<Int>()
                tokens.forEachIndexed { index, token ->
                    if (token.isEmpty()) return null
                    if (token.contains('.')) {
                        if (!allowIpv4 || index != tokens.lastIndex) return null
                        val v4 = parseIpv4(token) ?: return null
                        out.add((v4 ushr 16) and 0xffff)
                        out.add(v4 and 0xffff)
                    } else {
                        if (token.length > 4) return null
                        if (!token.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
                        out.add(token.toInt(16))
                    }
                }
                return out
            }

            private fun parseIpv4(input: String): Int? {
                val parts = input.split('.')
                if (parts.size != 4) return null
                var value = 0
                for (part in parts) {
                    if (part.isEmpty() || part.length > 3) return null
                    if (part.length > 1 && part[0] == '0') return null
                    if (!part.all { it in '0'..'9' }) return null
                    val octet = part.toInt()
                    if (octet > 255) return null
                    value = (value shl 8) or octet
                }
                return value
            }

            private fun formatIpv6(groups: IntArray): String {
                var bestStart = -1
                var bestLen = 0
                var i = 0
                while (i < 8) {
                    if (groups[i] == 0) {
                        var j = i
                        while (j < 8 && groups[j] == 0) j++
                        if (j - i > bestLen) {
                            bestStart = i
                            bestLen = j - i
                        }
                        i = j
                    } else {
                        i++
                    }
                }
                if (bestLen < 2) {
                    bestStart = -1
                    bestLen = 0
                }
                val sb = StringBuilder()
                i = 0
                while (i < 8) {
                    if (i == bestStart) {
                        sb.append("::")
                        i += bestLen
                        continue
                    }
                    if (sb.isNotEmpty() && sb.last() != ':') sb.append(':')
                    sb.append(groups[i].toString(16))
                    i++
                }
                return sb.toString()
            }
        }
    }
    // KMK <--

    /**
     * `{CONTEXT_LINE}\n{SCHEME}\n{AUTHORITY}\n{METHOD}\n{PATH}\n{TIMESTAMP}\n{NONCE}\n{SHA256_BODY_HEX}`,
     * lines joined with `\n`, no trailing newline. [path] must be path-only
     * (no host, no query). Empty body hashes to the well-known
     * `e3b0c442...`.
     */
    // KMK -->
    fun canonicalString(
        origin: Origin,
        method: String,
        path: String,
        timestamp: Long,
        nonceB64: String,
        body: ByteArray,
    ): String {
        val bodyHash = sha256Hex(body)
        return "$CONTEXT_LINE\n${origin.scheme}\n${origin.authority}\n${method.uppercase()}\n$path\n$timestamp\n$nonceB64\n$bodyHash"
    }

    fun sign(
        signingKey: Ed25519PrivateKeyParameters,
        origin: Origin,
        method: String,
        path: String,
        timestamp: Long,
        nonceB64: String,
        body: ByteArray,
    ): ByteArray {
        val message = canonicalString(origin, method, path, timestamp, nonceB64, body).toByteArray(StandardCharsets.UTF_8)
        val signer = Ed25519Signer()
        signer.init(true, signingKey)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    /** Wire encoding of a signature: `v2:` + base64url(no padding) of the raw 64 bytes. */
    fun encodeSignature(signature: ByteArray): String = "v2:${B64.encode(signature)}"
    // KMK <--

    private fun sha256Hex(data: ByteArray): String {
        val digest = SHA256Digest()
        digest.update(data, 0, data.size)
        val out = ByteArray(digest.digestSize)
        digest.doFinal(out, 0)
        return out.joinToString("") { "%02x".format(it) }
    }
}
