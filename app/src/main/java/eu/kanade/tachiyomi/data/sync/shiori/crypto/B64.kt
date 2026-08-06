package eu.kanade.tachiyomi.data.sync.shiori.crypto

import java.util.Base64

/**
 * Base64url-without-padding, the wire encoding used everywhere in the
 * shiori-rs API. See shiori-rs/docs/04-api.md conventions.
 */
internal object B64 {
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    fun encode(bytes: ByteArray): String = encoder.encodeToString(bytes)

    fun decode(s: String): ByteArray = decoder.decode(s)
}
