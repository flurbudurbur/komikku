package eu.kanade.tachiyomi.data.sync.shiori.crypto

import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import org.junit.jupiter.api.Test
import java.security.SecureRandom

class KeyClearTest {

    @Test
    fun `clear zeroes the root key payload and derived data key`() {
        val key = RootKey.generate(SecureRandom())
        val derived = key.derive()

        key.ikm().all { it == 0.toByte() }.shouldBeFalse()
        derived.dataKey.all { it == 0.toByte() }.shouldBeFalse()

        derived.clear()
        key.clear()

        key.ikm().all { it == 0.toByte() }.shouldBeTrue()
        derived.dataKey.all { it == 0.toByte() }.shouldBeTrue()
    }
}
