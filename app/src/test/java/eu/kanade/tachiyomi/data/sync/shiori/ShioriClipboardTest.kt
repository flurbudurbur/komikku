package eu.kanade.tachiyomi.data.sync.shiori

import io.kotest.matchers.shouldBe
import org.junit.jupiter.api.Test

class ShioriClipboardTest {

    private val key = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    @Test
    fun `same clip is cleared`() {
        ShioriClipboard.shouldClear(key, key) shouldBe true
    }

    @Test
    fun `different clip is left alone`() {
        ShioriClipboard.shouldClear("something else", key) shouldBe false
    }

    @Test
    fun `empty clipboard is left alone`() {
        ShioriClipboard.shouldClear(null, key) shouldBe false
        ShioriClipboard.shouldClear("", key) shouldBe false
    }
}
