package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Test
import java.util.Base64

class ShioriApiClientPinningTest {

    private val pinA = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
    private val pinB = Base64.getEncoder().encodeToString(ByteArray(32) { 2 })

    @Test
    fun `pins are normalized and multiple backup pins are kept`() {
        ShioriApiClient.normalizePins("   ") shouldBe ""
        ShioriApiClient.normalizePins("sha256/$pinA") shouldBe "sha256/$pinA"
        ShioriApiClient.normalizePins("$pinA\nsha256/$pinB") shouldBe "sha256/$pinA\nsha256/$pinB"
        ShioriApiClient.normalizePins("$pinA, $pinB") shouldBe "sha256/$pinA\nsha256/$pinB"
    }

    @Test
    fun `invalid pins are rejected`() {
        ShioriApiClient.normalizePins("not-base64") shouldBe null
        ShioriApiClient.normalizePins("sha256/") shouldBe null
        ShioriApiClient.normalizePins(Base64.getEncoder().encodeToString(ByteArray(16))) shouldBe null
    }

    @Test
    fun `client applies pins only to the configured host`() {
        val pinned = ShioriApiClient(Json, testNetworkHelper(), pins = "$pinA\n$pinB").clientFor("https://sync.example.com")
            .shouldBeInstanceOf<okhttp3.OkHttpClient>()

        pinned.certificatePinner.findMatchingPins("sync.example.com") shouldHaveSize 2
        pinned.certificatePinner.findMatchingPins("other.example.com").shouldBeEmpty()

        val unpinned = ShioriApiClient(Json, testNetworkHelper()).clientFor("https://sync.example.com")
            .shouldBeInstanceOf<okhttp3.OkHttpClient>()
        unpinned.certificatePinner.findMatchingPins("sync.example.com").shouldBeEmpty()
    }

    @Test
    fun `invalid pin configuration or host fails closed`() {
        ShioriApiClient(Json, testNetworkHelper(), pins = "bad").clientFor("https://sync.example.com") shouldBe null
        ShioriApiClient(Json, testNetworkHelper(), pins = "sha256/$pinA").clientFor("not a url") shouldBe null
    }

    @Test
    fun `calls fail closed when the stored pin configuration is invalid`() = runTest {
        val client = ShioriApiClient(Json, testNetworkHelper(), pins = "bad")
        val derived = RootKey.generate().derive()

        client.createAccount("https://sync.example.com", derived)
            .shouldBeInstanceOf<ShioriApiClient.CreateAccountResult.Failed>()
        client.pullSync("https://sync.example.com", derived)
            .shouldBeInstanceOf<ShioriApiClient.PullResult.Failed>()
        client.pushSync("https://sync.example.com", derived, 0, ByteArray(0))
            .shouldBeInstanceOf<ShioriApiClient.PushResult.Failed>()
        client.deleteAccount("https://sync.example.com", derived)
            .shouldBeInstanceOf<ShioriApiClient.DeleteResult.Failed>()
    }
}
