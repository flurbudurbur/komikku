package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import eu.kanade.tachiyomi.data.sync.shiori.crypto.ShioriAuth
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.jupiter.api.Test

class ShioriApiClientTest {

    @Test
    fun `bare host gets https scheme`() {
        ShioriApiClient.normalizeHost("sync.example.com") shouldBe "https://sync.example.com"
        ShioriApiClient.normalizeHost("sync.example.com:8443/") shouldBe "https://sync.example.com:8443"
    }

    @Test
    fun `https url is trimmed and accepted`() {
        ShioriApiClient.normalizeHost("  https://sync.example.com/  ") shouldBe "https://sync.example.com"
    }

    @Test
    fun `http url is rejected`() {
        ShioriApiClient.normalizeHost("http://sync.example.com") shouldBe null
        ShioriApiClient.normalizeHost("HTTP://sync.example.com") shouldBe null
    }

    @Test
    fun `userinfo query fragment and garbage are rejected`() {
        ShioriApiClient.normalizeHost("https://user:pass@sync.example.com") shouldBe null
        ShioriApiClient.normalizeHost("https://user@sync.example.com") shouldBe null
        ShioriApiClient.normalizeHost("https://sync.example.com/?a=1") shouldBe null
        ShioriApiClient.normalizeHost("https://sync.example.com/#frag") shouldBe null
        ShioriApiClient.normalizeHost("") shouldBe null
        ShioriApiClient.normalizeHost("   ") shouldBe null
        ShioriApiClient.normalizeHost("ftp://sync.example.com") shouldBe null
    }

    // KMK -->
    @Test
    fun `signed origin matches OkHttp Host normalization`() {
        ShioriApiClient.originForUrl("https://Sync.Example.com:443/".toHttpUrl()) shouldBe
            ShioriAuth.Origin("https", "sync.example.com")
        ShioriApiClient.originForUrl("https://example.com:8443/".toHttpUrl()) shouldBe
            ShioriAuth.Origin("https", "example.com:8443")
        ShioriApiClient.originForUrl("https://[0:0:0:0:0:0:0:1]:8443/".toHttpUrl()) shouldBe
            ShioriAuth.Origin("https", "[::1]:8443")
    }
    // KMK <--

    @Test
    fun `client fails closed on an insecure host without throwing`() = runTest {
        val client = ShioriApiClient(Json, testNetworkHelper())
        val derived = RootKey.generate().derive()

        client.createAccount("http://sync.example.com", derived)
            .shouldBeInstanceOf<ShioriApiClient.CreateAccountResult.Failed>()
        client.pullSync("http://sync.example.com", derived)
            .shouldBeInstanceOf<ShioriApiClient.PullResult.Failed>()
        client.pushSync("http://sync.example.com", derived, 0, ByteArray(0))
            .shouldBeInstanceOf<ShioriApiClient.PushResult.Failed>()
        client.deleteAccount("http://sync.example.com", derived)
            .shouldBeInstanceOf<ShioriApiClient.DeleteResult.Failed>()
    }
}
