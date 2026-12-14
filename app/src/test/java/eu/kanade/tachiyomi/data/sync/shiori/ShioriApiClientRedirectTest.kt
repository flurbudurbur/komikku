package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.jupiter.api.Test

class ShioriApiClientRedirectTest {

    @Test
    fun `default client disables redirects and automatic retries`() {
        val client = ShioriApiClient.defaultHttpClientBuilder().build()

        client.followRedirects shouldBe false
        client.followSslRedirects shouldBe false
        client.retryOnConnectionFailure shouldBe false
    }

    @Test
    fun `redirect responses are failed results`() = runTest {
        val redirectingClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .addInterceptor { chain ->
                Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(302)
                    .message("Found")
                    .header("Location", "https://elsewhere.example.com/")
                    .body("".toResponseBody("text/plain".toMediaType()))
                    .build()
            }
            .build()
        val client = ShioriApiClient(Json, testNetworkHelper(), client = redirectingClient)
        val derived = RootKey.generate().derive()
        val host = "https://sync.example.com"

        val create = client.createAccount(host, derived)
            .shouldBeInstanceOf<ShioriApiClient.CreateAccountResult.Failed>()
        (create.error as ShioriApiClient.ShioriError.Api).httpCode shouldBe 302

        val pull = client.pullSync(host, derived)
            .shouldBeInstanceOf<ShioriApiClient.PullResult.Failed>()
        (pull.error as ShioriApiClient.ShioriError.Api).httpCode shouldBe 302

        val push = client.pushSync(host, derived, 0, ByteArray(0))
            .shouldBeInstanceOf<ShioriApiClient.PushResult.Failed>()
        (push.error as ShioriApiClient.ShioriError.Api).httpCode shouldBe 302

        val delete = client.deleteAccount(host, derived)
            .shouldBeInstanceOf<ShioriApiClient.DeleteResult.Failed>()
        (delete.error as ShioriApiClient.ShioriError.Api).httpCode shouldBe 302
    }
}
