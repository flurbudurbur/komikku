package eu.kanade.tachiyomi.data.sync.shiori

import io.kotest.matchers.shouldBe
import okhttp3.ConnectionSpec
import org.junit.jupiter.api.Test

class ShioriApiClientTlsTest {

    @Test
    fun `default client only allows MODERN_TLS`() {
        val client = ShioriApiClient.defaultHttpClientBuilder().build()

        client.connectionSpecs shouldBe listOf(ConnectionSpec.MODERN_TLS)
        client.connectionSpecs.single().isTls shouldBe true
    }
}
