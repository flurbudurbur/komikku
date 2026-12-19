package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.network.NetworkHelper
import eu.kanade.tachiyomi.network.PREF_DOH_CLOUDFLARE
import eu.kanade.tachiyomi.network.dohForProvider
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.dnsoverhttps.DnsOverHttps
import org.junit.jupiter.api.Test

class ShioriApiClientDohTest {

    @Test
    fun `default client uses the DoH-aware builder without shared client state`() {
        val networkHelper = mockk<NetworkHelper> {
            every { dohClientBuilder() } returns OkHttpClient.Builder().dohForProvider(PREF_DOH_CLOUDFLARE)
        }

        val client = ShioriApiClient.defaultHttpClientBuilder(networkHelper).build()

        client.dns.shouldBeInstanceOf<DnsOverHttps>()
        client.cookieJar shouldBe CookieJar.NO_COOKIES
        client.cache.shouldBeNull()
        client.interceptors shouldBe emptyList()
        // KMK -->
        client.networkInterceptors shouldHaveSize 1
        // KMK <--
        client.retryOnConnectionFailure shouldBe false
    }

    @Test
    fun `DoH provider mapping keeps system DNS when disabled`() {
        val client = OkHttpClient.Builder().dohForProvider(-1).build()

        client.dns shouldBe Dns.SYSTEM
    }
}
