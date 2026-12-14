package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.network.NetworkHelper
import io.mockk.every
import io.mockk.mockk
import okhttp3.OkHttpClient

internal fun testNetworkHelper(): NetworkHelper = mockk {
    every { dohClientBuilder() } returns OkHttpClient.Builder()
}
