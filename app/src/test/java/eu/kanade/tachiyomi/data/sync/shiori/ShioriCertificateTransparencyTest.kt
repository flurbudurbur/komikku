package eu.kanade.tachiyomi.data.sync.shiori

import com.appmattus.certificatetransparency.certificateTransparencyTrustManager
import com.appmattus.certificatetransparency.chaincleaner.CertificateChainCleaner
import com.appmattus.certificatetransparency.chaincleaner.CertificateChainCleanerFactory
import com.appmattus.certificatetransparency.datasource.DataSource
import com.appmattus.certificatetransparency.loglist.LogListResult
import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import org.bouncycastle.x509.X509V3CertificateGenerator
import org.junit.jupiter.api.Test
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal

class ShioriCertificateTransparencyTest {

    @Test
    fun `synthetic unqualified chain is rejected by certificate transparency`() {
        val ca = selfSignedCa("shiori test ca")
        val leaf = signedLeaf(ca, "shiori.example.com")
        val delegate = ShioriTls.trustManager(listOf(ca.certificate))

        val ctTrustManager = certificateTransparencyTrustManager(delegate) {
            setCertificateChainCleanerFactory(
                object : CertificateChainCleanerFactory {
                    override fun get(trustManager: X509TrustManager): CertificateChainCleaner =
                        object : CertificateChainCleaner {
                            override fun clean(chain: List<X509Certificate>, hostname: String): List<X509Certificate> =
                                chain
                        }
                },
            )
            setLogListDataSource(
                object : DataSource<LogListResult> {
                    override suspend fun get(): LogListResult =
                        LogListResult.Valid.Success(Instant.now(), emptyList())

                    override suspend fun set(value: LogListResult) = Unit
                },
            )
        }

        shouldThrow<CertificateException> {
            ctTrustManager.checkServerTrusted(arrayOf(leaf, ca.certificate), "RSA")
        }
    }

    @Test
    fun `ct failure names the host`() {
        val request = Request.Builder().url("https://shiori.example.com/v2/sync").build()
        val chain = mockk<Interceptor.Chain> {
            every { request() } returns request
        }
        val interceptor = shioriCertificateTransparencyInterceptor(
            trustManager = ShioriTls.trustManager(emptyList()),
            delegate = Interceptor { throw SSLPeerUnverifiedException("Certificate transparency failed") },
        )

        val error = shouldThrow<ShioriCertificateTransparencyException> {
            interceptor.intercept(chain)
        }
        error.host shouldBe "shiori.example.com"
    }

    @Test
    fun `unrelated ssl failures are not reported as certificate transparency`() {
        val request = Request.Builder().url("https://shiori.example.com/v2/sync").build()
        val chain = mockk<Interceptor.Chain> {
            every { request() } returns request
        }
        val interceptor = shioriCertificateTransparencyInterceptor(
            trustManager = ShioriTls.trustManager(emptyList()),
            delegate = Interceptor { throw SSLPeerUnverifiedException("certificate pinning failure") },
        )

        shouldThrow<SSLPeerUnverifiedException> {
            interceptor.intercept(chain)
        }.message shouldBe "certificate pinning failure"
    }

    @Test
    fun `default client enables ct unless pins are configured`() {
        val trustManager = ShioriTls.trustManager(emptyList())

        ShioriApiClient.defaultHttpClientBuilder(trustManager = trustManager).build()
            .networkInterceptors shouldHaveSize 1
        ShioriApiClient.defaultHttpClientBuilder(trustManager = trustManager, certificateTransparency = false).build()
            .networkInterceptors.shouldBeEmpty()

        val pin = "sha256/" + java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val unpinned = ShioriApiClient(Json, testNetworkHelper()).clientFor("https://shiori.example.com")!!
        unpinned.networkInterceptors shouldHaveSize 1
        val pinned = ShioriApiClient(Json, testNetworkHelper(), pins = pin)
            .clientFor("https://shiori.example.com")!!
        pinned.networkInterceptors.shouldBeEmpty()
    }

    @Test
    fun `ct failure maps to the certificate transparency error`() = runTest {
        val failingClient = OkHttpClient.Builder()
            .addInterceptor { throw ShioriCertificateTransparencyException("shiori.example.com") }
            .build()
        val client = ShioriApiClient(Json, testNetworkHelper(), client = failingClient)
        val derived = RootKey.generate().derive()

        val pull = client.pullSync("https://shiori.example.com", derived)
        val error = pull.shouldBeInstanceOf<ShioriApiClient.PullResult.Failed>().error
        error.shouldBeInstanceOf<ShioriApiClient.ShioriError.CertificateTransparency>().host shouldBe "shiori.example.com"

        client.pushSync("https://shiori.example.com", derived, 0, ByteArray(0))
            .shouldBeInstanceOf<ShioriApiClient.PushResult.Failed>()
            .error.shouldBeInstanceOf<ShioriApiClient.ShioriError.CertificateTransparency>()
        client.createAccount("https://shiori.example.com", derived)
            .shouldBeInstanceOf<ShioriApiClient.CreateAccountResult.Failed>()
            .error.shouldBeInstanceOf<ShioriApiClient.ShioriError.CertificateTransparency>()
        client.deleteAccount("https://shiori.example.com", derived)
            .shouldBeInstanceOf<ShioriApiClient.DeleteResult.Failed>()
            .error.shouldBeInstanceOf<ShioriApiClient.ShioriError.CertificateTransparency>()
    }

    private class TestAuthority(val certificate: X509Certificate, val keyPair: KeyPair)

    @Suppress("DEPRECATION")
    private fun selfSignedCa(commonName: String): TestAuthority {
        val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val name = X500Principal("CN=$commonName")
        val now = System.currentTimeMillis()
        val certificate = X509V3CertificateGenerator().apply {
            setSerialNumber(BigInteger.valueOf(now).add(BigInteger.valueOf(kotlin.math.abs(commonName.hashCode().toLong()))))
            setSubjectDN(name)
            setIssuerDN(name)
            setNotBefore(Date(now - 60_000))
            setNotAfter(Date(now + 365L * 24 * 60 * 60 * 1000))
            setPublicKey(keyPair.public)
            setSignatureAlgorithm("SHA256withRSA")
        }.generate(keyPair.private)
        return TestAuthority(certificate, keyPair)
    }

    @Suppress("DEPRECATION")
    private fun signedLeaf(authority: TestAuthority, commonName: String): X509Certificate {
        val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val now = System.currentTimeMillis()
        return X509V3CertificateGenerator().apply {
            setSerialNumber(BigInteger.valueOf(now).add(BigInteger.valueOf(kotlin.math.abs(commonName.hashCode().toLong()))))
            setSubjectDN(X500Principal("CN=$commonName"))
            setIssuerDN(authority.certificate.subjectX500Principal)
            setNotBefore(Date(now - 60_000))
            setNotAfter(Date(now + 365L * 24 * 60 * 60 * 1000))
            setPublicKey(keyPair.public)
            setSignatureAlgorithm("SHA256withRSA")
        }.generate(authority.keyPair.private)
    }
}
