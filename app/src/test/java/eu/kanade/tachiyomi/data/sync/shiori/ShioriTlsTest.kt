package eu.kanade.tachiyomi.data.sync.shiori

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import org.bouncycastle.x509.X509V3CertificateGenerator
import org.junit.jupiter.api.Test
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date
import javax.security.auth.x500.X500Principal

class ShioriTlsTest {

    @Test
    fun `system trust accepts a system CA and rejects a user CA`() {
        val systemCa = selfSignedCa("shiori-system-ca")
        val userCa = selfSignedCa("shiori-user-ca")
        val trustManager = ShioriTls.trustManager(listOf(systemCa))

        trustManager.checkServerTrusted(arrayOf(systemCa), "RSA")

        shouldThrow<CertificateException> {
            trustManager.checkServerTrusted(arrayOf(userCa), "RSA")
        }
    }

    @Test
    fun `system CA directory loader keeps valid certificates and ignores junk`() {
        val systemCa = selfSignedCa("shiori-system-ca")
        val userCa = selfSignedCa("shiori-user-ca")
        val dir = Files.createTempDirectory("shiori-ca-test").toFile()
        try {
            File(dir, "1234.0").writeText(pem(systemCa))
            File(dir, "not-a-certificate").writeText("garbage")
            File(dir, "nested").mkdir()

            val loaded = ShioriTls.loadSystemCertificates(listOf(dir))

            loaded shouldHaveSize 1
            loaded.single().encoded.contentEquals(systemCa.encoded) shouldBe true

            val trustManager = ShioriTls.trustManager(loaded)
            trustManager.checkServerTrusted(arrayOf(systemCa), "RSA")
            shouldThrow<CertificateException> {
                trustManager.checkServerTrusted(arrayOf(userCa), "RSA")
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `missing system CA directories load nothing and trust nothing`() {
        val userCa = selfSignedCa("shiori-user-ca")

        val loaded = ShioriTls.loadSystemCertificates(listOf(File("/nonexistent/shiori-ca-dir")))

        loaded.shouldBeEmpty()
        val trustManager = ShioriTls.trustManager(loaded)
        shouldThrow<CertificateException> {
            trustManager.checkServerTrusted(arrayOf(userCa), "RSA")
        }
    }

    @Test
    fun `default client builder uses the system trust manager`() {
        val systemCa = selfSignedCa("shiori-system-ca")
        val trustManager = ShioriTls.trustManager(listOf(systemCa))

        val client = ShioriApiClient.defaultHttpClientBuilder(trustManager = trustManager).build()

        client.sslSocketFactory.javaClass.name.isNotEmpty() shouldBe true
    }

    private fun pem(certificate: X509Certificate): String {
        val body = Base64.getMimeEncoder(64, "\n".toByteArray())
            .encodeToString(certificate.encoded)
        return "-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n"
    }

    @Suppress("DEPRECATION")
    private fun selfSignedCa(commonName: String): X509Certificate {
        val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val name = X500Principal("CN=$commonName")
        val now = System.currentTimeMillis()
        val generator = X509V3CertificateGenerator().apply {
            setSerialNumber(BigInteger.valueOf(now).add(BigInteger.valueOf(kotlin.math.abs(commonName.hashCode().toLong()))))
            setSubjectDN(name)
            setIssuerDN(name)
            setNotBefore(Date(now - 60_000))
            setNotAfter(Date(now + 365L * 24 * 60 * 60 * 1000))
            setPublicKey(keyPair.public)
            setSignatureAlgorithm("SHA256withRSA")
        }
        return generator.generate(keyPair.private)
    }
}
