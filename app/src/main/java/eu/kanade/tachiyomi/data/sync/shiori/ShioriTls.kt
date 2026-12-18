package eu.kanade.tachiyomi.data.sync.shiori

import java.io.File
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * TLS trust policy for the Shiori sync client: public/system CAs only, never
 * user-installed CAs. The app-wide network security config has to trust user
 * CAs and allow cleartext for third-party extension sources, so Shiori cannot
 * inherit it: the account id and ciphertext must not silently trust a
 * user-installed MITM CA when no SPKI pin is configured. Optional SPKI pins in
 * the settings layer on top of this and do not replace it.
 *
 * If the system CA store cannot be read the policy fails closed (trusts
 * nothing) rather than falling back to the permissive platform default.
 */
internal object ShioriTls {
    // Android 14+ moved the system CA store into the Conscrypt APEX; older
    // releases keep it under /system. Both directories are world-readable.
    private val SYSTEM_CA_DIRS = listOf(
        File("/apex/com.android.conscrypt/cacerts"),
        File("/system/etc/security/cacerts"),
    )

    private val systemTrustManager: X509TrustManager by lazy {
        trustManager(loadSystemCertificates(SYSTEM_CA_DIRS))
    }

    fun systemTrustManager(): X509TrustManager = systemTrustManager

    fun sslSocketFactory(trustManager: X509TrustManager): SSLSocketFactory =
        SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }.socketFactory

    internal fun trustManager(anchors: List<X509Certificate>): X509TrustManager {
        if (anchors.isEmpty()) {
            return object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
                    throw CertificateException("No system CA anchors available for Shiori")
                }

                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                    throw CertificateException("No system CA anchors available for Shiori")
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
        }
        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null) }
        anchors.forEachIndexed { index, certificate ->
            keyStore.setCertificateEntry("shiori-ca-$index", certificate)
        }
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(keyStore)
        return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    internal fun loadSystemCertificates(dirs: List<File>): List<X509Certificate> {
        val certificates = mutableListOf<X509Certificate>()
        val factory = CertificateFactory.getInstance("X.509")
        dirs.filter { it.isDirectory }
            .sortedBy { it.path }
            .forEach { dir ->
                dir.listFiles()
                    ?.filter { it.isFile }
                    ?.sortedBy { it.name }
                    ?.forEach { file ->
                        runCatching {
                            file.inputStream().use { input ->
                                factory.generateCertificate(input) as X509Certificate
                            }
                        }.getOrNull()?.let(certificates::add)
                    }
            }
        return certificates
    }
}
