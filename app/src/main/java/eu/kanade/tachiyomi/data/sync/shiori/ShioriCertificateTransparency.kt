package eu.kanade.tachiyomi.data.sync.shiori

import com.appmattus.certificatetransparency.certificateTransparencyInterceptor
import okhttp3.Interceptor
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.X509TrustManager

/**
 * Raised when a server chain fails certificate transparency verification, so
 * callers can name the host and point at the SPKI pin setting.
 */
internal class ShioriCertificateTransparencyException(val host: String) :
    SSLPeerUnverifiedException("Certificate transparency verification failed for $host")

/** Finds the CT failure in an exception chain (OkHttp callers may wrap it in IOException). */
internal fun Throwable.certificateTransparencyHost(): String? {
    var current: Throwable? = this
    while (current != null) {
        if (current is ShioriCertificateTransparencyException) return current.host
        current = current.cause
    }
    return null
}

/**
 * OkHttp network interceptor that verifies certificate transparency for public
 * CAs using the library's log list. [delegate] is replaceable for tests.
 */
internal fun shioriCertificateTransparencyInterceptor(
    trustManager: X509TrustManager,
    delegate: Interceptor = certificateTransparencyInterceptor {
        setTrustManager(trustManager)
    },
): Interceptor = Interceptor { chain ->
    try {
        delegate.intercept(chain)
    } catch (e: SSLPeerUnverifiedException) {
        if (e.message?.contains("certificate transparency", ignoreCase = true) == true) {
            throw ShioriCertificateTransparencyException(chain.request().url.host).apply { initCause(e) }
        }
        throw e
    }
}
