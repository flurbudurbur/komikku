package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.data.sync.shiori.crypto.B64
import eu.kanade.tachiyomi.data.sync.shiori.crypto.DerivedKeys
import eu.kanade.tachiyomi.data.sync.shiori.crypto.ShioriAuth
import eu.kanade.tachiyomi.network.DELETE
import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.network.NetworkHelper
import eu.kanade.tachiyomi.network.POST
import eu.kanade.tachiyomi.network.PUT
import eu.kanade.tachiyomi.network.await
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.X509TrustManager

/**
 * Thin client for the shiori v2 API (shiori-rs/docs/04-api.md). Every
 * request is signed via [ShioriAuth]; results are returned as typed sealed
 * classes rather than thrown exceptions so callers can branch on the
 * spec's error codes (`version_conflict`, `blob_too_large`, ...) directly.
 */
class ShioriApiClient(
    private val json: Json,
    // Every request is signed with a fresh nonce + timestamp; OkHttp's default
    // connection-failure retry resends the *same* Request object byte-for-byte,
    // which trips the server's nonce replay check (docs/06-client.md's client
    // checklist). Retrying is [eu.kanade.tachiyomi.data.sync.service.ShioriSyncService]'s
    // job, since only the caller can re-sign.
    // KMK -->
    networkHelper: NetworkHelper,
    private val pins: String = "",
    // Explicit pins are a narrower trust decision than CT and survive a server
    // certificate that is not logged (e.g. a private deployment).
    private val client: OkHttpClient = defaultHttpClientBuilder(
        networkHelper = networkHelper,
        certificateTransparency = pins.isBlank(),
    ).build(),
    // KMK <--
) {
    private val random = SecureRandom()

    // KMK -->
    companion object {
        private const val PIN_PREFIX = "sha256/"

        /**
         * Shiori transport policy: modern TLS only (1.2+ with AEAD ciphers), no
         * redirect following (the signature covers the path but not host or
         * scheme, so a 3xx could forward signed headers and the ciphertext body
         * to another host), no automatic retry of signed requests, the app's
         * DNS-over-HTTPS resolver when [networkHelper] is supplied, and
         * [ShioriTls]'s system-CA-only trust (never the app-wide config that
         * trusts user-installed CAs).
         */
        internal fun defaultHttpClientBuilder(
            networkHelper: NetworkHelper? = null,
            trustManager: X509TrustManager = ShioriTls.systemTrustManager(),
            // KMK -->
            certificateTransparency: Boolean = true,
            // KMK <--
        ): OkHttpClient.Builder {
            val builder = networkHelper?.dohClientBuilder() ?: OkHttpClient.Builder()
            builder
                .retryOnConnectionFailure(false)
                .followRedirects(false)
                .followSslRedirects(false)
                .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
                .sslSocketFactory(ShioriTls.sslSocketFactory(trustManager), trustManager)
            // KMK -->
            if (certificateTransparency) {
                builder.addNetworkInterceptor(shioriCertificateTransparencyInterceptor(trustManager))
            }
            // KMK <--
            return builder
        }

        /**
         * Validates and normalizes one or more SPKI pins separated by newlines,
         * whitespace or commas. Accepts `sha256/<base64>` or a bare base64
         * SHA-256 hash. Returns a newline-separated normalized list, an empty
         * string when no pins are configured, or null when any pin is invalid.
         */
        fun normalizePins(raw: String): String? {
            val tokens = raw.split(Regex("[\\s,]+")).filter { it.isNotEmpty() }
            if (tokens.isEmpty()) return ""
            val normalized = tokens.map { token ->
                val value = token.removePrefix(PIN_PREFIX)
                if (value.isEmpty()) return null
                val decoded = try {
                    Base64.getDecoder().decode(value)
                } catch (_: IllegalArgumentException) {
                    return null
                }
                if (decoded.size != 32) return null
                PIN_PREFIX + value
            }
            return normalized.joinToString("\n")
        }

        /**
         * Validates and normalizes a user-entered Shiori server URL. A bare host
         * gets `https://` prepended, but cleartext URLs, embedded credentials,
         * queries and fragments are rejected. Returns the base URL without a
         * trailing slash, or null when invalid.
         */
        fun normalizeHost(host: String): String? {
            val trimmed = host.trim().trimEnd('/')
            if (trimmed.isEmpty()) return null
            val withScheme = if (trimmed.contains("://")) trimmed else "https://$trimmed"
            val url = withScheme.toHttpUrlOrNull() ?: return null
            if (url.scheme != "https") return null
            if (url.username.isNotEmpty() || url.password.isNotEmpty()) return null
            if (url.query != null || url.fragment != null) return null
            // KMK -->
            if (originForUrl(url) == null) return null
            // KMK <--
            return url.toString().trimEnd('/')
        }

        // KMK -->
        /**
         * Origin the signed request is bound to, derived from the URL OkHttp
         * will send as its `Host` header so the signed authority cannot drift
         * from the transport's normalization.
         */
        internal fun originForUrl(url: HttpUrl): ShioriAuth.Origin? {
            val host = if (url.host.contains(':')) "[${url.host}]" else url.host
            return ShioriAuth.Origin.parse(url.scheme, "$host:${url.port}")
        }
        // KMK <--
    }

    /**
     * Returns the client for [host], with the configured SPKI pins applied to
     * that host's certificate chain. Null when the pin configuration or host is
     * invalid, so callers fail closed.
     */
    internal fun clientFor(host: String): OkHttpClient? {
        val normalized = normalizePins(pins) ?: return null
        val base = baseUrl(host) ?: return null
        if (normalized.isEmpty()) return client
        val hostname = base.toHttpUrlOrNull()?.host ?: return null
        val pinner = CertificatePinner.Builder().apply {
            normalized.lines().forEach { add(hostname, it) }
        }.build()
        return client.newBuilder().certificatePinner(pinner).build()
    }

    private fun invalidPinError(): ShioriError = ShioriError.Network(
        IllegalArgumentException("Shiori TLS pin configuration is invalid"),
    )
    // KMK <--

    // --- wire types (docs/04-api.md) ---

    @Serializable
    private data class CreateAccountRequest(
        val scheme: Int,
        @SerialName("account_id") val accountId: String,
        @SerialName("public_key") val publicKey: String,
    )

    @Serializable
    private data class CreateAccountResponse(
        @SerialName("expires_at") val expiresAt: Long? = null,
    )

    @Serializable
    private data class ErrorEnvelope(
        val error: ErrorBody,
    )

    @Serializable
    private data class ErrorBody(
        val code: String,
        val message: String,
    )

    // --- results ---

    sealed class ShioriError {
        data class Api(val httpCode: Int, val code: String?, val message: String?) : ShioriError()
        data class Network(val cause: Throwable) : ShioriError()
        // KMK -->
        data class Protocol(val message: String) : ShioriError()
        data class CertificateTransparency(val host: String) : ShioriError()
        // KMK <--
    }

    sealed class CreateAccountResult {
        data class Ok(val expiresAt: Long?) : CreateAccountResult()
        data class Failed(val error: ShioriError) : CreateAccountResult()
    }

    sealed class PullResult {
        data class Data(val version: Long, val updatedAt: Long, val blob: ByteArray) : PullResult()
        data object Empty : PullResult()
        data class Failed(val error: ShioriError) : PullResult()
    }

    data class RemoteBlob(val version: Long, val updatedAt: Long, val blob: ByteArray)

    sealed class PushResult {
        data class Ok(val version: Long, val updatedAt: Long) : PushResult()
        data class Conflict(val current: RemoteBlob?) : PushResult()
        data class Failed(val error: ShioriError) : PushResult()
    }

    sealed class DeleteResult {
        data object Ok : DeleteResult()
        data class Failed(val error: ShioriError) : DeleteResult()
    }

    private fun signedHeaders(
        derived: DerivedKeys,
        // KMK -->
        origin: ShioriAuth.Origin,
        // KMK <--
        method: String,
        path: String,
        body: ByteArray,
    ): Headers {
        val timestamp = System.currentTimeMillis() / 1000
        val nonceB64 = B64.encode(ByteArray(16).also { random.nextBytes(it) })
        // KMK -->
        val signature = ShioriAuth.sign(derived.signingKey, origin, method, path, timestamp, nonceB64, body)
        // KMK <--
        return Headers.Builder()
            .add("X-Shiori-Account", derived.accountIdHex)
            .add("X-Shiori-Timestamp", timestamp.toString())
            .add("X-Shiori-Nonce", nonceB64)
            .add("X-Shiori-Signature", ShioriAuth.encodeSignature(signature))
            .build()
    }

    // KMK -->
    private fun baseUrl(host: String): String? = normalizeHost(host)

    private fun originForBase(base: String): ShioriAuth.Origin? = base.toHttpUrlOrNull()?.let(::originForUrl)

    private fun invalidHostError(): ShioriError = ShioriError.Network(
        IllegalArgumentException("Shiori server URL must be a valid https:// URL"),
    )
    // KMK <--

    private fun parseError(response: Response): ShioriError {
        val bodyStr = try {
            response.body.string()
        } catch (e: Exception) {
            ""
        }
        val parsed = try {
            json.decodeFromString(ErrorEnvelope.serializer(), bodyStr)
        } catch (e: Exception) {
            null
        }
        return ShioriError.Api(response.code, parsed?.error?.code, parsed?.error?.message ?: bodyStr.ifBlank { null })
    }

    // KMK -->
    /** Metadata headers are non-negative decimal integers; anything else is a protocol error. */
    private fun parseMetadataHeader(response: Response, name: String): Long? {
        val raw = response.header(name) ?: return null
        if (raw.isEmpty() || !raw.all { it in '0'..'9' }) return null
        return raw.toLongOrNull()
    }

    private fun protocolError(message: String): ShioriError = ShioriError.Protocol(message)
    // KMK <--

    /** `POST /v2/account` — create (provisional; idempotent per spec). */
    suspend fun createAccount(host: String, derived: DerivedKeys): CreateAccountResult {
        val path = "/v2/account"
        // KMK -->
        val base = baseUrl(host) ?: return CreateAccountResult.Failed(invalidHostError())
        val origin = originForBase(base) ?: return CreateAccountResult.Failed(invalidHostError())
        val callClient = clientFor(host) ?: return CreateAccountResult.Failed(invalidPinError())
        // KMK <--
        val bodyObj = CreateAccountRequest(
            scheme = 1,
            accountId = derived.accountIdHex,
            publicKey = B64.encode(derived.publicKey.encoded),
        )
        val bodyBytes = json.encodeToString(CreateAccountRequest.serializer(), bodyObj).toByteArray(Charsets.UTF_8)
        // KMK -->
        val headers = signedHeaders(derived, origin, "POST", path, bodyBytes)
        // KMK <--
        val request = POST(
            // KMK -->
            url = base + path,
            // KMK <--
            headers = headers,
            body = bodyBytes.toRequestBody("application/json; charset=utf-8".toMediaType()),
        )
        return try {
            // KMK -->
            callClient.newCall(request).await().use { response ->
                // KMK <--
                if (response.code == 201) {
                    val parsed = json.decodeFromString(CreateAccountResponse.serializer(), response.body.string())
                    CreateAccountResult.Ok(parsed.expiresAt)
                } else {
                    CreateAccountResult.Failed(parseError(response))
                }
            }
            // KMK -->
        } catch (e: Exception) {
            val ctHost = e.certificateTransparencyHost()
            if (ctHost != null) {
                CreateAccountResult.Failed(ShioriError.CertificateTransparency(ctHost))
            } else {
                CreateAccountResult.Failed(ShioriError.Network(e))
            }
        }
        // KMK <--
    }

    /** `GET /v2/sync` — pull. Side effect on the server: confirms a provisional account. */
    suspend fun pullSync(host: String, derived: DerivedKeys): PullResult {
        val path = "/v2/sync"
        // KMK -->
        val base = baseUrl(host) ?: return PullResult.Failed(invalidHostError())
        val origin = originForBase(base) ?: return PullResult.Failed(invalidHostError())
        val callClient = clientFor(host) ?: return PullResult.Failed(invalidPinError())
        // KMK <--
        // KMK -->
        val headers = signedHeaders(derived, origin, "GET", path, ByteArray(0))
        // KMK <--
        val request = GET(
            // KMK -->
            url = base + path,
            // KMK <--
            headers = headers,
        )
        return try {
            // KMK -->
            callClient.newCall(request).await().use { response ->
                // KMK <--
                when (response.code) {
                    200 -> {
                        // KMK -->
                        val version = parseMetadataHeader(response, "X-Shiori-Version")
                        val updatedAt = parseMetadataHeader(response, "X-Shiori-Updated-At")
                        if (version == null || updatedAt == null) {
                            return PullResult.Failed(
                                protocolError("GET /v2/sync response is missing or has an invalid X-Shiori-Version / X-Shiori-Updated-At header"),
                            )
                        }
                        PullResult.Data(version, updatedAt, response.body.bytes())
                        // KMK <--
                    }
                    204 -> PullResult.Empty
                    else -> PullResult.Failed(parseError(response))
                }
            }
            // KMK -->
        } catch (e: Exception) {
            val ctHost = e.certificateTransparencyHost()
            if (ctHost != null) {
                PullResult.Failed(ShioriError.CertificateTransparency(ctHost))
            } else {
                PullResult.Failed(ShioriError.Network(e))
            }
        }
        // KMK <--
    }

    /** `PUT /v2/sync` — push with optimistic concurrency (`parentVersion`, `0` for a first push). */
    suspend fun pushSync(host: String, derived: DerivedKeys, parentVersion: Long, blob: ByteArray): PushResult {
        val path = "/v2/sync"
        // KMK -->
        val base = baseUrl(host) ?: return PushResult.Failed(invalidHostError())
        val origin = originForBase(base) ?: return PushResult.Failed(invalidHostError())
        val callClient = clientFor(host) ?: return PushResult.Failed(invalidPinError())
        if (parentVersion < 0) return PushResult.Failed(protocolError("X-Shiori-Parent-Version must be non-negative"))
        val headers = signedHeaders(derived, origin, "PUT", path, blob)
            .newBuilder()
            .add("X-Shiori-Parent-Version", parentVersion.toString())
            .build()
        // KMK <--
        val request = PUT(
            // KMK -->
            url = base + path,
            // KMK <--
            headers = headers,
            // KMK -->
            body = blob.toRequestBody("application/octet-stream".toMediaType()),
            // KMK <--
        )
        return try {
            // KMK -->
            callClient.newCall(request).await().use { response ->
                // KMK <--
                when (response.code) {
                    200 -> {
                        // KMK -->
                        val version = parseMetadataHeader(response, "X-Shiori-Version")
                        val updatedAt = parseMetadataHeader(response, "X-Shiori-Updated-At")
                        if (version == null || updatedAt == null) {
                            return PushResult.Failed(
                                protocolError("PUT /v2/sync response is missing or has an invalid X-Shiori-Version / X-Shiori-Updated-At header"),
                            )
                        }
                        PushResult.Ok(version, updatedAt)
                        // KMK <--
                    }
                    409 -> {
                        // KMK -->
                        val body = response.body.bytes()
                        val versionHeader = response.header("X-Shiori-Current-Version")
                        val updatedAtHeader = response.header("X-Shiori-Current-Updated-At")
                        if (versionHeader == null && updatedAtHeader == null) {
                            if (body.isEmpty()) {
                                PushResult.Conflict(null)
                            } else {
                                PushResult.Failed(
                                    protocolError("409 version_conflict carried a blob without X-Shiori-Current-* headers"),
                                )
                            }
                        } else {
                            val version = parseMetadataHeader(response, "X-Shiori-Current-Version")
                            val updatedAt = parseMetadataHeader(response, "X-Shiori-Current-Updated-At")
                            if (version == null || updatedAt == null) {
                                PushResult.Failed(
                                    protocolError("409 version_conflict has a missing or invalid X-Shiori-Current-Version / X-Shiori-Current-Updated-At header"),
                                )
                            } else {
                                PushResult.Conflict(RemoteBlob(version, updatedAt, body))
                            }
                        }
                        // KMK <--
                    }
                    else -> PushResult.Failed(parseError(response))
                }
            }
            // KMK -->
        } catch (e: Exception) {
            val ctHost = e.certificateTransparencyHost()
            if (ctHost != null) {
                PushResult.Failed(ShioriError.CertificateTransparency(ctHost))
            } else {
                PushResult.Failed(ShioriError.Network(e))
            }
        }
        // KMK <--
    }

    /**
     * `DELETE /v2/account` — immediate self-deletion. Per spec, a `401`
     * here is indistinguishable from "already gone" and is treated as
     * success — see shiori-rs/docs/04-api.md#delete-v2account--immediate-self-deletion.
     */
    suspend fun deleteAccount(host: String, derived: DerivedKeys): DeleteResult {
        val path = "/v2/account"
        // KMK -->
        val base = baseUrl(host) ?: return DeleteResult.Failed(invalidHostError())
        val origin = originForBase(base) ?: return DeleteResult.Failed(invalidHostError())
        val callClient = clientFor(host) ?: return DeleteResult.Failed(invalidPinError())
        // KMK <--
        // KMK -->
        val headers = signedHeaders(derived, origin, "DELETE", path, ByteArray(0))
        // KMK <--
        val request = DELETE(
            // KMK -->
            url = base + path,
            // KMK <--
            headers = headers,
            body = ByteArray(0).toRequestBody(null),
        )
        return try {
            // KMK -->
            callClient.newCall(request).await().use { response ->
                // KMK <--
                when (response.code) {
                    204, 401 -> DeleteResult.Ok
                    else -> DeleteResult.Failed(parseError(response))
                }
            }
            // KMK -->
        } catch (e: Exception) {
            val ctHost = e.certificateTransparencyHost()
            if (ctHost != null) {
                DeleteResult.Failed(ShioriError.CertificateTransparency(ctHost))
            } else {
                DeleteResult.Failed(ShioriError.Network(e))
            }
        }
        // KMK <--
    }
}
