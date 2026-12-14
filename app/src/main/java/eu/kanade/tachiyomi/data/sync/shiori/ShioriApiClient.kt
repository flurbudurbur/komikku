package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.data.sync.shiori.crypto.B64
import eu.kanade.tachiyomi.data.sync.shiori.crypto.DerivedKeys
import eu.kanade.tachiyomi.data.sync.shiori.crypto.ShioriAuth
import eu.kanade.tachiyomi.network.DELETE
import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.network.POST
import eu.kanade.tachiyomi.network.PUT
import eu.kanade.tachiyomi.network.await
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Headers
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.security.SecureRandom

/**
 * Thin client for the shiori-rs v1 API (shiori-rs/docs/04-api.md). Every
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
    private val client: OkHttpClient = defaultHttpClientBuilder().build(),
    // KMK <--
) {
    private val random = SecureRandom()

    // KMK -->
    companion object {
        /**
         * The Shiori client never follows redirects: the request signature covers
         * the path but not host or scheme, so a 3xx could forward signed headers
         * and the ciphertext body to another host (or downgrade https to http).
         */
        internal fun defaultHttpClientBuilder(): OkHttpClient.Builder = OkHttpClient.Builder()
            .retryOnConnectionFailure(false)
            .followRedirects(false)
            .followSslRedirects(false)
    }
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
    private data class SyncBlobResponse(
        val version: Long,
        @SerialName("updated_at") val updatedAt: Long,
        val blob: String,
    )

    @Serializable
    private data class PushSyncRequest(
        @SerialName("parent_version") val parentVersion: Long,
        val blob: String,
    )

    @Serializable
    private data class PushSyncResponse(
        val version: Long,
        @SerialName("updated_at") val updatedAt: Long,
    )

    @Serializable
    private data class PushConflictBody(
        val current: SyncBlobResponse? = null,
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
        method: String,
        path: String,
        body: ByteArray,
    ): Headers {
        val timestamp = System.currentTimeMillis() / 1000
        val nonceB64 = B64.encode(ByteArray(16).also { random.nextBytes(it) })
        val signature = ShioriAuth.sign(derived.signingKey, method, path, timestamp, nonceB64, body)
        return Headers.Builder()
            .add("X-Shiori-Account", derived.accountIdHex)
            .add("X-Shiori-Timestamp", timestamp.toString())
            .add("X-Shiori-Nonce", nonceB64)
            .add("X-Shiori-Signature", ShioriAuth.encodeSignature(signature))
            .build()
    }

    // KMK -->
    private fun baseUrl(host: String): String? = normalizeHost(host)

    private fun invalidHostError(): ShioriError = ShioriError.Network(
        IllegalArgumentException("Shiori server URL must be a valid https:// URL"),
    )

    companion object {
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
            return url.toString().trimEnd('/')
        }
    }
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

    /** `POST /v1/account` — create (provisional; idempotent per spec). */
    suspend fun createAccount(host: String, derived: DerivedKeys): CreateAccountResult {
        val path = "/v1/account"
        // KMK -->
        val base = baseUrl(host) ?: return CreateAccountResult.Failed(invalidHostError())
        // KMK <--
        val bodyObj = CreateAccountRequest(
            scheme = 1,
            accountId = derived.accountIdHex,
            publicKey = B64.encode(derived.publicKey.encoded),
        )
        val bodyBytes = json.encodeToString(CreateAccountRequest.serializer(), bodyObj).toByteArray(Charsets.UTF_8)
        val headers = signedHeaders(derived, "POST", path, bodyBytes)
        val request = POST(
            // KMK -->
            url = base + path,
            // KMK <--
            headers = headers,
            body = bodyBytes.toRequestBody("application/json; charset=utf-8".toMediaType()),
        )
        return try {
            client.newCall(request).await().use { response ->
                if (response.code == 201) {
                    val parsed = json.decodeFromString(CreateAccountResponse.serializer(), response.body.string())
                    CreateAccountResult.Ok(parsed.expiresAt)
                } else {
                    CreateAccountResult.Failed(parseError(response))
                }
            }
        } catch (e: Exception) {
            CreateAccountResult.Failed(ShioriError.Network(e))
        }
    }

    /** `GET /v1/sync` — pull. Side effect on the server: confirms a provisional account. */
    suspend fun pullSync(host: String, derived: DerivedKeys): PullResult {
        val path = "/v1/sync"
        // KMK -->
        val base = baseUrl(host) ?: return PullResult.Failed(invalidHostError())
        // KMK <--
        val headers = signedHeaders(derived, "GET", path, ByteArray(0))
        val request = GET(
            // KMK -->
            url = base + path,
            // KMK <--
            headers = headers,
        )
        return try {
            client.newCall(request).await().use { response ->
                when (response.code) {
                    200 -> {
                        val parsed = json.decodeFromString(SyncBlobResponse.serializer(), response.body.string())
                        PullResult.Data(parsed.version, parsed.updatedAt, B64.decode(parsed.blob))
                    }
                    204 -> PullResult.Empty
                    else -> PullResult.Failed(parseError(response))
                }
            }
        } catch (e: Exception) {
            PullResult.Failed(ShioriError.Network(e))
        }
    }

    /** `PUT /v1/sync` — push with optimistic concurrency (`parentVersion`, `0` for a first push). */
    suspend fun pushSync(host: String, derived: DerivedKeys, parentVersion: Long, blob: ByteArray): PushResult {
        val path = "/v1/sync"
        // KMK -->
        val base = baseUrl(host) ?: return PushResult.Failed(invalidHostError())
        // KMK <--
        val bodyObj = PushSyncRequest(parentVersion = parentVersion, blob = B64.encode(blob))
        val bodyBytes = json.encodeToString(PushSyncRequest.serializer(), bodyObj).toByteArray(Charsets.UTF_8)
        val headers = signedHeaders(derived, "PUT", path, bodyBytes)
        val request = PUT(
            // KMK -->
            url = base + path,
            // KMK <--
            headers = headers,
            body = bodyBytes.toRequestBody("application/json; charset=utf-8".toMediaType()),
        )
        return try {
            client.newCall(request).await().use { response ->
                when (response.code) {
                    200 -> {
                        val parsed = json.decodeFromString(PushSyncResponse.serializer(), response.body.string())
                        PushResult.Ok(parsed.version, parsed.updatedAt)
                    }
                    409 -> {
                        val parsed = json.decodeFromString(PushConflictBody.serializer(), response.body.string())
                        val current = parsed.current?.let { RemoteBlob(it.version, it.updatedAt, B64.decode(it.blob)) }
                        PushResult.Conflict(current)
                    }
                    else -> PushResult.Failed(parseError(response))
                }
            }
        } catch (e: Exception) {
            PushResult.Failed(ShioriError.Network(e))
        }
    }

    /**
     * `DELETE /v1/account` — immediate self-deletion. Per spec, a `401`
     * here is indistinguishable from "already gone" and is treated as
     * success — see shiori-rs/docs/04-api.md#delete-v1account--immediate-self-deletion.
     */
    suspend fun deleteAccount(host: String, derived: DerivedKeys): DeleteResult {
        val path = "/v1/account"
        // KMK -->
        val base = baseUrl(host) ?: return DeleteResult.Failed(invalidHostError())
        // KMK <--
        val headers = signedHeaders(derived, "DELETE", path, ByteArray(0))
        val request = DELETE(
            // KMK -->
            url = base + path,
            // KMK <--
            headers = headers,
            body = ByteArray(0).toRequestBody(null),
        )
        return try {
            client.newCall(request).await().use { response ->
                when (response.code) {
                    204, 401 -> DeleteResult.Ok
                    else -> DeleteResult.Failed(parseError(response))
                }
            }
        } catch (e: Exception) {
            DeleteResult.Failed(ShioriError.Network(e))
        }
    }
}
