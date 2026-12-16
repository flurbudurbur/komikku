package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.data.sync.shiori.crypto.B64
import eu.kanade.tachiyomi.data.sync.shiori.crypto.DerivedKeys
import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import eu.kanade.tachiyomi.data.sync.shiori.crypto.ShioriAuth
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import okhttp3.Headers
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.jupiter.api.Test

class ShioriApiClientV2Test {

    private val host = "https://sync.example.com"
    private val derived = RootKey.generate().derive()

    private class Recorder {
        var request: Request? = null
    }

    private fun clientResponding(recorder: Recorder, handler: (Request) -> Response): OkHttpClient =
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val request = chain.request()
                recorder.request = request
                handler(request)
            }
            .build()

    private fun response(
        request: Request,
        code: Int,
        body: ByteArray = ByteArray(0),
        headers: List<Pair<String, String>> = emptyList(),
    ): Response = Response.Builder()
        .request(request)
        .protocol(Protocol.HTTP_1_1)
        .code(code)
        .message("test")
        .apply {
            val builder = Headers.Builder()
            headers.forEach { builder.add(it.first, it.second) }
            this.headers(builder.build())
        }
        .body(body.toResponseBody("application/octet-stream".toMediaType()))
        .build()

    private fun requestBodyBytes(request: Request): ByteArray {
        val buffer = Buffer()
        request.body?.writeTo(buffer)
        return buffer.readByteArray()
    }

    private fun verifyRequestSignature(request: Request, body: ByteArray) {
        val timestamp = request.header("X-Shiori-Timestamp")!!.toLong()
        val nonce = request.header("X-Shiori-Nonce")!!
        val encoded = request.header("X-Shiori-Signature")!!
        encoded.startsWith("v2:") shouldBe true
        val signature = B64.decode(encoded.removePrefix("v2:"))
        val origin = ShioriAuth.Origin.parse("https", "sync.example.com")!!
        val message = ShioriAuth.canonicalString(
            origin,
            request.method,
            request.url.encodedPath,
            timestamp,
            nonce,
            body,
        ).toByteArray(Charsets.UTF_8)
        val verifier = Ed25519Signer()
        verifier.init(false, derived.publicKey)
        verifier.update(message, 0, message.size)
        verifier.verifySignature(signature) shouldBe true
    }

    @Test
    fun `pull reads raw body and metadata headers from v2 sync`() = runTest {
        val recorder = Recorder()
        val blob = byteArrayOf(1, 2, 3, 4, 5)
        val client = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(recorder) { request ->
                response(
                    request,
                    code = 200,
                    body = blob,
                    headers = listOf(
                        "X-Shiori-Version" to "7",
                        "X-Shiori-Updated-At" to "1730000000",
                    ),
                )
            },
        )

        val result = client.pullSync(host, derived)
        result shouldBe ShioriApiClient.PullResult.Data(7, 1730000000, blob)

        val request = recorder.request!!
        request.method shouldBe "GET"
        request.url.encodedPath shouldBe "/v2/sync"
        requestBodyBytes(request) shouldBe ByteArray(0)
        request.header("X-Shiori-Account") shouldBe derived.accountIdHex
        verifyRequestSignature(request, ByteArray(0))
    }

    @Test
    fun `pull returns empty on 204`() = runTest {
        val recorder = Recorder()
        val client = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(recorder) { response(it, 204) },
        )

        client.pullSync(host, derived) shouldBe ShioriApiClient.PullResult.Empty
    }

    @Test
    fun `pull rejects missing or malformed metadata headers`() = runTest {
        for (headers in listOf(
            emptyList(),
            listOf("X-Shiori-Version" to "7"),
            listOf("X-Shiori-Version" to "-1", "X-Shiori-Updated-At" to "1"),
            listOf("X-Shiori-Version" to "7", "X-Shiori-Updated-At" to "abc"),
            listOf("X-Shiori-Version" to "7", "X-Shiori-Updated-At" to ""),
        )) {
            val client = ShioriApiClient(
                Json,
                testNetworkHelper(),
                client = clientResponding(Recorder()) { response(it, 200, byteArrayOf(9), headers) },
            )
            client.pullSync(host, derived).shouldBeInstanceOf<ShioriApiClient.PullResult.Failed>()
        }
    }

    @Test
    fun `push sends raw blob body parent version and reads metadata headers`() = runTest {
        val recorder = Recorder()
        val blob = ByteArray(300) { (it % 251).toByte() }
        val client = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(recorder) { request ->
                response(
                    request,
                    code = 200,
                    headers = listOf(
                        "X-Shiori-Version" to "4",
                        "X-Shiori-Updated-At" to "1730000001",
                    ),
                )
            },
        )

        val result = client.pushSync(host, derived, parentVersion = 3, blob = blob)
        result shouldBe ShioriApiClient.PushResult.Ok(4, 1730000001)

        val request = recorder.request!!
        request.method shouldBe "PUT"
        request.url.encodedPath shouldBe "/v2/sync"
        request.body?.contentType()?.toString() shouldBe "application/octet-stream"
        request.header("X-Shiori-Parent-Version") shouldBe "3"
        requestBodyBytes(request) shouldBe blob
        verifyRequestSignature(request, blob)
    }

    @Test
    fun `push conflict with current returns raw blob and metadata headers`() = runTest {
        val recorder = Recorder()
        val current = byteArrayOf(9, 8, 7, 6)
        val client = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(recorder) { request ->
                response(
                    request,
                    code = 409,
                    body = current,
                    headers = listOf(
                        "X-Shiori-Current-Version" to "5",
                        "X-Shiori-Current-Updated-At" to "1730000002",
                    ),
                )
            },
        )

        client.pushSync(host, derived, 1, byteArrayOf(1)) shouldBe
            ShioriApiClient.PushResult.Conflict(ShioriApiClient.RemoteBlob(5, 1730000002, current))
    }

    @Test
    fun `push conflict without headers or body is no current blob`() = runTest {
        val recorder = Recorder()
        val client = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(recorder) { response(it, 409) },
        )

        client.pushSync(host, derived, 2, byteArrayOf(1)) shouldBe ShioriApiClient.PushResult.Conflict(null)
    }

    @Test
    fun `push conflict rejects malformed or partial current metadata`() = runTest {
        for ((body, headers) in listOf(
            byteArrayOf(1, 2) to emptyList(),
            byteArrayOf(1, 2) to listOf("X-Shiori-Current-Version" to "5"),
            byteArrayOf(1, 2) to listOf("X-Shiori-Current-Version" to "bad", "X-Shiori-Current-Updated-At" to "1"),
            byteArrayOf(1, 2) to listOf("X-Shiori-Current-Version" to "5", "X-Shiori-Current-Updated-At" to "bad"),
        )) {
            val client = ShioriApiClient(
                Json,
                testNetworkHelper(),
                client = clientResponding(Recorder()) { response(it, 409, body, headers) },
            )
            client.pushSync(host, derived, 1, byteArrayOf(1)).shouldBeInstanceOf<ShioriApiClient.PushResult.Failed>()
        }
    }

    @Test
    fun `push success rejects missing metadata header`() = runTest {
        val client = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(Recorder()) { response(it, 200, headers = listOf("X-Shiori-Version" to "4")) },
        )

        client.pushSync(host, derived, 0, byteArrayOf(1)).shouldBeInstanceOf<ShioriApiClient.PushResult.Failed>()
    }

    @Test
    fun `413 blob_too_large and 404 are parsed as JSON error envelopes`() = runTest {
        val tooLarge = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(Recorder()) { request ->
                response(
                    request,
                    code = 413,
                    body = """{"error":{"code":"blob_too_large","message":"too big"}}""".toByteArray(),
                )
            },
        )
        val error = tooLarge.pushSync(host, derived, 0, byteArrayOf(1))
            .shouldBeInstanceOf<ShioriApiClient.PushResult.Failed>().error
            .shouldBeInstanceOf<ShioriApiClient.ShioriError.Api>()
        error.httpCode shouldBe 413
        error.code shouldBe "blob_too_large"
        error.message shouldBe "too big"

        val notFound = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(Recorder()) { request ->
                response(
                    request,
                    code = 404,
                    body = """{"error":{"code":"not_found","message":"no route"}}""".toByteArray(),
                )
            },
        )
        val missing = notFound.pullSync(host, derived)
            .shouldBeInstanceOf<ShioriApiClient.PullResult.Failed>().error
            .shouldBeInstanceOf<ShioriApiClient.ShioriError.Api>()
        missing.httpCode shouldBe 404
        missing.code shouldBe "not_found"
    }

    @Test
    fun `redirect responses are failed results on v2 paths`() = runTest {
        val recorder = Recorder()
        val client = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(recorder) { request ->
                response(request, 302, headers = listOf("Location" to "https://elsewhere.example.com/"))
            },
        )

        val error = client.pushSync(host, derived, 0, byteArrayOf(1))
            .shouldBeInstanceOf<ShioriApiClient.PushResult.Failed>().error
            .shouldBeInstanceOf<ShioriApiClient.ShioriError.Api>()
        error.httpCode shouldBe 302
        recorder.request!!.url.encodedPath shouldBe "/v2/sync"
    }

    @Test
    fun `create and delete use v2 account paths`() = runTest {
        val createRecorder = Recorder()
        val createClient = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(createRecorder) { request ->
                response(request, 201, """{"expires_at":1730000300}""".toByteArray())
            },
        )
        createClient.createAccount(host, derived) shouldBe ShioriApiClient.CreateAccountResult.Ok(1730000300)
        createRecorder.request!!.method shouldBe "POST"
        createRecorder.request!!.url.encodedPath shouldBe "/v2/account"
        val createBody = requestBodyBytes(createRecorder.request!!)
        verifyRequestSignature(createRecorder.request!!, createBody)

        val deleteRecorder = Recorder()
        val deleteClient = ShioriApiClient(
            Json,
            testNetworkHelper(),
            client = clientResponding(deleteRecorder) { response(it, 204) },
        )
        deleteClient.deleteAccount(host, derived) shouldBe ShioriApiClient.DeleteResult.Ok
        deleteRecorder.request!!.method shouldBe "DELETE"
        deleteRecorder.request!!.url.encodedPath shouldBe "/v2/account"
        requestBodyBytes(deleteRecorder.request!!).shouldBeEmpty()
    }
}
