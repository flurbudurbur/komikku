package eu.kanade.tachiyomi.data.sync.service

import android.util.Log
import eu.kanade.domain.sync.SyncPreferences
import eu.kanade.tachiyomi.data.backup.models.Backup
import eu.kanade.tachiyomi.data.backup.models.BackupManga
import eu.kanade.tachiyomi.data.sync.SyncNotifier
import eu.kanade.tachiyomi.data.sync.shiori.ShioriApiClient
import eu.kanade.tachiyomi.data.sync.shiori.ShioriServerUpdatePrompt
import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import eu.kanade.tachiyomi.data.sync.shiori.crypto.ShioriBlob
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.slot
import io.mockk.unmockkStatic
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.protobuf.ProtoBuf
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import tachiyomi.core.common.preference.Preference
import java.util.Base64

class ShioriSyncServiceTest {

    @BeforeEach
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.getStackTraceString(any()) } returns ""
        every { Log.println(any(), any(), any()) } returns 0
    }

    @AfterEach
    fun tearDown() {
        unmockkStatic(Log::class)
    }

    private val rootKey = RootKey.parse("JYSJ2WHHMZJF3ZTTT28R5NK4FHAW9KZ3").getOrThrow()
    private val derived = rootKey.derive()
    private val accountKey = derived.accountIdHex
    private val host = "https://sync.example.com"

    private class MemoryPreference<T>(initial: T) : Preference<T> {
        var value: T = initial
        override fun key(): String = "test"
        override fun get(): T = value
        override fun set(value: T) {
            this.value = value
        }
        override fun isSet(): Boolean = true
        override fun delete() = Unit
        override fun defaultValue(): T = value
        override fun changes(): Flow<T> = flowOf(value)
        override fun stateIn(scope: kotlinx.coroutines.CoroutineScope): StateFlow<T> = MutableStateFlow(value)
    }

    private inner class Harness(storedVersion: Long = 0, storedBase: String = "", paddingSize: Int = 0) {
        val versionPref = MemoryPreference(storedVersion)
        val basePref = MemoryPreference(storedBase)
        val paddingPref = MemoryPreference(paddingSize)
        val errors = mutableListOf<String?>()
        val apiClient = mockk<ShioriApiClient>()
        val notifier = mockk<SyncNotifier> {
            every { showSyncError(any()) } answers { errors.add(firstArg()) }
        }
        val prefs = mockk<SyncPreferences> {
            every { shioriHost } returns MemoryPreference(host)
            every { shioriRootKey } returns MemoryPreference(rootKey.canonicalString())
            every { shioriBlobPaddingSize } returns paddingPref
            every { shioriLastSyncedVersion(accountKey) } returns versionPref
            every { shioriLastSyncedBase(accountKey) } returns basePref
            every { uniqueDeviceID() } returns "device"
        }
        val service = ShioriSyncService(
            context = mockk(relaxed = true),
            json = Json,
            syncPreferences = prefs,
            notifier = notifier,
            protoBuf = ProtoBuf,
            apiClient = apiClient,
        )
    }

    private fun sealedEmptyBackup(): Pair<Backup, ByteArray> {
        val backup = Backup(backupManga = emptyList())
        val plaintext = ProtoBuf.encodeToByteArray(Backup.serializer(), backup)
        return backup to ShioriBlob.seal(derived.dataKey, ByteArray(24) { 1 }, plaintext)
    }

    private fun storedBaseBytes(pref: MemoryPreference<String>): ByteArray =
        Base64.getDecoder().decode(pref.value)

    private fun assertStoredBaseIsZstdOf(pref: MemoryPreference<String>, backup: Backup) {
        val compressed = storedBaseBytes(pref)
        ShioriBlob.decompress(compressed, ShioriBlob.CODEC_ZSTD) shouldBe
            ProtoBuf.encodeToByteArray(Backup.serializer(), backup)
    }

    @Test
    fun `second sync skips account creation and no-op push`() = runTest {
        val (backup, blob) = sealedEmptyBackup()
        val h = Harness(storedVersion = 5)
        coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
        coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Data(5, 100L, blob)
        coEvery { h.apiClient.pushSync(any(), any(), any(), any()) } returns ShioriApiClient.PushResult.Ok(6, 101L)

        val result = h.service.doSync(SyncData(deviceId = "device", backup = backup))

        result shouldBe backup
        coVerify(exactly = 0) { h.apiClient.createAccount(any(), any()) }
        coVerify(exactly = 0) { h.apiClient.pushSync(any(), any(), any(), any()) }
        h.versionPref.value shouldBe 5L
        assertStoredBaseIsZstdOf(h.basePref, backup)
    }

    @Test
    fun `first sync creates the account then pushes`() = runTest {
        val (backup, _) = sealedEmptyBackup()
        val h = Harness(storedVersion = 0)
        coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
        coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Empty
        coEvery { h.apiClient.pushSync(host, any(), 0L, any()) } returns ShioriApiClient.PushResult.Ok(1, 50L)

        val result = h.service.doSync(SyncData(deviceId = "device", backup = backup))

        result shouldBe backup
        coVerify(exactly = 1) { h.apiClient.createAccount(host, any()) }
        coVerify(exactly = 1) { h.apiClient.pushSync(host, any(), 0L, any()) }
        h.versionPref.value shouldBe 1L
        assertStoredBaseIsZstdOf(h.basePref, backup)
    }

    @Test
    fun `legacy zlib base snapshot still feeds the three-way merge and is rewritten as zstd`() = runTest {
        val manga = BackupManga(source = 1, url = "/manga/1", title = "Manga").apply {
            favorite = true
            version = 1
            favoriteModifiedAt = 100
        }
        val remoteBackup = Backup(backupManga = listOf(manga))
        val remotePlaintext = ProtoBuf.encodeToByteArray(Backup.serializer(), remoteBackup)
        val remoteBlob = ShioriBlob.seal(derived.dataKey, ByteArray(24) { 2 }, remotePlaintext)
        val legacyBase = Base64.getEncoder().encodeToString(
            ShioriBlob.compress(remotePlaintext, ShioriBlob.CODEC_ZLIB),
        )
        val localBackup = Backup(backupManga = emptyList())
        val h = Harness(storedVersion = 3, storedBase = legacyBase)
        coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
        coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Data(3, 100L, remoteBlob)
        coEvery { h.apiClient.pushSync(host, any(), 3L, any()) } returns ShioriApiClient.PushResult.Ok(4, 101L)

        val result = h.service.doSync(SyncData(deviceId = "device", backup = localBackup))

        result shouldBe localBackup
        coVerify(exactly = 1) { h.apiClient.pushSync(host, any(), 3L, any()) }
        h.versionPref.value shouldBe 4L
        assertStoredBaseIsZstdOf(h.basePref, localBackup)
    }

    @Test
    fun `expired account 401 is not re-created and reports the honest message`() = runTest {
        val (backup, _) = sealedEmptyBackup()
        val h = Harness(storedVersion = 2)
        coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
        coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Failed(
            ShioriApiClient.ShioriError.Api(401, "unauthorized", "unauthorized"),
        )

        val result = h.service.doSync(SyncData(deviceId = "device", backup = backup))

        result shouldBe null
        coVerify(exactly = 0) { h.apiClient.createAccount(any(), any()) }
        h.errors shouldBe listOf("Shiori sync failed: key not recognized, or the account expired.")
    }

    @Test
    fun `default padding pads the pushed blob with Padme`() = runTest {
        val backup = Backup(
            backupManga = listOf(BackupManga(source = 1, url = "/manga/1", title = "Manga")),
        )
        val h = Harness(storedVersion = 0)
        coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
        coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Empty
        coEvery { h.apiClient.pushSync(host, any(), 0L, any()) } returns ShioriApiClient.PushResult.Ok(1, 50L)

        h.service.doSync(SyncData(deviceId = "device", backup = backup)) shouldBe backup

        val pushed = slot<ByteArray>()
        coVerify(exactly = 1) { h.apiClient.pushSync(host, any(), 0L, capture(pushed)) }
        val plaintext = ProtoBuf.encodeToByteArray(Backup.serializer(), backup)
        val compressed = ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZSTD)
        pushed.captured.size shouldBe
            ShioriBlob.HEADER_LEN_V2 + ShioriBlob.AEAD_TAG_LEN + ShioriBlob.padmePaddedLen(4 + compressed.size)
        ShioriBlob.open(derived.dataKey, pushed.captured) shouldBe plaintext
    }

    @Test
    fun `adaptive bucket padding setting seals the pushed blob to a bucket`() = runTest {
        val (backup, _) = sealedEmptyBackup()
        val h = Harness(storedVersion = 0, paddingSize = -1)
        coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
        coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Empty
        coEvery { h.apiClient.pushSync(host, any(), 0L, any()) } returns ShioriApiClient.PushResult.Ok(1, 50L)

        h.service.doSync(SyncData(deviceId = "device", backup = backup)) shouldBe backup

        val pushed = slot<ByteArray>()
        coVerify(exactly = 1) { h.apiClient.pushSync(host, any(), 0L, capture(pushed)) }
        val plaintext = ProtoBuf.encodeToByteArray(Backup.serializer(), backup)
        val compressed = ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZSTD)
        pushed.captured.size shouldBe
            ShioriBlob.HEADER_LEN_V2 + ShioriBlob.AEAD_TAG_LEN + ShioriBlob.padBuckets(compressed).size
        ShioriBlob.open(derived.dataKey, pushed.captured) shouldBe plaintext
    }

    @Test
    fun `fixed-size padding seals the pushed blob to the configured size`() = runTest {
        val (backup, _) = sealedEmptyBackup()
        val h = Harness(storedVersion = 0, paddingSize = 64 * 1024)
        coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
        coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Empty
        coEvery { h.apiClient.pushSync(host, any(), 0L, any()) } returns ShioriApiClient.PushResult.Ok(1, 50L)

        h.service.doSync(SyncData(deviceId = "device", backup = backup)) shouldBe backup

        val pushed = slot<ByteArray>()
        coVerify(exactly = 1) { h.apiClient.pushSync(host, any(), 0L, capture(pushed)) }
        pushed.captured.size shouldBe 64 * 1024
        ShioriBlob.open(derived.dataKey, pushed.captured) shouldBe
            ProtoBuf.encodeToByteArray(Backup.serializer(), backup)
    }

    @Test
    fun `data too large for the fixed blob size surfaces a sync error without pushing`() = runTest {
        val (backup, _) = sealedEmptyBackup()
        val h = Harness(storedVersion = 0, paddingSize = 32)
        coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
        coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Empty

        h.service.doSync(SyncData(deviceId = "device", backup = backup)) shouldBe null

        coVerify(exactly = 0) { h.apiClient.pushSync(any(), any(), any(), any()) }
        h.errors.single().orEmpty() shouldContain "does not fit a fixed 32-byte blob"
    }

    @Test
    fun `rekey fails before creating a new account when fixed padding cannot fit`() = runTest {
        val backup = Backup(backupManga = emptyList())
        val h = Harness(storedVersion = 0, paddingSize = 32)

        val result = h.service.rekey(SyncData(deviceId = "device", backup = backup))

        (result as ShioriSyncService.RekeyResult.Failed).message shouldContain "does not fit a fixed 32-byte blob"
        coVerify(exactly = 0) { h.apiClient.createAccount(any(), any()) }
    }

    @Test
    fun `404 not_found raises the server update popup`() = runTest {
        val (backup, _) = sealedEmptyBackup()
        ShioriServerUpdatePrompt.dismiss()
        try {
            val h = Harness(storedVersion = 2)
            coEvery { h.apiClient.createAccount(host, any()) } returns ShioriApiClient.CreateAccountResult.Ok(null)
            coEvery { h.apiClient.pullSync(host, any()) } returns ShioriApiClient.PullResult.Failed(
                ShioriApiClient.ShioriError.Api(404, "not_found", "no route"),
            )

            h.service.doSync(SyncData(deviceId = "device", backup = backup)) shouldBe null

            ShioriServerUpdatePrompt.show.value shouldBe true
            h.errors.single().orEmpty() shouldContain "outdated"
        } finally {
            ShioriServerUpdatePrompt.dismiss()
        }
    }
}
