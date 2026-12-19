package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.domain.sync.SyncPreferences
import eu.kanade.tachiyomi.data.sync.SyncNotifier
import eu.kanade.tachiyomi.data.sync.service.ShioriSyncService
import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.serialization.json.Json
import kotlinx.serialization.protobuf.ProtoBuf
import org.junit.jupiter.api.Test
import tachiyomi.core.common.preference.Preference
import tachiyomi.core.common.preference.PreferenceStore
import javax.crypto.spec.SecretKeySpec

class ShioriLastSyncedBaseTest {

    private val account = "0123456789abcdef0123456789abcdef"
    private val legacyKey = Preference.appStateKey("shiori_last_synced_base_$account")
    private val encryptedKey = Preference.appStateKey("shiori_last_synced_base_${account}_enc")

    private class MapPreference(
        private val name: String,
        private val values: MutableMap<String, String>,
        private val default: String = "",
    ) : Preference<String> {
        override fun key(): String = name
        override fun get(): String = values[name] ?: default
        override fun set(value: String) {
            values[name] = value
        }
        override fun isSet(): Boolean = name in values
        override fun delete() {
            values.remove(name)
        }
        override fun defaultValue(): String = default
        override fun changes(): Flow<String> = flowOf(get())
        override fun stateIn(scope: CoroutineScope): StateFlow<String> = MutableStateFlow(get())
    }

    private class Harness(cipher: SecretCipher = testCipher(1)) {
        val values = mutableMapOf<String, String>()
        private val store = mockk<PreferenceStore>(relaxed = true) {
            every { getString(any(), any()) } answers {
                MapPreference(firstArg(), values, secondArg())
            }
        }
        val prefs = SyncPreferences(store, cipher)
    }

    @Test
    fun `base snapshot round-trips as an encrypted envelope`() {
        val h = Harness()
        val base = "BASE64-SNAPSHOT-VALUE"

        h.prefs.shioriLastSyncedBase(account).set(base)

        h.prefs.shioriLastSyncedBase(account).get() shouldBe base
        h.values.containsKey(legacyKey).shouldBeFalse()
        val stored = h.values.getValue(encryptedKey)
        stored shouldNotContain base
    }

    @Test
    fun `legacy plaintext base is migrated and removed`() {
        val h = Harness()
        h.values[legacyKey] = "LEGACY-BASE"

        h.prefs.shioriLastSyncedBase(account).get() shouldBe "LEGACY-BASE"

        h.values.containsKey(legacyKey).shouldBeFalse()
        val stored = h.values.getValue(encryptedKey)
        stored shouldNotContain "LEGACY-BASE"
        h.prefs.shioriLastSyncedBase(account).get() shouldBe "LEGACY-BASE"
    }

    @Test
    fun `tampered envelope yields no base and is kept`() {
        val h = Harness()
        h.values[encryptedKey] = "not-a-valid-envelope"

        h.prefs.shioriLastSyncedBase(account).get() shouldBe ""
        h.values[encryptedKey] shouldBe "not-a-valid-envelope"
    }

    @Test
    fun `clearing the base deletes both keys`() {
        val h = Harness()
        h.prefs.shioriLastSyncedBase(account).set("BASE")
        h.values[legacyKey] = "STRAY-LEGACY"

        h.prefs.shioriLastSyncedBase(account).delete()

        h.values.containsKey(legacyKey).shouldBeFalse()
        h.values.containsKey(encryptedKey).shouldBeFalse()
        h.prefs.shioriLastSyncedBase(account).get() shouldBe ""
    }

    @Test
    fun `reset sync state deletes both base keys`() {
        val h = Harness()
        val rootKey = RootKey.parse("JYSJ2WHHMZJF3ZTTT28R5NK4FHAW9KZ3").getOrThrow()
        h.prefs.shioriRootKey.set(rootKey.canonicalString())
        val accountKey = rootKey.derive().accountIdHex
        val accountLegacyKey = Preference.appStateKey("shiori_last_synced_base_$accountKey")
        val accountEncryptedKey = Preference.appStateKey("shiori_last_synced_base_${accountKey}_enc")
        h.prefs.shioriLastSyncedBase(accountKey).set("BASE")
        h.values[accountLegacyKey] = "STRAY-LEGACY"

        val service = ShioriSyncService(
            context = mockk(relaxed = true),
            json = Json,
            syncPreferences = h.prefs,
            notifier = mockk<SyncNotifier>(relaxed = true),
            protoBuf = ProtoBuf,
            apiClient = mockk<ShioriApiClient>(relaxed = true),
        )
        service.resetSyncState()

        h.values.containsKey(accountLegacyKey).shouldBeFalse()
        h.values.containsKey(accountEncryptedKey).shouldBeFalse()
    }

    private companion object {
        fun testCipher(seed: Byte): SecretCipher =
            AesGcmSecretCipher(SecretKeySpec(ByteArray(32) { seed }, "AES"))
    }
}
