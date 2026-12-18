package eu.kanade.tachiyomi.data.sync.shiori

import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.flowOf
import org.junit.jupiter.api.Test
import tachiyomi.core.common.preference.Preference
import javax.crypto.spec.SecretKeySpec

class EncryptedSecretPreferenceTest {

    private val rootKey = "JYSJ2WHHMZJF3ZTTT28R5NK4FHAW9KZ3"

    private class MapPreference(
        private val name: String,
        private val values: MutableMap<String, String>,
    ) : Preference<String> {
        override fun key(): String = name
        override fun get(): String = values[name] ?: ""
        override fun set(value: String) {
            values[name] = value
        }
        override fun isSet(): Boolean = name in values
        override fun delete() {
            values.remove(name)
        }
        override fun defaultValue(): String = ""
        override fun changes(): Flow<String> = flowOf(get())
        override fun stateIn(scope: CoroutineScope): StateFlow<String> = MutableStateFlow(get())
    }

    private class Harness(cipher: SecretCipher = AesGcmSecretCipher(SecretKeySpec(ByteArray(32) { 1 }, "AES"))) {
        val values = mutableMapOf<String, String>()
        val pref = EncryptedSecretPreference(
            legacy = MapPreference(LEGACY_KEY, values),
            encrypted = MapPreference(ENCRYPTED_KEY, values),
            cipher = cipher,
        )
    }

    @Test
    fun `set stores only an encrypted envelope`() {
        val h = Harness()

        h.pref.set(rootKey)

        h.pref.get() shouldBe rootKey
        h.values.containsKey(LEGACY_KEY).shouldBeFalse()
        val stored = h.values.getValue(ENCRYPTED_KEY)
        stored shouldNotBe rootKey
        stored shouldNotContain rootKey
    }

    @Test
    fun `legacy plaintext value is migrated on first read and removed`() {
        val h = Harness()
        h.values[LEGACY_KEY] = rootKey

        h.pref.get() shouldBe rootKey

        h.values.containsKey(LEGACY_KEY).shouldBeFalse()
        val stored = h.values.getValue(ENCRYPTED_KEY)
        stored shouldNotBe rootKey
        stored shouldNotContain rootKey

        val reopened = EncryptedSecretPreference(
            legacy = MapPreference(LEGACY_KEY, h.values),
            encrypted = MapPreference(ENCRYPTED_KEY, h.values),
            cipher = AesGcmSecretCipher(SecretKeySpec(ByteArray(32) { 1 }, "AES")),
        )
        reopened.get() shouldBe rootKey
    }

    @Test
    fun `writing a new value drops the legacy plaintext`() {
        val h = Harness()
        h.values[LEGACY_KEY] = "LEGACY-PLAINTEXT-KEY"

        h.pref.set(rootKey)

        h.pref.get() shouldBe rootKey
        h.values.containsKey(LEGACY_KEY).shouldBeFalse()
    }

    @Test
    fun `clearing removes both keys`() {
        val h = Harness()
        h.pref.set(rootKey)

        h.pref.set("")

        h.pref.get() shouldBe ""
        h.values.containsKey(LEGACY_KEY).shouldBeFalse()
        h.values.containsKey(ENCRYPTED_KEY).shouldBeFalse()
        h.pref.isSet().shouldBeFalse()
    }

    @Test
    fun `corrupt envelope fails closed as blank and is kept`() {
        val h = Harness()
        h.values[ENCRYPTED_KEY] = "not-a-valid-envelope"

        h.pref.get() shouldBe ""
        h.values[ENCRYPTED_KEY] shouldBe "not-a-valid-envelope"
    }

    @Test
    fun `envelope from another key fails closed as blank`() {
        val writer = Harness()
        writer.pref.set(rootKey)

        val reader = EncryptedSecretPreference(
            legacy = MapPreference(LEGACY_KEY, writer.values),
            encrypted = MapPreference(ENCRYPTED_KEY, writer.values),
            cipher = AesGcmSecretCipher(SecretKeySpec(ByteArray(32) { 2 }, "AES")),
        )

        reader.get() shouldBe ""
    }

    @Test
    fun `failed encryption during migration keeps the legacy value`() {
        val failing = object : SecretCipher {
            override fun encrypt(plaintext: ByteArray): String = error("keystore unavailable")
            override fun decrypt(envelope: String): ByteArray = error("keystore unavailable")
        }
        val h = Harness(failing)
        h.values[LEGACY_KEY] = rootKey

        h.pref.get() shouldBe rootKey
        h.values[LEGACY_KEY] shouldBe rootKey
        h.values.containsKey(ENCRYPTED_KEY).shouldBeFalse()
    }

    private companion object {
        const val LEGACY_KEY = "connection_shiori_root_key"
        const val ENCRYPTED_KEY = "__APP_STATE_shiori_root_key"
    }
}
