package eu.kanade.tachiyomi.data.sync.shiori

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.stateIn
import tachiyomi.core.common.preference.Preference

/**
 * A [Preference] whose value is stored encrypted through [cipher]. A value
 * found in [legacy] (the old plaintext key) is migrated into [encrypted] and
 * removed on first read or write. Undecryptable envelopes fail closed as blank
 * and are left untouched so a temporarily unavailable key can recover.
 */
class EncryptedSecretPreference(
    private val legacy: Preference<String>,
    private val encrypted: Preference<String>,
    private val cipher: SecretCipher,
) : Preference<String> {

    override fun key(): String = encrypted.key()

    override fun get(): String {
        val plaintext = legacy.get()
        if (plaintext.isNotBlank()) {
            runCatching { write(plaintext) }
            return plaintext
        }
        val envelope = encrypted.get()
        if (envelope.isBlank()) return ""
        return try {
            val bytes = cipher.decrypt(envelope)
            try {
                String(bytes, Charsets.UTF_8)
            } finally {
                bytes.fill(0)
            }
        } catch (_: Exception) {
            ""
        }
    }

    override fun set(value: String) = write(value)

    private fun write(value: String) {
        if (value.isBlank()) {
            encrypted.delete()
            legacy.delete()
            return
        }
        val bytes = value.toByteArray(Charsets.UTF_8)
        val envelope = try {
            cipher.encrypt(bytes)
        } finally {
            bytes.fill(0)
        }
        encrypted.set(envelope)
        legacy.delete()
    }

    override fun isSet(): Boolean = legacy.isSet() || encrypted.isSet()

    override fun delete() {
        encrypted.delete()
        legacy.delete()
    }

    override fun defaultValue(): String = ""

    override fun changes(): Flow<String> = merge(legacy.changes(), encrypted.changes())
        .map { get() }
        .distinctUntilChanged()

    override fun stateIn(scope: CoroutineScope): StateFlow<String> =
        changes().stateIn(scope, SharingStarted.Eagerly, get())
}
