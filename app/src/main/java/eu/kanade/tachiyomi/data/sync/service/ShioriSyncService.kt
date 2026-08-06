package eu.kanade.tachiyomi.data.sync.service

import android.content.Context
import eu.kanade.domain.sync.SyncPreferences
import eu.kanade.tachiyomi.data.backup.models.Backup
import eu.kanade.tachiyomi.data.sync.SyncNotifier
import eu.kanade.tachiyomi.data.sync.shiori.ShioriApiClient
import eu.kanade.tachiyomi.data.sync.shiori.crypto.DerivedKeys
import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import eu.kanade.tachiyomi.data.sync.shiori.crypto.ShioriBlob
import exh.log.xLogD
import exh.log.xLogE
import exh.log.xLogW
import kotlinx.serialization.json.Json
import kotlinx.serialization.protobuf.ProtoBuf
import uy.kohesive.injekt.Injekt
import uy.kohesive.injekt.api.get
import java.security.SecureRandom

/**
 * Sync backend talking to a shiori-rs server (../shiori-rs). Unlike
 * [SyncYomiSyncService]/[WebDavSyncService], every request must be
 * Ed25519-signed and every blob E2E-encrypted client-side before the
 * server will accept it — see shiori-rs/docs/04-api.md. The wire-format
 * crypto lives in [eu.kanade.tachiyomi.data.sync.shiori.crypto].
 *
 * Known simplifications versus the full client contract in
 * shiori-rs/docs/06-client.md (a deliberate, documented scope cut for a
 * first working client, not an oversight):
 *  - No persisted `last_synced_version` / rollback-detection UX — each
 *    sync re-pulls the current version fresh and bounded-retries on 409.
 *  - Two-way merge only (reuses [SyncService.mergeSyncData], shared with
 *    every other backend here), not the three-way `base`-tracking merge.
 *  - No re-keying/device-revocation flow — adding a device means copying
 *    the root key over manually.
 */
class ShioriSyncService(
    context: Context,
    json: Json,
    syncPreferences: SyncPreferences,
    private val notifier: SyncNotifier,
    private val protoBuf: ProtoBuf = Injekt.get(),
    private val apiClient: ShioriApiClient = ShioriApiClient(json),
) : SyncService(context, json, syncPreferences) {

    private val random = SecureRandom()

    private fun currentRootKey(): RootKey? {
        val stored = syncPreferences.shioriRootKey().get()
        if (stored.isBlank()) return null
        return RootKey.parse(stored).getOrNull()
    }

    override suspend fun doSync(syncData: SyncData): Backup? {
        val host = syncPreferences.shioriHost().get().trim()
        if (host.isEmpty()) {
            notifier.showSyncError("Shiori host is not configured.")
            return null
        }
        val rootKey = currentRootKey()
        if (rootKey == null) {
            notifier.showSyncError("Shiori key is not configured (or invalid) — generate or paste a key in settings.")
            return null
        }
        val derived = rootKey.derive()

        return try {
            when (val created = apiClient.createAccount(host, derived)) {
                is ShioriApiClient.CreateAccountResult.Ok -> Unit
                is ShioriApiClient.CreateAccountResult.Failed -> {
                    notifier.showSyncError(describe(created.error))
                    return null
                }
            }

            val pulled = pull(host, derived) ?: return null
            val (remoteData, initialVersion) = pulled

            val finalSyncData = if (remoteData != null) {
                xLogD("Shiori: merging local data with remote (version %d)", initialVersion)
                mergeSyncData(syncData, remoteData)
            } else {
                xLogD("Shiori: no remote data yet, pushing local state")
                syncData
            }

            pushLoop(host, derived, finalSyncData, initialVersion)
        } catch (e: Exception) {
            xLogE("Shiori sync error:", e)
            notifier.showSyncError(e.message)
            null
        }
    }

    private suspend fun pull(host: String, derived: DerivedKeys): Pair<SyncData?, Long>? {
        return when (val result = apiClient.pullSync(host, derived)) {
            is ShioriApiClient.PullResult.Data -> {
                val backup = decodeBlob(derived, result.blob) ?: return null
                Pair(SyncData(backup = backup), result.version)
            }
            is ShioriApiClient.PullResult.Empty -> Pair(null, 0L)
            is ShioriApiClient.PullResult.Failed -> {
                notifier.showSyncError(describe(result.error))
                null
            }
        }
    }

    private fun decodeBlob(derived: DerivedKeys, blob: ByteArray): Backup? {
        return try {
            val plaintext = ShioriBlob.open(derived.dataKey, blob)
            protoBuf.decodeFromByteArray(Backup.serializer(), plaintext)
        } catch (e: Exception) {
            xLogE("Shiori: failed to decrypt/decode the remote blob:", e)
            notifier.showSyncError("Failed to decrypt remote data — wrong key, or the data is corrupted.")
            null
        }
    }

    /**
     * Bounded push/merge loop: push, and on a 409 merge the server's
     * current state in and retry. See
     * shiori-rs/docs/06-client.md#the-merge-loop.
     */
    private suspend fun pushLoop(
        host: String,
        derived: DerivedKeys,
        initial: SyncData,
        initialParentVersion: Long,
    ): Backup? {
        var current = initial
        var parentVersion = initialParentVersion

        repeat(MAX_PUSH_ATTEMPTS) {
            val backup = current.backup ?: return current.backup
            val plaintext = protoBuf.encodeToByteArray(Backup.serializer(), backup)
            val nonce = ByteArray(24).also { random.nextBytes(it) }
            val blob = ShioriBlob.seal(derived.dataKey, nonce, plaintext)

            when (val result = apiClient.pushSync(host, derived, parentVersion, blob)) {
                is ShioriApiClient.PushResult.Ok -> {
                    xLogD("Shiori sync completed (version %d)", result.version)
                    return backup
                }
                is ShioriApiClient.PushResult.Conflict -> {
                    val remote = result.current
                    if (remote == null) {
                        // Rollback-shaped: no blob exists although this
                        // push believed one did — either the account was
                        // recreated under the same key, or (undetectably)
                        // the server lost data. Can't tell the two apart
                        // (docs/06-client.md#rollback-detection); the safe
                        // move is to push local state fresh rather than
                        // silently discard it.
                        xLogW("Shiori: push conflict with no remote blob — pushing local state fresh")
                        parentVersion = 0
                    } else {
                        val theirs = decodeBlob(derived, remote.blob) ?: return null
                        current = mergeSyncData(current, SyncData(backup = theirs))
                        parentVersion = remote.version
                    }
                }
                is ShioriApiClient.PushResult.Failed -> {
                    notifier.showSyncError(describe(result.error))
                    return null
                }
            }
        }

        notifier.showSyncError("Shiori sync failed: too many conflicting writes from other devices, try again.")
        return null
    }

    /** For the settings-screen "Delete remote account" action — not part of [doSync]. */
    suspend fun deleteAccount(): Boolean {
        val host = syncPreferences.shioriHost().get().trim()
        val rootKey = currentRootKey() ?: return false
        val derived = rootKey.derive()
        return when (val result = apiClient.deleteAccount(host, derived)) {
            is ShioriApiClient.DeleteResult.Ok -> true
            is ShioriApiClient.DeleteResult.Failed -> {
                notifier.showSyncError(describe(result.error))
                false
            }
        }
    }

    private fun describe(error: ShioriApiClient.ShioriError): String = when (error) {
        is ShioriApiClient.ShioriError.Network -> "Shiori network error: ${error.cause.message}"
        is ShioriApiClient.ShioriError.Api -> when (error.code) {
            "timestamp_out_of_range" -> "Shiori sync failed: this device's clock is out of sync with the server."
            "unauthorized" -> "Shiori sync failed: key not recognized, or the account expired."
            "blob_too_large" -> "Shiori sync failed: library data exceeds the server's size limit."
            "rate_limited" -> "Shiori sync failed: rate limited by the server, try again later."
            else -> error.message ?: "Shiori sync failed (HTTP ${error.httpCode})"
        }
    }

    companion object {
        private const val MAX_PUSH_ATTEMPTS = 5
    }
}
