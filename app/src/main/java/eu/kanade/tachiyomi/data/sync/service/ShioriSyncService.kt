package eu.kanade.tachiyomi.data.sync.service

import android.content.Context
import eu.kanade.domain.sync.SyncPreferences
import eu.kanade.tachiyomi.data.backup.models.Backup
import eu.kanade.tachiyomi.data.sync.SyncNotifier
import eu.kanade.tachiyomi.data.sync.shiori.ShioriApiClient
import eu.kanade.tachiyomi.data.sync.shiori.ShioriMerge
import eu.kanade.tachiyomi.data.sync.shiori.ShioriServerUpdatePrompt
import eu.kanade.tachiyomi.data.sync.shiori.crypto.DerivedKeys
import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import eu.kanade.tachiyomi.data.sync.shiori.crypto.ShioriBlob
import exh.log.xLogD
import exh.log.xLogE
import exh.log.xLogW
import kotlinx.serialization.json.Json
import kotlinx.serialization.protobuf.ProtoBuf
import tachiyomi.core.common.i18n.stringResource
import tachiyomi.i18n.kmk.KMR
import uy.kohesive.injekt.Injekt
import uy.kohesive.injekt.api.get
import java.security.SecureRandom
import java.util.Base64

/**
 * Sync backend talking to a shiori-rs server (../shiori-rs). Unlike
 * [SyncYomiSyncService]/[WebDavSyncService], every request must be
 * Ed25519-signed and every blob E2E-encrypted client-side before the
 * server will accept it — see shiori-rs/docs/04-api.md. The wire-format
 * crypto lives in [eu.kanade.tachiyomi.data.sync.shiori.crypto].
 *
 * Rollback detection and the three-way [ShioriMerge] both key off the
 * per-account state persisted in [SyncPreferences.shioriLastSyncedVersion]
 * / [SyncPreferences.shioriLastSyncedBase] — see shiori-rs/docs/06-client.md.
 *
 * Known simplification versus the full client contract in
 * shiori-rs/docs/06-client.md (a deliberate, documented scope cut):
 *  - No re-keying/device-revocation UI here — see [SettingsDataScreen] for
 *    the guided re-key flow, which reuses [deleteAccount].
 */
class ShioriSyncService(
    context: Context,
    json: Json,
    syncPreferences: SyncPreferences,
    private val notifier: SyncNotifier,
    private val protoBuf: ProtoBuf = Injekt.get(),
    // KMK -->
    private val apiClient: ShioriApiClient = ShioriApiClient(
        json = json,
        networkHelper = Injekt.get(),
        pins = syncPreferences.shioriPins.get(),
    ),
    // KMK <--
) : SyncService(context, json, syncPreferences) {

    private val random = SecureRandom()
    private val base64 = Base64.getEncoder()
    private val base64Decoder = Base64.getDecoder()

    private fun currentRootKey(): RootKey? {
        val stored = syncPreferences.shioriRootKey.get()
        if (stored.isBlank()) return null
        return RootKey.parse(stored).getOrNull()
    }

    override suspend fun doSync(syncData: SyncData): Backup? {
        val host = syncPreferences.shioriHost.get().trim()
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
        val accountKey = derived.accountIdHex

        return try {
            val storedVersion = syncPreferences.shioriLastSyncedVersion(accountKey).get()
            // KMK -->
            // docs/06-client.md: create once, only when this device holds no
            // state for the account. Repeating it burns the strict creation
            // rate limit, and an expired account must surface a 401 honestly
            // instead of being silently re-created.
            if (storedVersion == 0L) {
                when (val created = apiClient.createAccount(host, derived)) {
                    is ShioriApiClient.CreateAccountResult.Ok -> Unit
                    is ShioriApiClient.CreateAccountResult.Failed -> {
                        notifier.showSyncError(describe(created.error))
                        return null
                    }
                }
            }
            // KMK <--

            val pulled = pull(host, derived) ?: return null
            // KMK -->
            val remoteData = pulled.data
            val pulledVersion = pulled.version
            // KMK <--

            if (isRollback(pulledVersion, storedVersion)) {
                notifyVersionRollback(accountKey, pulledVersion, storedVersion)
                return null
            }
            if (remoteData == null && storedVersion > 0) {
                // Same rollback-shaped situation as a push 409 with `current: null`
                // (see notifyMissingBlobRollback), just observed on a plain pull: no
                // blob at all although this device has synced this account before.
                notifyMissingBlobRollback(accountKey, storedVersion)
                return null
            }

            val base = loadBase(accountKey)
            val finalSyncData = merge(syncData, remoteData, base)

            // KMK -->
            // No-op push skip: if merging changed nothing relative to the blob
            // we just pulled, the byte-identical snapshot is already stored.
            val mergedBackup = finalSyncData.backup
            if (pulled.plaintext != null && mergedBackup != null) {
                val mergedPlaintext = protoBuf.encodeToByteArray(Backup.serializer(), mergedBackup)
                if (mergedPlaintext.contentEquals(pulled.plaintext)) {
                    val compressed = ShioriBlob.compress(mergedPlaintext, ShioriBlob.CODEC_ZSTD)
                    xLogD("Shiori: merged snapshot matches the pulled blob; skipping push (version %d)", pulledVersion)
                    persistSyncState(accountKey, pulledVersion, compressed)
                    return mergedBackup
                }
            }
            // KMK <--

            pushLoop(host, derived, accountKey, finalSyncData, pulledVersion, storedVersion)
        } catch (e: Exception) {
            xLogE("Shiori sync error:", e)
            notifier.showSyncError(e.message)
            null
            // KMK -->
        } finally {
            derived.clear()
            rootKey.clear()
        }
        // KMK <--
    }

    /**
     * Three-way merge via [ShioriMerge] when a [base] snapshot is available;
     * otherwise degrade to [mergeSyncData]'s generic two-way union, per
     * shiori-rs/docs/06-client.md's own fallback for a fresh install into an
     * existing account.
     */
    private fun merge(local: SyncData, remote: SyncData?, base: Backup?): SyncData {
        val localBackup = local.backup
        val remoteBackup = remote?.backup
        return when {
            remoteBackup == null -> local
            localBackup == null -> remote
            base != null -> {
                xLogD("Shiori: three-way merging local/remote against a known base")
                SyncData(deviceId = syncPreferences.uniqueDeviceID(), backup = ShioriMerge.merge(base, localBackup, remoteBackup))
            }
            else -> {
                xLogD("Shiori: no base snapshot yet — falling back to two-way union")
                mergeSyncData(local, remote)
            }
        }
    }

    // KMK -->
    private data class Pulled(
        val data: SyncData?,
        val version: Long,
        val plaintext: ByteArray?,
    )

    private suspend fun pull(host: String, derived: DerivedKeys): Pulled? {
        return when (val result = apiClient.pullSync(host, derived)) {
            is ShioriApiClient.PullResult.Data -> {
                val opened = openAndDecodeBlob(derived, result.blob) ?: return null
                Pulled(SyncData(backup = opened.first), result.version, opened.second)
            }
            is ShioriApiClient.PullResult.Empty -> Pulled(null, 0L, null)
            is ShioriApiClient.PullResult.Failed -> {
                notifier.showSyncError(describe(result.error))
                null
            }
        }
    }

    private fun openAndDecodeBlob(derived: DerivedKeys, blob: ByteArray): Pair<Backup, ByteArray>? {
        return try {
            val plaintext = ShioriBlob.open(derived.dataKey, blob)
            val backup = protoBuf.decodeFromByteArray(Backup.serializer(), plaintext)
            backup to plaintext
        } catch (e: Exception) {
            xLogE("Shiori: failed to decrypt/decode the remote blob:", e)
            notifier.showSyncError("Failed to decrypt remote data — wrong key, or the data is corrupted.")
            null
        }
    }

    private fun decodeBlob(derived: DerivedKeys, blob: ByteArray): Backup? = openAndDecodeBlob(derived, blob)?.first
    // KMK <--

    /**
     * shiori-rs/docs/06-client.md#rollback-detection: the client persists the
     * highest version it has ever seen; a server response with a *lower*
     * version is an error, not data (T1-residual from the threat model — a
     * compromised or buggy server can't be prevented from doing this, only
     * detected). `0` is "never synced" and never counts as a rollback.
     */
    private fun isRollback(observedVersion: Long, storedVersion: Long): Boolean =
        storedVersion > 0 && observedVersion in 1 until storedVersion

    private fun notifyVersionRollback(accountKey: String, observedVersion: Long, storedVersion: Long) {
        xLogW(
            "Shiori: rollback detected for account %s (observed version %d < last synced version %d) — refusing to import",
            accountKey,
            observedVersion,
            storedVersion,
        )
        notifier.showSyncError(
            "Shiori sync aborted: the server returned older data than this device has already synced " +
                "(version $observedVersion, expected at least $storedVersion). This can mean the server lost " +
                "data, or was rolled back. Nothing was imported or overwritten. If this account was " +
                "intentionally reset, clear this device's Shiori sync state in settings and sync again.",
        )
        // Deliberately not touching stored state: "warn, don't auto-import" (docs/06-client.md).
        // The user must acknowledge via the settings "reset sync state" action before we push fresh.
    }

    /**
     * `PUT` answered `409` with `current: null` while this device has synced before
     * (`storedVersion > 0`) — the server has no blob although this device saw one
     * previously. Benign cause: the account expired and was re-created under the same
     * key. Malicious/buggy cause: the server dropped data. Indistinguishable, so treated
     * like a version rollback (docs/06-client.md#rollback-detection): warn, don't
     * auto-push.
     */
    private fun notifyMissingBlobRollback(accountKey: String, storedVersion: Long) {
        xLogW(
            "Shiori: push conflict with no remote blob for account %s, but this device last synced version %d — refusing to push fresh",
            accountKey,
            storedVersion,
        )
        notifier.showSyncError(
            "Shiori sync aborted: the server has no data for this account, but this device previously " +
                "synced version $storedVersion of it. This can mean the account expired and was re-created, " +
                "or that the server lost data — nothing was pushed. If the account was intentionally reset, " +
                "clear this device's Shiori sync state in settings and sync again.",
        )
        // Deliberately not touching stored state: "warn, don't auto-push" (docs/06-client.md).
    }

    /**
     * Bounded push/merge loop: push, and on a 409 merge the server's
     * current state in and retry. See
     * shiori-rs/docs/06-client.md#the-merge-loop. On success, persists the
     * new [SyncPreferences.shioriLastSyncedVersion] / base snapshot.
     */
    private suspend fun pushLoop(
        host: String,
        derived: DerivedKeys,
        accountKey: String,
        initial: SyncData,
        initialParentVersion: Long,
        storedVersion: Long,
    ): Backup? {
        var current = initial
        var parentVersion = initialParentVersion
        var base = loadBase(accountKey)

        repeat(MAX_PUSH_ATTEMPTS) {
            val backup = current.backup ?: return current.backup
            val plaintext = protoBuf.encodeToByteArray(Backup.serializer(), backup)
            val compressed = ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZSTD)
            val nonce = ByteArray(24).also { random.nextBytes(it) }
            val blob = sealCompressed(derived, nonce, compressed)

            when (val result = apiClient.pushSync(host, derived, parentVersion, blob)) {
                is ShioriApiClient.PushResult.Ok -> {
                    if (isRollback(result.version, storedVersion)) {
                        // Defensive: the server's own CAS should make this unreachable, but
                        // never persist state that looks like it went backwards.
                        notifyVersionRollback(accountKey, result.version, storedVersion)
                        return null
                    }
                    xLogD("Shiori sync completed (version %d)", result.version)
                    persistSyncState(accountKey, result.version, compressed)
                    return backup
                }
                is ShioriApiClient.PushResult.Conflict -> {
                    val remote = result.current
                    if (remote == null) {
                        if (storedVersion > 0) {
                            notifyMissingBlobRollback(accountKey, storedVersion)
                            return null
                        }
                        xLogW("Shiori: push conflict with no remote blob and no prior sync — pushing local state fresh")
                        parentVersion = 0
                    } else {
                        val theirs = decodeBlob(derived, remote.blob) ?: return null
                        current = merge(current, SyncData(backup = theirs), base)
                        base = theirs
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

    // KMK -->
    private fun sealCompressed(derived: DerivedKeys, nonce: ByteArray, compressed: ByteArray): ByteArray =
        ShioriBlob.encrypt(
            derived.dataKey,
            nonce,
            ShioriBlob.CODEC_ZSTD,
            ShioriBlob.padForSetting(compressed, syncPreferences.shioriBlobPaddingSize.get()),
        )

    private fun persistSyncState(accountKey: String, version: Long, compressed: ByteArray) {
        syncPreferences.shioriLastSyncedVersion(accountKey).set(version)
        syncPreferences.shioriLastSyncedBase(accountKey).set(base64.encodeToString(compressed))
    }

    private fun loadBase(accountKey: String): Backup? {
        val stored = syncPreferences.shioriLastSyncedBase(accountKey).get()
        if (stored.isBlank()) return null
        return try {
            val compressed = base64Decoder.decode(stored)
            // New base snapshots use zstd; legacy ones were zlib with no marker.
            val codec = if (isZstdFrame(compressed)) ShioriBlob.CODEC_ZSTD else ShioriBlob.CODEC_ZLIB
            val plaintext = ShioriBlob.decompress(compressed, codec)
            protoBuf.decodeFromByteArray(Backup.serializer(), plaintext)
        } catch (e: Exception) {
            xLogE("Shiori: failed to decode the persisted base snapshot, treating as absent:", e)
            null
        }
    }

    private fun isZstdFrame(data: ByteArray): Boolean =
        data.size >= 4 &&
            data[0] == 0x28.toByte() &&
            data[1] == 0xB5.toByte() &&
            data[2] == 0x2F.toByte() &&
            data[3] == 0xFD.toByte()
    // KMK <--

    /**
     * For the settings-screen "Reset sync state" action: clears the
     * persisted rollback-detection/merge-base state for the current
     * account, the explicit user acknowledgement the spec asks for before
     * pushing fresh after a detected rollback (docs/06-client.md).
     */
    fun resetSyncState() {
        // KMK -->
        val rootKey = currentRootKey() ?: return
        val derived = rootKey.derive()
        try {
            // KMK <--
            val accountKey = derived.accountIdHex
            syncPreferences.shioriLastSyncedVersion(accountKey).delete()
            syncPreferences.shioriLastSyncedBase(accountKey).delete()
            // KMK -->
        } finally {
            derived.clear()
            rootKey.clear()
        }
        // KMK <--
    }

    sealed class RekeyResult {
        /** [oldAccountDeleted] is honest-ambiguous per spec: a 401 deleting the old account is
         * "already gone", not a confirmed prior state — see shiori-rs/docs/06-client.md#re-keying. */
        data class Ok(val newKey: RootKey, val oldAccountDeleted: Boolean) : RekeyResult()
        data class Failed(val message: String) : RekeyResult()
    }

    /**
     * The re-keying / device-revocation flow — shiori-rs/docs/06-client.md's *only*
     * revocation mechanism, since no device list exists server-side by design (A1):
     * generate a new root key, create an account for it and push [localLibrary] under
     * it immediately (parent_version 0, single attempt — a brand-new account has
     * nothing to race against), then delete the old account. Does *not* touch the
     * caller's copy of the root key preference; on [RekeyResult.Ok] the caller must
     * store [RekeyResult.Ok.newKey] and show it to the user (QR/copy) so other devices
     * can be updated.
     */
    suspend fun rekey(localLibrary: SyncData): RekeyResult {
        val host = syncPreferences.shioriHost.get().trim()
        if (host.isEmpty()) return RekeyResult.Failed("Shiori host is not configured.")
        val oldRootKey = currentRootKey() ?: return RekeyResult.Failed("No existing key to rotate away from.")
        val backup = localLibrary.backup ?: return RekeyResult.Failed("Nothing to push under the new key.")

        // KMK -->
        val newRootKey = RootKey.generate()
        val newDerived = newRootKey.derive()
        var newKeyHandedOff = false
        try {
            // KMK <--
            val plaintext = protoBuf.encodeToByteArray(Backup.serializer(), backup)
            val compressed = ShioriBlob.compress(plaintext, ShioriBlob.CODEC_ZSTD)
            val nonce = ByteArray(24).also { random.nextBytes(it) }
            val blob = try {
                sealCompressed(newDerived, nonce, compressed)
            } catch (e: ShioriBlob.BlobException) {
                return RekeyResult.Failed(e.message ?: "Blob padding failed.")
            }

            when (val created = apiClient.createAccount(host, newDerived)) {
                is ShioriApiClient.CreateAccountResult.Ok -> Unit
                is ShioriApiClient.CreateAccountResult.Failed -> return RekeyResult.Failed(describe(created.error))
            }

            when (val pushed = apiClient.pushSync(host, newDerived, 0, blob)) {
                is ShioriApiClient.PushResult.Ok ->
                    persistSyncState(newDerived.accountIdHex, pushed.version, compressed)
                is ShioriApiClient.PushResult.Conflict -> {
                    return RekeyResult.Failed("New account already had data — this shouldn't happen, aborting re-key.")
                }
                is ShioriApiClient.PushResult.Failed -> return RekeyResult.Failed(describe(pushed.error))
            }

            // The new account is confirmed synced — safe to delete the old one now.
            val oldDerived = oldRootKey.derive()
            // KMK -->
            try {
                // KMK <--
                val oldAccountDeleted = when (apiClient.deleteAccount(host, oldDerived)) {
                    is ShioriApiClient.DeleteResult.Ok -> true
                    is ShioriApiClient.DeleteResult.Failed -> false
                }
                // Old account's rollback-detection state is now for a dead account; drop it
                // rather than leave it around scoped to a key nothing will ever use again.
                syncPreferences.shioriLastSyncedVersion(oldDerived.accountIdHex).delete()
                syncPreferences.shioriLastSyncedBase(oldDerived.accountIdHex).delete()

                // KMK -->
                newKeyHandedOff = true
                return RekeyResult.Ok(newRootKey, oldAccountDeleted)
            } finally {
                oldDerived.clear()
            }
        } finally {
            newDerived.clear()
            if (!newKeyHandedOff) newRootKey.clear()
            oldRootKey.clear()
        }
        // KMK <--
    }

    /** For the settings-screen "Delete remote account" action — not part of [doSync]. */
    suspend fun deleteAccount(): Boolean {
        val host = syncPreferences.shioriHost.get().trim()
        val rootKey = currentRootKey() ?: return false
        val derived = rootKey.derive()
        // KMK -->
        try {
            // KMK <--
            return when (val result = apiClient.deleteAccount(host, derived)) {
                is ShioriApiClient.DeleteResult.Ok -> {
                    resetSyncState()
                    true
                }
                is ShioriApiClient.DeleteResult.Failed -> {
                    notifier.showSyncError(describe(result.error))
                    false
                }
            }
            // KMK -->
        } finally {
            derived.clear()
            rootKey.clear()
        }
        // KMK <--
    }

    // KMK -->
    private fun describe(error: ShioriApiClient.ShioriError): String = when (error) {
        is ShioriApiClient.ShioriError.Network -> "Shiori network error: ${error.cause.message}"
        is ShioriApiClient.ShioriError.CertificateTransparency ->
            context.stringResource(KMR.strings.shiori_certificate_transparency_error, error.host)
        is ShioriApiClient.ShioriError.Protocol -> "Shiori sync failed: ${error.message}"
        is ShioriApiClient.ShioriError.Api -> if (error.httpCode == 404) {
            ShioriServerUpdatePrompt.requireUpdate()
            "Shiori sync failed: the server is outdated. Update the Shiori server to v2 to continue syncing."
        } else {
            when (error.code) {
                "timestamp_out_of_range" -> "Shiori sync failed: this device's clock is out of sync with the server."
                "unauthorized" -> "Shiori sync failed: key not recognized, or the account expired."
                "blob_too_large" -> "Shiori sync failed: library data exceeds the server's size limit."
                "rate_limited" -> "Shiori sync failed: rate limited by the server, try again later."
                else -> error.message ?: "Shiori sync failed (HTTP ${error.httpCode})"
            }
        }
    }
    // KMK <--

    companion object {
        private const val MAX_PUSH_ATTEMPTS = 5
    }
}
