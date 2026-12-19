package eu.kanade.domain.sync

import eu.kanade.domain.sync.models.SyncSettings
import eu.kanade.tachiyomi.data.sync.SyncManager
import eu.kanade.tachiyomi.data.sync.models.SyncTriggerOptions
import eu.kanade.tachiyomi.data.sync.shiori.EncryptedSecretPreference
import eu.kanade.tachiyomi.data.sync.shiori.SecretCipher
import tachiyomi.core.common.preference.Preference
import tachiyomi.core.common.preference.PreferenceStore
import java.util.UUID

class SyncPreferences(
    private val preferenceStore: PreferenceStore,
    // KMK -->
    private val secretCipher: SecretCipher,
    // KMK <--
) {
    val clientHost: Preference<String> = preferenceStore.getString("connection_sync_client_host", "https://sync.tachiyomi.org")
    val clientAPIKey: Preference<String> = preferenceStore.getString("connection_sync_client_api_key", "")
    val lastSyncTimestamp: Preference<Long> = preferenceStore.getLong(Preference.appStateKey("last_sync_timestamp"), 0L)

    val lastSyncEtag: Preference<String> = preferenceStore.getString("sync_etag", "")

    val syncInterval: Preference<Int> = preferenceStore.getInt("sync_interval", 0)
    val syncService: Preference<Int> = preferenceStore.getInt("sync_service", 0)

    // KMK -->
    val webDavUrl: Preference<String> = preferenceStore.getString("connection_webdav_url", "")
    val webDavUsername: Preference<String> = preferenceStore.getString("connection_webdav_username", "")
    val webDavPassword: Preference<String> = preferenceStore.getString("connection_webdav_password", "")
    val webDavFolder: Preference<String> = preferenceStore.getString("connection_webdav_folder", "komikku")

    // Shiori: host has no default (there's no public instance — self-hosted only),
    // root key is the canonical 32-char Crockford base32 string (blank = unconfigured).
    val shioriHost: Preference<String> = preferenceStore.getString("connection_shiori_host", "")
    val shioriPins: Preference<String> = preferenceStore.getString("connection_shiori_pins", "")
    val shioriRootKey: Preference<String> = EncryptedSecretPreference(
        legacy = preferenceStore.getString("connection_shiori_root_key", ""),
        // App state: the envelope is bound to this device's Keystore key, so it must
        // never travel in backups or cross-device preference sync.
        encrypted = preferenceStore.getString(Preference.appStateKey("shiori_root_key"), ""),
        cipher = secretCipher,
    )
    // 0 = Padmé padding (default), -1 = adaptive size buckets, positive = fixed wire blob size in bytes.
    val shioriBlobPaddingSize: Preference<Int> = preferenceStore.getInt("connection_shiori_padding_size", 0)

    // Rollback-detection + three-way merge state (shiori-rs docs/06-client.md), scoped
    // per-account by `accountIdHex` so switching keys never carries stale state across
    // accounts. App state, not user-editable/exported settings.
    fun shioriLastSyncedVersion(accountIdHex: String) = preferenceStore.getLong(
        Preference.appStateKey("shiori_last_synced_version_$accountIdHex"),
        0L,
    )

    // Base64-encoded protobuf `Backup` — the snapshot last successfully synced, used as
    // the `base` for ShioriMerge's three-way merge. Blank = no base yet.
    fun shioriLastSyncedBase(accountIdHex: String): Preference<String> = EncryptedSecretPreference(
        legacy = preferenceStore.getString(
            Preference.appStateKey("shiori_last_synced_base_$accountIdHex"),
            "",
        ),
        // App state: the envelope is bound to this device's Keystore key, so it must
        // never travel in backups or cross-device preference sync.
        encrypted = preferenceStore.getString(
            Preference.appStateKey("shiori_last_synced_base_${accountIdHex}_enc"),
            "",
        ),
        cipher = secretCipher,
    )
    // KMK <--

    val googleDriveAccessToken: Preference<String> = preferenceStore.getString(
        Preference.appStateKey("connection_google_drive_access_token"),
        "",
    )

    val googleDriveRefreshToken: Preference<String> = preferenceStore.getString(
        Preference.appStateKey("connection_google_drive_refresh_token"),
        "",
    )

    fun uniqueDeviceID(): String {
        val uniqueIDPreference = preferenceStore.getString(Preference.appStateKey("unique_device_id"), "")

        // Retrieve the current value of the preference
        var uniqueID = uniqueIDPreference.get()
        if (uniqueID.isBlank()) {
            uniqueID = UUID.randomUUID().toString()
            uniqueIDPreference.set(uniqueID)
        }

        return uniqueID
    }

    fun isSyncEnabled(): Boolean {
        return syncService.get() != SyncManager.SyncService.NONE.value
    }

    fun getSyncSettings(): SyncSettings {
        return SyncSettings(
            libraryEntries = preferenceStore.getBoolean("sync_library_entries", true).get(),
            categories = preferenceStore.getBoolean("sync_categories", true).get(),
            chapters = preferenceStore.getBoolean("sync_chapters", true).get(),
            tracking = preferenceStore.getBoolean("sync_tracking", true).get(),
            history = preferenceStore.getBoolean("sync_history", true).get(),
            appSettings = preferenceStore.getBoolean("sync_appSettings", true).get(),
            extensionStores = preferenceStore.getBoolean("sync_extensionStores", true).get(),
            sourceSettings = preferenceStore.getBoolean("sync_sourceSettings", true).get(),
            privateSettings = preferenceStore.getBoolean("sync_privateSettings", true).get(),

            // SY -->
            customInfo = preferenceStore.getBoolean("sync_customInfo", true).get(),
            readEntries = preferenceStore.getBoolean("sync_readEntries", true).get(),
            savedSearchesFeeds = preferenceStore.getBoolean("sync_savedSearchesFeeds", true).get(),
            // SY <--
        )
    }

    fun setSyncSettings(syncSettings: SyncSettings) {
        preferenceStore.getBoolean("sync_library_entries", true).set(syncSettings.libraryEntries)
        preferenceStore.getBoolean("sync_categories", true).set(syncSettings.categories)
        preferenceStore.getBoolean("sync_chapters", true).set(syncSettings.chapters)
        preferenceStore.getBoolean("sync_tracking", true).set(syncSettings.tracking)
        preferenceStore.getBoolean("sync_history", true).set(syncSettings.history)
        preferenceStore.getBoolean("sync_appSettings", true).set(syncSettings.appSettings)
        preferenceStore.getBoolean("sync_extensionStores", true).set(syncSettings.extensionStores)
        preferenceStore.getBoolean("sync_sourceSettings", true).set(syncSettings.sourceSettings)
        preferenceStore.getBoolean("sync_privateSettings", true).set(syncSettings.privateSettings)

        // SY -->
        preferenceStore.getBoolean("sync_customInfo", true).set(syncSettings.customInfo)
        preferenceStore.getBoolean("sync_readEntries", true).set(syncSettings.readEntries)
        preferenceStore.getBoolean("sync_savedSearchesFeeds", true).set(syncSettings.savedSearchesFeeds)
        // SY <--
    }

    fun getSyncTriggerOptions(): SyncTriggerOptions {
        return SyncTriggerOptions(
            syncOnChapterRead = preferenceStore.getBoolean("sync_on_chapter_read", false).get(),
            syncOnChapterOpen = preferenceStore.getBoolean("sync_on_chapter_open", false).get(),
            syncOnAppStart = preferenceStore.getBoolean("sync_on_app_start", false).get(),
            syncOnAppResume = preferenceStore.getBoolean("sync_on_app_resume", false).get(),
        )
    }

    fun setSyncTriggerOptions(syncTriggerOptions: SyncTriggerOptions) {
        preferenceStore.getBoolean("sync_on_chapter_read", false)
            .set(syncTriggerOptions.syncOnChapterRead)
        preferenceStore.getBoolean("sync_on_chapter_open", false)
            .set(syncTriggerOptions.syncOnChapterOpen)
        preferenceStore.getBoolean("sync_on_app_start", false)
            .set(syncTriggerOptions.syncOnAppStart)
        preferenceStore.getBoolean("sync_on_app_resume", false)
            .set(syncTriggerOptions.syncOnAppResume)
    }

    // KMK -->
    val showSyncingProgressBanner: Preference<Boolean> = preferenceStore.getBoolean(
        Preference.appStateKey("pref_show_syncing_progress_banner_key"),
        true,
    )
    // KMK <--
}
