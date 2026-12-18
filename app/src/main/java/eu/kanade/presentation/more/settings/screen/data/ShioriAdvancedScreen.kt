package eu.kanade.presentation.more.settings.screen.data

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import cafe.adriel.voyager.navigator.LocalNavigator
import cafe.adriel.voyager.navigator.currentOrThrow
import eu.kanade.domain.sync.SyncPreferences
import eu.kanade.presentation.more.settings.Preference
import eu.kanade.presentation.more.settings.PreferenceScaffold
import eu.kanade.presentation.util.Screen
import eu.kanade.tachiyomi.data.sync.SyncManager
import eu.kanade.tachiyomi.data.sync.SyncNotifier
import eu.kanade.tachiyomi.data.sync.service.ShioriSyncService
import eu.kanade.tachiyomi.data.sync.shiori.ShioriApiClient
import eu.kanade.tachiyomi.util.system.toast
import kotlinx.collections.immutable.persistentListOf
import kotlinx.collections.immutable.persistentMapOf
import kotlinx.coroutines.launch
import tachiyomi.core.common.i18n.stringResource
import tachiyomi.core.common.util.lang.withUIContext
import tachiyomi.i18n.kmk.KMR
import tachiyomi.presentation.core.i18n.stringResource
import tachiyomi.presentation.core.util.collectAsState
import uy.kohesive.injekt.Injekt
import uy.kohesive.injekt.api.get

class ShioriAdvancedScreen : Screen() {

    @Composable
    override fun Content() {
        val navigator = LocalNavigator.currentOrThrow
        val syncPreferences = remember { Injekt.get<SyncPreferences>() }

        PreferenceScaffold(
            titleRes = KMR.strings.pref_shiori_advanced,
            onBackPressed = navigator::pop,
            itemsProvider = { getPreferences(syncPreferences) },
        )
    }

    @Composable
    private fun getPreferences(syncPreferences: SyncPreferences): List<Preference> {
        val scope = rememberCoroutineScope()
        val context = LocalContext.current
        val currentKey by syncPreferences.shioriRootKey.collectAsState()
        val pins by syncPreferences.shioriPins.collectAsState()

        val preferences = listOfNotNull(
            Preference.PreferenceItem.ListPreference(
                preference = syncPreferences.shioriBlobPaddingSize,
                entries = persistentMapOf(
                    0 to stringResource(KMR.strings.pref_shiori_padding_padme),
                    -1 to stringResource(KMR.strings.pref_shiori_padding_buckets),
                    64 * 1024 to stringResource(KMR.strings.pref_shiori_padding_64k),
                    256 * 1024 to stringResource(KMR.strings.pref_shiori_padding_256k),
                    1024 * 1024 to stringResource(KMR.strings.pref_shiori_padding_1m),
                    4 * 1024 * 1024 to stringResource(KMR.strings.pref_shiori_padding_4m),
                    8 * 1024 * 1024 to stringResource(KMR.strings.pref_shiori_padding_8m),
                    10 * 1024 * 1024 to stringResource(KMR.strings.pref_shiori_padding_10m),
                ),
                title = stringResource(KMR.strings.pref_shiori_padding),
                info = stringResource(KMR.strings.pref_shiori_padding_info),
            ),
            Preference.PreferenceItem.EditTextPreference(
                preference = syncPreferences.shioriPins,
                title = stringResource(KMR.strings.pref_shiori_pins),
                subtitle = if (pins.isBlank()) {
                    stringResource(KMR.strings.pref_shiori_pins_none)
                } else {
                    stringResource(KMR.strings.pref_shiori_pins_configured)
                },
                info = stringResource(KMR.strings.pref_shiori_pins_summ),
                onValueChanged = { newValue ->
                    val normalized = ShioriApiClient.normalizePins(newValue)
                    if (normalized == null) {
                        context.toast(KMR.strings.pref_shiori_invalid_pins)
                        false
                    } else {
                        scope.launch { syncPreferences.shioriPins.set(normalized) }
                        true
                    }
                },
            ),
        ) + if (currentKey.isBlank()) {
            emptyList()
        } else {
            listOf(
                run {
                    var generatedKey by remember { mutableStateOf<String?>(null) }
                    generatedKey?.let { key ->
                        ShioriKeyDialog(rootKey = key, onDismissRequest = { generatedKey = null })
                    }
                    var confirmOpen by remember { mutableStateOf(false) }
                    if (confirmOpen) {
                        ConfirmShioriActionDialog(
                            title = stringResource(KMR.strings.pref_shiori_rekey_confirm_title),
                            message = stringResource(KMR.strings.pref_shiori_rekey_confirm_message),
                            onConfirm = {
                                confirmOpen = false
                                scope.launch {
                                    when (val result = SyncManager(context).rekeyShiori()) {
                                        is ShioriSyncService.RekeyResult.Ok -> {
                                            syncPreferences.shioriRootKey.set(result.newKey.canonicalString())
                                            withUIContext {
                                                context.toast(
                                                    if (result.oldAccountDeleted) {
                                                        KMR.strings.pref_shiori_rekey_success
                                                    } else {
                                                        KMR.strings.pref_shiori_rekey_success_old_not_confirmed
                                                    },
                                                )
                                                generatedKey = result.newKey.canonicalString()
                                            }
                                        }
                                        is ShioriSyncService.RekeyResult.Failed -> {
                                            withUIContext {
                                                context.toast(
                                                    context.stringResource(
                                                        KMR.strings.pref_shiori_rekey_failed,
                                                        result.message,
                                                    ),
                                                )
                                            }
                                        }
                                    }
                                }
                            },
                            onDismissRequest = { confirmOpen = false },
                        )
                    }
                    Preference.PreferenceItem.TextPreference(
                        title = stringResource(KMR.strings.pref_shiori_rekey),
                        subtitle = stringResource(KMR.strings.pref_shiori_rekey_summ),
                        info = stringResource(KMR.strings.pref_shiori_rekey_info),
                        onClick = { confirmOpen = true },
                    )
                },
                Preference.PreferenceGroup(
                    title = stringResource(KMR.strings.pref_shiori_account_management),
                    preferenceItems = persistentListOf(
                        run {
                            var confirmOpen by remember { mutableStateOf(false) }
                            if (confirmOpen) {
                                ConfirmShioriActionDialog(
                                    title = stringResource(KMR.strings.pref_shiori_reset_sync_state_confirm_title),
                                    message = stringResource(KMR.strings.pref_shiori_reset_sync_state_confirm_message),
                                    onConfirm = {
                                        confirmOpen = false
                                        val service = ShioriSyncService(
                                            context = context,
                                            json = Injekt.get(),
                                            syncPreferences = syncPreferences,
                                            notifier = SyncNotifier(context),
                                        )
                                        service.resetSyncState()
                                        context.toast(KMR.strings.pref_shiori_reset_sync_state_success)
                                    },
                                    onDismissRequest = { confirmOpen = false },
                                )
                            }
                            Preference.PreferenceItem.TextPreference(
                                title = stringResource(KMR.strings.pref_shiori_reset_sync_state),
                                subtitle = stringResource(KMR.strings.pref_shiori_reset_sync_state_sub),
                                info = stringResource(KMR.strings.pref_shiori_reset_sync_state_summ),
                                onClick = { confirmOpen = true },
                            )
                        },
                        run {
                            var confirmOpen by remember { mutableStateOf(false) }
                            if (confirmOpen) {
                                ConfirmShioriActionDialog(
                                    title = stringResource(KMR.strings.pref_shiori_delete_account_confirm_title),
                                    message = stringResource(KMR.strings.pref_shiori_delete_account_confirm_message),
                                    onConfirm = {
                                        confirmOpen = false
                                        scope.launch {
                                            val service = ShioriSyncService(
                                                context = context,
                                                json = Injekt.get(),
                                                syncPreferences = syncPreferences,
                                                notifier = SyncNotifier(context),
                                            )
                                            if (service.deleteAccount()) {
                                                withUIContext {
                                                    context.toast(KMR.strings.pref_shiori_delete_account_success)
                                                }
                                            }
                                        }
                                    },
                                    onDismissRequest = { confirmOpen = false },
                                )
                            }
                            Preference.PreferenceItem.TextPreference(
                                title = stringResource(KMR.strings.pref_shiori_delete_account),
                                info = stringResource(KMR.strings.pref_shiori_delete_account_summ),
                                onClick = { confirmOpen = true },
                            )
                        },
                    ),
                ),
            )
        }

        return preferences
    }
}
