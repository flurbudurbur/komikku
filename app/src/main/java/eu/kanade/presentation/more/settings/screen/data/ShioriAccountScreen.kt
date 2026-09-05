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
import eu.kanade.tachiyomi.data.sync.SyncNotifier
import eu.kanade.tachiyomi.data.sync.service.ShioriSyncService
import eu.kanade.tachiyomi.util.system.toast
import kotlinx.collections.immutable.persistentListOf
import kotlinx.coroutines.launch
import tachiyomi.core.common.util.lang.withUIContext
import tachiyomi.i18n.kmk.KMR
import tachiyomi.presentation.core.i18n.stringResource
import uy.kohesive.injekt.Injekt
import uy.kohesive.injekt.api.get

/**
 * Rarer, higher-consequence Shiori actions, split out from the inline sync-service
 * preferences in [eu.kanade.presentation.more.settings.screen.SettingsDataScreen] to keep
 * that screen from being dominated by account-management entries most users never touch.
 */
class ShioriAccountScreen : Screen() {

    @Composable
    override fun Content() {
        val navigator = LocalNavigator.currentOrThrow
        val context = LocalContext.current
        val scope = rememberCoroutineScope()
        val syncPreferences = remember { Injekt.get<SyncPreferences>() }

        PreferenceScaffold(
            titleRes = KMR.strings.pref_shiori_account_management,
            onBackPressed = navigator::pop,
            itemsProvider = {
                persistentListOf(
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
                            subtitle = stringResource(KMR.strings.pref_shiori_reset_sync_state_summ),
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
                                            withUIContext { context.toast(KMR.strings.pref_shiori_delete_account_success) }
                                        }
                                    }
                                },
                                onDismissRequest = { confirmOpen = false },
                            )
                        }
                        Preference.PreferenceItem.TextPreference(
                            title = stringResource(KMR.strings.pref_shiori_delete_account),
                            subtitle = stringResource(KMR.strings.pref_shiori_delete_account_summ),
                            onClick = { confirmOpen = true },
                        )
                    },
                )
            },
        )
    }
}
