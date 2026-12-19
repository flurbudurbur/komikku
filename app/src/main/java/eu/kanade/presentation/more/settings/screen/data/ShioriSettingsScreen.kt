package eu.kanade.presentation.more.settings.screen.data

import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import cafe.adriel.voyager.navigator.LocalNavigator
import cafe.adriel.voyager.navigator.currentOrThrow
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import eu.kanade.domain.sync.SyncPreferences
import eu.kanade.presentation.more.settings.Preference
import eu.kanade.presentation.more.settings.PreferenceScaffold
import eu.kanade.presentation.more.settings.widget.EditTextPreferenceWidget
import eu.kanade.presentation.more.settings.widget.PrefsHorizontalPadding
import eu.kanade.presentation.more.settings.widget.TrailingWidgetBuffer
import eu.kanade.presentation.util.Screen
import eu.kanade.presentation.util.relativeTimeSpanString
import eu.kanade.tachiyomi.data.sync.shiori.AndroidKeystoreSecretCipher
import eu.kanade.tachiyomi.data.sync.shiori.KeystoreBacking
import eu.kanade.tachiyomi.data.sync.shiori.ShioriApiClient
import eu.kanade.tachiyomi.data.sync.shiori.crypto.RootKey
import eu.kanade.tachiyomi.util.system.AuthenticatorUtil.authenticate
import eu.kanade.tachiyomi.util.system.AuthenticatorUtil.isAuthenticationSupported
import eu.kanade.tachiyomi.util.system.toast
import kotlinx.coroutines.launch
import tachiyomi.i18n.kmk.KMR
import tachiyomi.i18n.sy.SYMR
import tachiyomi.presentation.core.i18n.stringResource
import tachiyomi.presentation.core.util.collectAsState
import tachiyomi.presentation.core.util.secondaryItemAlpha
import uy.kohesive.injekt.Injekt
import uy.kohesive.injekt.api.get

class ShioriSettingsScreen : Screen() {

    @Composable
    override fun Content() {
        val navigator = LocalNavigator.currentOrThrow
        val syncPreferences = remember { Injekt.get<SyncPreferences>() }

        PreferenceScaffold(
            titleRes = KMR.strings.pref_shiori_account,
            onBackPressed = navigator::pop,
            itemsProvider = { getPreferences(syncPreferences) },
        )
    }

    @Composable
    private fun getPreferences(syncPreferences: SyncPreferences): List<Preference> {
        val navigator = LocalNavigator.currentOrThrow
        val scope = rememberCoroutineScope()
        val context = LocalContext.current
        // KMK -->
        val keystoreBacking = remember { AndroidKeystoreSecretCipher().keyBacking }
        // KMK <--

        val shioriQrScanLauncher = rememberLauncherForActivityResult(ScanContract()) {
            val scanned = it.contents
            if (!scanned.isNullOrEmpty()) {
                RootKey.parse(scanned).fold(
                    onSuccess = { key -> scope.launch { syncPreferences.shioriRootKey.set(key.canonicalString()) } },
                    onFailure = { context.toast(KMR.strings.pref_shiori_invalid_key) },
                )
            }
        }
        val shioriScanOptions = remember {
            ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setOrientationLocked(false)
                setPrompt(SYMR.strings.scan_qr_code.getString(context))
                addExtra(Intents.Scan.SCAN_TYPE, Intents.Scan.MIXED_SCAN)
            }
        }

        val currentKey by syncPreferences.shioriRootKey.collectAsState()
        val lastSync by syncPreferences.lastSyncTimestamp.collectAsState()
        var generatedKey by remember { mutableStateOf<String?>(null) }
        generatedKey?.let { key ->
            ShioriKeyDialog(rootKey = key, onDismissRequest = { generatedKey = null })
        }

        return listOfNotNull(
            // KMK -->
            if (keystoreBacking == KeystoreBacking.SOFTWARE) {
                Preference.PreferenceItem.CustomPreference(
                    title = stringResource(KMR.strings.pref_shiori_keystore_software_warning),
                ) {
                    Text(
                        text = stringResource(KMR.strings.pref_shiori_keystore_software_warning),
                        modifier = Modifier
                            .padding(horizontal = PrefsHorizontalPadding, vertical = 12.dp),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            } else {
                null
            },
            // KMK <--
            Preference.PreferenceItem.CustomPreference(
                title = stringResource(KMR.strings.pref_shiori_last_sync, relativeTimeSpanString(lastSync)),
            ) {
                Text(
                    text = stringResource(KMR.strings.pref_shiori_last_sync, relativeTimeSpanString(lastSync)),
                    modifier = Modifier
                        .padding(horizontal = PrefsHorizontalPadding, vertical = 12.dp)
                        .secondaryItemAlpha(),
                    style = MaterialTheme.typography.bodySmall,
                )
            },
            Preference.PreferenceItem.EditTextPreference(
                preference = syncPreferences.shioriHost,
                title = stringResource(KMR.strings.pref_shiori_host),
                subtitle = stringResource(KMR.strings.pref_shiori_host_summ),
                onValueChanged = { newValue ->
                    val normalized = if (newValue.isBlank()) "" else ShioriApiClient.normalizeHost(newValue)
                    if (normalized == null) {
                        context.toast(KMR.strings.pref_shiori_invalid_host)
                        false
                    } else {
                        scope.launch { syncPreferences.shioriHost.set(normalized) }
                        true
                    }
                },
            ),
            Preference.PreferenceItem.CustomPreference(
                title = stringResource(KMR.strings.pref_shiori_root_key),
            ) {
                var showCurrentKeyDialog by remember { mutableStateOf(false) }
                // KMK -->
                val revealKeyTitle = stringResource(KMR.strings.pref_shiori_reveal_key_auth)
                // KMK <--
                if (showCurrentKeyDialog) {
                    ShioriKeyDialog(
                        rootKey = currentKey,
                        onDismissRequest = { showCurrentKeyDialog = false },
                    )
                }
                EditTextPreferenceWidget(
                    title = stringResource(KMR.strings.pref_shiori_root_key),
                    subtitle = stringResource(KMR.strings.pref_shiori_root_key_summ),
                    icon = null,
                    // KMK -->
                    value = "",
                    masked = true,
                    // KMK <--
                    onConfirm = { newValue ->
                        if (newValue.isBlank()) {
                            syncPreferences.shioriRootKey.set("")
                            true
                        } else {
                            RootKey.parse(newValue).fold(
                                onSuccess = { key ->
                                    syncPreferences.shioriRootKey.set(key.canonicalString())
                                    true
                                },
                                onFailure = {
                                    context.toast(KMR.strings.pref_shiori_invalid_key)
                                    false
                                },
                            )
                        }
                    },
                    widget = {
                        Row {
                            if (currentKey.isNotBlank()) {
                                IconButton(
                                    // KMK -->
                                    onClick = {
                                        scope.launch {
                                            if (context.authenticateForStoredKey(revealKeyTitle)) {
                                                showCurrentKeyDialog = true
                                            }
                                        }
                                    },
                                    // KMK <--
                                    modifier = Modifier.padding(start = TrailingWidgetBuffer),
                                ) {
                                    Icon(
                                        Icons.Filled.QrCode,
                                        contentDescription = stringResource(KMR.strings.pref_shiori_show_key_qr),
                                    )
                                }
                            }
                            IconButton(
                                onClick = { shioriQrScanLauncher.launch(shioriScanOptions) },
                                modifier = Modifier.padding(start = TrailingWidgetBuffer),
                            ) {
                                Icon(
                                    Icons.Filled.QrCodeScanner,
                                    contentDescription = stringResource(KMR.strings.pref_shiori_scan_key),
                                )
                            }
                        }
                    },
                )
            },
            if (currentKey.isBlank()) {
                Preference.PreferenceItem.TextPreference(
                    title = stringResource(KMR.strings.pref_shiori_generate_key),
                    onClick = {
                        val newKey = RootKey.generate()
                        scope.launch { syncPreferences.shioriRootKey.set(newKey.canonicalString()) }
                        generatedKey = newKey.canonicalString()
                    },
                )
            } else {
                null
            },
            Preference.PreferenceItem.TextPreference(
                title = stringResource(KMR.strings.pref_shiori_advanced),
                subtitle = stringResource(KMR.strings.pref_shiori_advanced_summ),
                onClick = { navigator.push(ShioriAdvancedScreen()) },
            ),
        )
    }
}

// KMK -->
private suspend fun Context.authenticateForStoredKey(title: String): Boolean {
    if (!isAuthenticationSupported()) return true
    val activity = this as? FragmentActivity ?: return false
    return activity.authenticate(title = title, subtitle = null)
}
// KMK <--
