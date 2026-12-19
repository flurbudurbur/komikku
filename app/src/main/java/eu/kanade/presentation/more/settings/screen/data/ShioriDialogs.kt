package eu.kanade.presentation.more.settings.screen.data

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindowProvider
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.BarcodeEncoder
import eu.kanade.tachiyomi.data.sync.shiori.ShioriClipboard
import eu.kanade.tachiyomi.util.system.copyToClipboard
import eu.kanade.tachiyomi.util.system.toast
import eu.kanade.tachiyomi.util.view.setSecureScreen
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import tachiyomi.i18n.MR
import tachiyomi.i18n.kmk.KMR
import tachiyomi.presentation.core.i18n.stringResource

// KMK -->
/**
 * Shared between [ShioriSettingsScreen] and
 * [ShioriAdvancedScreen] so both can surface the same Shiori dialogs.
 */
@Composable
internal fun ShioriKeyDialog(rootKey: String, onDismissRequest: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val qrBitmap = remember(rootKey) {
        runCatching {
            BarcodeEncoder().encodeBitmap(rootKey, BarcodeFormat.QR_CODE, 480, 480).asImageBitmap()
        }.getOrNull()
    }
    // KMK -->
    DisposableEffect(rootKey) {
        onDispose { ShioriClipboard.clearIfUnchanged(context, rootKey) }
    }
    // KMK <--
    AlertDialog(
        onDismissRequest = onDismissRequest,
        title = { Text(text = stringResource(KMR.strings.pref_shiori_key_title)) },
        text = {
            SecureDialogWindow()
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(text = stringResource(KMR.strings.pref_shiori_key_warning))
                qrBitmap?.let { bitmap ->
                    Image(
                        bitmap = bitmap,
                        contentDescription = stringResource(KMR.strings.pref_shiori_key_title),
                        modifier = Modifier
                            .padding(top = 12.dp)
                            .size(220.dp),
                    )
                }
                Text(text = rootKey, modifier = Modifier.padding(top = 8.dp))
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    context.copyToClipboard(rootKey, rootKey, sensitive = true)
                    context.toast(KMR.strings.pref_shiori_key_copied)
                    // KMK -->
                    scope.launch {
                        delay(ShioriClipboard.CLEAR_DELAY_MS)
                        ShioriClipboard.clearIfUnchanged(context, rootKey)
                    }
                    // KMK <--
                },
            ) {
                Text(text = stringResource(MR.strings.action_copy_to_clipboard))
            }
        },
        confirmButton = {
            TextButton(onClick = onDismissRequest) {
                Text(text = stringResource(MR.strings.action_ok))
            }
        },
    )
}

@Composable
private fun SecureDialogWindow() {
    val window = (LocalView.current.parent as? DialogWindowProvider)?.window
    DisposableEffect(window) {
        window?.setSecureScreen(true)
        onDispose { window?.setSecureScreen(false) }
    }
}

@Composable
internal fun ConfirmShioriActionDialog(title: String, message: String, onConfirm: () -> Unit, onDismissRequest: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismissRequest,
        title = { Text(text = title) },
        text = { Text(text = message) },
        dismissButton = {
            TextButton(onClick = onDismissRequest) {
                Text(text = stringResource(MR.strings.action_cancel))
            }
        },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text(text = stringResource(MR.strings.action_ok))
            }
        },
    )
}
// KMK <--
