package eu.kanade.tachiyomi.data.sync.shiori

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import androidx.core.content.getSystemService

/**
 * Clears the account key from the clipboard once it is no longer needed, but
 * only while it is still the current clip, so a later user copy survives.
 */
object ShioriClipboard {
    const val CLEAR_DELAY_MS = 60_000L

    fun shouldClear(currentClip: String?, copied: String): Boolean =
        currentClip != null && currentClip == copied

    fun clearIfUnchanged(context: Context, copied: String) {
        val clipboard = context.getSystemService<ClipboardManager>() ?: return
        val current = clipboard.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)
            ?.coerceToText(context)
            ?.toString()
        if (shouldClear(current, copied)) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }
}
