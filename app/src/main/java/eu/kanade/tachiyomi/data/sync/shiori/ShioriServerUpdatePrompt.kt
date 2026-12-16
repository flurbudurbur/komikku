package eu.kanade.tachiyomi.data.sync.shiori

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Set when the configured server answers a v2 request with `404 not_found`
 * (a pre-v2 server); [eu.kanade.tachiyomi.ui.main.MainActivity] surfaces it
 * as a blocking popup. There is no v1 fallback.
 */
object ShioriServerUpdatePrompt {
    private val _show = MutableStateFlow(false)
    val show: StateFlow<Boolean> = _show.asStateFlow()

    fun requireUpdate() {
        _show.value = true
    }

    fun dismiss() {
        _show.value = false
    }
}
