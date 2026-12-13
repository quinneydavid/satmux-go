package app.satmux

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** The profile link and the Location, on this device only. */
class ProfileStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("satmux", Context.MODE_PRIVATE)

    var link: String?
        get() = prefs.getString("link", null)
        set(value) = prefs.edit().putString("link", value).apply()

    var location: Location
        get() = Location.of(prefs.getString("location", null))
        set(value) = prefs.edit().putString("location", value.key).apply()
}

enum class Phase { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING }

data class Status(val phase: Phase = Phase.DISCONNECTED, val message: String? = null)

/** The tunnel as the screens see it; TunnelService updates it. */
object TunnelState {
    private val state = MutableStateFlow(Status())
    val status: StateFlow<Status> = state

    /** The running tunnel's statistics (JSON), or null. */
    @Volatile
    var statsSource: (() -> String?)? = null

    fun set(phase: Phase, message: String? = null) {
        state.value = Status(phase, message)
    }

    fun stats(): Stats? = statsSource?.invoke()?.let { runCatching { Stats.parse(it) }.getOrNull() }
}
