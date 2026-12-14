package app.satmux

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONArray

/**
 * The link, the exit and the VPNs, on this device only (app-private storage, no backup). The VPN
 * configs are sealed with a key in Android Keystore ([Sealer]).
 */
class ProfileStore(context: Context, private val sealer: Sealer = Sealer.keystore) {
    private val prefs = context.applicationContext.getSharedPreferences("satmux", Context.MODE_PRIVATE)
    private val configs = context.applicationContext.getSharedPreferences("satmux-vpn-configs", Context.MODE_PRIVATE)

    var link: String?
        get() = prefs.getString("link", null)
        set(value) = prefs.edit().putString("link", value).apply()

    /** The exit; earlier versions' Location Home becomes the home relay. */
    fun exit(homeHost: String?): ExitChoice {
        ExitChoice.of(prefs.getString("exit", null))?.let { return it }
        return if (prefs.getString("location", null) == "home" && homeHost != null) ExitChoice.Relay(homeHost) else ExitChoice.Automatic
    }

    fun setExit(exit: ExitChoice) = prefs.edit().putString("exit", exit.raw).remove("location").apply()

    /** The user picked an exit here: the control page's default no longer applies. */
    var exitOverridden: Boolean
        get() = prefs.getBoolean("exitOverridden", false)
        set(value) = prefs.edit().putBoolean("exitOverridden", value).apply()

    var allowLocalNetwork: Boolean
        get() = prefs.getBoolean("allowLocalNetwork", false)
        set(value) = prefs.edit().putBoolean("allowLocalNetwork", value).apply()

    /** Server VPNs (by key) turned off on this device; the others are on. */
    var relayVPNsOff: Set<String>
        get() = prefs.getStringSet("relayVPNsOff", emptySet()).orEmpty().toSet()
        set(value) = prefs.edit().putStringSet("relayVPNsOff", value).apply()

    var vpns: List<VPNProfile>
        get() = runCatching {
            val a = JSONArray(prefs.getString("vpns", "[]"))
            List(a.length()) { VPNProfile.fromJson(a.getJSONObject(it)) }
        }.getOrDefault(emptyList())
        set(value) = prefs.edit().putString("vpns", JSONArray(value.map { it.toJson() }).toString()).apply()

    /** Null when there is none, or it does not open. An earlier version's plain config is sealed now. */
    fun vpnConfig(id: String): String? {
        val stored = configs.getString(id, null) ?: return null
        val text = sealer.open(stored) ?: return null
        if (!Sealer.isSealed(stored)) setVPNConfig(id, text)
        return text
    }

    fun setVPNConfig(id: String, text: String?) =
        configs.edit().apply { if (text == null) remove(id) else putString(id, sealer.seal(text)) }.apply()

    fun clear() {
        prefs.edit().clear().apply()
        configs.edit().clear().apply()
    }
}

enum class Phase { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING }

/** What the screens see of the tunnel; TunnelService updates it. */
data class Status(
    val phase: Phase = Phase.DISCONNECTED,
    val message: String? = null,
    /** The internet works but no relay answers: traffic is held until the user chooses. */
    val cantConnect: Boolean = false,
    /** A login page is in the way (hotel, airline). */
    val loginNeeded: Boolean = false,
)

/** What the tunnel learned: from the server's gateway, and of the VPNs on this device. */
data class ServerInfo(
    /** Server VPN state by key: "up", "connecting", "error". */
    val relayVPNStates: Map<String, String> = emptyMap(),
    /** By server host: false when it doesn't run VPNs (404). */
    val relayVPNSupport: Map<String, Boolean> = emptyMap(),
    val message: String? = null,
    val regions: RegionsInfo? = null,
    /** The VPNs on this device, by id: "up", "carried", "connecting", "error" (the core's). */
    val deviceVPNStates: Map<String, String> = emptyMap(),
)

object TunnelState {
    private val state = MutableStateFlow(Status())
    val status: StateFlow<Status> = state

    private val serverState = MutableStateFlow(ServerInfo())
    val server: StateFlow<ServerInfo> = serverState

    /** The running tunnel's statistics (JSON), or null. */
    @Volatile
    var statsSource: (() -> String?)? = null

    fun set(phase: Phase, message: String? = null) {
        state.value = Status(phase, message)
    }

    fun set(status: Status) {
        state.value = status
    }

    fun server(change: (ServerInfo) -> ServerInfo) = serverState.update(change)

    fun stats(): Stats? = statsSource?.invoke()?.let { runCatching { Stats.parse(it) }.getOrNull() }
}
