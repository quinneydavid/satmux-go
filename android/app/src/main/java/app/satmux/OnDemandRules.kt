package app.satmux

/** Settings › Connect On Demand. */
data class OnDemandSettings(
    val on: Boolean = false,
    /** Wi-Fi names (SSIDs) where Satmux stays off unless connected by hand. */
    val trusted: List<String> = emptyList(),
    val mobileData: Boolean = true,
) {
    fun isTrusted(ssid: String?) = ssid != null && ssid in trusted

    companion object {
        /** Trimmed, no blanks, each name once, in order. */
        fun clean(names: List<String>): List<String> = names.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
    }
}

/** The network this device uses, outside the VPN. */
sealed class NetworkKind {
    /** [ssid] is null when Android doesn't tell (no location access). */
    data class WiFi(val ssid: String?) : NetworkKind()
    data object Cellular : NetworkKind()
    /** Ethernet and the rest. */
    data object Other : NetworkKind()
    data object None : NetworkKind()

    /** "wifi:Home", "wifi", "cellular", "other", "none". A change ends Use Without Satmux. */
    val id: String
        get() = when (this) {
            is WiFi -> ssid?.let { "wifi:$it" } ?: "wifi"
            Cellular -> "cellular"
            Other -> "other"
            None -> "none"
        }
}

enum class OnDemandAction { CONNECT, DISCONNECT, NONE }

/**
 * What Connect On Demand does on a network, as on the Apple apps: off on the trusted Wi-Fi networks
 * and (when On Mobile Data is off) on mobile data, on everywhere else. A Wi-Fi network whose name
 * can't be read counts as untrusted. Disconnecting by hand pauses it until the next Connect; Use
 * Without Satmux keeps it off on that network until the network changes.
 */
object OnDemandRules {
    fun decide(settings: OnDemandSettings, network: NetworkKind, paused: Boolean, bypass: String?): OnDemandAction {
        if (!settings.on || paused || network == NetworkKind.None) return OnDemandAction.NONE
        if (bypass != null && bypass == network.id) return OnDemandAction.DISCONNECT
        return when (network) {
            is NetworkKind.WiFi -> if (settings.isTrusted(network.ssid)) OnDemandAction.DISCONNECT else OnDemandAction.CONNECT
            NetworkKind.Cellular -> if (settings.mobileData) OnDemandAction.CONNECT else OnDemandAction.DISCONNECT
            NetworkKind.Other -> OnDemandAction.CONNECT
            NetworkKind.None -> OnDemandAction.NONE
        }
    }

    /** The SSID as Android gives it ("\"Home\"", "<unknown ssid>"), or null. */
    fun ssid(raw: String?): String? {
        val s = raw?.trim() ?: return null
        if (s.isEmpty() || s == "<unknown ssid>" || s == "0x") return null
        return if (s.length >= 2 && s.startsWith("\"") && s.endsWith("\"")) s.substring(1, s.length - 1).ifEmpty { null } else s
    }
}
