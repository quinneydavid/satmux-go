package app.satmux

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log

/**
 * Connect On Demand ([OnDemandRules]) on Android. Two watchers act on a change of network:
 *
 * - while the app runs (the VPN keeps it running): a default-network callback;
 * - when it doesn't: a callback with a PendingIntent the system keeps, delivered to
 *   [OnDemandReceiver]. Android may refuse to start the VPN from there while the app is in the
 *   background; Always-on VPN (system settings) is the OS keeping it up.
 *
 * With Always-on VPN, Satmux never disconnects itself (in lockdown that would cut the internet).
 */
object OnDemand {
    private const val TAG = "SatmuxOnDemand"

    private var callback: ConnectivityManager.NetworkCallback? = null

    /** The last network acted on in this process. */
    @Volatile
    private var last: String? = null

    /** Once per process (the activity and the VPN service both call it). */
    @Synchronized
    fun start(context: Context) {
        val app = context.applicationContext
        sync(app)
        if (callback != null) return
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return
        val cb = if (Build.VERSION.SDK_INT >= 31) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = check(app, kind(app, caps))
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = check(app, kind(app, caps))
            }
        }
        runCatching { cm.registerDefaultNetworkCallback(cb) }.onSuccess { callback = cb }
    }

    /** The system's callback for when the app isn't running: on while Connect On Demand is. */
    fun sync(context: Context) {
        val app = context.applicationContext
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return
        val intent = PendingIntent.getBroadcast(
            app, 0, Intent(app, OnDemandReceiver::class.java), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        runCatching {
            if (ProfileStore(app).onDemand.on) {
                cm.registerNetworkCallback(NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), intent)
            } else {
                cm.unregisterNetworkCallback(intent)
            }
        }.onFailure { Log.i(TAG, "sync: $it") }
    }

    /** The network this app uses now (it is outside its own VPN). */
    fun current(context: Context): NetworkKind {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return NetworkKind.None
        val n = cm.activeNetwork ?: return NetworkKind.None
        val caps = cm.getNetworkCapabilities(n) ?: return NetworkKind.None
        return kind(context, caps)
    }

    private fun kind(context: Context, caps: NetworkCapabilities): NetworkKind = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkKind.WiFi(ssid(context, caps))
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkKind.Cellular
        else -> NetworkKind.Other
    }

    /** Needs location access on Android 8.1 and later. */
    private fun ssid(context: Context, caps: NetworkCapabilities): String? {
        if (Build.VERSION.SDK_INT >= 29) OnDemandRules.ssid((caps.transportInfo as? WifiInfo)?.ssid)?.let { return it }
        val wifi = context.applicationContext.getSystemService(WifiManager::class.java) ?: return null
        @Suppress("DEPRECATION")
        return OnDemandRules.ssid(runCatching { wifi.connectionInfo?.ssid }.getOrNull())
    }

    /** The rules for the network now. */
    fun decide(context: Context, network: NetworkKind = current(context)): OnDemandAction {
        val store = ProfileStore(context)
        return OnDemandRules.decide(store.onDemand, network, store.onDemandPaused, store.onDemandBypass)
    }

    /**
     * Acts on [network] when it differs from the last one (or with [force]). Connects only when
     * disconnected; disconnects only on a change of network, so Connect by hand stays.
     */
    fun check(context: Context, network: NetworkKind = current(context), force: Boolean = false) {
        if (network == NetworkKind.None) return
        val changed = network.id != last
        if (!changed && !force) return
        last = network.id
        val store = ProfileStore(context)
        store.onDemandBypass?.let { if (it != network.id) store.onDemandBypass = null }
        val phase = TunnelState.status.value.phase
        when (decide(context, network)) {
            OnDemandAction.CONNECT -> if (phase == Phase.DISCONNECTED && store.link != null && VpnService.prepare(context) == null) {
                Log.i(TAG, "connect on ${network.id}")
                try {
                    TunnelService.connect(context)
                } catch (e: IllegalStateException) {
                    Log.i(TAG, "can't start in the background: ${e.message}")
                }
            }
            OnDemandAction.DISCONNECT -> if (phase != Phase.DISCONNECTED && !TunnelState.alwaysOn) {
                Log.i(TAG, "disconnect on ${network.id}")
                TunnelService.disconnect(context)
            }
            OnDemandAction.NONE -> {}
        }
    }
}

/** A network came up while the app wasn't running. */
class OnDemandReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        OnDemand.check(context.applicationContext)
    }
}
