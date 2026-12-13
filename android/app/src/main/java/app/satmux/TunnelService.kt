package app.satmux

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import app.satmux.core.SatmuxCore
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * The VPN: picks a relay (Location), starts the Rust core on it, and once the relay sends the
 * tunnel settings, opens the TUN interface and hands its descriptor to the core. Packets then
 * move between the interface and the relay inside the core. This app's own traffic (the
 * carriers to the relay) stays outside the VPN.
 */
class TunnelService : VpnService() {
    private val worker = Executors.newSingleThreadExecutor()
    private val lock = Any()

    // Worker only, except `handle`, which is read under `lock`.
    private var handle = 0L
    private var generation = 0
    private var relays: List<String> = emptyList()
    private var relayIndex = 0
    private var profileName = ""
    private var interfaceFd: ParcelFileDescriptor? = null
    private var up = false
    private var lastError: String? = null
    private var network: Network? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> worker.execute { disconnect() }
            else -> worker.execute { connect() } // Connect, or always-on VPN
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        worker.execute { disconnect() }
    }

    override fun onDestroy() {
        worker.execute { stopTunnel() }
        worker.shutdown()
        super.onDestroy()
    }

    private fun connect() {
        stopTunnel()
        val store = ProfileStore(this)
        val link = store.link
        if (link == null) {
            finish(null)
            return
        }
        TunnelState.set(Phase.CONNECTING)
        val profile = try {
            ProfileInfo.parse(SatmuxCore.profile(link))
        } catch (e: IllegalArgumentException) {
            finish(getString(R.string.error_profile))
            return
        }
        profileName = profile.name
        val chosen = store.location.relays(profile)
        relays = if (chosen.size > 1) {
            val ranked = JSONArray(SatmuxCore.rank(JSONArray(chosen.map { JSONObject(it) }).toString(), RANK_TIMEOUT_MS))
            List(ranked.length()) { ranked.getJSONObject(it).toString() }
        } else {
            chosen
        }
        relayIndex = 0
        lastError = null
        tryRelay()
    }

    private fun tryRelay() {
        if (relayIndex >= relays.size) {
            Log.i(TAG, "no relay answered: $lastError")
            finish(getString(R.string.error_unreachable))
            return
        }
        val gen = ++generation
        val options = JSONObject().put("client", "satmux-android/${BuildConfig.VERSION_NAME}").toString()
        val h = try {
            SatmuxCore.create(relays[relayIndex], options) { json -> worker.execute { onEvent(gen, json) } }
        } catch (e: IllegalArgumentException) {
            lastError = e.message
            relayIndex++
            tryRelay()
            return
        }
        synchronized(lock) { handle = h }
        TunnelState.statsSource = { synchronized(lock) { if (handle != 0L) SatmuxCore.stats(handle) else null } }
        SatmuxCore.start(h)
    }

    private fun onEvent(gen: Int, json: String) {
        if (gen != generation) return
        val event = runCatching { JSONObject(json) }.getOrNull() ?: return
        when (event.optString("type")) {
            "config" -> if (!up) TunnelConfig.parse(event.getJSONObject("config"))?.let { open(it) }
            "config_change" -> if (up) TunnelConfig.parse(event.getJSONObject("config"))?.let { open(it) }
            "error" -> if (!up) {
                lastError = event.optString("error")
                freeEngine()
                relayIndex++
                tryRelay()
            }
        }
    }

    /** Opens (or replaces) the TUN interface with the relay's settings and attaches the core. */
    private fun open(cfg: TunnelConfig) {
        val builder = Builder()
            .setSession(profileName)
            .setMtu(cfg.mtu)
            .addAddress(cfg.ipv4, cfg.prefix)
            .addRoute("0.0.0.0", 0)
            // The relay is IPv4 only: IPv6 goes into the tunnel too so it cannot leak; the core
            // answers IPv6 connects with a reset so apps use IPv4 at once.
            .addAddress("fd00:5a7:6d75::2", 64)
            .addRoute("::", 0)
            .addDisallowedApplication(packageName)
            .setConfigureIntent(
                PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE),
            )
        cfg.dns.forEach { builder.addDnsServer(it) }
        network?.let { builder.setUnderlyingNetworks(arrayOf(it)) }
        val fd = try {
            builder.establish()
        } catch (e: Exception) {
            Log.w(TAG, "establish: $e")
            null
        }
        if (fd == null) {
            finish(getString(R.string.error_vpn))
            return
        }
        if (!SatmuxCore.attach(handle, fd.fd)) {
            fd.close()
            finish(getString(R.string.error_vpn))
            return
        }
        interfaceFd?.close()
        interfaceFd = fd
        if (!up) {
            up = true
            watchNetwork()
            TunnelState.set(Phase.CONNECTED)
        }
    }

    /** A new Wi-Fi or a switch to cellular: every carrier dials again at once. */
    private fun watchNetwork() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(n: Network) {
                worker.execute {
                    val changed = network != null && network != n
                    network = n
                    if (!up) return@execute
                    setUnderlyingNetworks(arrayOf(n))
                    if (changed) synchronized(lock) { if (handle != 0L) SatmuxCore.reconnect(handle) }
                }
            }
        }
        cm.registerDefaultNetworkCallback(callback)
        networkCallback = callback
    }

    private fun disconnect() {
        if (up || handle != 0L) TunnelState.set(Phase.DISCONNECTING)
        finish(null)
    }

    private fun finish(message: String?) {
        stopTunnel()
        TunnelState.set(Phase.DISCONNECTED, message)
        stopSelf()
    }

    private fun freeEngine() {
        val h = synchronized(lock) { handle.also { handle = 0L } }
        if (h != 0L) SatmuxCore.free(h)
    }

    private fun stopTunnel() {
        generation++
        TunnelState.statsSource = null
        networkCallback?.let {
            runCatching { (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(it) }
        }
        networkCallback = null
        network = null
        freeEngine()
        interfaceFd?.close()
        interfaceFd = null
        up = false
    }

    companion object {
        private const val TAG = "Satmux"
        private const val RANK_TIMEOUT_MS = 3000
        const val ACTION_CONNECT = "app.satmux.CONNECT"
        const val ACTION_DISCONNECT = "app.satmux.DISCONNECT"

        fun connect(context: Context) {
            context.startService(Intent(context, TunnelService::class.java).setAction(ACTION_CONNECT))
        }

        fun disconnect(context: Context) {
            context.startService(Intent(context, TunnelService::class.java).setAction(ACTION_DISCONNECT))
        }
    }
}
