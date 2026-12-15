package app.satmux

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import app.satmux.core.SatmuxCore
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * The VPN: picks the relay the Exit names (or the fastest), starts the Rust core on it, and once
 * the relay sends the tunnel settings, opens the TUN interface and hands its descriptor to the
 * core. This app's own traffic (the carriers to the relay) stays outside the VPN.
 *
 * When no relay answers but the internet works, traffic is held (a TUN that nothing reads) until
 * the user chooses on the Can't Connect sheet or a relay answers again.
 *
 * Server VPNs: their state and this device's choice go through the relay's tunnel gateway
 * ([SatmuxCore.gateway]); the choice is sent again for every new tunnel session.
 *
 * VPNs on this device run inside the core on the same TUN ([SatmuxCore.vpns]): their ranges go to
 * them, the rest to the relay. With one as the exit and no relay answering, it runs alone
 * ([SatmuxCore.direct]) instead of holding traffic.
 */
class TunnelService : VpnService() {
    private val worker = Executors.newSingleThreadScheduledExecutor()
    private val gatewayWorker = Executors.newSingleThreadScheduledExecutor()

    /** Guards [handle]: readers use it, freeing takes the write lock. */
    private val handleLock = ReentrantReadWriteLock()

    // Worker only, except `handle` (under handleLock).
    private var handle = 0L
    private var generation = 0
    private var relays: List<String> = emptyList()
    private var relayIndex = 0
    private var profile: Profile? = null
    private var exit: ExitChoice = ExitChoice.Automatic
    private var allowLocalNetwork = false
    private var interfaceFd: ParcelFileDescriptor? = null
    private var config: TunnelConfig? = null
    private var exitDns: List<String> = emptyList()
    private var serverDnsRules: List<DNSRules.Rule> = emptyList()
    /** The resolvers on the VPN interface (where the system asks). */
    private var resolvers: List<String> = emptyList()
    @Volatile
    private var plan = DeviceVPNPlan(emptyList(), null)
    /** One VPN alone (Can't Connect with a VPN as the exit); under handleLock like [handle]. */
    private var direct = 0L
    private var up = false
    private var holding = false
    private var holdTimer: ScheduledFuture<*>? = null
    private var lastError: String? = null
    private var network: Network? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    // Gateway thread only.
    private var gatewayTimer: ScheduledFuture<*>? = null
    private var session: String? = null
    private var vpnChecked = 0L
    private var statsChecked = 0L
    private var regionsAsked: String? = null

    override fun onCreate() {
        super.onCreate()
        OnDemand.start(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> worker.execute { disconnect() }
            ACTION_RETRY -> worker.execute { if (holding) retryHeld() else connect() }
            ACTION_SELECT -> gatewayWorker.execute { sendSelection() }
            ACTION_VPNS -> worker.execute { vpnsChanged() }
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
        gatewayWorker.shutdownNow()
        super.onDestroy()
    }

    // MARK: Connecting

    private fun connect() {
        val wasHolding = holding
        if (!wasHolding) stopTunnel() else stopEngine()
        val store = ProfileStore(this)
        val link = store.link
        if (link == null) {
            finish(null)
            return
        }
        if (!wasHolding) TunnelState.set(Phase.CONNECTING)
        TunnelState.alwaysOn = Build.VERSION.SDK_INT >= 29 && isAlwaysOn
        val p = try {
            Profile.of(ProfileInfo.parse(SatmuxCore.profile(link)), LinkInfo.parse(link))
        } catch (e: IllegalArgumentException) {
            finish(getString(R.string.error_profile))
            return
        }
        profile = p
        exit = store.exit(p.host).let { if (it is ExitChoice.Vpn && !BuildConfig.DEVICE_VPNS) ExitChoice.Automatic else it }
        allowLocalNetwork = store.allowLocalNetwork
        plan = devicePlan(store)
        val ordered = order(p, exit)
        relays = ordered.map { it.first }
        relayIndex = 0
        lastError = null
        // No relay took a TCP connection: don't wait for each to fail in the core.
        if (ordered.none { it.second != null }) noRelayAnswered() else tryRelay()
    }

    /**
     * The relays to try, in order, with their connect times: the one the Exit names, or all of
     * them for Automatic.
     */
    private fun order(p: Profile, exit: ExitChoice): List<Pair<String, Double?>> {
        named(p, exit)?.let { return rank(listOf(it)) }
        val ranked = rank(p.allRelays.map { it.second })
        val regions = TunnelState.server.value.regions
        val ownHosts = (listOf(p.host) + p.servers.map { it.name }).map { it.lowercase() }.toSet()
        val candidates = ranked.map { (relay, ms) ->
            val host = JSONObject(relay).getString("host")
            ExitCandidate(host, host.lowercase() in ownHosts, ms, regions?.region(host)?.state == "off")
        }
        return ExitChooser.rank(candidates).map { c -> ranked.first { JSONObject(it.first).getString("host") == c.host } }
    }

    /** The one relay the Exit names: a relay, or the server that runs the chosen VPN. */
    private fun named(p: Profile, exit: ExitChoice): String? = when (exit) {
        is ExitChoice.Relay -> p.relay(exit.host)
        is ExitChoice.RelayVpn -> p.relayVPNs.firstOrNull { it.key == exit.key }?.let { p.relay(it.server) }
        else -> null
    }

    /** Each relay with its connect time (null: no answer), fastest first. */
    private fun rank(list: List<String>): List<Pair<String, Double?>> {
        val ranked = JSONArray(SatmuxCore.rank(JSONArray(list.map { JSONObject(it) }).toString(), RANK_TIMEOUT_MS))
        return List(ranked.length()) {
            val o = ranked.getJSONObject(it)
            val ms = if (o.isNull("ms")) null else o.optDouble("ms")
            o.remove("ms")
            o.toString() to ms
        }
    }

    private fun tryRelay() {
        if (relayIndex >= relays.size) {
            Log.i(TAG, "no relay answered: $lastError")
            noRelayAnswered()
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
        handleLock.write { handle = h }
        TunnelState.statsSource = { handleLock.read { if (handle != 0L) SatmuxCore.stats(handle) else null } }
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

    /** The VPNs on this device that run next to Satmux (none when they can't run here). */
    private fun devicePlan(store: ProfileStore): DeviceVPNPlan {
        if (!BuildConfig.DEVICE_VPNS || !SatmuxCore.awgAvailable()) return DeviceVPNPlan(emptyList(), null)
        return DeviceVPNPlan.of(store.vpns, store::vpnConfig, exit)
    }

    /** A VPN on this device was added, changed or removed. */
    private fun vpnsChanged() {
        plan = devicePlan(ProfileStore(this))
        if (up && direct == 0L) config?.let { open(it) }
    }

    /** Opens (or replaces) the TUN interface with the relay's settings and attaches the core. */
    private fun open(cfg: TunnelConfig) {
        config = cfg
        val builder = base(profile?.name ?: "Satmux")
            .setMtu(cfg.mtu)
            .addAddress(cfg.ipv4, cfg.prefix)
        routes(builder)
        resolvers = exitDns.ifEmpty { plan.dnsServers }.ifEmpty { cfg.dns }
        resolvers.forEach { builder.addDnsServer(it) }
        val fd = establish(builder)
        if (fd == null) {
            finish(getString(R.string.error_vpn))
            return
        }
        // the VPNs and DNS rules first, so no packet for them reaches the relay
        val attached = handleLock.read {
            if (handle == 0L) return@read false
            val result = runCatching { JSONObject(SatmuxCore.vpns(handle, plan.json(cfg.ipv4, cfg.prefix))) }.getOrNull()
            if (result?.has("error") == true || (result?.optJSONObject("failed")?.length() ?: 0) > 0) Log.i(TAG, "vpns: $result")
            pushDns()
            SatmuxCore.attach(handle, fd.fd)
        }
        if (!attached) {
            fd.close()
            finish(getString(R.string.error_vpn))
            return
        }
        interfaceFd?.close()
        interfaceFd = fd
        if (!up) {
            up = true
            endHold()
            watchNetwork()
            TunnelState.set(Phase.CONNECTED)
            startGateway()
        }
    }

    private fun base(session: String): Builder = Builder()
        .setSession(session)
        // The relay is IPv4 only: IPv6 goes into the tunnel too so it cannot leak; the core
        // answers IPv6 connects with a reset so apps use IPv4 at once.
        .addAddress("fd00:5a7:6d75::2", 64)
        .addRoute("::", 0)
        .addDisallowedApplication(packageName)
        .setConfigureIntent(
            PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE),
        )
        .also { b -> network?.let { b.setUnderlyingNetworks(arrayOf(it)) } }

    /** Everything, or (Allow Local Network Access) all but the local ranges, with the VPNs' ranges kept. */
    private fun routes(builder: Builder) {
        val keep = profile?.relayVPNs.orEmpty().filter { !it.exit }.flatMap { it.cidrs } + plan.keep
        Routes.ipv4(allowLocalNetwork, keep).forEach { builder.addRoute(it.address, it.length) }
    }

    /** Names under a VPN's domains (server VPNs' and this device's) go to its resolvers. Caller holds handleLock. */
    private fun pushDns() {
        if (handle == 0L) return
        SatmuxCore.dns(handle, DeviceVPNPlan.dnsJson(resolvers, serverDnsRules + plan.dnsRules))
    }

    private fun establish(builder: Builder): ParcelFileDescriptor? = try {
        builder.establish()
    } catch (e: Exception) {
        Log.w(TAG, "establish: $e")
        null
    }

    // MARK: Can't Connect

    /** No relay answered. A login page or no internet: stop. The internet works: hold traffic. */
    private fun noRelayAnswered() {
        if (holding) {
            // Use <VPN> on Can't Connect: that VPN alone
            (exit as? ExitChoice.Vpn)?.let { startDirect(it.id) }
            return
        }
        val check = checkNetwork()
        Log.i(TAG, "network check: $check")
        when {
            NetworkCheck.cantConnect(false, check) -> hold()
            check == NetworkCheck.PORTAL -> {
                stopTunnel()
                TunnelState.set(Status(Phase.DISCONNECTED, loginNeeded = true))
                stopSelf()
            }
            else -> finish(getString(R.string.error_unreachable))
        }
    }

    private fun hold() {
        freeEngine()
        (exit as? ExitChoice.Vpn)?.let { if (startDirect(it.id)) return }
        val builder = base("Satmux").addAddress("10.255.255.2", 32).addDnsServer("1.1.1.1")
        routes(builder)
        val fd = establish(builder)
        if (fd == null) {
            finish(getString(R.string.error_vpn))
            return
        }
        interfaceFd?.close()
        interfaceFd = fd
        holding = true
        TunnelState.set(Status(Phase.CONNECTED, cantConnect = true))
        notifyCantConnect()
        holdTimer?.cancel(false)
        holdTimer = worker.scheduleWithFixedDelay({ if (holding) retryHeld() }, HOLD_RETRY_S, HOLD_RETRY_S, TimeUnit.SECONDS)
    }

    /** Try Again, or every 20 s while held: a relay that answers carries traffic. */
    private fun retryHeld() {
        val p = profile ?: return
        val targets = named(p, exit)?.let { listOf(it) } ?: p.allRelays.map { it.second }
        val answered = rank(targets).filter { it.second != null }
        if (answered.isEmpty()) return
        relays = answered.map { it.first }
        relayIndex = 0
        stopEngine()
        tryRelay()
    }

    /** The exit VPN alone carries traffic, no Satmux. False when it can't run. */
    private fun startDirect(id: String): Boolean {
        if (!BuildConfig.DEVICE_VPNS || !SatmuxCore.awgAvailable()) return false
        val store = ProfileStore(this)
        val vpn = store.vpns.firstOrNull { it.id == id } ?: return false
        val text = store.vpnConfig(id) ?: return false
        val parsed = WireGuardConfig.parse(text) ?: return false
        val full = vpn.fullTunnel || vpn.reachesEverything
        val builder = base(vpn.name).setMtu(parsed.mtu)
        val addresses = parsed.ipv4Addresses.ifEmpty { return false }
        addresses.forEach { (a, n) -> builder.addAddress(a, n) }
        val routes = if (full) Routes.ipv4(allowLocalNetwork) else vpn.routedPrefixes
        routes.forEach { builder.addRoute(it.address, it.length) }
        vpn.dnsServers.filter { IPv4Prefix.parseAddress(it) != null }.ifEmpty { listOf("1.1.1.1") }.forEach { builder.addDnsServer(it) }
        val fd = establish(builder) ?: return false
        val allowed = if (full) listOf("0.0.0.0/0") else vpn.routedPrefixes.map { it.toString() }
        val d = try {
            SatmuxCore.direct(fd.fd, id, WireGuardConfig.rewriting(text, allowed, null))
        } catch (e: IllegalArgumentException) {
            Log.i(TAG, "${vpn.name} alone: ${e.message}")
            fd.close()
            return false
        }
        handleLock.write { direct = d }
        interfaceFd?.close()
        interfaceFd = fd
        endHold()
        up = true
        TunnelState.set(Status(Phase.CONNECTED, direct = true, directSince = System.currentTimeMillis() / 1000.0))
        watchNetwork()
        startGateway()
        return true
    }

    private fun endHold() {
        if (!holding) return
        holding = false
        holdTimer?.cancel(false)
        holdTimer = null
        (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).cancel(NOTIFY_CANT_CONNECT)
    }

    private fun checkNetwork(): NetworkCheck = try {
        val c = URL(CHECK_URL).openConnection() as HttpURLConnection
        c.connectTimeout = 6000
        c.readTimeout = 6000
        c.instanceFollowRedirects = false
        c.useCaches = false
        val status = c.responseCode
        val length = runCatching { c.inputStream.use { it.readBytes().size } }.getOrDefault(0)
        c.disconnect()
        NetworkCheck.of(status, length)
    } catch (e: Exception) {
        NetworkCheck.OFFLINE
    }

    private fun notifyCantConnect() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.channel_connection), NotificationManager.IMPORTANCE_HIGH),
        )
        val open = PendingIntent.getActivity(
            this, 1, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE,
        )
        val n = android.app.Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.cant_connect_title))
            .setContentText(getString(R.string.cant_connect_text))
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        nm.notify(NOTIFY_CANT_CONNECT, n)
    }

    // MARK: Network changes

    /** A new Wi-Fi or a switch to cellular: every carrier dials again at once. */
    private fun watchNetwork() {
        if (networkCallback != null) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(n: Network) {
                worker.execute {
                    val changed = network != null && network != n
                    network = n
                    if (!up) return@execute
                    setUnderlyingNetworks(arrayOf(n))
                    if (changed) handleLock.read { if (handle != 0L) SatmuxCore.reconnect(handle) }
                }
            }
        }
        cm.registerDefaultNetworkCallback(callback)
        networkCallback = callback
    }

    // MARK: The server's gateway

    private fun startGateway() {
        gatewayWorker.execute {
            session = null
            gatewayTimer?.cancel(false)
            gatewayTimer = gatewayWorker.scheduleWithFixedDelay({ followGateway() }, 1, 2, TimeUnit.SECONDS)
        }
    }

    private fun stopGateway() {
        gatewayWorker.execute {
            gatewayTimer?.cancel(false)
            gatewayTimer = null
            session = null
            statsChecked = 0L
        }
    }

    /** Every 2 s: a new session gets the VPN choice again; otherwise their state every 30 s. */
    private fun followGateway() {
        followDeviceVPNs()
        val stats = TunnelState.stats() ?: return
        val relay = stats.relay?.lowercase() ?: return
        if (stats.statsURL == null || stats.address == null || stats.carriersReady == 0) return
        val p = profile ?: return
        val now = "$relay|${stats.address}|${stats.reconnects}|${stats.connectedSince}"
        if (regionsAsked != now && p.regions.isNotEmpty()) {
            regionsAsked = now
            fetchRegions()
        }
        if (statsChecked == 0L || System.currentTimeMillis() - statsChecked >= 10_000) {
            fetchRelayStats()
        }
        if (p.relayVPNs.none { it.server.equals(relay, true) }) return
        if (now != session) {
            session = now
            sendSelection()
        } else if (System.currentTimeMillis() - vpnChecked > 30_000) {
            load(request("GET", "vpn.json", ""), relay)
        }
    }

    /** The state of the VPNs on this device, from the core. */
    private fun followDeviceVPNs() {
        val json = handleLock.read {
            when {
                direct != 0L -> (exit as? ExitChoice.Vpn)?.let { JSONObject().put(it.id, SatmuxCore.directState(direct)).toString() }
                handle != 0L && !plan.isEmpty -> SatmuxCore.vpnStates(handle)
                else -> null
            }
        } ?: return
        val o = runCatching { JSONObject(json) }.getOrNull() ?: return
        val states = o.keys().asSequence().associateWith { o.optString(it) }
        if (states != TunnelState.server.value.deviceVPNStates) TunnelState.server { it.copy(deviceVPNStates = states) }
    }

    /** Tells the connected server which of its VPNs this device uses. */
    private fun sendSelection() {
        val p = profile ?: return
        val relay = TunnelState.stats()?.relay?.lowercase() ?: return
        val store = ProfileStore(this)
        val selection = RelayVPNSelection.of(p.relayVPNs, relay, store.exit(p.host), store.relayVPNsOff) ?: return
        load(request("POST", "vpn/select", selection.body), relay)
    }

    /** Both answer with the same document; 404: the server doesn't run VPNs. */
    private fun load(answer: Pair<Int?, String>, server: String) {
        vpnChecked = System.currentTimeMillis()
        val (status, body) = answer
        RelayVPNSelection.supported(status)?.let { ok ->
            TunnelState.server { it.copy(relayVPNSupport = it.relayVPNSupport + (server to ok)) }
        }
        if (status == 404) {
            setServerDns(DNSRules())
            return
        }
        if (status != 200) return
        val doc = RelayVPNDocument.parse(body) ?: return
        val p = profile ?: return
        val states = p.relayVPNs.filter { it.server.equals(server, true) }
            .mapNotNull { v -> doc.vpns.firstOrNull { it.id == v.id }?.let { v.key to it.state } }
        TunnelState.server { it.copy(relayVPNStates = it.relayVPNStates + states, message = doc.overlapMessage) }
        setServerDns(doc.dnsRules)
    }

    /** With a server VPN as the exit, its resolvers answer every name; names under a chosen VPN's domains go to its resolvers. */
    private fun setServerDns(rules: DNSRules) {
        worker.execute {
            if (rules.exitServers != exitDns) {
                exitDns = rules.exitServers
                serverDnsRules = rules.rules
                if (up && direct == 0L) config?.let { open(it) }
            } else if (rules.rules != serverDnsRules) {
                serverDnsRules = rules.rules
                handleLock.read { pushDns() }
            }
        }
    }

    private fun fetchRelayStats() {
        statsChecked = System.currentTimeMillis()
        val (status, body) = request("GET", "stats.json?minutes=60", "")
        if (status != 200) return
        val share = RelayStatsSummary.parseCompressionSavedShare(body)
        TunnelState.server { it.copy(compressionSavedShare = share) }
    }

    private fun fetchRegions() {
        val (status, body) = request("GET", "regions.json", "")
        if (status != 200) return
        val info = RegionsInfo.parse(body) ?: return
        TunnelState.server { it.copy(regions = info) }
        val store = ProfileStore(this)
        val p = profile ?: return
        if (!store.exitOverridden) {
            val wanted = if (info.locationDefault == "home") ExitChoice.Relay(p.host) else ExitChoice.Automatic
            if (wanted != store.exit(p.host)) {
                store.setExit(wanted)
                worker.execute { connect() }
            }
        }
    }

    /** (status, body) from the gateway; status null when it didn't answer. */
    private fun request(method: String, path: String, body: String): Pair<Int?, String> {
        val json = handleLock.read {
            if (handle == 0L) return Pair(null, "")
            SatmuxCore.gateway(handle, method, path, body, GATEWAY_TIMEOUT_MS)
        }
        val o = runCatching { JSONObject(json) }.getOrNull() ?: return Pair(null, "")
        if (o.has("error")) {
            Log.i(TAG, "gateway $path: ${o.optString("error")}")
            return Pair(null, "")
        }
        return Pair(o.optInt("status"), o.optString("body"))
    }

    // MARK: Stopping

    private fun disconnect() {
        if (up || holding || handle != 0L) TunnelState.set(Phase.DISCONNECTING)
        finish(null)
    }

    private fun finish(message: String?) {
        stopTunnel()
        TunnelState.set(Phase.DISCONNECTED, message)
        TunnelState.alwaysOn = false
        stopSelf()
    }

    private fun freeEngine() {
        val (h, d) = handleLock.write { (handle to direct).also { handle = 0L; direct = 0L } }
        if (h != 0L) SatmuxCore.free(h)
        if (d != 0L) SatmuxCore.directFree(d)
    }

    /** The engine only; the interface (a held one) stays. */
    private fun stopEngine() {
        generation++
        TunnelState.statsSource = null
        freeEngine()
    }

    private fun stopTunnel() {
        stopEngine()
        stopGateway()
        endHold()
        networkCallback?.let {
            runCatching { (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(it) }
        }
        networkCallback = null
        network = null
        interfaceFd?.close()
        interfaceFd = null
        config = null
        exitDns = emptyList()
        serverDnsRules = emptyList()
        resolvers = emptyList()
        up = false
        TunnelState.server {
            it.copy(
                relayVPNStates = emptyMap(),
                message = null,
                deviceVPNStates = emptyMap(),
                compressionSavedShare = null,
            )
        }
    }

    companion object {
        private const val TAG = "Satmux"
        private const val RANK_TIMEOUT_MS = 3000
        private const val GATEWAY_TIMEOUT_MS = 8000
        private const val HOLD_RETRY_S = 20L
        private const val CHECK_URL = "http://connectivitycheck.gstatic.com/generate_204"
        private const val CHANNEL = "connection"
        private const val NOTIFY_CANT_CONNECT = 1
        const val ACTION_CONNECT = "app.satmux.CONNECT"
        const val ACTION_DISCONNECT = "app.satmux.DISCONNECT"
        const val ACTION_RETRY = "app.satmux.RETRY"
        const val ACTION_SELECT = "app.satmux.SELECT"
        const val ACTION_VPNS = "app.satmux.VPNS"

        fun connect(context: Context) = send(context, ACTION_CONNECT)

        fun disconnect(context: Context) = send(context, ACTION_DISCONNECT)

        /** Try Again on Can't Connect. */
        fun retry(context: Context) = send(context, ACTION_RETRY)

        /** The server VPNs chosen on this device changed: tell the server. */
        fun select(context: Context) = send(context, ACTION_SELECT)

        /** A VPN on this device was added, changed or removed. */
        fun vpnsChanged(context: Context) = send(context, ACTION_VPNS)

        private fun send(context: Context, action: String) {
            context.startService(Intent(context, TunnelService::class.java).setAction(action))
        }
    }
}
