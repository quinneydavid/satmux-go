package app.satmux

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.satmux.core.SatmuxCore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** One row of the Exit screen. */
data class ExitOption(
    val choice: ExitChoice,
    val kind: Kind,
    /** "Singapore", "Parents’ House", "Home VPN". */
    val title: String,
    /** Own servers: the server's name; VPNs: "WireGuard · via Home". */
    val subtitle: String?,
    /** "Satmux", or the server's label. */
    val kindLabel: String,
    val city: String?,
    val ms: Double?,
    val stopped: Boolean = false,
    val enabled: Boolean = true,
) {
    enum class Kind { SATMUX, SERVER, VPN }

    val id: String get() = choice.raw

    /** "Singapore (Satmux)", "Home", "Parents’ House", "Home VPN". */
    val place: String
        get() = when (kind) {
            Kind.VPN -> title
            else -> city?.let { "$it ($kindLabel)" } ?: kindLabel
        }

    val candidate: ExitCandidate?
        get() = (choice as? ExitChoice.Relay)?.takeIf { kind != Kind.VPN }?.let {
            ExitCandidate(it.host, kind == Kind.SERVER, ms, stopped)
        }
}

/**
 * What the screens show and do: the link, the exit, the VPNs, latencies and the live numbers. The
 * tunnel itself is [TunnelService]; its state comes through [TunnelState].
 */
class AppModel(private val context: Context, private val requestConnect: () -> Unit) {
    private val store = ProfileStore(context)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    var profile by mutableStateOf<Profile?>(null)
        private set
    var exit by mutableStateOf<ExitChoice>(ExitChoice.Automatic)
        private set
    var allowLocalNetwork by mutableStateOf(false)
        private set
    var vpns by mutableStateOf<List<VPNProfile>>(emptyList())
        private set
    var relayVPNsOff by mutableStateOf<Set<String>>(emptySet())
        private set
    var onDemand by mutableStateOf(OnDemandSettings())
        private set
    var latencies by mutableStateOf<Map<String, Double?>>(emptyMap())
        private set
    var message by mutableStateOf<String?>(null)
    var stats by mutableStateOf<Stats?>(null)
        private set
    var live by mutableStateOf<List<LiveSample>>(emptyList())
        private set
    var nowMillis by mutableStateOf(System.currentTimeMillis())
        private set
    var status by mutableStateOf(Status())
    var server by mutableStateOf(ServerInfo())

    private var latenciesMeasured = 0L

    init {
        load()
    }

    private fun load() {
        profile = store.link?.let { read(it) }
        exit = store.exit(profile?.host)
        allowLocalNetwork = store.allowLocalNetwork
        vpns = store.vpns
        relayVPNsOff = store.relayVPNsOff
        onDemand = store.onDemand
        renameClashingVPNs()
    }

    private fun read(link: String): Profile? = try {
        Profile.of(ProfileInfo.parse(SatmuxCore.profile(link)), LinkInfo.parse(link))
    } catch (e: IllegalArgumentException) {
        null
    }

    val isConnected: Boolean get() = status.phase == Phase.CONNECTED
    val isBusy: Boolean get() = status.phase == Phase.CONNECTING || status.phase == Phase.DISCONNECTING

    // MARK: The link

    /** A link from a QR code, the clipboard or another app. */
    fun addLink(text: String): Boolean {
        val link = findLink(text)
        val p = link?.let { read(it) }
        if (link == null || p == null) {
            message = "Not a Satmux link."
            return false
        }
        if (status.phase != Phase.DISCONNECTED) TunnelService.disconnect(context)
        store.link = link
        message = null
        latencies = emptyMap()
        latenciesMeasured = 0
        load()
        return true
    }

    // MARK: Connecting

    /** Through the activity: notification and VPN permission first. Connect On Demand resumes. */
    fun connect() {
        store.onDemandPaused = false
        requestConnect()
    }

    /** Connect On Demand pauses until the next Connect (or it would connect again at once). */
    fun disconnect() {
        if (store.onDemand.on) store.onDemandPaused = true
        TunnelService.disconnect(context)
    }

    fun tryAgain() = TunnelService.retry(context)

    /** Use Without Satmux: the VPN stops; traffic goes out unprotected. Connect On Demand skips this network until it changes. */
    fun useWithoutSatmux() {
        store.onDemandBypass = OnDemand.current(context).id
        TunnelService.disconnect(context)
    }

    /** Every second: the tunnel's numbers, the throughput since the last poll. */
    fun poll() {
        nowMillis = System.currentTimeMillis()
        status = TunnelState.status.value
        server = TunnelState.server.value
        exit = store.exit(profile?.host) // the control page's default can change it
        if (!isConnected || status.cantConnect) {
            stats = null
            live = emptyList()
            return
        }
        val new = TunnelState.stats() ?: return
        val now = nowMillis
        val old = stats
        val last = live.lastOrNull()
        var down = 0.0
        var up = 0.0
        if (old != null && last != null) {
            val seconds = maxOf(0.5, (now - last.time) / 1000.0)
            down = maxOf(0L, new.bytesDown - old.bytesDown) * 8 / seconds
            up = maxOf(0L, new.bytesUp - old.bytesUp) * 8 / seconds
        }
        stats = new
        live = LiveWindow.append(live, LiveSample(now, new.rttMs, down, up))
    }

    val latencyText: String?
        get() = if (status.direct) null else stats?.rttMs?.let { Format.ms(it) }

    val savedText: String?
        get() = if (status.direct) null else Format.savedPercent(server.compressionSavedShare)

    val connectedForText: String?
        get() {
            val since = stats?.connectedSince ?: status.directSince ?: return null
            return Format.connectedFor(nowMillis / 1000.0 - since)
        }

    val quality: Quality?
        get() {
            val s = stats ?: return null
            if (!isConnected || status.cantConnect) return null
            return Quality.grade(s.carriersReady, s.carriersWanted, Quality.jitter(live.mapNotNull { it.rttMs }))
        }

    val statusText: String
        get() = when (status.phase) {
            Phase.CONNECTED -> when {
                status.cantConnect -> "Can’t Connect"
                stats?.carriersReady == 0 -> "Reconnecting…"
                else -> "Connected"
            }
            Phase.CONNECTING -> "Connecting…"
            Phase.DISCONNECTING -> "Disconnecting…"
            Phase.DISCONNECTED -> "Disconnected"
        }

    // MARK: Connect On Demand

    fun updateOnDemand(new: OnDemandSettings) {
        val clean = new.copy(trusted = OnDemandSettings.clean(new.trusted))
        val turnedOn = clean.on && !onDemand.on
        onDemand = clean
        store.onDemand = clean
        if (turnedOn) store.onDemandPaused = false
        OnDemand.sync(context)
        // turned on where it applies: connect now, asking for the VPN permission if needed
        if (turnedOn && status.phase == Phase.DISCONNECTED && OnDemand.decide(context) == OnDemandAction.CONNECT) {
            connect()
        } else {
            OnDemand.check(context, force = true)
        }
    }

    // MARK: Exit

    fun choose(choice: ExitChoice) {
        store.exitOverridden = true
        if (choice == exit) return
        exit = choice
        store.setExit(choice)
        if (status.phase != Phase.DISCONNECTED) TunnelService.connect(context)
    }

    fun updateAllowLocalNetwork(on: Boolean) {
        allowLocalNetwork = on
        store.allowLocalNetwork = on
        if (status.phase != Phase.DISCONNECTED) TunnelService.connect(context)
    }

    /** The Satmux regions, fastest first. */
    val satmuxExits: List<ExitOption>
        get() {
            val p = profile ?: return emptyList()
            val regions = server.regions
            val rows = p.regions.map { (host, _) ->
                val region = regions?.region(host)
                val city = region?.city?.takeIf { it.isNotEmpty() } ?: RegionNames.city(host)
                ExitOption(
                    ExitChoice.Relay(host), ExitOption.Kind.SATMUX, city, null, "Satmux", city,
                    latencies[host.lowercase()], stopped = region?.state == "off",
                )
            }
            return rows.withIndex().sortedWith(
                compareBy<IndexedValue<ExitOption>> { it.value.ms == null }.thenBy { it.value.ms ?: 0.0 }.thenBy { it.index },
            ).map { it.value }
        }

    /** The home relay and the user's other servers. */
    val serverExits: List<ExitOption>
        get() {
            val p = profile ?: return emptyList()
            val home = ExitOption(ExitChoice.Relay(p.host), ExitOption.Kind.SERVER, "Home", p.host, "Home", null, latencies[p.host.lowercase()])
            return listOf(home) + p.servers.map {
                ExitOption(ExitChoice.Relay(it.name), ExitOption.Kind.SERVER, it.label, it.name, it.label, null, latencies[it.name.lowercase()])
            }
        }

    /** VPNs that carry everything: on this device, and run by the user's servers. */
    val vpnExits: List<ExitOption>
        get() {
            val p = profile ?: return emptyList()
            val mine = if (BuildConfig.DEVICE_VPNS) {
                vpns.filter { it.fullTunnel }.map { ExitOption(ExitChoice.Vpn(it.id), ExitOption.Kind.VPN, it.name, it.type, it.name, null, null) }
            } else {
                emptyList()
            }
            val theirs = p.relayVPNs.filter { it.exit }.map {
                ExitOption(
                    ExitChoice.RelayVpn(it.key), ExitOption.Kind.VPN, it.label, "WireGuard · via ${p.serverLabel(it.server)}", it.label,
                    null, null, enabled = server.relayVPNSupport[it.server.lowercase()] != false,
                )
            }
            return mine + theirs
        }

    /** The fastest region that answered. */
    fun fastest(options: List<ExitOption>): String? = options.filter { it.ms != null && !it.stopped }.minByOrNull { it.ms!! }?.id

    private val automaticPick: ExitOption?
        get() {
            val options = satmuxExits + serverExits
            val best = ExitChooser.best(options.mapNotNull { it.candidate }) ?: return null
            return options.firstOrNull { it.candidate == best }
        }

    private val currentExit: ExitOption?
        get() {
            val relay = stats?.relay?.lowercase() ?: return null
            if (!isConnected) return null
            return (satmuxExits + serverExits).firstOrNull { (it.choice as? ExitChoice.Relay)?.host?.lowercase() == relay }
        }

    private fun option(choice: ExitChoice) = (satmuxExits + serverExits + vpnExits).firstOrNull { it.choice == choice }

    /** Under the status: "Automatic · Singapore (Satmux) · 35 ms". */
    val exitLine: String
        get() {
            val parts = mutableListOf<String>()
            val current = currentExit
            val shown = if (exit == ExitChoice.Automatic) {
                parts += "Automatic"
                current ?: automaticPick
            } else {
                option(exit)
            }
            shown?.let { parts += it.place }
            val ms = if (current != null && shown == current) stats?.rttMs else shown?.ms
            if (ms != null && shown?.kind != ExitOption.Kind.VPN) parts += Format.ms(ms)
            return parts.ifEmpty { listOf("Automatic") }.joinToString(" · ")
        }

    /** "Singapore (Satmux) · 35 ms" under Automatic on the Exit screen. */
    val automaticSubtitle: String?
        get() {
            val current = currentExit?.takeIf { exit == ExitChoice.Automatic }
            val pick = current ?: automaticPick ?: return null
            val ms = if (pick == current) stats?.rttMs else pick.ms
            return (listOf(pick.place) + listOfNotNull(ms?.let { Format.ms(it) })).joinToString(" · ")
        }

    /** Connect time to every relay, directly (this app is outside its VPN). At most once a minute unless [force]. */
    fun measureLatencies(force: Boolean = false) {
        val p = profile ?: return
        val now = System.currentTimeMillis()
        if (!force && now - latenciesMeasured < 60_000) return
        latenciesMeasured = now
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val ranked = JSONArray(SatmuxCore.rank(JSONArray(p.allRelays.map { JSONObject(it.second) }).toString(), 5000))
                    (0 until ranked.length()).associate {
                        val o = ranked.getJSONObject(it)
                        o.getString("host").lowercase() to (if (o.isNull("ms")) null else o.optDouble("ms"))
                    }
                }.getOrNull()
            }
            if (result != null) latencies = latencies + result
        }
    }

    // MARK: Server VPNs

    fun relayVPNIsOn(vpn: RelayVPN) = vpn.key !in relayVPNsOff

    fun setRelayVPN(vpn: RelayVPN, on: Boolean) {
        relayVPNsOff = if (on) relayVPNsOff - vpn.key else relayVPNsOff + vpn.key
        store.relayVPNsOff = relayVPNsOff
        if (isConnected) TunnelService.select(context)
    }

    /** "Connected", "Connecting…", "Not Reachable" from the server; "Unavailable" when it doesn't run VPNs. */
    fun statusText(vpn: RelayVPN): String {
        if (server.relayVPNSupport[vpn.server.lowercase()] == false) return "Unavailable"
        val chosen = if (vpn.exit) exit == ExitChoice.RelayVpn(vpn.key) else relayVPNIsOn(vpn)
        val state = server.relayVPNStates[vpn.key]
        if (chosen && isConnected && state != null) {
            return when (state) {
                "up" -> "Connected"
                "error" -> "Not Reachable"
                else -> "Connecting…"
            }
        }
        return if (chosen) "On" else "Off"
    }

    // MARK: Your VPNs on Home

    /** The VPNs that reach only some addresses, with their switches. */
    val yourVPNRows: List<YourVPNRow>
        get() = YourVPNs.rows(
            vpns = if (BuildConfig.DEVICE_VPNS) vpns else emptyList(),
            relayVPNs = profile?.relayVPNs.orEmpty(),
            exit = exit,
            connected = isConnected,
            relayVPNsOff = relayVPNsOff,
            deviceStates = server.deviceVPNStates,
            serverStates = server.relayVPNStates,
            serverSupport = server.relayVPNSupport,
        )

    /** The same as the On switch in Settings; while disconnected it is kept for the next connect. */
    fun setYourVPN(row: YourVPNRow, on: Boolean) {
        if (row.server) {
            profile?.relayVPNs?.firstOrNull { it.key == row.id }?.let { setRelayVPN(it, on) }
        } else {
            vpn(row.id)?.let { updateVPN(it.copy(on = on)) }
        }
    }

    // MARK: Names

    /** The exits' names: Automatic, Home, the regions, the user's servers. */
    val exitNames: List<String>
        get() = listOf("Automatic", "Home") + RegionNames.all + server.regions?.regions.orEmpty().map { it.city } +
            satmuxExits.map { it.title } + profile?.servers.orEmpty().map { it.label }

    /** Names a VPN may not take: the exits' and the other VPNs'. */
    fun vpnNamesTaken(except: String? = null): List<String> =
        exitNames + vpns.filter { it.id != except }.map { it.name } + profile?.relayVPNs.orEmpty().map { it.label }

    /** Once, on load: a VPN named like an exit or an earlier VPN becomes "<name> VPN". */
    private fun renameClashingVPNs() {
        val renamed = VPNNaming.renamingClashes(vpns, exitNames + profile?.relayVPNs.orEmpty().map { it.label }) ?: return
        vpns = renamed
        store.vpns = renamed
    }

    // MARK: VPNs on this device (BuildConfig.DEVICE_VPNS)

    fun vpn(id: String) = vpns.firstOrNull { it.id == id }

    /** False (and a message) when the name is already used. */
    fun addVPN(config: String, parsed: WireGuardConfig, name: String, reaches: List<String>, dns: List<String>): Boolean {
        if (VPNNaming.isTaken(name, vpnNamesTaken())) {
            message = "Name already used."
            return false
        }
        var added = VPNProfile.from(UUID.randomUUID().toString(), name, parsed).copy(reaches = reaches, dns = dns)
        VPNRouter.conflict(added, vpns)?.let {
            message = it.message
            added = added.copy(on = false)
        }
        store.setVPNConfig(added.id, config)
        vpns = vpns + added
        store.vpns = vpns
        vpnsChanged()
        return true
    }

    /** A running tunnel picks up the change. */
    private fun vpnsChanged() {
        if (status.phase != Phase.DISCONNECTED) TunnelService.vpnsChanged(context)
    }

    /** False (and a message) when it would clash with another VPN. */
    fun updateVPN(edited: VPNProfile): Boolean {
        if (edited.name != vpn(edited.id)?.name && VPNNaming.isTaken(edited.name, vpnNamesTaken(except = edited.id))) {
            message = "Name already used."
            return false
        }
        val others = vpns.filter { it.id != edited.id }
        if (edited.on) {
            VPNRouter.conflict(edited, others)?.let {
                message = it.message
                return false
            }
        }
        vpns = vpns.map { if (it.id == edited.id) edited else it }
        store.vpns = vpns
        vpnsChanged()
        return true
    }

    fun deleteVPN(id: String) {
        vpns = vpns.filter { it.id != id }
        store.vpns = vpns
        store.setVPNConfig(id, null)
        if (exit == ExitChoice.Vpn(id)) choose(ExitChoice.Automatic) else vpnsChanged()
    }

    /** "Connected", "Connecting…", "Not Reachable" while connected; else "On" or "Off". */
    fun vpnStatusText(vpn: VPNProfile): String {
        val chosen = vpn.on || exit == ExitChoice.Vpn(vpn.id)
        if (chosen && isConnected) DeviceVPNPlan.statusText(server.deviceVPNStates[vpn.id])?.let { return it }
        return if (chosen) "On" else "Off"
    }
}
