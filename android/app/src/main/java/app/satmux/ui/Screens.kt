package app.satmux.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.satmux.AppModel
import app.satmux.BuildConfig
import app.satmux.CidrList
import app.satmux.ExitChoice
import app.satmux.ExitOption
import app.satmux.Format
import app.satmux.R
import app.satmux.RelayVPN
import app.satmux.YourVPNRow

/** The screens pushed from Home and Settings. */
sealed class Screen {
    data object Exit : Screen()
    data object AllRegions : Screen()
    data object Settings : Screen()
    data object Details : Screen()
    data object Diagnostics : Screen()
    data object ControlPage : Screen()
    data object About : Screen()
    data object OnDemand : Screen()
    data class Vpn(val id: String) : Screen()
    data class RelayVpn(val key: String) : Screen()
}

/** Status, live throughput and tiles (while connected), Your VPNs, Details. */
@Composable
fun HomeScreen(model: AppModel, open: (Screen) -> Unit, onOpenLoginPage: () -> Unit) {
    LaunchedEffect(Unit) { model.measureLatencies() }
    Page("Satmux", onBack = null, large = true, actions = {
        IconButton(onClick = { open(Screen.Settings) }) { Icon(Icons.Filled.Settings, contentDescription = "Settings") }
    }) {
        Section {
            if (model.status.loginNeeded && !model.isConnected) {
                LoginCard(onOpenLoginPage)
            } else {
                StatusCard(model) { open(Screen.Exit) }
            }
        }
        if (model.isConnected && !model.status.cantConnect) {
            Section {
                LiveStatsCard(model.live)
            }
            Section {
                Tiles(
                    listOf(
                        "Latency" to model.latencyText,
                        "Saved" to model.savedText,
                        "Connected For" to model.connectedForText,
                    ),
                )
            }
        }
        val yourVPNs = model.yourVPNRows
        if (yourVPNs.isNotEmpty()) {
            Section(header = "Your VPNs") {
                Rows(yourVPNs) { row ->
                    ToggleRow(
                        row.name,
                        row.on,
                        enabled = row.enabled,
                        subtitle = row.detail,
                        subtitleColor = when (row.tone) {
                            YourVPNRow.Tone.PRIMARY -> MaterialTheme.colorScheme.onSurface
                            YourVPNRow.Tone.SECONDARY -> MaterialTheme.colorScheme.onSurfaceVariant
                            YourVPNRow.Tone.ALERT -> MaterialTheme.colorScheme.error
                        },
                    ) { model.setYourVPN(row, it) }
                }
            }
        }
        Section {
            ValueRow("Details", onClick = { open(Screen.Details) })
        }
        MessageText(model.message ?: model.status.message ?: model.server.message)
    }
}

@Composable
private fun StatusCard(model: AppModel, onExit: () -> Unit) {
    val connected = model.isConnected && !model.status.cantConnect
    Column(Modifier.fillMaxWidth().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Icon(
            painterResource(
                when {
                    model.status.cantConnect -> R.drawable.ic_shield_alert
                    connected -> R.drawable.ic_shield_check
                    else -> R.drawable.ic_shield
                },
            ),
            contentDescription = null,
            tint = when {
                model.status.cantConnect -> Orange
                connected -> Green
                else -> MaterialTheme.colorScheme.onSurfaceVariant
            },
            modifier = Modifier.size(52.dp),
        )
        Spacer(Modifier.height(6.dp))
        Text(model.statusText, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
        TextButton(onClick = onExit) {
            Text("${model.exitLine}  ›", fontSize = 15.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        }
        Spacer(Modifier.height(8.dp))
        val on = model.isConnected || model.isBusy
        Button(
            onClick = { if (on) model.disconnect() else model.connect() },
            enabled = model.status.phase != app.satmux.Phase.DISCONNECTING,
            modifier = Modifier.fillMaxWidth().height(50.dp),
            shape = RoundedCornerShape(12.dp),
            colors = if (on) ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error) else ButtonDefaults.buttonColors(),
        ) {
            Text(if (on) "Disconnect" else "Connect", fontSize = 17.sp)
        }
    }
}

/** A network that wants a sign-in first (hotel, airline). */
@Composable
private fun LoginCard(onOpen: () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Icon(painterResource(R.drawable.ic_shield_alert), contentDescription = null, tint = Orange, modifier = Modifier.size(52.dp))
        Spacer(Modifier.height(6.dp))
        Text("Wi-Fi Login Needed", fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(16.dp))
        Button(onClick = onOpen, modifier = Modifier.fillMaxWidth().height(50.dp), shape = RoundedCornerShape(12.dp)) {
            Text("Open Login Page", fontSize = 17.sp)
        }
    }
}

/** Automatic, the Satmux regions, your servers, your VPNs, Allow Local Network Access. */
@Composable
fun ExitScreen(model: AppModel, open: (Screen) -> Unit, back: () -> Unit) {
    LaunchedEffect(Unit) { model.measureLatencies(force = true) }
    Page("Exit", onBack = back) {
        Section {
            ChoiceRow("Automatic", model.automaticSubtitle, selected = model.exit == ExitChoice.Automatic) { model.choose(ExitChoice.Automatic) }
        }
        val satmux = model.satmuxExits
        if (satmux.isNotEmpty()) {
            val fastest = model.fastest(satmux)
            Section(header = "Satmux", footer = model.profile?.regionsFooter) {
                Rows(satmux.take(3)) { ExitRow(model, it, fastest = it.id == fastest) }
                if (satmux.size > 3) {
                    RowDivider()
                    ValueRow("${satmux.size - 3} More", onClick = { open(Screen.AllRegions) })
                }
            }
        }
        val servers = model.serverExits
        if (servers.isNotEmpty()) {
            Section(header = "Your Servers") { Rows(servers) { ExitRow(model, it) } }
        }
        val vpns = model.vpnExits
        if (vpns.isNotEmpty()) {
            Section(header = "Your VPNs") { Rows(vpns) { ExitRow(model, it) } }
        }
        Section {
            ToggleRow("Allow Local Network Access", model.allowLocalNetwork) { model.updateAllowLocalNetwork(it) }
        }
        MessageText(model.message)
    }
}

/** Every Satmux region. */
@Composable
fun AllRegionsScreen(model: AppModel, back: () -> Unit) {
    val satmux = model.satmuxExits
    val fastest = model.fastest(satmux)
    Page("Satmux", onBack = back) {
        Section(footer = model.profile?.regionsFooter) { Rows(satmux) { ExitRow(model, it, fastest = it.id == fastest) } }
    }
}

@Composable
private fun ExitRow(model: AppModel, option: ExitOption, fastest: Boolean = false) {
    ChoiceRow(
        title = option.title,
        subtitle = option.subtitle,
        selected = model.exit == option.choice,
        ms = option.ms?.let { Format.ms(it) },
        fastest = fastest,
        enabled = option.enabled,
    ) { model.choose(option.choice) }
}

/** VPNs; Details, Diagnostics, Connect On Demand; Control Page, About. */
@Composable
fun SettingsScreen(model: AppModel, open: (Screen) -> Unit, back: () -> Unit, onAddVPN: () -> Unit) {
    Page("Settings", onBack = back) {
        val p = model.profile
        val device = if (BuildConfig.DEVICE_VPNS) model.vpns else emptyList()
        val servers = p?.relayVPNs.orEmpty()
        if (device.isNotEmpty() || servers.isNotEmpty() || BuildConfig.DEVICE_VPNS) {
            Section(header = "VPNs") {
                var first = true
                device.forEach { vpn ->
                    if (!first) RowDivider()
                    first = false
                    ValueRow(vpn.name, model.vpnStatusText(vpn), subtitle = vpn.reachSummary) { open(Screen.Vpn(vpn.id)) }
                }
                servers.forEach { vpn ->
                    if (!first) RowDivider()
                    first = false
                    ValueRow(vpn.label, model.statusText(vpn), subtitle = vpn.reachSummary) { open(Screen.RelayVpn(vpn.key)) }
                }
                if (BuildConfig.DEVICE_VPNS) {
                    if (!first) RowDivider()
                    ButtonRow("Add VPN…", onClick = onAddVPN)
                }
            }
        }
        Section {
            ValueRow("Details", onClick = { open(Screen.Details) })
            RowDivider()
            ValueRow("Diagnostics", onClick = { open(Screen.Diagnostics) })
            RowDivider()
            ValueRow("Connect On Demand", if (model.onDemand.on) "On" else "Off", onClick = { open(Screen.OnDemand) })
        }
        Section {
            ValueRow("Control Page", p?.host.orEmpty(), onClick = { open(Screen.ControlPage) })
            RowDivider()
            ValueRow("About", onClick = { open(Screen.About) })
        }
        MessageText(model.message)
    }
}

/** A VPN on this device: On, Type, Server, Reaches, Connect From, Delete VPN. */
@Composable
fun VpnScreen(model: AppModel, id: String, back: () -> Unit) {
    val vpn = model.vpn(id)
    if (vpn == null) {
        LaunchedEffect(Unit) { back() }
        return
    }
    var addresses by remember { mutableStateOf(vpn.reaches.joinToString(", ")) }
    var dns by remember { mutableStateOf(vpn.dns.joinToString(", ")) }
    var confirmDelete by remember { mutableStateOf(false) }
    fun save() {
        val current = model.vpn(id) ?: return
        val reaches = CidrList.parse(addresses, hosts = false)
        val servers = CidrList.parse(dns, hosts = true)
        if (reaches == null || servers == null) {
            model.message = "Address not valid."
            return
        }
        model.message = null
        if (reaches != current.reaches || servers != current.dns) model.updateVPN(current.copy(reaches = reaches, dns = servers))
    }
    DisposableEffect(Unit) { onDispose { save() } }
    Page(vpn.name, onBack = back) {
        Section {
            ToggleRow("On", vpn.on) { model.updateVPN(vpn.copy(on = it)) }
            RowDivider()
            ValueRow("Type", vpn.type)
            RowDivider()
            ValueRow("Server", vpn.server)
        }
        Section(header = "Reaches") {
            FieldRow("Addresses", addresses, "Required", { addresses = it })
            RowDivider()
            FieldRow("DNS", dns, "Optional", { dns = it })
        }
        ConnectFrom(model, server = null)
        Section { ButtonRow("Delete VPN", destructive = true) { confirmDelete = true } }
        MessageText(model.message)
    }
    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete VPN?") },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = false
                    model.deleteVPN(id)
                    back()
                }) { Text("Delete VPN", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}

/** A VPN one of your servers runs: On, Reaches, Connect From (set on the control page). */
@Composable
fun RelayVpnScreen(model: AppModel, key: String, back: () -> Unit) {
    val vpn: RelayVPN = model.profile?.relayVPNs?.firstOrNull { it.key == key } ?: run {
        LaunchedEffect(Unit) { back() }
        return
    }
    val supported = model.server.relayVPNSupport[vpn.server.lowercase()] != false
    Page(vpn.label, onBack = back) {
        if (!vpn.exit) {
            Section { ToggleRow("On", model.relayVPNIsOn(vpn), enabled = supported) { model.setRelayVPN(vpn, it) } }
        }
        Section(header = "Reaches") {
            ValueRow("Addresses", vpn.reachSummary.removePrefix("Reaches "))
        }
        ConnectFrom(model, server = vpn.server)
    }
}

/** This phone, or one of your servers. */
@Composable
fun ConnectFrom(model: AppModel, server: String?) {
    val p = model.profile ?: return
    if (p.servers.isEmpty() && server == null) return
    val tablet = LocalConfiguration.current.smallestScreenWidthDp >= 600
    Section(header = "Connect From", footer = if (server != null) "Managed on your control page." else null) {
        ChoiceRow(if (tablet) "This Tablet" else "This Phone", selected = server == null)
        model.serverExits.forEach { option ->
            RowDivider()
            ChoiceRow(option.title, selected = option.subtitle.equals(server, ignoreCase = true))
        }
    }
}

/** Latency, connections, throughput and data, from this device. */
@Composable
fun DetailsScreen(model: AppModel, back: () -> Unit) {
    Page("Details", onBack = back) {
        val s = model.stats
        if (s == null) {
            Text(
                "Not connected.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().padding(top = 40.dp),
            )
            return@Page
        }
        val live = model.live.lastOrNull()
        val rtts = model.live.mapNotNull { it.rttMs }
        Section(header = "Latency to Server") {
            ValueRow("Now", s.rttMs?.let { Format.ms(it) } ?: "–")
            RowDivider()
            ValueRow("Lowest", rtts.minOrNull()?.let { Format.ms(it) } ?: "–")
            RowDivider()
            ValueRow("Highest", rtts.maxOrNull()?.let { Format.ms(it) } ?: "–")
        }
        Section(header = "Throughput") {
            ValueRow("Download", live?.let { Format.mbps(it.downBps) } ?: "–")
            RowDivider()
            ValueRow("Upload", live?.let { Format.mbps(it.upBps) } ?: "–")
            RowDivider()
            ValueRow("Quality", model.quality?.title ?: "–")
        }
        Section(header = "Session") {
            ValueRow("Connections", "${s.carriersReady} of ${s.carriersWanted}")
            RowDivider()
            ValueRow("Data Sent", Format.bytes(s.bytesUp))
            RowDivider()
            ValueRow("Data Received", Format.bytes(s.bytesDown))
            RowDivider()
            ValueRow("Reconnects", s.reconnects.toString())
        }
    }
}

@Composable
fun DiagnosticsScreen(model: AppModel, back: () -> Unit) {
    Page("Diagnostics", onBack = back) {
        val s = model.stats
        Section(header = "Connection") {
            if (s == null) {
                ValueRow(if (model.status.cantConnect) "Can’t Connect" else "Not Connected")
            } else {
                val rows = listOfNotNull(
                    s.relay?.let { "Server" to it },
                    s.address?.let { "Address" to it },
                    "Connections" to "${s.carriersReady} of ${s.carriersWanted}",
                    "Latency" to (s.rttMs?.let { Format.ms(it) } ?: "–"),
                    "Reconnects" to s.reconnects.toString(),
                    s.lastError?.let { "Last Error" to it },
                )
                Rows(rows) { (k, v) -> ValueRow(k, v) }
            }
        }
    }
}

/** The server this device's link comes from, and Replace Link. */
@Composable
fun ControlPageScreen(model: AppModel, back: () -> Unit, onScan: () -> Unit, onPaste: () -> Unit) {
    Page("Control Page", onBack = back) {
        model.profile?.let { p ->
            Section {
                ValueRow("Server", p.host)
                RowDivider()
                ValueRow("Device", p.name)
            }
        }
        Section(header = "Replace Link") {
            ButtonRow("Scan QR Code", onClick = onScan)
            RowDivider()
            ButtonRow("Paste Link", onClick = onPaste)
        }
        MessageText(model.message)
    }
}

@Composable
fun AboutScreen(back: () -> Unit) {
    Page("About", onBack = back) {
        Section {
            ValueRow("Version", BuildConfig.VERSION_NAME)
            RowDivider()
            ValueRow("Build", BuildConfig.VERSION_CODE.toString())
        }
    }
}

/** The internet works here but no relay answers: nothing is sent until one of these is chosen. */
@Composable
fun CantConnectScreen(model: AppModel) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 28.dp, vertical = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(painterResource(R.drawable.ic_shield_alert), contentDescription = null, tint = Orange, modifier = Modifier.size(56.dp))
        Spacer(Modifier.height(16.dp))
        Text("Satmux Can’t Connect", fontSize = 24.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
        Spacer(Modifier.height(4.dp))
        Text("This network blocks Satmux.", color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        Spacer(Modifier.height(32.dp))
        if (BuildConfig.DEVICE_VPNS) {
            model.vpns.filter { it.fullTunnel }.forEach { vpn ->
                Button(
                    onClick = { model.choose(ExitChoice.Vpn(vpn.id)) },
                    modifier = Modifier.fillMaxWidth().height(50.dp).padding(bottom = 0.dp),
                    shape = RoundedCornerShape(12.dp),
                ) { Text("Use ${vpn.name}", fontSize = 17.sp) }
                Spacer(Modifier.height(10.dp))
            }
        }
        OutlinedButton(onClick = model::tryAgain, modifier = Modifier.fillMaxWidth().height(50.dp), shape = RoundedCornerShape(12.dp)) {
            Text("Try Again", fontSize = 17.sp)
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = model::useWithoutSatmux,
            modifier = Modifier.fillMaxWidth().height(50.dp),
            shape = RoundedCornerShape(12.dp),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
        ) { Text("Use Without Satmux", fontSize = 17.sp) }
        Spacer(Modifier.height(8.dp))
        Text("Traffic won’t be protected.", fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
