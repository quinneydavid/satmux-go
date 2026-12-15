package app.satmux.ui

import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import app.satmux.AppModel
import app.satmux.CidrList
import app.satmux.VPNNaming
import app.satmux.WireGuardConfig

/** Add VPN: where the config is, then its name and what it reaches, filled in from the config. */
class AddVPNState(private val taken: () -> List<String> = { emptyList() }) {
    var text by mutableStateOf<String?>(null)
    var parsed by mutableStateOf<WireGuardConfig?>(null)
    var name by mutableStateOf("")
    var addresses by mutableStateOf("")
    var dns by mutableStateOf("")
    var error by mutableStateOf<String?>(null)

    /** A config from the camera, a file or the clipboard. */
    fun use(candidate: String, fileName: String? = null) {
        val config = WireGuardConfig.parse(candidate)
        if (config == null) {
            error = "Not a WireGuard profile."
            return
        }
        error = null
        text = candidate
        parsed = config
        name = VPNNaming.free(VPNNaming.suggestedName(config.server, fileName), taken())
        addresses = config.ipv4AllowedIPs.joinToString(", ")
        dns = config.dns.joinToString(", ")
    }
}

@Composable
fun AddVPNScreen(model: AppModel, state: AddVPNState, onScan: () -> Unit, onFile: () -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current
    val parsed = state.parsed
    fun add() {
        val config = state.parsed ?: return
        val text = state.text ?: return
        val reaches = CidrList.parse(state.addresses, hosts = false)
        val servers = CidrList.parse(state.dns, hosts = true)
        if (reaches.isNullOrEmpty() || servers == null) {
            state.error = "Address not valid."
            return
        }
        if (VPNNaming.isTaken(state.name, model.vpnNamesTaken())) {
            state.error = "Name already used."
            return
        }
        if (model.addVPN(text, config, state.name.trim(), reaches, servers)) onClose()
    }
    Page("Add VPN", onBack = onClose, actions = {
        TextButton(onClick = ::add, enabled = parsed != null && state.name.isNotBlank()) { Text("Add") }
    }) {
        if (parsed == null) {
            Section {
                ButtonRow("Scan QR Code", onClick = onScan)
                RowDivider()
                ButtonRow("Choose File", onClick = onFile)
                RowDivider()
                ButtonRow("Paste") { state.use(clipboardText(context)) }
            }
        } else {
            Section {
                FieldRow("Name", state.name, "Required", { state.name = it }, keyboard = KeyboardType.Text)
                RowDivider()
                ValueRow("Type", parsed.typeName)
                RowDivider()
                ValueRow("Server", parsed.server ?: "–")
            }
            val suggested = parsed.suggestedReaches
            val offer = parsed.carriesEverything && suggested.isNotEmpty() && CidrList.parse(state.addresses, hosts = false) != suggested
            Section(header = "Reaches", footer = if (offer) "Suggested." else null) {
                FieldRow("Addresses", state.addresses, "Required", { state.addresses = it })
                RowDivider()
                FieldRow("DNS", state.dns, "Optional", { state.dns = it })
                if (offer) {
                    RowDivider()
                    ButtonRow(suggested.joinToString(", ")) { state.addresses = suggested.joinToString(", ") }
                }
            }
            ConnectFrom(model, server = null)
        }
        state.error?.let { MessageText(it) }
    }
}
