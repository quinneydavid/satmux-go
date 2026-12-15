package app.satmux.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import app.satmux.AppModel
import app.satmux.NetworkKind
import app.satmux.OnDemand

/** Connect Automatically; Except on These Networks (Wi-Fi); On Mobile Data; Always-on VPN. */
@Composable
fun OnDemandScreen(model: AppModel, back: () -> Unit) {
    val context = LocalContext.current
    val settings = model.onDemand
    var current by remember { mutableStateOf(currentSsid(context)) }
    var explain by remember { mutableStateOf(false) }
    var typing by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf<String?>(null) }

    fun addCurrent() {
        val name = currentSsid(context).also { current = it }
        if (name == null) typing = true else model.updateOnDemand(model.onDemand.copy(trusted = model.onDemand.trusted + name))
    }

    val location = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { addCurrent() }
    LaunchedEffect(Unit) { current = currentSsid(context) }

    Page("Connect On Demand", onBack = back) {
        Section {
            ToggleRow("Connect Automatically", settings.on) { model.updateOnDemand(settings.copy(on = it)) }
        }
        Section(header = "Except on These Networks") {
            settings.trusted.forEach { name ->
                ValueRow(name, if (name == current) "Current" else null, chevron = false) { removing = name }
                RowDivider()
            }
            if (current == null || current !in settings.trusted) {
                ButtonRow("Add Current Network") {
                    if (hasLocation(context)) addCurrent() else explain = true
                }
                RowDivider()
            }
            ButtonRow("Add Network…") { typing = true }
        }
        Section {
            ToggleRow("On Mobile Data", settings.mobileData) { model.updateOnDemand(settings.copy(mobileData = it)) }
        }
        Section {
            ValueRow("Always-on VPN", onClick = {
                runCatching { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
            })
        }
    }

    if (explain) {
        AlertDialog(
            onDismissRequest = { explain = false },
            title = { Text("Allow Location Access?") },
            text = { Text("Android shows Wi-Fi names only to apps with location access.") },
            confirmButton = {
                TextButton(onClick = {
                    explain = false
                    location.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION))
                }) { Text("Continue") }
            },
            dismissButton = { TextButton(onClick = { explain = false }) { Text("Cancel") } },
        )
    }
    if (typing) {
        var name by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { typing = false },
            title = { Text("Add Network") },
            text = {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    placeholder = { Text("Wi-Fi Name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    typing = false
                    model.updateOnDemand(model.onDemand.copy(trusted = model.onDemand.trusted + name))
                }, enabled = name.isNotBlank()) { Text("Add") }
            },
            dismissButton = { TextButton(onClick = { typing = false }) { Text("Cancel") } },
        )
    }
    removing?.let { name ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text("Remove “$name”?") },
            confirmButton = {
                TextButton(onClick = {
                    removing = null
                    model.updateOnDemand(model.onDemand.copy(trusted = model.onDemand.trusted - name))
                }) { Text("Remove", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { removing = null }) { Text("Cancel") } },
        )
    }
}

private fun hasLocation(context: Context) =
    context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

private fun currentSsid(context: Context): String? = (OnDemand.current(context) as? NetworkKind.WiFi)?.ssid
