package app.satmux.ui

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.satmux.Format
import app.satmux.Location
import app.satmux.Phase
import app.satmux.ProfileInfo
import app.satmux.R
import app.satmux.Stats
import app.satmux.TunnelState
import app.satmux.findLink
import kotlinx.coroutines.delay

@Composable
fun WelcomeScreen(error: String?, onScan: () -> Unit, onPaste: (String) -> Boolean) {
    var pasting by remember { mutableStateOf(false) }
    Column(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).safeDrawingPadding().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.weight(1f))
        Box(
            Modifier.size(96.dp).background(MaterialTheme.colorScheme.primary, RoundedCornerShape(22.dp)),
            contentAlignment = Alignment.Center,
        ) {
            androidx.compose.foundation.Image(
                painterResource(R.drawable.ic_launcher_foreground),
                contentDescription = null,
                modifier = Modifier.size(96.dp),
            )
        }
        Spacer(Modifier.height(20.dp))
        Text(stringResource(R.string.welcome), fontSize = 30.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.weight(1f))
        if (error != null) {
            Text(error, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(bottom = 16.dp))
        }
        Button(onClick = onScan, modifier = Modifier.fillMaxWidth().widthIn(max = 420.dp).height(50.dp), shape = RoundedCornerShape(12.dp)) {
            Text(stringResource(R.string.scan_qr), fontSize = 17.sp)
        }
        TextButton(onClick = { pasting = true }, modifier = Modifier.fillMaxWidth().height(50.dp)) {
            Text(stringResource(R.string.paste_link), fontSize = 17.sp)
        }
    }
    if (pasting) PasteDialog(onDismiss = { pasting = false }, onAdd = { if (onPaste(it)) pasting = false })
}

@Composable
private fun PasteDialog(onDismiss: () -> Unit, onAdd: (String) -> Unit) {
    val context = LocalContext.current
    var text by remember {
        val clip = (context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).primaryClip
        val pasted = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
        mutableStateOf(findLink(pasted).orEmpty())
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.paste_link)) },
        text = {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                placeholder = { Text("satmux://") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = { TextButton(onClick = { onAdd(text) }, enabled = text.isNotBlank()) { Text(stringResource(R.string.add)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
fun MainScreen(
    profile: ProfileInfo,
    location: Location,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onLocation: (Location) -> Unit,
    onRemove: () -> Unit,
) {
    val status by TunnelState.status.collectAsState()
    var stats by remember { mutableStateOf<Stats?>(null) }
    var choosing by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf(false) }
    LaunchedEffect(status.phase) {
        while (status.phase == Phase.CONNECTED) {
            stats = TunnelState.stats()
            delay(1000)
        }
        stats = null
    }
    Column(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).safeDrawingPadding()
            .verticalScroll(rememberScrollState()).padding(horizontal = 16.dp),
    ) {
        Text(
            profile.name,
            fontSize = 34.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(start = 4.dp, top = 24.dp, bottom = 16.dp),
        )
        Group {
            Column(Modifier.padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                val (title, color) = when (status.phase) {
                    Phase.CONNECTED -> stringResource(R.string.connected) to Color(0xFF34C759)
                    Phase.CONNECTING -> stringResource(R.string.connecting) to MaterialTheme.colorScheme.onSurfaceVariant
                    Phase.DISCONNECTING -> stringResource(R.string.disconnecting) to MaterialTheme.colorScheme.onSurfaceVariant
                    Phase.DISCONNECTED -> stringResource(R.string.not_connected) to MaterialTheme.colorScheme.onSurfaceVariant
                }
                Text(title, fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = color)
                status.message?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 6.dp))
                }
                Spacer(Modifier.height(16.dp))
                val off = status.phase == Phase.DISCONNECTED
                Button(
                    onClick = if (off) onConnect else onDisconnect,
                    enabled = status.phase != Phase.DISCONNECTING,
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                    shape = RoundedCornerShape(12.dp),
                    colors = if (off) ButtonDefaults.buttonColors() else ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                    ),
                ) {
                    Text(stringResource(if (off) R.string.connect else R.string.disconnect), fontSize = 17.sp)
                }
            }
        }
        Spacer(Modifier.height(24.dp))
        Group {
            InfoRow(stringResource(R.string.location), location.title, onClick = { choosing = true })
        }
        stats?.let { s ->
            Header(stringResource(R.string.statistics))
            Group {
                InfoRow(stringResource(R.string.carriers), stringResource(R.string.carriers_value, s.carriersReady, s.carriersWanted))
                RowDivider()
                InfoRow(stringResource(R.string.latency), s.rttMs?.let { "${it.toInt()} ms" } ?: "—")
                RowDivider()
                InfoRow(stringResource(R.string.sent), Format.bytes(s.bytesUp))
                RowDivider()
                InfoRow(stringResource(R.string.received), Format.bytes(s.bytesDown))
            }
        }
        Spacer(Modifier.height(24.dp))
        Group {
            Text(
                stringResource(R.string.remove_profile),
                color = MaterialTheme.colorScheme.error,
                fontSize = 17.sp,
                modifier = Modifier.fillMaxWidth().clickable { removing = true }.padding(16.dp),
            )
        }
        Spacer(Modifier.height(32.dp))
    }
    if (choosing) {
        AlertDialog(
            onDismissRequest = { choosing = false },
            title = { Text(stringResource(R.string.location)) },
            text = {
                Column {
                    Location.entries.forEach { option ->
                        Row(
                            Modifier.fillMaxWidth().clickable { onLocation(option); choosing = false }.padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = option == location, onClick = { onLocation(option); choosing = false })
                            Text(option.title, fontSize = 17.sp)
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { choosing = false }) { Text(stringResource(R.string.done)) } },
        )
    }
    if (removing) {
        AlertDialog(
            onDismissRequest = { removing = false },
            title = { Text(stringResource(R.string.remove_profile_question)) },
            confirmButton = {
                TextButton(onClick = { removing = false; onRemove() }) {
                    Text(stringResource(R.string.remove), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = { TextButton(onClick = { removing = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
private fun Group(content: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainer, RoundedCornerShape(12.dp)),
    ) { content() }
}

@Composable
private fun Header(text: String) {
    Text(
        text.uppercase(),
        fontSize = 13.sp,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(start = 16.dp, top = 24.dp, bottom = 6.dp),
    )
}

@Composable
private fun RowDivider() {
    HorizontalDivider(Modifier.padding(start = 16.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
}

@Composable
private fun InfoRow(title: String, value: String, onClick: (() -> Unit)? = null) {
    Row(
        Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 16.dp, vertical = 13.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(title, fontSize = 17.sp)
        Text(
            if (onClick != null) "$value  ›" else value,
            fontSize = 17.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
