package app.satmux

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import app.satmux.ui.AboutScreen
import app.satmux.ui.AddVPNScreen
import app.satmux.ui.AddVPNState
import app.satmux.ui.AllRegionsScreen
import app.satmux.ui.CantConnectScreen
import app.satmux.ui.ControlPageScreen
import app.satmux.ui.DetailsScreen
import app.satmux.ui.DiagnosticsScreen
import app.satmux.ui.ExitScreen
import app.satmux.ui.FirstRunScreen
import app.satmux.ui.OnDemandScreen
import app.satmux.ui.HomeScreen
import app.satmux.ui.PasteDialog
import app.satmux.ui.RelayVpnScreen
import app.satmux.ui.SatmuxTheme
import app.satmux.ui.Screen
import app.satmux.ui.SettingsScreen
import app.satmux.ui.VpnScreen
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.delay

class MainActivity : ComponentActivity() {
    private lateinit var model: AppModel
    private val stack = mutableStateListOf<Screen>()
    private var addVPN by mutableStateOf<AddVPNState?>(null)
    private var pasting by mutableStateOf(false)

    /** What a scanned QR code is for. */
    private var scanningVPN = false

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) TunnelService.connect(this)
    }

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { connect() }

    private val scanner = registerForActivityResult(ScanContract()) { result ->
        val text = result.contents ?: return@registerForActivityResult
        if (scanningVPN) addVPN?.use(text) else model.addLink(text)
    }

    private val filePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { readFile(it) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        model = AppModel(this, ::connect)
        OnDemand.start(this)
        intent?.let { open(it) }
        setContent {
            SatmuxTheme {
                LaunchedEffect(Unit) {
                    while (true) {
                        model.poll()
                        delay(1000)
                    }
                }
                LaunchedEffect(Unit) { TunnelState.status.collect { model.status = it } }
                LaunchedEffect(Unit) { TunnelState.server.collect { model.server = it } }
                if (model.profile == null) {
                    FirstRunScreen(error = model.message, onScan = { scan(vpn = false) }, onPaste = model::addLink)
                } else {
                    Content()
                }
            }
        }
    }

    @androidx.compose.runtime.Composable
    private fun Content() {
        val open: (Screen) -> Unit = { stack.add(it) }
        val back: () -> Unit = { if (stack.isNotEmpty()) stack.removeAt(stack.lastIndex) }
        BackHandler(enabled = stack.isNotEmpty() && addVPN == null) { back() }
        BackHandler(enabled = addVPN != null) { addVPN = null }
        val add = addVPN
        when {
            add != null -> AddVPNScreen(model, add, onScan = { scan(vpn = true) }, onFile = ::chooseFile, onClose = { addVPN = null })
            else -> when (val top = stack.lastOrNull()) {
                null -> HomeScreen(model, open, onOpenLoginPage = ::openLoginPage)
                Screen.Exit -> ExitScreen(model, open, back)
                Screen.AllRegions -> AllRegionsScreen(model, back)
                Screen.Settings -> SettingsScreen(model, open, back, onAddVPN = { addVPN = AddVPNState { model.vpnNamesTaken() } })
                Screen.Details -> DetailsScreen(model, back)
                Screen.Diagnostics -> DiagnosticsScreen(model, back)
                Screen.ControlPage -> ControlPageScreen(model, back, onScan = { scan(vpn = false) }, onPaste = { pasting = true })
                Screen.About -> AboutScreen(back)
                Screen.OnDemand -> OnDemandScreen(model, back)
                is Screen.Vpn -> VpnScreen(model, top.id, back)
                is Screen.RelayVpn -> RelayVpnScreen(model, top.key, back)
            }
        }
        if (pasting) {
            PasteDialog(onDismiss = { pasting = false }, onAdd = { text ->
                if (model.addLink(text)) {
                    pasting = false
                    stack.clear()
                }
            })
        }
        if (model.status.cantConnect) {
            Dialog(
                onDismissRequest = {},
                properties = DialogProperties(dismissOnBackPress = false, dismissOnClickOutside = false, usePlatformDefaultWidth = false),
            ) {
                Box(
                    Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).safeDrawingPadding()
                        .verticalScroll(rememberScrollState()),
                ) { CantConnectScreen(model) }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        open(intent)
    }

    private fun open(intent: Intent) {
        if (intent.action == Intent.ACTION_VIEW) intent.dataString?.let { model.addLink(it) }
    }

    private fun scan(vpn: Boolean) {
        scanningVPN = vpn
        scanner.launch(
            ScanOptions()
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt("")
                .setBeepEnabled(false)
                .setOrientationLocked(false),
        )
    }

    private fun chooseFile() = filePicker.launch(arrayOf("text/*", "image/*", "application/octet-stream"))

    /** A config file, or a picture of its QR code. */
    private fun readFile(uri: Uri) {
        val state = addVPN ?: return
        val type = contentResolver.getType(uri).orEmpty()
        val name = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }?.substringBeforeLast('.')
        val text = runCatching {
            if (type.startsWith("image/")) {
                val bitmap = contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it) } ?: return@runCatching null
                val pixels = IntArray(bitmap.width * bitmap.height)
                bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
                QRCodeReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(bitmap.width, bitmap.height, pixels)))).text
            } else {
                contentResolver.openInputStream(uri)?.use { it.readBytes().decodeToString() }
            }
        }.getOrNull()
        if (text == null) {
            state.error = "Couldn’t open file."
            return
        }
        state.use(text, if (type.startsWith("image/")) null else name)
    }

    /** Asks for notifications once (Can't Connect tells through one), then for the VPN. */
    private fun connect() {
        val prefs = getSharedPreferences("satmux", MODE_PRIVATE)
        if (Build.VERSION.SDK_INT >= 33 && !prefs.getBoolean("askedNotifications", false) &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            prefs.edit().putBoolean("askedNotifications", true).apply()
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        val ask = VpnService.prepare(this)
        if (ask != null) vpnPermission.launch(ask) else TunnelService.connect(this)
    }

    /** The network's login page: a plain http address the portal intercepts. */
    private fun openLoginPage() {
        runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("http://connectivitycheck.gstatic.com/generate_204"))) }
    }
}
