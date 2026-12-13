package app.satmux

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.satmux.core.SatmuxCore
import app.satmux.ui.MainScreen
import app.satmux.ui.SatmuxTheme
import app.satmux.ui.WelcomeScreen
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

class MainActivity : ComponentActivity() {
    private lateinit var store: ProfileStore
    private var profile by mutableStateOf<ProfileInfo?>(null)
    private var location by mutableStateOf(Location.AUTOMATIC)
    private var welcomeError by mutableStateOf<String?>(null)

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) TunnelService.connect(this)
    }

    private val scanner = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let { add(it) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        store = ProfileStore(this)
        location = store.location
        profile = store.link?.let { read(it) }
        intent?.let { open(it) }
        setContent {
            SatmuxTheme {
                val current = profile
                if (current == null) {
                    WelcomeScreen(
                        error = welcomeError,
                        onScan = ::scan,
                        onPaste = { add(it) },
                    )
                } else {
                    MainScreen(
                        profile = current,
                        location = location,
                        onConnect = ::connect,
                        onDisconnect = { TunnelService.disconnect(this) },
                        onLocation = ::choose,
                        onRemove = ::remove,
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        open(intent)
    }

    private fun open(intent: Intent) {
        if (intent.action == Intent.ACTION_VIEW) intent.dataString?.let { add(it) }
    }

    private fun read(link: String): ProfileInfo? =
        try {
            ProfileInfo.parse(SatmuxCore.profile(link))
        } catch (e: IllegalArgumentException) {
            null
        }

    /** A link from a QR code, the clipboard or another app. */
    private fun add(text: String): Boolean {
        val link = findLink(text)
        val info = link?.let { read(it) }
        if (link == null || info == null) {
            welcomeError = getString(R.string.error_not_profile)
            return false
        }
        if (TunnelState.status.value.phase != Phase.DISCONNECTED) TunnelService.disconnect(this)
        store.link = link
        welcomeError = null
        profile = info
        return true
    }

    private fun scan() {
        scanner.launch(
            ScanOptions()
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt("")
                .setBeepEnabled(false)
                .setOrientationLocked(false),
        )
    }

    private fun connect() {
        val ask = VpnService.prepare(this)
        if (ask != null) vpnPermission.launch(ask) else TunnelService.connect(this)
    }

    private fun choose(next: Location) {
        if (next == location) return
        location = next
        store.location = next
        if (TunnelState.status.value.phase != Phase.DISCONNECTED) TunnelService.connect(this)
    }

    private fun remove() {
        TunnelService.disconnect(this)
        store.link = null
        profile = null
    }
}
