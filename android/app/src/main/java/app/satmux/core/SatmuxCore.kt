package app.satmux.core

/**
 * The Rust app core (rust/satmux-android, over rust/satmux-tunnel). A tunnel is a handle from
 * [create], valid until [free]. Bad input throws [IllegalArgumentException].
 */
object SatmuxCore {
    init {
        // amneziawg-go first (the core opens it by name); absent in JVM tests
        try {
            System.loadLibrary("satmuxawg")
        } catch (e: UnsatisfiedLinkError) {
            // the VPNs on this device stay off (awgAvailable)
        }
        System.loadLibrary("satmux_android")
    }

    /** Events as JSON: config, config_change, ready, error. Called on the core's threads. */
    fun interface Listener {
        fun onEvent(json: String)
    }

    external fun version(): String

    /** {"name", "host", "relays": [relay, ..]} for a satmux:// link; the profile's own relay first. */
    external fun profile(link: String): String

    /** The relays (a JSON array) in the order to try them, fastest first. Blocks. */
    external fun rank(relays: String, timeoutMs: Int): String

    external fun create(relay: String, options: String, listener: Listener): Long

    external fun start(handle: Long)

    /** Moves packets on the TUN descriptor; the core keeps its own copy of it. */
    external fun attach(handle: Long, fd: Int): Boolean

    external fun stats(handle: Long): String

    external fun reconnect(handle: Long)

    /**
     * One HTTP request to the relay's tunnel gateway through the tunnel (this app is outside its
     * own VPN): {"status": n, "body": ".."} or {"error": ".."}. `path` is relative to the
     * gateway's address ("vpn.json"); `body` empty sends none. Blocks up to `timeoutMs`.
     */
    external fun gateway(handle: Long, method: String, path: String, body: String, timeoutMs: Int): String

    /** Stops the tunnel; no event comes after it returns. */
    external fun free(handle: Long)

    // The VPNs on this device (amneziawg-go, libsatmuxawg.so)

    /** True when the VPNs on this device can run (amneziawg-go loads). */
    external fun awgAvailable(): Boolean

    /**
     * Runs the VPNs on this device next to the tunnel: [DeviceVPNPlan.json]. The same plan again
     * changes nothing. {"failed": {"<id>": "<why>"}} or {"error": ".."}.
     */
    external fun vpns(handle: Long, plan: String): String

    /** {"<id>": "up" | "carried" | "connecting" | "error"}. */
    external fun vpnStates(handle: Long): String

    /** Names under a rule's domains go to its resolvers: [DeviceVPNPlan.dnsJson]. */
    external fun dns(handle: Long, rules: String): Boolean

    /** One VPN alone on the TUN (Can't Connect › Use <VPN>), no Satmux. Throws when it does not start. */
    external fun direct(fd: Int, id: String, config: String): Long

    /** "up", "connecting" or "error". */
    external fun directState(direct: Long): String

    external fun directFree(direct: Long)
}
