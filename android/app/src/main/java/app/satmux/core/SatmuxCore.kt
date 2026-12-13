package app.satmux.core

/**
 * The Rust app core (rust/satmux-android, over rust/satmux-tunnel). A tunnel is a handle from
 * [create], valid until [free]. Bad input throws [IllegalArgumentException].
 */
object SatmuxCore {
    init {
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
}
