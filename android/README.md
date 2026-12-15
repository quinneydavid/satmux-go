# Satmux for Android

Kotlin and Jetpack Compose on the Rust app core. Android 8.0 or later (API 26), arm64 and x86_64.

- `rust/satmux-android`: the JNI layer over `satmux-tunnel` (its C interface, unchanged). The app
  hands it the VpnService TUN descriptor; packets move between the descriptor and the relay in
  Rust and never pass through the JVM. Profile links are read by `satmux-core`.
- `TunnelService`: the VpnService. Picks the relay the Exit names (Automatic: the fastest; one of
  your servers wins within 20 ms of the fastest region), starts the core, then opens the interface
  with the address, DNS and MTU from the relay. IPv6 is routed in and refused, as on the Apple apps.
  The app's own traffic stays outside the VPN. When no relay answers but the internet works, it
  holds traffic (Can't Connect) until the user chooses or a relay answers.
- Server VPNs (`vpn=`): the app can't open a socket into its own tunnel, so `SatmuxCore.gateway`
  (`rust/satmux-android/src/gateway.rs`) sends one HTTP request to the relay's tunnel gateway as
  TCP packets inside the tunnel and takes the answer out before the TUN.
- Screens: first run (Scan QR Code, Paste Link; `satmux://` links open the app too), Home, Exit,
  Settings, the VPN pages, Statistics, Diagnostics, Connect On Demand, Control Page, About.
- VPNs on this device (WireGuard and AmneziaWG): Android allows one VPN interface, so they run
  inside Satmux's. amneziawg-go (`apple/AmneziaWG`, the same code as the Apple apps) is built with
  the NDK as `libsatmuxawg.so`; the core opens it and, in Rust (`rust/satmux-android/src/vpns.rs`),
  sends each packet whose destination falls in a VPN's Reaches to that VPN (longest prefix wins; the
  exit VPN takes the rest). Packets leave from the VPN's own address and replies come back to
  Satmux's. Each VPN's UDP goes straight to its server; with no handshake within 10 s (UDP blocked)
  it rides inside the carriers, and goes direct again after a network change. With a VPN as the exit
  and no relay answering, that VPN runs alone instead of Can't Connect. Their configs are stored
  sealed with AES-GCM under a key in Android Keystore. Off with `-Psatmux.deviceVPNs=false`.
- DNS by domain: names under a server VPN's `domains`, or under a search domain in a device VPN's
  DNS (`DNS = 198.51.100.53, corp.example`), go to that VPN's resolvers. The core readdresses the
  question and puts the system resolver's address back on the answer.

- Connect On Demand (`OnDemand.kt`, rules in `OnDemandRules.kt`), as on the Apple apps: on every
  Wi-Fi network except the listed ones, and on mobile data unless that is off. Disconnecting by
  hand pauses it until the next Connect; Use Without Satmux skips that network until it changes.
  A default-network callback acts while the app runs (the VPN keeps it running); a callback with a
  PendingIntent the system keeps wakes `OnDemandReceiver` when it doesn't, but Android usually
  refuses to start a VPN service from the background, so Always-on VPN (a row there opens the
  system's VPN settings) is what keeps it up when the app is gone. Satmux never disconnects an
  Always-on VPN itself. Wi-Fi names need location access, asked for on Add Current Network only;
  in the background Android may not tell the name, and an unnamed Wi-Fi counts as untrusted.

Not yet: Fast Web (the local HTTPS proxy).

## Build

Everything runs in Docker (`android/Dockerfile`: Rust nightly, cargo-ndk, Go, JDK 17, Gradle, SDK
35, NDK r27). `scripts/build-awg-android.sh` builds `libsatmuxawg.so` for both ABIs (16 KB pages);
`--host` builds it for the test machine.

| | |
|---|---|
| `make android` | debug APK: `android/app/build/outputs/apk/debug/app-debug.apk` |
| `make android-test` | Rust and Kotlin unit tests (the VPN path against a second amneziawg-go on loopback, direct and carried), then the core through JNI and through a descriptor against a relay |
| `make android-lab` | the debug APK on a clean lab emulator: launch, screenshots, crash check |
| `make android-lab-connect` | the app against a throwaway relay on a lab emulator, and Connect On Demand with Wi-Fi turned off and on |

`make test` runs the JNI crate's tests and `satmux-android-probe` against a relay too (the VPN
tests skip there: no `SATMUX_AWG_LIB`).

In Android Studio, open `android/` after `make android` once (it puts the core and
`libsatmuxawg.so` in `app/src/main/jniLibs`).

## Play Store

Still needed: a release signing key (Play App Signing; never in the repo), an application ID on a
domain we own (`app.satmux` for now), a privacy policy URL, the VpnService declaration in Play
Console, store listing and screenshots, and a release build (`bundleRelease`) with the core
built the same way.
