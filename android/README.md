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
  Settings, the VPN pages, Statistics, Diagnostics, Control Page, About.
- VPNs on this device: profiles, routing and screens behind `-Psatmux.deviceVPNs` (off); no packet
  path yet.

Not yet: Fast Web (the local HTTPS proxy), Connect On Demand, DNS by domain for server VPNs,
WireGuard on the device.

## Build

Everything runs in Docker (`android/Dockerfile`: Rust nightly, cargo-ndk, JDK 17, Gradle, SDK 35,
NDK r27).

| | |
|---|---|
| `make android` | debug APK: `android/app/build/outputs/apk/debug/app-debug.apk` |
| `make android-test` | Rust and Kotlin unit tests, then the core through JNI and through a descriptor against a relay |
| `make android-lab` | the debug APK on a clean lab emulator: launch, screenshots, crash check |
| `make android-lab-connect` | the app against a throwaway relay on a lab emulator |

`make test` runs the JNI crate's tests and `satmux-android-probe` against a relay too.

In Android Studio, open `android/` after `make android` once (it puts the core in
`app/src/main/jniLibs`).

## Play Store

Still needed: a release signing key (Play App Signing; never in the repo), an application ID on a
domain we own (`app.satmux` for now), a privacy policy URL, the VpnService declaration in Play
Console, store listing and screenshots, and a release build (`bundleRelease`) with the core
built the same way.
