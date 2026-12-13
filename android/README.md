# Satmux for Android

Kotlin and Jetpack Compose on the Rust app core. Android 8.0 or later (API 26), arm64 and x86_64.

- `rust/satmux-android`: the JNI layer over `satmux-tunnel` (its C interface, unchanged). The app
  hands it the VpnService TUN descriptor; packets move between the descriptor and the relay in
  Rust and never pass through the JVM. Profile links are read by `satmux-core`.
- `TunnelService`: the VpnService. Picks the relay (Location: Automatic is the relay that answers
  first, Home is the profile's own), starts the core, then opens the interface with the address,
  DNS and MTU from the relay. IPv6 is routed in and refused, as on the Apple apps. The app's own
  traffic stays outside the VPN.
- Screens: Scan QR Code or Paste Link (`satmux://`; links open the app too), then Connect,
  Location and Statistics.

Not yet: Fast Web (the local HTTPS proxy), the home network, Connect Automatically.

## Build

Everything runs in Docker (`android/Dockerfile`: Rust nightly, cargo-ndk, JDK 17, Gradle, SDK 35,
NDK r27).

| | |
|---|---|
| `make android` | debug APK: `android/app/build/outputs/apk/debug/app-debug.apk` |
| `make android-test` | Rust and Kotlin unit tests, then the core through JNI and through a descriptor against a relay |

`make test` runs the JNI crate's tests and `satmux-android-probe` against a relay too.

In Android Studio, open `android/` after `make android` once (it puts the core in
`app/src/main/jniLibs`).

## Play Store

Still needed: a release signing key (Play App Signing; never in the repo), an application ID on a
domain we own (`app.satmux` for now), a privacy policy URL, the VpnService declaration in Play
Console, store listing and screenshots, and a release build (`bundleRelease`) with the core
built the same way.
