# Android on Google Play

`make android-release` builds the Play bundle at
`android/app/build/outputs/bundle/release/app-release.aab`. Without an upload key it is unsigned,
which is fine for checking the build. Play only accepts a bundle signed with the upload key.

## Signing (one time)

Play App Signing: Google holds the key that signs the app on phones. We hold only an **upload key**,
which proves a bundle came from us. If the upload key is lost or leaks, Google can replace it.

1. Make the upload key on a trusted machine, never on the build VM or in the repo:

   ```sh
   keytool -genkeypair -v -keystore satmux-upload.jks -alias upload -keyalg RSA -keysize 4096 -validity 10000
   ```

   Keep the `.jks` file and both passwords in the password manager.
2. In Play Console, create the app (package `app.satmux`), open **Test and release > Setup >
   App signing**, and choose **Use Google-generated key** (Play App Signing).
3. Build and upload the first bundle with the upload key:

   ```sh
   export SATMUX_UPLOAD_KEYSTORE=/path/to/satmux-upload.jks
   export SATMUX_UPLOAD_STORE_PASSWORD=… SATMUX_UPLOAD_KEY_ALIAS=upload SATMUX_UPLOAD_KEY_PASSWORD=…
   make android-release
   ```

   Upload `app-release.aab` to the **Internal testing** track first.
4. For CI later: store the keystore (base64) and the three passwords as encrypted secrets in the
   release job, never as repository files.

The version comes from `VERSION`: 0.8.6 is versionName `0.8.6` and versionCode `806`. Every upload
needs a higher versionCode, so release a new VERSION before uploading again.

## Release build

- R8 shrinks the libraries (`proguard-rules.pro`). The app's own classes and all names are kept,
  because the Rust core calls back into Kotlin by name over JNI, and names keep crash reports readable.
- `-Psatmux.debugSign` signs the release build with the debug key, for an emulator run only.
- `-Psatmux.testRelease` runs the instrumentation tests against the minified release build. The
  test APK then needs the libraries kept (`proguard-testrelease.pro`).

## VPN service declaration (Play Console > Policy > App content > VPN service)

Play requires a declaration for apps that use `VpnService`. The text for satmux:

> **Core functionality:** satmux speeds up in-flight and other high-latency Wi-Fi (satellite links
> with 600 ms or more round trip). It uses VpnService to send the device's traffic over several
> encrypted connections to a relay the user chooses, where it continues to the internet. Pages and
> apps open with fewer round trips over the slow link. The VPN is the app's only function.
>
> **Data:** traffic is encrypted between the device and the relay (TLS 1.3). The app does not
> collect, sell or share personal data, browsing history or traffic contents. It does not inject
> ads, change traffic, or redirect it anywhere except the user's own relay. The relay forwards
> traffic and keeps only operational counters (bytes, connection counts) needed to run the service.
> To pick the nearest relay on satellite flights, it keeps the first three parts of the device's
> network address (a /24) in memory only. No traffic contents are logged.
>
> **User control:** the user starts and stops the VPN in the app, and Android shows its VPN key
> icon while it runs. Android's own VPN consent dialog appears the first time.
>
> **Not:** satmux does not change the user's apparent location for content access, and offers no
> region picker. It does not bypass device or network management.

Also required in Play Console:
- **Privacy policy URL:** a public page saying the same as the Data paragraph above.
- **Data safety form:** no data collected or shared, data encrypted in transit, no account required.
  If a later version adds sign-in, purchases or diagnostics upload, update the form and the
  declaration first.
- **Foreground service type:** the tunnel runs as a VPN service. Android 14 and later need
  `FOREGROUND_SERVICE_SYSTEM_EXEMPTED` or `specialUse` declared if the service starts in the
  foreground, so check the manifest before the first upload.
