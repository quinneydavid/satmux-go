# Only with -Psatmux.testRelease: the test APK links against the app's copy of these, which R8
# would otherwise trim to what the app itself uses.
-keep class kotlin.** { *; }
-keep class kotlinx.** { *; }
-keep class androidx.** { *; }
