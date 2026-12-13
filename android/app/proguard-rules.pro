# The app's own classes stay as they are: the Rust core calls back into Kotlin by name over JNI,
# and the instrumentation test (-Psatmux.testRelease) uses them. R8 still shrinks the libraries.
-keep class app.satmux.** { *; }
-keepclasseswithmembernames class * { native <methods>; }
# Names kept (no obfuscation): readable crash reports, and the test APK can link against the
# release build. R8 still removes unused code.
-dontobfuscate
# zxing's embedded scanner activity is started by name.
-keep class com.journeyapps.barcodescanner.** { *; }
