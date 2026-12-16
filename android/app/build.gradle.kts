plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The repo's VERSION file (e.g. 0.8.3): versionName, and versionCode 803.
val satmuxVersion = rootProject.file("../VERSION").readText().trim()
val satmuxVersionCode = satmuxVersion.split(".").map { it.toInt() }.let { (a, b, c) -> a * 10000 + b * 100 + c }

android {
    namespace = "app.satmux"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "app.satmux"
        minSdk = 26
        targetSdk = 35
        versionCode = satmuxVersionCode
        versionName = satmuxVersion
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // VPNs on this device (WireGuard/AmneziaWG next to Satmux in the one TUN, amneziawg-go in
        // libsatmuxawg.so). On unless -Psatmux.deviceVPNs=false.
        buildConfigField("boolean", "DEVICE_VPNS", (findProperty("satmux.deviceVPNs")?.toString() != "false").toString())
    }

    // Play upload key from the environment (never in the repo); without it the release build is
    // unsigned (make android-release), or signed with the debug key for a lab run (-Psatmux.debugSign).
    val uploadKeystore = System.getenv("SATMUX_UPLOAD_KEYSTORE")
    signingConfigs {
        if (uploadKeystore != null) {
            create("upload") {
                storeFile = file(uploadKeystore)
                System.getenv("SATMUX_UPLOAD_STORE_TYPE")?.let { storeType = it }   // e.g. pkcs12
                storePassword = System.getenv("SATMUX_UPLOAD_STORE_PASSWORD")
                keyAlias = System.getenv("SATMUX_UPLOAD_KEY_ALIAS")
                keyPassword = System.getenv("SATMUX_UPLOAD_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            testProguardFiles("proguard-test-rules.pro")
            if (project.hasProperty("satmux.testRelease")) proguardFile("proguard-testrelease.pro")
            signingConfig = when {
                uploadKeystore != null -> signingConfigs.getByName("upload")
                project.hasProperty("satmux.debugSign") -> signingConfigs.getByName("debug")
                else -> null
            }
        }
    }
    // -Psatmux.testRelease: the instrumentation test against the minified release build
    testBuildType = if (project.hasProperty("satmux.testRelease")) "release" else "debug"
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    testOptions {
        unitTests.all {
            // The core built for this machine (make android-test): rust/target/release
            it.systemProperty("java.library.path", rootProject.file("../rust/target/release").absolutePath)
            listOf("SATMUX_REQUIRE_CORE", "SATMUX_TEST_PROFILE", "SATMUX_TEST_RELAY").forEach { name ->
                System.getenv(name)?.let { value -> it.environment(name, value) }
            }
            it.testLogging { events("passed", "skipped", "failed"); showStandardStreams = true }
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}
