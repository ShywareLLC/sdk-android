// No explicit version on com.android.library: this module is included as a
// subproject by 12 consumer apps (each with its own root-level AGP version
// via their own version catalog), and Gradle rejects a subproject
// re-declaring an explicit version for a plugin the including root already
// manages ("already on the classpath with an unknown version"). Standalone
// builds of this module get their version from this repo's own
// settings.gradle.kts pluginManagement block instead.
// org.jetbrains.kotlin.android is intentionally not applied: AGP 9+ builds
// Kotlin support in directly, and separately applying that plugin is now a
// hard error ("no longer required ... since AGP 9.0").
plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.plugin.serialization")
}

group = "com.sayists.shyware"
version = "0.4.62"

android {
    namespace = "com.sayists.shyware"
    compileSdk { version = release(37) { minorApiLevel = 2 } }

    defaultConfig {
        minSdk = 26
        // targetSdk removed: not a valid defaultConfig property for a
        // library module's DSL under AGP 9+ (compile error, not just a
        // deprecation) -- it was never meaningful for a library anyway,
        // only for the manifest-merging application module.
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // The JVM unit tests load the macOS build of the zk membership prover.
    testOptions { unitTests.all { it.systemProperty("java.library.path", file("src/test/jniLibs").absolutePath) } }

    // kotlinOptions {} removed: AGP 9's built-in Kotlin support no longer
    // exposes this DSL (see the org.jetbrains.kotlin.android removal
    // above) -- JVM target is derived from compileOptions above.
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("com.google.android.play:integrity:1.7.0")
    implementation("androidx.security:security-crypto:1.1.0")
    // Passkeys with the WebAuthn prf extension (OwnerFactor's PlatformPasskeys).
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.5.0")
    implementation("com.squareup.okhttp3:okhttp:5.5.1")
    // ML-DSA-65 ballot and device keys (FIPS 204), and HPKE for Oblivious HTTP.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20261213")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
}
