plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

/** Output of a Git command, or null when Git is unavailable, fails or prints nothing. */
fun gitOutput(vararg args: String): String? {
    return try {
        val exec = providers.exec {
            commandLine("git", *args)
            isIgnoreExitValue = true
        }
        val exitCode = exec.result.get().exitValue
        val output = exec.standardOutput.asText.get().trim()
        if (exitCode == 0) output.ifEmpty { null } else null
    } catch (_: Exception) {
        null
    }
}

android {
    namespace = "io.github.pstanar.pstotp"
    compileSdk = 37

    defaultConfig {
        applicationId = "io.github.pstanar.pstotp"
        minSdk = 26
        targetSdk = 37
        // The number of commits, so that a later build can be installed over an earlier
        // one. A shallow clone counts only what it fetched.
        versionCode = gitOutput("rev-list", "--count", "HEAD")?.toIntOrNull() ?: 1
        // From the nearest tag, without its leading "v": v0.9.0 becomes 0.9.0.
        versionName = gitOutput("describe", "--tags", "--dirty=-dirty")?.removePrefix("v") ?: "1.0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        // Pin the debug keystore to a repo-committed file so every build —
        // host or container, yours or mine — produces an APK with the same
        // signing identity. Without this, AGP auto-generates a random
        // keystore per machine, which breaks Android passkey binding
        // (assetlinks.json fingerprint goes stale on every rebuild) and
        // blocks APK-over-APK upgrades. The password / alias are the
        // standard Android Studio debug defaults — this key is public on
        // purpose, same posture Google takes with its own debug keystore.
        getByName("debug") {
            storeFile = file("${rootDir}/debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

/**
 * Print signing certificate fingerprints for WebAuthn/passkey Digital Asset Links setup.
 *
 * Usage: ./gradlew :app:passkeyConfig
 *
 * Outputs the appsettings.json snippet to configure the server for Android passkeys.
 */
run {
    data class SigningInfo(val name: String, val storePath: String, val alias: String, val storePass: String)
    val signingInfos = mutableListOf<SigningInfo>()
    val appNamespace = android.namespace ?: "io.github.pstanar.pstotp"

    afterEvaluate {
        android.signingConfigs.forEach { config ->
            val storeFile = config.storeFile ?: return@forEach
            if (!storeFile.exists()) return@forEach
            signingInfos.add(SigningInfo(
                name = config.name,
                storePath = storeFile.absolutePath,
                alias = config.keyAlias ?: "androiddebugkey",
                storePass = config.storePassword ?: "android",
            ))
        }
    }

    tasks.register("passkeyConfig") {
        group = "verification"
        description = "Print signing cert hash for WebAuthn Digital Asset Links config"
        notCompatibleWithConfigurationCache("Reads signing configs at execution time")
        doLast {
            signingInfos.forEach { info ->
                val proc = ProcessBuilder(
                    "keytool", "-list", "-v",
                    "-keystore", info.storePath,
                    "-alias", info.alias,
                    "-storepass", info.storePass,
                ).redirectErrorStream(true).start()

                val output = proc.inputStream.bufferedReader().readText()
                proc.waitFor()

                val sha256Line = output.lines().firstOrNull { it.trim().startsWith("SHA256:") }
                if (sha256Line != null) {
                    val hexFingerprint = sha256Line.substringAfter("SHA256:").trim()

                    println()
                    println("=== Passkey Config for signing config '${info.name}' ===")
                    println()
                    println("SHA-256 fingerprint: $hexFingerprint")
                    println()
                    println("Add to server appsettings.json:")
                    println("""  "Android": {""")
                    println("""    "PackageName": "$appNamespace",""")
                    println("""    "CertFingerprints": [ "$hexFingerprint" ]""")
                    println("""  }""")
                    println()
                    println("The server will auto-generate /.well-known/assetlinks.json")
                    println("and auto-add the android:apk-key-hash origin to Fido2.")
                    println()
                }
            }
        }
    }
}

dependencies {
    implementation(project(":core"))

    // Compose
    implementation(platform("androidx.compose:compose-bom:2026.06.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.13.0")
    debugImplementation("androidx.compose.ui:ui-tooling")

    // Navigation
    implementation("androidx.navigation:navigation-compose:2.9.8")

    // Lifecycle
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.0")
    implementation("androidx.lifecycle:lifecycle-process:2.11.0")

    // QR scanning (ML Kit + CameraX)
    implementation("com.google.mlkit:barcode-scanning:17.3.0")
    implementation("androidx.camera:camera-camera2:1.6.1")
    implementation("androidx.camera:camera-lifecycle:1.6.1")
    implementation("androidx.camera:camera-view:1.6.1")

    // Drag-to-reorder
    implementation("sh.calvin.reorderable:reorderable:3.1.0")

    // QR code generation
    implementation("com.google.zxing:core:3.5.3")

    // Biometric
    implementation("androidx.biometric:biometric:1.4.0-alpha07")

    // Credential Manager (WebAuthn/passkey)
    implementation("androidx.credentials:credentials:1.6.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.6.0")

    // Core Android
    implementation("androidx.core:core-ktx:1.19.0")

    // Device tests (they need Argon2, which is a native library)
    androidTestImplementation("com.squareup.okhttp3:mockwebserver3:5.4.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.room:room-runtime:2.8.4")
}
