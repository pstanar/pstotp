import java.io.ByteArrayOutputStream
import javax.inject.Inject
import org.gradle.process.ExecOperations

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
        // 28: the oldest Android that can follow the move to the release key (signing-lineage.bin).
        minSdk = 28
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
 * Sign the release APK with the private release key.
 *
 * The signing config of the Android plugin cannot attach a lineage, so apksigner is run here.
 * The lineage lets the release key install over builds signed with the public debug key.
 */
abstract class SignReleaseApk @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Internal abstract val unsignedApk: RegularFileProperty
    @get:Internal abstract val signedApk: RegularFileProperty
    @get:Internal abstract val lineage: RegularFileProperty
    @get:Internal abstract val buildToolsDir: DirectoryProperty

    @TaskAction
    fun sign() {
        val apk = signedApk.get().asFile
        // A failed run must not leave an earlier APK that looks like this run's.
        apk.delete()

        // Read when the task runs, so that the password is not stored in the configuration cache.
        fun env(name: String) = System.getenv(name)?.takeIf { it.isNotEmpty() }
        fun required(name: String) = env(name) ?: throw GradleException(
            "$name is not set. Signing a release needs the release key; for a debug APK run :app:assembleDebug",
        )
        val keystore = File(required("PSTOTP_KEYSTORE"))
        // Only checked here: apksigner reads it from the environment it inherits.
        required("PSTOTP_KEYSTORE_PASSWORD")
        val alias = env("PSTOTP_KEY_ALIAS") ?: "pstotp"
        // Gradle would resolve a relative path against the daemon's directory, not the caller's.
        if (!keystore.isAbsolute) throw GradleException("PSTOTP_KEYSTORE must be an absolute path")
        if (!keystore.isFile) throw GradleException("No keystore at $keystore")

        val tools = buildToolsDir.get().asFile
        val windows = System.getProperty("os.name").startsWith("Windows")
        val zipalign = tools.resolve(if (windows) "zipalign.exe" else "zipalign")
        val aligned = temporaryDir.resolve("aligned.apk")
        exec.exec {
            commandLine(zipalign.path, "-f", "-P", "16", "4", unsignedApk.get().asFile.path, aligned.path)
        }

        // Signed and checked in the task's own directory, so only a good APK reaches the output.
        val signed = temporaryDir.resolve("signed.apk")
        val lineagePath = lineage.get().asFile.path
        // The oldest Android that reads the lineage. An older one would need the debug key.
        val minSdkSigned = "28"
        apksigner(
            "sign",
            "--ks", keystore.path,
            "--ks-key-alias", alias,
            "--ks-pass", "env:PSTOTP_KEYSTORE_PASSWORD",
            "--lineage", lineagePath,
            "--min-sdk-version", minSdkSigned,
            "--rotation-min-sdk-version", minSdkSigned,
            "--v1-signing-enabled", "false",
            "--v2-signing-enabled", "false",
            "--v4-signing-enabled", "false",
            "--out", signed.path,
            aligned.path,
        )

        // The lineage lists the certificates oldest first.
        val newest = certificates(apksigner("lineage", "--in", lineagePath, "--print-certs")).last()
        val signers = certificates(apksigner("verify", "--print-certs", "--min-sdk-version", minSdkSigned, signed.path))
        if (signers.toSet() != setOf(newest)) {
            throw GradleException("Signed with $signers, expected the newest certificate in the lineage, $newest")
        }
        signed.copyTo(apk, overwrite = true)
        logger.lifecycle("Signed $apk")
    }

    private fun apksigner(vararg args: String): String {
        val java = File(System.getProperty("java.home"), "bin/java").path
        val jar = buildToolsDir.get().asFile.resolve("lib/apksigner.jar").path
        val output = ByteArrayOutputStream()
        exec.exec {
            commandLine(listOf(java, "-jar", jar) + args)
            standardOutput = output
        }
        return output.toString()
    }

    private fun certificates(output: String) =
        Regex("certificate SHA-256 digest: ([0-9a-f]{64})").findAll(output).map { it.groupValues[1] }.toList()
}

val releaseApkDir = layout.buildDirectory.dir("outputs/apk/release")

tasks.register<SignReleaseApk>("signReleaseApk") {
    group = "build"
    description = "Build the release APK and sign it with the release key (PSTOTP_KEYSTORE)"
    dependsOn("assembleRelease")
    unsignedApk.set(releaseApkDir.map { it.file("app-release-unsigned.apk") })
    signedApk.set(releaseApkDir.map { it.file("app-release.apk") })
    lineage.set(rootProject.layout.projectDirectory.file("signing-lineage.bin"))
    buildToolsDir.set(androidComponents.sdkComponents.sdkDirectory.map { it.dir("build-tools/${android.buildToolsVersion}") })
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
