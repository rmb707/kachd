plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

val configuredServer = providers.gradleProperty("KACHD_DEFAULT_SERVER_URL").orNull?.trim()?.takeIf { it.isNotEmpty() }
val releaseKeystorePath = System.getenv("ANDROID_KEYSTORE_PATH")?.trim()?.takeIf { it.isNotEmpty() }
val releaseKeyAlias = System.getenv("ANDROID_KEY_ALIAS")?.trim()?.takeIf { it.isNotEmpty() }
val releaseKeyPassword = System.getenv("ANDROID_KEY_PASSWORD")?.takeIf { it.isNotEmpty() }

fun buildConfigString(value: String) = "\"" + value
    .replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r") + "\""

android {
    namespace = "com.kachd.app"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.kachd.app"
        minSdk = 26
        targetSdk = 36
        versionCode = 9001
        versionName = "0.9.0"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
            debugSymbolLevel = "FULL"
        }
    }
    packaging {
        jniLibs { useLegacyPackaging = false }
    }
    signingConfigs {
        if (releaseKeystorePath != null && releaseKeyAlias != null && releaseKeyPassword != null) {
            create("release") {
                storeFile = file(releaseKeystorePath)
                storePassword = releaseKeyPassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }
    buildTypes {
        debug { buildConfigField("String", "DEFAULT_SERVER_URL", buildConfigString(configuredServer ?: "http://127.0.0.1:8080")) }
        release {
            buildConfigField("String", "DEFAULT_SERVER_URL", buildConfigString(configuredServer.orEmpty()))
            signingConfigs.findByName("release")?.let { signingConfig = it }
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.04.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.7")
    implementation("io.livekit:livekit-android:2.24.0")
    implementation("androidx.browser:browser:1.8.0")
    implementation("androidx.core:core-splashscreen:1.0.1")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
}

val verifyRustLibraries by tasks.registering {
    doLast {
        listOf("arm64-v8a", "x86_64").forEach { abi ->
            check(file("src/main/jniLibs/$abi/libkachd_ffi.so").isFile) {
                "Build the Rust JNI libraries with build-rust-android first ($abi)."
            }
        }
    }
}
tasks.matching { it.name.matches(Regex("merge.+NativeLibs")) }.configureEach {
    dependsOn(verifyRustLibraries)
}
