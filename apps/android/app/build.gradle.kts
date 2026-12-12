import groovy.json.JsonSlurper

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

val firebaseFields = providers.gradleProperty("KACHD_GOOGLE_SERVICES_FILE").orNull?.let { path ->
    val config = File(path)
    require(config.isAbsolute && config.isFile) { "KACHD_GOOGLE_SERVICES_FILE must be an absolute file path" }
    val root = JsonSlurper().parse(config) as Map<*, *>
    val projectInfo = root["project_info"] as Map<*, *>
    val client = (root["client"] as List<*>).filterIsInstance<Map<*, *>>().first { entry ->
        val info = entry["client_info"] as Map<*, *>
        (info["android_client_info"] as? Map<*, *>)?.get("package_name") == "com.kachd.app"
    }
    mapOf(
        "APP_ID" to (client["client_info"] as Map<*, *>)["mobilesdk_app_id"],
        "API_KEY" to ((client["api_key"] as List<*>).first() as Map<*, *>)["current_key"],
        "PROJECT_ID" to projectInfo["project_id"],
        "SENDER_ID" to projectInfo["project_number"],
    ).mapValues { (_, value) -> (value as String).also { require(it.isNotBlank()) } }
}

// A distributor opting into alerts should never silently ship an inbox-only build.
val requirePush = providers.gradleProperty("KACHD_REQUIRE_PUSH").orNull?.toBooleanStrict() ?: false
require(!requirePush || firebaseFields != null) {
    "KACHD_REQUIRE_PUSH=true requires KACHD_GOOGLE_SERVICES_FILE for the Android application."
}

android {
    namespace = "com.kachd.app"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.kachd.app"
        for (field in listOf("APP_ID", "API_KEY", "PROJECT_ID", "SENDER_ID")) {
            buildConfigField("String", "FCM_$field", buildConfigString(firebaseFields?.get(field).orEmpty()))
        }
        minSdk = 26
        targetSdk = 36
        versionCode = 9004
        versionName = "0.9.3"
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
    val localAlertQA = providers.gradleProperty("KACHD_LOCAL_ALERT_QA").orNull == "true"
    buildTypes {
        debug {
            if (localAlertQA) {
                require(configuredServer == "http://127.0.0.1:18665" && firebaseFields == null) {
                    "Local alert QA requires loopback port 18665 and no Firebase project."
                }
                applicationIdSuffix = ".localqa"
            }
            buildConfigField("String", "DEFAULT_SERVER_URL", buildConfigString(configuredServer ?: "http://127.0.0.1:8080"))
        }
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
    testImplementation("junit:junit:4.13.2")
    implementation("com.google.firebase:firebase-messaging:26.0.3")
    implementation("com.google.firebase:firebase-installations:20.0.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.10.2")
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
