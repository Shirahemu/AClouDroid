plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "app.acloudroid.suite.photos"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "app.acloudroid.suite.photos"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0-readonly"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            // Reproducible 64-bit ABI packaging only (arm64-v8a for devices, x86_64 for emulators).
            abiFilters += listOf("arm64-v8a", "x86_64")
        }

        // First APK scope markers: strictly read-only, no restore, no cloud mutations, no SAF/export, no telemetry.
        buildConfigField("boolean", "FIRST_APK_READ_ONLY", "true")
        buildConfigField("boolean", "COLD_START_AUTO_RESTORE_ALLOWED", "false")
        buildConfigField("boolean", "SAF_EXPORT_ENABLED", "false")
    }

    // Generated from this checkout by scripts/build_photos_native.sh; never source prebuilts.
    listOf("offlineDebug", "offlineRelease", "liveDebug", "liveRelease").forEach { variant ->
        sourceSets.maybeCreate(variant).jniLibs.srcDir("build/generated/photos-jni/$variant")
    }

    flavorDimensions += "transport"
    productFlavors {
        create("offline") {
            dimension = "transport"
            isDefault = true
            buildConfigField("boolean", "LIVE_TRANSPORT_ENABLED", "false")
            buildConfigField("String", "TRANSPORT_FLAVOR", "\"offline\"")
        }
        create("live") {
            dimension = "transport"
            applicationIdSuffix = ".live"
            versionNameSuffix = "-live"
            // Network permission (INTERNET) is declared exclusively in src/live/AndroidManifest.xml
            // for direct Apple transport. Until the JNI and Secure Storage integration gate passes,
            // live flavor stays fail-closed and performs zero live Apple requests.
            buildConfigField("boolean", "LIVE_TRANSPORT_ENABLED", "true")
            buildConfigField("String", "TRANSPORT_FLAVOR", "\"live\"")
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            versionNameSuffix = "-debug"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            // Required for 16 KB page-aligned uncompressed native libraries on Android 15+.
            useLegacyPackaging = false
            keepDebugSymbols += "**/libandroidx.graphics.path.so"
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "/META-INF/*.version"
        }
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        checkDependencies = false
        checkTestSources = true
        checkReleaseBuilds = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
    }
}

dependencies {
    implementation(project(":design"))
    implementation(project(":jni-bridge"))
    implementation(project(":secure-storage"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui.tooling.preview)

    testImplementation(libs.junit)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
}

configurations.configureEach {
    // Optional ART baseline-profile/benchmark receiver (exported=true, permission=DUMP).
    // Excluding it removes the extra exported receiver without affecting Compose or Lifecycle.
    exclude(group = "androidx.profileinstaller", module = "profileinstaller")
    // Also exclude transitive debug tooling/test-manifest from :design in app debug classpaths
    // so PreviewActivity and ComponentActivity are never packaged into offlineDebug/liveDebug APKs.
    if (name.endsWith("DebugRuntimeClasspath") || name.endsWith("DebugCompileClasspath")) {
        exclude(group = "androidx.compose.ui", module = "ui-tooling")
        exclude(group = "androidx.compose.ui", module = "ui-test-manifest")
    }
}
