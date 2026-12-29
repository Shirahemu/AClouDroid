plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "app.acloudroid.suite.reminders"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "app.acloudroid.suite.reminders"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0-offline"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    flavorDimensions += "transport"
    productFlavors {
        create("offline") { dimension = "transport"; isDefault = true }
        create("live") { dimension = "transport"; applicationIdSuffix = ".live"; versionNameSuffix = "-live" }
    }
    listOf("offlineDebug", "offlineRelease", "liveDebug", "liveRelease").forEach { variant ->
        sourceSets.maybeCreate(variant).jniLibs.srcDir("build/generated/reminders-jni/$variant")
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
            useLegacyPackaging = false
            keepDebugSymbols += "**/libandroidx.graphics.path.so"
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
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
    implementation(project(":design")) {
        // Shared design uses these in its own previews/tests; this installed app does not.
        // Both inject exported debug-only activities into the application manifest.
        exclude(group = "androidx.compose.ui", module = "ui-tooling")
        exclude(group = "androidx.compose.ui", module = "ui-tooling-android")
        exclude(group = "androidx.compose.ui", module = "ui-test-manifest")
    }
    implementation(project(":jni-bridge"))
    implementation(project(":secure-storage"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui.tooling.preview)

    debugImplementation(platform(libs.androidx.compose.bom))

    testImplementation(libs.junit)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
}


configurations.configureEach {
    exclude(group = "androidx.profileinstaller", module = "profileinstaller")
    exclude(group = "androidx.compose.ui", module = "ui-tooling")
    exclude(group = "androidx.compose.ui", module = "ui-tooling-android")
    exclude(group = "androidx.compose.ui", module = "ui-test-manifest")
}
