plugins {
    id("com.android.application")
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "app.acloudroid.suite.notes"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "app.acloudroid.suite.notes"
        minSdk = 29
        targetSdk = 37
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        versionCode = 1
        versionName = "0.1.0-offline"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    flavorDimensions += "transport"
    productFlavors {
        create("offline") { dimension = "transport"; isDefault = true }
        create("live") { dimension = "transport"; applicationIdSuffix = ".live" }
    }

    listOf("offlineDebug", "offlineRelease", "liveDebug", "liveRelease").forEach { variant ->
        sourceSets.maybeCreate(variant).jniLibs.srcDir("build/generated/notes-jni/$variant")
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
    // Do not package preview tooling, test-manifest stub activities or ART benchmark receiver.
    exclude(group = "androidx.profileinstaller", module = "profileinstaller")
    if (name.contains("debug", ignoreCase = true) &&
        (name.endsWith("RuntimeClasspath") || name.endsWith("CompileClasspath"))) {
        exclude(group = "androidx.compose.ui", module = "ui-tooling")
        exclude(group = "androidx.compose.ui", module = "ui-test-manifest")
    }
}
