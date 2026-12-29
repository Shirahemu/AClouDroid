plugins {
    id("com.android.application")
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "app.acloudroid.suite.contacts"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "app.acloudroid.suite.contacts"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0-shell"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    flavorDimensions += "connection"
    productFlavors {
        create("offline") { dimension = "connection" }
        create("live") {
            dimension = "connection"
            applicationIdSuffix = ".live"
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
        jniLibs.keepDebugSymbols += "**/libandroidx.graphics.path.so"
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    sourceSets {
        listOf("offlineDebug", "offlineRelease", "liveDebug", "liveRelease").forEach { variant ->
            maybeCreate(variant).jniLibs.srcDir(layout.buildDirectory.dir("generated/contacts-jni/$variant"))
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

configurations.configureEach {
    exclude(group = "androidx.profileinstaller", module = "profileinstaller")
    // :design debug tooling is for previews/tests, not the installed app surface.
    if (name.endsWith("DebugRuntimeClasspath") || name.endsWith("DebugCompileClasspath")) {
        exclude(group = "androidx.compose.ui", module = "ui-tooling")
        exclude(group = "androidx.compose.ui", module = "ui-tooling-android")
        exclude(group = "androidx.compose.ui", module = "ui-test-manifest")
        exclude(group = "androidx.compose.ui", module = "ui-test-manifest-android")
    }
}

dependencies {
    implementation(project(":design"))
    implementation(project(":app-runtime"))
    implementation(project(":jni-bridge"))
    implementation(project(":secure-storage"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)

    implementation(platform(libs.androidx.compose.bom))

    testImplementation(libs.junit)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
}
