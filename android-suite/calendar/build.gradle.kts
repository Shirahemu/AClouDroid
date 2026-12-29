plugins {
    id("com.android.application")
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "app.acloudroid.suite.calendar"
    compileSdk { version = release(37) }
    defaultConfig {
        applicationId = "app.acloudroid.suite.calendar"
        minSdk = 29
        targetSdk = 37
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        versionCode = 1
        versionName = "0.1.0-preview"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures { compose = true }
    packaging.jniLibs.keepDebugSymbols += "**/libandroidx.graphics.path.so"
    sourceSets.getByName("debug").assets.srcDir("../../rust-core/crates/icloud-calendar/fixtures")
}

androidComponents {
    beforeVariants(selector().withBuildType("release")) { it.enable = false }
}

// The design module's debug tooling/test manifest supplies exported preview
// activities. Neither is part of the standalone APK; instrumentation launches
// our own MainActivity. The optional profile installer registers an exported
// shell receiver and is not used in this debug-only preview.
configurations.configureEach {
    for (moduleName in listOf("ui-tooling", "ui-tooling-android", "ui-test-manifest", "ui-test-manifest-android")) {
        exclude(group = "androidx.compose.ui", module = moduleName)
    }
    exclude(group = "androidx.profileinstaller", module = "profileinstaller")
}

dependencies {
    implementation(project(":design"))
    implementation(libs.androidx.activity.compose)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
}
