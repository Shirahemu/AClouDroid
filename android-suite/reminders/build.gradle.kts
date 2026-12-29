plugins {
    id("com.android.application")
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

val generatedJni = layout.buildDirectory.dir("generated/reminders/jniLibs")
val sdkDirectory = androidComponents.sdkComponents.sdkDirectory
val fixtureBridge = tasks.register<Exec>("buildRemindersFixtureBridge") {
    val script = layout.projectDirectory.file("native/build.sh")
    val core = rootProject.layout.projectDirectory.dir("../rust-core")
    inputs.files(script, layout.projectDirectory.file("native/bridge.rs"),
        core.file("crates/icloud-reminders/src/lib.rs"), core.file("rust-toolchain.toml"))
    outputs.dir(generatedJni)
    commandLine("bash", script.asFile.absolutePath, sdkDirectory.get().asFile.absolutePath,
        generatedJni.get().asFile.absolutePath)
}
android.sourceSets["main"].jniLibs.srcDir(generatedJni.get().asFile)
tasks.configureEach {
    if (name.startsWith("merge") && name.endsWith("JniLibFolders")) dependsOn(fixtureBridge)
}
