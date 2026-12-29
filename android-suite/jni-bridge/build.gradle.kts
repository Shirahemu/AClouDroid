plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "app.acloudroid.suite.jnibridge"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        minSdk = 29
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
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
        buildConfig = false
        resValues = false
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        checkDependencies = false
        checkTestSources = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
        unitTests.all { test ->
            val hostLibDir = providers.gradleProperty("acloudroid.jni.hostLibDir").orNull
            if (!hostLibDir.isNullOrBlank()) {
                test.jvmArgs("-Xcheck:jni")
                test.systemProperty("java.library.path", hostLibDir)
                test.systemProperty("acloudroid.jni.requireHostTest", "true")
                if (providers.gradleProperty("acloudroid.jni.requireFixtureTest").orNull == "true") {
                    test.systemProperty("acloudroid.jni.requireFixtureTest","true")
                }
            }
        }
    }
}

dependencies {
    api(project(":secure-storage"))
    testImplementation(libs.junit)
}
