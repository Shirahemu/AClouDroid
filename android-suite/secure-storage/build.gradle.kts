plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "app.acloudroid.suite.securestorage"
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
                "proguard-rules.pro"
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
    }
}

dependencies {
    testImplementation(libs.junit)

    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
}
