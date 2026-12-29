plugins {
    alias(libs.plugins.android.library)
}
android {
    namespace = "app.acloudroid.suite.runtime"
    compileSdk { version = release(37) }
    defaultConfig { minSdk = 29 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    lint { abortOnError = true }
    testOptions { unitTests.isReturnDefaultValues = false }
}
dependencies { testImplementation(libs.junit) }
