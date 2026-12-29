// Top-level build file for the standalone android-suite Gradle project.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose) apply false
}

// Opt-in strict Gradle dependency locking when lockfiles are generated/verified in CI:
//   ./gradlew -p android-suite -PenableDependencyLocking=true dependencies --write-locks
//   ./gradlew -p android-suite -PenableDependencyLocking=true :photos:assembleOfflineRelease
val enableDependencyLocking = providers
    .gradleProperty("enableDependencyLocking")
    .map { it.equals("true", ignoreCase = true) }
    .orElse(false)

if (enableDependencyLocking.get()) {
    subprojects {
        dependencyLocking {
            lockAllConfigurations()
            lockMode.set(org.gradle.api.artifacts.dsl.LockMode.STRICT)
        }
    }
}
