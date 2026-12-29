pluginManagement {
    repositories {
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "acloudroid-android-suite"
include(":design")
include(":secure-storage")
include(":jni-bridge")
include(":photos")
include(":notes")
include(":calendar")
include(":contacts")
include(":reminders")
include(":drive")
include(":app-runtime")
