# Keep rules for the independent AClouDroid Photos app.
# R8 optimization/shrinking remains enabled in release builds.
# Narrow JNI preparation rules (no native bridge is wired in this shell yet):
# preserve native method signatures and @Keep bridge boundary types once a verified
# ARM64/x86_64 JNI library is attached after the integration gate passes.
-dontwarn kotlin.annotations.jvm.**

-keepclasseswithmembernames,includedescriptorclasses class app.acloudroid.suite.photos.** {
    native <methods>;
}

-keep @androidx.annotation.Keep class app.acloudroid.suite.photos.** { *; }
-keepclassmembers class app.acloudroid.suite.photos.** {
    @androidx.annotation.Keep <fields>;
    @androidx.annotation.Keep <methods>;
}
