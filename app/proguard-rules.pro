# WebRecon R8 keep rules
# -----------------------

# UniFFI generated Kotlin bindings — accessed via JNA reflection from the
# Rust FFI layer. Renaming or stripping members breaks every FFI call, so the
# whole generated package is kept.
-keep class uniffi.webrecon.** { *; }

# JNA runtime + native bridge (used by the UniFFI bindings).
-keep class com.sun.jna.** { *; }

# jna-platform bundles desktop-only helpers (WindowUtils, dnd, …) that
# reference java.awt — absent on Android. They are never called here, so just
# suppress the missing-class warnings instead of keeping them.
-dontwarn java.awt.**
-dontwarn javax.swing.**
-dontwarn com.sun.jna.platform.win32.**
-dontwarn com.sun.jna.platform.mac.**
-dontwarn com.sun.jna.platform.unix.**
-dontwarn com.sun.jna.platform.linux.**

# App code (small): keeps Room entities/DAOs and ViewModels that are reached
# via reflection. Our own code barely moves the needle for R8.
-keep class com.webrecon.** { *; }
