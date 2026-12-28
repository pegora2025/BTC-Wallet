# Peg BTC Wallet — R8/ProGuard rules (REL-02) — NUCLEAR EDITION
# Ultra-aggressive keep rules to prevent ANY native bridge from being stripped.
# Covers: BDK Rust FFI, Tor JNI, Pigeon channels, SQLCipher, security detectors,
#         BouncyCastle, sqlite3, Flutter engine, and all app-specific classes.

# --- Flutter engine defaults (kept explicit for the FFI stack) ---
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-keep class io.flutter.** { *; }
-keep class io.flutter.plugins.** { *; }
-keep class io.flutter.embedding.** { *; }

# --- Keep ALL native methods globally (JNI/FFI binding entry points) ---
-keepclasseswithmembernames class * {
    native <methods>;
}

# --- Keep ALL classes implementing any Pigeon bridge (dev.flutter.pigeon pattern) ---
-keep class * implements dev.flutter.pigeon.** { *; }
-keep class dev.flutter.pigeon.** { *; }

# --- Keep Rust FFI / BDK generated classes (any rust package pattern) ---
-keep class * extends rust.** { *; }
-keep class rust.** { *; }
-keep class jni.** { *; }
-keep class dev.bdk.** { *; }
-keepclassmembers class * {
    @androidx.annotation.Keep <fields>;
    @androidx.annotation.Keep <methods>;
}

# --- SQLCipher (crucial for silent JNI crashes) ---
-keep class net.zetetic.database.sqlcipher.** { *; }
-keep class net.zetetic.** { *; }

# --- Tor / jtorctl / TorProject JNI ---
-keep class org.torproject.** { *; }
-keep class net.freehaven.tor.control.** { *; }
-keep class info.guardianproject.** { *; }

# --- Pigeon runtime framework (method channel serialization classes) ---
-keep class pigeon.** { *; }
-keep class io.pigeon.** { *; }

# --- App-wide: EVERY class in the app package is kept (nuclear rule) ---
-keep class labs.pegora.btc_wallet.** { *; }
-keep class labs.pegora.btc_wallet.security.** { *; }
-keep class labs.pegora.btc_wallet.security.integrity.** { *; }
-keep class labs.pegora.btc_wallet.net.** { *; }
-keep class labs.pegora.btc_wallet.system.** { *; }
-keep class labs.pegora.btc_wallet.MainActivity { *; }
-keep class labs.pegora.btc_wallet.generated.** { *; }

# --- Pigeon-generated bindings (codec + serialization) ---
-keep class labs.pegora.btc_wallet.generated.** {
    *;
}

# --- Keep ALL inner classes of all kept classes ---
-keepclasseswithmembernames class labs.pegora.btc_wallet.**$* { *; }

# --- BouncyCastle Ed25519 (reflection-sensitive verify path) ---
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**

# --- sqlite3 native assets (sqflite ffi) ---
-keep class com.tekartik.sqflite.** { *; }
-keep class net.zetetic.** { *; }

# --- Kotlin metadata & coroutines used by the FFI bridges ---
-keepattributes *Annotation*, InnerClasses, Signature, EnclosingMethod
-keepattributes RuntimeVisibleAnnotations,RuntimeVisibleParameterAnnotations,AnnotationDefault
-dontwarn kotlinx.coroutines.**
-dontwarn org.slf4j.**
-dontwarn com.google.android.play.core.**
-keep class com.google.android.play.core.splitcompat.SplitCompatApplication { *; }

# --- Catch-all dontwarn for remaining R8 complaints (safe: unused at runtime) ---
-dontwarn java.lang.invoke.**
-dontwarn javax.naming.**
-dontwarn java.lang.reflect.**

# --- Keep line numbers for crash reports in release (PRM-07 compatible: no data) ---
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# --- Prevent R8 from stripping any class with a native method ---
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}
