import java.util.Properties
import java.io.File
import java.util.Base64
import com.flutter.gradle.tasks.BaseFlutterTask

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// MIGRATION (build 177, bdk_flutter -> bdk_dart 1.1.0): the CargoKit compat
// shim was needed only by bdk_flutter's vendored CargoKit. bdk_dart builds
// its Rust core (libbdk_dart_ffi.so) through Dart Native Assets
// (hooks/native_toolchain_rust), which needs no Gradle patching — so the
// apply() below is removed. The android/cargokit_compat/ folder is kept for
// reference and can be deleted with the rest of this note.
// apply(from = rootProject.file("cargokit_compat/flutter_plugin_compat.gradle"))

// REL-02: امضای release از key.properties (فایل گیت‌ایگنور) — بارگذاری یک‌بار در سطح ماژول
val keystoreProperties = Properties()
// The signing properties live next to the root project (the android/ folder)
// and are git-ignored: rootProject.file("key.properties") resolves to
// android/key.properties, the file the owner actually keeps.
val keystorePropertiesFile = rootProject.file("key.properties")
val hasRealKeystore = keystorePropertiesFile.exists()
if (hasRealKeystore) {
    keystorePropertiesFile.inputStream().use { keystoreProperties.load(it) }
}
// The Bitcoin network of every product flavor. The value is the same string
// the native BuildConfig.FLAVOR_NETWORK carries, and it is handed to Dart
// below as a compile-time constant.
val flavorNetworks = mapOf(
    "dev" to "testnet4",
    "stagenet" to "signet",
    "mainnet" to "mainnet",
)

android {
    namespace = "labs.pegora.btc_wallet"
    // C1 (remediation-plan): رفع تداخل AAR — sqflite_android 2.4.4+1 حداقل compileSdk 36 می‌خواهد
    // (bdk_dart هم از طریق native-assets همان سطح را می‌خواهد؛ پس ۳۶ هر دو را پوشش می‌دهد).
    compileSdk = 36
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
        resValues = true
    }

    defaultConfig {
        applicationId = "labs.pegora.btc_wallet"
        minSdk = 28
        // C1: targetSdk نیز ۳۴ پین می‌شود (تصمیم مالک برای رفع تداخل AAR)
        targetSdk = 36
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        resValue("string", "app_label", "Peg BTC")
    }

    // تور (تصمیم مالک 2026-10-23): پیش‌فرض AGP یعنی extractNativeLibs=false →
    // کتابخانه‌ها در نصب استخراج نمی‌شوند و nativeLibraryDir فایل فیزیکی ندارد؛
    // ProcessBuilder برای اجرای libtor.so به فایل واقعی روی دیسک نیاز دارد
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    flavorDimensions += "network"
    // Compile-time network per flavor (section 21): dev=testnet4, testnet=signet/testnet4, mainnet=mainnet
    productFlavors {
        create("dev") {
            dimension = "network"
            applicationIdSuffix = ".dev"
            versionNameSuffix = "-dev"
            resValue("string", "app_label", "Peg BTC Dev")
            buildConfigField("String", "FLAVOR_NETWORK", "\"testnet4\"")
        }
        // نام داخلی 'stagenet': نام‌های شروع‌شده با 'test' در AGP ممنوع‌اند؛ applicationId بدون تغییر می‌ماند (.testnet)
        create("stagenet") {
            dimension = "network"
            applicationIdSuffix = ".testnet"
            versionNameSuffix = "-testnet"
            resValue("string", "app_label", "Peg BTC TestNet")
            buildConfigField("String", "FLAVOR_NETWORK", "\"signet\"")
        }
        create("mainnet") {
            dimension = "network"
            resValue("string", "app_label", "Peg BTC")
            buildConfigField("String", "FLAVOR_NETWORK", "\"mainnet\"")
        }
    }

    buildTypes {
        release {
            // REL-02: امضای release از key.properties (بارگذاری‌شده در بالای فایل)
            if (hasRealKeystore) {
                val storeFilePath = keystoreProperties.getProperty("storeFile")
                val storeFileObj = if (File(storeFilePath).isAbsolute) {
                    File(storeFilePath)
                } else {
                    // storeFile is relative to the app module directory: the owner
                    // keeps the keystore either in the repository root or inside
                    // this module folder.
                    val inModule = file(storeFilePath)
                    val inRepoRoot = file("../../$storeFilePath")
                    if (inModule.exists()) inModule else inRepoRoot
                }
                signingConfig = signingConfigs.create("release") {
                    storeFile = storeFileObj
                    storePassword = keystoreProperties.getProperty("storePassword")
                    keyAlias = keystoreProperties.getProperty("keyAlias")
                    keyPassword = keystoreProperties.getProperty("keyPassword")
                }
            }
            // F7 (supply-chain): when key.properties is missing, `signingConfig`
            // is intentionally left UNSET. A release build must never fall back
            // to the debug keystore; the task-graph guard below fails the build
            // loudly instead of producing a debug-signed/unsigned release APK.
            // R8 shrinking: قوانین proguard-rules.pro برای FFIهای BDK/Tor/Pigeon الزامی است
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    // The integrity message in the store listing must stay minimal; screens read it via BuildConfig.
}

// F7 (supply-chain): refuse to build a RELEASE artifact when no real keystore
// is configured, instead of silently producing a debug-signed (or unsigned)
// "release" APK. Fires only when a release build/bundle task is actually in the
// graph, so assembleDebug, non-release variants and IDE Gradle sync are
// unaffected.
gradle.taskGraph.whenReady {
    if (hasRealKeystore) return@whenReady
    val wantsReleaseArtifact = gradle.taskGraph.allTasks.any { task ->
        val n = task.name.lowercase()
        n.contains("release") &&
            (n.startsWith("assemble") || n.startsWith("bundle") || n.startsWith("package"))
    }
    if (wantsReleaseArtifact) {
        throw GradleException(
            "Release signing is not configured: android/key.properties is missing. " +
                "Refusing to build a release APK signed with the debug keystore. " +
                "Create key.properties (see tool/build.ps1) or run assembleDebug instead."
        )
    }
}

// KGP fix (build 179): version constants injected into Dart as dart-defines
// (replacement for package_info_plus). String interpolation is used so this
// stays correct whatever the exact Gradle types of the flutter extension are.
val appVersionName: String = "${flutter.versionName}"
val appVersionCode: String = "${flutter.versionCode}"

// The network of the product flavor reaches Dart as the compile-time
// constant PEG_BTC_NETWORK, so a mainnet build can never run on testnet.
// The Flutter plugin copies the "dart-defines" project property into every
// Flutter task while that task is created, so the entry is added after the
// plugin configured the task. The project property cannot carry the value
// instead, because one Gradle build can compile more than one flavor.
val flutterBuildTasks = tasks.withType<BaseFlutterTask>()
gradle.projectsEvaluated {
    flutterBuildTasks.all {
        val variantName = name.removePrefix("compileFlutterBuild")
        val entry = flavorNetworks.entries
            .firstOrNull { variantName.startsWith(it.key, ignoreCase = true) }
        val network = entry?.value ?: return@all
        // KGP fix (build 179): app version/build reach Dart as compile-time
        // constants too, replacing the package_info_plus plugin.
        val base = "PEG_BTC_NETWORK=$network," +
            "PEG_APP_VERSION=$appVersionName,PEG_APP_BUILD=$appVersionCode"
        val define = Base64.getEncoder().encodeToString(base.toByteArray())
        val existing = dartDefines
        dartDefines = if (existing.isNullOrEmpty()) define else "$existing,$define"
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    // androidx biometric برای BiometricPrompt با CryptoObject (بخش ۷٫۱)
    implementation("androidx.biometric:biometric:1.1.0")

    // Embedded Tor daemon (in-process libtor.so) بدون هر Service/پرمیشن جدید (بخش ۱۰٫۱)
    // پین روی 0.4.9.5 — پشتیبانی از Desc=3 / Microdesc=3 consensus methods؛ compileSdk 36
    implementation("info.guardianproject:tor-android:0.4.9.5")
    implementation("info.guardianproject:jtorctl:0.4.5.7")

    // تأیید امضای Ed25519 برای فایل‌های امضاشدهٔ میزبان استاتیک (بخش ۱۰٫۵) — بدون دست‌نویس کریپتو
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
}
