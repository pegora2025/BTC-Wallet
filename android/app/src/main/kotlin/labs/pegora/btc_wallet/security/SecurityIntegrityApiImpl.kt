// android/app/src/main/kotlin/labs/pegora/btc_wallet/security/SecurityIntegrityApiImpl.kt
package labs.pegora.btc_wallet.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import android.net.wifi.WifiManager
import labs.pegora.btc_wallet.generated.SecurityIntegrityApi
import labs.pegora.btc_wallet.generated.SecurityIntegrityResult
import labs.pegora.btc_wallet.generated.SecurityThreatType
import java.io.File

// Android device-integrity check (section 9): root, debug mode, developer
// options, ADB, install from unknown sources, emulator, custom ROM, mock
// location and OS health.
//
// The result carries no secrets: only the threat type and the warning text.
class SecurityIntegrityApiImpl(private val context: Context) : SecurityIntegrityApi {

    override fun checkIntegrity(callback: (Result<SecurityIntegrityResult>) -> Unit) {
        callback(Result.success(detect()))
    }

    private fun detect(): SecurityIntegrityResult {
        // HIGH-RISK threats are evaluated first: checkIntegrity returns a
        // single threat type, so a common low-risk setting (developer
        // options, ADB, ...) must never mask a high-risk one (root,
        // emulator, custom ROM, ...). The Dart gate warns only for the
        // high-risk group; see IntegrityGate.highRiskThreats.
        val highRiskChecks: List<() -> SecurityIntegrityResult?> = listOf(
            ::checkRooted,
            ::checkDebugMode,
            ::checkEmulator,
            ::checkCustomRom,
            ::checkCompromisedOs,
        )
        val lowRiskChecks: List<() -> SecurityIntegrityResult?> = listOf(
            ::checkDeveloperOptions,
            ::checkAdbEnabled,
            ::checkUnknownSources,
            ::checkMockLocation,
            ::checkInsecureNetwork,
        )
        for (check in highRiskChecks + lowRiskChecks) {
            val found = check()
            if (found != null) return found
        }
        return SecurityIntegrityResult(
            threatType = SecurityThreatType.NONE,
            isCompromised = false,
            warningMessage = "",
        )
    }

    private fun result(threat: SecurityThreatType, message: String): SecurityIntegrityResult =
        SecurityIntegrityResult(threatType = threat, isCompromised = true, warningMessage = message)

    private fun checkRooted(): SecurityIntegrityResult? {
        val suPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/bin/.ext/.su",
            "/system/usr/we-need-root/su", "/system/sd/xbin/su", "/system/bin/failsafe/su",
            "/data/local/xbin/su", "/data/local/bin/su", "/system/sbin/su", "/system/xbin/daemonsu",
            "/data/local/su", "/app/bin/su",
        )
        if (suPaths.any { path -> File(path).exists() }) {
            return result(SecurityThreatType.ROOTED, Msg.ROOTED)
        }
        val rootPackages = listOf(
            "com.topjohnwu.magisk",
            "com.noshufou.su.su",
            "com.noshufou.su.su.elite",
            "eu.chainfire.supersu",
            "eu.chainfire.supersu.pro",
            "com.koushikdutta.superuser",
            "com.zachspong.temprootremovez",
            "com.amphoras.hidemyroot",
            "com.amphoras.hidemyroot.adfree",
            "com.formyhm.hideroot",
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "com.devinfo.rootchecker",
            "com.jmobi.rootchecker",
            "com.droidrust.rootchecker",
            "com.karmani.rootchecker",
        )
        val pm = context.packageManager
        if (rootPackages.any { pkg -> runCatching { pm.getPackageInfo(pkg, 0) }.isSuccess }) {
            return result(SecurityThreatType.ROOTED, Msg.ROOTED)
        }
        return null
    }

    private fun checkDebugMode(): SecurityIntegrityResult? {
        if ((context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
            return result(SecurityThreatType.DEBUG_MODE, Msg.DEBUG_MODE)
        }
        return null
    }

    private fun checkDeveloperOptions(): SecurityIntegrityResult? {
        return try {
            val enabled = Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                0,
            ) == 1
            if (enabled) result(SecurityThreatType.DEVELOPER_OPTIONS, Msg.DEVELOPER_OPTIONS) else null
        } catch (_: Exception) { null }
    }

    private fun checkAdbEnabled(): SecurityIntegrityResult? {
        return try {
            val enabled = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
            if (enabled) result(SecurityThreatType.ADB_ENABLED, Msg.ADB_ENABLED) else null
        } catch (_: Exception) { null }
    }

    private fun checkUnknownSources(): SecurityIntegrityResult? {
        return try {
            val enabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Settings.Global.getInt(context.contentResolver, Settings.Global.INSTALL_NON_MARKET_APPS, 0) == 1
            } else {
                Settings.Secure.getInt(context.contentResolver, Settings.Secure.INSTALL_NON_MARKET_APPS, 0) == 1
            }
            if (enabled) result(SecurityThreatType.UNKNOWN_SOURCE, Msg.UNKNOWN_SOURCE) else null
        } catch (_: Exception) { null }
    }

    private fun checkEmulator(): SecurityIntegrityResult? {
        val fingerprint = Build.FINGERPRINT.lowercase()
        val values = listOf(
            Build.BRAND.lowercase(),
            Build.DEVICE.lowercase(),
            Build.HARDWARE.lowercase(),
            Build.MODEL.lowercase(),
            Build.PRODUCT.lowercase(),
            Build.HOST.lowercase(),
            fingerprint,
        )
        val indicators = listOf(
            "sdk", "google_sdk", "generic_sdk", "generic", "goldfish", "ranchu",
            "vbox86", "vbox86p", "emulator", "simulator", "virtualbox", "vmware", "vbox",
        )
        if (values.any { value -> indicators.any { indicator -> value.contains(indicator) } }) {
            return result(SecurityThreatType.EMULATOR, Msg.EMULATOR)
        }
        return null
    }

    private fun checkCustomRom(): SecurityIntegrityResult? {
        val tags = Build.TAGS.lowercase()
        val fingerprint = Build.FINGERPRINT.lowercase()
        if (tags.contains("test-keys") || fingerprint.contains("test-keys")) {
            return result(SecurityThreatType.CUSTOM_ROM, Msg.CUSTOM_ROM)
        }
        return null
    }

    private fun checkMockLocation(): SecurityIntegrityResult? {
        return try {
            val enabled = Settings.Secure.getInt(context.contentResolver, Settings.Secure.ALLOW_MOCK_LOCATION, 0) == 1
            if (enabled) result(SecurityThreatType.MOCK_LOCATION, Msg.MOCK_LOCATION) else null
        } catch (_: Exception) { null }
    }

    private fun checkInsecureNetwork(): SecurityIntegrityResult? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val net = cm.activeNetwork ?: return null
            val caps = cm.getNetworkCapabilities(net) ?: return null
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null
            val wm = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
            val ssid = (wm.connectionInfo.ssid ?: "").trim().replace("\"", "")
            if (ssid.isBlank() || ssid == "<unknown ssid>") {
                return result(SecurityThreatType.INSECURE_NETWORK, Msg.INSECURE_NETWORK)
            }
            null
        } catch (_: Exception) { null }
    }

    private fun checkCompromisedOs(): SecurityIntegrityResult? {
        if (Build.VERSION.PREVIEW_SDK_INT > 0) {
            return result(SecurityThreatType.COMPROMISED_OS, Msg.COMPROMISED_OS)
        }
        val type = Build.TYPE.lowercase()
        if (type.contains("eng")) {
            return result(SecurityThreatType.COMPROMISED_OS, Msg.COMPROMISED_OS)
        }
        return null
    }

    private object Msg {
        const val ROOTED =
            "This device is rooted and root access is active. For the safety of your bitcoin, run this app on a non-rooted device."
        const val JAILBROKEN =
            "This device is jailbroken. Running the app on a jailbroken device is not recommended."
        const val DEBUG_MODE =
            "Debug mode is enabled. Please run the published (release) version of this app."
        const val DEVELOPER_OPTIONS =
            "Developer options are enabled. You can turn them off in the device settings."
        const val UNKNOWN_SOURCE =
            "Installing apps from unknown sources is enabled. You can turn this off in the device security settings."
        const val EMULATOR =
            "An emulator is being used. Testnet builds are fine on an emulator; for a mainnet wallet use a real device."
        const val CUSTOM_ROM =
            "A custom ROM was detected. Custom ROMs may change the guarantees this app relies on."
        const val ADB_ENABLED =
            "USB debugging (ADB) is enabled. You can turn it off in the device settings."
        const val INSECURE_NETWORK =
            "An insecure network was detected. Avoid using public Wi-Fi networks."
        const val MOCK_LOCATION =
            "Mock location is enabled. You can turn it off in the device settings."
        const val COMPROMISED_OS =
            "The operating system appears to have been modified. The security of this device cannot be guaranteed."
    }
}
