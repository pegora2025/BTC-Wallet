package labs.pegora.btc_wallet.security

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import androidx.biometric.BiometricManager

// سیاست احراز هویت اندروید (auth_policy_android، بخش ۷٫۱):
// API 30+: BIOMETRIC_STRONG یا DEVICE_CREDENTIAL به‌صورت per-use
// API 28-29: فقط بیومتریک ثبت‌شده (کلید کریپتو تا هر استفاده قفل است)
object AuthPolicy {

    fun hasSecureLockScreen(context: Context): Boolean {
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        return km.isDeviceSecure
    }

    // آیا دستگاه قادر به احراز per-use با کریپتوست؟
    fun canUseBiometrics(context: Context): Boolean {
        val bm = BiometricManager.from(context)
        return if (Build.VERSION.SDK_INT >= 30) {
            bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL) == BiometricManager.BIOMETRIC_SUCCESS
        } else {
            @Suppress("DEPRECATION")
            bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
        }
    }

    fun canUseDeviceCredential(context: Context): Boolean {
        // پشتیبانی per-use از credential دستگاه فقط از API 30 قابل اعمال است (D31)
        if (Build.VERSION.SDK_INT < 30) return false
        val bm = BiometricManager.from(context)
        return bm.canAuthenticate(BiometricManager.Authenticators.DEVICE_CREDENTIAL) == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun supportsStrongBox(context: Context): Boolean =
        context.packageManager.hasSystemFeature("android.hardware.strongbox_keystore")
}
