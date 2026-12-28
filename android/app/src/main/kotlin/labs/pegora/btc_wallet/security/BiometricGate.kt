// android/app/src/main/kotlin/labs/pegora/btc_wallet/security/BiometricGate.kt
package labs.pegora.btc_wallet.security

import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity

// گیت احراز هویت با BiometricPrompt؛ در هر استفادهٔ کلید یک بار اجرا می‌شود (I-2)
// KEY-03: هرگاه CryptoObject داده شود، احراز به عملیات کریپتو مقید می‌شود؛
// محدودیت پلتفرم: CryptoObject فقط با BIOMETRIC_STRONG کار می‌کند (DEVICE_CREDENTIAL
// با CryptoObject از سمت اندروید ممنوع است)، پس در مسیرهای کریپتو فقط BIOMETRIC_STRONG
// درخواست می‌شود؛ مسیر credential تنها برای گیت غیرکریپتو (AppLock) مجاز است
class BiometricGate(private val activity: FragmentActivity) {

    fun withAuth(
        reason: String,
        cryptoObject: BiometricPrompt.CryptoObject? = null,
        onReady: (BiometricPrompt.CryptoObject?) -> Unit,
        onError: (code: String) -> Unit
    ) {
        val authTypes = if (cryptoObject != null) {
            androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
        } else if (AuthPolicy.canUseDeviceCredential(activity)) {
            androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG or
                androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
        }

        val usesCredential = cryptoObject == null && AuthPolicy.canUseDeviceCredential(activity)
        val builder = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Peg BTC Wallet")
            .setSubtitle(reason)
            .setAllowedAuthenticators(authTypes)
        // قوانین BiometricPrompt: بدون DEVICE_CREDENTIAL، negative text اجباری است
        // (IllegalArgumentException: negative text must be set and non-empty)؛
        // با DEVICE_CREDENTIAL، ست‌کردن negative text ممنوع است
        if (!usesCredential) {
            builder.setNegativeButtonText("Cancel")
        }
        val info = builder.build()

        val prompt = BiometricPrompt(activity, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onReady(result.cryptoObject)
            }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onError("AUTH_ERROR_$errorCode")
            }
        })
        try {
            // هر خطای شروع prompt (مثلاً activity آماده نیست) باید به onError برسد
            if (cryptoObject != null) {
                prompt.authenticate(info, cryptoObject)
            } else {
                prompt.authenticate(info)
            }
        } catch (e: Exception) {
            onError("AUTH_START_FAILED")
        }
    }
}
