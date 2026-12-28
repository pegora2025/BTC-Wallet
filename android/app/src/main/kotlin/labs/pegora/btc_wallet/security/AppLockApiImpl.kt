package labs.pegora.btc_wallet.security

import androidx.fragment.app.FragmentActivity
import labs.pegora.btc_wallet.generated.AppLockApi
import labs.pegora.btc_wallet.generated.FlutterError

// UI gate قفل اپ (بخش ۱۴): قوانین authenticator همان قوانین استفادهٔ کلید است (بخش ۷٫۱)
// هر خطای نیتیو باید حتماً به callback برسد — در غیر این صورت Dart برای همیشه منتظر می‌ماند
class AppLockApiImpl(private val activity: FragmentActivity) : AppLockApi {

    private val gate = BiometricGate(activity)

    override fun authenticate(reason: String, callback: (Result<Boolean>) -> Unit) {
        try {
            // اگر دستگاه اصلاً قفل صفحه ندارد، بیومتریک هیچ‌وقت ظاهر نمی‌شود؛
            // خطای دقیق برمی‌گردد تا UI هشدار no_lock_screen نشان دهد
            if (!AuthPolicy.hasSecureLockScreen(activity)) {
                callback(Result.failure(FlutterError("no_lock_screen", "No secure lock screen", null)))
                return
            }
            gate.withAuth(reason, onReady = {
                callback(Result.success(true))
            }, onError = { code ->
                callback(Result.failure(FlutterError(code, "Authentication failed", null)))
            })
        } catch (e: Exception) {
            // هر پرتاب نیتیو قبل از نمایش prompt → فرصت Dart هرگز نمی‌رسد مگر اینجا
            callback(Result.failure(FlutterError("auth_setup_failed", e.message ?: "auth setup failed", null)))
        }
    }
}
