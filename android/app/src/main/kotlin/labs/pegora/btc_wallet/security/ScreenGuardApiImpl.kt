package labs.pegora.btc_wallet.security

import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import labs.pegora.btc_wallet.generated.FlutterError
import labs.pegora.btc_wallet.generated.ScreenGuardApi

// ScreenGuard (بخش ۱۴): FLAG_SECURE روی کل اپ؛ بلور در switcher روی iOS در Swift همان‌مفهوم انجام می‌شود
// G1-رفع بن‌بست: هر مسیر callback را صدا می‌زند
class ScreenGuardApiImpl(private val activity: FragmentActivity) : ScreenGuardApi {

    override fun setSecure(on: Boolean, callback: (Result<Boolean>) -> Unit) {
        try {
            activity.runOnUiThread {
                try {
                    if (on) activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    else activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    callback(Result.success(true))
                } catch (e: Exception) {
                    callback(Result.failure(FlutterError("screen_guard_error", e.message, null)))
                }
            }
        } catch (e: Exception) {
            callback(Result.failure(FlutterError("screen_guard_setup", e.message, null)))
        }
    }

    override fun setBlurInSwitcher(on: Boolean, callback: (Result<Boolean>) -> Unit) {
        // اندروید با FLAG_SECURE همان جلوگیری از thumbnail می‌کند؛ در حالت جدا مجزا معنا ندارد
        setSecure(on, callback)
    }
}
