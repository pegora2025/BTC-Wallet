package labs.pegora.btc_wallet.system

import android.app.ActivityManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.fragment.app.FragmentActivity
import labs.pegora.btc_wallet.generated.FilesApi
import labs.pegora.btc_wallet.generated.FlutterError

// کاربردهای فایل و ترمینال (بخش ۶): مسیر app files، کپی حساس به کلیپ‌برد، share، exit
// G1-رفع بن‌بست: هر مسیر callback را صدا می‌زند
class FilesApiImpl(private val activity: FragmentActivity) : FilesApi {

    override fun appFilesDir(callback: (Result<String>) -> Unit) {
        try {
            callback(Result.success(activity.filesDir.absolutePath))
        } catch (e: Exception) {
            callback(Result.failure(FlutterError("files_dir_error", e.message, null)))
        }
    }

    override fun markExcludedFromBackup(path: String, callback: (Result<Boolean>) -> Unit) {
        callback(Result.success(true))
    }

    override fun copySensitiveToClipboard(text: String, callback: (Result<Boolean>) -> Unit) {
        try {
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = ClipData.newPlainText("address", text)
            // F-05 fix: extras of a freshly created ClipData is null, so the
            // old ?.putBoolean was a silent no-op and copied content was never
            // flagged sensitive. A new Bundle must be built and assigned, so
            // Android 13+ hides the preview and marks the clip sensitive.
            clip.description.extras = Bundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
            cm.setPrimaryClip(clip)
            callback(Result.success(true))
        } catch (e: Exception) {
            callback(Result.failure(FlutterError("clipboard_error", e.message, null)))
        }
    }

    override fun shareText(text: String, callback: (Result<Boolean>) -> Unit) {
        try {
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, text)
            }
            activity.startActivity(Intent.createChooser(intent, null))
            callback(Result.success(true))
        } catch (e: Exception) {
            callback(Result.failure(FlutterError("share_error", e.message, null)))
        }
    }

    override fun exitApp(callback: (Result<Boolean>) -> Unit) {
        try {
            activity.finishAndRemoveTask()
            callback(Result.success(true))
        } catch (e: Exception) {
            callback(Result.failure(FlutterError("exit_error", e.message, null)))
        }
    }
}
