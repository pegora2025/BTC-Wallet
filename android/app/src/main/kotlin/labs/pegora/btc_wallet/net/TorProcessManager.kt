// android/app/src/main/kotlin/labs/pegora/btc_wallet/net/TorProcessManager.kt
package labs.pegora.btc_wallet.net

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.io.File
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

// مدیریت فرایند خود tor (بخش ۱۰٫۱): شروع در زمان نیاز، توقف در background، وضعیت broadcast به Flutter
// تنها توکلی‌ها loopback socket ها و process daemon داخلی‌اند — Service یا background work اضافه نمی‌شود
// Wave 2 (درخواست مالک): بافر حلقهٔ لاگ خام tor (بدون اسرار) برای عیب‌یابی دقیق اتصال
class TorProcessManager(private val context: Context) {

    private var process: Process? = null

    // F2: همهٔ status callbackها باید روی Main Thread اجرا شوند (الزام Pigeon)
    private val mainHandler = Handler(Looper.getMainLooper())

    // Wave 2: لاگ تشخیصی — آخرین ۱۲۰ خط خروجی tor + رویدادهای چرخهٔ حیات
    private data class LogEntry(val at: Long, val line: String)

    private val logBuffer = ArrayDeque<LogEntry>()

    // Retention window: two hours. Keep in sync with TorLogRetention.maxAge in Dart.
    private val logRetentionTwoHoursMs = 2 * 60 * 60 * 1000L

    // Ring buffer cap: large enough to keep a whole two hour window of lines.
    private val logBufferMaxLines = 1000
    private val logLock = Any()

    // Thread safe formatter (java.time needs API 26, minSdk is 28).
    private val logTimestampFormatter: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault())

    private fun appendLog(line: String) {
        synchronized(logLock) {
            val now = System.currentTimeMillis()
            val ts = logTimestampFormatter.format(Instant.ofEpochMilli(now))
            while (logBuffer.isNotEmpty() && now - logBuffer.first().at > logRetentionTwoHoursMs) {
                logBuffer.removeFirst()
            }
            logBuffer.addLast(LogEntry(now, "[$ts] $line"))
            while (logBuffer.size > logBufferMaxLines) logBuffer.removeFirst()
        }
    }

    fun recentLogs(): List<String> = synchronized(logLock) {
        val now = System.currentTimeMillis()
        while (logBuffer.isNotEmpty() && now - logBuffer.first().at > logRetentionTwoHoursMs) {
            logBuffer.removeFirst()
        }
        logBuffer.map { it.line }
    }

    private fun emit(s: String, onStatus: (String) -> Unit) {
        mainHandler.post { onStatus(s) }
    }
    @Volatile private var currentStatus = "stopped"

    // F-14 fix: آخرین status callback نگه داشته می‌شود تا stop() هم بتواند وضعیت را به Dart اطلاع دهد
    @Volatile private var lastStatusCallback: ((String) -> Unit)? = null

    val status: String
        get() = currentStatus

    // socksPort از torrc فعلی به‌دست می‌آید (BSD port، تصادفی در زمان شروع تعیین می‌شود)
    fun start(torRc: String, socksPort: Int, onStatus: (String) -> Unit) {
        lastStatusCallback = onStatus
        if (process != null || currentStatus == "ready") { emit(currentStatus, onStatus); return }
        appendLog("tor start requested (socksPort=$socksPort)")
        val dataDir = File(context.filesDir, "tor").apply { mkdirs() }
        // جلوگیری از بکاپ گرفتن وضعیت Tor (بخش ۱۲): meta exclusion توسط فیزیک تمام‌منطقه انجام می‌شود
        val torRcFile = File(dataDir, "torrc").apply { writeText(torRc) }
        val torBinary = findTorBinary() ?: run {
            currentStatus = "failed"
            appendLog("tor binary NOT FOUND in nativeLibraryDir")
            emit("failed", onStatus)
            return
        }

        status("bootstrapping", onStatus)
        appendLog("launching ${torBinary.name} with torrc (${torRcFile.length()} bytes)")
        val pb = ProcessBuilder(torBinary.absolutePath, "-f", torRcFile.absolutePath)
        process = pb.directory(dataDir).redirectErrorStream(true).start()

        // NET-05: watchdog بوت‌استرپ — اگر پس از ۱۲۰ ثانیه ready نشد، error و kill (بخش ۱۰٫۱)
        Thread {
            try {
                Thread.sleep(120_000)
                if (currentStatus != "ready" && process != null) {
                    currentStatus = "failed"
                    appendLog("watchdog: bootstrap timed out after 120s -> killing process")
                    emit("failed", onStatus)
                    process?.destroy()
                }
            } catch (_: InterruptedException) { }
        }.apply { isDaemon = true }.start()

        Thread {
            try {
                process!!.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        // Wave 2: همهٔ خطوط خام tor برای تشخیص ثبت می‌شوند (نویز سبک فیلتر شد)
                        if (line.isNotBlank()) appendLog(line.take(300))
                        val s = parseStatus(line) ?: return@forEach
                        currentStatus = s
                        appendLog("status -> $s")
                        emit(s, onStatus)
                    }
                }
            } catch (_: Exception) {
                // پرش تغییر ورودی مورد پذیرش را فعال نمی‌کند
            }
            // F-14 fix: خروجِ فرایند پس از ready نیز یک کرش است — قبلاً وضعیت
            // روی ready می‌ماند و start() دیگر هرگز اجرا نمی‌شد. حالا هر خروجی
            // که deliberate stop نباشد → failed + اطلاع به Dart + آزادسازی handle
            // تا شروع دوباره ممکن باشد.
            if (currentStatus != "stopped") {
                val crashedAfterReady = currentStatus == "ready"
                currentStatus = "failed"
                appendLog(
                    if (crashedAfterReady) "tor process exited AFTER ready (crash) -> failed"
                    else "tor process exited unexpectedly while not ready -> failed"
                )
                emit("failed", onStatus)
                process = null
            }
        }.apply { isDaemon = true }.start()
    }

    fun stop() {
        appendLog("tor stop requested")
        // F-14 fix: وضعیت باید «قبل» از destroy مقدار stopped بگیرد تا نخ
        // خوانندهٔ خروجی، توقفِ عمدی را کرش تشخیص ندهد؛ سپس تغییر وضعیت به
        // Dart از طریق callback ذخیره‌شده اطلاع داده می‌شود.
        currentStatus = "stopped"
        process?.destroy()
        process = null
        lastStatusCallback?.let { emit("stopped", it) }
    }

    // خطای بوت‌استرپ (timeout) در لایهٔ Dart/HostApi بعد از ۱۲۰ ثانیهٔ AppPolicy کشف می‌شود
    internal fun parseStatus(line: String): String? {
        // NET-05: درصد بوت‌استرپ استخراج و به‌عنوان payload فرستاده می‌شود (مثلاً bootstrapping:45)
        Regex("Bootstrapped (\\d+)%").find(line)?.let { m ->
            val pct = m.groupValues[1]
            return if (pct == "100") "ready" else "bootstrapping:$pct"
        }
        return when {
            line.contains("Cannot open") || line.contains("Failed to bind") -> "failed"
            else -> null
        }
    }

    private fun status(s: String, onStatus: (String) -> Unit) {
        currentStatus = s
        appendLog("status -> $s")
        emit(s, onStatus)
    }

    private fun findTorBinary(): File? {
        // tor-android: libtor.so در nativeLibraryDir قرار دارد و قابل اجراست
        val f = File(context.applicationInfo.nativeLibraryDir, "libtor.so")
        return f.takeIf { it.exists() }
    }
}
