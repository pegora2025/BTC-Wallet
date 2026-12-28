package labs.pegora.btc_wallet.net

import android.content.Context
import labs.pegora.btc_wallet.generated.SocksEndpointResult
import labs.pegora.btc_wallet.generated.TorConfigInput
import labs.pegora.btc_wallet.generated.TorHostApi
import java.io.File
import java.security.SecureRandom

// پل TorHost (بخش ۶): فقط چرخهٔ حیات، وضعیت و credential ایزوله — هیچ منطق sync در آن نیست
// credential ارسالی per-launch از app random آمدهٔ و هیچ‌وقت persist نمی‌شود (بخش ۱۰٫۱)
class TorHostApiImpl(
    private val context: Context,
    // NET-01: تغییر وضعیت bootstrap به Dart فرستاده می‌شود (starting/ready/error)
    private val statusSink: (String) -> Unit,
) : TorHostApi {

    private val manager = TorProcessManager(context)
    private val random = SecureRandom()
    private val sessionSecret = ByteArray(16).also(random::nextBytes)

    private var username: String = ""
    private var password: String = ""
    private var socksPort: Int = 0

    override fun start(config: TorConfigInput, callback: (Result<SocksEndpointResult>) -> Unit) {
        callback(runCatching {
            if (!config.useTor) {
                // TOR خاموش (W-NOTOR تأییدشده): SOCKS نیست؛ لایهٔ Dart مستقیم اتصال می‌کند
                return@runCatching SocksEndpointResult("direct", 0L, "", "")
            }
            socksPort = TorRcBuilder.freePort()
            username = newToken()
            password = newToken()
            val rc = TorRcBuilder.build(
                TorRcBuilder.Config(
                    dataDir = File(context.filesDir, "tor").absolutePath,
                    socksPort = socksPort,
                    bridges = config.bridgeLines.filterNotNull(),
                    transportMethod = config.transport.name,
                    torEnabled = true,
                )
            )
            manager.start(rc, socksPort) { s -> statusSink(s) }
            SocksEndpointResult("127.0.0.1", socksPort.toLong(), username, password)
        })
    }

    override fun stop(callback: (Result<Boolean>) -> Unit) {
        manager.stop()
        callback(Result.success(true))
    }

    override fun status(callback: (Result<String>) -> Unit) =
        callback(Result.success(manager.status))

    // Wave 2 (درخواست مالک): لاگ خام آخرین تلاش اتصال Tor برای نمایش در Tor & bridges
    override fun latestLogs(callback: (Result<List<String?>>) -> Unit) {
        callback(Result.success(manager.recentLogs().map { it }))
    }

    override fun socksEndpoint(callback: (Result<SocksEndpointResult>) -> Unit) {
        callback(Result.success(
            SocksEndpointResult("127.0.0.1", socksPort.toLong(), username, password)
        ))
    }

    override fun newIsolationCredentials(label: String, callback: (Result<SocksEndpointResult>) -> Unit) {
        // Tor مدارهای جدا را با جفت username/password مشتق از label جدا می‌کند (بخش ۱۰٫۱)
        val derived = hashWithSecret(label)
        callback(Result.success(SocksEndpointResult("127.0.0.1", socksPort.toLong(), derived.take(16), derived.takeLast(16))))
    }

    private fun newToken(): String = ByteArray(16).let { random.nextBytes(it); it.toHex() }

    private fun hashWithSecret(label: String): String {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(sessionSecret, "HmacSHA256"))
        return mac.doFinal(label.toByteArray()).toHex()
    }

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
}
