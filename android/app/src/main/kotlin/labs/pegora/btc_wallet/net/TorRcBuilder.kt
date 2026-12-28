package labs.pegora.btc_wallet.net

import java.util.Locale

// ساخت محتوای torrc (بخش ۱۰٫۱): فقط loopback، پورت تصادفی، DNS روی Tor، و کنترل bridge
object TorRcBuilder {

    data class Config(
        val dataDir: String,
        val socksPort: Int,
        val bridges: List<String>,
        val transportMethod: String, // none | obfs4 | snowflake | meek | manual
        val torEnabled: Boolean,
    )

    fun build(cfg: Config): String = buildString {
        appendLine("DataDirectory ${cfg.dataDir}")
        appendLine("SOCKSPort 127.0.0.1:${cfg.socksPort} IsolateSOCKSAuth")
        // F3-رفع: لاگ notice روی stdout تضمین می‌کند رشتهٔ خواننده bootstrap بگیرد
        appendLine("Log notice stdout")
        // DNS همیشه از Tor عبور می‌کند؛ اپ اسم سرور را محلی resolve نمی‌کند
        appendLine("AutomapHostsOnResolve 1")
        appendLine("MaxCircuitDirtiness 120")

        if (cfg.bridges.isNotEmpty()) {
            appendLine("UseBridges 1")
            cfg.bridges.forEach { appendLine("Bridge $it") }
            // ClientTransportPlugin از مسیر socks5 IPtProxy استفاده می‌کند (V-05 روی دستگاه تأیید می‌شود)
            transportPlugin(cfg.transportMethod)?.let { appendLine(it) }
        }
    }

    internal fun transportPlugin(method: String): String? = when (method.lowercase(Locale.US)) {
        "obfs4", "snowflake", "meek" -> "ClientTransportPlugin $method socks5 127.0.0.1:0"
        else -> null
    }

    fun freePort(): Int = java.net.ServerSocket(0).use { it.localPort }
}
