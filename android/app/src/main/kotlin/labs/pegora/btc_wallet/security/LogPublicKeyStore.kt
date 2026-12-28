package labs.pegora.btc_wallet.security

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

// تاریخچهٔ کلیدهای عمومی لاگ (log_pubkeys) — در SharedPreferences داخلی نگهداری می‌شود
// محتوا عمومی است (فقط کلید عمومی و نقش)، هیچ اسری ذخیره نمی‌شود
class LogPublicKeyStore(context: Context) {

    private val prefs = context.getSharedPreferences("log_pubkeys", Context.MODE_PRIVATE)

    fun add(keyId: String, role: String, publicKey: ByteArray, createdAtMs: Long) {
        val list = JSONArray(prefs.getString("keys", "[]"))
        list.put(JSONObject()
            .put("keyId", keyId)
            .put("role", role)
            .put("pub", android.util.Base64.encodeToString(publicKey, android.util.Base64.NO_WRAP))
            .put("createdAt", createdAtMs))
        prefs.edit().putString("keys", list.toString()).apply()
    }

    fun all(): List<Triple<String, String, ByteArray>> {
        val arr = JSONArray(prefs.getString("keys", "[]"))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            Triple(
                o.getString("keyId"),
                o.getString("role"),
                android.util.Base64.decode(o.getString("pub"), android.util.Base64.NO_WRAP)
            )
        }
    }

    fun find(keyId: String): ByteArray? = all().firstOrNull { it.first == keyId }?.third
}
