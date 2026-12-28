package labs.pegora.btc_wallet.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import labs.pegora.btc_wallet.generated.FlutterError
import labs.pegora.btc_wallet.generated.LogPublicKeyInfo
import labs.pegora.btc_wallet.generated.LogSignerApi
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

// پیاده‌سازی LogSigner اندروید (بخش ۱۳، جدول کلیدها):
// - app.logsign.v1: بدون احراز هویت، برای امضای رویدادهای معمول
// - app.logadmin.vN: احراز در هر استفاده، برای redaction/reset؛ با invalidation چرخش می‌کند
class LogSignerApiImpl(private val activity: FragmentActivity) : LogSignerApi {

    private val ks by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }
    private val store by lazy { LogPublicKeyStore(activity.applicationContext) }

    // KEY-12: نسخهٔ کلید ادمین بین ری‌استارت‌ها پایدار می‌ماند (گزارش B: فقط در حافظه بود)
    private val prefs = activity.applicationContext.getSharedPreferences("log_admin", Context.MODE_PRIVATE)
    private var adminVersion: Int
        get() = prefs.getInt("logadmin_version", 1)
        set(value) = prefs.edit().putInt("logadmin_version", value).apply()
    private val gate = BiometricGate(activity)

    override fun signDigest(digest: ByteArray, callback: (Result<ByteArray>) -> Unit) {
        callback(runCatching {
            val key = getOrCreate(SIGN_KEY_ALIAS, authenticated = false)
            signWith(key, digest)
        })
    }

    override fun adminSignDigest(digest: ByteArray, callback: (Result<ByteArray>) -> Unit) {
        try {
            // KEY-03: امضای ادمین نیز مقید به CryptoObject (Signature) است — هر API از ۲۸
            val adminAlias = currentAdminAlias()
            val signature = Signature.getInstance("SHA256withECDSA")
            signature.initSign(getOrCreate(adminAlias, authenticated = true))
            gate.withAuth(
                "Authorize log administration",
                cryptoObject = BiometricPrompt.CryptoObject(signature),
                onReady = { crypto ->
                    callback(runCatching {
                        val sig = crypto?.signature ?: error("crypto_object_missing")
                        sig.update(digest)
                        sig.sign()
                    })
                },
                onError = { code -> callback(Result.failure(FlutterError(code, "Authentication failed", null))) },
            )
        } catch (e: Exception) {
            callback(Result.failure(FlutterError(e.javaClass.simpleName, e.message, null)))
        }
    }

    override fun publicKeys(callback: (Result<List<LogPublicKeyInfo?>>) -> Unit) {
        callback(Result.success(store.all().map { (keyId, role, pub) ->
            LogPublicKeyInfo(keyId, role, pub, System.currentTimeMillis())
        }))
    }

    override fun rotateAdminKey(callback: (Result<String>) -> Unit) {
        runCatching {
            ks.deleteEntry(currentAdminAlias())
            adminVersion += 1
            val newAlias = currentAdminAlias()
            getOrCreate(newAlias, authenticated = true)
            registerPublic(newAlias, "log_admin")
            newAlias
        }.let(callback)
    }

    override fun verifyDigest(digest: ByteArray, signature: ByteArray, keyId: String, callback: (Result<Boolean>) -> Unit) {
        callback(runCatching {
            val pub = store.find(keyId) ?: return@runCatching false
            val kf = java.security.KeyFactory.getInstance("EC")
            val spec = java.security.spec.X509EncodedKeySpec(pub)
            val publicKey = kf.generatePublic(spec)
            Signature.getInstance("SHA256withECDSA").apply { initVerify(publicKey); update(digest) }.verify(signature)
        })
    }

    private fun getOrCreate(alias: String, authenticated: Boolean): PrivateKey {
        if (ks.containsAlias(alias)) return ks.getKey(alias, null) as PrivateKey
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
        if (authenticated) {
            builder.setUserAuthenticationRequired(true)
            // قانون D54: تغییر ثبت بیومتریک نباید کلید ادمین لاگ را باطل کند — هر API از ۲۸
            if (Build.VERSION.SDK_INT >= 28) {
                builder.setInvalidatedByBiometricEnrollment(false)
            }
            if (Build.VERSION.SDK_INT >= 30) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
        registerPublic(alias, if (authenticated) "log_admin" else "log")
        return ks.getKey(alias, null) as PrivateKey
    }

    private fun signWith(key: PrivateKey, digest: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").apply { initSign(key); update(digest) }.sign()

    private fun registerPublic(alias: String, role: String) {
        val pub = ks.getCertificate(alias).publicKey.encoded
        store.add(alias, role, pub, System.currentTimeMillis())
    }

    private fun currentAdminAlias() = "app.logadmin.v$adminVersion"

    companion object {
        private const val SIGN_KEY_ALIAS = "app.logsign.v1"
    }
}
