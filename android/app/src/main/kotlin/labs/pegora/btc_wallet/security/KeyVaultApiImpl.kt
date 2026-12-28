// android/app/src/main/kotlin/labs/pegora/btc_wallet/security/KeyVaultApiImpl.kt
package labs.pegora.btc_wallet.security

import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import labs.pegora.btc_wallet.generated.AuthCapabilityResult
import labs.pegora.btc_wallet.generated.FlutterError
import labs.pegora.btc_wallet.generated.KeyVaultApi
import labs.pegora.btc_wallet.generated.SecurityLevel
import labs.pegora.btc_wallet.generated.SeedMaterialResult
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// پیاده‌سازی KeyVault اندروید (بخش ۷٫۳): AES-256-GCM در Keystore، StrongBox با fallback به TEE
// اسرار فقط در حافظهٔ نیتیو پردازش می‌شوند؛ هیچ کلید/seed در لاگ، فایل یا کلیپ‌برد نمی‌رود
class KeyVaultApiImpl(private val activity: FragmentActivity) : KeyVaultApi {

    private val context: Context get() = activity.applicationContext
    private val ks by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }
    private val gate = BiometricGate(activity)

    // The generated Pigeon wrapper replies on the calling thread, so a reply
    // produced by a worker is posted back to the main thread explicitly.
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun keyExists(callback: (Result<Boolean>) -> Unit) {
        callback(Result.success(ks.containsAlias(SEED_KEY_ALIAS)))
    }

    override fun isInvalidated(callback: (Result<Boolean>) -> Unit) {
        callback(Result.success(runCatching {
            if (!ks.containsAlias(SEED_KEY_ALIAS)) return@runCatching true
            val key = ks.getKey(SEED_KEY_ALIAS, null) as SecretKey
            Cipher.getInstance("AES/GCM/NoPadding").init(Cipher.ENCRYPT_MODE, key)
            false
        }.getOrElse { it is KeyPermanentlyInvalidatedException }))
    }

    override fun securityLevel(callback: (Result<SecurityLevel>) -> Unit) {
        SecurityTierDetector.detectAsync(context, callback)
    }

    // Wave 2 (تصمیم مالک 2026-10-23): secret رمزگذاری دیتابیس SQLCipher —
    // کلید AES-GCM در Keystore «بدون نیاز به احراز» (بازشدن دیتابیس در استارت اپ)
    // + ciphertext ۳۲بایتی در filesDir؛ کلید غیرقابل‌خروج → اتصال به دستگاه
    // The Keystore key generation and the secret file I/O must not run on the
    // platform thread (Pigeon dispatches host handlers on the main thread), so
    // the work runs on a worker thread and the reply is sent back on main.
    override fun dbSecret(callback: (Result<String>) -> Unit) {
        ioExecutor.execute {
            val result = dbSecretOnWorker()
            mainHandler.post { callback(result) }
        }
    }

    private fun dbSecretOnWorker(): Result<String> {
        return runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            var key = ks.getKey(DB_SECRET_KEY_ALIAS, null) as? SecretKey
            if (key == null) {
                val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                val spec = KeyGenParameterSpec.Builder(
                    DB_SECRET_KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
                // رفع باگ استارتاپ (2026-10-24): init الزامی است — بدون آن generateKey
                // IllegalStateException: Not initialized می‌دهد و اپ باز نمی‌شود
                kg.init(spec)
                key = kg.generateKey()
            }
            val file = File(context.filesDir, "db_secret.bin")
            val secret: ByteArray
            if (file.exists()) {
                val data = file.readBytes()
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, 0, 12))
                secret = cipher.doFinal(data, 12, data.size - 12)
            } else {
                secret = ByteArray(32)
                java.security.SecureRandom().nextBytes(secret)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, key)
                val iv = cipher.iv
                val ct = cipher.doFinal(secret)
                file.writeBytes(iv + ct)
            }
            secret.joinToString("") { "%02x".format(it) }
        }
    }

    // DIAG: گزارش گام‌به‌گام آخرین تشخیص (StrongBox/TEE تلاش‌ها + استثناها) — بدون اسرار
    override fun securityTierDiagnostics(callback: (Result<String>) -> Unit) {
        val trace = SecurityTierDetector.lastTrace
        if (trace.isNotEmpty()) {
            callback(Result.success(trace))
        } else {
            // هنوز تشخیصی اجرا نشده — همین حالا اجرا کن تا trace تازه باشد
            SecurityTierDetector.detectAsync(context) { result ->
                callback(result.map { it.name + " | " + SecurityTierDetector.lastTrace })
            }
        }
    }

    override fun authCapability(callback: (Result<AuthCapabilityResult>) -> Unit) {
        callback(Result.success(AuthCapabilityResult(
            hasSecureLockScreen = AuthPolicy.hasSecureLockScreen(context),
            canUseBiometrics = AuthPolicy.canUseBiometrics(context),
            canUseDeviceCredential = AuthPolicy.canUseDeviceCredential(context),
        )))
    }

    override fun ensureKey(callback: (Result<Boolean>) -> Unit) {
        if (ks.containsAlias(SEED_KEY_ALIAS)) { callback(Result.success(true)); return }
        callback(runCatching { createSeedKey(); true })
    }

    // مهروموم seed با احراز تازهٔ کاربر مقید به CryptoObject (بخش ۷٫۳، KEY-03)
    // KEY-07: wallet id به‌عنوان AAD به cipher داده می‌شود (علاوه بر حضور در plaintext)
    override fun sealSeed(walletId: String, mnemonicBytes: ByteArray, passphraseBytes: ByteArray?, callback: (Result<ByteArray>) -> Unit) {
        try {
            require(AuthPolicy.hasSecureLockScreen(context)) { "no_secure_lock_screen" }
            ensureKeyBlocking()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            // فقط init پیش از احراز مجاز است (برای ساخت CryptoObject)؛ هر عملیات keystore
            // (updateAAD/doFinal) باید بعد از تحویل auth token در onReady انجام شود وگرنه
            // KEY_USER_NOT_AUTHENTICATED (کلید per-use، عملیات پیش از احراز توکن ندارد)
            cipher.init(Cipher.ENCRYPT_MODE, ks.getKey(SEED_KEY_ALIAS, null) as SecretKey)
            gate.withAuth(
                "Encrypting your seed",
                cryptoObject = BiometricPrompt.CryptoObject(cipher),
                onReady = { crypto ->
                    callback(runCatching {
                        val authed = crypto?.cipher ?: error("crypto_object_missing")
                        authed.updateAAD(SeedBlobCodec.walletIdToBytes(walletId))
                        val plain = SeedBlobCodec.encode(SeedBlobCodec.walletIdToBytes(walletId), mnemonicBytes, passphraseBytes)
                        // IV بعد از doFinal خوانده می‌شود — روی keystore2 گاهی تا اولین
                        // عملیات تولیدشده در دسترس نیست (پیش‌گیری از NPE در دستگاه)
                        val ct = authed.doFinal(plain)
                        val iv = authed.iv ?: error("missing_iv")
                        SeedBlobCodec.wipe(plain)
                        iv + ct
                    })
                },
                onError = { code -> callback(Result.failure(FlutterError(code, "Authentication failed", null))) },
            )
        } catch (e: Exception) {
            callback(Result.failure(FlutterError(e.javaClass.simpleName, e.message, null)))
        }
    }

    override fun unsealForSigning(walletId: String, blob: ByteArray, passphraseBytes: ByteArray?, callback: (Result<SeedMaterialResult>) -> Unit) {
        authedDecode(walletId, blob, "Sign in with your phone", passphraseBytes, callback)
    }

    override fun revealPhrase(walletId: String, blob: ByteArray, callback: (Result<SeedMaterialResult>) -> Unit) {
        authedDecode(walletId, blob, "Reveal recovery phrase", null, callback)
    }

    override fun verifySeedWord(walletId: String, blob: ByteArray, wordIndex: Long, wordBytes: ByteArray, callback: (Result<Boolean>) -> Unit) {
        authedDecode(walletId, blob, "Confirm a recovery word", null) { result ->
            callback(result.mapCatching { plain ->
                val words = String(plain.mnemonicBytes, Charsets.US_ASCII).split(' ')
                val ok = wordIndex.toInt() in words.indices &&
                    SeedBlobCodec.constantTimeEquals(words[wordIndex.toInt()].toByteArray(Charsets.US_ASCII), wordBytes)
                SeedBlobCodec.wipe(plain.mnemonicBytes)
                plain.passphraseBytes?.let { SeedBlobCodec.wipe(it) }
                ok
            })
        }
    }

    override fun pickRandomWordIndex(wordCount: Long, callback: (Result<Long>) -> Unit) {
        callback(runCatching {
            require(wordCount > 0)
            SecureRandom().nextInt(wordCount.toInt()).toLong()
        })
    }

    override fun deleteKey(callback: (Result<Boolean>) -> Unit) {
        callback(runCatching { ks.deleteEntry(SEED_KEY_ALIAS); true })
    }

    // رمزگشایی مقید به CryptoObject (KEY-03): IV از سرِ blob خوانده می‌شود تا cipher
    // پیش از احراز init شود؛ AAD باید همان wallet id باشد (KEY-07)
    private fun authedDecode(walletId: String, blob: ByteArray, reason: String, passphraseBytes: ByteArray?, callback: (Result<SeedMaterialResult>) -> Unit) {
        try {
            require(blob.size > 12) { "blob_too_short" }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            // IV رمزگشایی از سرِ blob و در init ست می‌شود؛ AAD همان wallet id است (KEY-07)
            // ولی باید بعد از احراز آپدیت شود (همان قاعدهٔ KEY_USER_NOT_AUTHENTICATED)
            cipher.init(Cipher.DECRYPT_MODE, ks.getKey(SEED_KEY_ALIAS, null) as SecretKey, GCMParameterSpec(128, blob, 0, 12))
            gate.withAuth(
                reason,
                cryptoObject = BiometricPrompt.CryptoObject(cipher),
                onReady = { crypto ->
                    callback(runCatching {
                        val authed = crypto?.cipher ?: error("crypto_object_missing")
                        authed.updateAAD(SeedBlobCodec.walletIdToBytes(walletId))
                        val plain = authed.doFinal(blob, 12, blob.size - 12)
                        val parsed = SeedBlobCodec.decode(plain)
                        // Use user-provided passphrase at signing time if available;
                        // otherwise fall back to the passphrase stored in the blob.
                        val effectivePassphrase = passphraseBytes ?: parsed.passphrase
                        SeedBlobCodec.wipe(plain)
                        SeedMaterialResult(parsed.mnemonic, effectivePassphrase)
                    })
                },
                onError = { code -> callback(Result.failure(FlutterError(code, "Authentication failed", null))) },
            )
        } catch (e: Exception) {
            callback(Result.failure(FlutterError(e.javaClass.simpleName, e.message, null)))
        }
    }

    @Synchronized
    private fun ensureKeyBlocking() {
        if (!ks.containsAlias(SEED_KEY_ALIAS)) createSeedKey()
    }

    // ایجاد کلید SEED با اولویت StrongBox و fallback به TEE
    // سلسله‌مراتب امنیتی: StrongBox (Hardware-backed) > TEE (Trusted Execution Environment) > Software (blocked)
    // اگر StrongBox در دسترس نباشد، به‌صورت خودکار به TEE-backed Keystore fallback می‌شود
    // کلید در هر دو حالت در Android Keystore ذخیره می‌شود و از استخراج (export) مصون است
    private fun createSeedKey() {
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(SEED_KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            )
        }
        // قانون D54: تغییر ثبت بیومتریک (مثل Face ID جدید) نباید کلید را باطل کند — روی هر API از ۲۸ به بالا
        // کلید هنوز per-use احراز می‌شود؛ حذف کامل lock screen همچنان کلید را می‌کشد (بخش ۷٫۸)
        if (Build.VERSION.SDK_INT >= 28) {
            builder.setInvalidatedByBiometricEnrollment(false)
        }
        if (Build.VERSION.SDK_INT < 30) {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        // تلاش برای StrongBox (Hardware-backed Keystore)
        // اگر دستگاه StrongBox نداشته باشد، setIsStrongBoxBacked(true) باعث StrongBoxUnavailableException می‌شود
        // در آن صورت، catch block بی‌صدا ادامه می‌دهد و کلید به‌صورت TEE-backed ایجاد می‌شود
        var strongBoxAttempted = false
        var strongBoxSucceeded = false
        if (Build.VERSION.SDK_INT >= 28 && AuthPolicy.supportsStrongBox(context)) {
            strongBoxAttempted = true
            try {
                builder.setIsStrongBoxBacked(true)
                kg.init(builder.build())
                kg.generateKey()
                strongBoxSucceeded = true
            } catch (e: java.security.ProviderException) {
                // StrongBoxUnavailableException wrapping ProviderException
                // Log fallback for diagnostics
                SecurityTierDetector.recordFallback("StrongBox unavailable, falling back to TEE-backed Keystore")
            }
        }

        if (!strongBoxSucceeded) {
            // Fallback: TEE-backed Keystore (Trusted Execution Environment)
            // این مسیر زمانی اجرا می‌شود که:
            // 1. API < 28، یا
            // 2. دستگاه StrongBox نداشته باشد، یا
            // 3. StrongBoxUnavailableException رخ داده باشد
            kg.init(builder.build())
            kg.generateKey()
        }
    }

    companion object {
        private const val SEED_KEY_ALIAS = "app.seedkey.v1"
        private const val DB_SECRET_KEY_ALIAS = "app.dbsk.v1"

        // Keystore and file I/O never run on the platform thread; one shared
        // worker thread per process keeps the order of the secret operations.
        private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
            Thread(r, "keyvault-io").apply { isDaemon = true }
        }
    }
}
