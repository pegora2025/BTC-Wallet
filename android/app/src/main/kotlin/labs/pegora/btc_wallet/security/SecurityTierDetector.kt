// android/app/src/main/kotlin/labs/pegora/btc_wallet/security/SecurityTierDetector.kt
package labs.pegora.btc_wallet.security

import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import labs.pegora.btc_wallet.generated.SecurityLevel
import java.security.KeyStore
import java.security.Key
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.KeyGenerator

// ????? ????? ?????? (??? ???): StrongBox > TEE > software(blocked > hardware reality)
// ?? ???? ???? ??????? ?? Keystore ? ?????? KeyInfo ????? ??????
// ??????????? ???? (DECISIONS.md SEC-TIER-HW): StrongBox? ?? ????? TEE
// DIAG: ?? ???? ?? trace ?????????? ??????? (???? ?????) ?? ??? ???? UNAVAILABLE
// ??? ?????? ?? ???? securityTierDiagnostics() ???? ?????? ????
object SecurityTierDetector {

    private const val PROBE_KEY = "app.tierprobe.v1"

    @Volatile
    var lastTrace: String = ""
        private set

    // ???? ??? ????????? fallback ?? StrongBox ?? TEE (???? ?????????)
    private var fallbackLog: String = ""

    // The probe creates Keystore keys, so it must not run on the platform thread
    // (Pigeon dispatches host handlers there). One worker thread per process.
    private val probeExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "security-tier-probe").apply { isDaemon = true }
    }

    // The generated Pigeon wrapper replies on the calling thread, so a reply
    // produced by a worker is posted back to the main thread explicitly.
    private val mainHandler = Handler(Looper.getMainLooper())

    private val detectionLock = Any()

    @Volatile
    private var pendingDetection: CompletableFuture<SecurityLevel>? = null

    // Runs the probe off the platform thread and caches the result: the probe key
    // does not change, so the probe runs only once per process. The callback is
    // invoked on the main thread, like every other Pigeon reply.
    fun detectAsync(context: Context, callback: (Result<SecurityLevel>) -> Unit) {
        val detection = detection(context)
        detection.whenComplete { level, error ->
            val result: Result<SecurityLevel> = if (error != null) {
                Result.failure(error)
            } else {
                Result.success(level ?: SecurityLevel.UNAVAILABLE)
            }
            mainHandler.post { callback(result) }
        }
    }

    private fun detection(context: Context): CompletableFuture<SecurityLevel> {
        pendingDetection?.let { return it }
        synchronized(detectionLock) {
            pendingDetection?.let { return it }
            val future = CompletableFuture<SecurityLevel>()
            pendingDetection = future
            try {
                probeExecutor.execute {
                    try {
                        future.complete(detect(context))
                    } catch (t: Throwable) {
                        future.completeExceptionally(t)
                    }
                }
            } catch (t: Throwable) {
                pendingDetection = null
                future.completeExceptionally(t)
            }
            return future
        }
    }

    private fun detect(context: Context): SecurityLevel {
        val trace = StringBuilder()
        try {
            trace.append("api=").append(Build.VERSION.SDK_INT)

            // ??????????? ???? (2026-10-22): StrongBox? ?? ????? TEE — ???? ??????? ????
            // ?? ?? ??? ????? ??? ????? getKey ????? null ??????????? ? ????? UNAVAILABLE ??????
            val strongBoxCreated = tryCreate(strongBox = true, trace)
            if (!strongBoxCreated) {
                tryCreate(strongBox = false, trace)
            }
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = ks.getKey(PROBE_KEY, null) as? SecretKey
            if (key == null) {
                trace.append("; probe_key=MISSING")
                lastTrace = trace.toString()
                return SecurityLevel.UNAVAILABLE
            }
            trace.append("; probe_key=PRESENT")

            val info = keyInfoOf(key)

            val level = when {
                Build.VERSION.SDK_INT >= 31 -> when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> {
                        trace.append("; level=STRONGBOX(api31+)")
                        SecurityLevel.STRONG_BOX
                    }
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> {
                        trace.append("; level=TEE(api31+)")
                        SecurityLevel.TEE
                    }
                    else -> {
                        trace.append("; level=SOFTWARE(api31+)")
                        SecurityLevel.SOFTWARE
                    }
                }
                strongBoxCreated -> {
                    trace.append("; level=STRONGBOX(legacy)")
                    SecurityLevel.STRONG_BOX
                }
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware -> {
                    trace.append("; level=TEE(insideSecureHw=true)")
                    SecurityLevel.TEE
                }
                else -> {
                    trace.append("; level=SOFTWARE(insideSecureHw=false)")
                    SecurityLevel.SOFTWARE
                }
            }
            lastTrace = trace.toString()
            // ????? ???? ??? fallback ?? trace ????? ??? ???? ????? ????
            if (fallbackLog.isNotEmpty()) {
                lastTrace += "; " + fallbackLog
            }
            return level
        } catch (e: Exception) {
            trace.append("; exception=").append(e.javaClass.simpleName)
                .append(":").append(e.message ?: "")
            lastTrace = trace.toString()
            return SecurityLevel.UNAVAILABLE
        }
    }

    // ??? ?????? fallback ?? StrongBox ?? TEE ???? ????? ?? securityTierDiagnostics
    fun recordFallback(message: String) {
        fallbackLog = message
    }

    // ??????? KeyInfo ?? ?????? ????: ????????? ??? ????? provider ??? ??????? ???.
    // ??????? ?????? (AES) ? SecretKeyFactory? ??????? ???????? (EC/RSA) ? KeyFactory.
    // ????? ????: SecretKeyFactory.getInstance("AndroidKeyStore") ???? ???????? ?? ???
    // "AndroidKeyStore" ??????? ????? ? NoSuchAlgorithmException (??? API 34)
    private fun keyInfoOf(key: Key): KeyInfo {
        return if (key is SecretKey) {
            SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        } else {
            java.security.KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        }
    }

    private fun tryCreate(strongBox: Boolean, trace: StringBuilder): Boolean {
        return try {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(PROBE_KEY, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
            if (strongBox && Build.VERSION.SDK_INT >= 28) {
                spec.setIsStrongBoxBacked(true)
            }
            kg.init(spec.build())
            kg.generateKey()
            trace.append("; tryCreate(strongBox=").append(strongBox).append(")=OK")
            strongBox
        } catch (e: StrongBoxUnavailableException) {
            trace.append("; tryCreate(strongBox=").append(strongBox)
                .append(")=StrongBoxUnavailable")
            false
        } catch (e: Exception) {
            trace.append("; tryCreate(strongBox=").append(strongBox)
                .append(")=FAIL ").append(e.javaClass.simpleName)
                .append(":").append(e.message ?: "")
            false
        }
    }
}
