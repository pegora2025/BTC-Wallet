package labs.pegora.btc_wallet

import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import labs.pegora.btc_wallet.generated.AppLockApi
import labs.pegora.btc_wallet.generated.KeyVaultApi
import labs.pegora.btc_wallet.generated.LogSignerApi
import labs.pegora.btc_wallet.generated.SignatureVerifierApi
import labs.pegora.btc_wallet.generated.ScreenGuardApi
import labs.pegora.btc_wallet.generated.TorHostApi
import labs.pegora.btc_wallet.generated.SecurityIntegrityApi
import labs.pegora.btc_wallet.net.SignatureVerifierApiImpl
import labs.pegora.btc_wallet.net.TorHostApiImpl
import labs.pegora.btc_wallet.security.AppLockApiImpl
import labs.pegora.btc_wallet.security.KeyVaultApiImpl
import labs.pegora.btc_wallet.security.LogSignerApiImpl
import labs.pegora.btc_wallet.security.ScreenGuardApiImpl
import labs.pegora.btc_wallet.security.SecurityIntegrityApiImpl
import labs.pegora.btc_wallet.system.FilesApiImpl
import labs.pegora.btc_wallet.generated.FilesApi

// ثبت پل‌های نیتیو (بخش ۶) — BiometricPrompt به FragmentActivity نیاز دارد (بخش ۷)
// تصمیم مالک (2026-10-22): اسپلش ویدیویی حذف شد — بدون splash اضافه
class MainActivity : FlutterFragmentActivity() {

    private var keyVault: KeyVaultApiImpl? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        val kv = KeyVaultApiImpl(this)
        keyVault = kv
        KeyVaultApi.setUp(messenger, kv)
        LogSignerApi.setUp(messenger, LogSignerApiImpl(this))
        AppLockApi.setUp(messenger, AppLockApiImpl(this))
        // NET-01: وضعیت Tor از طریق FlutterApi callback به Dart stream می‌رسد
        val torStatusCallback = labs.pegora.btc_wallet.generated.TorStatusCallbackApi(messenger)
        TorHostApi.setUp(messenger, TorHostApiImpl(this) { status ->
            torStatusCallback.onStatus(status) { }
        })
        SignatureVerifierApi.setUp(messenger, SignatureVerifierApiImpl())
        ScreenGuardApi.setUp(messenger, ScreenGuardApiImpl(this))
        FilesApi.setUp(messenger, FilesApiImpl(this))
        // KEY-09: یکیتیت security در اولین گام راه‌اندازی
        SecurityIntegrityApi.setUp(messenger, SecurityIntegrityApiImpl(this))
    }
}
