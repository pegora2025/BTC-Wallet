package labs.pegora.btc_wallet.net

import labs.pegora.btc_wallet.generated.SignatureVerifierApi
import labs.pegora.btc_wallet.generated.FlutterError
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

// تأیید Ed25519 برای فایل‌های امضاشدهٔ میزبان استاتیک (بخش ۱۰٫۵) — کلیدهای عمومی درون برنامه جاسازی شده‌اند
class SignatureVerifierApiImpl : SignatureVerifierApi {
    override fun verifyEd25519(publicKeyBytes: ByteArray, messageBytes: ByteArray, signatureBytes: ByteArray, callback: (Result<Boolean>) -> Unit) {
        callback(runCatching {
            val params = Ed25519PublicKeyParameters(publicKeyBytes, 0)
            val signer = Ed25519Signer()
            signer.init(false, params) // false = حالت تأیید
            signer.update(messageBytes, 0, messageBytes.size)
            signer.verifySignature(signatureBytes)
        })
    }
}
