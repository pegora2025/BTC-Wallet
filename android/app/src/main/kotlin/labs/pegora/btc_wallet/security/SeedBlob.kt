package labs.pegora.btc_wallet.security

import java.nio.ByteBuffer
import java.security.MessageDigest

// کدک blob بذر (بخش ۷٫۴): نسخه | wallet_id(۱۶) | len(۲) | میزانه | len(۲) | passphrase
// memory layout متن‌باز حاوی شناسهٔ کیف‌پول است تا پس از رمزگشایی تطبیق داده شود
object SeedBlobCodec {

    const val VERSION = 1
    const val WALLET_ID_LEN = 16

    data class Plain(val walletId: String, val mnemonic: ByteArray, val passphrase: ByteArray?)

    fun encode(walletIdBytes: ByteArray, mnemonic: ByteArray, passphrase: ByteArray?): ByteArray {
        val buf = ByteBuffer.allocate(1 + WALLET_ID_LEN + 2 + mnemonic.size + 2 + (passphrase?.size ?: 0))
        buf.put(VERSION.toByte())
        buf.put(walletIdBytes)
        buf.putShort(memonicLen(mnemonic))
        buf.put(mnemonic)
        buf.putShort(memonicLen(passphrase ?: ByteArray(0)))
        if (passphrase != null) buf.put(passphrase)
        return buf.array()
    }

    fun decode(data: ByteArray): Plain {
        val buf = ByteBuffer.wrap(data)
        require(buf.get().toInt() == VERSION) { "unsupported blob version" }
        val walletId = ByteArray(WALLET_ID_LEN).also { buf.get(it) }
        val mnemonic = ByteArray(buf.short.toInt()).also { buf.get(it) }
        val passphrase = ByteArray(buf.short.toInt()).also { buf.get(it) }
        return Plain(hex(walletId), mnemonic, if (passphrase.isEmpty()) null else passphrase)
    }

    fun walletIdToBytes(walletId: String): ByteArray =
        ByteArray(WALLET_ID_LEN) { i -> walletId.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    // مقایسه در زمان ثابت (بخش ۷٫۷)
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun wipe(a: ByteArray?) { a?.fill(0) }

    private fun memonicLen(a: ByteArray): Short = a.size.toShort()
}
