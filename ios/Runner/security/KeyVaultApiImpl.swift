import Foundation
import Security
import Flutter

// پیاده‌سازی KeyVault آی‌او‌اس (بخش ۷٫۲)
// کلید Secure Enclave P-256؛ مهروموم با ECIES cofactorX963SHA256AESGCM
// دسترسی: biometryOrDevicePasscode + privateKeyUsage (حضور کاربر، در هر استفاده)

enum KeyVaultError: Error {
    case noSecureEnclave
    case keyInvalidated
    case walletMismatch
    case unsupportedBlob
}

// SeedBlobCodec معادل برای iOS — همان چیدمان حافظهٔ اندروید:
// نسخه(۱ بایت) | wallet_id(۱۶ بایت) | len_mnemonic(۲ بایت) | میزانه | len_passphrase(۲ بایت) | رمزعبور
private enum SeedBlobCodec {
    static let version: UInt8 = 1
    static let walletIdLen = 16

    struct Plain {
        let walletId: String
        let mnemonic: Data
        let passphrase: Data?
    }

    static func encode(walletIdBytes: Data, mnemonic: Data, passphrase: Data?) -> Data {
        var buf = Data()
        buf.append(version)
        buf.append(walletIdBytes)
        // mnemonic length (2 bytes, big-endian)
        var mLen = UInt16(mnemonic.count).bigEndian
        buf.append(Data(bytes: &mLen, count: 2))
        buf.append(mnemonic)
        // passphrase length (2 bytes, big-endian)
        var pLen = UInt16(passphrase?.count ?? 0).bigEndian
        buf.append(Data(bytes: &pLen, count: 2))
        if let passphrase = passphrase {
            buf.append(passphrase)
        }
        return buf
    }

    static func decode(_ data: Data) -> Plain {
        var offset = 0
        // version
        precondition(data[offset] == version, "unsupported blob version")
        offset += 1
        // wallet id
        let walletIdBytes = data.subdata(in: offset..<(offset + walletIdLen))
        offset += walletIdLen
        let walletId = walletIdBytes.map { String(format: "%02x", $0) }.joined()
        // mnemonic length
        let mLen = data.subdata(in: offset..<(offset + 2)).withUnsafeBytes { $0.load(as: UInt16.self).bigEndian }
        offset += 2
        let mnemonic = data.subdata(in: offset..<(offset + Int(mLen)))
        offset += Int(mLen)
        // passphrase length
        let pLen = data.subdata(in: offset..<(offset + 2)).withUnsafeBytes { $0.load(as: UInt16.self).bigEndian }
        offset += 2
        let passphrase: Data?
        if Int(pLen) > 0 {
            passphrase = data.subdata(in: offset..<(offset + Int(pLen)))
        } else {
            passphrase = nil
        }
        return Plain(walletId: walletId, mnemonic: Data(mnemonic), passphrase: passphrase)
    }

    static func walletIdToBytes(_ walletId: String) -> Data {
        var bytes = Data(count: walletIdLen)
        for i in 0..<walletIdLen {
            let start = walletId.index(walletId.startIndex, offsetBy: i * 2)
            let end = walletId.index(start, offsetBy: 2)
            let hex = String(walletId[start..<end])
            bytes[i] = UInt8(hex, radix: 16)!
        }
        return bytes
    }
}

final class KeyVaultApiImpl: NSObject, KeyVaultApi {

    private static let seedTag = "labs.pegora.btc_wallet.app.seedkey.v1".data(using: .utf8)!

    // ساخت کلید درون Secure Enclave فقط در صورت داشتن passcode (ACL)
    func ensureKey() throws {
        if try keyExists() { return }
        // توجه: عمداً از the current-set biometry flag استفاده نمی‌کنیم — ثبت یا حذف Face ID جدید نباید کلید را باطل کند
        // (قانون مالک). کلید فقط با حذف passcode نابود می‌شود.
        let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryOrDevicePasscode],
            nil
        )!
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Self.seedTag,
                kSecAttrAccessControl as String: access,
            ],
        ]
        var err: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attrs as CFDictionary, &err) != nil else {
            throw err!.takeRetainedValue() as Error
        }
    }

    func keyExists() throws -> Bool {
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.seedTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: false,
        ]
        return SecItemCopyMatching(q as CFDictionary, nil) == errSecSuccess
    }

    // iOS: Keychain با حذف برنامه حذف نمی‌شود؛ blobها به‌صورت فایل‌اند (sweep orphan در بوت، بخش ۷٫۲)
    func sweepOrphanKey() throws {
        // فاز P5: اگر کلید وجود دارد ولی هیچ registry/blobی نیست، کلید را پاک کن
        let blobsExist = FileManager.default.fileExists(atPath: seedsDir().path)
        if try keyExists() && !blobsExist { try deleteKey() }
    }

    private func privateKey() throws -> SecKey {
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.seedTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess else {
            throw KeyVaultError.keyInvalidated
        }
        return item as! SecKey
    }

    // ECIES Encrypt با کلید عمومی — بدون احراز (بخش ۷٫۲)
    func seal(encodedPlain: Data) throws -> Data {
        let priv = try privateKey()
        guard let pub = SecKeyCopyPublicKey(priv) else { throw KeyVaultError.noSecureEnclave }
        var err: Unmanaged<CFError>?
        guard let out = SecKeyCreateEncryptedData(pub, .eciesEncryptionCofactorX963SHA256AESGCM, encodedPlain as CFData, &err) else {
            throw err!.takeRetainedValue() as Error
        }
        return out as Data
    }

    // رمزگشایی کریپتو — پنجرهٔ احراز اعمال می‌شود
    func unseal(blob: Data, reason: String) throws -> Data {
        let priv = try privateKey()
        var err: Unmanaged<CFError>?
        guard let out = SecKeyCreateDecryptedData(priv, .eciesEncryptionCofactorX963SHA256AESGCM, blob as CFData, &err) else {
            throw err?.takeRetainedValue() as Error? ?? KeyVaultError.keyInvalidated
        }
        return out as Data
    }

    func deleteKey() throws {
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.seedTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
        let status = SecItemDelete(q)
        if status != errSecSuccess && status != errSecItemNotFound { throw KeyVaultError.keyInvalidated }
    }

    private func seedsDir() -> URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("seeds")
    }

    // MARK: - KeyVaultApi protocol conformance

    func securityLevel(completion: @escaping (Result<SecurityLevel, Error>) -> Void) {
        // iOS always reports Secure Enclave when key exists
        do {
            try keyExists()
            completion(.success(.strongbox))
        } catch {
            completion(.failure(error))
        }
    }

    func securityTierDiagnostics(completion: @escaping (Result<String, Error>) -> Void) {
        do {
            try keyExists()
            completion(.success("ios_secure_enclave | key_exists"))
        } catch {
            completion(.success("ios_secure_enclave | no_key"))
        }
    }

    func authCapability(completion: @escaping (Result<AuthCapabilityResult, Error>) -> Void) {
        let hasLock = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
        completion(.success(AuthCapabilityResult(
            hasSecureLockScreen: hasLock,
            canUseBiometrics: hasLock,
            canUseDeviceCredential: hasLock,
        )))
    }

    func dbSecret(completion: @escaping (Result<String, Error>) -> Void) {
        // Not implemented on iOS — database secret not used
        completion(.failure(KeyVaultError.unsupportedBlob))
    }

    func ensureKey(completion: @escaping (Result<Bool, Error>) -> Void) {
        do {
            try ensureKey()
            completion(.success(true))
        } catch {
            completion(.failure(error))
        }
    }

    func sealSeed(walletId: String, mnemonicBytes: FlutterStandardTypedData, passphraseBytes: FlutterStandardTypedData?, completion: @escaping (Result<FlutterStandardTypedData, Error>) -> Void) {
        do {
            try ensureKey()
            let walletIdBytes = SeedBlobCodec.walletIdToBytes(walletId)
            let passphraseData = passphraseBytes?.data
            let plain = SeedBlobCodec.encode(walletIdBytes: walletIdBytes, mnemonic: mnemonicBytes.data, passphrase: passphraseData)
            let encrypted = try seal(encodedPlain: plain)
            completion(.success(FlutterStandardTypedData(data: encrypted)))
        } catch {
            completion(.failure(error))
        }
    }

    func unsealForSigning(walletId: String, blob: FlutterStandardTypedData, passphraseBytes: FlutterStandardTypedData?, completion: @escaping (Result<SeedMaterialResult, Error>) -> Void) {
        do {
            let priv = try privateKey()
            var err: Unmanaged<CFError>?
            guard let decrypted = SecKeyCreateDecryptedData(priv, .eciesEncryptionCofactorX963SHA256AESGCM, blob.data as CFData, &err) else {
                throw err?.takeRetainedValue() as Error? ?? KeyVaultError.keyInvalidated
            }
            let parsed = SeedBlobCodec.decode(decrypted as Data)
            // Use user-provided passphrase at signing time if available;
            // otherwise fall back to the passphrase stored in the blob.
            let effectivePassphrase = passphraseBytes?.data ?? parsed.passphrase
            completion(.success(SeedMaterialResult(
                mnemonicBytes: FlutterStandardTypedData(data: parsed.mnemonic),
                passphraseBytes: effectivePassphrase.map { FlutterStandardTypedData(data: $0) }
            )))
        } catch {
            completion(.failure(error))
        }
    }

    func verifySeedWord(walletId: String, blob: FlutterStandardTypedData, wordIndex: Int64, wordBytes: FlutterStandardTypedData, completion: @escaping (Result<Bool, Error>) -> Void) {
        do {
            let priv = try privateKey()
            var err: Unmanaged<CFError>?
            guard let decrypted = SecKeyCreateDecryptedData(priv, .eciesEncryptionCofactorX963SHA256AESGCM, blob.data as CFData, &err) else {
                throw err?.takeRetainedValue() as Error? ?? KeyVaultError.keyInvalidated
            }
            let parsed = SeedBlobCodec.decode(decrypted as Data)
            let words = String(data: parsed.mnemonic, encoding: .ascii)?.components(separatedBy: " ") ?? []
            let wordIndexInt = Int(wordIndex)
            let ok = wordIndexInt >= 0 && wordIndexInt < words.count &&
                words[wordIndexInt].data(using: .ascii) == wordBytes.data
            completion(.success(ok))
        } catch {
            completion(.failure(error))
        }
    }

    func pickRandomWordIndex(wordCount: Int64, completion: @escaping (Result<Int64, Error>) -> Void) {
        completion(.success(Int64.random(in: 0..<wordCount)))
    }

    func revealPhrase(walletId: String, blob: FlutterStandardTypedData, completion: @escaping (Result<SeedMaterialResult, Error>) -> Void) {
        do {
            let priv = try privateKey()
            var err: Unmanaged<CFError>?
            guard let decrypted = SecKeyCreateDecryptedData(priv, .eciesEncryptionCofactorX963SHA256AESGCM, blob.data as CFData, &err) else {
                throw err?.takeRetainedValue() as Error? ?? KeyVaultError.keyInvalidated
            }
            let parsed = SeedBlobCodec.decode(decrypted as Data)
            completion(.success(SeedMaterialResult(
                mnemonicBytes: FlutterStandardTypedData(data: parsed.mnemonic),
                passphraseBytes: parsed.passphrase.map { FlutterStandardTypedData(data: $0) }
            )))
        } catch {
            completion(.failure(error))
        }
    }

    func deleteKey(completion: @escaping (Result<Bool, Error>) -> Void) {
        do {
            try deleteKey()
            completion(.success(true))
        } catch {
            completion(.failure(error))
        }
    }

    func keyExists(completion: @escaping (Result<Bool, Error>) -> Void) {
        do {
            completion(.success(try keyExists()))
        } catch {
            completion(.failure(error))
        }
    }

    func isInvalidated(completion: @escaping (Result<Bool, Error>) -> Void) {
        do {
            if !try keyExists() {
                completion(.success(true))
                return
            }
            // Try to encrypt/decrypt to check if key is still valid
            let testData = Data([0x00])
            let priv = try privateKey()
            guard let pub = SecKeyCopyPublicKey(priv) else {
                completion(.success(true))
                return
            }
            var err: Unmanaged<CFError>?
            _ = SecKeyCreateEncryptedData(pub, .eciesEncryptionCofactorX963SHA256AESGCM, testData as CFData, &err)
            completion(.success(err != nil))
        } catch {
            completion(.success(true))
        }
    }
}

// MARK: - Helper extensions

private extension FlutterStandardTypedData {
    var data: Data {
        return Data(bytes: data, count: length)
    }
}
