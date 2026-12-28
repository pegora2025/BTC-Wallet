import Foundation
import Security

// LogSigner iOS (F-11 rewrite, build 179): هم‌خوان با پروتکل Pigeon
// LogSignerApi — کلیدهای ECDSA P-256 در Secure Enclave — NOT VERIFIED ON DEVICE
// app.logsign.v1 بدون احراز؛ app.logadmin.vN با biometryOrDevicePasscode (هر استفاده)
//
// F-11 fixes over the previous draft:
//  1. کلاس اکنون پروتکل تولیدشدهٔ Pigeon (signDigest/adminSignDigest/
//     publicKeys/rotateAdminKey/verifyDigest) را پیاده می‌کند و می‌تواند در
//     AppDelegate ثبت شود.
//  2. ACL کلید ادمین با SecAccessControlCreateWithFlags ساخته می‌شود —
//     قبلاً آرایه‌ای از ثابت‌ها مستقیماً به kSecAttrAccessControl داده می‌شد
//     که در زمان ساخت کلید خطا می‌داد.
//  3. نسخهٔ کلید ادمین در UserDefaults ماندگار است — قبلاً فقط در حافظه بود
//     و پس از ری‌استارت با tag واقعی کلید جابه‌جا می‌شد.
//  4. تاریخچهٔ کلیدهای عمومی (SPKI + زمان ساخت) در UserDefaults ذخیره
//     می‌شود تا publicKeys/verifyDigest دقیقاً مثل اندروید کار کنند.
final class LogSignerApiImpl: NSObject, LogSignerApi {

    private static let signKeyId = "app.logsign.v1"
    private static let signTag = "labs.pegora.btc_wallet.app.logsign.v1"
    private static let adminKeyPrefix = "app.logadmin.v"
    private static let adminTagPrefix = "labs.pegora.btc_wallet.app.logadmin.v"
    private static let adminVersionKey = "labs.pegora.btc_wallet.logadmin.version"
    private static let historyKey = "labs.pegora.btc_wallet.log_pubkeys"

    private var signTag: Data { Self.signTag.data(using: .utf8)! }

    private var adminVersion: Int {
        get {
            let v = UserDefaults.standard.integer(forKey: Self.adminVersionKey)
            return v > 0 ? v : 1
        }
        set { UserDefaults.standard.set(newValue, forKey: Self.adminVersionKey) }
    }

    private var adminTag: Data { "\(Self.adminTagPrefix)\(adminVersion)".data(using: .utf8)! }
    private var adminKeyId: String { "\(Self.adminKeyPrefix)\(adminVersion)" }

    // MARK: - Keychain helpers

    private func makeKey(tag: Data, keyId: String, role: String, authenticated: Bool) throws {
        var privateAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag,
        ]
        if authenticated {
            // F-11 fix 2: SecAccessControl واقعی — پرچم‌ها به‌صورت آرایه مستقیم
            // داده نمی‌شوند؛ با SecAccessControlCreateWithFlags ساخته می‌شوند.
            var aclErr: Unmanaged<CFError>?
            guard let acl = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                [.privateKeyUsage, .biometryOrDevicePasscode],
                &aclErr
            ) else {
                throw aclErr!.takeRetainedValue() as Error
            }
            privateAttrs[kSecAttrAccessControl as String] = acl
        } else {
            privateAttrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: privateAttrs,
        ]
        var err: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
            throw err!.takeRetainedValue() as Error
        }
        registerPublicKey(secKey: secKey, keyId: keyId, role: role)
    }

    private func privateKey(tag: Data) throws -> SecKey {
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        guard status == errSecSuccess, let key = item as! SecKey? else {
            throw NSError(domain: "LogSigner", code: Int(status),
                          userInfo: [NSLocalizedDescriptionKey: "key_not_found_or_invalidated"])
        }
        return key
    }

    // SPKI (X.509 SubjectPublicKeyInfo) برای P-256: ۲۶ بایت هدر + نقطهٔ ۶۵ بایتی
    private static let p256SpkiPrefix = Data([
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ])

    private func spkiBytes(secKey: SecKey) -> Data? {
        guard let pub = SecKeyCopyPublicKey(secKey),
              let raw = SecKeyCopyExternalRepresentation(pub, nil) as Data? else { return nil }
        return Self.p256SpkiPrefix + raw
    }

    // MARK: - Public key history (UserDefaults — همگی عمومی)

    private struct StoredKey {
        let keyId: String
        let role: String
        let spki: Data
        let createdAtMs: Int64
    }

    private var storedKeys: [StoredKey] {
        get {
            guard let list = UserDefaults.standard.array(forKey: Self.historyKey) as? [[String: Any]] else {
                return []
            }
            return list.compactMap { m in
                guard let keyId = m["keyId"] as? String,
                      let role = m["role"] as? String,
                      let spkiB64 = m["spki"] as? String,
                      let createdAt = m["createdAtMs"] as? Int64,
                      let spki = Data(base64Encoded: spkiB64) else { return nil }
                return StoredKey(keyId: keyId, role: role, spki: spki, createdAtMs: createdAt)
            }
        }
        set {
            let list = newValue.map { k in
                ["keyId": k.keyId, "role": k.role, "spki": k.spki.base64EncodedString(),
                 "createdAtMs": k.createdAtMs] as [String: Any]
            }
            UserDefaults.standard.set(list, forKey: Self.historyKey)
        }
    }

    private func registerPublicKey(secKey: SecKey, keyId: String, role: String) {
        guard let spki = spkiBytes(secKey: secKey) else { return }
        var keys = storedKeys
        if !keys.contains(where: { $0.keyId == keyId }) {
            keys.append(StoredKey(keyId: keyId, role: role, spki: spki,
                                 createdAtMs: Int64(Date().timeIntervalSince1970 * 1000)))
            storedKeys = keys
        }
    }

    // MARK: - Pigeon LogSignerApi

    func signDigest(digest: FlutterStandardTypedData, completion: @escaping (Result<FlutterStandardTypedData, Error>) -> Void) {
        do {
            let sig = try sign(tag: signTag, digest: digest.data)
            completion(.success(FlutterStandardTypedData(bytes: sig)))
        } catch {
            // اولین استفاده ممکن است کلید هنوز ساخته نشده باشد — بساز و دوباره
            if (error as NSError).code == errSecItemNotFound {
                do {
                    try makeKey(tag: signTag, keyId: Self.signKeyId, role: "log", authenticated: false)
                    let sig = try sign(tag: signTag, digest: digest.data)
                    completion(.success(FlutterStandardTypedData(bytes: sig)))
                } catch {
                    completion(.failure(error))
                }
            } else {
                completion(.failure(error))
            }
        }
    }

    func adminSignDigest(digest: FlutterStandardTypedData, completion: @escaping (Result<FlutterStandardTypedData, Error>) -> Void) {
        do {
            // امضا با کلید دارای ACL — پرامپت biometryOrDevicePasscode خودکار ظاهر می‌شود
            let sig = try sign(tag: adminTag, digest: digest.data)
            completion(.success(FlutterStandardTypedData(bytes: sig)))
        } catch {
            completion(.failure(error))
        }
    }

    func publicKeys(completion: @escaping (Result<[LogPublicKeyInfo?], Error>) -> Void) {
        completion(.success(storedKeys.map { k in
            LogPublicKeyInfo(
                keyId: k.keyId,
                role: k.role,
                publicKeyBytes: FlutterStandardTypedData(bytes: k.spki),
                createdAtMs: k.createdAtMs
            )
        }))
    }

    func rotateAdminKey(completion: @escaping (Result<String, Error>) -> Void) {
        do {
            adminVersion += 1
            try makeKey(tag: adminTag, keyId: adminKeyId, role: "log_admin", authenticated: true)
            completion(.success(adminKeyId))
        } catch {
            completion(.failure(error))
        }
    }

    func verifyDigest(digest: FlutterStandardTypedData, signature: FlutterStandardTypedData, keyId: String, completion: @escaping (Result<Bool, Error>) -> Void) {
        guard let stored = storedKeys.first(where: { $0.keyId == keyId }) else {
            completion(.success(false))
            return
        }
        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        var err: Unmanaged<CFError>?
        guard let pub = SecKeyCreateWithData(stored.spki as CFData, keyAttrs as CFDictionary, &err),
              SecKeyVerifySignature(pub, .ecdsaSignatureMessageX962SHA256,
                                    digest.data as CFData, signature.data as CFData, &err) else {
            completion(.success(false))
            return
        }
        completion(.success(true))
    }

    // MARK: - Signing

    private func sign(tag: Data, digest: Data) throws -> Data {
        let key = try privateKey(tag: tag)
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, digest as CFData, &err
        ) else {
            throw err!.takeRetainedValue() as Error
        }
        return sig as Data
    }
}
