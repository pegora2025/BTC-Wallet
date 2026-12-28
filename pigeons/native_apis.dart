import 'package:pigeon/pigeon.dart';

// همهٔ قراردادهای پل نیتیو (بخش ۶) — یک فایل schema مشترک تا کلاس‌های مشترک چندباره تولید نشوند
// خطاها به‌صورت enum تایپ‌شده برگردانده می‌شوند و هرگز حاوی اسرار نیستند

enum SecurityLevel {
  strongBox,
  tee,
  software,
  unavailable,
  // مخصوص iOS
  secureEnclave,
}

class AuthCapabilityResult {
  AuthCapabilityResult({required this.hasSecureLockScreen, required this.canUseBiometrics, required this.canUseDeviceCredential});
  bool hasSecureLockScreen;
  bool canUseBiometrics;
  bool canUseDeviceCredential;
}

class SeedMaterialResult {
  SeedMaterialResult({required this.mnemonicBytes, this.passphraseBytes});
  Uint8List mnemonicBytes;
  Uint8List? passphraseBytes;
}

class LogPublicKeyInfo {
  LogPublicKeyInfo({required this.keyId, required this.role, required this.publicKeyBytes, required this.createdAtMs});
  String keyId;
  String role; // log | log_admin
  Uint8List publicKeyBytes; // X.509 SubjectPublicKeyInfo
  int createdAtMs;
}

// KeyVault (بخش ۷): یک کلید سخت‌افزاری مشترک برای همهٔ کیف‌پول‌ها؛ احراز در هر استفاده (I-2)
@HostApi()
abstract class KeyVaultApi {
  @async
  SecurityLevel securityLevel();
  // DIAG: گزارش گام‌به‌گام آخرین تشخیص لایهٔ امنیتی (بدون اسرار) — برای عیب‌یابی
  // بلاک create/import روی دستگاه؛ حاوی نام گام‌ها، نتیجهٔ هر تلاش StrongBox/TEE
  // و پیام استثنای کی‌استور است
  @async
  String securityTierDiagnostics();
  @async
  AuthCapabilityResult authCapability();
  // Wave 2 (تصمیم مالک 2026-10-23): secret رمزگذاری دیتابیس SQLCipher —
  // کلید AES در Keystore «بدون نیاز به احراز» (بازشدن دیتابیس در استارت اپ)
  // + ciphertext در filesDir؛ اتصال به دستگاه، بدون خروج کلید
  @async
  String dbSecret();
  @async
  bool ensureKey();
  @async
  Uint8List sealSeed(String walletId, Uint8List mnemonicBytes, Uint8List? passphraseBytes);
  @async
  SeedMaterialResult unsealForSigning(String walletId, Uint8List blob, Uint8List? passphraseBytes);
  @async
  bool verifySeedWord(String walletId, Uint8List blob, int wordIndex, Uint8List wordBytes);
  @async
  int pickRandomWordIndex(int wordCount);
  @async
  SeedMaterialResult revealPhrase(String walletId, Uint8List blob);
  @async
  bool deleteKey();
  @async
  bool keyExists();
  @async
  bool isInvalidated();
}

// LogSigner (بخش ۱۳): کلید امضای لاگ بدون تأیید، کلید ادمین با تأیید در هر استفاده
@HostApi()
abstract class LogSignerApi {
  @async
  Uint8List signDigest(Uint8List digest);
  @async
  Uint8List adminSignDigest(Uint8List digest);
  @async
  List<LogPublicKeyInfo?> publicKeys();
  @async
  String rotateAdminKey();
  @async
  bool verifyDigest(Uint8List digest, Uint8List signature, String keyId);
}

// AppLock (بخش ۱۴): UI gate غیرکریپتوگرافیک با همان قوانین authenticator
@HostApi()
abstract class AppLockApi {
  @async
  bool authenticate(String reason);
}

// TorHost (بخش ۱۰٫۱): Tor درون‌فرایندی با SOCKS5 لوکال، پورت تصادفی، credential تصادفی per-launch
enum TorTransport {
  // بدون transport (تور مستقیم)
  none,
  obfs4,
  snowflake,
  meek,
  // خطوط bridge دستی کاربر
  manual,
}

class TorConfigInput {
  TorConfigInput({required this.transport, this.bridgeLines = const [], required this.useTor});
  TorTransport transport;
  List<String?> bridgeLines;
  // اگر false، هیچٔ Tr دخالتی نیست (W-NOTOR پذیرفته‌شده باید قبلاً در UI تأیید شده باشد)
  bool useTor;
}

class SocksEndpointResult {
  SocksEndpointResult({required this.host, required this.port, required this.username, required this.password});
  String host;
  int port;
  String username;
  String password;
}

@HostApi()
abstract class TorHostApi {
  @async
  SocksEndpointResult start(TorConfigInput config);
  @async
  bool stop();
  @async
  String status(); // stopped | bootstrapping | ready | failed
  @async
  SocksEndpointResult socksEndpoint();
  // آبونهٔ اعتبار ایزوله برای label (هر برچسب circuit جدا)
  @async
  SocksEndpointResult newIsolationCredentials(String label);
  // Wave 2 (درخواست مالک): لاگ آخرین اتصال/عدم اتصال Tor با جزئیات — بدون اسرار
  @async
  List<String?> latestLogs();
}

// نمایانگر وضعیت Tor برای استریم UI (FlutterApi)
@FlutterApi()
abstract class TorStatusCallbackApi {
  void onStatus(String status);
}

// Files and misc (بخش ۶): مسیر فایل‌ها، حذف از بکاپ، کپی حساس به کلیپ‌برد، share، خروج
@HostApi()
abstract class FilesApi {
  @async
  String appFilesDir();
  @async
  bool markExcludedFromBackup(String path);
  @async
  bool copySensitiveToClipboard(String text);
  @async
  bool shareText(String text);
  @async
  bool exitApp();
}

// ScreenGuard (بخش ۱۴): پرچم امنیتی کادر و بلور در app switcher
@HostApi()
abstract class ScreenGuardApi {
  @async
  bool setSecure(bool on);
  @async
  bool setBlurInSwitcher(bool on);
}

// دستگاه‌امضاکنندهٔ میزبان استاتیک (بخش ۱۰٫۵): verify Ed25519 بدون وابستگی به اینترنت
@HostApi()
abstract class SignatureVerifierApi {
  @async
  bool verifyEd25519(Uint8List publicKeyBytes, Uint8List messageBytes, Uint8List signatureBytes);
}

// سنخچای ارزیابی یکीتیت security (بخش ۹): روت، جیلبریک، اشکال‌زدایی و تهدیدات دیگر
// در اولین گام راه‌اندازی اجرا می‌شود و قبل از هر UI دیگری 회신 می‌دهد
enum SecurityThreatType {
  none,
  rooted,
  jailbroken,
  debugMode,
  developerOptions,
  unknownSource,
  emulator,
  customRom,
  adbEnabled,
  insecureNetwork,
  mockLocation,
  compromisedOS,
}

class SecurityIntegrityResult {
  SecurityIntegrityResult({required this.threatType, required this.isCompromised, required this.warningMessage});
  SecurityThreatType threatType;
  bool isCompromised;
  String warningMessage;
}

@HostApi()
abstract class SecurityIntegrityApi {
  @async
  SecurityIntegrityResult checkIntegrity();
}
