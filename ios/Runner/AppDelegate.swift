import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    // KEY-09: یکیتیت security در اولین گام راه‌اندازی (iOS)
    SecurityIntegrityApiSetup.setUp(binaryMessenger: engineBridge.engine.binaryMessenger, api: SecurityIntegrityApiImpl())
    // F-11 fix (build 179): LogSigner نیز ثبت می‌شود — پیاده‌سازی جدید هم‌خوان با
    // پروتکل Pigeon است؛ وقتی فایل‌های security به تارگت Xcode اضافه شوند فعال می‌شود.
    LogSignerApiSetup.setUp(binaryMessenger: engineBridge.engine.binaryMessenger, api: LogSignerApiImpl())
  }
}
