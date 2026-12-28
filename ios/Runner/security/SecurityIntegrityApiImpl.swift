import Foundation
import UIKit
import Flutter

// یکیتیت security آی‌او‌اس (بخش ۹): جیلبریک، حالت اشکال‌زدایی، شبیه‌ساز و سایر تهدیدات.
// هیچ-razy/اسرار در نتیجه بر نمی‌گردند؛ فقط نوع تهدید و متن هشدار.
final class SecurityIntegrityApiImpl: NSObject, SecurityIntegrityApi {

    func checkIntegrity(completion: @escaping (Result<SecurityIntegrityResult, Error>) -> Void) {
        completion(.success(detect()))
    }

    private func detect() -> SecurityIntegrityResult {
        let checks: [() -> SecurityIntegrityResult?] = [
            checkJailbreakFiles,
            checkCydiaUrl,
            checkSandboxEscape,
            checkFork,
            checkDebugged,
            checkSymlinks,
            checkSimulator,
        ]
        for check in checks {
            if let result = check() { return result }
        }
        return SecurityIntegrityResult(
            threatType: .none,
            isCompromised: false,
            warningMessage: "",
        )
    }

    private func result(_ threat: SecurityThreatType, _ message: String) -> SecurityIntegrityResult {
        return SecurityIntegrityResult(threatType: threat, isCompromised: true, warningMessage: message)
    }

    private let jailbreakPaths = [
        "/Applications/Cydia.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/bin/bash",
        "/usr/sbin/sshd",
        "/etc/apt",
        "/etc/ssh/sshd_config",
        "/private/var/lib/apt/",
        "/var/lib/cydia",
        "/var/log/syslog",
        "/bin/sh",
        "/usr/bin/sshd",
        "/usr/libexec/sftp-server",
        "/var/usr/bin/sshd",
        "/var/bin/bash",
    ]

    private func checkJailbreakFiles() -> SecurityIntegrityResult? {
        for path in jailbreakPaths where FileManager.default.fileExists(atPath: path) {
            return result(.jailbroken, Msg.JAILBROKEN)
        }
        return nil
    }

    private func checkCydiaUrl() -> SecurityIntegrityResult? {
        if UIApplication.shared.canOpenURL(URL(string: "cydia://")!) {
            return result(.jailbroken, Msg.JAILBROKEN)
        }
        return nil
    }

    private func checkSandboxEscape() -> SecurityIntegrityResult? {
        let testPath = "/private/pegora_integrity_test"
        do {
            try "integrity".write(toFile: testPath, atomically: true, encoding: .utf8)
            try FileManager.default.removeItem(atPath: testPath)
            return result(.jailbroken, Msg.JAILBROKEN)
        } catch {
            return nil
        }
    }

    private func checkFork() -> SecurityIntegrityResult? {
        let pid = fork()
        if pid == 0 {
            _exit(0)
        }
        if pid < 0 {
            return result(.jailbroken, Msg.JAILBROKEN)
        }
        return nil
    }

    private func checkDebugged() -> SecurityIntegrityResult? {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let ok = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0
        if ok && (info.kp_proc.p_flag & P_TRACED) != 0 {
            return result(.debugMode, Msg.DEBUG_MODE)
        }
        return nil
    }

    private func checkSymlinks() -> SecurityIntegrityResult? {
        let suspicious = ["/Applications", "/private/var/stash"]
        for path in suspicious {
            if let dest = try? FileManager.default.destinationOfSymbolicLink(atPath: path), !dest.isEmpty {
                return result(.jailbroken, Msg.JAILBROKEN)
            }
        }
        return nil
    }

    private func checkSimulator() -> SecurityIntegrityResult? {
        #if targetEnvironment(simulator)
        return result(.emulator, Msg.EMULATOR)
        #else
        if ProcessInfo.processInfo.environment["SIMULATOR_DEVICE_NAME"] != nil {
            return result(.emulator, Msg.EMULATOR)
        }
        return nil
        #endif
    }

    private enum Msg {
        static let JAILBROKEN = "این دستگاه جیلبریک (jailbreak) شده است. اجرای برنامه روی دستگاه جیلبریک ممنوع است و خطر سرقت کلیدها را دارد."
        static let DEBUG_MODE = "حالت اشکال‌زدایی فعال است. لطفاً نسخه منتشرشده (release) برنامه را اجرا کنید."
        static let EMULATOR = "از شبیه‌ساز استفاده می‌شود. این برنامه فقط روی دستگاه‌های واقعی قابل اجرا است."
    }
}
