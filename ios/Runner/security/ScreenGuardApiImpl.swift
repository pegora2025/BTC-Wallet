import UIKit

// ScreenGuard iOS — NOT VERIFIED ON DEVICE
// اضافهٔ پوش در resignActive و برچسب صفحه برای screen capture (بخش ۱۴)
final class ScreenGuardApiImpl: NSObject {

    private var coverView: UIView?

    func setSecure(on: Bool) {
        NotificationCenter.default.removeObserver(self, name: UIApplication.willResignActiveNotification, object: nil)
        if on {
            NotificationCenter.default.addObserver(
                self,
                selector: #selector(showCover),
                name: UIApplication.willResignActiveNotification,
                object: nil
            )
        } else {
            coverView?.removeFromSuperview()
        }
    }

    @objc private func showCover() {
        guard let window = UIApplication.shared.windows.first(where: { $0.isKeyWindow }) else { return }
        let v = UIView(frame: window.bounds)
        v.backgroundColor = .systemBackground
        window.addSubview(v)
        coverView = v
    }

    func removeCover() { coverView?.removeFromSuperview(); coverView = nil }
}
