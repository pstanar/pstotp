import Testing
import UIKit
@testable import PsTotp

/// The app-switcher snapshot is taken from whatever is frontmost, so the cover has to be above
/// anything the app presents, not only above its root view.
@MainActor
@Suite("Privacy shield")
struct PrivacyShieldTests {
    private func frontWindow(of scene: UIWindowScene) -> UIWindow? {
        scene.windows.filter { !$0.isHidden }.max { $0.windowLevel < $1.windowLevel }
    }

    @Test func coversAPresentedSheetWhileTheSceneIsInactive() async throws {
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let appWindow = try #require(scene.windows.first { $0.isKeyWindow })
        var presenter = try #require(appWindow.rootViewController)
        while let presented = presenter.presentedViewController { presenter = presented }
        let sheet = UIViewController()
        presenter.present(sheet, animated: false)
        defer { sheet.dismiss(animated: false) }

        NotificationCenter.default.post(name: UIScene.willDeactivateNotification, object: scene)
        // No suspension in between: the snapshot doesn't wait for a later run-loop turn.
        let cover = try #require(frontWindow(of: scene))
        #expect(cover !== appWindow, "nothing is above the sheet")
        #expect(cover.windowLevel > .alert)
        #expect(cover.frame == scene.coordinateSpace.bounds)
        #expect(appWindow.isKeyWindow, "the cover must not take the keyboard away")

        NotificationCenter.default.post(name: UIScene.didActivateNotification, object: scene)
        #expect(frontWindow(of: scene) === appWindow)
    }
}
