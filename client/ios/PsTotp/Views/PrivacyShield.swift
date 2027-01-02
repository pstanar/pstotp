import SwiftUI
import UIKit

/// iOS can't block screenshots (Android's FLAG_SECURE), but it can keep codes out of the app-switcher
/// snapshot and off a screen recording / mirrored display.
///
/// The cover has its own window: a view in the app's hierarchy would be underneath every sheet.
@MainActor
final class PrivacyShield: NSObject {
    private var cover: UIWindow?

    override init() {
        super.init()
        // Selector observers run synchronously, so the cover is up before the snapshot is taken.
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(sceneWillDeactivate),
                           name: UIScene.willDeactivateNotification, object: nil)
        center.addObserver(self, selector: #selector(sceneDidActivate),
                           name: UIScene.didActivateNotification, object: nil)
        center.addObserver(self, selector: #selector(captureChanged),
                           name: UIScreen.capturedDidChangeNotification, object: nil)
    }

    @objc private func sceneWillDeactivate(_ notification: Notification) {
        guard let scene = notification.object as? UIWindowScene else { return }
        // The scene still reports itself active here, so the state is passed in.
        refresh(scene, isActive: false)
    }

    @objc private func sceneDidActivate(_ notification: Notification) {
        guard let scene = notification.object as? UIWindowScene else { return }
        refresh(scene, isActive: true)
    }

    @objc private func captureChanged(_ notification: Notification) {
        for case let scene as UIWindowScene in UIApplication.shared.connectedScenes {
            refresh(scene, isActive: scene.activationState == .foregroundActive)
        }
    }

    /// Covered while the scene is inactive or the screen is recorded / mirrored.
    private func refresh(_ scene: UIWindowScene, isActive: Bool) {
        if !isActive || scene.screen.isCaptured { show(on: scene) } else { hide() }
    }

    private func show(on scene: UIWindowScene) {
        guard cover == nil else { return }
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        window.rootViewController = UIHostingController(rootView: PrivacyCover())
        window.isHidden = false   // not makeKeyAndVisible: the keyboard stays where it is
        cover = window
    }

    private func hide() {
        cover?.isHidden = true
        cover = nil
    }
}

private struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Palette.background.ignoresSafeArea()
            ClockLogo(size: 96)
        }
        .accessibilityHidden(true)
    }
}
