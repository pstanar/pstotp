import SwiftUI

struct RootView: View {
    @Bindable var model: AppModel
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        ZStack {
            Palette.background.ignoresSafeArea()

            switch model.phase {
            case .loading:
                ProgressView()
            case .failed:
                StartupFailureView(message: model.errorMessage ?? "") { Task { await model.start() } }
            case .needsSetup:
                SetupView(model: model)
            case .locked:
                UnlockView(model: model)
            case .unlocked:
                if model.unsavedRecoveryCodes.isEmpty {
                    VaultView(model: model)
                } else {
                    UnsavedRecoveryCodesView(model: model)
                }
            }
        }
        .animation(.easeInOut(duration: 0.2), value: model.phase)
        .overlay(alignment: .bottom) {
            if let toast = model.toast {
                ToastView(text: toast)
                    .padding(.bottom, 32)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(duration: 0.3), value: model.toast)
        .tint(Palette.primary)
        .foregroundStyle(Palette.onBackground)
        .task { await model.start() }
        .onChange(of: scenePhase) { _, newPhase in model.scenePhaseChanged(newPhase) }
    }
}

private struct ToastView: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.subheadline)
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.regularMaterial, in: Capsule())
            .overlay(Capsule().stroke(Palette.outline, lineWidth: 0.5))
            .accessibilityIdentifier("toast")
    }
}
