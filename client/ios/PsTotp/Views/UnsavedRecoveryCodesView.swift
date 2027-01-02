import SwiftUI

/// New recovery codes that the vault was locked away from before the user confirmed having saved them
/// (Android's `UnsavedRecoveryCodesDialog`). Takes the place of the vault until they do.
struct UnsavedRecoveryCodesView: View {
    let model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Save Your Recovery Codes").font(.title3.weight(.semibold))
                Text("Store these codes in a safe place. With your password, they are the only way to recover your account if you lose all your devices. Any earlier codes no longer work.")
                    .font(.footnote)
                    .foregroundStyle(Palette.onSurfaceVariant)
                RecoveryCodesPanel(model: model, codes: model.unsavedRecoveryCodes, confirmId: "unsavedCodes.saved")
            }
            .padding(24)
        }
    }
}
