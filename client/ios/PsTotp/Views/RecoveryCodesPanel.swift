import SwiftUI

/// New recovery codes, numbered, with Copy, Share and the button that confirms they are saved. Used wherever new
/// codes are shown, so that confirming always stops them from being shown again.
struct RecoveryCodesPanel: View {
    let model: AppModel
    let codes: [String]
    let confirmId: String
    var onSaved: () -> Void = {}

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Array(codes.enumerated()), id: \.offset) { index, code in
                    Text("\(index + 1). \(code)")
                        .font(.body.monospaced())
                        .textSelection(.enabled)
                }
            }
            .padding(.vertical, 8)
            .accessibilityIdentifier("recovery.codes")

            HStack {
                Button("Copy") {
                    Clipboard.copy(codes.joined(separator: "\n"))
                    model.showToast("Codes copied — clears in \(Int(Clipboard.clearAfter))s")
                }
                .buttonStyle(.bordered)
                ShareLink(item: codes.joined(separator: "\n"), subject: Text("PsTotp recovery codes"))
                    .buttonStyle(.bordered)
            }

            Text("Once you continue, these codes will not be shown again.")
                .font(.footnote)
                .foregroundStyle(Palette.error)
            AuthSubmitButton(title: "I've Saved My Codes") {
                Task { await model.recoveryCodesSaved(codes) }
                onSaved()
            }
            .accessibilityIdentifier(confirmId)
        }
    }
}
