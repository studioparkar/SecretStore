import SwiftUI

struct EraseAllDataSheet: View {
    private static let confirmationPhrase = "ERASE AGENTSECRETS"
    private static let erasedDataDescriptions = [
        "API profiles and their Keychain-stored tokens",
        "Secure-file encrypted blobs and their Keychain-held file keys",
        "Saved exact rules, approval history, receipts, settings, app lock data, and Touch ID unlock data",
        "The managed CLI in Application Support and the user shim if SecretStore created it"
    ]

    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var confirmationText = ""
    @State private var errorMessage: String?
    @State private var isErasing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Erase all SecretStore data?")
                .font(.title2.bold())

            Text("This is permanent and cannot be undone. It is different from deleting the app: it erases SecretStore’s local data stores from this Mac.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 8) {
                ForEach(Self.erasedDataDescriptions, id: \.self) { description in
                    Label(description, systemImage: "minus.circle")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Text("To confirm, type \(Self.confirmationPhrase).")
                .font(.callout.bold())
            TextField(Self.confirmationPhrase, text: $confirmationText)
                .textFieldStyle(.roundedBorder)
                .disabled(isErasing)
                .accessibilityLabel("Erase all data confirmation phrase")

            if let errorMessage {
                Text(errorMessage)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityLabel("Erase all data failed: \(errorMessage)")
            }

            HStack {
                Button("Cancel") { dismiss() }
                    .disabled(isErasing)
                Spacer()
                Button(isErasing ? "Erasing…" : "Erase All Data", role: .destructive) {
                    erase()
                }
                .buttonStyle(.borderedProminent)
                .disabled(confirmationText != Self.confirmationPhrase || isErasing)
                .accessibilityLabel("Permanently erase all SecretStore data")
            }
        }
        .padding(24)
        .frame(width: 560)
        .presentationSizing(.fitted)
    }

    private func erase() {
        isErasing = true
        errorMessage = nil
        Task {
            if let message = await model.eraseAllDataPermanently() {
                errorMessage = message
                isErasing = false
            } else {
                dismiss()
            }
        }
    }
}
