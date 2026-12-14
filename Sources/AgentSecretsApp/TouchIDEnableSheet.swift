import SwiftUI

struct TouchIDEnableSheet: View {
    @EnvironmentObject private var model: AppModel

    private var passphraseBinding: Binding<String> {
        Binding(
            get: { model.touchIDPassphrase },
            set: { model.touchIDPassphrase = $0 }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Enable Touch ID")
                .font(.title3.bold())
            Text("Enter your vault password once to enable Touch ID.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            SecureField("Vault password", text: passphraseBinding)
                .textFieldStyle(.roundedBorder)
                .onSubmit(model.confirmEnableTouchID)
            if let error = model.touchIDError {
                Text(error)
                    .foregroundStyle(Theme.statusDanger)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Cancel", action: model.cancelEnableTouchID)
                Spacer()
                Button("Enable", action: model.confirmEnableTouchID)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: Theme.Sheet.standard)
        .presentationSizing(.fitted)
    }
}
