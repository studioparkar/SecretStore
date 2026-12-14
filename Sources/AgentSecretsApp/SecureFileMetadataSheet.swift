import AgentSecretsCore
import SwiftUI

struct SecureFileMetadataSheet: View {
    @EnvironmentObject private var model: AppModel
    let file: SecureFileRecord

    @State private var displayName: String
    @State private var metadataValues: [String: String]
    @State private var validationMessage: String?
    @Environment(\.dismiss) private var dismiss

    init(file: SecureFileRecord) {
        self.file = file
        _displayName = State(initialValue: file.displayName)
        _metadataValues = State(
            initialValue: SecureFileMaterialCatalog.metadataValues(
                for: file.materialType, from: file.metadata))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Edit Secure File")
                .font(.title2.bold())

            TextField("Display name", text: $displayName)
                .textFieldStyle(.roundedBorder)

            ForEach(SecureFileMaterialCatalog.metadataFields(for: file.materialType)) { field in
                TextField(field.label, text: metadataBinding(for: field.storageKey))
                    .textFieldStyle(.roundedBorder)
            }

            if let validationMessage {
                Text(validationMessage)
                    .font(.callout)
                    .foregroundStyle(Theme.statusDanger)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Save") {
                    Task { await submit() }
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(24)
        .frame(width: Theme.Sheet.standard)
        .presentationSizing(.fitted)
    }

    private func submit() async {
        validationMessage = await model.updateSecureFile(
            file, displayName: displayName, metadata: currentMetadata())
        if validationMessage == nil {
            dismiss()
        }
    }

    private func currentMetadata() -> [String: String] {
        SecureFileMaterialCatalog.metadataValues(for: file.materialType, from: metadataValues)
    }

    private func metadataBinding(for storageKey: String) -> Binding<String> {
        Binding(
            get: { metadataValues[storageKey] ?? "" },
            set: { metadataValues[storageKey] = $0 }
        )
    }
}
