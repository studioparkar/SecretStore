import AgentSecretsCore
import SwiftUI
import UniformTypeIdentifiers

struct SecureFileDroppedMaterial: Equatable, Sendable {
    let name: String
    let data: Data
}

enum SecureFileImportSource: Equatable, Sendable {
    case picked(URL)
    case dropped(SecureFileDroppedMaterial)

    var fileName: String {
        switch self {
        case .picked(let url): return url.lastPathComponent
        case .dropped(let material): return material.name
        }
    }

    var autofillFileURL: URL {
        switch self {
        case .picked(let url): return url
        case .dropped(let material): return URL(fileURLWithPath: material.name)
        }
    }
}

enum SecureFileDropOutcome: Sendable {
    case material(SecureFileDroppedMaterial)
    case failure(String)
}

enum SecureFileDropLoader {
    static let oversizedMessage = "That file is too large. Secure files must be 1 MB or smaller."

    static func load(url: URL?) -> SecureFileDropOutcome {
        guard let url else {
            return .failure("Could not read the dropped file.")
        }
        let scoped = url.startAccessingSecurityScopedResource()
        defer {
            if scoped { url.stopAccessingSecurityScopedResource() }
        }
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey])
            if let fileSize = values.fileSize, fileSize > AgentSecretsConstants.requestBodyLimit {
                return .failure(oversizedMessage)
            }
            let data = try Data(contentsOf: url)
            guard data.count <= AgentSecretsConstants.requestBodyLimit else {
                return .failure(oversizedMessage)
            }
            return .material(SecureFileDroppedMaterial(name: url.lastPathComponent, data: data))
        } catch {
            return .failure("Could not read the dropped file: \(error.localizedDescription)")
        }
    }
}

struct SecureFileImportSheet: View {
    @EnvironmentObject private var model: AppModel
    let fileToReplace: SecureFileRecord?

    @State private var source: SecureFileImportSource?
    @State private var displayName = ""
    @State private var materialType: SecretMaterialType = .appStoreConnectP8
    @State private var metadataValues: [String: String] = [:]
    @State private var validationMessage: String?
    @State private var googlePreview: SecureFileMetadataAutofill.GoogleServiceAccountPreview?
    @State private var isPickingFile = false
    @State private var isDropTargeted = false
    @State private var autofillRequestID: UInt64 = 0
    @State private var isAutofillingSelectedFile = false
    @Environment(\.dismiss) private var dismiss

    init(fileToReplace: SecureFileRecord?, initialSource: SecureFileImportSource? = nil, initialMaterialType: SecretMaterialType? = nil) {
        self.fileToReplace = fileToReplace
        _source = State(initialValue: initialSource)
        if let initialMaterialType {
            _materialType = State(initialValue: initialMaterialType)
        }
    }

    private var currentMaterialType: SecretMaterialType {
        fileToReplace?.materialType ?? materialType
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(fileToReplace == nil ? "Import Secure File" : "Replace Secure File")
                .font(.title2.bold())

            if fileToReplace == nil {
                TextField("Display name", text: $displayName)
                    .textFieldStyle(.roundedBorder)
                Picker("Material type", selection: $materialType) {
                    Text("App Store Connect .p8").tag(SecretMaterialType.appStoreConnectP8)
                    Text("APNs .p8").tag(SecretMaterialType.apnsP8)
                    Text("Google service account JSON").tag(SecretMaterialType.googleServiceAccountJSON)
                    Text("Generic PEM private key").tag(SecretMaterialType.genericPEMPrivateKey)
                }
                .onChange(of: materialType) { _, newValue in
                    validationMessage = nil
                    metadataValues = SecureFileMaterialCatalog.metadataValues(for: newValue, from: metadataValues)
                    applyAutofillFromSelectedFile()
                }
            } else {
                LabeledContent("Display name", value: fileToReplace?.displayName ?? "")
                LabeledContent("Material type", value: currentMaterialType.rawValue)
            }

            metadataFields

            fileDropArea

            requirementWarnings

            if let validationMessage {
                Text(validationMessage)
                    .font(.callout)
                    .foregroundStyle(.red)
            }

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button(fileToReplace == nil ? "Import" : "Replace") {
                    Task { await submit() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(source == nil || isAutofillingSelectedFile)
            }
        }
        .padding(24)
        .frame(width: 520)
        .onAppear {
            populateExistingMetadata()
            if source != nil {
                applyAutofillFromSelectedFile()
            }
        }
        .fileImporter(isPresented: $isPickingFile, allowedContentTypes: [.item], allowsMultipleSelection: false) { result in
            switch result {
            case .success(let urls):
                if let url = urls.first {
                    source = .picked(url)
                }
                validationMessage = nil
                applyAutofillFromSelectedFile()
            case .failure(let error):
                validationMessage = error.localizedDescription
            }
        }
    }

    @ViewBuilder
    private var fileDropArea: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Button(source == nil ? "Choose File" : "Change File") { isPickingFile = true }
                Text(source?.fileName ?? "No file selected")
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Text("or drag a file here")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(isDropTargeted ? Color.accentColor.opacity(0.08) : Color.clear)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(
                    isDropTargeted ? Color.accentColor : Color.secondary.opacity(0.4),
                    style: StrokeStyle(lineWidth: 1, dash: [5])
                )
        )
        .onDrop(of: [UTType.fileURL], isTargeted: $isDropTargeted) { providers in
            handleDrop(providers)
        }
        .accessibilityLabel("Secure file drop area")
    }

    @ViewBuilder
    private var metadataFields: some View {
        ForEach(SecureFileMaterialCatalog.metadataFields(for: currentMaterialType)) { field in
            TextField(field.label, text: metadataBinding(for: field.storageKey))
                .textFieldStyle(.roundedBorder)
        }
        ForEach(SecureFileMaterialCatalog.supportingLines(for: currentMaterialType, googlePreview: googlePreview), id: \.self) { line in
            Text(line)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var requirementWarnings: some View {
        ForEach(SecureFileMaterialCatalog.warningMessages(for: currentMaterialType, metadataValues: currentMetadata()), id: \.self) { message in
            WarningLabel(text: message)
        }
    }

    private func handleDrop(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.canLoadObject(ofClass: URL.self) }) else {
            return false
        }
        _ = provider.loadObject(ofClass: URL.self) { url, _ in
            let outcome = SecureFileDropLoader.load(url: url)
            Task { @MainActor in
                applyDropOutcome(outcome)
            }
        }
        return true
    }

    private func applyDropOutcome(_ outcome: SecureFileDropOutcome) {
        switch outcome {
        case .material(let material):
            source = .dropped(material)
            validationMessage = nil
            applyAutofillFromSelectedFile()
        case .failure(let message):
            validationMessage = message
        }
    }

    private func submit() async {
        guard let source else {
            validationMessage = "Choose a file to import."
            return
        }
        if let validationMessage = preflightValidationMessage() {
            self.validationMessage = validationMessage
            return
        }

        let metadata = currentMetadata()
        switch source {
        case .picked(let url):
            let scoped = url.startAccessingSecurityScopedResource()
            defer {
                if scoped { url.stopAccessingSecurityScopedResource() }
            }
            if let fileToReplace {
                validationMessage = await model.replaceSecureFile(fileToReplace, from: url, metadata: metadata)
            } else {
                validationMessage = await model.importSecureFile(from: url, displayName: displayName, materialType: currentMaterialType, metadata: metadata)
            }
        case .dropped(let material):
            if let fileToReplace {
                validationMessage = await model.replaceSecureFile(fileToReplace, data: material.data, metadata: metadata)
            } else {
                validationMessage = await model.importSecureFile(data: material.data, displayName: displayName, materialType: currentMaterialType, metadata: metadata)
            }
        }

        if validationMessage == nil {
            dismiss()
        }
    }

    private func populateExistingMetadata() {
        if let fileToReplace {
            displayName = fileToReplace.displayName
            materialType = fileToReplace.materialType
            metadataValues = SecureFileMaterialCatalog.metadataValues(for: fileToReplace.materialType, from: fileToReplace.metadata)
        }
    }

    private func currentMetadata() -> [String: String] {
        SecureFileMaterialCatalog.metadataValues(for: currentMaterialType, from: metadataValues)
    }

    private func preflightValidationMessage() -> String? {
        SecureFileMaterialCatalog.preflightValidationMessage(
            for: currentMaterialType,
            metadataValues: currentMetadata(),
            fileChosen: source != nil,
            googlePreview: googlePreview
        )
    }

    private func applyAutofillFromSelectedFile() {
        autofillRequestID &+= 1
        let requestID = autofillRequestID

        guard let source else {
            googlePreview = nil
            isAutofillingSelectedFile = false
            return
        }

        googlePreview = nil
        isAutofillingSelectedFile = true
        let materialType = currentMaterialType
        let existingMetadataValues = metadataValues
        let allowReplacement = fileToReplace != nil
        let stem = source.autofillFileURL.deletingPathExtension().lastPathComponent

        if fileToReplace == nil, displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            displayName = stem
        }

        Task {
            let autofill: SecureFileMaterialCatalog.AutofillResult
            switch source {
            case .picked(let url):
                autofill = await Task.detached(priority: .userInitiated) {
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer {
                        if scoped { url.stopAccessingSecurityScopedResource() }
                    }

                    let fileData = try? Data(contentsOf: url)
                    return SecureFileMaterialCatalog.autofill(
                        materialType: materialType,
                        fileURL: url,
                        fileData: fileData,
                        existingMetadataValues: existingMetadataValues,
                        allowReplacement: allowReplacement
                    )
                }.value
            case .dropped(let material):
                autofill = SecureFileMaterialCatalog.autofill(
                    materialType: materialType,
                    fileURL: URL(fileURLWithPath: material.name),
                    fileData: material.data,
                    existingMetadataValues: existingMetadataValues,
                    allowReplacement: allowReplacement
                )
            }

            guard requestID == autofillRequestID,
                  source == self.source,
                  materialType == currentMaterialType else {
                return
            }

            isAutofillingSelectedFile = false
            metadataValues = autofill.metadataValues
            googlePreview = autofill.googlePreview
            if fileToReplace == nil, displayName == stem, let suggestedDisplayName = autofill.suggestedDisplayName {
                displayName = suggestedDisplayName
            }
        }
    }

    private func metadataBinding(for storageKey: String) -> Binding<String> {
        Binding(
            get: { metadataValues[storageKey] ?? "" },
            set: { metadataValues[storageKey] = $0 }
        )
    }
}
