import AgentSecretsCore
import SwiftUI
import UniformTypeIdentifiers

struct SecureFilesView: View {
    @EnvironmentObject private var model: AppModel
    @State private var isImportPresented = false
    @State private var replacingFile: SecureFileRecord?
    @State private var editingFile: SecureFileRecord?
    @State private var filePendingDeletion: SecureFileRecord?
    @State private var isVaultDropTargeted = false
    @State private var droppedImport: DroppedSecureFileImport?
    @State private var dropErrorMessage: String?

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                if !model.secureFilesDueForRotation.isEmpty {
                    RotationReminderBanner(text: model.rotationSummaryText)
                }
                HStack {
                    TextField("Search secure files", text: $model.secureFileFilter)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityLabel("Search secure files")
                    Button("Import File") { isImportPresented = true }
                        .buttonStyle(.borderedProminent)
                        .accessibilityLabel("Import secure file")
                    if !model.legacyDemoSecureFiles.isEmpty {
                        Button("Remove Demo Files", role: .destructive) {
                            model.removeLegacyDemoSecureFiles()
                        }
                        .accessibilityLabel("Remove old demo secure files")
                    }
                }
                .padding()

                if model.filteredSecureFiles.isEmpty {
                    ContentUnavailableView {
                        Label("No secure files", systemImage: "doc.badge.plus")
                    } description: {
                        Text("Import .p8, PEM, or service-account files so agents can use them through approved brokered operations without seeing raw bytes.")
                    } actions: {
                        Button("Import your first secure file") { isImportPresented = true }
                    }
                } else {
                    List(model.filteredSecureFiles, selection: $model.secureFileSelection) { file in
                        SecureFileRow(file: file)
                            .contextMenu {
                                Button("Edit Details") { editingFile = file }
                                Button("Replace File") { replacingFile = file }
                                if file.status == .disabled {
                                    Button("Enable File") { model.enableSecureFile(file) }
                                } else {
                                    Button("Disable File") { model.disableSecureFile(file) }
                                }
                                Divider()
                                Button("Delete File", role: .destructive) { filePendingDeletion = file }
                            }
                    }
                    .accessibilityLabel("Secure file list")
                }
            }
            .frame(minWidth: 280, idealWidth: 360, maxWidth: 440, maxHeight: .infinity)
            .background(Color(nsColor: .windowBackgroundColor))
            .overlay {
                if isVaultDropTargeted {
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(Color.accentColor, lineWidth: 2)
                        .padding(4)
                        .allowsHitTesting(false)
                }
            }
            .onDrop(of: [UTType.fileURL], isTargeted: $isVaultDropTargeted) { providers in
                handleVaultDrop(providers)
            }

            if let file = model.selectedSecureFile {
                SecureFileDetailView(file: file, replaceAction: {
                    replacingFile = file
                }, editAction: {
                    editingFile = file
                })
                .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ContentUnavailableView("Select a secure file", systemImage: "doc.text.viewfinder")
                    .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle("Secure Files")
        .sheet(isPresented: $isImportPresented) {
            SecureFileImportSheet(fileToReplace: nil)
                .environmentObject(model)
        }
        .sheet(item: $editingFile) { file in
            SecureFileMetadataSheet(file: file)
                .environmentObject(model)
        }
        .sheet(item: $replacingFile) { file in
            SecureFileImportSheet(fileToReplace: file)
                .environmentObject(model)
        }
        .sheet(item: $droppedImport) { dropped in
            SecureFileImportSheet(fileToReplace: nil, initialSource: .dropped(dropped.material), initialMaterialType: dropped.materialType)
                .environmentObject(model)
        }
        .alert("Can't import file", isPresented: Binding(
            get: { dropErrorMessage != nil },
            set: { isPresented in
                if !isPresented { dropErrorMessage = nil }
            }
        )) {
            Button("OK", role: .cancel) { dropErrorMessage = nil }
        } message: {
            Text(dropErrorMessage ?? "")
        }
        .confirmationDialog("Delete this secure file?", isPresented: Binding(
            get: { filePendingDeletion != nil },
            set: { isPresented in
                if !isPresented {
                    filePendingDeletion = nil
                }
            }
        )) {
            if let file = filePendingDeletion {
                Button("Delete File", role: .destructive) {
                    model.deleteSecureFile(file)
                    filePendingDeletion = nil
                }
            }
            Button("Cancel", role: .cancel) {
                filePendingDeletion = nil
            }
        } message: {
            Text("This removes the encrypted blob, deletes the Keychain-held file key, and revokes operation rules.")
        }
    }

    private func handleVaultDrop(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.canLoadObject(ofClass: URL.self) }) else {
            return false
        }
        _ = provider.loadObject(ofClass: URL.self) { url, _ in
            let outcome = SecureFileDropLoader.load(url: url)
            Task { @MainActor in
                applyVaultDropOutcome(outcome)
            }
        }
        return true
    }

    private func applyVaultDropOutcome(_ outcome: SecureFileDropOutcome) {
        switch outcome {
        case .material(let material):
            guard let materialType = SecureFileMaterialCatalog.detectMaterialType(filename: material.name, data: material.data) else {
                dropErrorMessage = "Unsupported file. Drop a .p8, PEM, or service-account JSON file."
                return
            }
            droppedImport = DroppedSecureFileImport(material: material, materialType: materialType)
        case .failure(let message):
            dropErrorMessage = message
        }
    }
}

private struct DroppedSecureFileImport: Identifiable {
    let id = UUID()
    let material: SecureFileDroppedMaterial
    let materialType: SecretMaterialType
}

private struct SecureFileRow: View {
    @EnvironmentObject private var model: AppModel
    let file: SecureFileRecord

    private var rotationState: RotationReminderState {
        model.rotationState(for: file)
    }

    private var rotationStatus: String {
        rotationStatusText(
            state: rotationState,
            nextRotationDate: RotationReminderPolicy.nextRotationDate(lastRotatedAt: file.lastRotatedAt, intervalDays: file.rotationIntervalDays),
            snoozedUntil: file.rotationSnoozedUntil
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(file.displayName)
                    .font(.headline)
                Spacer()
                StatusBadge(status: file.status)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) { fileMetadata }
                VStack(alignment: .leading, spacing: 2) { fileMetadata }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(file.displayName), \(file.materialType.rawValue), version \(file.version), status \(file.status.rawValue), \(rotationStatus)")
    }

    @ViewBuilder
    private var fileMetadata: some View {
        Text(file.materialType.rawValue.replacing("_", with: " ").capitalized)
        Text("v\(file.version)")
        Text(String(file.sha256.prefix(12)))
        Text(file.lastUsedAt.map(dateTime) ?? "Never used")
        Text(rotationStatus)
    }
}
