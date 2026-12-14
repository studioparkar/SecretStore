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
            VStack(alignment: .leading, spacing: 0) {
                if !model.secureFileRotationSummary.isEmpty {
                    RotationReminderBanner(summary: model.secureFileRotationSummary)
                }

                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    ViewThatFits(in: .horizontal) {
                        HStack(alignment: .center, spacing: Theme.Spacing.md) {
                            headerTitle
                            Spacer(minLength: Theme.Spacing.md)
                            headerActions
                        }
                        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            headerTitle
                            headerActions
                        }
                    }

                    HStack(spacing: Theme.Spacing.sm) {
                        Image(systemName: "magnifyingglass")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)

                        TextField("Search secure files", text: $model.secureFileFilter)
                            .textFieldStyle(.plain)
                            .accessibilityLabel("Search secure files")
                    }
                    .padding(.vertical, 8)
                    .padding(.horizontal, 10)
                    .background(
                        Theme.insetSurface,
                        in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                    )
                }
                .padding(Theme.Spacing.lg)

                if model.filteredSecureFiles.isEmpty {
                    ContentUnavailableView {
                        Label("No secure files", systemImage: "doc.badge.plus")
                    } description: {
                        Text(
                            "Import .p8, PEM, or service-account files so agents can use them through approved brokered operations without seeing raw bytes."
                        )
                    } actions: {
                        Button("Import your first secure file") { isImportPresented = true }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Theme.paneBackground)
                } else {
                    List(model.filteredSecureFiles, selection: $model.secureFileSelection) { file in
                        SecureFileRow(file: file)
                            .listRowInsets(
                                EdgeInsets(
                                    top: 4, leading: Theme.Spacing.md, bottom: 4,
                                    trailing: Theme.Spacing.md)
                            )
                            .listRowSeparator(.hidden)
                            .listRowBackground(Color.clear)
                            .contextMenu {
                                Button("Edit Details") { editingFile = file }
                                Button("Replace File") { replacingFile = file }
                                if file.status == .disabled {
                                    Button("Enable File") { model.enableSecureFile(file) }
                                } else {
                                    Button("Disable File") { model.disableSecureFile(file) }
                                }
                                Divider()
                                Button("Delete File", role: .destructive) {
                                    filePendingDeletion = file
                                }
                            }
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                    .background(Theme.paneBackground)
                    .accessibilityLabel("Secure file list")
                }
            }
            .frame(minWidth: 280, idealWidth: 360, maxWidth: 440, maxHeight: .infinity)
            .premiumPane()
            .overlay {
                if isVaultDropTargeted {
                    RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                        .strokeBorder(Theme.primaryAccent, lineWidth: 2)
                        .padding(4)
                        .allowsHitTesting(false)
                }
            }
            .onDrop(of: [UTType.fileURL], isTargeted: $isVaultDropTargeted) { providers in
                handleVaultDrop(providers)
            }

            if let file = model.selectedSecureFile {
                SecureFileDetailView(
                    file: file,
                    replaceAction: {
                        replacingFile = file
                    },
                    editAction: {
                        editingFile = file
                    }
                )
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
            SecureFileImportSheet(
                fileToReplace: nil, initialSource: .dropped(dropped.material),
                initialMaterialType: dropped.materialType
            )
            .environmentObject(model)
        }
        .alert(
            "Can't import file",
            isPresented: Binding(
                get: { dropErrorMessage != nil },
                set: { isPresented in
                    if !isPresented { dropErrorMessage = nil }
                }
            )
        ) {
            Button("OK", role: .cancel) { dropErrorMessage = nil }
        } message: {
            Text(dropErrorMessage ?? "")
        }
        .confirmationDialog(
            "Delete this secure file?",
            isPresented: Binding(
                get: { filePendingDeletion != nil },
                set: { isPresented in
                    if !isPresented {
                        filePendingDeletion = nil
                    }
                }
            )
        ) {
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
            Text(
                "This removes the encrypted blob, deletes the Keychain-held file key, and revokes operation rules."
            )
        }
    }

    private var headerTitle: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text("Secure Files")
                .font(.title2.weight(.semibold))
            Text("P8, PEM, and service-account material")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var headerActions: some View {
        HStack(spacing: Theme.Spacing.sm) {
            if !model.legacyDemoSecureFiles.isEmpty {
                Button("Remove Demo Files", role: .destructive) {
                    model.removeLegacyDemoSecureFiles()
                }
                .accessibilityLabel("Remove old demo secure files")
            }

            Button("Import File") { isImportPresented = true }
                .buttonStyle(.borderedProminent)
                .accessibilityLabel("Import secure file")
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
            guard
                let materialType = SecureFileMaterialCatalog.detectMaterialType(
                    filename: material.name, data: material.data)
            else {
                dropErrorMessage =
                    "Unsupported file. Drop a .p8, PEM, or service-account JSON file."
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

    private var nextRotationDate: Date? {
        RotationReminderPolicy.nextRotationDate(
            lastRotatedAt: file.lastRotatedAt, intervalDays: file.rotationIntervalDays)
    }

    private var rotationStatus: String {
        rotationStatusText(
            state: rotationState,
            nextRotationDate: nextRotationDate,
            snoozedUntil: file.rotationSnoozedUntil
        )
    }

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.md) {
            ZStack {
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .fill(Theme.insetSurface)
                Image(systemName: "doc.text.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            .frame(width: 34, height: 34)

            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(file.displayName)
                    .font(.headline)
                    .lineLimit(2)
                    .help(file.displayName)

                Text(materialTypeDisplay)
                    .font(.caption)
                    .foregroundStyle(.secondary)

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: Theme.Spacing.xs) { pills }
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) { pills }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .premiumListRow(isSelected: model.secureFileSelection == file.id)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(file.displayName), \(materialTypeDisplay), version \(file.version), status \(file.status.rawValue.capitalized), \(rotationStatus)"
        )
    }

    @ViewBuilder
    private var pills: some View {
        StatusBadge(status: file.status)
        StatusPill("v\(file.version)", tone: .neutral, systemImage: "number")
        RotationPill(
            state: rotationState, nextRotationDate: nextRotationDate,
            snoozedUntil: file.rotationSnoozedUntil)
    }

    private var materialTypeDisplay: String {
        file.materialType.rawValue.replacingOccurrences(of: "_", with: " ").capitalized
    }
}
