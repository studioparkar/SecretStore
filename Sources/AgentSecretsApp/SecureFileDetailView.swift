import AgentSecretsCore
import SwiftUI

struct SecureFileDetailView: View {
    @EnvironmentObject private var model: AppModel
    let file: SecureFileRecord
    let replaceAction: () -> Void
    let editAction: () -> Void
    @State private var isConfirmingDelete = false

    private var activeRuleCount: Int {
        model.activeRuleCountsBySecureFileID[file.id, default: 0]
    }

    private var fileReceipts: [Receipt] {
        model.filteredReceipts(forSecureFileID: file.id)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(file.displayName).font(.largeTitle.bold())
                        Text(file.materialType.rawValue.replacing("_", with: " ").capitalized)
                            .foregroundStyle(.secondary)
                        StatusBadge(status: file.status)
                    }
                    Spacer()
                    HStack {
                        Button("Edit Details", action: editAction)
                        Button("Replace File", action: replaceAction)
                    }
                }

                Grid(alignment: .leading, horizontalSpacing: 32, verticalSpacing: 10) {
                    GridRow {
                        Text("ID").foregroundStyle(.secondary)
                        CopyValueView(value: file.id, copyLabel: "secure file ID")
                    }
                    GridRow {
                        Text("Version").foregroundStyle(.secondary)
                        Text("\(file.version)")
                    }
                    GridRow {
                        Text("SHA-256").foregroundStyle(.secondary)
                        CopyValueView(value: file.sha256, copyLabel: "SHA-256")
                    }
                    GridRow {
                        Text("Fingerprint").foregroundStyle(.secondary)
                        if let fingerprint = file.publicFingerprint {
                            CopyValueView(value: fingerprint, copyLabel: "fingerprint")
                        } else {
                            Text("—")
                        }
                    }
                    GridRow {
                        Text("Bytes").foregroundStyle(.secondary)
                        Text("\(file.byteCount)")
                    }
                    GridRow {
                        Text("Created").foregroundStyle(.secondary)
                        Text(dateTime(file.createdAt))
                    }
                    GridRow {
                        Text("Updated").foregroundStyle(.secondary)
                        Text(dateTime(file.updatedAt))
                    }
                    GridRow {
                        Text("Last used").foregroundStyle(.secondary)
                        Text(file.lastUsedAt.map(dateTime) ?? "Never")
                    }
                    GridRow {
                        Text("Active rules").foregroundStyle(.secondary)
                        Text("\(activeRuleCount)")
                    }
                }

                RotationReminderSection(
                    intervalDays: file.rotationIntervalDays,
                    lastRotatedAt: file.lastRotatedAt,
                    nextRotationDate: RotationReminderPolicy.nextRotationDate(lastRotatedAt: file.lastRotatedAt, intervalDays: file.rotationIntervalDays),
                    snoozedUntil: file.rotationSnoozedUntil,
                    state: model.rotationState(for: file),
                    remediationTitle: "Replace File",
                    remediationHint: "Replacing the secure file resets the reminder and revokes saved operation rules.",
                    updateInterval: { model.updateRotationReminder(for: file, intervalDays: $0) },
                    snooze: { model.snoozeRotationReminder(for: file) },
                    remediate: replaceAction
                )
                VStack(alignment: .leading, spacing: 12) {
                    Text("Metadata").font(.title3.bold())
                    if file.metadata.isEmpty {
                        Text("No safe metadata stored.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(file.metadata.keys.sorted(), id: \.self) { key in
                            CopyableLabeledContent(
                                key.replacing("_", with: " ").capitalized,
                                value: file.metadata[key] ?? "",
                                copyLabel: key.replacing("_", with: " ")
                            )
                        }
                    }
                }

                HStack {
                    if file.status == .disabled {
                        Button("Enable File") { model.enableSecureFile(file) }
                    } else {
                        Button("Disable File") { model.disableSecureFile(file) }
                    }
                    Button("Delete File", role: .destructive) { isConfirmingDelete = true }
                }

                VStack(alignment: .leading, spacing: 12) {
                    Text("Receipts for this secure file").font(.title3.bold())
                    ReceiptsView(receipts: fileReceipts, profileID: nil)
                        .frame(minHeight: 260)
                }
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle(file.displayName)
        .confirmationDialog("Delete this secure file?", isPresented: $isConfirmingDelete) {
            Button("Delete File", role: .destructive) {
                model.deleteSecureFile(file)
            }
        } message: {
            Text("This removes the encrypted blob, deletes the Keychain-held file key, and revokes operation rules.")
        }
    }
}
