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
                hero

                secureFileSummary

                RotationReminderSection(
                    intervalDays: file.rotationIntervalDays,
                    lastRotatedAt: file.lastRotatedAt,
                    nextRotationDate: RotationReminderPolicy.nextRotationDate(
                        lastRotatedAt: file.lastRotatedAt, intervalDays: file.rotationIntervalDays),
                    snoozedUntil: file.rotationSnoozedUntil,
                    state: model.rotationState(for: file),
                    remediationTitle: "Replace File",
                    remediationHint:
                        "Replacing the secure file resets the reminder and revokes saved operation rules.",
                    updateInterval: { model.updateRotationReminder(for: file, intervalDays: $0) },
                    snooze: { model.snoozeRotationReminder(for: file) },
                    remediate: replaceAction
                )

                safeMetadata

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { stateActionButtons }
                    VStack(alignment: .leading, spacing: 8) { stateActionButtons }
                }
                .accessibilityElement(children: .contain)
                .premiumFieldGroup()

                PremiumSection("Receipts for this secure file") {
                    ReceiptsView(receipts: fileReceipts, isEmbedded: true)
                        .frame(minHeight: 260)
                }
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Theme.paneBackground)
        .navigationTitle(file.displayName)
        .confirmationDialog("Delete this secure file?", isPresented: $isConfirmingDelete) {
            Button("Delete File", role: .destructive) {
                model.deleteSecureFile(file)
            }
        } message: {
            Text(
                "This removes the encrypted blob, deletes the Keychain-held file key, and revokes operation rules."
            )
        }
    }

    private var hero: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.lg) {
            Image(systemName: "doc.text.fill")
                .font(.system(size: 30, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 64, height: 64)
                .background(
                    Theme.primaryAccent,
                    in: RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                )

            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                        Text(file.displayName)
                            .font(.largeTitle.bold())
                        StatusBadge(status: file.status)
                    }

                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text(file.displayName)
                            .font(.largeTitle.bold())
                        StatusBadge(status: file.status)
                    }
                }

                Text(materialSubtitle)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: Theme.Spacing.lg)

            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) { heroActionButtons }
                VStack(alignment: .trailing, spacing: 8) { heroActionButtons }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var secureFileSummary: some View {
        VStack(spacing: 0) {
            PremiumFieldRow("ID") {
                CopyValueView(value: file.id, copyLabel: "secure file ID")
            }
            fieldDivider
            PremiumFieldRow("SHA-256") {
                CopyValueView(value: file.sha256, copyLabel: "SHA-256")
            }
            fieldDivider
            PremiumFieldRow("Fingerprint") {
                if let fingerprint = file.publicFingerprint {
                    CopyValueView(value: fingerprint, copyLabel: "fingerprint")
                } else {
                    Text("—")
                }
            }
            fieldDivider
            PremiumFieldRow("Bytes") {
                Text("\(file.byteCount)")
            }
            fieldDivider
            PremiumFieldRow("Created") {
                Text(dateTime(file.createdAt))
            }
            fieldDivider
            PremiumFieldRow("Updated") {
                Text(dateTime(file.updatedAt))
            }
            fieldDivider
            PremiumFieldRow("Last used") {
                Text(file.lastUsedAt.map(dateTime) ?? "Never used")
            }
            fieldDivider
            PremiumFieldRow("Active rules") {
                Text("\(activeRuleCount)")
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Secure file metadata summary")
        .premiumFieldGroup()
    }

    private var safeMetadata: some View {
        PremiumSection("Metadata") {
            VStack(spacing: 0) {
                if file.metadata.isEmpty {
                    Text("No safe metadata stored.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    let sortedKeys = file.metadata.keys.sorted()
                    ForEach(sortedKeys, id: \.self) { key in
                        PremiumFieldRow(key.replacing("_", with: " ").capitalized) {
                            CopyValueView(
                                value: file.metadata[key] ?? "",
                                copyLabel: key.replacing("_", with: " ")
                            )
                        }

                        if key != sortedKeys.last {
                            fieldDivider
                        }
                    }
                }
            }
        }
    }

    private var materialSubtitle: String {
        "\(file.materialType.rawValue.replacing("_", with: " ").capitalized) • v\(file.version)"
    }

    private var fieldDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }

    @ViewBuilder
    private var heroActionButtons: some View {
        Button("Edit Details", action: editAction)
        Button("Replace File", action: replaceAction)
    }

    @ViewBuilder
    private var stateActionButtons: some View {
        if file.status == .disabled {
            Button("Enable File") { model.enableSecureFile(file) }
        } else {
            Button("Disable File") { model.disableSecureFile(file) }
        }
        Button("Delete File", role: .destructive) { isConfirmingDelete = true }
    }
}
