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

    private var activeRules: [SecureFileOperationRule] {
        let now = Date()
        return model.secureFileRules.filter {
            $0.secretFileID == file.id && $0.revokedAt == nil
                && ($0.expiresAt ?? .distantFuture) > now
        }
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

                PremiumSection("Active rules") {
                    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                        if activeRules.isEmpty {
                            Text("No active rules.").foregroundStyle(.secondary)
                        } else {
                            ForEach(activeRules) { rule in
                                SecureFileRuleRow(rule: rule)
                            }
                        }
                    }
                }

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
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: Theme.Spacing.lg) {
                heroIcon
                heroTitleBlock(stacked: false)
                Spacer(minLength: Theme.Spacing.lg)
                HStack(spacing: 8) { heroActionButtons }
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                HStack(alignment: .center, spacing: Theme.Spacing.lg) {
                    heroIcon
                    heroTitleBlock(stacked: true)
                }
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { heroActionButtons }
                    VStack(alignment: .leading, spacing: 8) { heroActionButtons }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var heroIcon: some View {
        Image(systemName: "doc.text.fill")
            .font(.system(size: 30, weight: .semibold))
            .foregroundStyle(.secondary)
            .frame(width: 64, height: 64)
            .background(
                Theme.insetSurface,
                in: RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                    .stroke(Theme.hairline, lineWidth: 1)
            )
            .accessibilityHidden(true)
    }

    private func heroTitleBlock(stacked: Bool) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if stacked {
                Text(file.displayName)
                    .font(.largeTitle.bold())
                    .fixedSize(horizontal: false, vertical: true)
                heroPills
            } else {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                    Text(file.displayName)
                        .font(.largeTitle.bold())
                    heroPills
                }
            }

            Text(secureFileMaterialLabel(file.materialType))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var heroPills: some View {
        HStack(spacing: Theme.Spacing.xs) {
            StatusBadge(status: file.status)
            StatusPill("v\(file.version)", tone: .neutral, systemImage: "number")
                .accessibilityLabel("Version \(file.version)")
        }
    }

    private var secureFileSummary: some View {
        VStack(spacing: 0) {
            PremiumFieldRow("ID") {
                CopyValueView(value: file.id, copyLabel: "secure file ID", monospaced: true)
            }
            fieldDivider
            PremiumFieldRow("SHA-256") {
                CopyValueView(value: file.sha256, copyLabel: "SHA-256", monospaced: true)
            }
            fieldDivider
            PremiumFieldRow("Fingerprint") {
                if let fingerprint = file.publicFingerprint {
                    CopyValueView(value: fingerprint, copyLabel: "fingerprint", monospaced: true)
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

private struct SecureFileRuleRow: View {
    let rule: SecureFileOperationRule

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { context in
            SecureFileRuleSummary(rule: rule, now: context.date)
        }
        .padding(10)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
    }
}

/// Full, untruncated description of a secure-file operation rule.
struct SecureFileRuleSummary: View {
    let rule: SecureFileOperationRule
    let now: Date

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            RuleLifecycleHeader(
                scope: rule.scope, expiresAt: rule.expiresAt, revokedAt: rule.revokedAt,
                revokedReason: rule.revokedReason, now: now)
            Text(secureFileOperationLabel(rule.operationType))
                .font(.headline)
                .fixedSize(horizontal: false, vertical: true)
            RuleHashLine(
                label: "Operation descriptor SHA-256", value: rule.operationDescriptorSHA256)
            RuleHashLine(label: "Input SHA-256", value: rule.inputSHA256)
            Text("File v\(rule.fileVersion)")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

func secureFileOperationLabel(_ operation: SecureFileOperationType) -> String {
    switch operation {
    case .appStoreConnectCall: "App Store Connect call"
    case .apnsRequest: "APNs request"
    case .googleServiceAccountCall: "Google service account call"
    case .publicFingerprint: "Public fingerprint"
    }
}

private func secureFileMaterialLabel(_ materialType: SecretMaterialType) -> String {
    switch materialType {
    case .appStoreConnectP8: "App Store Connect key (.p8)"
    case .apnsP8: "APNs key (.p8)"
    case .googleServiceAccountJSON: "Google service account JSON"
    case .genericPEMPrivateKey: "PEM private key"
    }
}
