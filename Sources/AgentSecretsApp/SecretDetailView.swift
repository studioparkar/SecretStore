import AgentSecretsCore
import SwiftUI

struct SecretDetailView: View {
    @EnvironmentObject private var model: AppModel
    let profile: SecretProfile
    @State private var pendingConfirmation: PendingConfirmation?
    @State private var isConfirmingProfileAction = false

    var activeRules: [AccessRule] {
        model.rules.filter {
            $0.secretID == profile.id && $0.revokedAt == nil
                && ($0.expiresAt ?? .distantFuture) > Date()
        }
    }

    var profileReceipts: [Receipt] {
        model.filteredReceipts(forProfileID: profile.id)
    }

    private enum PendingConfirmation {
        case revokeRules
        case deleteProfile
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                detailHero

                metadataCard

                RotationReminderSection(
                    intervalDays: profile.rotationIntervalDays,
                    lastRotatedAt: profile.lastRotatedAt,
                    nextRotationDate: RotationReminderPolicy.nextRotationDate(
                        lastRotatedAt: profile.lastRotatedAt,
                        intervalDays: profile.rotationIntervalDays),
                    snoozedUntil: profile.rotationSnoozedUntil,
                    state: model.rotationState(for: profile),
                    remediationTitle: "Replace Token",
                    remediationHint:
                        "Replacing the token resets the reminder and revokes saved exact rules.",
                    updateInterval: {
                        model.updateRotationReminder(for: profile, intervalDays: $0)
                    },
                    snooze: { model.snoozeRotationReminder(for: profile) },
                    remediate: { model.beginReplaceToken(profile) }
                )
                PremiumSection("Active rules") {
                    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                        if activeRules.isEmpty {
                            Text("No active rules.").foregroundStyle(.secondary)
                        } else {
                            ForEach(activeRules) { rule in
                                RuleRow(rule: rule)
                            }
                        }
                    }
                }

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { profileActionButtons }
                    VStack(alignment: .leading, spacing: 8) { profileActionButtons }
                }
                .accessibilityElement(children: .contain)
                .premiumFieldGroup()

                PremiumSection("Receipts for this profile") {
                    ReceiptsView(receipts: profileReceipts, isEmbedded: true)
                        .frame(minHeight: 260)
                }
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle(profile.displayName)
        .confirmationDialog("Confirm destructive action", isPresented: $isConfirmingProfileAction) {
            switch pendingConfirmation {
            case .revokeRules:
                Button("Revoke All Rules", role: .destructive) {
                    model.revokeAllRules(for: profile)
                    pendingConfirmation = nil
                }
            case .deleteProfile:
                Button("Delete Profile", role: .destructive) {
                    model.deleteProfile(profile)
                    pendingConfirmation = nil
                }
            case nil:
                EmptyView()
            }
        } message: {
            Text("This action cannot be undone.")
        }
    }

    private var detailHero: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.lg) {
            EndpointIconView(
                host: profile.baseHost, size: 64, cornerRadius: Theme.Radius.lg, symbolSize: 30,
                prominent: true)

            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                        Text(profile.displayName)
                            .font(.largeTitle.bold())
                        StatusBadge(status: profile.status)
                    }
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text(profile.displayName)
                            .font(.largeTitle.bold())
                        StatusBadge(status: profile.status)
                    }
                }

                Text(profile.baseHost)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: Theme.Spacing.lg)

            Button("Edit") { model.beginEditSecret(profile) }
                .accessibilityLabel("Edit secret metadata")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var metadataCard: some View {
        VStack(spacing: 0) {
            PremiumFieldRow("Service") {
                Text(serviceTypeLabel(profile.serviceType))
            }
            metadataDivider
            PremiumFieldRow("Host") {
                Text(profile.baseHost)
            }
            metadataDivider
            PremiumFieldRow("Auth type") {
                Text(authTypeLabel(profile.authType))
            }
            metadataDivider
            PremiumFieldRow("Token version") {
                Text("\(profile.tokenVersion)")
            }
            metadataDivider
            PremiumFieldRow("Created") {
                Text(dateTime(profile.createdAt))
            }
            metadataDivider
            PremiumFieldRow("Updated") {
                Text(dateTime(profile.updatedAt))
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Secret metadata summary")
        .premiumFieldGroup()
    }

    private var metadataDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }

    @ViewBuilder
    private var profileActionButtons: some View {
        if profile.status == .disabled {
            Button("Enable Profile") { model.enableProfile(profile) }
        } else {
            Button("Disable Profile") { model.disableProfile(profile) }
        }
        Button("Replace Token") { model.beginReplaceToken(profile) }
        Button("Revoke All Rules") {
            pendingConfirmation = .revokeRules
            isConfirmingProfileAction = true
        }
        Button("Delete Profile", role: .destructive) {
            pendingConfirmation = .deleteProfile
            isConfirmingProfileAction = true
        }
    }
}

struct RuleRow: View {
    @EnvironmentObject private var model: AppModel
    let rule: AccessRule
    @State private var isConfirmingRevocation = false

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline) {
                ruleText
                Spacer(minLength: 12)
                revokeButton
            }
            VStack(alignment: .leading, spacing: 10) {
                ruleText
                revokeButton
            }
        }
        .padding(10)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
        .confirmationDialog("Revoke this exact access rule?", isPresented: $isConfirmingRevocation)
        {
            Button("Revoke Rule", role: .destructive) {
                model.revokeRule(rule)
            }
        }
    }

    private var ruleText: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("\(rule.method.rawValue) \(rule.baseHost)\(rule.exactPath)")
                .font(.headline)
                .lineLimit(2)
                .truncationMode(.middle)
            Text(
                "Scope: \(rule.scope.rawValue) · Body SHA-256: \(rule.requestBodySHA256.map { String($0.prefix(12)) } ?? "none") · Token v\(rule.tokenVersion)"
            )
            .font(.caption)
            .foregroundStyle(.secondary)
            .lineLimit(2)
        }
    }

    private var revokeButton: some View {
        Button("Revoke", role: .destructive) { isConfirmingRevocation = true }
            .accessibilityLabel("Revoke exact access rule")
    }
}
