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
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: Theme.Spacing.lg) {
                heroIcon
                heroTitleBlock(stacked: false)
                Spacer(minLength: Theme.Spacing.lg)
                editButton
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                HStack(alignment: .center, spacing: Theme.Spacing.lg) {
                    heroIcon
                    heroTitleBlock(stacked: true)
                }
                editButton
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var heroIcon: some View {
        EndpointIconView(
            host: profile.baseHost, size: 64, cornerRadius: Theme.Radius.lg, symbolSize: 30,
            prominent: true)
    }

    private func heroTitleBlock(stacked: Bool) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if stacked {
                Text(profile.displayName)
                    .font(.largeTitle.bold())
                    .fixedSize(horizontal: false, vertical: true)
                heroPills
            } else {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                    Text(profile.displayName)
                        .font(.largeTitle.bold())
                    heroPills
                }
            }

            TechnicalText(profile.baseHost)
                .foregroundStyle(.secondary)
        }
    }

    private var heroPills: some View {
        HStack(spacing: Theme.Spacing.xs) {
            StatusBadge(status: profile.status)
            StatusPill("Token v\(profile.tokenVersion)", tone: .neutral, systemImage: "number")
        }
    }

    private var editButton: some View {
        Button("Edit") { model.beginEditSecret(profile) }
            .accessibilityLabel("Edit secret metadata")
    }

    private var metadataCard: some View {
        VStack(spacing: 0) {
            PremiumFieldRow("Service") {
                Text(serviceTypeLabel(profile.serviceType))
            }
            metadataDivider
            PremiumFieldRow("Host") {
                TechnicalText(profile.baseHost)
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
        TimelineView(.periodic(from: .now, by: 15)) { context in
            let lifecycle = RuleLifecycle(
                expiresAt: rule.expiresAt, revokedAt: rule.revokedAt, now: context.date)
            // One layout at every width: summary, then Revoke, so actions don't jump around.
            VStack(alignment: .leading, spacing: 10) {
                AccessRuleSummary(rule: rule, now: context.date)
                if lifecycle.isActive { revokeButton }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(Theme.Spacing.md)
        .background(
            Theme.insetSurface,
            in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.hairline, lineWidth: 1)
        )
        .confirmationDialog("Revoke this exact access rule?", isPresented: $isConfirmingRevocation)
        {
            Button("Revoke Rule", role: .destructive) {
                model.revokeRule(rule)
            }
        }
    }

    private var revokeButton: some View {
        Button("Revoke", role: .destructive) { isConfirmingRevocation = true }
            .accessibilityLabel("Revoke exact access rule")
    }
}

/// Full, untruncated description of an exact profile rule: lifecycle pill,
/// scope, method + URL (query on its own line), full body SHA-256 and token version.
struct AccessRuleSummary: View {
    let rule: AccessRule
    let now: Date

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            RuleLifecycleHeader(
                scope: rule.scope, expiresAt: rule.expiresAt, revokedAt: rule.revokedAt,
                revokedReason: rule.revokedReason, now: now)
            ExactRequestText(method: rule.method, host: rule.baseHost, exactPath: rule.exactPath)
            RuleHashLine(label: "Body SHA-256", value: rule.requestBodySHA256)
            Text("Token v\(rule.tokenVersion)")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Method + host + path in full; the query string, if any, sits on its own line.
struct ExactRequestText: View {
    let method: HTTPMethod
    let host: String
    let exactPath: String

    var body: some View {
        let parts = exactPath.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        VStack(alignment: .leading, spacing: 2) {
            TechnicalText("\(method.rawValue) \(host)\(parts.first.map(String.init) ?? "")")
                .fontWeight(.semibold)
            if parts.count > 1 {
                TechnicalText("?\(parts[1])")
                    .foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// A labelled full hash (never shortened), or "none" when absent.
struct RuleHashLine: View {
    let label: String
    let value: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            if let value {
                TechnicalText(value)
            } else {
                Text("None")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

/// Lifecycle pill + scope label, with the revocation reason as secondary text.
struct RuleLifecycleHeader: View {
    let scope: RuleScope
    let expiresAt: Date?
    let revokedAt: Date?
    let revokedReason: String?
    let now: Date

    var body: some View {
        let lifecycle = RuleLifecycle(expiresAt: expiresAt, revokedAt: revokedAt, now: now)
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: Theme.Spacing.sm) {
                lifecycle.pill
                Text(ruleScopeLabel(scope))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("Scope: \(ruleScopeLabel(scope))")
            }
            if lifecycle == .revoked, let revokedReason {
                Text(ruleRevocationReasonLabel(revokedReason))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// Lifecycle shared by profile access rules and secure-file operation rules.
enum RuleLifecycle: Equatable {
    case active
    case expiring(in: TimeInterval)
    case expired
    case revoked

    init(expiresAt: Date?, revokedAt: Date?, now: Date) {
        if revokedAt != nil {
            self = .revoked
        } else if let expiresAt {
            let remaining = expiresAt.timeIntervalSince(now)
            self = remaining > 0 ? .expiring(in: remaining) : .expired
        } else {
            self = .active
        }
    }

    var isActive: Bool {
        switch self {
        case .active, .expiring: true
        case .expired, .revoked: false
        }
    }

    @MainActor @ViewBuilder
    var pill: some View {
        switch self {
        case .active:
            StatusPill("Active", tone: .ok, systemImage: "checkmark.circle.fill")
        case .expiring(let remaining):
            StatusPill(
                "Expires in \(Self.remainingLabel(remaining))", tone: .warning,
                systemImage: "timer")
        case .expired:
            StatusPill("Expired", tone: .neutral, systemImage: "clock.badge.xmark")
        case .revoked:
            StatusPill("Revoked", tone: .neutral, systemImage: "xmark.circle.fill")
        }
    }

    private static func remainingLabel(_ remaining: TimeInterval) -> String {
        let minutes = Int((remaining / 60).rounded(.up))
        if minutes < 60 { return "\(max(1, minutes))m" }
        let hours = Int((remaining / 3600).rounded(.up))
        if hours < 48 { return "\(hours)h" }
        return "\(Int((remaining / 86_400).rounded(.up)))d"
    }
}

func ruleScopeLabel(_ scope: RuleScope) -> String {
    switch scope {
    case .temporary15m: "15 min"
    case .persistentExact: "Always (exact)"
    }
}

/// Human text for stored revocation reasons; unknown reasons fall back to sentence case.
func ruleRevocationReasonLabel(_ reason: String) -> String {
    switch reason {
    case "user_revoked": "Revoked by you"
    case "agent_revoked": "All rules for this agent were revoked"
    case "profile_deleted": "Profile deleted"
    case "token_rotated": "Token replaced"
    case "secure_file_deleted": "Secure file deleted"
    case "secure_file_replaced": "Secure file replaced"
    case "secure_file_metadata_changed": "Secure file details changed"
    default:
        reason.replacing("_", with: " ").lowercased().capitalizedFirstLetter
    }
}

extension String {
    fileprivate var capitalizedFirstLetter: String {
        prefix(1).uppercased() + dropFirst()
    }
}
