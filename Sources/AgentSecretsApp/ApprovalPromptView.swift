import AgentSecretsCore
import SwiftUI

extension ApprovalPromptTargetKind {
    fileprivate var explanationText: String {
        switch self {
        case .profile:
            return
                "The app will attach the secret and send this request.\nThe agent will receive the API response after redaction.\nThe agent will not see the secret or authentication headers.\nAlways allow exact request applies only to this method, host, path, token version, and request body hash."
        case .secureFile:
            return
                "The app will use the secure file inside SecretStore to perform this operation.\nThe agent will receive redacted output after the operation completes.\nThe agent will not see the secure file material or derived credentials.\nAlways allow exact operation applies only to this secure file, operation facts, file version, and input hash."
        }
    }

    fileprivate var confirmationTitle: String {
        switch self {
        case .profile:
            return "Always allow this exact request?"
        case .secureFile:
            return "Always allow this exact operation?"
        }
    }

    fileprivate var confirmationMessage: String {
        switch self {
        case .profile:
            return
                "This saves an exact rule for this agent, profile, method, host, path, token version, and request body hash."
        case .secureFile:
            return
                "This saves an exact rule for this agent, secure file, operation facts, file version, and input hash."
        }
    }

    fileprivate var persistentButtonTitle: String {
        switch self {
        case .profile:
            return "Always Allow Exact Request"
        case .secureFile:
            return "Always Allow Exact Operation"
        }
    }
}

struct ApprovalPromptView: View {
    @EnvironmentObject private var model: AppModel
    let prompt: ApprovalPrompt
    @State private var isConfirmingPersistentApproval = false

    var body: some View {
        VStack {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                HStack(alignment: .center, spacing: Theme.Spacing.md) {
                    ZStack {
                        RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                            .fill(Theme.primaryAccent.opacity(0.14))
                        Image(systemName: "exclamationmark.shield.fill")
                            .font(.system(size: 22, weight: .semibold))
                            .foregroundStyle(Theme.primaryAccent)
                    }
                    .frame(width: 48, height: 48)

                    Text("Approval required")
                        .font(.title3.weight(.semibold))

                    Spacer()

                    countdownView
                }

                Text(prompt.targetKind.explanationText)
                    .font(.callout)
                    .foregroundStyle(.secondary)

                metadataCard

                if let warningText = prompt.warningText {
                    WarningLabel(text: warningText)
                }
                if prompt.signingStatus != .signed {
                    WarningLabel(text: "Invoking process is \(signingLabel(prompt.signingStatus)).")
                }

                HStack(alignment: .center, spacing: Theme.Spacing.md) {
                    HStack(spacing: Theme.Spacing.sm) {
                        Button("Allow once") { model.decideApproval(.allowOnce) }
                            .buttonStyle(.borderedProminent)
                        Button("Allow 15 min") { model.decideApproval(.temporary15m) }
                        Button(
                            prompt.targetKind == .profile
                                ? "Always allow exact request" : "Always allow exact operation"
                        ) {
                            isConfirmingPersistentApproval = true
                        }
                    }

                    Spacer(minLength: Theme.Spacing.lg)

                    HStack(spacing: Theme.Spacing.sm) {
                        Button("Deny") { model.decideApproval(.denied) }
                            .accessibilityLabel("Deny request")
                        Button("Deny & pause 15 min", role: .destructive) {
                            model.decideApproval(.denyAndPause)
                        }
                        .accessibilityLabel("Deny request and pause this agent for 15 minutes")
                        .tint(Theme.statusDanger)
                    }
                }
                .accessibilityElement(children: .contain)
            }
            .padding(Theme.Spacing.xl)
            .background(
                Theme.elevatedSurface,
                in: RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
                    .stroke(Theme.hairline, lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.08), radius: 24, y: 10)
            .frame(maxWidth: 920)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Approval prompt for \(prompt.agentDisplayName)")
        .accessibilityAddTraits(.isModal)
        .confirmationDialog(
            prompt.targetKind.confirmationTitle, isPresented: $isConfirmingPersistentApproval
        ) {
            Button(prompt.targetKind.persistentButtonTitle, role: .destructive) {
                model.decideApproval(.persistentExact)
            }
        } message: {
            Text(prompt.targetKind.confirmationMessage)
        }
    }

    private var metadataCard: some View {
        VStack(spacing: 0) {
            PremiumFieldRow("Agent") { Text(prompt.agentDisplayName) }
            promptDivider
            PremiumFieldRow("Executable") { Text(prompt.executablePath) }
            promptDivider
            PremiumFieldRow("Signing status") { Text(signingLabel(prompt.signingStatus)) }
            promptDivider
            PremiumFieldRow("Purpose") { Text(prompt.purpose) }
            promptDivider
            PremiumFieldRow(prompt.targetLabel) { Text(prompt.targetDisplayName) }
            promptDivider
            PremiumFieldRow(prompt.actionLabel) { Text(prompt.actionValue) }
            promptDivider
            PremiumFieldRow(prompt.payloadByteLabel) { Text("\(prompt.payloadByteCount)") }
            promptDivider
            PremiumFieldRow(prompt.payloadHashLabel) {
                Text(prompt.payloadSHA256.map { String($0.prefix(12)) } ?? "none")
            }
        }
        .premiumFieldGroup()
    }

    private var promptDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }

    @ViewBuilder private var countdownView: some View {
        if let shownAt = model.approvalPromptShownAt {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = max(
                    0,
                    Int(
                        AgentSecretsConstants.approvalTimeoutSeconds
                            - context.date.timeIntervalSince(shownAt)))
                Label(
                    "Expires in \(remaining / 60):\(String(format: "%02d", remaining % 60))",
                    systemImage: "clock"
                )
                .font(.caption.monospacedDigit().weight(.semibold))
                .foregroundStyle(remaining <= 15 ? Theme.statusDanger : Theme.primaryAccent)
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.xs)
                .background(
                    (remaining <= 15 ? Theme.statusDanger : Theme.primaryAccent).opacity(0.14),
                    in: Capsule()
                )
                .accessibilityLabel("Approval expires in \(remaining) seconds")
            }
        }
    }
}
