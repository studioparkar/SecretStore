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
    /// Measured height of the details at the real width; caps the scroll view so short
    /// prompts don't stretch while tall ones scroll instead of clipping.
    @State private var detailsHeight: CGFloat = 0

    /// Share of the available height the prompt may use, so it never runs off-screen.
    private static let maxHeightFraction: CGFloat = 0.92
    /// At or below this many seconds the countdown switches to the urgent style.
    private static let urgentCountdownSeconds = 15
    /// Derived from `AgentIdentityResolver`: saved exact rules are only offered when the
    /// invoking process could be verified (same user, stable parent, signature or file hash).
    private static let persistentRulesUnavailableReason =
        "Saved rules need a verified agent. SecretStore couldn't verify the process that made this request, so only one-time and 15-minute approvals are available."

    var body: some View {
        GeometryReader { proxy in
            card
                .frame(maxWidth: 920)
                .frame(maxHeight: proxy.size.height * Self.maxHeightFraction)
                .frame(width: proxy.size.width, height: proxy.size.height)
        }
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

    /// Header and decision buttons stay pinned; only the details scroll when space runs out.
    private var card: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
                .padding([.horizontal, .top], Theme.Spacing.xl)
                .padding(.bottom, Theme.Spacing.lg)

            Divider().overlay(Theme.hairline)

            // `ViewThatFits` measures ideal (unwrapped) height, under-estimates wrapped text and
            // clips the last details. Measure the real height and let the scroll view shrink to it.
            ScrollView {
                details
                    .onGeometryChange(for: CGFloat.self) {
                        $0.size.height
                    } action: {
                        detailsHeight = $0
                    }
            }
            .scrollBounceBehavior(.basedOnSize)
            .frame(maxHeight: detailsHeight > 0 ? detailsHeight : nil)

            Divider().overlay(Theme.hairline)

            decisionArea
                .padding([.horizontal, .bottom], Theme.Spacing.xl)
                .padding(.top, Theme.Spacing.lg)
        }
        .background(
            Theme.elevatedSurface,
            in: RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
                .stroke(Theme.hairline, lineWidth: 1)
        )
        .shadow(color: Theme.elevationShadow, radius: 24, y: 10)
    }

    private var header: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.md) {
            ZStack {
                RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                    .fill(.quaternary)
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            .frame(width: 48, height: 48)
            .accessibilityHidden(true)

            Text("Approval required")
                .font(.title3.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: Theme.Spacing.md)

            countdownView
        }
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
            Text(prompt.targetKind.explanationText)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            metadataCard

            if let warningText = prompt.warningText {
                WarningLabel(text: warningText)
            }
            signingExplanation
        }
        .padding(.horizontal, Theme.Spacing.xl)
        .padding(.vertical, Theme.Spacing.lg)
    }

    private var metadataCard: some View {
        VStack(spacing: 0) {
            PremiumFieldRow("Agent") {
                Text(prompt.agentDisplayName)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            promptDivider
            PremiumFieldRow("Executable") {
                if prompt.executablePath.isEmpty {
                    Text("Unavailable")
                        .foregroundStyle(.secondary)
                } else {
                    TechnicalText(prompt.executablePath)
                }
            }
            promptDivider
            PremiumFieldRow("Signing status") { SigningBadge(status: prompt.signingStatus) }
            promptDivider
            PremiumFieldRow("Purpose") {
                Text(prompt.purpose)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            promptDivider
            PremiumFieldRow(prompt.targetLabel) {
                Text(prompt.targetDisplayName)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            promptDivider
            PremiumFieldRow(prompt.actionLabel) { actionValueView }
            promptDivider
            PremiumFieldRow(prompt.payloadByteLabel) {
                Text("\(prompt.payloadByteCount)")
                    .monospacedDigit()
            }
            promptDivider
            PremiumFieldRow(prompt.payloadHashLabel) {
                if let payloadSHA256 = prompt.payloadSHA256 {
                    TechnicalText(payloadSHA256)
                } else {
                    Text("None")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .premiumFieldGroup()
    }

    /// Method and URL, with the query string on its own line. Display only: the
    /// prompt's stored `actionValue` is never altered.
    @ViewBuilder private var actionValueView: some View {
        let value = prompt.actionValue
        if let queryStart = value.firstIndex(of: "?") {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                TechnicalText(String(value[..<queryStart]))
                TechnicalText(String(value[queryStart...]))
            }
        } else {
            TechnicalText(value)
        }
    }

    @ViewBuilder private var signingExplanation: some View {
        switch prompt.signingStatus {
        case .signed:
            EmptyView()
        case .unsigned:
            WarningLabel(
                text:
                    "The invoking process is unsigned. SecretStore can only identify it by its file hash. Approve only if you recognize this executable.",
                tone: .danger)
        case .changed:
            WarningLabel(
                text:
                    "The invoking process's signature changed since SecretStore last saw it. Approve only if you expected this change.",
                tone: .danger)
        case .unknown:
            WarningLabel(
                text:
                    "SecretStore couldn't verify the invoking process. Approve only if you expected this request.",
                tone: .warning)
        }
    }

    private var decisionArea: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .center, spacing: Theme.Spacing.md) {
                    allowButtons
                    Spacer(minLength: Theme.Spacing.lg)
                    denyButtons
                }
                VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    allowButtons
                    denyButtons
                }
            }

            if !prompt.persistentRulesAllowed {
                Label(Self.persistentRulesUnavailableReason, systemImage: "lock.fill")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityElement(children: .contain)
    }

    private var allowButtons: some View {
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
            .disabled(!prompt.persistentRulesAllowed)
            .help(prompt.persistentRulesAllowed ? "" : Self.persistentRulesUnavailableReason)
            .accessibilityHint(
                prompt.persistentRulesAllowed ? "" : Self.persistentRulesUnavailableReason)
        }
        .fixedSize()
    }

    private var denyButtons: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Button("Deny") { model.decideApproval(.denied) }
                .accessibilityLabel("Deny request")
            Button("Deny & pause 15 min", role: .destructive) {
                model.decideApproval(.denyAndPause)
            }
            .accessibilityLabel("Deny request and pause this agent for 15 minutes")
            .tint(Theme.statusDanger)
        }
        .fixedSize()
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
                let time = "\(remaining / 60):\(String(format: "%02d", remaining % 60))"
                let isUrgent = remaining <= Self.urgentCountdownSeconds
                StatusPill(
                    isUrgent ? "Expiring in \(time)" : "Expires in \(time)",
                    tone: isUrgent ? .danger : .neutral,
                    systemImage: isUrgent ? "clock.badge.exclamationmark" : "clock"
                )
                .monospacedDigit()
                .accessibilityLabel("Approval expires in \(remaining) seconds")
            }
        }
    }
}
