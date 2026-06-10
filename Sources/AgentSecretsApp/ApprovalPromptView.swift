import AgentSecretsCore
import SwiftUI

private extension ApprovalPromptTargetKind {
    var explanationText: String {
        switch self {
        case .profile:
            return "The app will attach the secret and send this request.\nThe agent will receive the API response after redaction.\nThe agent will not see the secret or authentication headers.\nAlways allow exact request applies only to this method, host, path, token version, and request body hash."
        case .secureFile:
            return "The app will use the secure file inside SecretStore to perform this operation.\nThe agent will receive redacted output after the operation completes.\nThe agent will not see the secure file material or derived credentials.\nAlways allow exact operation applies only to this secure file, operation facts, file version, and input hash."
        }
    }

    var confirmationTitle: String {
        switch self {
        case .profile:
            return "Always allow this exact request?"
        case .secureFile:
            return "Always allow this exact operation?"
        }
    }

    var confirmationMessage: String {
        switch self {
        case .profile:
            return "This saves an exact rule for this agent, profile, method, host, path, token version, and request body hash."
        case .secureFile:
            return "This saves an exact rule for this agent, secure file, operation facts, file version, and input hash."
        }
    }

    var persistentButtonTitle: String {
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
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Approval required", systemImage: "exclamationmark.shield")
                    .font(.headline)
                Spacer()
                Button("Deny") { model.decideApproval(.denied) }
                    .accessibilityLabel("Deny request")
            }

            Text(prompt.targetKind.explanationText)
                .font(.callout)
                .foregroundStyle(.secondary)

            Grid(alignment: .leading, horizontalSpacing: 24, verticalSpacing: 8) {
                GridRow { Text("Agent").foregroundStyle(.secondary); Text(prompt.agentDisplayName) }
                GridRow { Text("Executable").foregroundStyle(.secondary); Text(prompt.executablePath) }
                GridRow { Text("Signing status").foregroundStyle(.secondary); Text(signingLabel(prompt.signingStatus)) }
                GridRow { Text("Purpose").foregroundStyle(.secondary); Text(prompt.purpose) }
                GridRow { Text(prompt.targetLabel).foregroundStyle(.secondary); Text(prompt.targetDisplayName) }
                GridRow { Text(prompt.actionLabel).foregroundStyle(.secondary); Text(prompt.actionValue) }
                GridRow { Text(prompt.payloadByteLabel).foregroundStyle(.secondary); Text("\(prompt.payloadByteCount)") }
                GridRow { Text(prompt.payloadHashLabel).foregroundStyle(.secondary); Text(prompt.payloadSHA256.map { String($0.prefix(12)) } ?? "none") }
            }

            if let warningText = prompt.warningText {
                WarningLabel(text: warningText)
            }
            if prompt.signingStatus != .signed {
                WarningLabel(text: "Invoking process is \(signingLabel(prompt.signingStatus)).")
            }

            HStack {
                Button("Allow once") { model.decideApproval(.allowOnce) }
                    .buttonStyle(.borderedProminent)
                Button("Allow 15 min") { model.decideApproval(.temporary15m) }
                Button(prompt.targetKind == .profile ? "Always allow exact request" : "Always allow exact operation") {
                    isConfirmingPersistentApproval = true
                }
                Button("Deny and pause this agent for 15 minutes") { model.decideApproval(.denyAndPause) }
            }
            .accessibilityElement(children: .contain)
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(.orange, lineWidth: 1))
        .shadow(radius: 12)
        .frame(maxWidth: 920)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Approval prompt for \(prompt.agentDisplayName)")
        .accessibilityAddTraits(.isModal)
        .confirmationDialog(prompt.targetKind.confirmationTitle, isPresented: $isConfirmingPersistentApproval) {
            Button(prompt.targetKind.persistentButtonTitle, role: .destructive) {
                model.decideApproval(.persistentExact)
            }
        } message: {
            Text(prompt.targetKind.confirmationMessage)
        }
    }
}
