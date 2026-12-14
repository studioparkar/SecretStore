import AgentSecretsCore
import SwiftUI

struct OnboardingView: View {
    @EnvironmentObject private var model: AppModel

    private var steps: [AppModel.OnboardingStep] { AppModel.OnboardingStep.allCases }

    private var progressText: String {
        guard let index = steps.firstIndex(of: model.onboardingStep) else { return "" }
        return "Step \(index + 1) of \(steps.count)"
    }

    private var currentStepIndex: Int {
        steps.firstIndex(of: model.onboardingStep) ?? 0
    }

    private var canFinishCurrentStep: Bool {
        switch model.onboardingStep {
        case .welcome, .installCLI, .secureVault:
            true
        case .addFirstSecret:
            !model.profiles.isEmpty
        }
    }

    private var primaryTitle: String {
        switch model.onboardingStep {
        case .secureVault:
            "Finish Setup"
        default:
            "Continue"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            HStack {
                VStack(alignment: .leading, spacing: 10) {
                    Text(progressText)
                        .font(.caption.weight(.semibold))
                        .textCase(.uppercase)
                        .tracking(0.6)
                        .foregroundStyle(.secondary)
                    HStack(spacing: 6) {
                        ForEach(steps) { step in
                            Capsule()
                                .fill(
                                    step.rawValue <= currentStepIndex
                                        ? Theme.primaryAccent : Theme.insetSurface
                                )
                                .frame(width: step == model.onboardingStep ? 22 : 7, height: 7)
                        }
                    }
                    .accessibilityHidden(true)
                    Text(model.onboardingStep.title)
                        .font(.largeTitle.bold())
                    Text(model.onboardingStep.subtitle)
                        .font(.title3)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("Skip") { model.skipOnboarding() }
                    .accessibilityLabel("Skip onboarding")
            }

            switch model.onboardingStep {
            case .welcome:
                OnboardingCardView(
                    icon: "lock.shield",
                    title: "What SecretStore does",
                    bullets: [
                        "Stores API tokens locally in Keychain.",
                        "Brokers approved HTTPS requests through the signed CLI.",
                        "Returns only redacted responses to agents.",
                        "Writes receipts for allowed, denied, blocked, and failed attempts.",
                    ]
                )
            case .installCLI:
                VStack(alignment: .leading, spacing: 16) {
                    #if APP_STORE
                        BundledAgentToolsView()
                    #else
                        OnboardingCardView(
                            icon: "terminal",
                            title: "Install agent-secrets",
                            bullets: [
                                "The CLI is the only supported agent integration surface.",
                                "Install places a managed binary in the shared group container.",
                                "Invoke that exact path, or manually add its directory to PATH if you want a bare command.",
                                "The app never exposes raw secrets through the CLI.",
                            ]
                        )
                        PremiumSection("CLI path") {
                            PremiumFieldRow("Managed CLI path") {
                                Text(managedCLIPath)
                            }
                        }
                        Button("Install CLI Now", action: installCLI)
                            .buttonStyle(.borderedProminent)
                            .accessibilityLabel("Install CLI now")
                        if let cliInstallMessage = model.cliInstallMessage {
                            Text(cliInstallMessage)
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                    #endif
                }
            case .addFirstSecret:
                VStack(alignment: .leading, spacing: 16) {
                    OnboardingCardView(
                        icon: "key",
                        title: "Create your first profile",
                        bullets: [
                            "GitHub profiles default to https://api.github.com and test against /user.",
                            "Generic profiles support bearer or custom-header auth.",
                            "Stored tokens are masked and cannot be revealed after saving.",
                        ]
                    )
                    if model.profiles.isEmpty {
                        Button("Add Your First API Secret") {
                            model.beginFirstSecretFromOnboarding()
                        }
                        .buttonStyle(.borderedProminent)
                        .accessibilityLabel("Add your first API secret")
                    } else {
                        Text("Profile ready: \(model.profiles.first?.displayName ?? "Configured")")
                            .font(.headline)
                        Text(
                            "You can edit, rotate, disable, or delete profiles later from the Vault."
                        )
                        .foregroundStyle(.secondary)
                    }
                }
            case .secureVault:
                VStack(alignment: .leading, spacing: 16) {
                    OnboardingCardView(
                        icon: "faceid",
                        title: "Secure and review the vault",
                        bullets: [
                            "The vault locks on launch, idle timeout, manual lock, session lock, and sleep.",
                            "Touch ID is optional and uses LocalAuthentication-backed storage when available.",
                            "You can change retention, profile discovery, and pause behavior later in Settings.",
                        ]
                    )
                    if model.settings.touchIDAvailable {
                        if model.settings.touchIDEnabled {
                            Label("Touch ID enabled", systemImage: "checkmark.shield")
                                .foregroundStyle(.green)
                        } else {
                            Button("Enable Touch ID") { model.setTouchIDEnabled(true) }
                                .buttonStyle(.borderedProminent)
                                .accessibilityLabel("Enable Touch ID")
                        }
                    } else {
                        Label(
                            "Touch ID unavailable on this Mac",
                            systemImage: "exclamationmark.triangle"
                        )
                        .foregroundStyle(.secondary)
                    }
                    if let touchIDError = model.touchIDError {
                        Text(touchIDError)
                            .font(.callout)
                            .foregroundStyle(.red)
                    }
                }
            }

            HStack {
                if model.onboardingStep != .welcome {
                    Button("Back") { model.goBackOnboarding() }
                        .accessibilityLabel("Go back onboarding")
                }
                Spacer()
                Button(primaryTitle) { model.advanceOnboarding() }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canFinishCurrentStep)
                    .accessibilityLabel(primaryTitle)
            }
        }
        .padding(40)
        .frame(maxWidth: 820, alignment: .leading)
        .background(
            Theme.elevatedSurface,
            in: RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
        )
        .overlay {
            RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
                .stroke(Theme.hairline, lineWidth: 1)
        }
        .shadow(color: .black.opacity(0.05), radius: 24, y: 10)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .padding(40)
        .background {
            Theme.appBackground
                .ignoresSafeArea()
        }
    }

    #if !APP_STORE
        private var managedCLIPath: String {
            model.runtime.managedCLIURL?.path ?? (try? AgentSecretsPaths.managedCLIURL().path)
                ?? "Not initialized"
        }

        private func installCLI() {
            model.installCLI()
            AgentSecretsTips.invalidateInstallCLI()
        }
    #endif
}
