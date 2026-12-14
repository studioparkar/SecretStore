import AgentSecretsCore
import SwiftUI
import TipKit

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var isEraseAllDataPresented = false
    @State private var isUpdatingGlobalPause = false
    private let pauseAccessTip = AgentSecretsTips.PauseAccess()

    private var shouldShowPauseAccessTip: Bool {
        #if APP_STORE
            !model.isPaused
        #else
            model.runtime.managedCLIURL != nil && !model.isPaused
        #endif
    }

    private var lockTimeoutBinding: Binding<Int> {
        Binding(
            get: { model.settings.lockTimeoutMinutes },
            set: { model.updateSettings(lockTimeout: $0) }
        )
    }

    private var touchIDBinding: Binding<Bool> {
        Binding(
            get: { model.settings.touchIDEnabled },
            set: { model.setTouchIDEnabled($0) }
        )
    }

    private var allowDiscoveryBinding: Binding<Bool> {
        Binding(
            get: { model.settings.allowProfileDiscoveryWhileLocked },
            set: { model.updateSettings(allowDiscovery: $0) }
        )
    }

    private var notifyOnLockedVaultAttemptBinding: Binding<Bool> {
        Binding(
            get: { model.settings.notifyOnLockedVaultAttempt },
            set: { model.updateSettings(notifyOnLockedVaultAttempt: $0) }
        )
    }

    private var globalPauseBinding: Binding<Bool> {
        Binding(
            get: { model.isPaused },
            set: { setGlobalPause($0) }
        )
    }

    private func setGlobalPause(_ newValue: Bool) {
        guard !isUpdatingGlobalPause, newValue != model.isPaused else { return }

        isUpdatingGlobalPause = true
        if newValue {
            AgentSecretsTips.invalidatePauseAccess()
        }

        Task { @MainActor in
            defer { isUpdatingGlobalPause = false }

            if newValue {
                await model.pauseAllAccess()
            } else {
                await model.resumeAllAccess()
            }
        }
    }

    private var touchIDPromptBinding: Binding<Bool> {
        Binding(
            get: { model.touchIDEnablePromptPresented },
            set: {
                if !$0 {
                    model.cancelEnableTouchID()
                }
            }
        )
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    PremiumSection("Locking") {
                        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            PremiumFieldRow("Lock timeout") {
                                Picker("Lock timeout", selection: lockTimeoutBinding) {
                                    Text("5 minutes").tag(5)
                                    Text("10 minutes").tag(10)
                                    Text("30 minutes").tag(30)
                                    Text("60 minutes").tag(60)
                                }
                                .labelsHidden()
                                .accessibilityLabel("Lock timeout")
                            }
                            SettingsHintView(
                                text:
                                    "Vault relocks after this much idle time while the app stays open."
                            )
                            Divider().overlay(Theme.hairline)
                            SettingsToggleRow(
                                "Enable Touch ID", isOn: touchIDBinding,
                                isDisabled: !model.settings.touchIDAvailable)
                            SettingsHintView(
                                text:
                                    "Use Touch ID to unlock the vault on this Mac. Requires your password once to turn on."
                            )
                        }
                    }

                    PremiumSection("While locked") {
                        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            SettingsToggleRow(
                                "Allow profile discovery while locked", isOn: allowDiscoveryBinding)
                            SettingsHintView(
                                text:
                                    "Lets agents list profile names while the vault stays locked. Tokens and secure files remain inaccessible."
                            )
                            Divider().overlay(Theme.hairline)
                            SettingsToggleRow(
                                "Notify when agents hit locked vault",
                                isOn: notifyOnLockedVaultAttemptBinding)
                            SettingsHintView(
                                text:
                                    "Shows a local unlock notification for locked brokered attempts. The app only comes forward when you click the notification."
                            )
                        }
                    }

                    PremiumSection("Agent access") {
                        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            if shouldShowPauseAccessTip {
                                TipView(pauseAccessTip)
                            }
                            SettingsToggleRow(
                                "Global pause", isOn: globalPauseBinding,
                                isDisabled: isUpdatingGlobalPause,
                                accessibilityLabel: "Global pause toggle")
                            SettingsHintView(
                                text:
                                    "Immediately blocks new agent calls and saved-rule reuse until you resume access."
                            )
                        }
                    }

                    PremiumSection("Setup & Maintenance") {
                        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            NavigationLink("CLI & Agent Skill") { CLIAgentSkillSettingsView() }
                            NavigationLink("Rotation Reminders") { RotationReminderSettingsView() }
                            NavigationLink("Receipts & Diagnostics") { ReceiptsSettingsView() }
                            NavigationLink("Runtime Info") { RuntimeInfoSettingsView() }
                            NavigationLink("Privacy Policy") { PrivacyPolicyView() }
                            Divider().overlay(Theme.hairline)
                            Button("Show Onboarding Again") {
                                model.replayOnboardingForTesting()
                            }
                            .accessibilityLabel("Show onboarding again")
                        }
                    }

                    VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                        Label("Danger Zone", systemImage: "exclamationmark.triangle.fill")
                            .font(.headline)
                            .foregroundStyle(Theme.statusDanger)
                        Label {
                            Text(
                                "Deleting SecretStore.app does not remove local Application Support files or Keychain items. Use this reset to permanently erase SecretStore data from this Mac."
                            )
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(Theme.statusDanger)
                        }
                        Button("Erase All Local Data…", role: .destructive) {
                            isEraseAllDataPresented = true
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Theme.statusDanger)
                        .accessibilityLabel("Erase all local SecretStore data")
                    }
                    .padding(Theme.Spacing.lg)
                    .background(
                        Theme.statusDanger.opacity(0.06),
                        in: RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                            .stroke(Theme.statusDanger.opacity(0.22), lineWidth: 1)
                    )
                }
                .padding(Theme.Spacing.lg)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(Theme.paneBackground)
            .sheet(isPresented: touchIDPromptBinding) {
                TouchIDEnableSheet()
                    .environmentObject(model)
            }
            .sheet(isPresented: $isEraseAllDataPresented) {
                EraseAllDataSheet()
                    .environmentObject(model)
            }
            .navigationTitle("Settings")
        }
    }
}

/// A settings switch whose title wraps onto more lines instead of clipping, with the
/// switch pinned to the trailing edge.
private struct SettingsToggleRow: View {
    let title: String
    let isOn: Binding<Bool>
    let isDisabled: Bool
    let accessibilityLabel: String

    init(
        _ title: String, isOn: Binding<Bool>, isDisabled: Bool = false,
        accessibilityLabel: String? = nil
    ) {
        self.title = title
        self.isOn = isOn
        self.isDisabled = isDisabled
        self.accessibilityLabel = accessibilityLabel ?? title
    }

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.md) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityHidden(true)
            Toggle(title, isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .disabled(isDisabled)
                .accessibilityLabel(accessibilityLabel)
        }
    }
}
