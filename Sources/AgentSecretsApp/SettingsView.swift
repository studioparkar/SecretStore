import AgentSecretsCore
import SwiftUI
import TipKit

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var isEraseAllDataPresented = false
    private let installCLITip = AgentSecretsTips.InstallCLI()
    private let pauseAccessTip = AgentSecretsTips.PauseAccess()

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

    private var defaultRotationBinding: Binding<Int?> {
        Binding(
            get: { model.settings.defaultRotationIntervalDays },
            set: { model.updateSettings(defaultRotationIntervalDays: $0) }
        )
    }

    private var globalPauseBinding: Binding<Bool> {
        Binding(
            get: { model.isPaused },
            set: { newValue in
                if newValue {
                    AgentSecretsTips.invalidatePauseAccess()
                }
                Task {
                    if newValue {
                        await model.pauseAllAccess()
                    } else {
                        await model.resumeAllAccess()
                    }
                }
            }
        )
    }

    private var receiptRetentionBinding: Binding<Int> {
        Binding(
            get: { model.settings.receiptRetentionDays },
            set: { model.updateSettings(retentionDays: $0) }
        )
    }

    private var receiptMaxRowsBinding: Binding<Int> {
        Binding(
            get: { model.settings.receiptMaxRows },
            set: { model.updateSettings(maxRows: $0) }
        )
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
        Form {
            Section("Locking") {
                Picker("Lock timeout", selection: lockTimeoutBinding) {
                    Text("5 minutes").tag(5)
                    Text("10 minutes").tag(10)
                    Text("30 minutes").tag(30)
                    Text("60 minutes").tag(60)
                }
                SettingsHintView(text: "Vault relocks after this much idle time while the app stays open.")
                Toggle("Enable Touch ID", isOn: touchIDBinding)
                    .disabled(!model.settings.touchIDAvailable)
                    .accessibilityLabel("Enable Touch ID")
                SettingsHintView(text: "Unlocks the vault with biometrics on this Mac. Turning it on requires your passphrase once.")
                Toggle("Allow profile discovery while locked", isOn: allowDiscoveryBinding)
                    .accessibilityLabel("Allow profile discovery while locked")
                SettingsHintView(text: "Lets agents list profile names while the vault stays locked. Tokens and secure files remain inaccessible.")
            }

            Section("Rotation reminders") {
                Picker("Default interval", selection: defaultRotationBinding) {
                    Text("Off").tag(Optional<Int>.none)
                    ForEach(RotationReminderPolicy.allowedIntervalDays, id: \.self) { days in
                        Text("\(days) days").tag(Optional(days))
                    }
                }
                .accessibilityLabel("Default rotation reminder interval")
                SettingsHintView(text: "90 days is the default; reminders are local and do not block agent calls.")
            }

            Section("CLI") {
                if model.runtime.managedCLIURL == nil {
                    TipView(installCLITip)
                }
                LabeledContent("Managed CLI path", value: model.runtime.managedCLIURL?.path ?? "Not initialized")
                LabeledContent("User shim path", value: AgentSecretsPaths.defaultUserCLIURL().path)
                Button("Install CLI", action: installCLI)
                    .accessibilityLabel("Install CLI")
                SettingsHintView(text: "Installs the managed CLI into App Support and refreshes the user shim to point at it.")
                if let cliInstallMessage = model.cliInstallMessage {
                    Text(cliInstallMessage)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                SettingsHintView(text: "CLI installation is managed by the app runtime and never exports secrets.")
            }

            Section("Agent Skill") {
                HStack {
                    Button("Install for Claude…") {
                        model.installAgentSkillToPreset(.claude)
                    }
                    .accessibilityLabel("Install SecretStore skill for Claude")

                    Button("Install for Codex…") {
                        model.installAgentSkillToPreset(.codex)
                    }
                    .accessibilityLabel("Install SecretStore skill for Codex")

                    Button("Install to Custom Folder…") {
                        model.installAgentSkillToCustomPath()
                    }
                    .accessibilityLabel("Install SecretStore skill to a custom folder")
                }
                SettingsHintView(text: "Copies the bundled agent-secrets skill into Claude, Codex, or a chosen skills folder. Preset installs ask you to authorize the target folder so sandboxed builds can write there.")
                if let skillInstallMessage = model.skillInstallMessage {
                    Text(skillInstallMessage)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Section("Agent access") {
                if model.runtime.managedCLIURL != nil && !model.isPaused {
                    TipView(pauseAccessTip)
                }
                Toggle("Global pause", isOn: globalPauseBinding)
                    .accessibilityLabel("Global pause toggle")
                SettingsHintView(text: "Immediately blocks new agent calls and saved-rule reuse until you resume access.")
            }

            Section("Receipts") {
                Picker("Receipt retention", selection: receiptRetentionBinding) {
                    Text("30 days").tag(30)
                    Text("90 days").tag(90)
                    Text("180 days").tag(180)
                    Text("365 days").tag(365)
                }
                SettingsHintView(text: "Older receipts are purged automatically after this retention window.")
                Picker("Receipt max rows", selection: receiptMaxRowsBinding) {
                    Text("1,000").tag(1_000)
                    Text("10,000").tag(10_000)
                    Text("50,000").tag(50_000)
                }
                SettingsHintView(text: "Caps how many recent receipts remain in SQLite after automatic cleanup.")
                Button("Export Redacted Diagnostics", action: model.exportDiagnostics)
                    .accessibilityLabel("Export redacted local diagnostics")
                SettingsHintView(text: "Writes a local redacted support bundle. Secrets, JWTs, and tokens are excluded.")
            }

            Section("Runtime") {
                LabeledContent("Version", value: appVersion)
                LabeledContent("Build", value: buildNumber)
                LabeledContent("App support", value: model.runtime.appSupportURL?.path ?? "Not initialized")
                LabeledContent("SQLite", value: model.runtime.databaseURL?.path ?? "Not initialized")
                LabeledContent("IPC socket", value: model.runtime.socketURL?.path ?? "Not initialized")
            }

            Section("Danger Zone") {
                Text("Deleting SecretStore.app does not remove local Application Support files or Keychain items. Use this reset to permanently erase SecretStore data from this Mac.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Erase All Local Data…", role: .destructive) {
                    isEraseAllDataPresented = true
                }
                .accessibilityLabel("Erase all local SecretStore data")
            }
        }
        .formStyle(.grouped)
        .padding()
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

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—"
    }

    private var buildNumber: String {
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "—"
    }

    private func installCLI() {
        model.installCLI()
        AgentSecretsTips.invalidateInstallCLI()
    }
}
