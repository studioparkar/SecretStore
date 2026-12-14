import AgentSecretsCore
import SwiftUI
import TipKit

@MainActor
extension AppModel.CLIInstallStatus {
    var pill: StatusPill {
        switch self {
        case .notInstalled:
            StatusPill("Not installed", tone: .neutral, systemImage: "minus.circle.fill")
        case .installed:
            StatusPill("Installed", tone: .ok, systemImage: "checkmark.circle.fill")
        case .upToDate:
            StatusPill("Up to date", tone: .ok, systemImage: "checkmark.circle.fill")
        case .repaired:
            StatusPill("Repaired", tone: .ok, systemImage: "wrench.and.screwdriver.fill")
        case .repairNeeded:
            StatusPill(
                "Repair needed", tone: .warning, systemImage: "exclamationmark.triangle.fill")
        case .failed:
            StatusPill("Install failed", tone: .danger, systemImage: "xmark.octagon.fill")
        case .appStoreBundled:
            StatusPill("Bundled with app", tone: .ok, systemImage: "shippingbox.fill")
        }
    }
}

@MainActor
extension AppModel.AgentSkillInstallStatus {
    /// `nil` when the state is unknown: showing "Not installed" there would be a false status.
    var pill: StatusPill? {
        switch self {
        case .unknown:
            nil
        case .installed:
            StatusPill("Installed", tone: .ok, systemImage: "checkmark.circle.fill")
        case .failed:
            StatusPill("Install failed", tone: .danger, systemImage: "xmark.octagon.fill")
        case .bundledSkillMissing:
            StatusPill(
                "Bundled skill missing", tone: .danger, systemImage: "questionmark.folder.fill")
        }
    }
}

/// A `PremiumSection` layout with a status pill beside the section title.
private struct StatusSection<Content: View>: View {
    let title: String
    let pill: StatusPill?
    let content: Content

    init(_ title: String, pill: StatusPill?, @ViewBuilder content: () -> Content) {
        self.title = title
        self.pill = pill
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                Text(title)
                    .font(.headline)
                if let pill { pill }
            }
            content
                .frame(maxWidth: .infinity, alignment: .leading)
                .premiumFieldGroup()
        }
    }
}

/// Install outcome detail shown under a status pill: full text, wrapping, selectable.
private struct InstallDetailText: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.footnote)
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
    }
}

#if APP_STORE
    struct BundledAgentToolsView: View {
        private static let cliPath = AppModel.bundledCLIURL.path
        private static let versionCommand =
            "'" + cliPath.replacingOccurrences(of: "'", with: "'\\''")
            + "' version --json"
        private static let skillURL = Bundle.main.url(
            forResource: "SKILL", withExtension: "md", subdirectory: "skills/agent-secrets"
        )

        var body: some View {
            StatusSection("Bundled CLI", pill: AppModel.CLIInstallStatus.appStoreBundled.pill) {
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    PremiumFieldRow("CLI path") {
                        CopyValueView(
                            value: Self.cliPath, copyLabel: "bundled CLI path", monospaced: true)
                    }
                    SettingsHintView(
                        text:
                            "Set your agent’s executable to this path. Keep SecretStore open for agent requests."
                    )
                    Divider().overlay(Theme.hairline)
                    PremiumFieldRow("Terminal command") {
                        CopyValueView(
                            value: Self.versionCommand, copyLabel: "CLI version command",
                            monospaced: true)
                    }
                    SettingsHintView(
                        text:
                            "Run this command in Terminal to check the CLI version. Keep the quotes around the path."
                    )
                }
            }

            StatusSection(
                "Agent Skill",
                pill: Self.skillURL == nil
                    ? AppModel.AgentSkillInstallStatus.bundledSkillMissing.pill
                    : AppModel.CLIInstallStatus.appStoreBundled.pill
            ) {
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    if let skillURL = Self.skillURL {
                        PremiumFieldRow("Skill path") {
                            CopyValueView(
                                value: skillURL.path, copyLabel: "bundled skill path",
                                monospaced: true)
                        }
                        SettingsHintView(
                            text:
                                "Point your agent to this read-only guide. In its examples, use the full CLI path above in place of agent-secrets."
                        )
                    } else {
                        InstallDetailText(
                            text:
                                "SecretStore couldn’t find the bundled skill. Download SecretStore again from the App Store."
                        )
                    }
                }
            }
        }
    }
#endif

struct CLIAgentSkillSettingsView: View {
    #if !APP_STORE
        @EnvironmentObject private var model: AppModel
        private let installCLITip = AgentSecretsTips.InstallCLI()
    #endif

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                #if APP_STORE
                    BundledAgentToolsView()
                #else
                    StatusSection("CLI", pill: model.cliStatus.pill) {
                        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            if model.runtime.managedCLIURL == nil {
                                TipView(installCLITip)
                            }
                            PremiumFieldRow("Managed CLI path") {
                                ManagedCLIPathValue(path: managedCLIPath)
                            }
                            Divider().overlay(Theme.hairline)
                            if model.isCLIRepairRecommended {
                                SettingsHintView(
                                    text:
                                        "CLI execution was blocked. Repair reinstalls the managed CLI safely."
                                )
                            }
                            Button(cliActionLabel, action: installCLI)
                                .accessibilityLabel(cliActionLabel)
                            SettingsHintView(
                                text:
                                    "Installs the managed CLI into the shared group container."
                            )
                            SettingsHintView(
                                text:
                                    "Invoke the exact path above, or manually add its directory to PATH if you want to run agent-secrets without typing the full path."
                            )
                            if let cliInstallMessage = model.cliInstallMessage {
                                InstallDetailText(text: cliInstallMessage)
                            }
                            SettingsHintView(
                                text:
                                    "CLI installation is managed by the app runtime and never exports secrets."
                            )
                        }
                    }

                    StatusSection("Agent Skill", pill: model.skillStatus.pill) {
                        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            ViewThatFits(in: .horizontal) {
                                HStack(spacing: 8) {
                                    Button("Install for Claude…", action: installSkillForClaude)
                                        .accessibilityLabel("Install SecretStore skill for Claude")
                                    Button("Install for Codex…", action: installSkillForCodex)
                                        .accessibilityLabel("Install SecretStore skill for Codex")
                                    Button(
                                        "Install to Custom Folder…",
                                        action: installSkillToCustomFolder
                                    )
                                    .accessibilityLabel(
                                        "Install SecretStore skill to a custom folder")
                                }

                                VStack(alignment: .leading, spacing: 8) {
                                    Button("Install for Claude…", action: installSkillForClaude)
                                        .accessibilityLabel("Install SecretStore skill for Claude")
                                    Button("Install for Codex…", action: installSkillForCodex)
                                        .accessibilityLabel("Install SecretStore skill for Codex")
                                    Button(
                                        "Install to Custom Folder…",
                                        action: installSkillToCustomFolder
                                    )
                                    .accessibilityLabel(
                                        "Install SecretStore skill to a custom folder")
                                }
                            }
                            SettingsHintView(
                                text:
                                    "Copies the bundled agent-secrets skill into Claude, Codex, or a chosen skills folder. Preset installs ask you to authorize the target folder so sandboxed builds can write there."
                            )
                            if let skillInstallMessage = model.skillInstallMessage {
                                InstallDetailText(text: skillInstallMessage)
                            }
                        }
                    }
                #endif
            }
            .padding(Theme.Spacing.lg)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Theme.paneBackground)
        .navigationTitle("CLI & Agent Skill")
    }

    #if !APP_STORE
        private var managedCLIPath: String? {
            model.runtime.managedCLIURL?.path ?? (try? AgentSecretsPaths.managedCLIURL().path)
        }

        private var cliActionLabel: String {
            model.isCLIRepairRecommended ? "Repair CLI" : "Install CLI"
        }

        private func installCLI() {
            model.installCLI()
            AgentSecretsTips.invalidateInstallCLI()
        }

        private func installSkillForClaude() {
            model.installAgentSkillToPreset(.claude)
        }

        private func installSkillForCodex() {
            model.installAgentSkillToPreset(.codex)
        }

        private func installSkillToCustomFolder() {
            model.installAgentSkillToCustomPath()
        }
    #endif
}

#if !APP_STORE
    /// The managed CLI path as full, copyable technical text, or a plain placeholder when
    /// the runtime has no path yet (the placeholder is not a value and is not copyable).
    struct ManagedCLIPathValue: View {
        let path: String?

        var body: some View {
            if let path {
                CopyValueView(value: path, copyLabel: "managed CLI path", monospaced: true)
            } else {
                Text("Not initialized")
                    .foregroundStyle(.secondary)
            }
        }
    }
#endif
