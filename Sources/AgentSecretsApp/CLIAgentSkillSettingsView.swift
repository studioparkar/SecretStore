import AgentSecretsCore
import SwiftUI
import TipKit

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
            PremiumSection("Bundled CLI") {
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    PremiumFieldRow("CLI path") {
                        CopyValueView(value: Self.cliPath, copyLabel: "bundled CLI path")
                    }
                    SettingsHintView(
                        text:
                            "Set your agent’s executable to this path. Keep SecretStore open for agent requests."
                    )
                    Divider().overlay(Theme.hairline)
                    PremiumFieldRow("Terminal command") {
                        CopyValueView(value: Self.versionCommand, copyLabel: "CLI version command")
                    }
                    SettingsHintView(
                        text:
                            "Run this command in Terminal to check the CLI version. Keep the quotes around the path."
                    )
                }
            }

            PremiumSection("Agent Skill") {
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    if let skillURL = Self.skillURL {
                        PremiumFieldRow("Skill path") {
                            CopyValueView(value: skillURL.path, copyLabel: "bundled skill path")
                        }
                        SettingsHintView(
                            text:
                                "Point your agent to this read-only guide. In its examples, use the full CLI path above in place of agent-secrets."
                        )
                    } else {
                        Text(
                            "SecretStore couldn’t find the bundled skill. Download SecretStore again from the App Store."
                        )
                        .foregroundStyle(Theme.statusWarning)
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
                    PremiumSection("CLI") {
                        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            if model.runtime.managedCLIURL == nil {
                                TipView(installCLITip)
                            }
                            PremiumFieldRow("Managed CLI path") {
                                Text(managedCLIPath)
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
                                Text(cliInstallMessage)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            SettingsHintView(
                                text:
                                    "CLI installation is managed by the app runtime and never exports secrets."
                            )
                        }
                    }

                    PremiumSection("Agent Skill") {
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
                                Text(skillInstallMessage)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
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
        private var managedCLIPath: String {
            model.runtime.managedCLIURL?.path ?? (try? AgentSecretsPaths.managedCLIURL().path)
                ?? "Not initialized"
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
