import SwiftUI
import TipKit

enum AgentSecretsTips {
    #if !APP_STORE
        static func invalidateInstallCLI() {
            InstallCLI().invalidate(reason: .actionPerformed)
        }

        struct InstallCLI: Tip, Sendable {
            var title: Text {
                Text("Install the CLI")
            }

            var message: Text? {
                Text(
                    "Local agents use the signed agent-secrets helper to request approved brokered calls without seeing tokens."
                )
            }

            var image: Image? {
                Image(systemName: "terminal")
            }

            var options: [TipOption] {
                MaxDisplayCount(3)
            }
        }
    #endif

    static func invalidatePauseAccess() {
        PauseAccess().invalidate(reason: .actionPerformed)
    }

    struct PauseAccess: Tip, Sendable {
        var title: Text {
            Text("Pause Agent Access")
        }

        var message: Text? {
            Text(
                "Use global pause when you want to block new agent calls and saved-rule reuse immediately."
            )
        }

        var image: Image? {
            Image(systemName: "pause.circle")
        }

        var options: [TipOption] {
            MaxDisplayCount(3)
        }
    }
}
