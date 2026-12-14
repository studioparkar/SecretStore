import SwiftUI

struct RuntimeInfoSettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                PremiumSection("Runtime") {
                    VStack(spacing: 0) {
                        PremiumFieldRow("Version") { Text(appVersion) }
                        rowDivider
                        PremiumFieldRow("Build") { Text(buildNumber) }
                        rowDivider
                        PremiumFieldRow("App support") {
                            Text(model.runtime.appSupportURL?.path ?? "Not initialized")
                        }
                        rowDivider
                        PremiumFieldRow("SQLite") {
                            Text(model.runtime.databaseURL?.path ?? "Not initialized")
                        }
                        rowDivider
                        PremiumFieldRow("IPC socket") {
                            Text(model.runtime.socketURL?.path ?? "Not initialized")
                        }
                    }
                }
            }
            .padding(Theme.Spacing.lg)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Theme.paneBackground)
        .navigationTitle("Runtime Info")
    }

    private var rowDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—"
    }

    private var buildNumber: String {
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "—"
    }
}
