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
                            pathValue(model.runtime.appSupportURL, copyLabel: "app support path")
                        }
                        rowDivider
                        PremiumFieldRow("SQLite") {
                            pathValue(model.runtime.databaseURL, copyLabel: "database path")
                        }
                        rowDivider
                        PremiumFieldRow("IPC socket") {
                            pathValue(model.runtime.socketURL, copyLabel: "IPC socket path")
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

    @ViewBuilder
    private func pathValue(_ url: URL?, copyLabel: String) -> some View {
        if let url {
            CopyValueView(value: url.path, copyLabel: copyLabel, monospaced: true)
        } else {
            Text("Not initialized")
                .foregroundStyle(.secondary)
        }
    }

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—"
    }

    private var buildNumber: String {
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "—"
    }
}
