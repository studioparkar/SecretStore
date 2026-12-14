import SwiftUI

struct ReceiptsSettingsView: View {
    @EnvironmentObject private var model: AppModel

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

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                PremiumSection("Receipts") {
                    VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                        PremiumFieldRow("Receipt retention") {
                            Picker("Receipt retention", selection: receiptRetentionBinding) {
                                Text("30 days").tag(30)
                                Text("90 days").tag(90)
                                Text("180 days").tag(180)
                                Text("365 days").tag(365)
                            }
                            .labelsHidden()
                            .accessibilityLabel("Receipt retention")
                        }
                        SettingsHintView(
                            text:
                                "Older receipts are purged automatically after this retention window."
                        )
                        Divider().overlay(Theme.hairline)
                        PremiumFieldRow("Receipt max rows") {
                            Picker("Receipt max rows", selection: receiptMaxRowsBinding) {
                                Text("1,000").tag(1_000)
                                Text("10,000").tag(10_000)
                                Text("50,000").tag(50_000)
                            }
                            .labelsHidden()
                            .accessibilityLabel("Receipt max rows")
                        }
                        SettingsHintView(
                            text:
                                "Caps how many recent receipts remain in SQLite after automatic cleanup."
                        )
                        Divider().overlay(Theme.hairline)
                        Button("Export Redacted Diagnostics", action: model.exportDiagnostics)
                            .accessibilityLabel("Export redacted local diagnostics")
                        SettingsHintView(
                            text:
                                "Writes a local redacted support bundle. Secrets, JWTs, and tokens are excluded."
                        )
                    }
                }
            }
            .padding(Theme.Spacing.lg)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Theme.paneBackground)
        .navigationTitle("Receipts & Diagnostics")
    }
}
