import AgentSecretsCore
import SwiftUI

struct RotationReminderSettingsView: View {
    @EnvironmentObject private var model: AppModel

    private var defaultRotationBinding: Binding<Int?> {
        Binding(
            get: { model.settings.defaultRotationIntervalDays },
            set: { model.updateSettings(defaultRotationIntervalDays: $0) }
        )
    }

    private var notifyOnRotationOverdueBinding: Binding<Bool> {
        Binding(
            get: { model.settings.notifyOnRotationOverdue },
            set: { model.updateSettings(notifyOnRotationOverdue: $0) }
        )
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                PremiumSection("Rotation reminders") {
                    VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                        PremiumFieldRow("Default interval") {
                            Picker("Default interval", selection: defaultRotationBinding) {
                                Text("Off").tag(Optional<Int>.none)
                                ForEach(RotationReminderPolicy.allowedIntervalDays, id: \.self) {
                                    days in
                                    Text("\(days) days").tag(Optional(days))
                                }
                            }
                            .labelsHidden()
                            .accessibilityLabel("Default rotation reminder interval")
                        }
                        SettingsHintView(
                            text:
                                "90 days is the default; reminders are local and do not block agent calls."
                        )
                        Divider().overlay(Theme.hairline)
                        SettingsToggleRow(
                            "Notify when a rotation is overdue",
                            isOn: notifyOnRotationOverdueBinding)
                        SettingsHintView(
                            text:
                                "Shows a local notification when a token or secure file goes overdue, then once a week until you rotate or snooze it. Click it to open the credential."
                        )
                    }
                }
            }
            .padding(Theme.Spacing.lg)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Theme.paneBackground)
        .navigationTitle("Rotation Reminders")
    }
}
