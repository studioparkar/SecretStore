import AgentSecretsCore
import SwiftUI

struct PauseBanner: View {
    var body: some View {
        Label(
            "Global pause is active. New calls and saved rules are blocked until resumed.",
            systemImage: "pause.circle.fill"
        )
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.orange.opacity(0.15))
        .foregroundStyle(.orange)
        .accessibilityLabel("Global pause banner")
    }
}

struct RotationReminderBanner: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "arrow.triangle.2.circlepath.circle.fill")
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(.yellow.opacity(0.18))
            .foregroundStyle(.primary)
            .accessibilityLabel("Rotation reminder banner: \(text)")
    }
}

struct RotationReminderSection: View {
    let intervalDays: Int?
    let lastRotatedAt: Date?
    let nextRotationDate: Date?
    let snoozedUntil: Date?
    let state: RotationReminderState
    let remediationTitle: String
    let remediationHint: String
    let updateInterval: (Int?) -> Void
    let snooze: () -> Void
    let remediate: () -> Void

    private var showSnooze: Bool {
        state == .due || state == .upcoming
    }

    private var rowDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Rotation reminder").font(.title3.bold())
            VStack(spacing: 0) {
                PremiumFieldRow("State") {
                    Text(
                        rotationStatusText(
                            state: state, nextRotationDate: nextRotationDate,
                            snoozedUntil: snoozedUntil))
                }
                rowDivider
                PremiumFieldRow("Interval") {
                    Text(rotationIntervalLabel(intervalDays))
                }
                rowDivider
                PremiumFieldRow("Last rotated") {
                    Text(lastRotatedAt.map(dateTime) ?? "Not recorded")
                }
                rowDivider
                PremiumFieldRow("Next rotation") {
                    Text(nextRotationDate.map(dateTime) ?? "Off")
                }
                if let snoozedUntil, snoozedUntil > Date() {
                    rowDivider
                    PremiumFieldRow("Snoozed until") {
                        Text(dateTime(snoozedUntil))
                    }
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Rotation reminder details")

            Picker(
                "Reminder interval",
                selection: Binding(
                    get: { intervalDays }, set: { value, _ in updateInterval(value) })
            ) {
                Text("Off").tag(Optional<Int>.none)
                ForEach(RotationReminderPolicy.allowedIntervalDays, id: \.self) { days in
                    Text("\(days) days").tag(Optional(days))
                }
            }
            .accessibilityLabel("Rotation reminder interval")

            Text(remediationHint)
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack {
                Button(remediationTitle, action: remediate)
                    .buttonStyle(.borderedProminent)
                    .accessibilityLabel(remediationTitle)
                if showSnooze {
                    Button("Snooze \(RotationReminderPolicy.snoozeDays) days", action: snooze)
                        .accessibilityLabel(
                            "Snooze rotation reminder for \(RotationReminderPolicy.snoozeDays) days"
                        )
                }
            }
        }
        .cardSurface()
        .accessibilityElement(children: .contain)
    }
}
