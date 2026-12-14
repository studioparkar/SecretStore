import AgentSecretsCore
import SwiftUI

/// Full-width state banner: tone-coloured icon on a tone tint, primary text that wraps.
private struct StateBanner: View {
    let text: String
    let systemImage: String
    let tone: StatusTone
    let accessibilityText: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
            Image(systemName: systemImage)
                .foregroundStyle(tone.color)
            Text(text)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(tone.color.opacity(0.14))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityText)
    }
}

struct PauseBanner: View {
    var body: some View {
        StateBanner(
            text: "Global pause is active. New calls and saved rules are blocked until resumed.",
            systemImage: "pause.circle.fill",
            tone: .warning,
            accessibilityText:
                "Global pause banner: new calls and saved rules are blocked until resumed"
        )
    }
}

struct RotationReminderBanner: View {
    let summary: RotationSummary

    var body: some View {
        StateBanner(
            text: summary.text,
            systemImage: summary.due > 0
                ? "exclamationmark.arrow.triangle.2.circlepath" : "clock.arrow.circlepath",
            tone: summary.due > 0 ? .danger : .warning,
            accessibilityText: "Rotation reminder banner: \(summary.text)"
        )
    }
}

/// Rotation-reminder state as a status pill. List rows hide the quiet states
/// (`ok`, `off`); detail screens pass `showsQuietStates` to always show one.
struct RotationPill: View {
    let state: RotationReminderState
    let nextRotationDate: Date?
    let snoozedUntil: Date?
    var showsQuietStates = false

    private static let secondsPerDay: TimeInterval = 24 * 60 * 60

    var body: some View {
        if let presentation {
            StatusPill(
                presentation.label, tone: presentation.tone, systemImage: presentation.symbol)
        }
    }

    private var presentation: (label: String, tone: StatusTone, symbol: String)? {
        let now = Date()
        switch state {
        case .upcoming:
            guard let nextRotationDate else {
                return ("Rotation upcoming", .warning, "clock.arrow.circlepath")
            }
            let days = max(
                1, Int((nextRotationDate.timeIntervalSince(now) / Self.secondsPerDay).rounded(.up)))
            return (
                "Rotates in \(days) \(days == 1 ? "day" : "days")", .warning,
                "clock.arrow.circlepath"
            )
        case .due:
            let overdueDays =
                nextRotationDate.map { Int(now.timeIntervalSince($0) / Self.secondsPerDay) } ?? 0
            let label =
                overdueDays >= 1
                ? "Overdue \(overdueDays) \(overdueDays == 1 ? "day" : "days")" : "Rotation due"
            return (label, .danger, "exclamationmark.arrow.triangle.2.circlepath")
        case .snoozed:
            let label =
                snoozedUntil.map {
                    "Snoozed until \($0.formatted(.dateTime.month(.abbreviated).day()))"
                } ?? "Reminder snoozed"
            return (label, .neutral, "moon.zzz.fill")
        case .ok:
            return showsQuietStates ? ("On schedule", .ok, "checkmark.circle.fill") : nil
        case .off:
            return showsQuietStates ? ("Reminders off", .neutral, "bell.slash.fill") : nil
        }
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
                    RotationPill(
                        state: state, nextRotationDate: nextRotationDate,
                        snoozedUntil: snoozedUntil, showsQuietStates: true)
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
