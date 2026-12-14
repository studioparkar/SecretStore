import AgentSecretsCore
import SwiftUI

/// Semantic tone for status pills. Green/orange/red are reserved for state;
/// blue is interaction only and is not a status tone.
enum StatusTone {
    case ok, warning, danger, neutral

    var color: Color {
        switch self {
        case .ok: Theme.statusOK
        case .warning: Theme.statusWarning
        case .danger: Theme.statusDanger
        case .neutral: .secondary
        }
    }

    var defaultSymbol: String {
        switch self {
        case .ok: "checkmark.circle.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .danger: "xmark.octagon.fill"
        case .neutral: "minus.circle.fill"
        }
    }
}

/// The one status pill used everywhere: icon + text, so state never relies on color alone.
struct StatusPill: View {
    let label: String
    let tone: StatusTone
    let systemImage: String

    init(_ label: String, tone: StatusTone, systemImage: String? = nil) {
        self.label = label
        self.tone = tone
        self.systemImage = systemImage ?? tone.defaultSymbol
    }

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: systemImage)
                .imageScale(.small)
            Text(label)
                .lineLimit(1)
        }
        .fixedSize()
        .font(.caption.weight(.semibold))
        .padding(.horizontal, Theme.Spacing.sm)
        .padding(.vertical, 3)
        .background(tone.color.opacity(0.14), in: Capsule())
        .overlay(Capsule().strokeBorder(tone.color.opacity(0.28), lineWidth: 0.5))
        .foregroundStyle(tone.color)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
    }
}

struct StatusBadge: View {
    let status: ProfileStatus

    var body: some View {
        switch status {
        case .active: StatusPill("Active", tone: .ok, systemImage: "checkmark.circle.fill")
        case .disabled: StatusPill("Disabled", tone: .warning, systemImage: "pause.circle.fill")
        case .deleted: StatusPill("Deleted", tone: .danger, systemImage: "trash.fill")
        }
    }
}

struct DecisionBadge: View {
    let decision: Decision

    var body: some View {
        switch decision {
        case .allowed: StatusPill("Allowed", tone: .ok, systemImage: "checkmark.circle.fill")
        case .denied: StatusPill("Denied", tone: .warning, systemImage: "hand.raised.fill")
        case .blocked: StatusPill("Blocked", tone: .danger, systemImage: "nosign")
        case .failed: StatusPill("Failed", tone: .danger, systemImage: "xmark.octagon.fill")
        }
    }
}

struct SigningBadge: View {
    let status: SigningStatus

    var body: some View {
        switch status {
        case .signed:
            StatusPill("Signed", tone: .ok, systemImage: "checkmark.seal.fill")
        case .unsigned:
            StatusPill("Unsigned", tone: .danger, systemImage: "xmark.seal.fill")
        case .changed:
            StatusPill(
                "Signature changed", tone: .danger, systemImage: "exclamationmark.triangle.fill")
        case .unknown:
            StatusPill("Signature unknown", tone: .warning, systemImage: "questionmark.circle.fill")
        }
    }
}

struct WarningLabel: View {
    let text: String
    var tone: StatusTone = .warning

    var body: some View {
        Label(text, systemImage: tone.defaultSymbol)
            .foregroundStyle(tone.color)
            .font(.callout.bold())
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityLabel("Warning: \(text)")
    }
}

func serviceTypeLabel(_ serviceType: ServiceType) -> String {
    switch serviceType {
    case .githubAPI: "GitHub API"
    case .genericAPI: "Generic API"
    }
}

func authTypeLabel(_ authType: AuthType) -> String {
    switch authType {
    case .bearer: "Bearer token"
    case .customHeader: "Custom header token"
    }
}

func signingLabel(_ status: SigningStatus) -> String {
    switch status {
    case .signed: "signed"
    case .unsigned: "unsigned"
    case .changed: "changed"
    case .unknown: "unknown"
    }
}

func dateTime(_ date: Date) -> String {
    date.formatted(date: .abbreviated, time: .shortened)
}

func rotationIntervalLabel(_ intervalDays: Int?) -> String {
    intervalDays.map { "\($0) days" } ?? "Off"
}

func rotationStatusText(
    state: RotationReminderState, nextRotationDate: Date?, snoozedUntil: Date?, now: Date = Date()
) -> String {
    switch state {
    case .off:
        return "Rotation reminders off"
    case .ok:
        if let nextRotationDate {
            return "Next rotation \(dateTime(nextRotationDate))"
        }
        return "Rotation reminder active"
    case .upcoming:
        if let nextRotationDate {
            let days = max(
                1, Int((nextRotationDate.timeIntervalSince(now) / (24 * 60 * 60)).rounded(.up)))
            return "Rotates in \(days) \(days == 1 ? "day" : "days")"
        }
        return "Rotation upcoming"
    case .due:
        return "Rotation due"
    case .snoozed:
        if let snoozedUntil {
            return "Snoozed until \(dateTime(snoozedUntil))"
        }
        return "Rotation reminder snoozed"
    }
}
