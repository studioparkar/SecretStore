import AgentSecretsCore
import SwiftUI

struct StatusBadge: View {
    let status: ProfileStatus

    var body: some View {
        Text(status.rawValue.capitalized)
            .statusCapsule(color)
    }

    private var color: Color {
        switch status {
        case .active: Theme.statusOK
        case .disabled: Theme.statusWarning
        case .deleted: Theme.statusDanger
        }
    }
}

struct DecisionBadge: View {
    let decision: Decision

    var body: some View {
        Text(decision.rawValue.capitalized)
            .statusCapsule(color)
    }

    private var color: Color {
        switch decision {
        case .allowed: Theme.statusOK
        case .denied: Theme.statusWarning
        case .blocked, .failed: Theme.statusDanger
        }
    }
}

struct SigningBadge: View {
    let status: SigningStatus

    var body: some View {
        Text(signingLabel(status))
            .statusCapsule(color)
    }

    private var color: Color {
        switch status {
        case .signed: Theme.statusOK
        case .unsigned, .changed: Theme.statusDanger
        case .unknown: Theme.statusWarning
        }
    }
}

struct WarningLabel: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "exclamationmark.triangle.fill")
            .foregroundStyle(.orange)
            .font(.callout.bold())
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

func statusText(_ receipt: Receipt) -> String {
    if let status = receipt.resultStatus { return "HTTP \(status)" }
    if let errorCode = receipt.errorCode { return errorCode.rawValue }
    return "No status"
}

func requesterText(_ receipt: Receipt) -> String {
    let agent = receipt.agentDisplayNameSnapshot ?? "unknown agent"
    if let harnessName = receipt.harnessName, let sessionID = receipt.harnessSessionID {
        return "\(agent) via \(harnessName) session \(sessionID)"
    }
    if let harnessName = receipt.harnessName {
        return "\(agent) via \(harnessName)"
    }
    if let sessionID = receipt.harnessSessionID {
        return "\(agent) session \(sessionID)"
    }
    return agent
}
