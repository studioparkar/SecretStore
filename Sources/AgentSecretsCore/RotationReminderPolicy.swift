import Foundation

/// A credential considered for an overdue-rotation notification, keyed by a stable identifier.
public struct RotationReminderCandidate: Sendable, Equatable {
    public var key: String
    public var state: RotationReminderState

    public init(key: String, state: RotationReminderState) {
        self.key = key
        self.state = state
    }
}

/// What to do with overdue-rotation notifications at one point in time.
public struct RotationOverdueNotificationPlan: Sendable, Equatable {
    /// Keys to notify now, in candidate order.
    public var notify: [String]
    /// Keys that are no longer overdue (rotated, snoozed, reminders off, or deleted);
    /// their delivered notifications should be withdrawn.
    public var withdraw: [String]
    /// Last-notified times for credentials that are still overdue. The caller records
    /// `now` for each key in `notify` once that notification is actually posted.
    public var log: [String: Date]
}

public enum RotationReminderState: String, Codable, Sendable, Equatable, CaseIterable {
    case off
    case ok
    case upcoming
    case due
    case snoozed
}

public enum RotationReminderPolicyError: Error, Sendable, Equatable {
    case invalidIntervalDays(Int)
}

extension RotationReminderPolicyError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .invalidIntervalDays(let days):
            return "Rotation reminder interval \(days) is not supported."
        }
    }
}

public enum RotationReminderPolicy {
    public static let allowedIntervalDays: [Int] = [30, 60, 90, 180, 365]
    public static let defaultIntervalDays: Int = 90
    public static let warningWindowDays: Int = 14
    public static let snoozeDays: Int = 7
    /// An overdue credential is notified when it becomes overdue, then again at most this often.
    public static let overdueNotificationRepeatDays: Int = 7

    private static let secondsPerDay: TimeInterval = 24 * 60 * 60

    public static func isAllowedIntervalDays(_ intervalDays: Int?) -> Bool {
        guard let intervalDays else { return true }
        return allowedIntervalDays.contains(intervalDays)
    }

    public static func validateIntervalDays(_ intervalDays: Int?) throws {
        guard let intervalDays else { return }
        guard allowedIntervalDays.contains(intervalDays) else {
            throw RotationReminderPolicyError.invalidIntervalDays(intervalDays)
        }
    }

    public static func nextRotationDate(lastRotatedAt: Date?, intervalDays: Int?) -> Date? {
        guard let lastRotatedAt, let intervalDays, allowedIntervalDays.contains(intervalDays) else { return nil }
        return lastRotatedAt.addingTimeInterval(TimeInterval(intervalDays) * secondsPerDay)
    }

    public static func state(now: Date, lastRotatedAt: Date?, intervalDays: Int?, snoozedUntil: Date?) -> RotationReminderState {
        guard let intervalDays, allowedIntervalDays.contains(intervalDays) else { return .off }

        let nextDate = nextRotationDate(lastRotatedAt: lastRotatedAt, intervalDays: intervalDays)
        let actionableState: RotationReminderState
        if let nextDate {
            if nextDate <= now {
                actionableState = .due
            } else if nextDate.timeIntervalSince(now) <= TimeInterval(warningWindowDays) * secondsPerDay {
                actionableState = .upcoming
            } else {
                actionableState = .ok
            }
        } else {
            actionableState = .due
        }

        if actionableState == .due || actionableState == .upcoming, let snoozedUntil, snoozedUntil > now {
            return .snoozed
        }
        return actionableState
    }

    public static func isDue(now: Date, lastRotatedAt: Date?, intervalDays: Int?, snoozedUntil: Date?) -> Bool {
        state(now: now, lastRotatedAt: lastRotatedAt, intervalDays: intervalDays, snoozedUntil: snoozedUntil) == .due
    }

    public static func isUpcoming(now: Date, lastRotatedAt: Date?, intervalDays: Int?, snoozedUntil: Date?) -> Bool {
        state(now: now, lastRotatedAt: lastRotatedAt, intervalDays: intervalDays, snoozedUntil: snoozedUntil) == .upcoming
    }

    public static func storedSettingValue(for intervalDays: Int?) -> String {
        intervalDays.map(String.init) ?? "off"
    }

    public static func defaultIntervalDays(fromStoredValue value: String?) -> Int? {
        guard let value else { return defaultIntervalDays }
        if value == "off" { return nil }
        guard let days = Int(value), allowedIntervalDays.contains(days) else { return defaultIntervalDays }
        return days
    }

    /// Decides which overdue credentials to notify about. Only `.due` credentials notify: the first
    /// time they are seen overdue, then every `overdueNotificationRepeatDays` while they stay overdue.
    /// Any other state drops the credential from the log, so the next overdue cycle notifies at once.
    public static func overdueNotificationPlan(
        candidates: [RotationReminderCandidate], log: [String: Date], now: Date
    ) -> RotationOverdueNotificationPlan {
        let repeatInterval = TimeInterval(overdueNotificationRepeatDays) * secondsPerDay
        let dueKeys = Set(candidates.filter { $0.state == .due }.map(\.key))
        var retained = log.filter { dueKeys.contains($0.key) }
        let withdraw = log.keys.filter { !dueKeys.contains($0) }.sorted()
        var notify: [String] = []
        for candidate in candidates where candidate.state == .due && !notify.contains(candidate.key) {
            guard let lastNotifiedAt = retained[candidate.key] else {
                notify.append(candidate.key)
                continue
            }
            // A clock moved backwards leaves a future timestamp; treat it as stale.
            if lastNotifiedAt > now || now.timeIntervalSince(lastNotifiedAt) >= repeatInterval {
                notify.append(candidate.key)
            }
        }
        for key in notify { retained[key] = nil }
        return RotationOverdueNotificationPlan(notify: notify, withdraw: withdraw, log: retained)
    }
}
