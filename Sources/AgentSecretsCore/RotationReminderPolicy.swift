import Foundation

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
}
