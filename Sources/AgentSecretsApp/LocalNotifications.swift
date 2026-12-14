import AgentSecretsCore
import AppKit
import Foundation
import UserNotifications

/// Owns `UNUserNotificationCenter`'s single delegate and its category set, and routes each
/// response to the feature that posted it. `setNotificationCategories` replaces the whole set,
/// so features register here instead of setting categories or the delegate themselves.
final class LocalNotificationRouter: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable
{
    /// Receives the action identifier and the notification's string `userInfo`.
    typealias ResponseHandler =
        @Sendable (_ actionIdentifier: String, _ userInfo: [String: String]) async -> Void

    static let shared = LocalNotificationRouter()

    private let lock = NSLock()
    private var categories: [String: UNNotificationCategory] = [:]
    private var handlers: [String: ResponseHandler] = [:]

    func register(
        _ category: UNNotificationCategory, on center: UNUserNotificationCenter,
        handler: @escaping ResponseHandler
    ) {
        let all = lock.withLock {
            categories[category.identifier] = category
            handlers[category.identifier] = handler
            return Set(categories.values)
        }
        center.setNotificationCategories(all)
        center.delegate = self
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
    ) async {
        let content = response.notification.request.content
        guard let handler = lock.withLock({ handlers[content.categoryIdentifier] }) else { return }
        var userInfo: [String: String] = [:]
        for case (let key as String, let value as String) in content.userInfo {
            userInfo[key] = value
        }
        await handler(response.actionIdentifier, userInfo)
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        let category = notification.request.content.categoryIdentifier
        guard lock.withLock({ handlers[category] != nil }) else { return [] }
        // The app already shows the same state on screen; only interrupt when it's in the background.
        // `.list` keeps it in Notification Center so it can still be found (and withdrawn) later.
        let isActive = await MainActor.run { NSApplication.shared.isActive }
        return isActive ? [] : [.banner, .list, .sound]
    }

    /// True when SecretStore may post notifications; asks for permission the first time.
    /// Runs in the caller's isolation, so an actor can pass its own notification center.
    nonisolated(nonsending) static func isAuthorized(_ center: UNUserNotificationCenter) async
        -> Bool
    {
        let settings = await center.notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional, .ephemeral:
            return true
        case .notDetermined:
            return (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
        case .denied:
            return false
        @unknown default:
            return false
        }
    }
}

/// Local notifications for credentials whose rotation reminder is overdue.
///
/// Notifies when a credential first goes overdue, then every
/// `RotationReminderPolicy.overdueNotificationRepeatDays` while it stays overdue. Rotating,
/// snoozing, turning the reminder off, or deleting the credential withdraws its notification.
actor RotationOverdueNotifier {
    static let categoryIdentifier = "com.agentsecrets.rotation-overdue"
    static let openActionIdentifier = "OPEN_CREDENTIAL"

    enum Kind: String, Sendable {
        case profile
        case secureFile
    }

    struct Credential: Sendable, Equatable {
        var kind: Kind
        var id: String
        var displayName: String
        var nextRotationDate: Date?
        var state: RotationReminderState

        var key: String { "\(kind.rawValue):\(id)" }
    }

    typealias LoadLog = @Sendable () async -> [String: Date]
    typealias SaveLog = @Sendable ([String: Date]) async -> Void

    private let center: UNUserNotificationCenter
    private let router: LocalNotificationRouter
    private var loadLog: LoadLog?
    private var saveLog: SaveLog?
    private var log: [String: Date]?
    private var lastSyncAt: Date?

    init(center: UNUserNotificationCenter = .current(), router: LocalNotificationRouter = .shared) {
        self.center = center
        self.router = router
    }

    /// Connects the notifier to a vault's persistent log and the app's navigation.
    func configure(
        loadLog: @escaping LoadLog, saveLog: @escaping SaveLog,
        open: @escaping @Sendable (Kind, String) async -> Void
    ) {
        self.loadLog = loadLog
        self.saveLog = saveLog
        log = nil
        lastSyncAt = nil
        let openAction = UNNotificationAction(
            identifier: Self.openActionIdentifier, title: "Open", options: [.foreground])
        router.register(
            UNNotificationCategory(
                identifier: Self.categoryIdentifier, actions: [openAction], intentIdentifiers: []),
            on: center
        ) { actionIdentifier, userInfo in
            guard
                actionIdentifier == UNNotificationDefaultActionIdentifier
                    || actionIdentifier == Self.openActionIdentifier,
                let kind = userInfo["kind"].flatMap(Kind.init(rawValue:)),
                let id = userInfo["id"]
            else { return }
            await open(kind, id)
        }
    }

    /// Posts notifications for newly or still overdue credentials and withdraws resolved ones.
    /// Pass an empty list to withdraw everything (for example when the setting is off).
    func sync(_ credentials: [Credential], now: Date) async {
        guard let loadLog, let saveLog else { return }
        // Ignore a snapshot older than one already applied, so a stale check can't re-notify.
        if let lastSyncAt, now < lastSyncAt { return }
        lastSyncAt = now

        let current: [String: Date]
        if let log {
            current = log
        } else {
            current = await loadLog()
        }
        let plan = RotationReminderPolicy.overdueNotificationPlan(
            candidates: credentials.map { RotationReminderCandidate(key: $0.key, state: $0.state) },
            log: current, now: now)

        if !plan.withdraw.isEmpty {
            center.removeDeliveredNotifications(withIdentifiers: plan.withdraw.map(Self.identifier))
        }

        var updated = plan.log
        if !plan.notify.isEmpty, await LocalNotificationRouter.isAuthorized(center) {
            let credentialsByKey = Dictionary(
                credentials.map { ($0.key, $0) }, uniquingKeysWith: { first, _ in first })
            for key in plan.notify {
                guard let credential = credentialsByKey[key] else { continue }
                let identifier = Self.identifier(key)
                center.removeDeliveredNotifications(withIdentifiers: [identifier])
                let request = UNNotificationRequest(
                    identifier: identifier, content: Self.content(for: credential, now: now),
                    trigger: nil)
                do {
                    try await center.add(request)
                    updated[key] = now
                } catch {
                    continue
                }
            }
        }

        log = updated
        if updated != current {
            await saveLog(updated)
        }
    }

    /// Withdraws every overdue notification and forgets the vault (Erase All Data).
    func reset() async {
        let delivered = await center.deliveredNotifications()
        let identifiers =
            delivered
            .filter { $0.request.content.categoryIdentifier == Self.categoryIdentifier }
            .map(\.request.identifier)
        center.removeDeliveredNotifications(withIdentifiers: identifiers)
        loadLog = nil
        saveLog = nil
        log = nil
        lastSyncAt = nil
    }

    private static func identifier(_ key: String) -> String {
        "rotation-overdue.\(key)"
    }

    static func content(for credential: Credential, now: Date) -> UNMutableNotificationContent {
        let content = UNMutableNotificationContent()
        content.title = "Rotation overdue"
        content.subtitle = credential.displayName
        content.body = body(for: credential, now: now)
        content.sound = .default
        content.categoryIdentifier = categoryIdentifier
        content.threadIdentifier = "rotation-overdue"
        content.userInfo = ["kind": credential.kind.rawValue, "id": credential.id]
        return content
    }

    static func body(for credential: Credential, now: Date) -> String {
        let action = credential.kind == .profile ? "Replace the token" : "Replace the file"
        guard let due = credential.nextRotationDate else {
            return "No rotation date is recorded. \(action) in SecretStore to start the schedule."
        }
        let days = max(0, Int(now.timeIntervalSince(due) / (24 * 60 * 60)))
        let ago =
            switch days {
            case 0: "today"
            case 1: "1 day ago"
            default: "\(days) days ago"
            }
        return
            "Rotation was due \(due.formatted(date: .abbreviated, time: .omitted)) (\(ago)). \(action) in SecretStore or snooze the reminder."
    }
}
