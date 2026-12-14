import AppKit
import AgentSecretsCore
import Foundation
import UserNotifications

actor LockedVaultAttemptNotifier {
    static let categoryIdentifier = "com.agentsecrets.locked-vault-attempt"
    static let openActionIdentifier = "OPEN_VAULT"

    private let center: UNUserNotificationCenter
    private let router: LocalNotificationRouter
    private let cooldown: TimeInterval
    private var lastNotificationAtByKey: [String: Date] = [:]

    init(
        center: UNUserNotificationCenter = .current(),
        router: LocalNotificationRouter = .shared,
        cooldown: TimeInterval = 90
    ) {
        self.center = center
        self.router = router
        self.cooldown = cooldown
    }

    func configure(openVaultHandler: @escaping @Sendable () async -> Void) {
        let openAction = UNNotificationAction(
            identifier: Self.openActionIdentifier,
            title: "Open SecretStore",
            options: [.foreground]
        )
        let category = UNNotificationCategory(
            identifier: Self.categoryIdentifier,
            actions: [openAction],
            intentIdentifiers: []
        )
        router.register(category, on: center) { actionIdentifier, _ in
            guard actionIdentifier == UNNotificationDefaultActionIdentifier || actionIdentifier == Self.openActionIdentifier else {
                return
            }
            await openVaultHandler()
        }
    }

    func notify(_ attempt: LockedVaultAttempt) async {
        guard await LocalNotificationRouter.isAuthorized(center) else { return }

        let key = rateLimitKey(for: attempt)
        let now = Date.now
        if let lastNotificationAt = lastNotificationAtByKey[key], now.timeIntervalSince(lastNotificationAt) < cooldown {
            return
        }

        let content = UNMutableNotificationContent()
        content.title = "SecretStore is locked"
        content.body = notificationBody(for: attempt)
        content.sound = .default
        content.categoryIdentifier = Self.categoryIdentifier
        content.threadIdentifier = "locked-vault-attempt"
        content.userInfo = ["route": "vault"]

        let identifier = "locked-vault-attempt.\(key)"
        center.removePendingNotificationRequests(withIdentifiers: [identifier])
        center.removeDeliveredNotifications(withIdentifiers: [identifier])

        do {
            try await center.add(UNNotificationRequest(identifier: identifier, content: content, trigger: nil))
            lastNotificationAtByKey[key] = now
        } catch {
            return
        }
    }


    private func rateLimitKey(for attempt: LockedVaultAttempt) -> String {
        switch attempt.target {
        case .profileCall(let profileNameOrID, let method, let path):
            return "profile|\(attempt.agentFingerprintHash)|\(profileNameOrID)|\(method.rawValue)|\(path)"
        case .secureFileOperation(let targetNameOrID, let operation):
            return "secure-file|\(attempt.agentFingerprintHash)|\(targetNameOrID)|\(operation.rawValue)"
        }
    }

    private func notificationBody(for attempt: LockedVaultAttempt) -> String {
        switch attempt.target {
        case .profileCall(let profileNameOrID, let method, let path):
            return "\(attempt.agentDisplayName) requested access to \(profileNameOrID) (\(method.rawValue) \(path)). Unlock SecretStore to review the request."
        case .secureFileOperation(let targetNameOrID, let operation):
            return "\(attempt.agentDisplayName) requested \(operation.notificationDescription) for \(targetNameOrID). Unlock SecretStore to review the request."
        }
    }
}

private extension SecureFileOperationType {
    var notificationDescription: String {
        switch self {
        case .appStoreConnectCall:
            "an App Store Connect operation"
        case .apnsRequest:
            "an APNs operation"
        case .googleServiceAccountCall:
            "a Google service-account operation"
        case .publicFingerprint:
            "a public fingerprint lookup"
        }
    }
}
