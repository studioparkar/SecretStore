import Foundation

public enum LockedVaultAttemptTarget: Sendable, Equatable {
    case profileCall(profileNameOrID: String, method: HTTPMethod, path: String)
    case secureFileOperation(targetNameOrID: String, operation: SecureFileOperationType)
}

public struct LockedVaultAttempt: Sendable, Equatable {
    public var agentDisplayName: String
    public var agentFingerprintHash: String
    public var target: LockedVaultAttemptTarget

    public init(agentDisplayName: String, agentFingerprintHash: String, target: LockedVaultAttemptTarget) {
        self.agentDisplayName = agentDisplayName
        self.agentFingerprintHash = agentFingerprintHash
        self.target = target
    }
}
