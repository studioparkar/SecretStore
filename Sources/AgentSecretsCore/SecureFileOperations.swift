import Foundation

public struct SecureFileApprovalRequest: Sendable, Equatable {
    public var agent: AgentProfile
    public var file: SecureFileRecord
    public var purpose: String
    public var descriptor: SecureFileOperationDescriptor
    public var approvalFacts: SecureFileOperationApprovalFacts
    public var destructive: Bool
    public var persistentRulesAllowed: Bool
    public var bodyByteCount: Int

    public init(agent: AgentProfile, file: SecureFileRecord, purpose: String, descriptor: SecureFileOperationDescriptor, destructive: Bool, persistentRulesAllowed: Bool, approvalFacts: SecureFileOperationApprovalFacts, bodyByteCount: Int = 0) {
        self.agent = agent
        self.file = file
        self.purpose = purpose
        self.descriptor = descriptor
        self.approvalFacts = approvalFacts
        self.destructive = destructive
        self.persistentRulesAllowed = persistentRulesAllowed
        self.bodyByteCount = bodyByteCount
    }
}

public extension SecureFileApprovalRequest {
    var operationLabel: String { approvalFacts.operationLabel }
}

public enum SecureFileResolution: Sendable, Equatable {
    case found(SecureFileRecord)
    case unknown
    case ambiguous
}

public protocol SecureFileResolving: Sendable {
    func listSecureFiles() async throws -> [SecureFileRecord]
    func resolveSecureFile(_ idOrName: String) async throws -> SecureFileResolution
}

public protocol SecureFileMaterialProviding: Sendable {
    func secureFileValue(fileID: String) async throws -> Data
}

public protocol SecureFileApprovalProviding: Sendable {
    func requestSecureFileApproval(_ request: SecureFileApprovalRequest) async throws -> ApprovalOutcome
}

public protocol SecureFileInFlightSafetyChecking: Sendable {
    func inFlightBlockReason(for descriptor: SecureFileOperationDescriptor, agentFingerprintHash: String, linkedRuleID: String?) async throws -> InFlightBlockReason?
}

public struct SecureFileOperationExecutionResult: Sendable, Equatable {
    public var status: Int?
    public var headers: [String: String]?
    public var bodyText: String?
    public var bodyBytes: Int
    public var finalHost: String?
    public var redirectCount: Int
    public var fingerprint: SecureFileFingerprintPayload?
    public var sensitiveValues: [String]
    public var derivedCredentialReturned: Bool

    public init(status: Int? = nil, headers: [String: String]? = nil, bodyText: String? = nil, bodyBytes: Int = 0, finalHost: String? = nil, redirectCount: Int = 0, fingerprint: SecureFileFingerprintPayload? = nil, sensitiveValues: [String] = [], derivedCredentialReturned: Bool = false) {
        self.status = status
        self.headers = headers
        self.bodyText = bodyText
        self.bodyBytes = bodyBytes
        self.finalHost = finalHost
        self.redirectCount = redirectCount
        self.fingerprint = fingerprint
        self.sensitiveValues = sensitiveValues
        self.derivedCredentialReturned = derivedCredentialReturned
    }
}
