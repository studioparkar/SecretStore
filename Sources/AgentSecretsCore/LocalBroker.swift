import Foundation

public enum InFlightBlockReason: String, Sendable, Equatable {
    case vaultLocked = "vault_locked"
    case globalPause = "global_pause"
    case agentPause = "agent_pause"
    case ruleRevoked = "rule_revoked"
    case profileDisabled = "profile_disabled"
    case profileDeleted = "profile_deleted"
    case tokenRotated = "token_rotated"
    case secureFileDisabled = "secure_file_disabled"
    case secureFileDeleted = "secure_file_deleted"
    case fileReplaced = "file_replaced"
}

public enum ApprovalOutcome: Sendable, Equatable {
    case deny
    case allowOnce
    case temporary15m
    case persistentExact
    case denyAndPause

    public var approvalType: ApprovalType {
        switch self {
        case .deny: .denied
        case .allowOnce: .allowOnce
        case .temporary15m: .temporary15m
        case .persistentExact: .persistentExact
        case .denyAndPause: .denyAndPause
        }
    }
}

public struct ApprovalRequest: Sendable, Equatable {
    public var agent: AgentProfile
    public var profile: SecretProfile
    public var purpose: String
    public var descriptor: ExactRequestDescriptor
    public var destructive: Bool
    public var persistentRulesAllowed: Bool
    public var bodyByteCount: Int

    public init(
        agent: AgentProfile, profile: SecretProfile, purpose: String,
        descriptor: ExactRequestDescriptor, destructive: Bool, persistentRulesAllowed: Bool,
        bodyByteCount: Int = 0
    ) {
        self.agent = agent
        self.profile = profile
        self.purpose = purpose
        self.descriptor = descriptor
        self.destructive = destructive
        self.persistentRulesAllowed = persistentRulesAllowed
        self.bodyByteCount = bodyByteCount
    }
}

public protocol VaultStateProviding: Sendable {
    func isVaultLocked() async throws -> Bool
    func allowProfileDiscoveryWhileLocked() async throws -> Bool
    func isGloballyPaused() async throws -> Bool
}

public protocol ProfileResolving: Sendable {
    func listProfiles() async throws -> [SecretProfile]
    func resolveProfile(_ idOrName: String) async throws -> SecretProfileResolution
}

public enum SecretProfileResolution: Sendable, Equatable {
    case found(SecretProfile)
    case unknown
    case ambiguous
}

public protocol AgentStateStoring: Sendable {
    func upsertAgentProfile(_ profile: AgentProfile) async throws -> AgentProfile
    func isAgentPaused(fingerprintHash: String) async throws -> Bool
    func pauseAgent(fingerprintHash: String, until: Date) async throws
}

public protocol ApprovalProviding: Sendable {
    func requestApproval(_ request: ApprovalRequest) async throws -> ApprovalOutcome
}

public protocol SecretStoring: Sendable {
    func secretValue(forProfileID profileID: String) async throws -> String
}

public protocol ReceiptWriting: Sendable {
    func writeReceipt(_ receipt: Receipt) async throws
    func markReceiptBlocked(id: String, reason: InFlightBlockReason) async throws
    func markReceiptFailed(id: String, code: AgentSecretsErrorCode) async throws
}

public protocol InFlightSafetyChecking: Sendable {
    func inFlightBlockReason(
        for descriptor: ExactRequestDescriptor, agentFingerprintHash: String, linkedRuleID: String?
    ) async throws -> InFlightBlockReason?
}

public struct NoopSecureFileBridge: SecureFileResolving, SecureFileApprovalProviding,
    SecureFileMaterialProviding, SecureFileInFlightSafetyChecking, Sendable
{
    public init() {}

    public func listSecureFiles() async throws -> [SecureFileRecord] { [] }
    public func resolveSecureFile(_ idOrName: String) async throws -> SecureFileResolution {
        .unknown
    }
    public func requestSecureFileApproval(_ request: SecureFileApprovalRequest) async throws
        -> ApprovalOutcome
    {
        throw AgentSecretsErrorCode.approvalDenied
    }
    public func secureFileValue(fileID: String) async throws -> Data {
        throw AgentSecretsErrorCode.unknownSecureFile
    }
    public func inFlightBlockReason(
        for descriptor: SecureFileOperationDescriptor, agentFingerprintHash: String,
        linkedRuleID: String?
    ) async throws -> InFlightBlockReason? { nil }
}

public final class LocalBroker: IPCBrokerHandling, @unchecked Sendable {
    private let vaultState: any VaultStateProviding
    private let profiles: any ProfileResolving
    private let secureFiles: any SecureFileResolving
    private let brokeredAttempts: BrokeredAttemptFlow
    private let receiptAudit: ReceiptAudit

    public init(
        vaultState: any VaultStateProviding,
        profiles: any ProfileResolving,
        secureFiles: any SecureFileResolving = NoopSecureFileBridge(),
        agents: any AgentStateStoring,
        exactRules: ExactRules,
        approvals: any ApprovalProviding,
        secureFileApprovals: any SecureFileApprovalProviding = NoopSecureFileBridge(),
        secrets: any SecretStoring,
        secureFileMaterials: any SecureFileMaterialProviding = NoopSecureFileBridge(),
        receipts: any ReceiptWriting,
        inFlight: any InFlightSafetyChecking,
        secureFileInFlight: any SecureFileInFlightSafetyChecking = NoopSecureFileBridge(),
        httpClient: HTTPBrokerClient = HTTPBrokerClient(),
        secureFileOperationCatalog: SecureFileOperationCatalog? = nil,
        lockedVaultAttemptHandler: (@Sendable (LockedVaultAttempt) async -> Void)? = nil
    ) {
        self.vaultState = vaultState
        self.profiles = profiles
        self.secureFiles = secureFiles
        self.receiptAudit = ReceiptAudit(writer: receipts)
        let operationCatalog =
            secureFileOperationCatalog
            ?? SecureFileOperationCatalog(
                appStoreConnectExecutor: DefaultSecureFileOperator(httpClient: httpClient))
        self.brokeredAttempts = BrokeredAttemptFlow(
            vaultState: vaultState,
            profiles: profiles,
            secureFiles: secureFiles,
            agents: agents,
            exactRules: exactRules,
            approvals: approvals,
            secureFileApprovals: secureFileApprovals,
            secrets: secrets,
            secureFileMaterials: secureFileMaterials,
            secureFileOperationCatalog: operationCatalog,
            receipts: receipts,
            inFlight: inFlight,
            secureFileInFlight: secureFileInFlight,
            httpClient: httpClient,
            lockedVaultAttemptHandler: lockedVaultAttemptHandler
        )
    }

    public func handleIPCFailure(_ code: AgentSecretsErrorCode) async -> BrokerResponse {
        do {
            let id = try await receiptAudit.recordSystemEvent(
                decision: ReceiptAudit.decision(for: code), errorCode: code)
            return .failure(code, receiptID: id)
        } catch {
            return .failure(.internalError)
        }
    }

    private func requireDiscoveryAccess() async throws {
        if try await vaultState.isVaultLocked() {
            guard try await vaultState.allowProfileDiscoveryWhileLocked() else {
                throw AgentSecretsErrorCode.vaultLocked
            }
        }
        if try await vaultState.isGloballyPaused() { throw AgentSecretsErrorCode.paused }
    }

    public func handleProfiles(peer: IPCPeer, identity: ProcessIdentity) async
        -> ProfileListResponse
    {
        do {
            try await requireDiscoveryAccess()
            let all = try await profiles.listProfiles()
            let visible = all.filter { $0.status != .deleted }
            return ProfileListResponse(
                ok: true, profiles: visible.map(ProfileSummary.init(profile:)))
        } catch {
            let failure = await handleIPCFailure(error as? AgentSecretsErrorCode ?? .internalError)
            return ProfileListResponse(
                ok: false, errorCode: failure.errorCode, message: failure.message)
        }
    }

    public func handleFiles(peer: IPCPeer, identity: ProcessIdentity) async
        -> SecureFileListResponse
    {
        do {
            try await requireDiscoveryAccess()
            let all = try await secureFiles.listSecureFiles()
            let visible = all.filter { $0.status != .deleted }
            return SecureFileListResponse(
                ok: true, files: visible.map(SecureFileSummary.init(file:)))
        } catch {
            let failure = await handleIPCFailure(error as? AgentSecretsErrorCode ?? .internalError)
            return SecureFileListResponse(
                ok: false, errorCode: failure.errorCode, message: failure.message)
        }
    }

    public func handleOperateSecureFile(
        _ request: SecureFileOperationRequest, peer: IPCPeer, identity: ProcessIdentity
    ) async -> SecureFileOperationResponse {
        await brokeredAttempts.handleSecureFileOperation(request, identity: identity)
    }

    public func handleCall(_ request: BrokerCallRequest, peer: IPCPeer, identity: ProcessIdentity)
        async -> BrokerResponse
    {
        await brokeredAttempts.handleProfileCall(request, identity: identity)
    }
}
