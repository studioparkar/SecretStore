import AgentSecretsCore
import Foundation

actor AppRuntime: VaultStateProviding, ProfileResolving, SecureFileResolving, AgentStateStoring,
    ApprovalProviding, SecureFileApprovalProviding, SecretStoring, SecureFileMaterialProviding,
    ReceiptWriting, InFlightSafetyChecking, SecureFileInFlightSafetyChecking
{
    private let metadata: MetadataStore
    private let keychain = KeychainStore.shared
    private let appLock: AppLock
    private let secureFileVault: SecureFileVault
    private let approvalHandler: @Sendable (ApprovalRequest) async throws -> ApprovalOutcome
    private let secureFileApprovalHandler:
        @Sendable (SecureFileApprovalRequest) async throws -> ApprovalOutcome

    init(
        metadata: MetadataStore, appLock: AppLock, secureFileVault: SecureFileVault,
        approvalHandler: @escaping @Sendable (ApprovalRequest) async throws -> ApprovalOutcome,
        secureFileApprovalHandler:
            @escaping @Sendable (SecureFileApprovalRequest) async throws -> ApprovalOutcome
    ) {
        self.metadata = metadata
        self.appLock = appLock
        self.secureFileVault = secureFileVault
        self.approvalHandler = approvalHandler
        self.secureFileApprovalHandler = secureFileApprovalHandler
    }

    func isVaultLocked() async throws -> Bool {
        await appLock.isLocked()
    }

    func allowProfileDiscoveryWhileLocked() async throws -> Bool {
        try await metadata.setting(key: "allow_profile_discovery_while_locked") == "true"
    }

    func isGloballyPaused() async throws -> Bool {
        try await metadata.setting(key: "global_paused") == "true"
    }

    func setGloballyPaused(_ paused: Bool) async throws {
        try await metadata.setSetting(key: "global_paused", value: paused ? "true" : "false")
    }

    func listProfiles() async throws -> [SecretProfile] {
        try await metadata.listSecretProfiles(includeDeleted: false)
    }

    func resolveProfile(_ idOrName: String) async throws -> SecretProfileResolution {
        let profiles = try await metadata.listSecretProfiles(includeDeleted: false)
        if let exactID = profiles.first(where: { $0.id == idOrName && $0.status != .deleted }) {
            return .found(exactID)
        }
        let matchingNames = profiles.filter { $0.displayName == idOrName && $0.status != .deleted }
        if matchingNames.isEmpty { return .unknown }
        if matchingNames.count > 1 { return .ambiguous }
        return .found(matchingNames[0])
    }

    func listSecureFiles() async throws -> [SecureFileRecord] {
        try await metadata.listSecureFiles(includeDeleted: false)
    }

    func resolveSecureFile(_ idOrName: String) async throws -> SecureFileResolution {
        let files = try await metadata.listSecureFiles(includeDeleted: false)
        if let exactID = files.first(where: { $0.id == idOrName && $0.status != .deleted }) {
            return .found(exactID)
        }
        let matchingNames = files.filter { $0.displayName == idOrName && $0.status != .deleted }
        if matchingNames.isEmpty { return .unknown }
        if matchingNames.count > 1 { return .ambiguous }
        return .found(matchingNames[0])
    }

    func upsertAgentProfile(_ profile: AgentProfile) async throws -> AgentProfile {
        try await metadata.observeAgent(profile)
    }

    func isAgentPaused(fingerprintHash: String) async throws -> Bool {
        try await metadata.isAgentPaused(fingerprintHash: fingerprintHash)
    }

    func markReceiptFailed(id: String, code: AgentSecretsErrorCode) async throws {
        try await metadata.markReceiptFailed(id: id, code: code)
    }

    func pauseAgent(fingerprintHash: String, until: Date) async throws {
        guard let agent = try await metadata.agentProfile(fingerprintHash: fingerprintHash) else {
            return
        }
        try await metadata.setAgentPaused(id: agent.id, paused: true, pauseUntil: until)
    }

    func requestApproval(_ request: ApprovalRequest) async throws -> ApprovalOutcome {
        try await approvalHandler(request)
    }

    func requestSecureFileApproval(_ request: SecureFileApprovalRequest) async throws
        -> ApprovalOutcome
    {
        try await secureFileApprovalHandler(request)
    }

    func secretValue(forProfileID profileID: String) async throws -> String {
        try await keychain.loadSecretString(forProfileID: profileID)
    }

    func secureFileValue(fileID: String) async throws -> Data {
        try await secureFileVault.loadSecretBytes(fileID: fileID)
    }

    func writeReceipt(_ receipt: Receipt) async throws {
        try await metadata.insertReceipt(receipt)
    }

    func markReceiptBlocked(id: String, reason: InFlightBlockReason) async throws {
        try await metadata.markReceiptBlocked(id: id, reason: reason)
    }

    func inFlightBlockReason(
        for descriptor: ExactRequestDescriptor, agentFingerprintHash: String, linkedRuleID: String?
    ) async throws -> InFlightBlockReason? {
        if await appLock.isLocked() { return .vaultLocked }
        if try await isGloballyPaused() { return .globalPause }
        if try await isAgentPaused(fingerprintHash: agentFingerprintHash) { return .agentPause }
        if let linkedRuleID {
            guard
                let agent = try await metadata.agentProfile(fingerprintHash: agentFingerprintHash),
                let rule = try await metadata.accessRule(id: linkedRuleID),
                ExactRules.isActive(rule, for: descriptor, agentID: agent.id, now: .now)
            else { return .ruleRevoked }
        }
        guard let profile = try await metadata.secretProfile(id: descriptor.profileID) else {
            return .profileDeleted
        }
        if profile.status == .deleted { return .profileDeleted }
        if profile.status == .disabled { return .profileDisabled }
        if profile.tokenVersion != descriptor.tokenVersion
            || profile.authType != descriptor.authType || profile.baseHost != descriptor.baseHost
        {
            return .tokenRotated
        }
        return nil
    }

    func inFlightBlockReason(
        for descriptor: SecureFileOperationDescriptor, agentFingerprintHash: String,
        linkedRuleID: String?
    ) async throws -> InFlightBlockReason? {
        if await appLock.isLocked() { return .vaultLocked }
        if try await isGloballyPaused() { return .globalPause }
        if try await isAgentPaused(fingerprintHash: agentFingerprintHash) { return .agentPause }
        if let linkedRuleID {
            guard
                let agent = try await metadata.agentProfile(fingerprintHash: agentFingerprintHash),
                let rule = try await metadata.operationRule(id: linkedRuleID),
                ExactRules.isActive(rule, for: descriptor, agentID: agent.id, now: .now)
            else { return .ruleRevoked }
        }
        guard let file = try await metadata.secureFile(id: descriptor.secretFileID) else {
            return .secureFileDeleted
        }
        if file.status == .deleted { return .secureFileDeleted }
        if file.status == .disabled { return .secureFileDisabled }
        if file.version != descriptor.fileVersion || file.materialType != descriptor.materialType {
            return .fileReplaced
        }
        return nil
    }
}
