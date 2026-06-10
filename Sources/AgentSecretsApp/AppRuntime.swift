import AgentSecretsCore
import Foundation

actor AppRuntime: VaultStateProviding, ProfileResolving, SecureFileResolving, AgentStateStoring, ApprovalProviding, SecureFileApprovalProviding, SecretStoring, SecureFileMaterialProviding, ReceiptWriting, InFlightSafetyChecking, SecureFileInFlightSafetyChecking {
    private let metadata: MetadataStore
    private let keychain = KeychainStore.shared
    private let appLock: AppLock
    private let secureFileVault: SecureFileVault
    private let approvalHandler: @Sendable (ApprovalRequest) async throws -> ApprovalOutcome
    private let secureFileApprovalHandler: @Sendable (SecureFileApprovalRequest) async throws -> ApprovalOutcome

    init(metadata: MetadataStore, appLock: AppLock, secureFileVault: SecureFileVault, approvalHandler: @escaping @Sendable (ApprovalRequest) async throws -> ApprovalOutcome, secureFileApprovalHandler: @escaping @Sendable (SecureFileApprovalRequest) async throws -> ApprovalOutcome) {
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
        if var existing = try await metadata.agentProfile(fingerprintHash: profile.fingerprintHash) {
            existing.displayName = existing.displayName.isEmpty ? profile.displayName : existing.displayName
            existing.executablePath = profile.executablePath
            existing.signingStatus = profile.signingStatus
            existing.bundleIdentifier = profile.bundleIdentifier
            existing.teamIdentifier = profile.teamIdentifier
            existing.cdhash = profile.cdhash
            existing.executableSHA256 = profile.executableSHA256
            existing.lastSeenAt = Date()
            try await metadata.upsertAgentProfile(existing)
            return existing
        }
        try await metadata.upsertAgentProfile(profile)
        return profile
    }

    func isAgentPaused(fingerprintHash: String) async throws -> Bool {
        guard let agent = try await metadata.agentProfile(fingerprintHash: fingerprintHash) else { return false }
        if let pauseUntil = agent.pauseUntil, pauseUntil <= Date() {
            try await metadata.setAgentPaused(id: agent.id, paused: false, pauseUntil: nil)
            return false
        }
        return agent.paused || (agent.pauseUntil.map { $0 > Date() } ?? false)
    }

    func pauseAgent(fingerprintHash: String, until: Date) async throws {
        guard let agent = try await metadata.agentProfile(fingerprintHash: fingerprintHash) else { return }
        try await metadata.setAgentPaused(id: agent.id, paused: true, pauseUntil: until)
    }


    func requestApproval(_ request: ApprovalRequest) async throws -> ApprovalOutcome {
        try await approvalHandler(request)
    }

    func requestSecureFileApproval(_ request: SecureFileApprovalRequest) async throws -> ApprovalOutcome {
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

    func inFlightBlockReason(for descriptor: ExactRequestDescriptor, agentFingerprintHash: String, linkedRuleID: String?) async throws -> InFlightBlockReason? {
        if await appLock.isLocked() { return .vaultLocked }
        if try await isGloballyPaused() { return .globalPause }
        if try await isAgentPaused(fingerprintHash: agentFingerprintHash) { return .agentPause }
        if let linkedRuleID, let rule = try await metadata.accessRule(id: linkedRuleID), rule.revokedAt != nil {
            return .ruleRevoked
        }
        guard let profile = try await metadata.secretProfile(id: descriptor.profileID) else { return .profileDeleted }
        if profile.status == .deleted { return .profileDeleted }
        if profile.status == .disabled { return .profileDisabled }
        if profile.tokenVersion != descriptor.tokenVersion { return .tokenRotated }
        return nil
    }

    func inFlightBlockReason(for descriptor: SecureFileOperationDescriptor, agentFingerprintHash: String, linkedRuleID: String?) async throws -> InFlightBlockReason? {
        if await appLock.isLocked() { return .vaultLocked }
        if try await isGloballyPaused() { return .globalPause }
        if try await isAgentPaused(fingerprintHash: agentFingerprintHash) { return .agentPause }
        if let linkedRuleID, let rule = try await metadata.operationRule(id: linkedRuleID), rule.revokedAt != nil {
            return .ruleRevoked
        }
        guard let file = try await metadata.secureFile(id: descriptor.secretFileID) else { return .secureFileDeleted }
        if file.status == .deleted { return .secureFileDeleted }
        if file.status == .disabled { return .secureFileDisabled }
        if file.version != descriptor.fileVersion { return .fileReplaced }
        return nil
    }
}
