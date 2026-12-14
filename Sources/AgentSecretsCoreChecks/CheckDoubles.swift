import AgentSecretsCore
import Foundation

actor ApprovalPromptDisplayRecorder {
    private var prompts: [ApprovalPrompt?] = []

    func record(_ prompt: ApprovalPrompt?) {
        prompts.append(prompt)
    }

    func nonNilPromptCount() -> Int {
        prompts.reduce(0) { count, prompt in prompt == nil ? count : count + 1 }
    }

    func lastNonNilPrompt() -> ApprovalPrompt? {
        prompts.compactMap { $0 }.last
    }

    func requireLastPrompt() throws -> ApprovalPrompt {
        guard let prompt = lastNonNilPrompt() else {
            throw CheckFailure(description: "Approval prompt was not displayed")
        }
        return prompt
    }
}

actor SecureFileCustodyMetadataFake: SecureFileCustodyMetadata {
    private var storedFile: SecureFileRecord?
    private var failSave = false
    private var revokedRules = 0

    init(file: SecureFileRecord?) {
        self.storedFile = file
    }

    func setFailSave(_ shouldFail: Bool) {
        failSave = shouldFail
    }

    func loadSecureFile(id: String) async throws -> SecureFileRecord? {
        guard storedFile?.id == id else { return nil }
        return storedFile
    }

    func saveSecureFile(_ file: SecureFileRecord) async throws {
        if failSave { throw AgentSecretsErrorCode.internalError }
        storedFile = file
    }

    func revokeSecureFileRules(secretFileID: String, reason: String, at date: Date) async throws {
        revokedRules += 1
    }

    func revokeCount() -> Int {
        revokedRules
    }
}

actor SecureFileStoredMaterialFake: SecureFileStoredMaterialManaging {
    private var sourcePlaintext: Data
    private var storedPlaintext: Data?
    private var storedSnapshot: SecureFileStoredMaterialSnapshot?
    private var failCreate = false
    private var failUpdate = false
    private var failRemove = false

    init(sourcePlaintext: Data, storedPlaintext: Data? = nil) {
        self.sourcePlaintext = sourcePlaintext
        self.storedPlaintext = storedPlaintext
        self.storedSnapshot = storedPlaintext.map(Self.snapshot(for:))
    }

    func setFailCreate(_ shouldFail: Bool) {
        failCreate = shouldFail
    }

    func setFailUpdate(_ shouldFail: Bool) {
        failUpdate = shouldFail
    }

    func setFailRemove(_ shouldFail: Bool) {
        failRemove = shouldFail
    }

    func validatedSourcePlaintext(from sourceURL: URL) async throws -> Data {
        sourcePlaintext
    }

    func createMaterial(fileID: String, encryptedBlobPath: String, plaintext: Data) async throws {
        if failCreate { throw AgentSecretsErrorCode.internalError }
        storedPlaintext = plaintext
        storedSnapshot = Self.snapshot(for: plaintext)
    }

    func updateMaterial(fileID: String, encryptedBlobPath: String, plaintext: Data) async throws {
        if failUpdate { throw AgentSecretsErrorCode.internalError }
        storedPlaintext = plaintext
        storedSnapshot = Self.snapshot(for: plaintext)
    }

    func snapshotMaterial(fileID: String, encryptedBlobPath: String) async throws
        -> SecureFileStoredMaterialSnapshot
    {
        guard let storedSnapshot else { throw AgentSecretsErrorCode.unknownSecureFile }
        return storedSnapshot
    }

    func restoreMaterial(
        fileID: String, encryptedBlobPath: String, snapshot: SecureFileStoredMaterialSnapshot
    ) async throws {
        storedSnapshot = snapshot
        storedPlaintext = snapshot.ciphertext
    }

    func removeMaterial(fileID: String, encryptedBlobPath: String) async throws {
        if failRemove { throw AgentSecretsErrorCode.internalError }
        storedSnapshot = nil
        storedPlaintext = nil
    }

    func loadStoredMaterial(fileID: String, encryptedBlobPath: String) async throws -> Data {
        guard let storedPlaintext else { throw AgentSecretsErrorCode.unknownSecureFile }
        return storedPlaintext
    }

    func hasStoredMaterial() -> Bool {
        storedPlaintext != nil
    }

    func plaintext() -> Data? {
        storedPlaintext
    }

    private static func snapshot(for plaintext: Data) -> SecureFileStoredMaterialSnapshot {
        SecureFileStoredMaterialSnapshot(ciphertext: plaintext, keyData: Data("key".utf8))
    }
}

func waitForApprovalPromptCount(
    _ recorder: ApprovalPromptDisplayRecorder, atLeast expectedCount: Int
) async throws {
    for _ in 0..<100 {
        if await recorder.nonNilPromptCount() >= expectedCount {
            return
        }
        try await Task.sleep(nanoseconds: 1_000_000)
    }
    throw CheckFailure(description: "Timed out waiting for \(expectedCount) approval prompts")
}

actor SecretProfileCustodyMetadataFake: SecretProfileCustodyMetadata {
    private var storedProfile: SecretProfile?
    private var accessRuleStorage: [String: AccessRule]
    private var revokedRuleStorage = Set<String>()
    private var failUpsert = false
    private var revokedRules = 0

    init(profile: SecretProfile?, accessRules: [AccessRule] = []) {
        self.storedProfile = profile
        self.accessRuleStorage = Dictionary(uniqueKeysWithValues: accessRules.map { ($0.id, $0) })
    }

    func setFailUpsert(_ shouldFail: Bool) {
        failUpsert = shouldFail
    }

    func loadSecretProfile(id: String) async throws -> SecretProfile? {
        guard storedProfile?.id == id else { return nil }
        return storedProfile
    }

    func saveSecretProfile(_ profile: SecretProfile) async throws {
        if failUpsert { throw AgentSecretsErrorCode.internalError }
        storedProfile = profile
    }

    func revokeSecretProfileRules(secretID: String, reason: String, at date: Date) async throws {
        revokedRules += 1
    }

    func storedAccessRule(id: String) async throws -> AccessRule? {
        accessRuleStorage[id]
    }

    func revokeRulesForAgent(agentID: String, reason: String, at date: Date) async throws {
        for rule in accessRuleStorage.values where rule.agentID == agentID && rule.revokedAt == nil
        {
            revokedRuleStorage.insert(rule.id)
        }
    }

    func revokeStoredAccessRule(id: String, reason: String, at date: Date) async throws {
        revokedRuleStorage.insert(id)
    }

    func revokeCount() -> Int {
        revokedRules
    }

    func secretRuleRevokeCount() -> Int {
        revokedRules
    }

    func revokedRuleIDs() -> [String] {
        Array(revokedRuleStorage).sorted()
    }
}

actor ProfileSecretCustodyFake: ProfileSecretCustody {
    private var values: [String: Data]

    init(values: [String: Data]) {
        self.values = values
    }

    func loadProfileSecret(profileID: String) async throws -> Data {
        guard let value = values[profileID] else { throw KeychainStoreError.itemNotFound }
        return value
    }

    func updateProfileSecret(_ secret: Data, profileID: String) async throws {
        guard values[profileID] != nil else { throw KeychainStoreError.itemNotFound }
        values[profileID] = secret
    }

    func saveProfileSecret(_ secret: Data, profileID: String) async throws {
        values[profileID] = secret
    }

    func deleteProfileSecret(profileID: String) async throws {
        values.removeValue(forKey: profileID)
    }

    func value(for profileID: String) -> Data? {
        values[profileID]
    }
}

actor CheckRuntime: VaultStateProviding, ProfileResolving, SecureFileResolving, AgentStateStoring,
    ExactRulePersistence, ApprovalProviding, SecureFileApprovalProviding, SecretStoring,
    SecureFileMaterialProviding, ReceiptWriting, InFlightSafetyChecking,
    SecureFileInFlightSafetyChecking
{
    private var locked = false
    private var paused = false
    private var allowLockedProfileDiscovery = false
    private var profileStorage: [SecretProfile]
    private var secureFileStorage: [SecureFileRecord]
    private var secureFileBytes: [String: Data]
    private var agentStorage: [String: AgentProfile] = [:]
    private var ruleStorage: [AccessRule] = []

    private var secureFileRuleStorage: [SecureFileOperationRule] = []
    private var receiptStorage: [Receipt] = []
    private var approvalOutcome: ApprovalOutcome = .deny
    private var approvalError: AgentSecretsErrorCode?
    private var approvalCalls = 0
    private var pausedAgents: [String: Date] = [:]
    private var blockedLinkedRuleID: String?
    private var receiptWriteError: AgentSecretsErrorCode?
    private var invalidateOnReceipt: InFlightBlockReason?
    private var failResolution = false

    func invalidateDuringReceipt(_ reason: InFlightBlockReason) {
        invalidateOnReceipt = reason
    }

    func failTargetResolution() {
        failResolution = true
    }

    init(
        profiles: [SecretProfile], secureFiles: [SecureFileRecord] = [],
        secureFileBytes: [String: Data] = [:]
    ) {
        self.profileStorage = profiles
        self.secureFileStorage = secureFiles
        self.secureFileBytes = secureFileBytes
    }

    func setLocked(_ locked: Bool) {
        self.locked = locked
    }

    func receiptCount() -> Int {
        receiptStorage.count
    }

    func lastReceipt() -> Receipt? {
        receiptStorage.last
    }

    func setApprovalOutcome(_ outcome: ApprovalOutcome) {
        approvalOutcome = outcome
    }

    func setPaused(_ paused: Bool) {
        self.paused = paused
    }

    func setApprovalError(_ error: AgentSecretsErrorCode?) {
        approvalError = error
    }

    func setAllowProfileDiscoveryWhileLocked(_ allowed: Bool) {
        allowLockedProfileDiscovery = allowed
    }

    func setBlockedLinkedRuleID(_ ruleID: String?) {
        blockedLinkedRuleID = ruleID
    }

    func setReceiptWriteError(_ error: AgentSecretsErrorCode?) {
        receiptWriteError = error
    }

    func approvalCallCount() -> Int {
        approvalCalls
    }

    func clearPausedAgents() {
        pausedAgents.removeAll()
    }

    func lastSavedRuleID() -> String? {
        ruleStorage.last?.id
    }

    func lastSavedRule() -> AccessRule? {
        ruleStorage.last
    }

    func lastSavedOperationRule() -> SecureFileOperationRule? {
        secureFileRuleStorage.last
    }

    func revokeAccessRule(id: String, at date: Date = Date()) {
        guard let index = ruleStorage.firstIndex(where: { $0.id == id }) else { return }
        ruleStorage[index].revokedAt = date
        ruleStorage[index].revokedReason = "user_revoked"
    }

    func revokeSecureFileRule(id: String, at date: Date = Date()) {
        guard let index = secureFileRuleStorage.firstIndex(where: { $0.id == id }) else { return }
        secureFileRuleStorage[index].revokedAt = date
        secureFileRuleStorage[index].revokedReason = "user_revoked"
    }

    func isVaultLocked() async throws -> Bool { locked }
    func allowProfileDiscoveryWhileLocked() async throws -> Bool { allowLockedProfileDiscovery }
    func isGloballyPaused() async throws -> Bool { paused }
    func listProfiles() async throws -> [SecretProfile] { profileStorage }

    func resolveProfile(_ idOrName: String) async throws -> SecretProfileResolution {
        if failResolution { throw CocoaError(.fileReadUnknown) }
        if let exact = profileStorage.first(where: { $0.id == idOrName && $0.status != .deleted }) {
            return .found(exact)
        }
        let names = profileStorage.filter { $0.displayName == idOrName && $0.status != .deleted }
        if names.isEmpty { return .unknown }
        if names.count > 1 { return .ambiguous }
        return .found(names[0])
    }

    func listSecureFiles() async throws -> [SecureFileRecord] { secureFileStorage }

    func resolveSecureFile(_ idOrName: String) async throws -> SecureFileResolution {
        if failResolution { throw CocoaError(.fileReadUnknown) }
        if let exact = secureFileStorage.first(where: { $0.id == idOrName && $0.status != .deleted }
        ) {
            return .found(exact)
        }
        let names = secureFileStorage.filter { $0.displayName == idOrName && $0.status != .deleted }
        if names.isEmpty { return .unknown }
        if names.count > 1 { return .ambiguous }
        return .found(names[0])
    }

    func upsertAgentProfile(_ profile: AgentProfile) async throws -> AgentProfile {
        if let existing = agentStorage[profile.fingerprintHash] { return existing }
        agentStorage[profile.fingerprintHash] = profile
        return profile
    }

    func isAgentPaused(fingerprintHash: String) async throws -> Bool {
        if let until = pausedAgents[fingerprintHash] {
            if until > Date() { return true }
            pausedAgents.removeValue(forKey: fingerprintHash)
        }
        return false
    }

    func pauseAgent(fingerprintHash: String, until: Date) async throws {
        pausedAgents[fingerprintHash] = until
    }

    func exactRuleAgentID(forFingerprintHash fingerprintHash: String) async throws -> String? {
        agentStorage[fingerprintHash]?.id
    }

    func profileRules(agentID: String, profileID: String) async throws -> [AccessRule] {
        ruleStorage.filter { $0.agentID == agentID && $0.secretID == profileID }
    }

    func saveProfileRule(_ rule: AccessRule) async throws {
        ruleStorage.append(rule)
    }

    func secureFileRules(agentID: String, secretFileID: String) async throws
        -> [SecureFileOperationRule]
    {
        secureFileRuleStorage.filter { $0.agentID == agentID && $0.secretFileID == secretFileID }
    }

    func saveSecureFileRule(_ rule: SecureFileOperationRule) async throws {
        secureFileRuleStorage.append(rule)
    }

    func requestApproval(_ request: ApprovalRequest) async throws -> ApprovalOutcome {
        approvalCalls += 1
        if let approvalError { throw approvalError }
        return approvalOutcome
    }

    func requestSecureFileApproval(_ request: SecureFileApprovalRequest) async throws
        -> ApprovalOutcome
    {
        approvalCalls += 1
        if let approvalError { throw approvalError }
        return approvalOutcome
    }

    func secureFileValue(fileID: String) async throws -> Data {
        guard let data = secureFileBytes[fileID] else {
            throw AgentSecretsErrorCode.unknownSecureFile
        }
        return data
    }
    func secretValue(forProfileID profileID: String) async throws -> String {
        "fixture_secret_value_12345"
    }
    func writeReceipt(_ receipt: Receipt) async throws {
        if let receiptWriteError { throw receiptWriteError }
        receiptStorage.append(receipt)
        if let reason = invalidateOnReceipt {
            invalidateOnReceipt = nil
            InFlightRegistry.shared.invalidate(
                reason, profileID: receipt.secretID, fileID: receipt.secureFileID)
        }
    }

    func markReceiptFailed(id: String, code: AgentSecretsErrorCode) async throws {
        guard
            let index = receiptStorage.firstIndex(where: { $0.id == id && $0.decision == .allowed })
        else {
            throw AgentSecretsErrorCode.internalError
        }
        receiptStorage[index].decision = .failed
        receiptStorage[index].errorCode = code
        receiptStorage[index].resultStatus = nil
        receiptStorage[index].responseBodyBytes = 0
    }

    func markReceiptBlocked(id: String, reason: InFlightBlockReason) async throws {
        guard
            let index = receiptStorage.firstIndex(where: {
                $0.id == id && ($0.decision == .allowed || $0.decision == .failed)
            })
        else {
            throw AgentSecretsErrorCode.internalError
        }
        receiptStorage[index].decision = .blocked
        receiptStorage[index].errorCode = .blockedInFlight
        receiptStorage[index].inFlightBlockReason = reason.rawValue
        receiptStorage[index].resultStatus = nil
        receiptStorage[index].responseBodyBytes = 0
        receiptStorage[index].redactionStatus = .notApplicable
        receiptStorage[index].redactionApplied = false
        receiptStorage[index].redactionReplacements = 0
    }
    func inFlightBlockReason(
        for descriptor: ExactRequestDescriptor, agentFingerprintHash: String, linkedRuleID: String?
    ) async throws -> InFlightBlockReason? {
        if let linkedRuleID, blockedLinkedRuleID == linkedRuleID { return .ruleRevoked }
        return nil
    }

    func inFlightBlockReason(
        for descriptor: SecureFileOperationDescriptor, agentFingerprintHash: String,
        linkedRuleID: String?
    ) async throws -> InFlightBlockReason? {
        if let linkedRuleID, blockedLinkedRuleID == linkedRuleID { return .ruleRevoked }
        return nil
    }
}

actor SingleUseSecretStore: SecretStoring {
    private let secret: String
    private var reads = 0

    init(secret: String) {
        self.secret = secret
    }

    func secretValue(forProfileID profileID: String) async throws -> String {
        guard reads == 0 else { throw AgentSecretsErrorCode.internalError }
        reads += 1
        return secret
    }

    func readCount() -> Int {
        reads
    }
}

final class AppStoreConnectEchoURLProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool {
        request.url?.host == SecureFileOperationCatalog.appStoreConnectBaseHost
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let authorization = request.value(forHTTPHeaderField: "Authorization") ?? ""
        let body = Data(#"{"echoed_authorization":"\#(authorization)"}"#.utf8)
        let response = HTTPURLResponse(
            url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1",
            headerFields: [
                "Content-Type": "application/json"
            ])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class CheckURLProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool {
        request.url?.host == "api.example.com"
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let body = Data(
            #"{"token":"fixture_secret_value_12345","auth":"Bearer fixture_secret_value_12345"}"#
                .utf8)
        let response = HTTPURLResponse(
            url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1",
            headerFields: [
                "Content-Type": "application/json",
                "Set-Cookie": "session=fixture_secret_value_12345",
                "X-Trace": "fixture_secret_value_12345",
            ])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class CrossHostRedirectURLProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool {
        switch request.url?.host {
        case "api.example.com", "evil.example.net":
            true
        default:
            false
        }
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        if request.url?.host == "api.example.com" {
            let response = HTTPURLResponse(
                url: request.url!, statusCode: 302, httpVersion: "HTTP/1.1",
                headerFields: [
                    "Location": "https://evil.example.net/leak"
                ])!
            let redirect = URLRequest(url: URL(string: "https://evil.example.net/leak")!)
            client?.urlProtocol(self, wasRedirectedTo: redirect, redirectResponse: response)
            return
        }

        let response = HTTPURLResponse(
            url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1",
            headerFields: [
                "Content-Type": "application/json"
            ])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"redirect":"followed"}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
