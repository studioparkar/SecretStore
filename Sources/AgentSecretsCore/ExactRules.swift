import Foundation

/// Exact rules module for brokered attempts.
///
/// This module is the locality point for "descriptor -> exact reusable rule ->
/// approval outcome -> saved exact rule". The persistence seam stores and
/// returns rule records, while this implementation owns the exact-match facts,
/// reuse eligibility, scope-to-approval mapping, temporary expiry, and linked
/// rule identifiers used by receipts and in-flight safety checks.
public struct ExactRequestDescriptor: Sendable, Equatable {
    public var agentFingerprintHash: String
    public var profileID: String
    public var method: HTTPMethod
    public var baseHost: String
    public var exactPath: String
    public var requestBodySHA256: String?
    public var authType: AuthType
    public var tokenVersion: Int

    public init(
        agentFingerprintHash: String, profileID: String, method: HTTPMethod, baseHost: String,
        exactPath: String, requestBodySHA256: String?, authType: AuthType, tokenVersion: Int
    ) {
        self.agentFingerprintHash = agentFingerprintHash
        self.profileID = profileID
        self.method = method
        self.baseHost = baseHost
        self.exactPath = exactPath
        self.requestBodySHA256 = requestBodySHA256
        self.authType = authType
        self.tokenVersion = tokenVersion
    }

    public init(
        agentFingerprintHash: String, profile: SecretProfile, request: BrokerCallRequest,
        body: Data?
    ) {
        self.init(
            agentFingerprintHash: agentFingerprintHash,
            profileID: profile.id,
            method: request.method,
            baseHost: profile.baseHost,
            exactPath: request.path,
            requestBodySHA256: body.map(Digest.sha256Hex),
            authType: profile.authType,
            tokenVersion: profile.tokenVersion
        )
    }
}

public struct SecureFileOperationDescriptor: Sendable, Equatable {
    public var agentFingerprintHash: String
    public var secretFileID: String
    public var materialType: SecretMaterialType
    public var operationType: SecureFileOperationType
    public var method: HTTPMethod?
    public var baseHost: String?
    public var exactPath: String?
    public var requestHeaders: [String: String]
    public var requestBodySHA256: String?
    public var fileVersion: Int

    public init(
        agentFingerprintHash: String, secretFileID: String, materialType: SecretMaterialType,
        operationType: SecureFileOperationType, method: HTTPMethod?, baseHost: String?,
        exactPath: String?, requestHeaders: [String: String], requestBodySHA256: String?,
        fileVersion: Int
    ) {
        self.agentFingerprintHash = agentFingerprintHash
        self.secretFileID = secretFileID
        self.materialType = materialType
        self.operationType = operationType
        self.method = method
        self.baseHost = baseHost
        self.exactPath = exactPath
        self.requestHeaders = requestHeaders
        self.requestBodySHA256 = requestBodySHA256
        self.fileVersion = fileVersion
    }

    public var descriptorSHA256: String {
        let normalizedHeaders =
            requestHeaders
            .map { key, value in [key.lowercased(), value] }
            .sorted { $0[0] < $1[0] }
        let object: [String: AnyHashable] = [
            "material_type": materialType.rawValue,
            "operation_type": operationType.rawValue,
            "method": method?.rawValue ?? "",
            "base_host": baseHost ?? "",
            "exact_path": exactPath ?? "",
            "headers": normalizedHeaders.map { "\($0[0]):\($0[1])" }.joined(separator: "\n"),
        ]
        let canonical =
            object
            .sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value)" }
            .joined(separator: "\n")
        return Digest.sha256Hex(Data(canonical.utf8))
    }

    public var inputSHA256: String? { requestBodySHA256 }
}

private struct SecureFileOperationExactFacts: Sendable, Equatable {
    var agentID: String
    var secretFileID: String
    var materialType: SecretMaterialType
    var operationType: SecureFileOperationType
    var operationDescriptorSHA256: String
    var inputSHA256: String?
    var fileVersion: Int

    init(
        agentID: String, secretFileID: String, materialType: SecretMaterialType,
        operationType: SecureFileOperationType, operationDescriptorSHA256: String,
        inputSHA256: String?, fileVersion: Int
    ) {
        self.agentID = agentID
        self.secretFileID = secretFileID
        self.materialType = materialType
        self.operationType = operationType
        self.operationDescriptorSHA256 = operationDescriptorSHA256
        self.inputSHA256 = inputSHA256
        self.fileVersion = fileVersion
    }

    init(agentID: String, descriptor: SecureFileOperationDescriptor) {
        self.init(
            agentID: agentID,
            secretFileID: descriptor.secretFileID,
            materialType: descriptor.materialType,
            operationType: descriptor.operationType,
            operationDescriptorSHA256: descriptor.descriptorSHA256,
            inputSHA256: descriptor.inputSHA256,
            fileVersion: descriptor.fileVersion
        )
    }
}

public protocol ExactRulePersistence: Sendable {
    func exactRuleAgentID(forFingerprintHash fingerprintHash: String) async throws -> String?
    func profileRules(agentID: String, profileID: String) async throws -> [AccessRule]
    func saveProfileRule(_ rule: AccessRule) async throws
    func secureFileRules(agentID: String, secretFileID: String) async throws
        -> [SecureFileOperationRule]
    func saveSecureFileRule(_ rule: SecureFileOperationRule) async throws
}

public struct ExactRuleAuthorization: Sendable, Equatable {
    public var approvalType: ApprovalType
    public var linkedRuleID: String?

    public init(approvalType: ApprovalType, linkedRuleID: String?) {
        self.approvalType = approvalType
        self.linkedRuleID = linkedRuleID
    }
}

public struct ExactRuleAuthorizationRejection: Sendable, Equatable {
    public var code: AgentSecretsErrorCode
    public var decision: Decision?
    public var approvalType: ApprovalType?
    public var linkedRuleID: String?
    public var shouldPauseAgent: Bool

    public init(
        code: AgentSecretsErrorCode, decision: Decision?, approvalType: ApprovalType?,
        linkedRuleID: String?, shouldPauseAgent: Bool = false
    ) {
        self.code = code
        self.decision = decision
        self.approvalType = approvalType
        self.linkedRuleID = linkedRuleID
        self.shouldPauseAgent = shouldPauseAgent
    }
}

public enum ExactRuleAuthorizationResult: Sendable, Equatable {
    case authorized(ExactRuleAuthorization)
    case rejected(ExactRuleAuthorizationRejection)
}

public struct ExactRules: Sendable {
    public static let temporaryRuleTTL: TimeInterval = 15 * 60

    private let persistence: any ExactRulePersistence

    public init(persistence: any ExactRulePersistence) {
        self.persistence = persistence
    }

    public func reusableProfileRule(for descriptor: ExactRequestDescriptor, now: Date) async throws
        -> AccessRule?
    {
        guard
            let agentID = try await persistence.exactRuleAgentID(
                forFingerprintHash: descriptor.agentFingerprintHash)
        else {
            return nil
        }
        let rules = try await persistence.profileRules(
            agentID: agentID, profileID: descriptor.profileID)
        return Self.selectReusableProfileRule(
            from: rules, agentID: agentID, descriptor: descriptor, now: now)
    }

    public func reusableSecureFileRule(for descriptor: SecureFileOperationDescriptor, now: Date)
        async throws -> SecureFileOperationRule?
    {
        guard
            let agentID = try await persistence.exactRuleAgentID(
                forFingerprintHash: descriptor.agentFingerprintHash)
        else {
            return nil
        }
        let rules = try await persistence.secureFileRules(
            agentID: agentID, secretFileID: descriptor.secretFileID)
        return Self.selectReusableSecureFileRule(
            from: rules, agentID: agentID, descriptor: descriptor, now: now)
    }

    public func reusableProfileAuthorization(for descriptor: ExactRequestDescriptor, now: Date)
        async throws -> ExactRuleAuthorization?
    {
        guard let rule = try await reusableProfileRule(for: descriptor, now: now) else {
            return nil
        }
        return Self.authorization(for: rule)
    }

    public func reusableSecureFileAuthorization(
        for descriptor: SecureFileOperationDescriptor, now: Date
    ) async throws -> ExactRuleAuthorization? {
        guard let rule = try await reusableSecureFileRule(for: descriptor, now: now) else {
            return nil
        }
        return Self.authorization(for: rule)
    }

    public func applyProfileApprovalOutcome(
        _ outcome: ApprovalOutcome, descriptor: ExactRequestDescriptor,
        persistentRulesAllowed: Bool, now: Date
    ) async throws -> ExactRuleAuthorizationResult {
        try await applyApprovalOutcome(
            outcome, persistentRulesAllowed: persistentRulesAllowed, now: now
        ) { scope, expiresAt in
            try await saveProfileRuleID(for: descriptor, scope: scope, expiresAt: expiresAt)
        }
    }

    public func applySecureFileApprovalOutcome(
        _ outcome: ApprovalOutcome, descriptor: SecureFileOperationDescriptor,
        persistentRulesAllowed: Bool, now: Date
    ) async throws -> ExactRuleAuthorizationResult {
        try await applyApprovalOutcome(
            outcome, persistentRulesAllowed: persistentRulesAllowed, now: now
        ) { scope, expiresAt in
            try await saveSecureFileRuleID(for: descriptor, scope: scope, expiresAt: expiresAt)
        }
    }

    public static func isActive(
        _ rule: AccessRule, for descriptor: ExactRequestDescriptor, agentID: String, now: Date
    ) -> Bool {
        rule.bindsExactly(to: descriptor, agentID: agentID) && rule.isReusableExactRule(at: now)
    }

    public static func isActive(
        _ rule: SecureFileOperationRule, for descriptor: SecureFileOperationDescriptor,
        agentID: String, now: Date
    ) -> Bool {
        rule.bindsExactly(
            to: SecureFileOperationExactFacts(agentID: agentID, descriptor: descriptor))
            && rule.isReusableExactRule(at: now)
    }

    private static func selectReusableProfileRule(
        from rules: [AccessRule], agentID: String, descriptor: ExactRequestDescriptor, now: Date
    ) -> AccessRule? {
        rules
            .filter { isActive($0, for: descriptor, agentID: agentID, now: now) }
            .sorted(by: preferReusableRule)
            .first
    }

    private static func selectReusableSecureFileRule(
        from rules: [SecureFileOperationRule], agentID: String,
        descriptor: SecureFileOperationDescriptor, now: Date
    ) -> SecureFileOperationRule? {
        let facts = SecureFileOperationExactFacts(agentID: agentID, descriptor: descriptor)
        return
            rules
            .filter { $0.bindsExactly(to: facts) && $0.isReusableExactRule(at: now) }
            .sorted(by: preferReusableRule)
            .first
    }

    private func saveProfileRuleID(
        for descriptor: ExactRequestDescriptor, scope: RuleScope, expiresAt: Date?
    ) async throws -> String {
        guard
            let agentID = try await persistence.exactRuleAgentID(
                forFingerprintHash: descriptor.agentFingerprintHash)
        else {
            throw AgentSecretsErrorCode.internalError
        }
        let rule = AccessRule(
            agentID: agentID,
            secretID: descriptor.profileID,
            method: descriptor.method,
            baseHost: descriptor.baseHost,
            exactPath: descriptor.exactPath,
            requestBodySHA256: descriptor.requestBodySHA256,
            authType: descriptor.authType,
            tokenVersion: descriptor.tokenVersion,
            scope: scope,
            expiresAt: expiresAt
        )
        try await persistence.saveProfileRule(rule)
        return rule.id
    }

    private func saveSecureFileRuleID(
        for descriptor: SecureFileOperationDescriptor, scope: RuleScope, expiresAt: Date?
    ) async throws -> String {
        guard
            let agentID = try await persistence.exactRuleAgentID(
                forFingerprintHash: descriptor.agentFingerprintHash)
        else {
            throw AgentSecretsErrorCode.internalError
        }
        let rule = SecureFileOperationRule(
            agentID: agentID,
            secretFileID: descriptor.secretFileID,
            materialType: descriptor.materialType,
            operationType: descriptor.operationType,
            operationDescriptorSHA256: descriptor.descriptorSHA256,
            inputSHA256: descriptor.inputSHA256,
            fileVersion: descriptor.fileVersion,
            scope: scope,
            expiresAt: expiresAt
        )
        try await persistence.saveSecureFileRule(rule)
        return rule.id
    }

    private func applyApprovalOutcome(
        _ outcome: ApprovalOutcome, persistentRulesAllowed: Bool, now: Date,
        saveRuleID: (_ scope: RuleScope, _ expiresAt: Date?) async throws -> String
    ) async throws -> ExactRuleAuthorizationResult {
        let approvalType = outcome.approvalType
        switch outcome {
        case .deny:
            return .rejected(
                ExactRuleAuthorizationRejection(
                    code: .approvalDenied, decision: .denied, approvalType: approvalType,
                    linkedRuleID: nil))
        case .denyAndPause:
            return .rejected(
                ExactRuleAuthorizationRejection(
                    code: .approvalDenied, decision: .denied, approvalType: approvalType,
                    linkedRuleID: nil, shouldPauseAgent: true))
        case .allowOnce:
            return .authorized(
                ExactRuleAuthorization(approvalType: approvalType, linkedRuleID: nil))
        case .temporary15m:
            let ruleID = try await saveRuleID(
                .temporary15m, now.addingTimeInterval(Self.temporaryRuleTTL))
            return .authorized(
                ExactRuleAuthorization(approvalType: approvalType, linkedRuleID: ruleID))
        case .persistentExact:
            guard persistentRulesAllowed else {
                return .rejected(
                    ExactRuleAuthorizationRejection(
                        code: .approvalDenied, decision: .denied, approvalType: approvalType,
                        linkedRuleID: nil))
            }
            let ruleID = try await saveRuleID(.persistentExact, nil)
            return .authorized(
                ExactRuleAuthorization(approvalType: approvalType, linkedRuleID: ruleID))
        }
    }

    private static func authorization(for rule: AccessRule) -> ExactRuleAuthorization {
        ExactRuleAuthorization(approvalType: rule.scope.approvalType, linkedRuleID: rule.id)
    }

    private static func authorization(for rule: SecureFileOperationRule) -> ExactRuleAuthorization {
        ExactRuleAuthorization(approvalType: rule.scope.approvalType, linkedRuleID: rule.id)
    }
}

extension AccessRule {
    fileprivate func bindsExactly(to descriptor: ExactRequestDescriptor, agentID: String) -> Bool {
        self.agentID == agentID && secretID == descriptor.profileID && method == descriptor.method
            && baseHost == descriptor.baseHost && exactPath == descriptor.exactPath
            && requestBodySHA256 == descriptor.requestBodySHA256 && authType == descriptor.authType
            && tokenVersion == descriptor.tokenVersion
    }

    fileprivate func isReusableExactRule(at now: Date) -> Bool {
        revokedAt == nil && (expiresAt.map { $0 > now } ?? true)
    }
}

extension SecureFileOperationRule {

    fileprivate func bindsExactly(to facts: SecureFileOperationExactFacts) -> Bool {
        agentID == facts.agentID && secretFileID == facts.secretFileID
            && materialType == facts.materialType && operationType == facts.operationType
            && operationDescriptorSHA256 == facts.operationDescriptorSHA256
            && inputSHA256 == facts.inputSHA256 && fileVersion == facts.fileVersion
    }

    fileprivate func isReusableExactRule(at now: Date) -> Bool {
        revokedAt == nil && (expiresAt.map { $0 > now } ?? true)
    }
}

extension RuleScope {
    fileprivate var approvalType: ApprovalType {
        switch self {
        case .temporary15m: .temporary15m
        case .persistentExact: .persistentExact
        }
    }
}

private func preferReusableRule<Rule: ExactRuleRecord>(_ lhs: Rule, _ rhs: Rule) -> Bool {
    if lhs.scope != rhs.scope {
        return lhs.scope == .persistentExact
    }
    if lhs.createdAt != rhs.createdAt {
        return lhs.createdAt > rhs.createdAt
    }
    return lhs.id < rhs.id
}

private protocol ExactRuleRecord {
    var id: String { get }
    var scope: RuleScope { get }
    var createdAt: Date { get }
}

extension AccessRule: ExactRuleRecord {}
extension SecureFileOperationRule: ExactRuleRecord {}

extension MetadataStore: ExactRulePersistence {
    public func exactRuleAgentID(forFingerprintHash fingerprintHash: String) async throws -> String?
    {
        try agentProfile(fingerprintHash: fingerprintHash)?.id
    }

    public func profileRules(agentID: String, profileID: String) async throws -> [AccessRule] {
        try listAccessRules(agentID: agentID, secretID: profileID, includeRevoked: true)
    }

    public func saveProfileRule(_ rule: AccessRule) async throws {
        try upsertAccessRule(rule)
    }

    public func secureFileRules(agentID: String, secretFileID: String) async throws
        -> [SecureFileOperationRule]
    {
        try listOperationRules(secretFileID: secretFileID, agentID: agentID, includeRevoked: true)
    }

    public func saveSecureFileRule(_ rule: SecureFileOperationRule) async throws {
        try upsertOperationRule(rule)
    }
}
