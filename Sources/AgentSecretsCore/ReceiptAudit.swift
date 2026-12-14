import Foundation

/// Receipt audit module for brokered attempts.
///
/// This module is the locality point for "decision -> receipt -> persisted audit".
/// `ReceiptWriting` remains the persistence adapter seam; this implementation owns
/// receipt invariants before handing a receipt to that adapter.
public struct ReceiptAudit: Sendable {
    private let writer: any ReceiptWriting

    public init(writer: any ReceiptWriting) {
        self.writer = writer
    }

    func markReceiptBlocked(id: String, reason: InFlightBlockReason) async throws {
        try await writer.markReceiptBlocked(id: id, reason: reason)
    }

    func markReceiptFailed(id: String, code: AgentSecretsErrorCode) async throws {
        try await writer.markReceiptFailed(id: id, code: code)
    }

    @discardableResult
    public func recordProfileTokenRotated(profile: SecretProfile, requestedAt: Date = Date())
        async throws -> String
    {
        try await persist(
            Self.makeProfileTokenRotated(profile: profile), targetKind: .profile, agent: nil,
            requestContext: nil, requestedAt: requestedAt)
    }

    @discardableResult
    public func recordProfileDeleted(profile: SecretProfile, requestedAt: Date = Date())
        async throws -> String
    {
        try await persist(
            Self.makeProfileDeleted(profile: profile), targetKind: .profile, agent: nil,
            requestContext: nil, requestedAt: requestedAt)
    }

    @discardableResult
    public func recordProfileRulesRevoked(
        profile: SecretProfile?, fallbackSecretID: String? = nil, linkedRuleID: String?,
        requestedAt: Date = Date()
    ) async throws -> String {
        try await persist(
            Self.makeProfileRuleRevoked(
                profile: profile, fallbackSecretID: fallbackSecretID, linkedRuleID: linkedRuleID),
            targetKind: .profile, agent: nil, requestContext: nil, requestedAt: requestedAt)
    }

    @discardableResult
    public func recordAgentRulesRevoked(agent: AgentProfile, requestedAt: Date = Date())
        async throws -> String
    {
        try await persist(
            Self.makeAgentRulesRevoked(agent: agent), targetKind: .profile, agent: agent,
            requestContext: nil, requestedAt: requestedAt)
    }

    @discardableResult
    public func recordProfileTest(
        profile: SecretProfile, path: String, decision: Decision, resultStatus: Int? = nil,
        errorCode: AgentSecretsErrorCode? = nil, responseBodyBytes: Int = 0, redirectCount: Int = 0,
        finalHost: String? = nil, requestedAt: Date = Date()
    ) async throws -> String {
        try await persist(
            Self.makeProfileTest(
                profile: profile,
                path: path,
                decision: decision,
                resultStatus: resultStatus,
                errorCode: errorCode,
                responseBodyBytes: responseBodyBytes,
                redirectCount: redirectCount,
                finalHost: finalHost
            ),
            targetKind: .profile,
            agent: nil,
            requestContext: nil,
            requestedAt: requestedAt
        )
    }

    @discardableResult
    public func recordSecureFileMutation(
        source: ReceiptSource, file: SecureFileRecord, purpose: String, requestedAt: Date = Date()
    ) async throws -> String {
        try await persist(
            Self.makeSecureFileMutation(source: source, file: file, purpose: purpose),
            targetKind: .secureFile, agent: nil, requestContext: nil, requestedAt: requestedAt)
    }

    @discardableResult
    public func recordSystemEvent(
        decision: Decision, errorCode: AgentSecretsErrorCode?, source: ReceiptSource = .systemBlock,
        purpose: String? = nil, displayName: String? = nil,
        redactionStatus: RedactionStatus = .notApplicable, requestedAt: Date = Date()
    ) async throws -> String {
        try await persist(
            Self.makeSystemEvent(
                decision: decision, errorCode: errorCode, source: source, purpose: purpose,
                displayName: displayName, redactionStatus: redactionStatus), targetKind: .profile,
            agent: nil, requestContext: nil, requestedAt: requestedAt)
    }

    private static func makeProfileTokenRotated(profile: SecretProfile) -> Receipt {
        profileMutationReceipt(source: .userRotate, profile: profile, purpose: "Token rotated")
    }

    private static func makeProfileDeleted(profile: SecretProfile) -> Receipt {
        profileMutationReceipt(source: .profileDelete, profile: profile, purpose: "Profile deleted")
    }

    private static func makeProfileRuleRevoked(
        profile: SecretProfile?, fallbackSecretID: String? = nil, linkedRuleID: String?
    ) -> Receipt {
        Receipt(
            source: .ruleRevoke,
            agentID: nil,
            secretID: profile?.id ?? fallbackSecretID,
            secretDisplayNameSnapshot: profile?.displayName,
            method: nil,
            baseHost: profile?.baseHost,
            exactPath: nil,
            requestBodySHA256: nil,
            purpose: nil,
            decision: .allowed,
            approvalType: nil,
            resultStatus: nil,
            errorCode: nil,
            redactionStatus: .notApplicable,
            secretExposed: false,
            linkedRuleID: linkedRuleID,
            targetKind: .profile
        )
    }

    private static func makeAgentRulesRevoked(agent: AgentProfile) -> Receipt {
        Receipt(
            source: .ruleRevoke,
            agentID: agent.id,
            secretID: nil,
            secretDisplayNameSnapshot: nil,
            method: nil,
            baseHost: nil,
            exactPath: nil,
            requestBodySHA256: nil,
            purpose: nil,
            decision: .allowed,
            approvalType: nil,
            resultStatus: nil,
            errorCode: nil,
            redactionStatus: .notApplicable,
            secretExposed: false,
            targetKind: .profile
        )
    }

    private static func makeProfileTest(
        profile: SecretProfile, path: String, decision: Decision, resultStatus: Int? = nil,
        errorCode: AgentSecretsErrorCode? = nil, responseBodyBytes: Int = 0, redirectCount: Int = 0,
        finalHost: String? = nil
    ) -> Receipt {
        Receipt(
            source: .userTest,
            agentID: nil,
            secretID: profile.id,
            secretDisplayNameSnapshot: profile.displayName,
            method: .GET,
            baseHost: profile.baseHost,
            exactPath: path,
            requestBodySHA256: nil,
            purpose: "User test request",
            decision: decision,
            approvalType: nil,
            resultStatus: resultStatus,
            errorCode: errorCode,
            requestBodyBytes: 0,
            responseBodyBytes: responseBodyBytes,
            redactionStatus: .notApplicable,
            secretExposed: false,
            redirectCount: redirectCount,
            finalHost: finalHost,
            targetKind: .profile
        )
    }

    private static func makeSecureFileMutation(
        source: ReceiptSource, file: SecureFileRecord, purpose: String
    ) -> Receipt {
        Receipt(
            source: source,
            agentID: nil,
            secretID: nil,
            secretDisplayNameSnapshot: nil,
            method: nil,
            baseHost: nil,
            exactPath: nil,
            requestBodySHA256: nil,
            purpose: purpose,
            decision: .allowed,
            approvalType: nil,
            resultStatus: nil,
            errorCode: nil,
            redactionStatus: .notApplicable,
            secretExposed: false,
            targetKind: .secureFile,
            secureFileID: file.id,
            secureFileDisplayNameSnapshot: file.displayName,
            operationType: .publicFingerprint,
            fileVersion: file.version
        )
    }

    private static func makeSystemEvent(
        decision: Decision, errorCode: AgentSecretsErrorCode?, source: ReceiptSource = .systemBlock,
        purpose: String? = nil, displayName: String? = nil,
        redactionStatus: RedactionStatus = .notApplicable
    ) -> Receipt {
        Receipt(
            source: source,
            agentID: nil,
            secretID: nil,
            secretDisplayNameSnapshot: displayName,
            method: nil,
            baseHost: nil,
            exactPath: nil,
            requestBodySHA256: nil,
            purpose: purpose,
            decision: decision,
            approvalType: nil,
            resultStatus: nil,
            errorCode: errorCode,
            redactionStatus: redactionStatus,
            secretExposed: false,
            targetKind: .profile
        )
    }

    private static func profileMutationReceipt(
        source: ReceiptSource, profile: SecretProfile, purpose: String
    ) -> Receipt {
        Receipt(
            source: source,
            agentID: nil,
            secretID: profile.id,
            secretDisplayNameSnapshot: profile.displayName,
            method: nil,
            baseHost: profile.baseHost,
            exactPath: nil,
            requestBodySHA256: nil,
            purpose: purpose,
            decision: .allowed,
            approvalType: nil,
            resultStatus: nil,
            errorCode: nil,
            redactionStatus: .notApplicable,
            secretExposed: false,
            targetKind: .profile
        )
    }

    func recordProfileFailure(
        source: ReceiptSource,
        code: AgentSecretsErrorCode,
        request: BrokerCallRequest,
        agent: AgentProfile?,
        profile: SecretProfile?,
        purpose: String?,
        body: Data?,
        decision: Decision? = nil,
        approvalType: ApprovalType? = nil,
        linkedRuleID: String? = nil,
        requestedAt: Date = Date.now
    ) async throws -> String {
        let receipt = profileReceipt(
            source: source,
            request: request,
            agent: agent,
            profile: profile,
            descriptor: nil,
            purpose: purpose,
            body: body,
            outcome: .failure(
                code: code, decision: decision, approvalType: approvalType,
                linkedRuleID: linkedRuleID)
        )
        return try await persist(
            receipt, targetKind: .profile, agent: agent, requestContext: request.requestContext,
            requestedAt: requestedAt)
    }

    func recordProfileBlockedInFlight(
        source: ReceiptSource,
        request: BrokerCallRequest,
        agent: AgentProfile,
        profile: SecretProfile,
        descriptor: ExactRequestDescriptor,
        purpose: String,
        body: Data?,
        approvalType: ApprovalType,
        linkedRuleID: String?,
        blockReason: InFlightBlockReason,
        http: BrokerHTTPResult?,
        requestedAt: Date = Date.now
    ) async throws -> String {
        let receipt = profileReceipt(
            source: source,
            request: request,
            agent: agent,
            profile: profile,
            descriptor: descriptor,
            purpose: purpose,
            body: body,
            outcome: .blockedInFlight(
                approvalType: approvalType,
                linkedRuleID: linkedRuleID,
                blockReason: blockReason,
                redirectCount: http?.redirectCount ?? 0,
                finalHost: http?.finalHost
            )
        )
        return try await persist(
            receipt, targetKind: .profile, agent: agent, requestContext: request.requestContext,
            requestedAt: requestedAt)
    }

    func recordProfileSuccess(
        source: ReceiptSource,
        request: BrokerCallRequest,
        agent: AgentProfile,
        profile: SecretProfile,
        descriptor: ExactRequestDescriptor,
        purpose: String,
        body: Data?,
        approvalType: ApprovalType,
        linkedRuleID: String?,
        http: BrokerHTTPResult,
        redactionStatus: RedactionStatus,
        redactionApplied: Bool,
        redactionReplacements: Int,
        redactionContext: RedactionContext? = nil,
        requestedAt: Date = Date.now
    ) async throws -> String {
        let receipt = profileReceipt(
            source: source,
            request: request,
            agent: agent,
            profile: profile,
            descriptor: descriptor,
            purpose: purpose,
            body: body,
            outcome: .success(
                approvalType: approvalType,
                linkedRuleID: linkedRuleID,
                resultStatus: http.status,
                responseBodyBytes: http.bodyBytes,
                redactionStatus: redactionStatus,
                redactionApplied: redactionApplied,
                redactionReplacements: redactionReplacements,
                redirectCount: http.redirectCount,
                finalHost: http.finalHost
            )
        )
        return try await persist(
            receipt, targetKind: .profile, agent: agent, requestContext: request.requestContext,
            requestedAt: requestedAt, redactionContext: redactionContext)
    }

    func recordSecureFileFailure(
        source: ReceiptSource,
        code: AgentSecretsErrorCode,
        request: SecureFileOperationRequest,
        agent: AgentProfile?,
        file: SecureFileRecord?,
        descriptor: SecureFileOperationDescriptor?,
        purpose: String?,
        body: Data?,
        decision: Decision? = nil,
        approvalType: ApprovalType? = nil,
        linkedRuleID: String? = nil,
        requestedAt: Date = Date.now
    ) async throws -> String {
        let receipt = secureFileReceipt(
            source: source,
            request: request,
            agent: agent,
            file: file,
            descriptor: descriptor,
            purpose: purpose,
            body: body,
            outcome: .failure(
                code: code, decision: decision, approvalType: approvalType,
                linkedRuleID: linkedRuleID)
        )
        return try await persist(
            receipt, targetKind: .secureFile, agent: agent, requestContext: request.requestContext,
            requestedAt: requestedAt)
    }

    func recordSecureFileBlockedInFlight(
        source: ReceiptSource,
        request: SecureFileOperationRequest,
        agent: AgentProfile,
        file: SecureFileRecord,
        descriptor: SecureFileOperationDescriptor,
        purpose: String,
        body: Data?,
        approvalType: ApprovalType,
        linkedRuleID: String?,
        blockReason: InFlightBlockReason,
        operationResult: SecureFileOperationExecutionResult?,
        requestedAt: Date = Date.now
    ) async throws -> String {
        let receipt = secureFileReceipt(
            source: source,
            request: request,
            agent: agent,
            file: file,
            descriptor: descriptor,
            purpose: purpose,
            body: body,
            outcome: .blockedInFlight(
                approvalType: approvalType,
                linkedRuleID: linkedRuleID,
                blockReason: blockReason,
                redirectCount: operationResult?.redirectCount ?? 0,
                finalHost: operationResult?.finalHost
            )
        )
        return try await persist(
            receipt, targetKind: .secureFile, agent: agent, requestContext: request.requestContext,
            requestedAt: requestedAt)
    }

    func recordSecureFileSuccess(
        source: ReceiptSource,
        request: SecureFileOperationRequest,
        agent: AgentProfile,
        file: SecureFileRecord,
        descriptor: SecureFileOperationDescriptor,
        purpose: String,
        body: Data?,
        approvalType: ApprovalType,
        linkedRuleID: String?,
        operationResult: SecureFileOperationExecutionResult,
        redactionStatus: RedactionStatus,
        redactionApplied: Bool,
        redactionReplacements: Int,
        redactionContext: RedactionContext? = nil,
        requestedAt: Date = Date.now
    ) async throws -> String {
        let receipt = secureFileReceipt(
            source: source,
            request: request,
            agent: agent,
            file: file,
            descriptor: descriptor,
            purpose: purpose,
            body: body,
            outcome: .success(
                approvalType: approvalType,
                linkedRuleID: linkedRuleID,
                resultStatus: operationResult.status,
                responseBodyBytes: operationResult.bodyBytes,
                redactionStatus: redactionStatus,
                redactionApplied: redactionApplied,
                redactionReplacements: redactionReplacements,
                redirectCount: operationResult.redirectCount,
                finalHost: operationResult.finalHost,
                derivedCredentialReturned: operationResult.derivedCredentialReturned
            )
        )
        return try await persist(
            receipt, targetKind: .secureFile, agent: agent, requestContext: request.requestContext,
            requestedAt: requestedAt, redactionContext: redactionContext)
    }

    private func profileReceipt(
        source: ReceiptSource,
        request: BrokerCallRequest,
        agent: AgentProfile?,
        profile: SecretProfile?,
        descriptor: ExactRequestDescriptor?,
        purpose: String?,
        body: Data?,
        outcome: Outcome
    ) -> Receipt {
        Receipt(
            source: source,
            agentID: agent?.id,
            secretID: profile?.id,
            secretDisplayNameSnapshot: profile?.displayName,
            method: descriptor?.method ?? request.method,
            baseHost: descriptor?.baseHost ?? profile?.baseHost,
            exactPath: descriptor?.exactPath ?? request.path,
            requestBodySHA256: descriptor?.requestBodySHA256 ?? body.map(Digest.sha256Hex),
            purpose: purpose,
            decision: outcome.decision,
            approvalType: outcome.approvalType,
            resultStatus: outcome.resultStatus,
            errorCode: outcome.errorCode,
            requestBodyBytes: body?.count ?? 0,
            responseBodyBytes: outcome.responseBodyBytes,
            redactionStatus: outcome.redactionStatus,
            redactionApplied: outcome.redactionApplied,
            redactionReplacements: outcome.redactionReplacements,
            secretExposed: false,
            linkedRuleID: outcome.linkedRuleID,
            identityMismatchDetected: outcome.identityMismatchDetected,
            inFlightBlockReason: outcome.inFlightBlockReason,
            redirectCount: outcome.redirectCount,
            finalHost: outcome.finalHost,
            targetKind: .profile
        )
    }

    private func secureFileReceipt(
        source: ReceiptSource,
        request: SecureFileOperationRequest,
        agent: AgentProfile?,
        file: SecureFileRecord?,
        descriptor: SecureFileOperationDescriptor?,
        purpose: String?,
        body: Data?,
        outcome: Outcome
    ) -> Receipt {
        Receipt(
            source: source,
            agentID: agent?.id,
            secretID: nil,
            secretDisplayNameSnapshot: nil,
            method: descriptor?.method ?? request.method,
            baseHost: descriptor?.baseHost,
            exactPath: descriptor?.exactPath ?? request.path,
            requestBodySHA256: descriptor?.requestBodySHA256 ?? body.map(Digest.sha256Hex),
            purpose: purpose,
            decision: outcome.decision,
            approvalType: outcome.approvalType,
            resultStatus: outcome.resultStatus,
            errorCode: outcome.errorCode,
            requestBodyBytes: body?.count ?? 0,
            responseBodyBytes: outcome.responseBodyBytes,
            redactionStatus: outcome.redactionStatus,
            redactionApplied: outcome.redactionApplied,
            redactionReplacements: outcome.redactionReplacements,
            secretExposed: false,
            linkedRuleID: outcome.linkedRuleID,
            identityMismatchDetected: outcome.identityMismatchDetected,
            inFlightBlockReason: outcome.inFlightBlockReason,
            redirectCount: outcome.redirectCount,
            finalHost: outcome.finalHost,
            targetKind: .secureFile,
            secureFileID: file?.id,
            secureFileDisplayNameSnapshot: file?.displayName,
            operationType: descriptor?.operationType ?? request.operation,
            operationDescriptorSHA256: descriptor?.descriptorSHA256,
            operationInputSHA256: descriptor?.inputSHA256,
            fileVersion: descriptor?.fileVersion ?? file?.version,
            derivedCredentialReturned: outcome.derivedCredentialReturned
        )
    }

    private func persist(
        _ receipt: Receipt, targetKind: SecureFileTargetKind, agent: AgentProfile?,
        requestContext: RequestContext?, requestedAt: Date,
        redactionContext: RedactionContext? = nil
    ) async throws -> String {
        var auditedReceipt = receipt
        normalizeTargetFields(&auditedReceipt, targetKind: targetKind)
        // Public fingerprint operations have no credential context. A supplied context
        // that cannot be checked, however, must drop all free-form metadata.
        let candidates: [String]? =
            if receipt.errorCode == .redactionFailed || receipt.redactionStatus == .failed {
                nil
            } else if let redactionContext {
                try? Redactor.candidates(for: redactionContext.secrets)
            } else {
                []
            }
        func sanitize(_ value: String?) -> String? {
            guard let value, let candidates else { return nil }
            let cleaned = Redactor.sanitizeMetadata(value)
            guard cleaned != Redactor.replacement else { return cleaned }
            for candidate in candidates {
                if value.range(of: candidate, options: .literal) != nil
                    || (cleaned != value && cleaned.range(of: candidate, options: .literal) != nil)
                {
                    return Redactor.replacement
                }
            }
            return cleaned
        }
        let context = try? requestContext?.validated()
        auditedReceipt.agentFingerprintHashSnapshot = agent?.fingerprintHash
        auditedReceipt.agentDisplayNameSnapshot = sanitize(agent?.displayName)
        auditedReceipt.agentExecutablePathSnapshot = sanitize(agent?.executablePath)
        auditedReceipt.harnessName = sanitize(context?.harnessName)
        auditedReceipt.harnessSessionID = sanitize(context?.harnessSessionID)
        auditedReceipt.secretDisplayNameSnapshot = sanitize(
            auditedReceipt.secretDisplayNameSnapshot)
        auditedReceipt.secureFileDisplayNameSnapshot = sanitize(
            auditedReceipt.secureFileDisplayNameSnapshot)
        auditedReceipt.baseHost = sanitize(auditedReceipt.baseHost)
        auditedReceipt.finalHost = sanitize(auditedReceipt.finalHost)
        auditedReceipt.exactPath = sanitize(auditedReceipt.exactPath)
        auditedReceipt.purpose = sanitize(auditedReceipt.purpose)
        if auditedReceipt.errorCode == .redactionFailed {
            auditedReceipt.decision = .failed
            auditedReceipt.redactionStatus = .failed
        }
        auditedReceipt.requestedAt = auditedReceipt.requestedAt ?? requestedAt
        try await writer.writeReceipt(auditedReceipt)
        return auditedReceipt.id
    }

    private func normalizeTargetFields(_ receipt: inout Receipt, targetKind: SecureFileTargetKind) {
        receipt.secretExposed = false
        receipt.targetKind = targetKind

        switch targetKind {
        case .profile:
            receipt.secureFileID = nil
            receipt.secureFileDisplayNameSnapshot = nil
            receipt.operationType = nil
            receipt.operationDescriptorSHA256 = nil
            receipt.operationInputSHA256 = nil
            receipt.fileVersion = nil
            receipt.derivedCredentialReturned = false
        case .secureFile:
            receipt.secretID = nil
            receipt.secretDisplayNameSnapshot = nil
        }
    }

    static func decision(for code: AgentSecretsErrorCode) -> Decision {
        switch code {
        case .approvalDenied, .approvalTimeout:
            .denied
        case .networkError, .responseTooLarge, .unsupportedResponseType, .redactionFailed,
            .internalError:
            .failed
        default:
            .blocked
        }
    }

    private struct Outcome: Sendable {
        var decision: Decision
        var approvalType: ApprovalType?
        var resultStatus: Int?
        var errorCode: AgentSecretsErrorCode?
        var responseBodyBytes: Int
        var redactionStatus: RedactionStatus
        var redactionApplied: Bool
        var redactionReplacements: Int
        var linkedRuleID: String?
        var identityMismatchDetected: Bool
        var inFlightBlockReason: String?
        var redirectCount: Int
        var finalHost: String?
        var derivedCredentialReturned: Bool

        static func failure(
            code: AgentSecretsErrorCode, decision: Decision?, approvalType: ApprovalType?,
            linkedRuleID: String?
        ) -> Outcome {
            Outcome(
                decision: decision ?? ReceiptAudit.decision(for: code),
                approvalType: approvalType,
                resultStatus: nil,
                errorCode: code,
                responseBodyBytes: 0,
                redactionStatus: .notApplicable,
                redactionApplied: false,
                redactionReplacements: 0,
                linkedRuleID: linkedRuleID,
                identityMismatchDetected: false,
                inFlightBlockReason: nil,
                redirectCount: 0,
                finalHost: nil,
                derivedCredentialReturned: false
            )
        }

        static func blockedInFlight(
            approvalType: ApprovalType, linkedRuleID: String?, blockReason: InFlightBlockReason,
            redirectCount: Int, finalHost: String?
        ) -> Outcome {
            Outcome(
                decision: .blocked,
                approvalType: approvalType,
                resultStatus: nil,
                errorCode: .blockedInFlight,
                responseBodyBytes: 0,
                redactionStatus: .notApplicable,
                redactionApplied: false,
                redactionReplacements: 0,
                linkedRuleID: linkedRuleID,
                identityMismatchDetected: false,
                inFlightBlockReason: blockReason.rawValue,
                redirectCount: redirectCount,
                finalHost: finalHost,
                derivedCredentialReturned: false
            )
        }

        static func success(
            approvalType: ApprovalType,
            linkedRuleID: String?,
            resultStatus: Int?,
            responseBodyBytes: Int,
            redactionStatus: RedactionStatus,
            redactionApplied: Bool,
            redactionReplacements: Int,
            redirectCount: Int,
            finalHost: String?,
            derivedCredentialReturned: Bool = false
        ) -> Outcome {
            Outcome(
                decision: .allowed,
                approvalType: approvalType,
                resultStatus: resultStatus,
                errorCode: nil,
                responseBodyBytes: responseBodyBytes,
                redactionStatus: redactionStatus,
                redactionApplied: redactionApplied,
                redactionReplacements: redactionReplacements,
                linkedRuleID: linkedRuleID,
                identityMismatchDetected: false,
                inFlightBlockReason: nil,
                redirectCount: redirectCount,
                finalHost: finalHost,
                derivedCredentialReturned: derivedCredentialReturned
            )
        }
    }
}

extension MetadataStore: ReceiptWriting {
    public func writeReceipt(_ receipt: Receipt) async throws {
        try insertReceipt(receipt)
    }
}
