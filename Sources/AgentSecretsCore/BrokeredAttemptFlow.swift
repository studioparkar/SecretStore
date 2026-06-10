import Foundation

private struct BrokeredAttemptStartRejection: Sendable, Equatable {
    var code: AgentSecretsErrorCode
    var agent: AgentProfile?
}

private enum BrokeredAttemptStartResult: Sendable, Equatable {
    case ready(AgentProfile)
    case rejected(BrokeredAttemptStartRejection)
}

private struct BrokeredAttemptInputs: Sendable, Equatable {
    var purpose: String
    var body: Data?
}

private struct BrokeredAttemptInputError: Error, Sendable, Equatable {
    var code: AgentSecretsErrorCode
    var purpose: String?
    var body: Data?
}

private struct BrokeredAttemptRedaction: Sendable, Equatable {
    var headers: [String: String]?
    var bodyText: String?
    var applied: Bool
    var replacements: Int
    var status: RedactionStatus
}

private enum BrokeredAttemptStep<Value, Response> {
    case proceed(Value)
    case respond(Response)
}

private struct BrokeredAttemptPrepared<TargetRecord, Descriptor, Details> {
    var target: TargetRecord
    var purpose: String
    var body: Data?
    var descriptor: Descriptor
    var details: Details
}

private struct ProfileCallExecutionResult: Sendable {
    var http: BrokerHTTPResult
    var redactionContext: RedactionContext
}

private protocol BrokeredAttemptTarget {
    associatedtype Response
    func handle(in flow: BrokeredAttemptFlow) async -> Response
}

private struct ProfileCallTarget: BrokeredAttemptTarget {
    let request: BrokerCallRequest
    let identity: ProcessIdentity

    func handle(in flow: BrokeredAttemptFlow) async -> BrokerResponse {
        let now = Date.now
        typealias Prepared = BrokeredAttemptPrepared<SecretProfile, ExactRequestDescriptor, Void>
        return await flow.runBrokeredAttempt(
            protocolVersion: request.protocolVersion,
            identity: identity,
            now: now,
            topLevelFailure: { agent, code in
                await flow.fail(code, request: request, agent: agent, profile: nil, purpose: nil, body: nil, source: .agentCall)
            },
            internalFailure: {
                BrokerResponse.failure(.internalError)
            },
            resolveTarget: { agent, _ in
                switch try await flow.profiles.resolveProfile(request.profile) {
                case .found(let profile):
                    guard profile.status != .deleted, profile.status == .active else {
                        return .respond(await flow.fail(.profileDisabled, request: request, agent: agent, profile: profile, purpose: nil, body: nil, source: .agentCall))
                    }
                    return .proceed(profile)
                case .unknown:
                    return .respond(await flow.fail(.unknownProfile, request: request, agent: agent, profile: nil, purpose: nil, body: nil, source: .agentCall))
                case .ambiguous:
                    return .respond(await flow.fail(.ambiguousProfile, request: request, agent: agent, profile: nil, purpose: nil, body: nil, source: .agentCall))
                }
            },
            prepare: { agent, profile, _ -> BrokeredAttemptStep<Prepared, BrokerResponse> in
                let inputs: BrokeredAttemptInputs
                do {
                    inputs = try flow.prepareBrokeredAttemptInputs(purpose: request.purpose, bodyBase64: request.bodyBase64, rejectEmptyBody: true)
                } catch let inputError as BrokeredAttemptInputError {
                    return .respond(await flow.fail(inputError.code, request: request, agent: agent, profile: profile, purpose: inputError.purpose, body: inputError.body, source: .agentCall))
                }

                do {
                    _ = try HTTPValidation.resolvedURL(baseURL: profile.baseURL, path: request.path)
                } catch let code as AgentSecretsErrorCode {
                    return .respond(await flow.fail(code, request: request, agent: agent, profile: profile, purpose: inputs.purpose, body: inputs.body, source: .agentCall))
                } catch {
                    return .respond(await flow.fail(.invalidURL, request: request, agent: agent, profile: profile, purpose: inputs.purpose, body: inputs.body, source: .agentCall))
                }

                do {
                    try HTTPValidation.validateAgentHeaders(request.headers, customAuthHeader: profile.authType == .customHeader ? profile.authHeaderName : nil)
                } catch let code as AgentSecretsErrorCode {
                    return .respond(await flow.fail(code, request: request, agent: agent, profile: profile, purpose: inputs.purpose, body: inputs.body, source: .agentCall))
                } catch {
                    return .respond(await flow.fail(.invalidRequest, request: request, agent: agent, profile: profile, purpose: inputs.purpose, body: inputs.body, source: .agentCall))
                }

                let descriptor = ExactRequestDescriptor(agentFingerprintHash: agent.fingerprintHash, profile: profile, request: request, body: inputs.body)
                return .proceed(
                    Prepared(
                        target: profile,
                        purpose: inputs.purpose,
                        body: inputs.body,
                        descriptor: descriptor,
                        details: ()
                    )
                )
            },
            reusableAuthorization: { descriptor, now in
                try await flow.exactRules.reusableProfileAuthorization(for: descriptor, now: now)
            },
            requestApproval: { agent, profile, prepared, persistentRulesAllowed in
                try await flow.approvals.requestApproval(
                    ApprovalRequest(
                        agent: agent,
                        profile: profile,
                        purpose: prepared.purpose,
                        descriptor: prepared.descriptor,
                        destructive: request.method.isDestructive,
                        persistentRulesAllowed: persistentRulesAllowed,
                        bodyByteCount: prepared.body?.count ?? 0
                    )
                )
            },
            applyApprovalOutcome: { outcome, descriptor, persistentRulesAllowed, now in
                try await flow.exactRules.applyProfileApprovalOutcome(
                    outcome,
                    descriptor: descriptor,
                    persistentRulesAllowed: persistentRulesAllowed,
                    now: now
                )
            },
            authorizationRejected: { agent, profile, prepared, rejection, _ in
                await flow.fail(
                    rejection.code,
                    request: request,
                    agent: agent,
                    profile: profile,
                    purpose: prepared.purpose,
                    body: prepared.body,
                    source: .agentCall,
                    decision: rejection.decision,
                    approvalType: rejection.approvalType,
                    linkedRuleID: rejection.linkedRuleID
                )
            },
            execute: { agent, profile, prepared, approvalType, linkedRuleID -> BrokeredAttemptStep<ProfileCallExecutionResult, BrokerResponse> in
                let secret: String
                do {
                    secret = try await flow.secrets.secretValue(forProfileID: profile.id)
                } catch let code as AgentSecretsErrorCode {
                    return .respond(await flow.fail(code, request: request, agent: agent, profile: profile, purpose: prepared.purpose, body: prepared.body, source: .agentCall, approvalType: approvalType, linkedRuleID: linkedRuleID))
                } catch {
                    return .respond(await flow.fail(.internalError, request: request, agent: agent, profile: profile, purpose: prepared.purpose, body: prepared.body, source: .agentCall, approvalType: approvalType, linkedRuleID: linkedRuleID))
                }

                let auth = BrokerAuthentication(authType: profile.authType, secret: secret, customHeaderName: profile.authHeaderName)
                do {
                    let http = try await flow.httpClient.execute(profile: profile, method: request.method, path: request.path, headers: request.headers, body: prepared.body, authentication: auth)
                    let redactionContext = RedactionContext(secrets: [secret, auth.headerValue], customAuthHeaderName: profile.authHeaderName)
                    return .proceed(ProfileCallExecutionResult(http: http, redactionContext: redactionContext))
                } catch let code as AgentSecretsErrorCode {
                    return .respond(await flow.fail(code, request: request, agent: agent, profile: profile, purpose: prepared.purpose, body: prepared.body, source: .agentCall, approvalType: approvalType, linkedRuleID: linkedRuleID))
                } catch {
                    return .respond(await flow.fail(.networkError, request: request, agent: agent, profile: profile, purpose: prepared.purpose, body: prepared.body, source: .agentCall, approvalType: approvalType, linkedRuleID: linkedRuleID))
                }
            },
            inFlightBlock: { descriptor, agentFingerprintHash, linkedRuleID in
                try await flow.inFlight.inFlightBlockReason(for: descriptor, agentFingerprintHash: agentFingerprintHash, linkedRuleID: linkedRuleID)
            },
            blockedResponse: { agent, profile, prepared, approvalType, linkedRuleID, blockReason, result, now in
                do {
                    let receiptID = try await flow.receiptAudit.recordProfileBlockedInFlight(
                        source: .agentCall,
                        request: request,
                        agent: agent,
                        profile: profile,
                        descriptor: prepared.descriptor,
                        purpose: prepared.purpose,
                        body: prepared.body,
                        approvalType: approvalType,
                        linkedRuleID: linkedRuleID,
                        blockReason: blockReason,
                        http: result.http,
                        requestedAt: now
                    )
                    return BrokerResponse.failure(.blockedInFlight, receiptID: receiptID)
                } catch {
                    return BrokerResponse.failure(.internalError)
                }
            } as (AgentProfile, SecretProfile, Prepared, ApprovalType, String?, InFlightBlockReason, ProfileCallExecutionResult, Date) async -> BrokerResponse,
            successResponse: { agent, profile, prepared, approvalType, linkedRuleID, result, now in
                let redaction = flow.redactBrokeredAttemptOutput(headers: result.http.headers, bodyText: result.http.bodyText, context: result.redactionContext)
                do {
                    let receiptID = try await flow.receiptAudit.recordProfileSuccess(
                        source: .agentCall,
                        request: request,
                        agent: agent,
                        profile: profile,
                        descriptor: prepared.descriptor,
                        purpose: prepared.purpose,
                        body: prepared.body,
                        approvalType: approvalType,
                        linkedRuleID: linkedRuleID,
                        http: result.http,
                        redactionStatus: redaction.status,
                        redactionApplied: redaction.applied,
                        redactionReplacements: redaction.replacements,
                        requestedAt: now
                    )
                    return BrokerResponse(ok: true, status: result.http.status, receiptID: receiptID, secretExposed: false, redactionApplied: redaction.applied, redactionReplacements: redaction.replacements, headers: redaction.headers ?? [:], bodyText: redaction.bodyText ?? "")
                } catch {
                    return BrokerResponse.failure(.internalError)
                }
            } as (AgentProfile, SecretProfile, Prepared, ApprovalType, String?, ProfileCallExecutionResult, Date) async -> BrokerResponse
        )
    }
}

private struct SecureFileOperationTarget: BrokeredAttemptTarget {
    let request: SecureFileOperationRequest
    let identity: ProcessIdentity

    func handle(in flow: BrokeredAttemptFlow) async -> SecureFileOperationResponse {
        let now = Date.now
        typealias Prepared = BrokeredAttemptPrepared<SecureFileRecord, SecureFileOperationDescriptor, SecureFileOperationPlan>
        return await flow.runBrokeredAttempt(
            protocolVersion: request.protocolVersion,
            identity: identity,
            now: now,
            topLevelFailure: { agent, code in
                await flow.failSecureFile(code, request: request, agent: agent, file: nil, purpose: nil, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall)
            },
            internalFailure: {
                SecureFileOperationResponse.failure(.internalError)
            },
            resolveTarget: { agent, _ in
                switch try await flow.secureFiles.resolveSecureFile(request.target) {
                case .found(let file):
                    guard file.status != .deleted else {
                        return .respond(await flow.failSecureFile(.unknownSecureFile, request: request, agent: agent, file: file, purpose: nil, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                    }
                    guard file.status == .active else {
                        return .respond(await flow.failSecureFile(.secureFileDisabled, request: request, agent: agent, file: file, purpose: nil, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                    }
                    return .proceed(file)
                case .unknown:
                    return .respond(await flow.failSecureFile(.unknownSecureFile, request: request, agent: agent, file: nil, purpose: nil, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                case .ambiguous:
                    return .respond(await flow.failSecureFile(.ambiguousSecureFile, request: request, agent: agent, file: nil, purpose: nil, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                }
            },
            prepare: { agent, file, _ -> BrokeredAttemptStep<Prepared, SecureFileOperationResponse> in
                let purpose: String
                do {
                    purpose = try PurposeNormalizer.normalize(request.purpose)
                } catch {
                    return .respond(await flow.failSecureFile(.invalidRequest, request: request, agent: agent, file: file, purpose: nil, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                }

                do {
                    try SecureFileOperationCatalog.validateRequestEnvelope(request)
                } catch let code as AgentSecretsErrorCode {
                    return .respond(await flow.failSecureFile(code, request: request, agent: agent, file: file, purpose: purpose, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                } catch {
                    return .respond(await flow.failSecureFile(.invalidRequest, request: request, agent: agent, file: file, purpose: purpose, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                }

                let body: Data?
                do {
                    body = try SecureFileOperationCatalog.decodeBodyBase64(request.bodyBase64)
                } catch let code as AgentSecretsErrorCode {
                    return .respond(await flow.failSecureFile(code, request: request, agent: agent, file: file, purpose: purpose, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                } catch {
                    return .respond(await flow.failSecureFile(.invalidRequest, request: request, agent: agent, file: file, purpose: purpose, body: nil, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                }

                let plan: SecureFileOperationPlan
                do {
                    plan = try flow.secureFileOperationCatalog.prepare(request: request, file: file, agentFingerprintHash: agent.fingerprintHash, body: body)
                } catch let code as AgentSecretsErrorCode {
                    return .respond(await flow.failSecureFile(code, request: request, agent: agent, file: file, purpose: purpose, body: body, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                } catch {
                    return .respond(await flow.failSecureFile(.invalidRequest, request: request, agent: agent, file: file, purpose: purpose, body: body, decision: nil, approvalType: nil, linkedRuleID: nil, receiptSource: .agentCall))
                }

                return .proceed(
                    Prepared(
                        target: file,
                        purpose: purpose,
                        body: body,
                        descriptor: plan.descriptor,
                        details: plan
                    )
                )
            },
            reusableAuthorization: { descriptor, now in
                try await flow.exactRules.reusableSecureFileAuthorization(for: descriptor, now: now)
            },
            requestApproval: { agent, file, prepared, persistentRulesAllowed in
                try await flow.secureFileApprovals.requestSecureFileApproval(
                    SecureFileApprovalRequest(
                        agent: agent,
                        file: file,
                        purpose: prepared.purpose,
                        descriptor: prepared.descriptor,
                        destructive: prepared.details.approval.destructive,
                        persistentRulesAllowed: persistentRulesAllowed,
                        approvalFacts: prepared.details.approval,
                        bodyByteCount: prepared.body?.count ?? 0
                    )
                )
            },
            applyApprovalOutcome: { outcome, descriptor, persistentRulesAllowed, now in
                try await flow.exactRules.applySecureFileApprovalOutcome(
                    outcome,
                    descriptor: descriptor,
                    persistentRulesAllowed: persistentRulesAllowed,
                    now: now
                )
            },
            authorizationRejected: { agent, file, prepared, rejection, _ in
                await flow.failSecureFile(
                    rejection.code,
                    request: request,
                    agent: agent,
                    file: file,
                    purpose: prepared.purpose,
                    body: prepared.body,
                    decision: rejection.decision,
                    approvalType: rejection.approvalType,
                    linkedRuleID: rejection.linkedRuleID,
                    receiptSource: .agentCall,
                    descriptor: prepared.descriptor
                )
            },
            execute: { agent, file, prepared, approvalType, linkedRuleID -> BrokeredAttemptStep<SecureFileOperationExecutionResult, SecureFileOperationResponse> in
                do {
                    let plaintext = prepared.details.requiresPlaintext ? try await flow.secureFileMaterials.secureFileValue(fileID: file.id) : nil
                    let result = try await flow.secureFileOperationCatalog.execute(prepared.details, plaintext: plaintext)
                    return .proceed(result)
                } catch let validation as SecretMaterialValidationError {
                    return .respond(await flow.failSecureFile(.invalidSecretMaterial, request: request, agent: agent, file: file, purpose: prepared.purpose, body: prepared.body, decision: nil, approvalType: approvalType, linkedRuleID: linkedRuleID, receiptSource: .agentCall, message: validation.errorDescription, descriptor: prepared.descriptor))
                } catch let code as AgentSecretsErrorCode {
                    return .respond(await flow.failSecureFile(code, request: request, agent: agent, file: file, purpose: prepared.purpose, body: prepared.body, decision: nil, approvalType: approvalType, linkedRuleID: linkedRuleID, receiptSource: .agentCall, descriptor: prepared.descriptor))
                }
            },
            inFlightBlock: { descriptor, agentFingerprintHash, linkedRuleID in
                try await flow.secureFileInFlight.inFlightBlockReason(for: descriptor, agentFingerprintHash: agentFingerprintHash, linkedRuleID: linkedRuleID)
            },
            blockedResponse: { agent, file, prepared, approvalType, linkedRuleID, blockReason, result, now in
                do {
                    let receiptID = try await flow.receiptAudit.recordSecureFileBlockedInFlight(
                        source: .agentCall,
                        request: request,
                        agent: agent,
                        file: file,
                        descriptor: prepared.descriptor,
                        purpose: prepared.purpose,
                        body: prepared.body,
                        approvalType: approvalType,
                        linkedRuleID: linkedRuleID,
                        blockReason: blockReason,
                        operationResult: result,
                        requestedAt: now
                    )
                    return SecureFileOperationResponse.failure(.blockedInFlight, receiptID: receiptID)
                } catch {
                    return SecureFileOperationResponse.failure(.internalError)
                }
            } as (AgentProfile, SecureFileRecord, Prepared, ApprovalType, String?, InFlightBlockReason, SecureFileOperationExecutionResult, Date) async -> SecureFileOperationResponse,
            successResponse: { agent, file, prepared, approvalType, linkedRuleID, result, now in
                let redactionContext = RedactionContext(secrets: result.sensitiveValues)
                let redaction = flow.redactBrokeredAttemptOutput(headers: result.headers, bodyText: result.bodyText, context: redactionContext)
                do {
                    let receiptID = try await flow.receiptAudit.recordSecureFileSuccess(
                        source: .agentCall,
                        request: request,
                        agent: agent,
                        file: file,
                        descriptor: prepared.descriptor,
                        purpose: prepared.purpose,
                        body: prepared.body,
                        approvalType: approvalType,
                        linkedRuleID: linkedRuleID,
                        operationResult: result,
                        redactionStatus: redaction.status,
                        redactionApplied: redaction.applied,
                        redactionReplacements: redaction.replacements,
                        requestedAt: now
                    )
                    return SecureFileOperationResponse(
                        ok: true,
                        status: result.status,
                        receiptID: receiptID,
                        secretExposed: false,
                        redactionApplied: redaction.applied,
                        redactionReplacements: redaction.replacements,
                        headers: result.headers == nil ? nil : redaction.headers,
                        bodyText: result.bodyText == nil ? nil : redaction.bodyText,
                        fingerprint: result.fingerprint
                    )
                } catch {
                    return SecureFileOperationResponse.failure(.internalError)
                }
            } as (AgentProfile, SecureFileRecord, Prepared, ApprovalType, String?, SecureFileOperationExecutionResult, Date) async -> SecureFileOperationResponse
        )
    }
}

/// Deep module for brokered attempts.
///
/// This module owns the shared security ordering for profile HTTPS calls and
/// secure-file operations: protocol and pause checks, exact-rule reuse,
/// approval, execution, in-flight safety, redaction, receipt persistence, and
/// fail-closed response shaping.
public struct BrokeredAttemptFlow: Sendable {
    fileprivate let vaultState: any VaultStateProviding
    fileprivate let profiles: any ProfileResolving
    fileprivate let secureFiles: any SecureFileResolving
    fileprivate let agents: any AgentStateStoring
    fileprivate let exactRules: ExactRules
    fileprivate let approvals: any ApprovalProviding
    fileprivate let secureFileApprovals: any SecureFileApprovalProviding
    fileprivate let secrets: any SecretStoring
    fileprivate let secureFileMaterials: any SecureFileMaterialProviding
    fileprivate let secureFileOperationCatalog: SecureFileOperationCatalog
    fileprivate let receiptAudit: ReceiptAudit
    fileprivate let inFlight: any InFlightSafetyChecking
    fileprivate let secureFileInFlight: any SecureFileInFlightSafetyChecking
    fileprivate let httpClient: HTTPBrokerClient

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
        secureFileOperationCatalog: SecureFileOperationCatalog = SecureFileOperationCatalog(),
        receipts: any ReceiptWriting,
        inFlight: any InFlightSafetyChecking,
        secureFileInFlight: any SecureFileInFlightSafetyChecking = NoopSecureFileBridge(),
        httpClient: HTTPBrokerClient = HTTPBrokerClient()
    ) {
        self.vaultState = vaultState
        self.profiles = profiles
        self.secureFiles = secureFiles
        self.agents = agents
        self.exactRules = exactRules
        self.approvals = approvals
        self.secureFileApprovals = secureFileApprovals
        self.secrets = secrets
        self.secureFileMaterials = secureFileMaterials
        self.secureFileOperationCatalog = secureFileOperationCatalog
        self.receiptAudit = ReceiptAudit(writer: receipts)
        self.inFlight = inFlight
        self.secureFileInFlight = secureFileInFlight
        self.httpClient = httpClient
    }

    public func handleSecureFileOperation(_ request: SecureFileOperationRequest, identity: ProcessIdentity) async -> SecureFileOperationResponse {
        await SecureFileOperationTarget(request: request, identity: identity).handle(in: self)
    }

    public func handleProfileCall(_ request: BrokerCallRequest, identity: ProcessIdentity) async -> BrokerResponse {
        await ProfileCallTarget(request: request, identity: identity).handle(in: self)
    }

    fileprivate func runBrokeredAttempt<TargetRecord, Descriptor, Details, OperationResult, Response>(
        protocolVersion: Int,
        identity: ProcessIdentity,
        now: Date,
        topLevelFailure: @escaping (AgentProfile?, AgentSecretsErrorCode) async -> Response,
        internalFailure: @escaping () -> Response,
        resolveTarget: @escaping (AgentProfile, Date) async throws -> BrokeredAttemptStep<TargetRecord, Response>,
        prepare: @escaping (AgentProfile, TargetRecord, Date) async throws -> BrokeredAttemptStep<BrokeredAttemptPrepared<TargetRecord, Descriptor, Details>, Response>,
        reusableAuthorization: @escaping (Descriptor, Date) async throws -> ExactRuleAuthorization?,
        requestApproval: @escaping (AgentProfile, TargetRecord, BrokeredAttemptPrepared<TargetRecord, Descriptor, Details>, Bool) async throws -> ApprovalOutcome,
        applyApprovalOutcome: @escaping (ApprovalOutcome, Descriptor, Bool, Date) async throws -> ExactRuleAuthorizationResult,
        authorizationRejected: @escaping (AgentProfile, TargetRecord, BrokeredAttemptPrepared<TargetRecord, Descriptor, Details>, ExactRuleAuthorizationRejection, Date) async -> Response,
        execute: @escaping (AgentProfile, TargetRecord, BrokeredAttemptPrepared<TargetRecord, Descriptor, Details>, ApprovalType, String?) async throws -> BrokeredAttemptStep<OperationResult, Response>,
        inFlightBlock: @escaping (Descriptor, String, String?) async throws -> InFlightBlockReason?,
        blockedResponse: @escaping (AgentProfile, TargetRecord, BrokeredAttemptPrepared<TargetRecord, Descriptor, Details>, ApprovalType, String?, InFlightBlockReason, OperationResult, Date) async -> Response,
        successResponse: @escaping (AgentProfile, TargetRecord, BrokeredAttemptPrepared<TargetRecord, Descriptor, Details>, ApprovalType, String?, OperationResult, Date) async -> Response
    ) async -> Response {
        var agent = identity.agentProfile(now: now)
        do {
            switch try await beginBrokeredAttempt(protocolVersion: protocolVersion, identity: identity, now: now) {
            case .ready(let preparedAgent):
                agent = preparedAgent
            case .rejected(let rejection):
                return await topLevelFailure(rejection.agent, rejection.code)
            }

            let target: TargetRecord
            switch try await resolveTarget(agent, now) {
            case .proceed(let resolved):
                target = resolved
            case .respond(let response):
                return response
            }

            let prepared: BrokeredAttemptPrepared<TargetRecord, Descriptor, Details>
            switch try await prepare(agent, target, now) {
            case .proceed(let resolved):
                prepared = resolved
            case .respond(let response):
                return response
            }

            let authorization = try await authorizeBrokeredAttempt(
                agent: agent,
                now: now,
                reusableAuthorization: {
                    try await reusableAuthorization(prepared.descriptor, now)
                },
                requestApproval: {
                    try await requestApproval(agent, target, prepared, identity.persistentRulesAllowed)
                },
                applyApprovalOutcome: { outcome in
                    try await applyApprovalOutcome(outcome, prepared.descriptor, identity.persistentRulesAllowed, now)
                }
            )

            let approvalType: ApprovalType
            let linkedRuleID: String?
            switch authorization {
            case .authorized(let allowed):
                approvalType = allowed.approvalType
                linkedRuleID = allowed.linkedRuleID
            case .rejected(let rejection):
                return await authorizationRejected(agent, target, prepared, rejection, now)
            }

            let operationResult: OperationResult
            switch try await execute(agent, target, prepared, approvalType, linkedRuleID) {
            case .proceed(let result):
                operationResult = result
            case .respond(let response):
                return response
            }

            if let blockReason = try await inFlightBlock(prepared.descriptor, agent.fingerprintHash, linkedRuleID) {
                return await blockedResponse(agent, target, prepared, approvalType, linkedRuleID, blockReason, operationResult, now)
            }

            return await successResponse(agent, target, prepared, approvalType, linkedRuleID, operationResult, now)
        } catch let code as AgentSecretsErrorCode {
            return await topLevelFailure(agent, code)
        } catch {
            return internalFailure()
        }
    }

    fileprivate func beginBrokeredAttempt(protocolVersion: Int, identity: ProcessIdentity, now: Date) async throws -> BrokeredAttemptStartResult {
        guard protocolVersion == AgentSecretsConstants.protocolVersion else {
            return .rejected(BrokeredAttemptStartRejection(code: .incompatibleVersion, agent: nil))
        }
        guard !(try await vaultState.isVaultLocked()) else {
            return .rejected(BrokeredAttemptStartRejection(code: .vaultLocked, agent: nil))
        }

        let agent = try await agents.upsertAgentProfile(identity.agentProfile(now: now))
        guard !(try await vaultState.isGloballyPaused()), !(try await agents.isAgentPaused(fingerprintHash: agent.fingerprintHash)) else {
            return .rejected(BrokeredAttemptStartRejection(code: .paused, agent: agent))
        }
        return .ready(agent)
    }

    fileprivate func prepareBrokeredAttemptInputs(purpose rawPurpose: String, bodyBase64: String?, rejectEmptyBody: Bool) throws -> BrokeredAttemptInputs {
        let purpose: String
        do {
            purpose = try PurposeNormalizer.normalize(rawPurpose)
        } catch {
            throw BrokeredAttemptInputError(code: .invalidRequest, purpose: nil, body: nil)
        }

        guard !(rejectEmptyBody && bodyBase64?.isEmpty == true) else {
            throw BrokeredAttemptInputError(code: .invalidRequest, purpose: purpose, body: nil)
        }

        guard let encoded = bodyBase64 else {
            return BrokeredAttemptInputs(purpose: purpose, body: nil)
        }
        guard let decoded = Data(base64Encoded: encoded) else {
            throw BrokeredAttemptInputError(code: .invalidRequest, purpose: purpose, body: nil)
        }
        guard decoded.count <= AgentSecretsConstants.requestBodyLimit else {
            throw BrokeredAttemptInputError(code: .requestTooLarge, purpose: purpose, body: decoded)
        }
        return BrokeredAttemptInputs(purpose: purpose, body: decoded)
    }

    fileprivate func authorizeBrokeredAttempt(
        agent: AgentProfile,
        now: Date,
        reusableAuthorization: () async throws -> ExactRuleAuthorization?,
        requestApproval: () async throws -> ApprovalOutcome,
        applyApprovalOutcome: (ApprovalOutcome) async throws -> ExactRuleAuthorizationResult
    ) async throws -> ExactRuleAuthorizationResult {
        if let reusableAuthorization = try await reusableAuthorization() {
            return .authorized(reusableAuthorization)
        }

        let outcome: ApprovalOutcome
        do {
            outcome = try await requestApproval()
        } catch let code as AgentSecretsErrorCode {
            return .rejected(ExactRuleAuthorizationRejection(code: code, decision: nil, approvalType: nil, linkedRuleID: nil))
        } catch {
            return .rejected(ExactRuleAuthorizationRejection(code: .approvalDenied, decision: nil, approvalType: nil, linkedRuleID: nil))
        }


        let result = try await applyApprovalOutcome(outcome)
        if case .rejected(let rejection) = result, rejection.shouldPauseAgent {
            do {
                try await agents.pauseAgent(fingerprintHash: agent.fingerprintHash, until: now.addingTimeInterval(ExactRules.temporaryRuleTTL))
            } catch {
                return .rejected(ExactRuleAuthorizationRejection(code: .internalError, decision: .failed, approvalType: rejection.approvalType, linkedRuleID: rejection.linkedRuleID))
            }
        }
        return result
    }

    fileprivate func redactBrokeredAttemptOutput(headers: [String: String]?, bodyText: String?, context: RedactionContext) -> BrokeredAttemptRedaction {
        let redactedHeaders = headers.map { Redactor.redactHeaders($0, context: context) }
        let redactedBody = bodyText.map { Redactor.redact($0, context: context) }
        let replacements = (redactedHeaders?.replacements ?? 0) + (redactedBody?.replacements ?? 0)
        let applied = (redactedHeaders?.applied ?? false) || (redactedBody?.applied ?? false)
        return BrokeredAttemptRedaction(
            headers: redactedHeaders?.headers,
            bodyText: redactedBody?.text,
            applied: applied,
            replacements: replacements,
            status: applied ? .redacted : .clean
        )
    }

    fileprivate func failSecureFile(_ code: AgentSecretsErrorCode, request: SecureFileOperationRequest, agent: AgentProfile?, file: SecureFileRecord?, purpose: String?, body: Data?, decision: Decision?, approvalType: ApprovalType?, linkedRuleID: String?, receiptSource: ReceiptSource, message: String? = nil, descriptor: SecureFileOperationDescriptor? = nil) async -> SecureFileOperationResponse {
        do {
            let receiptID = try await receiptAudit.recordSecureFileFailure(
                source: receiptSource,
                code: code,
                request: request,
                agent: agent,
                file: file,
                descriptor: descriptor,
                purpose: purpose,
                body: body,
                decision: decision,
                approvalType: approvalType,
                linkedRuleID: linkedRuleID
            )
            return SecureFileOperationResponse.failure(code, receiptID: receiptID, message: message ?? code.message)
        } catch {
            return SecureFileOperationResponse.failure(.internalError, message: AgentSecretsErrorCode.internalError.message)
        }
    }

    fileprivate func fail(_ code: AgentSecretsErrorCode, request: BrokerCallRequest, agent: AgentProfile?, profile: SecretProfile?, purpose: String?, body: Data?, source: ReceiptSource, decision: Decision? = nil, approvalType: ApprovalType? = nil, linkedRuleID: String? = nil) async -> BrokerResponse {
        do {
            let receiptID = try await receiptAudit.recordProfileFailure(
                source: source,
                code: code,
                request: request,
                agent: agent,
                profile: profile,
                purpose: purpose,
                body: body,
                decision: decision,
                approvalType: approvalType,
                linkedRuleID: linkedRuleID
            )
            return BrokerResponse.failure(code, receiptID: receiptID, message: code.message)
        } catch {
            return BrokerResponse.failure(.internalError, message: AgentSecretsErrorCode.internalError.message)
        }
    }
}
