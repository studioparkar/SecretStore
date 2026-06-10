import Foundation

public enum ServiceType: String, Codable, CaseIterable, Sendable {
    case genericAPI = "generic_api"
    case githubAPI = "github_api"
}

public enum AuthType: String, Codable, CaseIterable, Sendable {
    case bearer
    case customHeader = "custom_header"
}

public enum ProfileStatus: String, Codable, CaseIterable, Sendable {
    case active
    case disabled
    case deleted
}

public enum SigningStatus: String, Codable, CaseIterable, Sendable {
    case signed
    case unsigned
    case changed
    case unknown
}

public enum RuleScope: String, Codable, CaseIterable, Sendable {
    case temporary15m = "temporary_15m"
    case persistentExact = "persistent_exact"
}

public enum ReceiptSource: String, Codable, CaseIterable, Sendable {
    case agentCall = "agent_call"
    case userTest = "user_test"
    case userRotate = "user_rotate"
    case profileDelete = "profile_delete"
    case ruleRevoke = "rule_revoke"
    case secureFileImport = "secure_file_import"
    case secureFileReplace = "secure_file_replace"
    case secureFileDelete = "secure_file_delete"
    case systemBlock = "system_block"
}

public enum Decision: String, Codable, CaseIterable, Sendable {
    case allowed
    case denied
    case blocked
    case failed
}

public enum ApprovalType: String, Codable, CaseIterable, Sendable {
    case denied
    case allowOnce = "allow_once"
    case temporary15m = "temporary_15m"
    case persistentExact = "persistent_exact"
    case denyAndPause = "deny_and_pause_15m"
}

public enum RedactionStatus: String, Codable, Sendable {
    case notApplicable = "not_applicable"
    case clean
    case redacted
    case failed
}

public enum AgentSecretsErrorCode: String, Codable, CaseIterable, Sendable, Error {
    case appNotRunning = "APP_NOT_RUNNING"
    case ipcPeerUntrusted = "IPC_PEER_UNTRUSTED"
    case incompatibleVersion = "INCOMPATIBLE_VERSION"
    case vaultLocked = "VAULT_LOCKED"
    case paused = "PAUSED"
    case unknownProfile = "UNKNOWN_PROFILE"
    case ambiguousProfile = "AMBIGUOUS_PROFILE"
    case profileDisabled = "PROFILE_DISABLED"
    case unknownSecureFile = "UNKNOWN_SECURE_FILE"
    case ambiguousSecureFile = "AMBIGUOUS_SECURE_FILE"
    case secureFileDisabled = "SECURE_FILE_DISABLED"
    case unsupportedOperation = "UNSUPPORTED_OPERATION"
    case invalidSecretMaterial = "INVALID_SECRET_MATERIAL"
    case invalidRequest = "INVALID_REQUEST"
    case invalidURL = "INVALID_URL"
    case unsafeHeader = "UNSAFE_HEADER"
    case requestTooLarge = "REQUEST_TOO_LARGE"
    case approvalRateLimited = "APPROVAL_RATE_LIMITED"
    case approvalTimeout = "APPROVAL_TIMEOUT"
    case approvalDenied = "APPROVAL_DENIED"
    case networkError = "NETWORK_ERROR"
    case responseTooLarge = "RESPONSE_TOO_LARGE"
    case unsupportedResponseType = "UNSUPPORTED_RESPONSE_TYPE"
    case redactionFailed = "REDACTION_FAILED"
    case blockedInFlight = "BLOCKED_IN_FLIGHT"
    case internalError = "INTERNAL_ERROR"

    public var message: String {
        switch self {
        case .appNotRunning: "SecretStore.app is not running."
        case .ipcPeerUntrusted: "The IPC peer is not trusted."
        case .incompatibleVersion: "The CLI protocol version is not supported."
        case .vaultLocked: "The vault is locked."
        case .paused: "Agent access is paused."
        case .unknownProfile: "The requested profile does not exist."
        case .ambiguousProfile: "The requested profile name is ambiguous."
        case .profileDisabled: "The requested profile is disabled."
        case .unknownSecureFile: "The requested secure file does not exist."
        case .ambiguousSecureFile: "The requested secure file name is ambiguous."
        case .secureFileDisabled: "The requested secure file is disabled."
        case .unsupportedOperation: "The requested operation is unsupported."
        case .invalidSecretMaterial: "The supplied secret material is invalid."
        case .invalidRequest: "The request is invalid."
        case .invalidURL: "The request URL is invalid."
        case .unsafeHeader: "The request contains an unsafe header."
        case .requestTooLarge: "The request body is too large."
        case .approvalRateLimited: "Approval prompts are rate limited."
        case .approvalTimeout: "The approval prompt timed out."
        case .approvalDenied: "The user denied this request."
        case .networkError: "The HTTPS request failed."
        case .responseTooLarge: "The response body is too large."
        case .unsupportedResponseType: "The response type is unsupported."
        case .redactionFailed: "Redaction failed."
        case .blockedInFlight: "The response was blocked after approval."
        case .internalError: "An internal error occurred."
        }
    }
}

extension AgentSecretsErrorCode: LocalizedError {
    public var errorDescription: String? { message }
}

public struct SecretProfile: Identifiable, Codable, Sendable, Equatable {
    public var id: String
    public var displayName: String
    public var serviceType: ServiceType
    public var baseURL: String
    public var baseHost: String
    public var authType: AuthType
    public var authHeaderName: String?
    public var tokenVersion: Int
    public var status: ProfileStatus
    public var createdAt: Date
    public var updatedAt: Date
    public var lastUsedAt: Date?
    public var rotationIntervalDays: Int?
    public var lastRotatedAt: Date?
    public var rotationSnoozedUntil: Date?

    public init(id: String = IDGenerator.make("sec"), displayName: String, serviceType: ServiceType, baseURL: String, baseHost: String, authType: AuthType, authHeaderName: String?, tokenVersion: Int = 1, status: ProfileStatus = .active, createdAt: Date = Date(), updatedAt: Date = Date(), lastUsedAt: Date? = nil, rotationIntervalDays: Int? = nil, lastRotatedAt: Date? = nil, rotationSnoozedUntil: Date? = nil) {
        self.id = id
        self.displayName = displayName
        self.serviceType = serviceType
        self.baseURL = baseURL
        self.baseHost = baseHost
        self.authType = authType
        self.authHeaderName = authHeaderName
        self.tokenVersion = tokenVersion
        self.status = status
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.lastUsedAt = lastUsedAt
        self.rotationIntervalDays = rotationIntervalDays
        self.lastRotatedAt = lastRotatedAt
        self.rotationSnoozedUntil = rotationSnoozedUntil
    }
}

public struct AgentProfile: Identifiable, Codable, Sendable, Equatable {
    public var id: String
    public var displayName: String
    public var executablePath: String
    public var signingStatus: SigningStatus
    public var bundleIdentifier: String?
    public var teamIdentifier: String?
    public var cdhash: String?
    public var executableSHA256: String?
    public var fingerprintHash: String
    public var paused: Bool
    public var pauseUntil: Date?
    public var promptCountWindowStart: Date?
    public var promptCount: Int
    public var firstSeenAt: Date
    public var lastSeenAt: Date

    public init(id: String = IDGenerator.make("agt"), displayName: String, executablePath: String, signingStatus: SigningStatus, bundleIdentifier: String?, teamIdentifier: String?, cdhash: String?, executableSHA256: String?, fingerprintHash: String, paused: Bool = false, pauseUntil: Date? = nil, promptCountWindowStart: Date? = nil, promptCount: Int = 0, firstSeenAt: Date = Date(), lastSeenAt: Date = Date()) {
        self.id = id
        self.displayName = displayName
        self.executablePath = executablePath
        self.signingStatus = signingStatus
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.cdhash = cdhash
        self.executableSHA256 = executableSHA256
        self.fingerprintHash = fingerprintHash
        self.paused = paused
        self.pauseUntil = pauseUntil
        self.promptCountWindowStart = promptCountWindowStart
        self.promptCount = promptCount
        self.firstSeenAt = firstSeenAt
        self.lastSeenAt = lastSeenAt
    }
}

public struct AccessRule: Identifiable, Codable, Sendable, Equatable {
    public var id: String
    public var agentID: String
    public var secretID: String
    public var method: HTTPMethod
    public var baseHost: String
    public var exactPath: String
    public var requestBodySHA256: String?
    public var authType: AuthType
    public var tokenVersion: Int
    public var scope: RuleScope
    public var createdAt: Date
    public var expiresAt: Date?
    public var revokedAt: Date?
    public var revokedReason: String?

    public init(id: String = IDGenerator.make("rul"), agentID: String, secretID: String, method: HTTPMethod, baseHost: String, exactPath: String, requestBodySHA256: String?, authType: AuthType, tokenVersion: Int, scope: RuleScope, createdAt: Date = Date(), expiresAt: Date? = nil, revokedAt: Date? = nil, revokedReason: String? = nil) {
        self.id = id
        self.agentID = agentID
        self.secretID = secretID
        self.method = method
        self.baseHost = baseHost
        self.exactPath = exactPath
        self.requestBodySHA256 = requestBodySHA256
        self.authType = authType
        self.tokenVersion = tokenVersion
        self.scope = scope
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.revokedAt = revokedAt
        self.revokedReason = revokedReason
    }
}

public struct Receipt: Identifiable, Codable, Sendable, Equatable {
    public var id: String
    public var occurredAt: Date
    public var source: ReceiptSource
    public var agentID: String?
    public var agentDisplayNameSnapshot: String?
    public var agentExecutablePathSnapshot: String?
    public var agentFingerprintHashSnapshot: String?
    public var harnessName: String?
    public var harnessSessionID: String?
    public var requestedAt: Date?
    public var secretID: String?
    public var secretDisplayNameSnapshot: String?
    public var method: HTTPMethod?
    public var baseHost: String?
    public var exactPath: String?
    public var requestBodySHA256: String?
    public var purpose: String?
    public var decision: Decision
    public var approvalType: ApprovalType?
    public var resultStatus: Int?
    public var errorCode: AgentSecretsErrorCode?
    public var requestBodyBytes: Int
    public var responseBodyBytes: Int
    public var redactionStatus: RedactionStatus
    public var redactionApplied: Bool
    public var redactionReplacements: Int
    public var secretExposed: Bool
    public var linkedRuleID: String?
    public var identityMismatchDetected: Bool
    public var inFlightBlockReason: String?
    public var redirectCount: Int
    public var finalHost: String?
    public var targetKind: SecureFileTargetKind
    public var secureFileID: String?
    public var secureFileDisplayNameSnapshot: String?
    public var operationType: SecureFileOperationType?
    public var operationDescriptorSHA256: String?
    public var operationInputSHA256: String?
    public var fileVersion: Int?
    public var derivedCredentialReturned: Bool

    public init(id: String = IDGenerator.make("rcp"), occurredAt: Date = Date.now, source: ReceiptSource, agentID: String?, agentDisplayNameSnapshot: String? = nil, agentExecutablePathSnapshot: String? = nil, agentFingerprintHashSnapshot: String? = nil, harnessName: String? = nil, harnessSessionID: String? = nil, requestedAt: Date? = nil, secretID: String?, secretDisplayNameSnapshot: String?, method: HTTPMethod?, baseHost: String?, exactPath: String?, requestBodySHA256: String?, purpose: String?, decision: Decision, approvalType: ApprovalType?, resultStatus: Int?, errorCode: AgentSecretsErrorCode?, requestBodyBytes: Int = 0, responseBodyBytes: Int = 0, redactionStatus: RedactionStatus, redactionApplied: Bool = false, redactionReplacements: Int = 0, secretExposed: Bool = false, linkedRuleID: String? = nil, identityMismatchDetected: Bool = false, inFlightBlockReason: String? = nil, redirectCount: Int = 0, finalHost: String? = nil, targetKind: SecureFileTargetKind = .profile, secureFileID: String? = nil, secureFileDisplayNameSnapshot: String? = nil, operationType: SecureFileOperationType? = nil, operationDescriptorSHA256: String? = nil, operationInputSHA256: String? = nil, fileVersion: Int? = nil, derivedCredentialReturned: Bool = false) {
        self.id = id
        self.occurredAt = occurredAt
        self.source = source
        self.agentID = agentID
        self.agentDisplayNameSnapshot = agentDisplayNameSnapshot
        self.agentExecutablePathSnapshot = agentExecutablePathSnapshot
        self.agentFingerprintHashSnapshot = agentFingerprintHashSnapshot
        self.harnessName = harnessName
        self.harnessSessionID = harnessSessionID
        self.requestedAt = requestedAt
        self.secretID = secretID
        self.secretDisplayNameSnapshot = secretDisplayNameSnapshot
        self.method = method
        self.baseHost = baseHost
        self.exactPath = exactPath
        self.requestBodySHA256 = requestBodySHA256
        self.purpose = purpose
        self.decision = decision
        self.approvalType = approvalType
        self.resultStatus = resultStatus
        self.errorCode = errorCode
        self.requestBodyBytes = requestBodyBytes
        self.responseBodyBytes = responseBodyBytes
        self.redactionStatus = redactionStatus
        self.redactionApplied = redactionApplied
        self.redactionReplacements = redactionReplacements
        self.secretExposed = secretExposed
        self.linkedRuleID = linkedRuleID
        self.identityMismatchDetected = identityMismatchDetected
        self.inFlightBlockReason = inFlightBlockReason
        self.redirectCount = redirectCount
        self.finalHost = finalHost
        self.targetKind = targetKind
        self.secureFileID = secureFileID
        self.secureFileDisplayNameSnapshot = secureFileDisplayNameSnapshot
        self.operationType = operationType
        self.operationDescriptorSHA256 = operationDescriptorSHA256
        self.operationInputSHA256 = operationInputSHA256
        self.fileVersion = fileVersion
        self.derivedCredentialReturned = derivedCredentialReturned
    }
}

public enum HTTPMethod: String, Codable, CaseIterable, Sendable {
    case GET, POST, PUT, PATCH, DELETE

    public var isDestructive: Bool {
        switch self {
        case .PUT, .PATCH, .DELETE: true
        case .GET, .POST: false
        }
    }
}

public struct RequestContext: Codable, Sendable, Equatable {
    public static let maxFieldLength = 128

    public var harnessName: String?
    public var harnessSessionID: String?

    public init(harnessName: String? = nil, harnessSessionID: String? = nil) {
        self.harnessName = harnessName
        self.harnessSessionID = harnessSessionID
    }

    public var isEmpty: Bool {
        harnessName == nil && harnessSessionID == nil
    }

    public func validated() throws -> RequestContext {
        RequestContext(
            harnessName: try Self.validateField(harnessName),
            harnessSessionID: try Self.validateField(harnessSessionID)
        )
    }

    private static func validateField(_ value: String?) throws -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard trimmed.count <= maxFieldLength else { throw AgentSecretsErrorCode.invalidRequest }
        guard trimmed.unicodeScalars.allSatisfy({ scalar in
            scalar.value >= 0x20 && scalar.value != 0x7F && !(0x202A...0x202E).contains(scalar.value) && !(0x2066...0x2069).contains(scalar.value)
        }) else {
            throw AgentSecretsErrorCode.invalidRequest
        }
        return trimmed
    }

    enum CodingKeys: String, CodingKey {
        case harnessName = "harness_name"
        case harnessSessionID = "harness_session_id"
    }
}

public struct BrokerCallRequest: Codable, Sendable, Equatable {
    public var protocolVersion: Int
    public var cliVersion: String?
    public var profile: String
    public var purpose: String
    public var method: HTTPMethod
    public var path: String
    public var headers: [String: String]
    public var bodyBase64: String?
    public var requestContext: RequestContext?

    public init(protocolVersion: Int = 1, cliVersion: String? = nil, profile: String, purpose: String, method: HTTPMethod, path: String, headers: [String: String] = [:], bodyBase64: String? = nil, requestContext: RequestContext? = nil) {
        self.protocolVersion = protocolVersion
        self.cliVersion = cliVersion
        self.profile = profile
        self.purpose = purpose
        self.method = method
        self.path = path
        self.headers = headers
        self.bodyBase64 = bodyBase64
        self.requestContext = requestContext
    }

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case cliVersion = "cli_version"
        case profile, purpose, method, path, headers
        case bodyBase64 = "body_base64"
        case requestContext = "request_context"
    }
}

public struct BrokerResponse: Codable, Sendable, Equatable {
    public var ok: Bool
    public var protocolVersion: Int
    public var status: Int?
    public var receiptID: String?
    public var secretExposed: Bool
    public var redactionApplied: Bool?
    public var redactionReplacements: Int?
    public var headers: [String: String]?
    public var bodyText: String?
    public var errorCode: AgentSecretsErrorCode?
    public var message: String?

    public init(ok: Bool, protocolVersion: Int = 1, status: Int? = nil, receiptID: String? = nil, secretExposed: Bool = false, redactionApplied: Bool? = nil, redactionReplacements: Int? = nil, headers: [String: String]? = nil, bodyText: String? = nil, errorCode: AgentSecretsErrorCode? = nil, message: String? = nil) {
        self.ok = ok
        self.protocolVersion = protocolVersion
        self.status = status
        self.receiptID = receiptID
        self.secretExposed = secretExposed
        self.redactionApplied = redactionApplied
        self.redactionReplacements = redactionReplacements
        self.headers = headers
        self.bodyText = bodyText
        self.errorCode = errorCode
        self.message = message
    }

    public static func failure(_ code: AgentSecretsErrorCode, receiptID: String? = nil, message: String? = nil) -> BrokerResponse {
        BrokerResponse(ok: false, receiptID: receiptID, secretExposed: false, errorCode: code, message: message ?? code.message)
    }

    enum CodingKeys: String, CodingKey {
        case ok
        case protocolVersion = "protocol_version"
        case status
        case receiptID = "receipt_id"
        case secretExposed = "secret_exposed"
        case redactionApplied = "redaction_applied"
        case redactionReplacements = "redaction_replacements"
        case headers
        case bodyText = "body_text"
        case errorCode = "error_code"
        case message
    }
}

public struct ProfileListResponse: Codable, Sendable, Equatable {
    public var ok: Bool
    public var protocolVersion: Int
    public var profiles: [ProfileSummary]
    public var errorCode: AgentSecretsErrorCode?
    public var message: String?

    public init(ok: Bool, protocolVersion: Int = 1, profiles: [ProfileSummary] = [], errorCode: AgentSecretsErrorCode? = nil, message: String? = nil) {
        self.ok = ok
        self.protocolVersion = protocolVersion
        self.profiles = profiles
        self.errorCode = errorCode
        self.message = message
    }

    enum CodingKeys: String, CodingKey {
        case ok
        case protocolVersion = "protocol_version"
        case profiles
        case errorCode = "error_code"
        case message
    }
}

public struct ProfileSummary: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var displayName: String
    public var serviceType: ServiceType
    public var baseHost: String
    public var status: ProfileStatus

    public init(profile: SecretProfile) {
        id = profile.id
        displayName = profile.displayName
        serviceType = profile.serviceType
        baseHost = profile.baseHost
        status = profile.status
    }

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case serviceType = "service_type"
        case baseHost = "base_host"
        case status
    }
}

public enum SecretMaterialType: String, Codable, CaseIterable, Sendable {
    case appStoreConnectP8 = "app_store_connect_p8"
    case apnsP8 = "apns_p8"
    case googleServiceAccountJSON = "google_service_account_json"
    case genericPEMPrivateKey = "generic_pem_private_key"
}

public enum SecureFileOperationType: String, Codable, CaseIterable, Sendable {
    case appStoreConnectCall = "app_store_connect_call"
    case apnsRequest = "apns_request"
    case googleServiceAccountCall = "google_service_account_call"
    case publicFingerprint = "public_fingerprint"
}

public enum SecureFileTargetKind: String, Codable, CaseIterable, Sendable {
    case profile
    case secureFile = "secure_file"
}

public struct SecureFileRecord: Identifiable, Codable, Sendable, Equatable {
    public var id: String
    public var displayName: String
    public var materialType: SecretMaterialType
    public var encryptedBlobPath: String
    public var byteCount: Int
    public var sha256: String
    public var publicFingerprint: String?
    public var metadata: [String: String]
    public var version: Int
    public var status: ProfileStatus
    public var createdAt: Date
    public var updatedAt: Date
    public var lastUsedAt: Date?
    public var rotationIntervalDays: Int?
    public var lastRotatedAt: Date?
    public var rotationSnoozedUntil: Date?

    public init(
        id: String = IDGenerator.make("sfl"),
        displayName: String,
        materialType: SecretMaterialType,
        encryptedBlobPath: String,
        byteCount: Int,
        sha256: String,
        publicFingerprint: String?,
        metadata: [String: String],
        version: Int = 1,
        status: ProfileStatus = .active,
        createdAt: Date = Date.now,
        updatedAt: Date = Date.now,
        lastUsedAt: Date? = nil,
        rotationIntervalDays: Int? = nil,
        lastRotatedAt: Date? = nil,
        rotationSnoozedUntil: Date? = nil
    ) {
        self.id = id
        self.displayName = displayName
        self.materialType = materialType
        self.encryptedBlobPath = encryptedBlobPath
        self.byteCount = byteCount
        self.sha256 = sha256
        self.publicFingerprint = publicFingerprint
        self.metadata = metadata
        self.version = version
        self.status = status
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.lastUsedAt = lastUsedAt
        self.rotationIntervalDays = rotationIntervalDays
        self.lastRotatedAt = lastRotatedAt
        self.rotationSnoozedUntil = rotationSnoozedUntil
    }
}

public struct SecureFileSummary: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var displayName: String
    public var materialType: SecretMaterialType
    public var status: ProfileStatus
    public var version: Int
    public var sha256Prefix: String
    public var publicFingerprint: String?

    public init(file: SecureFileRecord) {
        id = file.id
        displayName = file.displayName
        materialType = file.materialType
        status = file.status
        version = file.version
        sha256Prefix = String(file.sha256.prefix(12))
        publicFingerprint = file.publicFingerprint
    }

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case materialType = "material_type"
        case status
        case version
        case sha256Prefix = "sha256_prefix"
        case publicFingerprint = "public_fingerprint"
    }
}

public struct SecureFileListResponse: Codable, Sendable, Equatable {
    public var ok: Bool
    public var protocolVersion: Int
    public var files: [SecureFileSummary]
    public var errorCode: AgentSecretsErrorCode?
    public var message: String?

    public init(ok: Bool, protocolVersion: Int = 1, files: [SecureFileSummary] = [], errorCode: AgentSecretsErrorCode? = nil, message: String? = nil) {
        self.ok = ok
        self.protocolVersion = protocolVersion
        self.files = files
        self.errorCode = errorCode
        self.message = message
    }

    enum CodingKeys: String, CodingKey {
        case ok
        case protocolVersion = "protocol_version"
        case files
        case errorCode = "error_code"
        case message
    }
}

public struct SecureFileOperationRequest: Codable, Sendable, Equatable {
    public var protocolVersion: Int
    public var cliVersion: String?
    public var target: String
    public var operation: SecureFileOperationType
    public var purpose: String
    public var method: HTTPMethod?
    public var path: String?
    public var headers: [String: String]
    public var bodyBase64: String?
    public var requestContext: RequestContext?

    public init(protocolVersion: Int = 1, cliVersion: String? = nil, target: String, operation: SecureFileOperationType, purpose: String, method: HTTPMethod? = nil, path: String? = nil, headers: [String: String] = [:], bodyBase64: String? = nil, requestContext: RequestContext? = nil) {
        self.protocolVersion = protocolVersion
        self.cliVersion = cliVersion
        self.target = target
        self.operation = operation
        self.purpose = purpose
        self.method = method
        self.path = path
        self.headers = headers
        self.bodyBase64 = bodyBase64
        self.requestContext = requestContext
    }

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case cliVersion = "cli_version"
        case target
        case operation
        case purpose
        case method
        case path
        case headers
        case bodyBase64 = "body_base64"
        case requestContext = "request_context"
    }
}

public struct SecureFileFingerprintPayload: Codable, Sendable, Equatable {
    public var id: String
    public var displayName: String
    public var materialType: SecretMaterialType
    public var byteCount: Int
    public var sha256: String
    public var publicFingerprint: String?
    public var version: Int

    public init(file: SecureFileRecord) {
        id = file.id
        displayName = file.displayName
        materialType = file.materialType
        byteCount = file.byteCount
        sha256 = file.sha256
        publicFingerprint = file.publicFingerprint
        version = file.version
    }

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case materialType = "material_type"
        case byteCount = "byte_count"
        case sha256
        case publicFingerprint = "public_fingerprint"
        case version
    }
}

public struct SecureFileOperationResponse: Codable, Sendable, Equatable {
    public var ok: Bool
    public var protocolVersion: Int
    public var status: Int?
    public var receiptID: String?
    public var secretExposed: Bool
    public var redactionApplied: Bool?
    public var redactionReplacements: Int?
    public var headers: [String: String]?
    public var bodyText: String?
    public var fingerprint: SecureFileFingerprintPayload?
    public var errorCode: AgentSecretsErrorCode?
    public var message: String?

    public init(ok: Bool, protocolVersion: Int = 1, status: Int? = nil, receiptID: String? = nil, secretExposed: Bool = false, redactionApplied: Bool? = nil, redactionReplacements: Int? = nil, headers: [String: String]? = nil, bodyText: String? = nil, fingerprint: SecureFileFingerprintPayload? = nil, errorCode: AgentSecretsErrorCode? = nil, message: String? = nil) {
        self.ok = ok
        self.protocolVersion = protocolVersion
        self.status = status
        self.receiptID = receiptID
        self.secretExposed = secretExposed
        self.redactionApplied = redactionApplied
        self.redactionReplacements = redactionReplacements
        self.headers = headers
        self.bodyText = bodyText
        self.fingerprint = fingerprint
        self.errorCode = errorCode
        self.message = message
    }

    public static func failure(_ code: AgentSecretsErrorCode, receiptID: String? = nil, message: String? = nil) -> SecureFileOperationResponse {
        SecureFileOperationResponse(ok: false, receiptID: receiptID, secretExposed: false, errorCode: code, message: message ?? code.message)
    }

    enum CodingKeys: String, CodingKey {
        case ok
        case protocolVersion = "protocol_version"
        case status
        case receiptID = "receipt_id"
        case secretExposed = "secret_exposed"
        case redactionApplied = "redaction_applied"
        case redactionReplacements = "redaction_replacements"
        case headers
        case bodyText = "body_text"
        case fingerprint
        case errorCode = "error_code"
        case message
    }
}

public struct SecureFileOperationRule: Identifiable, Codable, Sendable, Equatable {
    public var id: String
    public var agentID: String
    public var secretFileID: String
    public var materialType: SecretMaterialType
    public var operationType: SecureFileOperationType
    public var operationDescriptorSHA256: String
    public var inputSHA256: String?
    public var fileVersion: Int
    public var scope: RuleScope
    public var createdAt: Date
    public var expiresAt: Date?
    public var revokedAt: Date?
    public var revokedReason: String?

    public init(id: String = IDGenerator.make("opr"), agentID: String, secretFileID: String, materialType: SecretMaterialType, operationType: SecureFileOperationType, operationDescriptorSHA256: String, inputSHA256: String?, fileVersion: Int, scope: RuleScope, createdAt: Date = Date.now, expiresAt: Date? = nil, revokedAt: Date? = nil, revokedReason: String? = nil) {
        self.id = id
        self.agentID = agentID
        self.secretFileID = secretFileID
        self.materialType = materialType
        self.operationType = operationType
        self.operationDescriptorSHA256 = operationDescriptorSHA256
        self.inputSHA256 = inputSHA256
        self.fileVersion = fileVersion
        self.scope = scope
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.revokedAt = revokedAt
        self.revokedReason = revokedReason
    }
}
