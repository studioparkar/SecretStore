import Foundation

public struct SecureFileOperationApprovalFacts: Sendable, Equatable {
    public var destructive: Bool
    public var operationLabel: String

    public init(destructive: Bool, operationLabel: String) {
        self.destructive = destructive
        self.operationLabel = operationLabel
    }
}

public struct SecureFileOperationPlan: Sendable, Equatable {
    public var request: SecureFileOperationRequest
    public var file: SecureFileRecord
    public var body: Data?
    public var descriptor: SecureFileOperationDescriptor
    public var approval: SecureFileOperationApprovalFacts
    public var requiresPlaintext: Bool

    public init(
        request: SecureFileOperationRequest,
        file: SecureFileRecord,
        body: Data?,
        descriptor: SecureFileOperationDescriptor,
        approval: SecureFileOperationApprovalFacts,
        requiresPlaintext: Bool
    ) {
        self.request = request
        self.file = file
        self.body = body
        self.descriptor = descriptor
        self.approval = approval
        self.requiresPlaintext = requiresPlaintext
    }
}

public protocol AppStoreConnectCallExecuting: Sendable {
    func executeAppStoreConnectCall(
        plan: SecureFileOperationPlan,
        plaintext: Data,
        baseURL: String,
        baseHost: String
    ) async throws -> SecureFileOperationExecutionResult
}

private protocol SecureFileOperationSpec: Sendable {
    var operation: SecureFileOperationType { get }
    func validateEnvelope(_ request: SecureFileOperationRequest) throws
    func prepare(request: SecureFileOperationRequest, file: SecureFileRecord, agentFingerprintHash: String, body: Data?) throws -> SecureFileOperationPlan
    func execute(plan: SecureFileOperationPlan, plaintext: Data?, appStoreConnectExecutor: any AppStoreConnectCallExecuting) async throws -> SecureFileOperationExecutionResult
}

private struct PublicFingerprintOperationSpec: SecureFileOperationSpec {
    let operation: SecureFileOperationType = .publicFingerprint

    func validateEnvelope(_ request: SecureFileOperationRequest) throws {
        guard request.method == nil, request.path == nil, request.bodyBase64 == nil, request.headers.isEmpty else {
            throw AgentSecretsErrorCode.invalidRequest
        }
    }

    func prepare(request: SecureFileOperationRequest, file: SecureFileRecord, agentFingerprintHash: String, body: Data?) throws -> SecureFileOperationPlan {
        guard body == nil else {
            throw AgentSecretsErrorCode.invalidRequest
        }

        let descriptor = SecureFileOperationDescriptor(
            agentFingerprintHash: agentFingerprintHash,
            secretFileID: file.id,
            materialType: file.materialType,
            operationType: operation,
            method: nil,
            baseHost: nil,
            exactPath: nil,
            requestHeaders: [:],
            requestBodySHA256: nil,
            fileVersion: file.version
        )
        return SecureFileOperationPlan(
            request: request,
            file: file,
            body: nil,
            descriptor: descriptor,
            approval: SecureFileOperationApprovalFacts(destructive: false, operationLabel: "Public fingerprint"),
            requiresPlaintext: false
        )
    }

    func execute(plan: SecureFileOperationPlan, plaintext: Data?, appStoreConnectExecutor: any AppStoreConnectCallExecuting) async throws -> SecureFileOperationExecutionResult {
        SecureFileOperationExecutionResult(fingerprint: SecureFileFingerprintPayload(file: plan.file))
    }
}

private struct AppStoreConnectOperationSpec: SecureFileOperationSpec {
    let operation: SecureFileOperationType = .appStoreConnectCall

    func validateEnvelope(_ request: SecureFileOperationRequest) throws {
        guard request.method != nil, let path = request.path else {
            throw AgentSecretsErrorCode.invalidURL
        }
        _ = try HTTPValidation.resolvedURL(baseURL: SecureFileOperationCatalog.appStoreConnectBaseURL, path: path)
        try HTTPValidation.validateAgentHeaders(request.headers, customAuthHeader: nil)
    }

    func prepare(request: SecureFileOperationRequest, file: SecureFileRecord, agentFingerprintHash: String, body: Data?) throws -> SecureFileOperationPlan {
        guard file.materialType == .appStoreConnectP8 else {
            throw AgentSecretsErrorCode.unsupportedOperation
        }
        guard let method = request.method, let path = request.path else {
            throw AgentSecretsErrorCode.invalidURL
        }

        let descriptor = SecureFileOperationDescriptor(
            agentFingerprintHash: agentFingerprintHash,
            secretFileID: file.id,
            materialType: file.materialType,
            operationType: operation,
            method: method,
            baseHost: SecureFileOperationCatalog.appStoreConnectBaseHost,
            exactPath: path,
            requestHeaders: request.headers,
            requestBodySHA256: body.map(Digest.sha256Hex),
            fileVersion: file.version
        )
        return SecureFileOperationPlan(
            request: request,
            file: file,
            body: body,
            descriptor: descriptor,
            approval: SecureFileOperationApprovalFacts(
                destructive: method.isDestructive,
                operationLabel: "App Store Connect call"
            ),
            requiresPlaintext: true
        )
    }

    func execute(plan: SecureFileOperationPlan, plaintext: Data?, appStoreConnectExecutor: any AppStoreConnectCallExecuting) async throws -> SecureFileOperationExecutionResult {
        guard let plaintext else {
            throw AgentSecretsErrorCode.invalidSecretMaterial
        }
        return try await appStoreConnectExecutor.executeAppStoreConnectCall(
            plan: plan,
            plaintext: plaintext,
            baseURL: SecureFileOperationCatalog.appStoreConnectBaseURL,
            baseHost: SecureFileOperationCatalog.appStoreConnectBaseHost
        )
    }
}

public struct SecureFileOperationCatalog: Sendable {
    public static let appStoreConnectBaseURL = "https://api.appstoreconnect.apple.com"
    public static let appStoreConnectBaseHost = "api.appstoreconnect.apple.com"

    private static let supportedOperations: Set<SecureFileOperationType> = [
        .publicFingerprint,
        .appStoreConnectCall
    ]

    private static let operationSpecs: [SecureFileOperationType: any SecureFileOperationSpec] = [
        .publicFingerprint: PublicFingerprintOperationSpec(),
        .appStoreConnectCall: AppStoreConnectOperationSpec()
    ]

    private let appStoreConnectExecutor: any AppStoreConnectCallExecuting

    public init(appStoreConnectExecutor: any AppStoreConnectCallExecuting = DefaultSecureFileOperator()) {
        self.appStoreConnectExecutor = appStoreConnectExecutor
    }

    public static func operationIsSupported(_ operation: SecureFileOperationType) -> Bool {
        supportedOperations.contains(operation)
    }

    public static func decodeBodyBase64(_ bodyBase64: String?) throws -> Data? {
        guard let encoded = bodyBase64 else { return nil }
        guard let decoded = Data(base64Encoded: encoded) else {
            throw AgentSecretsErrorCode.invalidRequest
        }
        try validateDecodedBody(decoded)
        return decoded
    }

    public static func validateDecodedBody(_ body: Data?) throws {
        guard let body else { return }
        guard body.count <= AgentSecretsConstants.requestBodyLimit else {
            throw AgentSecretsErrorCode.requestTooLarge
        }
    }

    public static func validateRequestEnvelope(_ request: SecureFileOperationRequest) throws {
        try spec(for: request.operation).validateEnvelope(request)
    }

    public static func validateRequest(_ request: SecureFileOperationRequest, body: Data?) throws {
        try validateRequestEnvelope(request)
        try validateDecodedBody(body)
    }

    public func prepare(request: SecureFileOperationRequest, file: SecureFileRecord, agentFingerprintHash: String, body: Data?) throws -> SecureFileOperationPlan {
        try Self.validateDecodedBody(body)
        return try Self.spec(for: request.operation).prepare(request: request, file: file, agentFingerprintHash: agentFingerprintHash, body: body)
    }

    public func execute(_ plan: SecureFileOperationPlan, plaintext: Data?) async throws -> SecureFileOperationExecutionResult {
        try await Self.spec(for: plan.request.operation).execute(
            plan: plan,
            plaintext: plaintext,
            appStoreConnectExecutor: appStoreConnectExecutor
        )
    }

    private static func spec(for operation: SecureFileOperationType) throws -> any SecureFileOperationSpec {
        guard let spec = operationSpecs[operation] else {
            throw AgentSecretsErrorCode.unsupportedOperation
        }
        return spec
    }
}
