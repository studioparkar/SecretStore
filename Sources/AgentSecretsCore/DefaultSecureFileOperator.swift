import Foundation

public struct DefaultSecureFileOperator: AppStoreConnectCallExecuting, Sendable {
    private let httpClient: HTTPBrokerClient

    public init(httpClient: HTTPBrokerClient = HTTPBrokerClient()) {
        self.httpClient = httpClient
    }

    public func executeAppStoreConnectCall(
        plan: SecureFileOperationPlan,
        plaintext: Data,
        baseURL: String,
        baseHost: String
    ) async throws -> SecureFileOperationExecutionResult {
        guard plan.file.materialType == .appStoreConnectP8 else { throw AgentSecretsErrorCode.unsupportedOperation }
        guard let method = plan.request.method, let path = plan.request.path else {
            throw AgentSecretsErrorCode.invalidRequest
        }
        let keyID = try required(plan.file.metadata, key: "key_id")
        let issuerID = try required(plan.file.metadata, key: "issuer_id")
        let privateKey = try SecretMaterialInspector.privateKey(fromPEM: plaintext, preferredKeyTypes: [kSecAttrKeyTypeECSECPrimeRandom as String])
        let now = Int(Date.now.timeIntervalSince1970)
        let jwt = try JWTSigner.signES256(
            header: ["alg": "ES256", "kid": keyID, "typ": "JWT"],
            payload: ["iss": issuerID, "iat": now, "exp": now + 1200, "aud": "appstoreconnect-v1"],
            privateKey: privateKey
        )

        let syntheticProfile = SecretProfile(
            id: plan.file.id,
            displayName: plan.file.displayName,
            serviceType: .genericAPI,
            baseURL: baseURL,
            baseHost: baseHost,
            authType: .bearer,
            authHeaderName: nil
        )
        let result = try await httpClient.execute(
            profile: syntheticProfile,
            method: method,
            path: path,
            headers: plan.request.headers,
            body: plan.body,
            authentication: BrokerAuthentication(authType: .bearer, secret: jwt)
        )
        return SecureFileOperationExecutionResult(
            status: result.status,
            headers: result.headers,
            bodyText: result.bodyText,
            bodyBytes: result.bodyBytes,
            finalHost: result.finalHost,
            redirectCount: result.redirectCount,
            sensitiveValues: [jwt],
            derivedCredentialReturned: false
        )
    }

    private func required(_ metadata: [String: String], key: String) throws -> String {
        guard let value = metadata[key], !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw SecretMaterialValidationError.missingMetadata(key)
        }
        return value
    }
}
