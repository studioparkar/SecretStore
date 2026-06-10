import Foundation

public struct DiagnosticsExportResult: Sendable, Equatable {
    public var directoryURL: URL
    public var fileURLs: [URL]

    public init(directoryURL: URL, fileURLs: [URL]) {
        self.directoryURL = directoryURL
        self.fileURLs = fileURLs
    }
}

public enum DiagnosticsExportError: Error, Sendable, Equatable {
    case refusedFileURL
}

public actor DiagnosticsExporter {
    public static let shared = DiagnosticsExporter()

    private let fileManager: FileManager
    private let encoder: JSONEncoder

    public init(fileManager: FileManager = .default) {
        self.fileManager = fileManager
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        self.encoder = encoder
    }

    public func export(to selectedURL: URL, metadataStore: MetadataStore = .shared, appVersion: String? = nil, now: Date = Date()) async throws -> DiagnosticsExportResult {
        guard selectedURL.isFileURL else { throw DiagnosticsExportError.refusedFileURL }
        let exportURL = selectedURL
        if fileManager.fileExists(atPath: exportURL.path) {
            try fileManager.removeItem(at: exportURL)
        }
        try fileManager.createDirectory(at: exportURL, withIntermediateDirectories: true)
        try fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: exportURL.path)

        let storedProfiles = try await metadataStore.listSecretProfiles(includeDeleted: true)
        let storedAgents = try await metadataStore.listAgentProfiles()
        let storedReceipts = try await metadataStore.listReceipts(limit: 200)
        let storedSettings = try await metadataStore.settings()
        let profiles = storedProfiles.map(ProfileRedacted.init(profile:))
        let agents = storedAgents.map(AgentRedacted.init(agent:))
        let receipts = storedReceipts.map(ReceiptRedacted.init(receipt:))
        let settings = redactedSettings(storedSettings)
        let errorCounts = aggregateErrorCounts(receipts)
        let diagnostics = DiagnosticsSummary(
            appVersion: DiagnosticsRedactor.clean(appVersion ?? Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"),
            cliVersion: DiagnosticsRedactor.clean(AgentSecretsConstants.cliVersion),
            protocolVersion: AgentSecretsConstants.protocolVersion,
            macOSVersion: DiagnosticsRedactor.clean(ProcessInfo.processInfo.operatingSystemVersionString),
            databaseSchemaVersion: try await metadataStore.schemaVersion(),
            exportedAt: DiagnosticsRedactor.clean(DateCoding.string(now)),
            settings: settings,
            aggregateErrorCodeCounts: errorCounts
        )

        let diagnosticsURL = exportURL.appendingPathComponent("diagnostics.json")
        let profilesURL = exportURL.appendingPathComponent("profiles_redacted.json")
        let agentsURL = exportURL.appendingPathComponent("agents_redacted.json")
        let receiptsURL = exportURL.appendingPathComponent("receipts_redacted.ndjson")

        try writeJSON(diagnostics, to: diagnosticsURL)
        try writeJSON(profiles, to: profilesURL)
        try writeJSON(agents, to: agentsURL)
        try writeNDJSON(receipts, to: receiptsURL)

        return DiagnosticsExportResult(directoryURL: exportURL, fileURLs: [diagnosticsURL, profilesURL, agentsURL, receiptsURL])
    }

    private func writeJSON<T: Encodable>(_ value: T, to url: URL) throws {
        try encoder.encode(value).write(to: url, options: .atomic)
        try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func writeNDJSON<T: Encodable>(_ values: [T], to url: URL) throws {
        var data = Data()
        for value in values {
            data.append(try JSONEncoder.sortedSingleLine.encode(value))
            data.append(0x0A)
        }
        try data.write(to: url, options: .atomic)
        try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func redactedSettings(_ settings: [String: String]) -> [String: String] {
        let forbiddenFragments = ["passphrase", "verifier", "salt", "keychain", "secret", "token", "biometric", "touchid", "touch_id", "localauthentication"]
        var output: [String: String] = [:]
        for (key, value) in settings {
            let lower = key.lowercased()
            if forbiddenFragments.contains(where: { lower.contains($0) }) { continue }
            output[DiagnosticsRedactor.clean(key)] = DiagnosticsRedactor.clean(value)
        }
        return output
    }

    private func aggregateErrorCounts(_ receipts: [ReceiptRedacted]) -> [String: Int] {
        var counts: [String: Int] = [:]
        for receipt in receipts {
            guard let errorCode = receipt.errorCode else { continue }
            counts[errorCode, default: 0] += 1
        }
        return counts
    }
}

private struct DiagnosticsSummary: Codable, Sendable {
    var appVersion: String
    var cliVersion: String
    var protocolVersion: Int
    var macOSVersion: String
    var databaseSchemaVersion: Int
    var exportedAt: String
    var settings: [String: String]
    var aggregateErrorCodeCounts: [String: Int]

    enum CodingKeys: String, CodingKey {
        case appVersion = "app_version"
        case cliVersion = "cli_version"
        case protocolVersion = "protocol_version"
        case macOSVersion = "macos_version"
        case databaseSchemaVersion = "database_schema_version"
        case exportedAt = "exported_at"
        case settings
        case aggregateErrorCodeCounts = "aggregate_error_code_counts"
    }
}

private struct ProfileRedacted: Codable, Sendable {
    var id: String
    var displayName: String
    var serviceType: String
    var baseHost: String
    var status: String
    var tokenVersion: Int
    var createdAt: String
    var updatedAt: String
    var lastUsedAt: String?

    init(profile: SecretProfile) {
        id = DiagnosticsRedactor.clean(profile.id)
        displayName = DiagnosticsRedactor.clean(profile.displayName)
        serviceType = DiagnosticsRedactor.clean(profile.serviceType.rawValue)
        baseHost = DiagnosticsRedactor.clean(profile.baseHost)
        status = DiagnosticsRedactor.clean(profile.status.rawValue)
        tokenVersion = profile.tokenVersion
        createdAt = DiagnosticsRedactor.clean(DateCoding.string(profile.createdAt))
        updatedAt = DiagnosticsRedactor.clean(DateCoding.string(profile.updatedAt))
        lastUsedAt = profile.lastUsedAt.map { DiagnosticsRedactor.clean(DateCoding.string($0)) }
    }

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case serviceType = "service_type"
        case baseHost = "base_host"
        case status
        case tokenVersion = "token_version"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
        case lastUsedAt = "last_used_at"
    }
}

private struct AgentRedacted: Codable, Sendable {
    var id: String
    var displayName: String
    var executablePath: String
    var signingStatus: String
    var bundleIdentifier: String?
    var teamIdentifier: String?
    var firstSeenAt: String
    var lastSeenAt: String

    init(agent: AgentProfile) {
        id = DiagnosticsRedactor.clean(agent.id)
        displayName = DiagnosticsRedactor.clean(agent.displayName)
        executablePath = DiagnosticsRedactor.clean(agent.executablePath)
        signingStatus = DiagnosticsRedactor.clean(agent.signingStatus.rawValue)
        bundleIdentifier = agent.bundleIdentifier.map(DiagnosticsRedactor.clean)
        teamIdentifier = agent.teamIdentifier.map(DiagnosticsRedactor.clean)
        firstSeenAt = DiagnosticsRedactor.clean(DateCoding.string(agent.firstSeenAt))
        lastSeenAt = DiagnosticsRedactor.clean(DateCoding.string(agent.lastSeenAt))
    }

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case executablePath = "executable_path"
        case signingStatus = "signing_status"
        case bundleIdentifier = "bundle_identifier"
        case teamIdentifier = "team_identifier"
        case firstSeenAt = "first_seen_at"
        case lastSeenAt = "last_seen_at"
    }
}

private struct ReceiptRedacted: Codable, Sendable {
    var id: String
    var occurredAt: String
    var source: String
    var agentID: String?
    var agentDisplayNameSnapshot: String?
    var agentExecutablePathSnapshot: String?
    var agentFingerprintHashSnapshot: String?
    var harnessName: String?
    var harnessSessionID: String?
    var requestedAt: String?
    var secretID: String?
    var secretDisplayNameSnapshot: String?
    var method: String?
    var baseHost: String?
    var exactPath: String?
    var requestBodySHA256: String?
    var purpose: String?
    var decision: String
    var approvalType: String?
    var resultStatus: Int?
    var errorCode: String?
    var requestBodyBytes: Int
    var responseBodyBytes: Int
    var redactionStatus: String
    var redactionApplied: Bool
    var redactionReplacements: Int
    var secretExposed: Bool
    var linkedRuleID: String?
    var identityMismatchDetected: Bool
    var inFlightBlockReason: String?
    var redirectCount: Int
    var finalHost: String?

    init(receipt: Receipt) {
        id = DiagnosticsRedactor.clean(receipt.id)
        occurredAt = DiagnosticsRedactor.clean(DateCoding.string(receipt.occurredAt))
        source = DiagnosticsRedactor.clean(receipt.source.rawValue)
        agentID = receipt.agentID.map(DiagnosticsRedactor.clean)
        agentDisplayNameSnapshot = receipt.agentDisplayNameSnapshot.map(DiagnosticsRedactor.clean)
        agentExecutablePathSnapshot = receipt.agentExecutablePathSnapshot.map(DiagnosticsRedactor.clean)
        agentFingerprintHashSnapshot = receipt.agentFingerprintHashSnapshot.map(DiagnosticsRedactor.clean)
        harnessName = receipt.harnessName.map(DiagnosticsRedactor.clean)
        harnessSessionID = receipt.harnessSessionID.map(DiagnosticsRedactor.clean)
        requestedAt = receipt.requestedAt.map { DiagnosticsRedactor.clean(DateCoding.string($0)) }
        secretID = receipt.secretID.map(DiagnosticsRedactor.clean)
        secretDisplayNameSnapshot = receipt.secretDisplayNameSnapshot.map(DiagnosticsRedactor.clean)
        method = receipt.method?.rawValue
        baseHost = receipt.baseHost.map(DiagnosticsRedactor.clean)
        exactPath = receipt.exactPath.map(DiagnosticsRedactor.clean)
        requestBodySHA256 = receipt.requestBodySHA256.map(DiagnosticsRedactor.clean)
        purpose = receipt.purpose.map(DiagnosticsRedactor.clean)
        decision = DiagnosticsRedactor.clean(receipt.decision.rawValue)
        approvalType = receipt.approvalType?.rawValue
        resultStatus = receipt.resultStatus
        errorCode = receipt.errorCode?.rawValue
        requestBodyBytes = receipt.requestBodyBytes
        responseBodyBytes = receipt.responseBodyBytes
        redactionStatus = DiagnosticsRedactor.clean(receipt.redactionStatus.rawValue)
        redactionApplied = receipt.redactionApplied
        redactionReplacements = receipt.redactionReplacements
        secretExposed = false
        linkedRuleID = receipt.linkedRuleID.map(DiagnosticsRedactor.clean)
        identityMismatchDetected = receipt.identityMismatchDetected
        inFlightBlockReason = receipt.inFlightBlockReason.map(DiagnosticsRedactor.clean)
        redirectCount = receipt.redirectCount
        finalHost = receipt.finalHost.map(DiagnosticsRedactor.clean)
    }

    enum CodingKeys: String, CodingKey {
        case id
        case occurredAt = "occurred_at"
        case source
        case agentID = "agent_id"
        case agentDisplayNameSnapshot = "agent_display_name_snapshot"
        case agentExecutablePathSnapshot = "agent_executable_path_snapshot"
        case agentFingerprintHashSnapshot = "agent_fingerprint_hash_snapshot"
        case harnessName = "harness_name"
        case harnessSessionID = "harness_session_id"
        case requestedAt = "requested_at"
        case secretID = "secret_id"
        case secretDisplayNameSnapshot = "secret_display_name_snapshot"
        case method
        case baseHost = "base_host"
        case exactPath = "exact_path"
        case requestBodySHA256 = "request_body_sha256"
        case purpose
        case decision
        case approvalType = "approval_type"
        case resultStatus = "result_status"
        case errorCode = "error_code"
        case requestBodyBytes = "request_body_bytes"
        case responseBodyBytes = "response_body_bytes"
        case redactionStatus = "redaction_status"
        case redactionApplied = "redaction_applied"
        case redactionReplacements = "redaction_replacements"
        case secretExposed = "secret_exposed"
        case linkedRuleID = "linked_rule_id"
        case identityMismatchDetected = "identity_mismatch_detected"
        case inFlightBlockReason = "in_flight_block_reason"
        case redirectCount = "redirect_count"
        case finalHost = "final_host"
    }
}

private enum DiagnosticsRedactor {
    private static let sensitiveKeyFragments = ["authorization", "cookie", "api_key", "apikey", "x-api-key", "token", "secret", "password", "passphrase", "keychain"]

    static func clean(_ value: String) -> String {
        var output = value
        output = replaceHeaderLikeSecrets(in: output)
        output = replaceLongHighEntropyRuns(in: output)
        return output
    }

    private static func replaceHeaderLikeSecrets(in value: String) -> String {
        var result = value
        for fragment in sensitiveKeyFragments {
            result = result.replacingOccurrences(of: "(?i)(\(NSRegularExpression.escapedPattern(for: fragment))\\s*[:=]\\s*)[^\\s,;}]+", with: "$1[REDACTED]", options: .regularExpression)
        }
        return result
    }

    private static func replaceLongHighEntropyRuns(in value: String) -> String {
        value.replacingOccurrences(of: "[A-Za-z0-9_\\-]{40,}", with: "[REDACTED]", options: .regularExpression)
    }
}

private extension JSONEncoder {
    static var sortedSingleLine: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}
