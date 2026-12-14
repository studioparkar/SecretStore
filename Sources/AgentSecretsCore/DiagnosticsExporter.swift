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

    public func export(
        to selectedURL: URL, metadataStore: MetadataStore = .shared, appVersion: String? = nil,
        now: Date = Date()
    ) async throws -> DiagnosticsExportResult {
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
            appVersion: Redactor.diagnosticVersion(
                appVersion ?? Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String
                    ?? "unknown"),
            cliVersion: Redactor.diagnosticVersion(AgentSecretsConstants.cliVersion),
            protocolVersion: AgentSecretsConstants.protocolVersion,
            macOSVersion: Redactor.sanitizeMetadata(
                ProcessInfo.processInfo.operatingSystemVersionString),
            databaseSchemaVersion: try await metadataStore.schemaVersion(),
            exportedAt: DateCoding.string(now),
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

        return DiagnosticsExportResult(
            directoryURL: exportURL,
            fileURLs: [diagnosticsURL, profilesURL, agentsURL, receiptsURL])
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
        // Settings is an open key/value store. Export only known preferences with valid values.
        settings.filter { key, value in
            switch key {
            case "global_paused", "onboarding_completed", "allow_profile_discovery_while_locked",
                "notify_on_locked_vault_attempt", "notify_on_rotation_overdue":
                return value == "true" || value == "false"
            case "lock_timeout_minutes":
                return ["5", "10", "30", "60"].contains(value)
            case "receipt_retention_days":
                return ["30", "90", "180", "365"].contains(value)
            case "receipt_max_rows":
                return ["1000", "10000", "50000"].contains(value)
            case "default_rotation_interval_days":
                let days = RotationReminderPolicy.defaultIntervalDays(fromStoredValue: value)
                return value == RotationReminderPolicy.storedSettingValue(for: days)
            default:
                return false
            }
        }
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

// Never export arbitrary labels, paths, hosts, or receipt snapshots. Even a short,
// unmarked credential in a legacy row cannot be recognized without opening the vault.
private struct ProfileRedacted: Codable, Sendable {
    var id: String
    var serviceType: String
    var status: String
    var tokenVersion: Int
    var createdAt: String
    var updatedAt: String
    var lastUsedAt: String?

    init(profile: SecretProfile) {
        id = Redactor.diagnosticID(profile.id)
        serviceType = profile.serviceType.rawValue
        status = profile.status.rawValue
        tokenVersion = profile.tokenVersion
        createdAt = DateCoding.string(profile.createdAt)
        updatedAt = DateCoding.string(profile.updatedAt)
        lastUsedAt = profile.lastUsedAt.map(DateCoding.string)
    }

    enum CodingKeys: String, CodingKey {
        case id
        case serviceType = "service_type"
        case status
        case tokenVersion = "token_version"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
        case lastUsedAt = "last_used_at"
    }
}

private struct AgentRedacted: Codable, Sendable {
    var id: String
    var signingStatus: String
    var firstSeenAt: String
    var lastSeenAt: String

    init(agent: AgentProfile) {
        id = Redactor.diagnosticID(agent.id)
        signingStatus = agent.signingStatus.rawValue
        firstSeenAt = DateCoding.string(agent.firstSeenAt)
        lastSeenAt = DateCoding.string(agent.lastSeenAt)
    }

    enum CodingKeys: String, CodingKey {
        case id
        case signingStatus = "signing_status"
        case firstSeenAt = "first_seen_at"
        case lastSeenAt = "last_seen_at"
    }
}

private struct ReceiptRedacted: Codable, Sendable {
    var id: String
    var occurredAt: String
    var source: String
    var agentID: String?
    var requestedAt: String?
    var secretID: String?
    var method: String?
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
    var redirectCount: Int

    init(receipt: Receipt) {
        id = Redactor.diagnosticID(receipt.id)
        occurredAt = DateCoding.string(receipt.occurredAt)
        source = receipt.source.rawValue
        agentID = receipt.agentID.map(Redactor.diagnosticID)
        requestedAt = receipt.requestedAt.map(DateCoding.string)
        secretID = receipt.secretID.map(Redactor.diagnosticID)
        method = receipt.method?.rawValue
        decision = receipt.decision.rawValue
        approvalType = receipt.approvalType?.rawValue
        resultStatus = receipt.resultStatus
        errorCode = receipt.errorCode?.rawValue
        requestBodyBytes = receipt.requestBodyBytes
        responseBodyBytes = receipt.responseBodyBytes
        redactionStatus = receipt.redactionStatus.rawValue
        redactionApplied = receipt.redactionApplied
        redactionReplacements = receipt.redactionReplacements
        secretExposed = receipt.secretExposed
        linkedRuleID = receipt.linkedRuleID.map(Redactor.diagnosticID)
        identityMismatchDetected = receipt.identityMismatchDetected
        redirectCount = receipt.redirectCount
    }

    enum CodingKeys: String, CodingKey {
        case id
        case occurredAt = "occurred_at"
        case source
        case agentID = "agent_id"
        case requestedAt = "requested_at"
        case secretID = "secret_id"
        case method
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
        case redirectCount = "redirect_count"
    }
}

extension Redactor {
    fileprivate static func diagnosticID(_ value: String) -> String {
        guard value.wholeMatch(of: /(?:sec|agt|rcp|rul|opr|sfl)_[0-9a-f]{16}/) != nil else {
            return replacement
        }
        return sanitizeMetadata(value)
    }

    fileprivate static func diagnosticVersion(_ value: String) -> String {
        guard value.wholeMatch(of: /[0-9]{1,5}(?:\.[0-9]{1,5}){0,2}/) != nil else {
            return "unknown"
        }
        return sanitizeMetadata(value)
    }
}

extension JSONEncoder {
    fileprivate static var sortedSingleLine: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}
