import Foundation
import SQLite3
import Synchronization

public enum MetadataStoreError: Error, Sendable, Equatable {
    case sqlite(message: String)
    case notFound
    case invalidRow
}

extension MetadataStoreError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .sqlite(let message):
            return message
        case .notFound:
            return "The requested metadata record was not found."
        case .invalidRow:
            return "A stored metadata record could not be decoded."
        }
    }
}

/// The single vault's request lifetime boundary. No callback runs under the registry lock.
public final class InFlightRegistry: Sendable {
    public static let shared = InFlightRegistry()

    private typealias Cancellation = @Sendable () -> Void

    fileprivate struct Invalidation {
        let reason: InFlightBlockReason
        var agentFingerprintHash: String?
        var profileID: String?
        var fileID: String?
        var ruleID: String?
    }

    private struct Entry {
        let agentFingerprintHash: String
        let profileID: String?
        let fileID: String?
        var ruleID: String?
        var pendingRules: [String: InFlightBlockReason] = [:]
        var reason: InFlightBlockReason?
        var cancel: Cancellation?

        mutating func invalidate(_ event: Invalidation) -> Cancellation? {
            guard reason == nil,
                event.agentFingerprintHash == nil
                    || event.agentFingerprintHash == agentFingerprintHash,
                event.profileID == nil || event.profileID == profileID,
                event.fileID == nil || event.fileID == fileID
            else { return nil }
            if let id = event.ruleID, id != ruleID {
                // A revocation can race the return from an asynchronous exact-rule lookup.
                if ruleID == nil, pendingRules[id] == nil { pendingRules[id] = event.reason }
                return nil
            }
            reason = event.reason
            defer { cancel = nil }
            return cancel
        }
    }

    private enum Target: Hashable {
        case profile(String)
        case file(String)
    }

    private final class Mutation: Sendable {
        let reason: InFlightBlockReason
        init(_ reason: InFlightBlockReason) { self.reason = reason }
    }

    private struct State {
        var active: [ObjectIdentifier: Entry] = [:]
        var mutations: [Target: Mutation] = [:]

        mutating func invalidate(_ events: some Sequence<Invalidation>) -> [Cancellation] {
            var callbacks: [Cancellation] = []
            guard !active.isEmpty else { return callbacks }
            for event in events {
                for index in active.indices {
                    if let cancel = active.values[index].invalidate(event) {
                        callbacks.append(cancel)
                    }
                }
            }
            return callbacks
        }
    }

    private let state = Mutex(State())

    public init() {}

    public final class Attempt: Sendable {
        private let registry: InFlightRegistry
        private let finishedReason = Mutex<InFlightBlockReason?>(nil)

        fileprivate init(registry: InFlightRegistry) { self.registry = registry }

        deinit { finish() }

        public func link(ruleID: String?) {
            let cancel = registry.state.withLock { state -> Cancellation? in
                let key = ObjectIdentifier(self)
                guard let index = state.active.index(forKey: key) else { return nil }
                state.active.values[index].ruleID = ruleID
                let pending = ruleID.flatMap { state.active.values[index].pendingRules[$0] }
                state.active.values[index].pendingRules.removeAll()
                guard let pending else { return nil }
                return state.active.values[index].invalidate(Invalidation(reason: pending))
            }
            cancel?()
        }

        public func onCancel(_ cancel: (@Sendable () -> Void)?) {
            let (immediate, previous) = registry.state.withLock { state -> (Bool, Cancellation?) in
                guard let index = state.active.index(forKey: ObjectIdentifier(self)) else {
                    return (false, nil)
                }
                if state.active.values[index].reason != nil { return (true, nil) }
                let previous = state.active.values[index].cancel
                state.active.values[index].cancel = cancel
                return (false, previous)
            }
            // Releasing a captured task may itself reenter the registry.
            withExtendedLifetime(previous) {}
            if immediate { cancel?() }
        }

        public var reason: InFlightBlockReason? {
            registry.state.withLock { state in
                if let entry = state.active[ObjectIdentifier(self)] { return entry.reason }
                return finishedReason.withLock { $0 }
            }
        }

        @discardableResult
        public func finish() -> InFlightBlockReason? {
            let retired = registry.state.withLock { state in
                let entry = state.active.removeValue(forKey: ObjectIdentifier(self))
                if let reason = entry?.reason { finishedReason.withLock { $0 = reason } }
                return entry
            }
            if let retired { return retired.reason }
            return finishedReason.withLock { $0 }
        }
    }

    public func begin(agentFingerprintHash: String, profileID: String?, fileID: String?) -> Attempt
    {
        let attempt = Attempt(registry: self)
        state.withLock { state in
            let mutation =
                profileID.flatMap { state.mutations[.profile($0)] }
                ?? fileID.flatMap { state.mutations[.file($0)] }
            state.active[ObjectIdentifier(attempt)] = Entry(
                agentFingerprintHash: agentFingerprintHash, profileID: profileID, fileID: fileID,
                reason: mutation?.reason
            )
        }
        return attempt
    }

    public func invalidate(
        _ reason: InFlightBlockReason, agentFingerprintHash: String? = nil,
        profileID: String? = nil, fileID: String? = nil, ruleID: String? = nil
    ) {
        invalidate(
            CollectionOfOne(
                Invalidation(
                    reason: reason, agentFingerprintHash: agentFingerprintHash,
                    profileID: profileID, fileID: fileID, ruleID: ruleID
                )))
    }

    fileprivate func invalidate(_ events: some Sequence<Invalidation>) {
        let callbacks = state.withLock { $0.invalidate(events) }
        for cancel in callbacks { cancel() }
    }

    /// Keep the target closed across asynchronous custody writes, including rollback.
    public func beginMutation(
        _ reason: InFlightBlockReason, profileID: String? = nil, fileID: String? = nil
    ) throws -> @Sendable () -> Void {
        let target: Target
        switch (profileID, fileID) {
        case (let id?, nil): target = .profile(id)
        case (nil, let id?): target = .file(id)
        default: throw AgentSecretsErrorCode.internalError
        }
        let mutation = Mutation(reason)
        let callbacks = try state.withLock { state in
            guard state.mutations[target] == nil else { throw AgentSecretsErrorCode.internalError }
            state.mutations[target] = mutation
            return state.invalidate(
                CollectionOfOne(Invalidation(reason: reason, profileID: profileID, fileID: fileID)))
        }
        for cancel in callbacks { cancel() }
        return { [self] in
            state.withLock { state in
                if state.mutations[target] === mutation { state.mutations[target] = nil }
            }
        }
    }
}

public actor MetadataStore {
    public static let shared: MetadataStore = {
        do {
            return try MetadataStore()
        } catch {
            fatalError(
                "MetadataStore failed to initialize: \(error)\n\nCheck that ~/Library/Application Support/ is writable and has sufficient disk space."
            )
        }
    }()

    public static let schemaVersion = 5
    private let url: URL
    nonisolated(unsafe) private var db: OpaquePointer?

    public init(url: URL? = nil) throws {
        self.url = try url ?? AgentSecretsPaths.databaseURL()
        try AgentSecretsPaths.ensureAppSupport()

        var opened: OpaquePointer?
        if sqlite3_open_v2(
            self.url.path, &opened,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil) != SQLITE_OK
        {
            let message =
                opened.flatMap { sqlite3_errmsg($0).map(String.init(cString:)) }
                ?? "Unknown SQLite error."
            if let opened { sqlite3_close(opened) }
            throw MetadataStoreError.sqlite(message: message)
        }
        self.db = opened
        do {
            try Self.executeRaw("PRAGMA foreign_keys = ON", db: opened)
            try Self.executeRaw("PRAGMA journal_mode = WAL", db: opened)
            try Self.executeRaw("PRAGMA busy_timeout = 5000", db: opened)
            let version = try Self.scalarInt("PRAGMA user_version", db: opened)
            if version == 0 {
                try Self.executeRaw("BEGIN IMMEDIATE TRANSACTION", db: opened)
                do {
                    try Self.executeRaw(Self.schemaSQL, db: opened)
                    try Self.executeRaw("PRAGMA user_version = \(Self.schemaVersion)", db: opened)
                    try Self.executeRaw("COMMIT", db: opened)
                } catch {
                    try? Self.executeRaw("ROLLBACK", db: opened)
                    throw error
                }
            } else if version < Self.schemaVersion {
                try Self.executeRaw("BEGIN IMMEDIATE TRANSACTION", db: opened)
                do {
                    try Self.migrate(from: version, db: opened)
                    try Self.executeRaw("PRAGMA user_version = \(Self.schemaVersion)", db: opened)
                    try Self.executeRaw("COMMIT", db: opened)
                } catch {
                    try? Self.executeRaw("ROLLBACK", db: opened)
                    throw error
                }
            } else if version > Self.schemaVersion {
                throw MetadataStoreError.sqlite(
                    message:
                        "Database schema version \(version) is newer than supported version \(Self.schemaVersion)."
                )
            }
        } catch {
            sqlite3_close(opened)
            self.db = nil
            throw error
        }
    }

    deinit {
        if let db { sqlite3_close(db) }
    }

    public func close() {
        if let db { sqlite3_close(db) }
        db = nil
    }

    public func schemaVersion() throws -> Int {
        Int(try scalarInt("PRAGMA user_version"))
    }

    public func upsertSecretProfile(_ profile: SecretProfile) throws {
        try RotationReminderPolicy.validateIntervalDays(profile.rotationIntervalDays)
        let previous = try secretProfile(id: profile.id)
        try execute(
            """
            INSERT INTO secret_profiles (id, display_name, service_type, base_url, base_host, auth_type, auth_header_name, token_version, status, created_at, updated_at, last_used_at, rotation_interval_days, last_rotated_at, rotation_snoozed_until)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              display_name=excluded.display_name,
              service_type=excluded.service_type,
              base_url=excluded.base_url,
              base_host=excluded.base_host,
              auth_type=excluded.auth_type,
              auth_header_name=excluded.auth_header_name,
              token_version=excluded.token_version,
              status=excluded.status,
              updated_at=excluded.updated_at,
              last_used_at=excluded.last_used_at,
              rotation_interval_days=excluded.rotation_interval_days,
              last_rotated_at=excluded.last_rotated_at,
              rotation_snoozed_until=excluded.rotation_snoozed_until
            """,
            bind: { statement in
                bind(profile.id, at: 1, in: statement)
                bind(profile.displayName, at: 2, in: statement)
                bind(profile.serviceType.rawValue, at: 3, in: statement)
                bind(profile.baseURL, at: 4, in: statement)
                bind(profile.baseHost, at: 5, in: statement)
                bind(profile.authType.rawValue, at: 6, in: statement)
                bind(profile.authHeaderName, at: 7, in: statement)
                bind(profile.tokenVersion, at: 8, in: statement)
                bind(profile.status.rawValue, at: 9, in: statement)
                bind(DateCoding.string(profile.createdAt), at: 10, in: statement)
                bind(DateCoding.string(profile.updatedAt), at: 11, in: statement)
                bind(profile.lastUsedAt.map(DateCoding.string), at: 12, in: statement)
                bind(profile.rotationIntervalDays, at: 13, in: statement)
                bind(profile.lastRotatedAt.map(DateCoding.string), at: 14, in: statement)
                bind(profile.rotationSnoozedUntil.map(DateCoding.string), at: 15, in: statement)
            }
        )
        switch profile.status {
        case .deleted:
            InFlightRegistry.shared.invalidate(.profileDeleted, profileID: profile.id)
        case .disabled:
            InFlightRegistry.shared.invalidate(.profileDisabled, profileID: profile.id)
        case .active:
            if let previous, !previous.hasSameAuthentication(as: profile) {
                InFlightRegistry.shared.invalidate(.tokenRotated, profileID: profile.id)
            }
        }
    }

    public func secretProfile(id: String) throws -> SecretProfile? {
        try queryOne(
            "SELECT * FROM secret_profiles WHERE id = ?", bind: { bind(id, at: 1, in: $0) },
            mapSecretProfile)
    }

    public func listSecretProfiles(includeDeleted: Bool = false) throws -> [SecretProfile] {
        if includeDeleted {
            return try query(
                "SELECT * FROM secret_profiles ORDER BY display_name COLLATE NOCASE",
                map: mapSecretProfile)
        }
        return try query(
            "SELECT * FROM secret_profiles WHERE status != 'deleted' ORDER BY display_name COLLATE NOCASE",
            map: mapSecretProfile)
    }

    public func upsertSecureFile(_ file: SecureFileRecord) throws {
        try RotationReminderPolicy.validateIntervalDays(file.rotationIntervalDays)
        let previous = try secureFile(id: file.id)
        try execute(
            """
            INSERT INTO secret_files (id, display_name, material_type, encrypted_blob_path, byte_count, sha256, public_fingerprint, metadata_json, version, status, created_at, updated_at, last_used_at, rotation_interval_days, last_rotated_at, rotation_snoozed_until)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              display_name=excluded.display_name,
              material_type=excluded.material_type,
              encrypted_blob_path=excluded.encrypted_blob_path,
              byte_count=excluded.byte_count,
              sha256=excluded.sha256,
              public_fingerprint=excluded.public_fingerprint,
              metadata_json=excluded.metadata_json,
              version=excluded.version,
              status=excluded.status,
              updated_at=excluded.updated_at,
              last_used_at=excluded.last_used_at,
              rotation_interval_days=excluded.rotation_interval_days,
              last_rotated_at=excluded.last_rotated_at,
              rotation_snoozed_until=excluded.rotation_snoozed_until
            """,
            bind: { statement in bindSecureFile(file, statement) }
        )
        switch file.status {
        case .deleted:
            InFlightRegistry.shared.invalidate(.secureFileDeleted, fileID: file.id)
        case .disabled:
            InFlightRegistry.shared.invalidate(.secureFileDisabled, fileID: file.id)
        case .active:
            if let previous, !previous.hasSameAuthentication(as: file) {
                InFlightRegistry.shared.invalidate(.fileReplaced, fileID: file.id)
            }
        }
    }

    public func secureFile(id: String) throws -> SecureFileRecord? {
        try queryOne(
            "SELECT * FROM secret_files WHERE id = ?", bind: { bind(id, at: 1, in: $0) },
            mapSecureFile)
    }

    public func listSecureFiles(includeDeleted: Bool = false) throws -> [SecureFileRecord] {
        if includeDeleted {
            return try query(
                "SELECT * FROM secret_files ORDER BY display_name COLLATE NOCASE",
                map: mapSecureFile)
        }
        return try query(
            "SELECT * FROM secret_files WHERE status != 'deleted' ORDER BY display_name COLLATE NOCASE",
            map: mapSecureFile)
    }

    public func markSecureFileUsed(id: String, at date: Date = Date.now) throws {
        try execute("UPDATE secret_files SET last_used_at = ?, updated_at = ? WHERE id = ?") {
            statement in
            let encoded = DateCoding.string(date)
            bind(encoded, at: 1, in: statement)
            bind(encoded, at: 2, in: statement)
            bind(id, at: 3, in: statement)
        }
    }

    public func markSecretProfileUsed(id: String, at date: Date = Date()) throws {
        try execute("UPDATE secret_profiles SET last_used_at = ?, updated_at = ? WHERE id = ?") {
            statement in
            let encoded = DateCoding.string(date)
            bind(encoded, at: 1, in: statement)
            bind(encoded, at: 2, in: statement)
            bind(id, at: 3, in: statement)
        }
    }

    public func updateProfileRotationReminder(
        profileID: String, intervalDays: Int?, snoozedUntil: Date?, now: Date = Date()
    ) throws -> SecretProfile {
        try RotationReminderPolicy.validateIntervalDays(intervalDays)
        let persistedSnooze = intervalDays == nil ? nil : snoozedUntil
        try execute(
            """
            UPDATE secret_profiles
            SET rotation_interval_days = ?, rotation_snoozed_until = ?, updated_at = ?
            WHERE id = ? AND status != 'deleted'
            """,
            bind: { statement in
                bind(intervalDays, at: 1, in: statement)
                bind(persistedSnooze.map(DateCoding.string), at: 2, in: statement)
                bind(DateCoding.string(now), at: 3, in: statement)
                bind(profileID, at: 4, in: statement)
            }
        )
        guard let profile = try secretProfile(id: profileID), profile.status != .deleted else {
            throw MetadataStoreError.notFound
        }
        return profile
    }

    public func updateSecureFileRotationReminder(
        fileID: String, intervalDays: Int?, snoozedUntil: Date?, now: Date = Date.now
    ) throws -> SecureFileRecord {
        try RotationReminderPolicy.validateIntervalDays(intervalDays)
        let persistedSnooze = intervalDays == nil ? nil : snoozedUntil
        try execute(
            """
            UPDATE secret_files
            SET rotation_interval_days = ?, rotation_snoozed_until = ?, updated_at = ?
            WHERE id = ? AND status != 'deleted'
            """,
            bind: { statement in
                bind(intervalDays, at: 1, in: statement)
                bind(persistedSnooze.map(DateCoding.string), at: 2, in: statement)
                bind(DateCoding.string(now), at: 3, in: statement)
                bind(fileID, at: 4, in: statement)
            }
        )
        guard let file = try secureFile(id: fileID), file.status != .deleted else {
            throw MetadataStoreError.notFound
        }
        return file
    }

    // Keep observation and pause expiry on a single actor turn so neither can undo a newer pause.
    public func observeAgent(_ profile: AgentProfile) throws -> AgentProfile {
        guard var existing = try agentProfile(fingerprintHash: profile.fingerprintHash) else {
            try upsertAgentProfile(profile)
            return profile
        }
        if existing.displayName.isEmpty { existing.displayName = profile.displayName }
        existing.executablePath = profile.executablePath
        existing.signingStatus = profile.signingStatus
        existing.bundleIdentifier = profile.bundleIdentifier
        existing.teamIdentifier = profile.teamIdentifier
        existing.cdhash = profile.cdhash
        existing.executableSHA256 = profile.executableSHA256
        existing.lastSeenAt = Date()
        try writeAgentProfile(existing)
        return existing
    }

    public func isAgentPaused(fingerprintHash: String) throws -> Bool {
        guard let agent = try agentProfile(fingerprintHash: fingerprintHash) else { return false }
        guard let until = agent.pauseUntil else { return agent.paused }
        if until > Date() { return true }
        try setAgentPaused(id: agent.id, paused: false, pauseUntil: nil)
        return false
    }

    public func upsertAgentProfile(_ agent: AgentProfile) throws {
        let previous = try agentFingerprint(id: agent.id)
        try writeAgentProfile(agent)
        if let previous, previous != agent.fingerprintHash {
            InFlightRegistry.shared.invalidate(.agentPause, agentFingerprintHash: previous)
        }
        if agent.pauseUntil.map({ $0 > Date() }) ?? agent.paused {
            InFlightRegistry.shared.invalidate(
                .agentPause, agentFingerprintHash: agent.fingerprintHash)
        }
    }

    private func writeAgentProfile(_ agent: AgentProfile) throws {
        try execute(
            """
            INSERT INTO agent_profiles (id, display_name, executable_path, signing_status, bundle_identifier, team_identifier, cdhash, executable_sha256, fingerprint_hash, paused, pause_until, prompt_count_window_start, prompt_count, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              display_name=excluded.display_name,
              executable_path=excluded.executable_path,
              signing_status=excluded.signing_status,
              bundle_identifier=excluded.bundle_identifier,
              team_identifier=excluded.team_identifier,
              cdhash=excluded.cdhash,
              executable_sha256=excluded.executable_sha256,
              fingerprint_hash=excluded.fingerprint_hash,
              paused=excluded.paused,
              pause_until=excluded.pause_until,
              prompt_count_window_start=excluded.prompt_count_window_start,
              prompt_count=excluded.prompt_count,
              last_seen_at=excluded.last_seen_at
            """,
            bind: { statement in bindAgent(agent, statement) }
        )
    }

    private func agentFingerprint(id: String) throws -> String? {
        try queryOne(
            "SELECT fingerprint_hash FROM agent_profiles WHERE id = ?",
            bind: { bind(id, at: 1, in: $0) }
        ) {
            try requiredString($0, 0)
        }
    }

    public func agentProfile(id: String) throws -> AgentProfile? {
        try queryOne(
            "SELECT * FROM agent_profiles WHERE id = ?", bind: { bind(id, at: 1, in: $0) },
            mapAgentProfile)
    }

    public func agentProfile(fingerprintHash: String) throws -> AgentProfile? {
        try queryOne(
            "SELECT * FROM agent_profiles WHERE fingerprint_hash = ?",
            bind: { bind(fingerprintHash, at: 1, in: $0) }, mapAgentProfile)
    }

    public func listAgentProfiles() throws -> [AgentProfile] {
        try query("SELECT * FROM agent_profiles ORDER BY last_seen_at DESC", map: mapAgentProfile)
    }

    public func setAgentPaused(id: String, paused: Bool, pauseUntil: Date?) throws {
        let shouldPause = pauseUntil.map { $0 > Date() } ?? paused
        let fingerprint = shouldPause ? try agentFingerprint(id: id) : nil
        try execute("UPDATE agent_profiles SET paused = ?, pause_until = ? WHERE id = ?") {
            statement in
            bind(paused, at: 1, in: statement)
            bind(pauseUntil.map(DateCoding.string), at: 2, in: statement)
            bind(id, at: 3, in: statement)
        }
        if let fingerprint {
            InFlightRegistry.shared.invalidate(.agentPause, agentFingerprintHash: fingerprint)
        }
    }

    public func upsertAccessRule(_ rule: AccessRule) throws {
        let previous = try accessRule(id: rule.id)
        try execute(
            """
            INSERT INTO access_rules (id, agent_id, secret_id, method, base_host, exact_path, request_body_sha256, auth_type, token_version, scope, created_at, expires_at, revoked_at, revoked_reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              agent_id=excluded.agent_id,
              secret_id=excluded.secret_id,
              method=excluded.method,
              base_host=excluded.base_host,
              exact_path=excluded.exact_path,
              request_body_sha256=excluded.request_body_sha256,
              auth_type=excluded.auth_type,
              token_version=excluded.token_version,
              scope=excluded.scope,
              expires_at=excluded.expires_at,
              revoked_at=excluded.revoked_at,
              revoked_reason=excluded.revoked_reason
            """,
            bind: { statement in bindRule(rule, statement) }
        )
        if let previous, previous.revokedAt == nil,
            rule.revokedAt != nil || rule.agentID != previous.agentID
                || rule.secretID != previous.secretID || rule.method != previous.method
                || rule.exactPath != previous.exactPath || rule.baseHost != previous.baseHost
                || rule.requestBodySHA256 != previous.requestBodySHA256
                || rule.authType != previous.authType || rule.tokenVersion != previous.tokenVersion
                || rule.scope != previous.scope
                || rule.expiresAt.map(DateCoding.string)
                    != previous.expiresAt.map(DateCoding.string)
        {
            InFlightRegistry.shared.invalidate(
                .ruleRevoked, profileID: previous.secretID, ruleID: rule.id)
        }
    }

    public func accessRule(id: String) throws -> AccessRule? {
        try queryOne(
            "SELECT * FROM access_rules WHERE id = ?", bind: { bind(id, at: 1, in: $0) },
            mapAccessRule)
    }

    public func listAccessRules(
        agentID: String? = nil, secretID: String? = nil, includeRevoked: Bool = false
    ) throws -> [AccessRule] {
        var clauses: [String] = []
        var values: [String] = []
        if let agentID {
            clauses.append("agent_id = ?")
            values.append(agentID)
        }
        if let secretID {
            clauses.append("secret_id = ?")
            values.append(secretID)
        }
        if !includeRevoked { clauses.append("revoked_at IS NULL") }
        let whereSQL = clauses.isEmpty ? "" : " WHERE " + clauses.joined(separator: " AND ")
        return try query(
            "SELECT * FROM access_rules\(whereSQL) ORDER BY created_at DESC",
            bind: { statement in
                for (offset, value) in values.enumerated() {
                    bind(value, at: Int32(offset + 1), in: statement)
                }
            }, map: mapAccessRule)
    }

    public func revokeAccessRule(
        id: String, reason: String = "user_revoked", at date: Date = Date()
    ) throws {
        InFlightRegistry.shared.invalidate(
            try revoke(.access, matching: "id", id: id, reason: reason, at: date))
    }

    public func upsertOperationRule(_ rule: SecureFileOperationRule) throws {
        let previous = try operationRule(id: rule.id)
        try execute(
            """
            INSERT INTO operation_rules (id, agent_id, secret_file_id, material_type, operation_type, operation_descriptor_sha256, input_sha256, file_version, scope, created_at, expires_at, revoked_at, revoked_reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              agent_id=excluded.agent_id,
              secret_file_id=excluded.secret_file_id,
              material_type=excluded.material_type,
              operation_type=excluded.operation_type,
              operation_descriptor_sha256=excluded.operation_descriptor_sha256,
              input_sha256=excluded.input_sha256,
              file_version=excluded.file_version,
              scope=excluded.scope,
              expires_at=excluded.expires_at,
              revoked_at=excluded.revoked_at,
              revoked_reason=excluded.revoked_reason
            """,
            bind: { statement in bindOperationRule(rule, statement) }
        )
        if let previous, previous.revokedAt == nil,
            rule.revokedAt != nil || rule.agentID != previous.agentID
                || rule.secretFileID != previous.secretFileID
                || rule.materialType != previous.materialType
                || rule.operationType != previous.operationType
                || rule.operationDescriptorSHA256 != previous.operationDescriptorSHA256
                || rule.inputSHA256 != previous.inputSHA256
                || rule.fileVersion != previous.fileVersion || rule.scope != previous.scope
                || rule.expiresAt.map(DateCoding.string)
                    != previous.expiresAt.map(DateCoding.string)
        {
            InFlightRegistry.shared.invalidate(
                .ruleRevoked, fileID: previous.secretFileID, ruleID: rule.id)
        }
    }

    public func operationRule(id: String) throws -> SecureFileOperationRule? {
        try queryOne(
            "SELECT * FROM operation_rules WHERE id = ?", bind: { bind(id, at: 1, in: $0) },
            mapOperationRule)
    }

    public func listOperationRules(
        secretFileID: String? = nil, agentID: String? = nil, includeRevoked: Bool = false
    ) throws -> [SecureFileOperationRule] {
        var clauses: [String] = []
        var values: [String] = []
        if let secretFileID {
            clauses.append("secret_file_id = ?")
            values.append(secretFileID)
        }
        if let agentID {
            clauses.append("agent_id = ?")
            values.append(agentID)
        }
        if !includeRevoked { clauses.append("revoked_at IS NULL") }
        let whereSQL = clauses.isEmpty ? "" : " WHERE " + clauses.joined(separator: " AND ")
        return try query(
            "SELECT * FROM operation_rules\(whereSQL) ORDER BY created_at DESC",
            bind: { statement in
                for (offset, value) in values.enumerated() {
                    bind(value, at: Int32(offset + 1), in: statement)
                }
            }, map: mapOperationRule)
    }

    public func revokeOperationRulesForSecureFile(
        secretFileID: String, reason: String, at date: Date = Date.now
    ) throws {
        InFlightRegistry.shared.invalidate(
            try revoke(
                .operation, matching: "secret_file_id", id: secretFileID, reason: reason, at: date))
    }

    public func revokeOperationRule(
        id: String, reason: String = "user_revoked", at date: Date = Date.now
    ) throws {
        InFlightRegistry.shared.invalidate(
            try revoke(.operation, matching: "id", id: id, reason: reason, at: date))
    }

    public func revokeRulesForSecret(secretID: String, reason: String, at date: Date = Date())
        throws
    {
        InFlightRegistry.shared.invalidate(
            try revoke(.access, matching: "secret_id", id: secretID, reason: reason, at: date))
    }

    public func revokeRulesForAgent(agentID: String, reason: String, at date: Date) throws {
        try beginTransaction()
        do {
            var revoked = try revoke(
                .access, matching: "agent_id", id: agentID, reason: reason, at: date)
            revoked += try revoke(
                .operation, matching: "agent_id", id: agentID, reason: reason, at: date)
            try commitTransaction()
            InFlightRegistry.shared.invalidate(revoked)
        } catch {
            try? rollbackTransaction()
            throw error
        }
    }

    private enum RuleTable: String {
        case access = "access_rules"
        case operation = "operation_rules"

        var targetColumn: String { self == .access ? "secret_id" : "secret_file_id" }
    }

    private func revoke(
        _ table: RuleTable, matching column: String, id: String, reason: String, at date: Date
    ) throws -> [InFlightRegistry.Invalidation] {
        try query(
            """
            UPDATE \(table.rawValue) SET revoked_at = ?, revoked_reason = ?
            WHERE \(column) = ? AND revoked_at IS NULL RETURNING id, \(table.targetColumn)
            """,
            bind: { statement in
                bind(DateCoding.string(date), at: 1, in: statement)
                bind(reason, at: 2, in: statement)
                bind(id, at: 3, in: statement)
            }
        ) { statement in
            let target = try requiredString(statement, 1)
            return InFlightRegistry.Invalidation(
                reason: .ruleRevoked,
                profileID: table == .access ? target : nil,
                fileID: table == .operation ? target : nil,
                ruleID: try requiredString(statement, 0)
            )
        }
    }

    public func insertReceipt(_ receipt: Receipt) throws {
        try execute(
            """
            INSERT INTO receipts (id, occurred_at, source, agent_id, agent_display_name_snapshot, agent_executable_path_snapshot, agent_fingerprint_hash_snapshot, harness_name, harness_session_id, requested_at, secret_id, secret_display_name_snapshot, method, base_host, exact_path, request_body_sha256, purpose, decision, approval_type, result_status, error_code, request_body_bytes, response_body_bytes, redaction_status, redaction_applied, redaction_replacements, secret_exposed, linked_rule_id, identity_mismatch_detected, in_flight_block_reason, redirect_count, final_host, target_kind, secure_file_id, secure_file_display_name_snapshot, operation_type, operation_descriptor_sha256, operation_input_sha256, file_version, derived_credential_returned)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            bind: { statement in bindReceipt(receipt, statement) }
        )
    }

    public func markReceiptBlocked(id: String, reason: InFlightBlockReason) async throws {
        try correctReceipt(id: id, code: .blockedInFlight, blockReason: reason)
    }

    public func markReceiptFailed(id: String, code: AgentSecretsErrorCode) async throws {
        try correctReceipt(id: id, code: code, blockReason: nil)
    }

    private func correctReceipt(
        id: String, code: AgentSecretsErrorCode, blockReason: InFlightBlockReason?
    ) throws {
        let decision: Decision = blockReason == nil ? .failed : .blocked
        let redaction: RedactionStatus = code == .redactionFailed ? .failed : .notApplicable
        try execute(
            """
            UPDATE receipts SET decision = ?, result_status = NULL, error_code = ?,
                response_body_bytes = 0, redaction_status = ?, redaction_applied = 0,
                redaction_replacements = 0, in_flight_block_reason = ?, derived_credential_returned = 0
            WHERE id = ? AND (decision = 'allowed' OR (decision = 'failed' AND ?))
            """
        ) { statement in
            bind(decision.rawValue, at: 1, in: statement)
            bind(code.rawValue, at: 2, in: statement)
            bind(redaction.rawValue, at: 3, in: statement)
            bind(blockReason?.rawValue, at: 4, in: statement)
            bind(id, at: 5, in: statement)
            bind(blockReason != nil, at: 6, in: statement)
        }
        guard sqlite3_changes(db) == 1 else { throw MetadataStoreError.notFound }
    }

    public func receipt(id: String) throws -> Receipt? {
        try queryOne(
            "SELECT \(Self.receiptSelectColumns) FROM receipts WHERE id = ?",
            bind: { bind(id, at: 1, in: $0) }, mapReceipt)
    }

    public func listReceipts(limit: Int = 200, offset: Int = 0) throws -> [Receipt] {
        try query(
            "SELECT \(Self.receiptSelectColumns) FROM receipts ORDER BY occurred_at DESC LIMIT ? OFFSET ?",
            bind: { statement in
                bind(limit, at: 1, in: statement)
                bind(offset, at: 2, in: statement)
            }, map: mapReceipt)
    }

    public func setSetting(key: String, value: String, updatedAt: Date = Date()) throws {
        try execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at"
        ) { statement in
            bind(key, at: 1, in: statement)
            bind(value, at: 2, in: statement)
            bind(DateCoding.string(updatedAt), at: 3, in: statement)
        }
        if key == "global_paused", value == "true" {
            InFlightRegistry.shared.invalidate(.globalPause)
        }
    }

    public func setting(key: String) throws -> String? {
        try queryOne("SELECT value FROM settings WHERE key = ?", bind: { bind(key, at: 1, in: $0) })
        { statement in
            try requiredString(statement, 0)
        }
    }

    public func settings() throws -> [String: String] {
        var output: [String: String] = [:]
        try forEachRow("SELECT key, value FROM settings") { statement in
            guard let key = columnString(statement, 0), let value = columnString(statement, 1)
            else { throw MetadataStoreError.invalidRow }
            output[key] = value
        }
        return output
    }

    public func purgeReceipts(retentionDays: Int = 90, maxRows: Int = 10_000, now: Date = Date())
        throws
    {
        let allowedDays = [30, 90, 180, 365].contains(retentionDays) ? retentionDays : 90
        let allowedRows = [1_000, 10_000, 50_000].contains(maxRows) ? maxRows : 10_000
        let cutoff = now.addingTimeInterval(TimeInterval(-allowedDays * 24 * 60 * 60))
        try beginTransaction()
        do {
            try execute("DELETE FROM receipts WHERE occurred_at < ?") {
                bind(DateCoding.string(cutoff), at: 1, in: $0)
            }
            try execute(
                """
                DELETE FROM receipts WHERE id IN (
                  SELECT id FROM receipts ORDER BY occurred_at DESC LIMIT -1 OFFSET ?
                )
                """,
                bind: { bind(allowedRows, at: 1, in: $0) }
            )
            try commitTransaction()
        } catch {
            try? rollbackTransaction()
            throw error
        }
    }

    private func open() throws {
        guard db == nil else { return }
        if sqlite3_open_v2(
            url.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil)
            != SQLITE_OK
        {
            throw MetadataStoreError.sqlite(message: lastErrorMessage())
        }
        try executeRaw("PRAGMA foreign_keys = ON")
        try executeRaw("PRAGMA journal_mode = WAL")
        try executeRaw("PRAGMA busy_timeout = 5000")
    }

    private func migrate() throws {
        let version = try schemaVersion()
        if version == 0 {
            try beginTransaction()
            do {
                try executeRaw(Self.schemaSQL)
                try executeRaw("PRAGMA user_version = \(Self.schemaVersion)")
                try commitTransaction()
            } catch {
                try? rollbackTransaction()
                throw error
            }
        } else if version < Self.schemaVersion {
            try beginTransaction()
            do {
                try Self.migrate(from: Int64(version), db: db)
                try executeRaw("PRAGMA user_version = \(Self.schemaVersion)")
                try commitTransaction()
            } catch {
                try? rollbackTransaction()
                throw error
            }
        } else if version > Self.schemaVersion {
            throw MetadataStoreError.sqlite(
                message:
                    "Database schema version \(version) is newer than supported version \(Self.schemaVersion)."
            )
        }
    }

    private func beginTransaction() throws { try executeRaw("BEGIN IMMEDIATE TRANSACTION") }
    private func commitTransaction() throws { try executeRaw("COMMIT") }
    private func rollbackTransaction() throws { try executeRaw("ROLLBACK") }

    private func executeRaw(_ sql: String) throws {
        guard let db else { throw MetadataStoreError.sqlite(message: "Database is closed.") }
        var error: UnsafeMutablePointer<CChar>?
        if sqlite3_exec(db, sql, nil, nil, &error) != SQLITE_OK {
            let message = error.map { String(cString: $0) } ?? lastErrorMessage()
            sqlite3_free(error)
            throw MetadataStoreError.sqlite(message: message)
        }
    }

    private static func executeRaw(_ sql: String, db: OpaquePointer?) throws {
        var error: UnsafeMutablePointer<CChar>?
        if sqlite3_exec(db, sql, nil, nil, &error) != SQLITE_OK {
            let message =
                error.map { String(cString: $0) } ?? db.flatMap {
                    sqlite3_errmsg($0).map(String.init(cString:))
                } ?? "Unknown SQLite error."
            sqlite3_free(error)
            throw MetadataStoreError.sqlite(message: message)
        }
    }

    private static func migrate(from version: Int64, db: OpaquePointer?) throws {
        switch version {
        case 1:
            try executeRaw(
                "CREATE TABLE secret_files (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, material_type TEXT NOT NULL CHECK (material_type IN ('app_store_connect_p8', 'apns_p8', 'google_service_account_json', 'generic_pem_private_key')), encrypted_blob_path TEXT NOT NULL, byte_count INTEGER NOT NULL, sha256 TEXT NOT NULL, public_fingerprint TEXT, metadata_json TEXT NOT NULL DEFAULT '{}', version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'deleted')), created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_used_at TEXT)",
                db: db)
            try executeRaw(
                "CREATE TABLE operation_rules (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agent_profiles(id), secret_file_id TEXT NOT NULL REFERENCES secret_files(id), material_type TEXT NOT NULL CHECK (material_type IN ('app_store_connect_p8', 'apns_p8', 'google_service_account_json', 'generic_pem_private_key')), operation_type TEXT NOT NULL CHECK (operation_type IN ('app_store_connect_call', 'apns_request', 'google_service_account_call', 'public_fingerprint')), operation_descriptor_sha256 TEXT NOT NULL, input_sha256 TEXT, file_version INTEGER NOT NULL, scope TEXT NOT NULL CHECK (scope IN ('temporary_15m', 'persistent_exact')), created_at TEXT NOT NULL, expires_at TEXT, revoked_at TEXT, revoked_reason TEXT)",
                db: db)
            try executeRaw(
                "CREATE INDEX operation_rules_exact_lookup ON operation_rules(agent_id, secret_file_id, material_type, operation_type, operation_descriptor_sha256, input_sha256, file_version, revoked_at, expires_at)",
                db: db)
            try executeRaw(
                "CREATE TABLE receipts_v2 (id TEXT PRIMARY KEY, occurred_at TEXT NOT NULL, source TEXT NOT NULL CHECK (source IN ('agent_call', 'user_test', 'user_rotate', 'profile_delete', 'rule_revoke', 'secure_file_import', 'secure_file_replace', 'secure_file_delete', 'system_block')), agent_id TEXT, agent_display_name_snapshot TEXT, agent_executable_path_snapshot TEXT, agent_fingerprint_hash_snapshot TEXT, harness_name TEXT, harness_session_id TEXT, requested_at TEXT, secret_id TEXT, secret_display_name_snapshot TEXT, method TEXT, base_host TEXT, exact_path TEXT, request_body_sha256 TEXT, purpose TEXT, decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'blocked', 'failed')), approval_type TEXT, result_status INTEGER, error_code TEXT, request_body_bytes INTEGER NOT NULL DEFAULT 0, response_body_bytes INTEGER NOT NULL DEFAULT 0, redaction_status TEXT NOT NULL, redaction_applied INTEGER NOT NULL DEFAULT 0, redaction_replacements INTEGER NOT NULL DEFAULT 0, secret_exposed INTEGER NOT NULL DEFAULT 0, linked_rule_id TEXT, identity_mismatch_detected INTEGER NOT NULL DEFAULT 0, in_flight_block_reason TEXT, redirect_count INTEGER NOT NULL DEFAULT 0, final_host TEXT, target_kind TEXT NOT NULL DEFAULT 'profile', secure_file_id TEXT, secure_file_display_name_snapshot TEXT, operation_type TEXT, operation_descriptor_sha256 TEXT, operation_input_sha256 TEXT, file_version INTEGER, derived_credential_returned INTEGER NOT NULL DEFAULT 0)",
                db: db)
            try executeRaw(
                "INSERT INTO receipts_v2 (id, occurred_at, source, agent_id, secret_id, secret_display_name_snapshot, method, base_host, exact_path, request_body_sha256, purpose, decision, approval_type, result_status, error_code, request_body_bytes, response_body_bytes, redaction_status, redaction_applied, redaction_replacements, secret_exposed, linked_rule_id, identity_mismatch_detected, in_flight_block_reason, redirect_count, final_host, target_kind, secure_file_id, secure_file_display_name_snapshot, operation_type, operation_descriptor_sha256, operation_input_sha256, file_version, derived_credential_returned) SELECT id, occurred_at, source, agent_id, secret_id, secret_display_name_snapshot, method, base_host, exact_path, request_body_sha256, purpose, decision, approval_type, result_status, error_code, request_body_bytes, response_body_bytes, redaction_status, redaction_applied, redaction_replacements, secret_exposed, linked_rule_id, identity_mismatch_detected, in_flight_block_reason, redirect_count, final_host, 'profile', NULL, NULL, NULL, NULL, NULL, NULL, 0 FROM receipts",
                db: db)
            try executeRaw("DROP TABLE receipts", db: db)
            try executeRaw("ALTER TABLE receipts_v2 RENAME TO receipts", db: db)
            try finalizeReceiptsV3Migration(db: db)
            try migrateReceiptsSourceConstraintToV4(db: db)
            try migrateRotationReminderColumnsToV5(db: db)
        case 2:
            try migrateReceiptsToV3(db: db)
            try migrateReceiptsSourceConstraintToV4(db: db)
            try migrateRotationReminderColumnsToV5(db: db)
        case 3:
            try migrateReceiptsSourceConstraintToV4(db: db)
            try migrateRotationReminderColumnsToV5(db: db)
        case 4:
            try migrateRotationReminderColumnsToV5(db: db)
        default:
            throw MetadataStoreError.sqlite(
                message: "Unsupported migration path from schema version \(version).")
        }
    }

    private static func migrateReceiptsToV3(db: OpaquePointer?) throws {
        try executeRaw("ALTER TABLE receipts ADD COLUMN agent_display_name_snapshot TEXT", db: db)
        try executeRaw(
            "ALTER TABLE receipts ADD COLUMN agent_executable_path_snapshot TEXT", db: db)
        try executeRaw(
            "ALTER TABLE receipts ADD COLUMN agent_fingerprint_hash_snapshot TEXT", db: db)
        try executeRaw("ALTER TABLE receipts ADD COLUMN harness_name TEXT", db: db)
        try executeRaw("ALTER TABLE receipts ADD COLUMN harness_session_id TEXT", db: db)
        try executeRaw("ALTER TABLE receipts ADD COLUMN requested_at TEXT", db: db)
        try finalizeReceiptsV3Migration(db: db)
    }

    private static func migrateReceiptsSourceConstraintToV4(db: OpaquePointer?) throws {
        try executeRaw(createReceiptsTableSQL(named: "receipts_v4"), db: db)
        try executeRaw(
            "INSERT INTO receipts_v4 (\(receiptSelectColumns)) SELECT \(receiptSelectColumns) FROM receipts",
            db: db)
        try executeRaw("DROP TABLE receipts", db: db)
        try executeRaw("ALTER TABLE receipts_v4 RENAME TO receipts", db: db)
        try executeRaw("CREATE INDEX receipts_occurred_at ON receipts(occurred_at DESC)", db: db)
        try executeRaw(
            "CREATE INDEX receipts_request_context ON receipts(harness_name, harness_session_id, requested_at)",
            db: db)
    }

    private static func migrateRotationReminderColumnsToV5(db: OpaquePointer?) throws {
        try executeRaw(
            "ALTER TABLE secret_profiles ADD COLUMN rotation_interval_days INTEGER", db: db)
        try executeRaw("ALTER TABLE secret_profiles ADD COLUMN last_rotated_at TEXT", db: db)
        try executeRaw("ALTER TABLE secret_profiles ADD COLUMN rotation_snoozed_until TEXT", db: db)
        try executeRaw("ALTER TABLE secret_files ADD COLUMN rotation_interval_days INTEGER", db: db)
        try executeRaw("ALTER TABLE secret_files ADD COLUMN last_rotated_at TEXT", db: db)
        try executeRaw("ALTER TABLE secret_files ADD COLUMN rotation_snoozed_until TEXT", db: db)
        try executeRaw(
            "UPDATE secret_profiles SET rotation_interval_days = 90, last_rotated_at = updated_at WHERE status != 'deleted'",
            db: db)
        try executeRaw(
            "UPDATE secret_files SET rotation_interval_days = 90, last_rotated_at = updated_at WHERE status != 'deleted'",
            db: db)
    }
    private static func finalizeReceiptsV3Migration(db: OpaquePointer?) throws {
        try executeRaw(
            "UPDATE receipts SET requested_at = occurred_at WHERE requested_at IS NULL", db: db)
        try executeRaw(
            "CREATE INDEX receipts_request_context ON receipts(harness_name, harness_session_id, requested_at)",
            db: db)
    }

    private static func scalarInt(_ sql: String, db: OpaquePointer?) throws -> Int64 {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            let message =
                db.flatMap { sqlite3_errmsg($0).map(String.init(cString:)) }
                ?? "Unknown SQLite error."
            throw MetadataStoreError.sqlite(message: message)
        }
        defer { sqlite3_finalize(statement) }
        let status = sqlite3_step(statement)
        guard status == SQLITE_ROW else {
            let message =
                db.flatMap { sqlite3_errmsg($0).map(String.init(cString:)) }
                ?? "Unknown SQLite error."
            throw MetadataStoreError.sqlite(message: message)
        }
        return sqlite3_column_int64(statement, 0)
    }

    private func execute(_ sql: String, bind: (OpaquePointer?) throws -> Void = { _ in }) throws {
        let statement = try prepare(sql)
        defer { sqlite3_finalize(statement) }
        try bind(statement)
        guard sqlite3_step(statement) == SQLITE_DONE else {
            throw MetadataStoreError.sqlite(message: lastErrorMessage())
        }
    }

    private func query<T>(
        _ sql: String, bind: (OpaquePointer?) throws -> Void = { _ in },
        map: (OpaquePointer?) throws -> T
    ) throws -> [T] {
        let statement = try prepare(sql)
        defer { sqlite3_finalize(statement) }
        try bind(statement)
        var rows: [T] = []
        while true {
            let status = sqlite3_step(statement)
            if status == SQLITE_ROW {
                rows.append(try map(statement))
                continue
            }
            if status == SQLITE_DONE { return rows }
            throw MetadataStoreError.sqlite(message: lastErrorMessage())
        }
    }

    private func queryOne<T>(
        _ sql: String, bind: (OpaquePointer?) throws -> Void = { _ in },
        _ map: (OpaquePointer?) throws -> T
    ) throws -> T? {
        let statement = try prepare(sql)
        defer { sqlite3_finalize(statement) }
        try bind(statement)
        let status = sqlite3_step(statement)
        if status == SQLITE_DONE { return nil }
        guard status == SQLITE_ROW else {
            throw MetadataStoreError.sqlite(message: lastErrorMessage())
        }
        return try map(statement)
    }

    private func forEachRow(_ sql: String, body: (OpaquePointer?) throws -> Void) throws {
        _ = try query(
            sql,
            map: { statement in
                try body(statement)
                return true
            })
    }

    private func scalarInt(_ sql: String) throws -> Int64 {
        try queryOne(sql) { sqlite3_column_int64($0, 0) } ?? 0
    }

    private func prepare(_ sql: String) throws -> OpaquePointer? {
        guard let db else { throw MetadataStoreError.sqlite(message: "Database is closed.") }
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw MetadataStoreError.sqlite(message: lastErrorMessage())
        }
        return statement
    }

    private func lastErrorMessage() -> String {
        guard let db, let message = sqlite3_errmsg(db) else { return "Unknown SQLite error." }
        return String(cString: message)
    }

    private static func createReceiptsTableSQL(named tableName: String) -> String {
        """
        CREATE TABLE \(tableName) (
            id TEXT PRIMARY KEY,
            occurred_at TEXT NOT NULL,
            source TEXT NOT NULL CHECK (source IN ('agent_call', 'user_test', 'user_rotate', 'profile_delete', 'rule_revoke', 'secure_file_import', 'secure_file_replace', 'secure_file_delete', 'system_block')),
            agent_id TEXT,
            agent_display_name_snapshot TEXT,
            agent_executable_path_snapshot TEXT,
            agent_fingerprint_hash_snapshot TEXT,
            harness_name TEXT,
            harness_session_id TEXT,
            requested_at TEXT,
            secret_id TEXT,
            secret_display_name_snapshot TEXT,
            method TEXT,
            base_host TEXT,
            exact_path TEXT,
            request_body_sha256 TEXT,
            purpose TEXT,
            decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'blocked', 'failed')),
            approval_type TEXT,
            result_status INTEGER,
            error_code TEXT,
            request_body_bytes INTEGER NOT NULL DEFAULT 0,
            response_body_bytes INTEGER NOT NULL DEFAULT 0,
            redaction_status TEXT NOT NULL,
            redaction_applied INTEGER NOT NULL DEFAULT 0,
            redaction_replacements INTEGER NOT NULL DEFAULT 0,
            secret_exposed INTEGER NOT NULL DEFAULT 0,
            linked_rule_id TEXT,
            identity_mismatch_detected INTEGER NOT NULL DEFAULT 0,
            in_flight_block_reason TEXT,
            redirect_count INTEGER NOT NULL DEFAULT 0,
            final_host TEXT,
            target_kind TEXT NOT NULL DEFAULT 'profile' CHECK (target_kind IN ('profile', 'secure_file')),
            secure_file_id TEXT,
            secure_file_display_name_snapshot TEXT,
            operation_type TEXT,
            operation_descriptor_sha256 TEXT,
            operation_input_sha256 TEXT,
            file_version INTEGER,
            derived_credential_returned INTEGER NOT NULL DEFAULT 0
        )
        """
    }
    private static let schemaSQL = """
        CREATE TABLE secret_profiles (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, service_type TEXT NOT NULL CHECK (service_type IN ('generic_api', 'github_api')), base_url TEXT NOT NULL, base_host TEXT NOT NULL, auth_type TEXT NOT NULL CHECK (auth_type IN ('bearer', 'custom_header')), auth_header_name TEXT, token_version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'deleted')), created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_used_at TEXT, rotation_interval_days INTEGER, last_rotated_at TEXT, rotation_snoozed_until TEXT);
        CREATE TABLE secret_files (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, material_type TEXT NOT NULL CHECK (material_type IN ('app_store_connect_p8', 'apns_p8', 'google_service_account_json', 'generic_pem_private_key')), encrypted_blob_path TEXT NOT NULL, byte_count INTEGER NOT NULL, sha256 TEXT NOT NULL, public_fingerprint TEXT, metadata_json TEXT NOT NULL DEFAULT '{}', version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'deleted')), created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_used_at TEXT, rotation_interval_days INTEGER, last_rotated_at TEXT, rotation_snoozed_until TEXT);
        CREATE TABLE agent_profiles (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, executable_path TEXT NOT NULL, signing_status TEXT NOT NULL CHECK (signing_status IN ('signed', 'unsigned', 'changed', 'unknown')), bundle_identifier TEXT, team_identifier TEXT, cdhash TEXT, executable_sha256 TEXT, fingerprint_hash TEXT NOT NULL UNIQUE, paused INTEGER NOT NULL DEFAULT 0, pause_until TEXT, prompt_count_window_start TEXT, prompt_count INTEGER NOT NULL DEFAULT 0, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL);
        CREATE TABLE access_rules (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agent_profiles(id), secret_id TEXT NOT NULL REFERENCES secret_profiles(id), method TEXT NOT NULL, base_host TEXT NOT NULL, exact_path TEXT NOT NULL, request_body_sha256 TEXT, auth_type TEXT NOT NULL, token_version INTEGER NOT NULL, scope TEXT NOT NULL CHECK (scope IN ('temporary_15m', 'persistent_exact')), created_at TEXT NOT NULL, expires_at TEXT, revoked_at TEXT, revoked_reason TEXT CHECK (revoked_reason IN ('user_revoked', 'token_rotated', 'profile_deleted', 'agent_revoked')));
        CREATE TABLE operation_rules (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agent_profiles(id), secret_file_id TEXT NOT NULL REFERENCES secret_files(id), material_type TEXT NOT NULL CHECK (material_type IN ('app_store_connect_p8', 'apns_p8', 'google_service_account_json', 'generic_pem_private_key')), operation_type TEXT NOT NULL CHECK (operation_type IN ('app_store_connect_call', 'apns_request', 'google_service_account_call', 'public_fingerprint')), operation_descriptor_sha256 TEXT NOT NULL, input_sha256 TEXT, file_version INTEGER NOT NULL, scope TEXT NOT NULL CHECK (scope IN ('temporary_15m', 'persistent_exact')), created_at TEXT NOT NULL, expires_at TEXT, revoked_at TEXT, revoked_reason TEXT);
        CREATE TABLE receipts (id TEXT PRIMARY KEY, occurred_at TEXT NOT NULL, source TEXT NOT NULL CHECK (source IN ('agent_call', 'user_test', 'user_rotate', 'profile_delete', 'rule_revoke', 'secure_file_import', 'secure_file_replace', 'secure_file_delete', 'system_block')), agent_id TEXT, agent_display_name_snapshot TEXT, agent_executable_path_snapshot TEXT, agent_fingerprint_hash_snapshot TEXT, harness_name TEXT, harness_session_id TEXT, requested_at TEXT, secret_id TEXT, secret_display_name_snapshot TEXT, method TEXT, base_host TEXT, exact_path TEXT, request_body_sha256 TEXT, purpose TEXT, decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'blocked', 'failed')), approval_type TEXT, result_status INTEGER, error_code TEXT, request_body_bytes INTEGER NOT NULL DEFAULT 0, response_body_bytes INTEGER NOT NULL DEFAULT 0, redaction_status TEXT NOT NULL, redaction_applied INTEGER NOT NULL DEFAULT 0, redaction_replacements INTEGER NOT NULL DEFAULT 0, secret_exposed INTEGER NOT NULL DEFAULT 0, linked_rule_id TEXT, identity_mismatch_detected INTEGER NOT NULL DEFAULT 0, in_flight_block_reason TEXT, redirect_count INTEGER NOT NULL DEFAULT 0, final_host TEXT, target_kind TEXT NOT NULL DEFAULT 'profile', secure_file_id TEXT, secure_file_display_name_snapshot TEXT, operation_type TEXT, operation_descriptor_sha256 TEXT, operation_input_sha256 TEXT, file_version INTEGER, derived_credential_returned INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE INDEX access_rules_exact_lookup ON access_rules(agent_id, secret_id, method, base_host, exact_path, request_body_sha256, auth_type, token_version, revoked_at, expires_at);
        CREATE INDEX operation_rules_exact_lookup ON operation_rules(agent_id, secret_file_id, material_type, operation_type, operation_descriptor_sha256, input_sha256, file_version, revoked_at, expires_at);
        CREATE INDEX receipts_occurred_at ON receipts(occurred_at DESC);
        CREATE INDEX receipts_request_context ON receipts(harness_name, harness_session_id, requested_at);
        """

    private static let receiptSelectColumns =
        "id, occurred_at, source, agent_id, agent_display_name_snapshot, agent_executable_path_snapshot, agent_fingerprint_hash_snapshot, harness_name, harness_session_id, requested_at, secret_id, secret_display_name_snapshot, method, base_host, exact_path, request_body_sha256, purpose, decision, approval_type, result_status, error_code, request_body_bytes, response_body_bytes, redaction_status, redaction_applied, redaction_replacements, secret_exposed, linked_rule_id, identity_mismatch_detected, in_flight_block_reason, redirect_count, final_host, target_kind, secure_file_id, secure_file_display_name_snapshot, operation_type, operation_descriptor_sha256, operation_input_sha256, file_version, derived_credential_returned"
}

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

private func bind(_ value: String?, at index: Int32, in statement: OpaquePointer?) {
    if let value {
        sqlite3_bind_text(statement, index, value, -1, sqliteTransient)
    } else {
        sqlite3_bind_null(statement, index)
    }
}

private func bind(_ value: Int, at index: Int32, in statement: OpaquePointer?) {
    sqlite3_bind_int64(statement, index, sqlite3_int64(value))
}
private func bind(_ value: Int?, at index: Int32, in statement: OpaquePointer?) {
    if let value {
        bind(value, at: index, in: statement)
    } else {
        sqlite3_bind_null(statement, index)
    }
}
private func bind(_ value: Bool, at index: Int32, in statement: OpaquePointer?) {
    sqlite3_bind_int(statement, index, value ? 1 : 0)
}

private func columnString(_ statement: OpaquePointer?, _ index: Int32) -> String? {
    guard sqlite3_column_type(statement, index) != SQLITE_NULL,
        let cString = sqlite3_column_text(statement, index)
    else { return nil }
    return String(cString: cString)
}

private func columnDate(_ statement: OpaquePointer?, _ index: Int32) -> Date? {
    DateCoding.date(columnString(statement, index))
}
private func columnBool(_ statement: OpaquePointer?, _ index: Int32) -> Bool {
    sqlite3_column_int(statement, index) != 0
}
private func columnInt(_ statement: OpaquePointer?, _ index: Int32) -> Int {
    Int(sqlite3_column_int64(statement, index))
}

private func requiredString(_ statement: OpaquePointer?, _ index: Int32) throws -> String {
    guard let value = columnString(statement, index) else { throw MetadataStoreError.invalidRow }
    return value
}

private func requiredDate(_ statement: OpaquePointer?, _ index: Int32) throws -> Date {
    guard let value = columnDate(statement, index) else { throw MetadataStoreError.invalidRow }
    return value
}

private func mapSecretProfile(_ statement: OpaquePointer?) throws -> SecretProfile {
    guard
        let serviceType = ServiceType(rawValue: try requiredString(statement, 2)),
        let authType = AuthType(rawValue: try requiredString(statement, 5)),
        let status = ProfileStatus(rawValue: try requiredString(statement, 8))
    else { throw MetadataStoreError.invalidRow }
    return SecretProfile(
        id: try requiredString(statement, 0), displayName: try requiredString(statement, 1),
        serviceType: serviceType, baseURL: try requiredString(statement, 3),
        baseHost: try requiredString(statement, 4), authType: authType,
        authHeaderName: columnString(statement, 6), tokenVersion: columnInt(statement, 7),
        status: status, createdAt: try requiredDate(statement, 9),
        updatedAt: try requiredDate(statement, 10), lastUsedAt: columnDate(statement, 11),
        rotationIntervalDays: sqlite3_column_type(statement, 12) == SQLITE_NULL
            ? nil : columnInt(statement, 12), lastRotatedAt: columnDate(statement, 13),
        rotationSnoozedUntil: columnDate(statement, 14))
}

private func bindSecureFile(_ file: SecureFileRecord, _ statement: OpaquePointer?) {
    let metadataJSON =
        (try? String(data: JSONEncoder().encode(file.metadata), encoding: .utf8)) ?? "{}"
    bind(file.id, at: 1, in: statement)
    bind(file.displayName, at: 2, in: statement)
    bind(file.materialType.rawValue, at: 3, in: statement)
    bind(file.encryptedBlobPath, at: 4, in: statement)
    bind(file.byteCount, at: 5, in: statement)
    bind(file.sha256, at: 6, in: statement)
    bind(file.publicFingerprint, at: 7, in: statement)
    bind(metadataJSON, at: 8, in: statement)
    bind(file.version, at: 9, in: statement)
    bind(file.status.rawValue, at: 10, in: statement)
    bind(DateCoding.string(file.createdAt), at: 11, in: statement)
    bind(DateCoding.string(file.updatedAt), at: 12, in: statement)
    bind(file.lastUsedAt.map(DateCoding.string), at: 13, in: statement)
    bind(file.rotationIntervalDays, at: 14, in: statement)
    bind(file.lastRotatedAt.map(DateCoding.string), at: 15, in: statement)
    bind(file.rotationSnoozedUntil.map(DateCoding.string), at: 16, in: statement)
}

private func mapSecureFile(_ statement: OpaquePointer?) throws -> SecureFileRecord {
    guard let materialType = SecretMaterialType(rawValue: try requiredString(statement, 2)),
        let status = ProfileStatus(rawValue: try requiredString(statement, 9))
    else {
        throw MetadataStoreError.invalidRow
    }
    let metadataJSON = columnString(statement, 7) ?? "{}"
    let metadataData = Data(metadataJSON.utf8)
    let metadata = (try? JSONDecoder().decode([String: String].self, from: metadataData)) ?? [:]
    return SecureFileRecord(
        id: try requiredString(statement, 0),
        displayName: try requiredString(statement, 1),
        materialType: materialType,
        encryptedBlobPath: try requiredString(statement, 3),
        byteCount: columnInt(statement, 4),
        sha256: try requiredString(statement, 5),
        publicFingerprint: columnString(statement, 6),
        metadata: metadata,
        version: columnInt(statement, 8),
        status: status,
        createdAt: try requiredDate(statement, 10),
        updatedAt: try requiredDate(statement, 11),
        lastUsedAt: columnDate(statement, 12),
        rotationIntervalDays: sqlite3_column_type(statement, 13) == SQLITE_NULL
            ? nil : columnInt(statement, 13),
        lastRotatedAt: columnDate(statement, 14),
        rotationSnoozedUntil: columnDate(statement, 15)
    )
}

private func bindAgent(_ agent: AgentProfile, _ statement: OpaquePointer?) {
    bind(agent.id, at: 1, in: statement)
    bind(agent.displayName, at: 2, in: statement)
    bind(agent.executablePath, at: 3, in: statement)
    bind(agent.signingStatus.rawValue, at: 4, in: statement)
    bind(agent.bundleIdentifier, at: 5, in: statement)
    bind(agent.teamIdentifier, at: 6, in: statement)
    bind(agent.cdhash, at: 7, in: statement)
    bind(agent.executableSHA256, at: 8, in: statement)
    bind(agent.fingerprintHash, at: 9, in: statement)
    bind(agent.paused, at: 10, in: statement)
    bind(agent.pauseUntil.map(DateCoding.string), at: 11, in: statement)
    bind(agent.promptCountWindowStart.map(DateCoding.string), at: 12, in: statement)
    bind(agent.promptCount, at: 13, in: statement)
    bind(DateCoding.string(agent.firstSeenAt), at: 14, in: statement)
    bind(DateCoding.string(agent.lastSeenAt), at: 15, in: statement)
}

private func mapAgentProfile(_ statement: OpaquePointer?) throws -> AgentProfile {
    guard let signingStatus = SigningStatus(rawValue: try requiredString(statement, 3)) else {
        throw MetadataStoreError.invalidRow
    }
    return AgentProfile(
        id: try requiredString(statement, 0), displayName: try requiredString(statement, 1),
        executablePath: try requiredString(statement, 2), signingStatus: signingStatus,
        bundleIdentifier: columnString(statement, 4), teamIdentifier: columnString(statement, 5),
        cdhash: columnString(statement, 6), executableSHA256: columnString(statement, 7),
        fingerprintHash: try requiredString(statement, 8), paused: columnBool(statement, 9),
        pauseUntil: columnDate(statement, 10), promptCountWindowStart: columnDate(statement, 11),
        promptCount: columnInt(statement, 12), firstSeenAt: try requiredDate(statement, 13),
        lastSeenAt: try requiredDate(statement, 14))
}

private func bindRule(_ rule: AccessRule, _ statement: OpaquePointer?) {
    bind(rule.id, at: 1, in: statement)
    bind(rule.agentID, at: 2, in: statement)
    bind(rule.secretID, at: 3, in: statement)
    bind(rule.method.rawValue, at: 4, in: statement)
    bind(rule.baseHost, at: 5, in: statement)
    bind(rule.exactPath, at: 6, in: statement)
    bind(rule.requestBodySHA256, at: 7, in: statement)
    bind(rule.authType.rawValue, at: 8, in: statement)
    bind(rule.tokenVersion, at: 9, in: statement)
    bind(rule.scope.rawValue, at: 10, in: statement)
    bind(DateCoding.string(rule.createdAt), at: 11, in: statement)
    bind(rule.expiresAt.map(DateCoding.string), at: 12, in: statement)
    bind(rule.revokedAt.map(DateCoding.string), at: 13, in: statement)
    bind(rule.revokedReason, at: 14, in: statement)
}

private func mapAccessRule(_ statement: OpaquePointer?) throws -> AccessRule {
    guard let method = HTTPMethod(rawValue: try requiredString(statement, 3)),
        let authType = AuthType(rawValue: try requiredString(statement, 7)),
        let scope = RuleScope(rawValue: try requiredString(statement, 9))
    else { throw MetadataStoreError.invalidRow }
    return AccessRule(
        id: try requiredString(statement, 0), agentID: try requiredString(statement, 1),
        secretID: try requiredString(statement, 2), method: method,
        baseHost: try requiredString(statement, 4), exactPath: try requiredString(statement, 5),
        requestBodySHA256: columnString(statement, 6), authType: authType,
        tokenVersion: columnInt(statement, 8), scope: scope,
        createdAt: try requiredDate(statement, 10), expiresAt: columnDate(statement, 11),
        revokedAt: columnDate(statement, 12), revokedReason: columnString(statement, 13))
}

private func bindOperationRule(_ rule: SecureFileOperationRule, _ statement: OpaquePointer?) {
    bind(rule.id, at: 1, in: statement)
    bind(rule.agentID, at: 2, in: statement)
    bind(rule.secretFileID, at: 3, in: statement)
    bind(rule.materialType.rawValue, at: 4, in: statement)
    bind(rule.operationType.rawValue, at: 5, in: statement)
    bind(rule.operationDescriptorSHA256, at: 6, in: statement)
    bind(rule.inputSHA256, at: 7, in: statement)
    bind(rule.fileVersion, at: 8, in: statement)
    bind(rule.scope.rawValue, at: 9, in: statement)
    bind(DateCoding.string(rule.createdAt), at: 10, in: statement)
    bind(rule.expiresAt.map(DateCoding.string), at: 11, in: statement)
    bind(rule.revokedAt.map(DateCoding.string), at: 12, in: statement)
    bind(rule.revokedReason, at: 13, in: statement)
}

private func mapOperationRule(_ statement: OpaquePointer?) throws -> SecureFileOperationRule {
    guard let materialType = SecretMaterialType(rawValue: try requiredString(statement, 3)),
        let operationType = SecureFileOperationType(rawValue: try requiredString(statement, 4)),
        let scope = RuleScope(rawValue: try requiredString(statement, 8))
    else {
        throw MetadataStoreError.invalidRow
    }
    return SecureFileOperationRule(
        id: try requiredString(statement, 0),
        agentID: try requiredString(statement, 1),
        secretFileID: try requiredString(statement, 2),
        materialType: materialType,
        operationType: operationType,
        operationDescriptorSHA256: try requiredString(statement, 5),
        inputSHA256: columnString(statement, 6),
        fileVersion: columnInt(statement, 7),
        scope: scope,
        createdAt: try requiredDate(statement, 9),
        expiresAt: columnDate(statement, 10),
        revokedAt: columnDate(statement, 11),
        revokedReason: columnString(statement, 12)
    )
}

private func bindReceipt(_ receipt: Receipt, _ statement: OpaquePointer?) {
    bind(receipt.id, at: 1, in: statement)
    bind(DateCoding.string(receipt.occurredAt), at: 2, in: statement)
    bind(receipt.source.rawValue, at: 3, in: statement)
    bind(receipt.agentID, at: 4, in: statement)
    bind(receipt.agentDisplayNameSnapshot, at: 5, in: statement)
    bind(receipt.agentExecutablePathSnapshot, at: 6, in: statement)
    bind(receipt.agentFingerprintHashSnapshot, at: 7, in: statement)
    bind(receipt.harnessName, at: 8, in: statement)
    bind(receipt.harnessSessionID, at: 9, in: statement)
    bind(receipt.requestedAt.map(DateCoding.string), at: 10, in: statement)
    bind(receipt.secretID, at: 11, in: statement)
    bind(receipt.secretDisplayNameSnapshot, at: 12, in: statement)
    bind(receipt.method?.rawValue, at: 13, in: statement)
    bind(receipt.baseHost, at: 14, in: statement)
    bind(receipt.exactPath, at: 15, in: statement)
    bind(receipt.requestBodySHA256, at: 16, in: statement)
    bind(receipt.purpose, at: 17, in: statement)
    bind(receipt.decision.rawValue, at: 18, in: statement)
    bind(receipt.approvalType?.rawValue, at: 19, in: statement)
    bind(receipt.resultStatus, at: 20, in: statement)
    bind(receipt.errorCode?.rawValue, at: 21, in: statement)
    bind(receipt.requestBodyBytes, at: 22, in: statement)
    bind(receipt.responseBodyBytes, at: 23, in: statement)
    bind(receipt.redactionStatus.rawValue, at: 24, in: statement)
    bind(receipt.redactionApplied, at: 25, in: statement)
    bind(receipt.redactionReplacements, at: 26, in: statement)
    bind(receipt.secretExposed, at: 27, in: statement)
    bind(receipt.linkedRuleID, at: 28, in: statement)
    bind(receipt.identityMismatchDetected, at: 29, in: statement)
    bind(receipt.inFlightBlockReason, at: 30, in: statement)
    bind(receipt.redirectCount, at: 31, in: statement)
    bind(receipt.finalHost, at: 32, in: statement)
    bind(receipt.targetKind.rawValue, at: 33, in: statement)
    bind(receipt.secureFileID, at: 34, in: statement)
    bind(receipt.secureFileDisplayNameSnapshot, at: 35, in: statement)
    bind(receipt.operationType?.rawValue, at: 36, in: statement)
    bind(receipt.operationDescriptorSHA256, at: 37, in: statement)
    bind(receipt.operationInputSHA256, at: 38, in: statement)
    bind(receipt.fileVersion, at: 39, in: statement)
    bind(receipt.derivedCredentialReturned, at: 40, in: statement)
}

private func mapReceipt(_ statement: OpaquePointer?) throws -> Receipt {
    guard let source = ReceiptSource(rawValue: try requiredString(statement, 2)),
        let decision = Decision(rawValue: try requiredString(statement, 17)),
        let redactionStatus = RedactionStatus(rawValue: try requiredString(statement, 23)),
        let targetKind = SecureFileTargetKind(
            rawValue: columnString(statement, 32) ?? SecureFileTargetKind.profile.rawValue)
    else {
        throw MetadataStoreError.invalidRow
    }
    let method = columnString(statement, 12).flatMap(HTTPMethod.init(rawValue:))
    let approval = columnString(statement, 18).flatMap(ApprovalType.init(rawValue:))
    let error = columnString(statement, 20).flatMap(AgentSecretsErrorCode.init(rawValue:))
    let operationType = columnString(statement, 35).flatMap(SecureFileOperationType.init(rawValue:))
    return Receipt(
        id: try requiredString(statement, 0),
        occurredAt: try requiredDate(statement, 1),
        source: source,
        agentID: columnString(statement, 3),
        agentDisplayNameSnapshot: columnString(statement, 4),
        agentExecutablePathSnapshot: columnString(statement, 5),
        agentFingerprintHashSnapshot: columnString(statement, 6),
        harnessName: columnString(statement, 7),
        harnessSessionID: columnString(statement, 8),
        requestedAt: columnDate(statement, 9),
        secretID: columnString(statement, 10),
        secretDisplayNameSnapshot: columnString(statement, 11),
        method: method,
        baseHost: columnString(statement, 13),
        exactPath: columnString(statement, 14),
        requestBodySHA256: columnString(statement, 15),
        purpose: columnString(statement, 16),
        decision: decision,
        approvalType: approval,
        resultStatus: columnString(statement, 19).flatMap(Int.init),
        errorCode: error,
        requestBodyBytes: columnInt(statement, 21),
        responseBodyBytes: columnInt(statement, 22),
        redactionStatus: redactionStatus,
        redactionApplied: columnBool(statement, 24),
        redactionReplacements: columnInt(statement, 25),
        secretExposed: columnBool(statement, 26),
        linkedRuleID: columnString(statement, 27),
        identityMismatchDetected: columnBool(statement, 28),
        inFlightBlockReason: columnString(statement, 29),
        redirectCount: columnInt(statement, 30),
        finalHost: columnString(statement, 31),
        targetKind: targetKind,
        secureFileID: columnString(statement, 33),
        secureFileDisplayNameSnapshot: columnString(statement, 34),
        operationType: operationType,
        operationDescriptorSHA256: columnString(statement, 36),
        operationInputSHA256: columnString(statement, 37),
        fileVersion: sqlite3_column_type(statement, 38) == SQLITE_NULL
            ? nil : columnInt(statement, 38),
        derivedCredentialReturned: sqlite3_column_type(statement, 39) == SQLITE_NULL
            ? false : columnBool(statement, 39)
    )
}
