import Foundation

public enum SecretCustodyError: Error, Sendable, Equatable {
    case invalidSecretData
    case emptyDisplayName
}

extension SecretProfile {
    public func hasSameAuthentication(as other: SecretProfile) -> Bool {
        tokenVersion == other.tokenVersion && serviceType == other.serviceType
            && baseURL == other.baseURL && baseHost == other.baseHost
            && authType == other.authType && authHeaderName == other.authHeaderName
    }
}

extension SecureFileRecord {
    public func hasSameAuthentication(as other: SecureFileRecord) -> Bool {
        version == other.version && materialType == other.materialType
            && encryptedBlobPath == other.encryptedBlobPath && byteCount == other.byteCount
            && sha256 == other.sha256 && publicFingerprint == other.publicFingerprint
            && metadata == other.metadata
    }
}

public struct SecureFileStoredMaterialSnapshot: Sendable, Equatable {
    public var ciphertext: Data
    public var keyData: Data

    public init(ciphertext: Data, keyData: Data) {
        self.ciphertext = ciphertext
        self.keyData = keyData
    }
}

public protocol SecretProfileCustodyMetadata: Sendable {
    func loadSecretProfile(id: String) async throws -> SecretProfile?
    func saveSecretProfile(_ profile: SecretProfile) async throws
    func revokeSecretProfileRules(secretID: String, reason: String, at date: Date) async throws
    func storedAccessRule(id: String) async throws -> AccessRule?
    func revokeRulesForAgent(agentID: String, reason: String, at date: Date) async throws
    func revokeStoredAccessRule(id: String, reason: String, at date: Date) async throws
}

public protocol ProfileSecretCustody: Sendable {
    func loadProfileSecret(profileID: String) async throws -> Data
    func updateProfileSecret(_ secret: Data, profileID: String) async throws
    func saveProfileSecret(_ secret: Data, profileID: String) async throws
    func deleteProfileSecret(profileID: String) async throws
}

public protocol SecureFileCustodyMetadata: Sendable {
    func loadSecureFile(id: String) async throws -> SecureFileRecord?
    func saveSecureFile(_ file: SecureFileRecord) async throws
    func revokeSecureFileRules(secretFileID: String, reason: String, at date: Date) async throws
}

public protocol SecureFileStoredMaterialManaging: Sendable {
    func validatedSourcePlaintext(from sourceURL: URL) async throws -> Data
    func createMaterial(fileID: String, encryptedBlobPath: String, plaintext: Data) async throws
    func updateMaterial(fileID: String, encryptedBlobPath: String, plaintext: Data) async throws
    func snapshotMaterial(fileID: String, encryptedBlobPath: String) async throws
        -> SecureFileStoredMaterialSnapshot
    func restoreMaterial(
        fileID: String, encryptedBlobPath: String, snapshot: SecureFileStoredMaterialSnapshot)
        async throws
    func removeMaterial(fileID: String, encryptedBlobPath: String) async throws
    func loadStoredMaterial(fileID: String, encryptedBlobPath: String) async throws -> Data
}

public struct SecretCustodyMutations: Sendable {
    private let profileMetadata: any SecretProfileCustodyMetadata
    private let profileSecrets: any ProfileSecretCustody
    private let receiptAudit: ReceiptAudit
    private let secureFileMetadata: (any SecureFileCustodyMetadata)?
    private let secureFileMaterials: (any SecureFileStoredMaterialManaging)?

    public init(
        profileMetadata: any SecretProfileCustodyMetadata,
        profileSecrets: any ProfileSecretCustody,
        receiptAudit: ReceiptAudit,
        secureFileMetadata: (any SecureFileCustodyMetadata)? = nil,
        secureFileMaterials: (any SecureFileStoredMaterialManaging)? = nil
    ) {
        self.profileMetadata = profileMetadata
        self.profileSecrets = profileSecrets
        self.receiptAudit = receiptAudit
        self.secureFileMetadata = secureFileMetadata
        self.secureFileMaterials = secureFileMaterials
    }

    private static func normalizedSecret(_ data: Data) throws -> Data {
        guard let value = String(data: data, encoding: .utf8) else {
            throw SecretCustodyError.invalidSecretData
        }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.unicodeScalars.count >= 16 else { throw SecretCustodyError.invalidSecretData }
        return trimmed.utf8.count == data.count ? data : Data(trimmed.utf8)
    }

    public func createSecretProfile(_ profile: SecretProfile, secret: Data) async throws {
        let secret = try Self.normalizedSecret(secret)
        let release = try InFlightRegistry.shared.beginMutation(
            .tokenRotated, profileID: profile.id)
        defer { release() }
        guard try await profileMetadata.loadSecretProfile(id: profile.id) == nil else {
            throw AgentSecretsErrorCode.invalidRequest
        }
        try await profileSecrets.saveProfileSecret(secret, profileID: profile.id)
        do {
            try await profileMetadata.saveSecretProfile(profile)
        } catch {
            try await profileSecrets.deleteProfileSecret(profileID: profile.id)
            throw error
        }
    }

    public func rotateSecretProfileToken(profileID: String, newSecret: Data, now: Date = Date())
        async throws -> SecretProfile
    {
        try await updateProfile(profileID: profileID, edits: nil, newSecret: newSecret, now: now)
    }

    public func editSecretProfile(_ edits: SecretProfile, newSecret: Data?, now: Date = Date())
        async throws -> SecretProfile
    {
        try await updateProfile(profileID: edits.id, edits: edits, newSecret: newSecret, now: now)
    }

    private func updateProfile(
        profileID: String, edits: SecretProfile?, newSecret: Data?, now: Date
    ) async throws -> SecretProfile {
        let secret = try newSecret.map(Self.normalizedSecret)
        let release = try InFlightRegistry.shared.beginMutation(.tokenRotated, profileID: profileID)
        defer { release() }
        guard let previousProfile = try await profileMetadata.loadSecretProfile(id: profileID),
            previousProfile.status != .deleted
        else {
            throw MetadataStoreError.notFound
        }

        var updated = previousProfile
        if let edits {
            guard edits.tokenVersion == previousProfile.tokenVersion else {
                throw AgentSecretsErrorCode.invalidRequest
            }
            updated.displayName = edits.displayName
            updated.serviceType = edits.serviceType
            updated.baseURL = edits.baseURL
            updated.baseHost = edits.baseHost
            updated.authType = edits.authType
            updated.authHeaderName = edits.authHeaderName
        }
        updated.updatedAt = now
        guard let secret else {
            if !updated.hasSameAuthentication(as: previousProfile) {
                updated.tokenVersion += 1
                try await profileMetadata.revokeSecretProfileRules(
                    secretID: profileID, reason: "user_revoked", at: now)
                try await receiptAudit.recordProfileRulesRevoked(
                    profile: previousProfile, linkedRuleID: nil, requestedAt: now)
            }
            try await profileMetadata.saveSecretProfile(updated)
            return updated
        }

        let previousSecret = try await profileSecrets.loadProfileSecret(profileID: profileID)
        updated.tokenVersion += 1
        updated.lastRotatedAt = now
        updated.rotationSnoozedUntil = nil

        // If material restoration itself fails, never publish an active mismatched pair.
        var pending = updated
        pending.status = .disabled
        try await profileMetadata.saveSecretProfile(pending)
        var published = false

        do {
            try await profileSecrets.updateProfileSecret(secret, profileID: profileID)
            try await profileMetadata.revokeSecretProfileRules(
                secretID: profileID, reason: "token_rotated", at: now)
            if updated.status == .active {
                try await profileMetadata.saveSecretProfile(updated)
                published = true
            }
            try await receiptAudit.recordProfileTokenRotated(profile: updated, requestedAt: now)
            return updated
        } catch {
            if published { try await profileMetadata.saveSecretProfile(pending) }
            try await profileSecrets.updateProfileSecret(previousSecret, profileID: profileID)
            try await profileMetadata.saveSecretProfile(previousProfile)
            throw error
        }
    }

    public func deleteSecretProfile(profileID: String, now: Date = Date()) async throws {
        let release = try InFlightRegistry.shared.beginMutation(
            .profileDeleted, profileID: profileID)
        defer { release() }
        guard var profile = try await profileMetadata.loadSecretProfile(id: profileID),
            profile.status != .deleted
        else {
            throw MetadataStoreError.notFound
        }
        let previousSecret = try await profileSecrets.loadProfileSecret(profileID: profileID)
        let previousProfile = profile
        profile.status = .deleted
        profile.updatedAt = now

        try await profileMetadata.saveSecretProfile(profile)
        do {
            try await profileSecrets.deleteProfileSecret(profileID: profileID)
            try await profileMetadata.revokeSecretProfileRules(
                secretID: profileID, reason: "profile_deleted", at: now)
            try await receiptAudit.recordProfileDeleted(profile: profile, requestedAt: now)
        } catch {
            try await profileSecrets.saveProfileSecret(previousSecret, profileID: profileID)
            try await profileMetadata.saveSecretProfile(previousProfile)
            throw error
        }
    }

    public func revokeRulesForSecretProfile(
        _ profile: SecretProfile, reason: String = "user_revoked", now: Date = Date()
    ) async throws {
        try await profileMetadata.revokeSecretProfileRules(
            secretID: profile.id, reason: reason, at: now)
        try await receiptAudit.recordProfileRulesRevoked(
            profile: profile, linkedRuleID: nil, requestedAt: now)
    }

    public func revokeAccessRule(
        _ rule: AccessRule, reason: String = "user_revoked", now: Date = Date()
    ) async throws -> SecretProfile? {
        let profile = try await profileMetadata.loadSecretProfile(id: rule.secretID)
        try await profileMetadata.revokeStoredAccessRule(id: rule.id, reason: reason, at: now)
        try await receiptAudit.recordProfileRulesRevoked(
            profile: profile, fallbackSecretID: rule.secretID, linkedRuleID: rule.id,
            requestedAt: now)
        return profile
    }

    public func revokeRulesForAgent(
        _ agent: AgentProfile, reason: String = "agent_revoked", now: Date = Date()
    ) async throws {
        try await profileMetadata.revokeRulesForAgent(agentID: agent.id, reason: reason, at: now)
        try await receiptAudit.recordAgentRulesRevoked(agent: agent, requestedAt: now)
    }

    public func importSecureFile(
        from sourceURL: URL,
        displayName: String,
        materialType: SecretMaterialType,
        metadata fileMetadata: [String: String],
        rotationIntervalDays: Int?,
        now: Date = Date()
    ) async throws -> SecureFileRecord {
        let (_, materials) = try requireSecureFileDependencies()
        let plaintext = try await materials.validatedSourcePlaintext(from: sourceURL)
        return try await importSecureFile(
            plaintext: plaintext,
            displayName: displayName,
            materialType: materialType,
            metadata: fileMetadata,
            rotationIntervalDays: rotationIntervalDays,
            now: now
        )
    }

    public func importSecureFile(
        plaintext: Data,
        displayName: String,
        materialType: SecretMaterialType,
        metadata fileMetadata: [String: String],
        rotationIntervalDays: Int?,
        now: Date = Date()
    ) async throws -> SecureFileRecord {
        let (metadata, materials) = try requireSecureFileDependencies()
        let trimmedName = try normalizedDisplayName(displayName)
        guard plaintext.count <= AgentSecretsConstants.requestBodyLimit else {
            throw AgentSecretsErrorCode.requestTooLarge
        }
        try RotationReminderPolicy.validateIntervalDays(rotationIntervalDays)
        let inspected = try SecretMaterialInspector.inspect(
            data: plaintext, materialType: materialType, metadata: fileMetadata)

        let fileID = IDGenerator.make("sfl")
        let relativePath = "\(fileID).sealed"
        let record = SecureFileRecord(
            id: fileID,
            displayName: trimmedName,
            materialType: materialType,
            encryptedBlobPath: relativePath,
            byteCount: inspected.byteCount,
            sha256: inspected.sha256,
            publicFingerprint: inspected.publicFingerprint,
            metadata: inspected.metadata,
            version: 1,
            status: .active,
            createdAt: now,
            updatedAt: now,
            lastUsedAt: nil,
            rotationIntervalDays: rotationIntervalDays,
            lastRotatedAt: now,
            rotationSnoozedUntil: nil
        )

        let release = try InFlightRegistry.shared.beginMutation(.fileReplaced, fileID: fileID)
        defer { release() }
        try await materials.createMaterial(
            fileID: fileID, encryptedBlobPath: relativePath, plaintext: plaintext)
        var saved = false
        do {
            try await metadata.saveSecureFile(record)
            saved = true
            try await receiptAudit.recordSecureFileMutation(
                source: .secureFileImport, file: record, purpose: "Imported secure file",
                requestedAt: now)
            return record
        } catch {
            if saved {
                var deleted = record
                deleted.status = .deleted
                try await metadata.saveSecureFile(deleted)
            }
            try await materials.removeMaterial(fileID: fileID, encryptedBlobPath: relativePath)
            throw error
        }
    }

    public func replaceSecureFile(
        _ file: SecureFileRecord, from sourceURL: URL, metadata fileMetadata: [String: String],
        now: Date = Date()
    ) async throws -> SecureFileRecord {
        let (_, materials) = try requireSecureFileDependencies()
        let plaintext = try await materials.validatedSourcePlaintext(from: sourceURL)
        return try await replaceSecureFile(
            file, plaintext: plaintext, metadata: fileMetadata, now: now)
    }

    public func replaceSecureFile(
        _ file: SecureFileRecord, plaintext: Data, metadata fileMetadata: [String: String],
        now: Date = Date()
    ) async throws -> SecureFileRecord {
        let (metadata, materials) = try requireSecureFileDependencies()
        guard plaintext.count <= AgentSecretsConstants.requestBodyLimit else {
            throw AgentSecretsErrorCode.requestTooLarge
        }
        let release = try InFlightRegistry.shared.beginMutation(.fileReplaced, fileID: file.id)
        defer { release() }
        guard var existing = try await metadata.loadSecureFile(id: file.id),
            existing.status != .deleted
        else {
            throw AgentSecretsErrorCode.unknownSecureFile
        }
        let previousRecord = existing
        let inspected = try SecretMaterialInspector.inspect(
            data: plaintext, materialType: existing.materialType, metadata: fileMetadata)
        let previousSnapshot = try await materials.snapshotMaterial(
            fileID: existing.id, encryptedBlobPath: existing.encryptedBlobPath)

        existing.byteCount = inspected.byteCount
        existing.sha256 = inspected.sha256
        existing.publicFingerprint = inspected.publicFingerprint
        existing.metadata = inspected.metadata
        existing.version += 1
        existing.updatedAt = now
        existing.lastRotatedAt = now
        existing.rotationSnoozedUntil = nil

        var pending = existing
        pending.status = .disabled
        try await metadata.saveSecureFile(pending)
        var published = false
        do {
            try await materials.updateMaterial(
                fileID: existing.id, encryptedBlobPath: existing.encryptedBlobPath,
                plaintext: plaintext)
            try await metadata.revokeSecureFileRules(
                secretFileID: existing.id, reason: "secure_file_replaced", at: now)
            if existing.status == .active {
                try await metadata.saveSecureFile(existing)
                published = true
            }
            try await receiptAudit.recordSecureFileMutation(
                source: .secureFileReplace, file: existing,
                purpose: "Replaced secure file material", requestedAt: now)
            return existing
        } catch {
            if published { try await metadata.saveSecureFile(pending) }
            try await materials.restoreMaterial(
                fileID: previousRecord.id, encryptedBlobPath: previousRecord.encryptedBlobPath,
                snapshot: previousSnapshot)
            try await metadata.saveSecureFile(previousRecord)
            throw error
        }
    }

    public func updateSecureFileMetadata(
        fileID: String, displayName: String, metadata fileMetadata: [String: String],
        now: Date = Date()
    ) async throws -> SecureFileRecord {
        let (metadata, materials) = try requireSecureFileDependencies()
        let trimmedName = try normalizedDisplayName(displayName)
        let release = try InFlightRegistry.shared.beginMutation(.fileReplaced, fileID: fileID)
        defer { release() }
        guard var existing = try await metadata.loadSecureFile(id: fileID),
            existing.status != .deleted
        else {
            throw AgentSecretsErrorCode.unknownSecureFile
        }

        let plaintext = try await materials.loadStoredMaterial(
            fileID: existing.id, encryptedBlobPath: existing.encryptedBlobPath)
        let inspected = try SecretMaterialInspector.inspect(
            data: plaintext, materialType: existing.materialType, metadata: fileMetadata)
        guard inspected.sha256 == existing.sha256 else {
            throw AgentSecretsErrorCode.invalidSecretMaterial
        }
        let previousRecord = existing
        existing.displayName = trimmedName
        existing.byteCount = inspected.byteCount
        existing.publicFingerprint = inspected.publicFingerprint
        existing.metadata = inspected.metadata
        if !existing.hasSameAuthentication(as: previousRecord) {
            existing.version += 1
            try await metadata.revokeSecureFileRules(
                secretFileID: fileID, reason: "secure_file_metadata_changed", at: now)
        }
        existing.updatedAt = now

        try await metadata.saveSecureFile(existing)
        return existing
    }

    public func deleteSecureFile(
        _ file: SecureFileRecord, purpose: String = "Deleted secure file", now: Date = Date()
    ) async throws {
        let (metadata, materials) = try requireSecureFileDependencies()
        let release = try InFlightRegistry.shared.beginMutation(.secureFileDeleted, fileID: file.id)
        defer { release() }
        guard var existing = try await metadata.loadSecureFile(id: file.id),
            existing.status != .deleted
        else {
            throw AgentSecretsErrorCode.unknownSecureFile
        }
        let previousRecord = existing
        existing.status = .deleted
        existing.updatedAt = now

        try await metadata.saveSecureFile(existing)
        do {
            try await metadata.revokeSecureFileRules(
                secretFileID: existing.id, reason: "secure_file_deleted", at: now)
            try await receiptAudit.recordSecureFileMutation(
                source: .secureFileDelete, file: existing, purpose: purpose, requestedAt: now)
        } catch {
            try await metadata.saveSecureFile(previousRecord)
            throw error
        }
        // Only discard the material after the tombstone, revocation and receipt are durable.
        try? await materials.removeMaterial(
            fileID: existing.id, encryptedBlobPath: existing.encryptedBlobPath)
    }

    private func normalizedDisplayName(_ displayName: String) throws -> String {
        let trimmedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw SecretCustodyError.emptyDisplayName
        }
        return trimmedName
    }

    private func requireSecureFileDependencies() throws -> (
        any SecureFileCustodyMetadata, any SecureFileStoredMaterialManaging
    ) {
        guard let secureFileMetadata, let secureFileMaterials else {
            throw AgentSecretsErrorCode.internalError
        }
        return (secureFileMetadata, secureFileMaterials)
    }
}

extension MetadataStore: SecretProfileCustodyMetadata {
    public func loadSecretProfile(id: String) async throws -> SecretProfile? {
        try secretProfile(id: id)
    }

    public func saveSecretProfile(_ profile: SecretProfile) async throws {
        try upsertSecretProfile(profile)
    }

    public func revokeSecretProfileRules(secretID: String, reason: String, at date: Date)
        async throws
    {
        try revokeRulesForSecret(secretID: secretID, reason: reason, at: date)
    }

    public func storedAccessRule(id: String) async throws -> AccessRule? {
        try accessRule(id: id)
    }

    public func revokeStoredAccessRule(id: String, reason: String, at date: Date) async throws {
        try revokeAccessRule(id: id, reason: reason, at: date)
    }
}

extension MetadataStore: SecureFileCustodyMetadata {
    public func loadSecureFile(id: String) async throws -> SecureFileRecord? {
        try secureFile(id: id)
    }

    public func saveSecureFile(_ file: SecureFileRecord) async throws {
        try upsertSecureFile(file)
    }

    public func revokeSecureFileRules(secretFileID: String, reason: String, at date: Date)
        async throws
    {
        try revokeOperationRulesForSecureFile(secretFileID: secretFileID, reason: reason, at: date)
    }
}

extension SecureFileVault: SecureFileStoredMaterialManaging {}

extension KeychainStore: ProfileSecretCustody, AgentSecretsKeychainResetting {
    public func loadProfileSecret(profileID: String) async throws -> Data {
        try loadSecret(forProfileID: profileID)
    }

    public func updateProfileSecret(_ secret: Data, profileID: String) async throws {
        try updateSecret(secret, forProfileID: profileID)
    }

    public func saveProfileSecret(_ secret: Data, profileID: String) async throws {
        try saveSecret(secret, forProfileID: profileID)
    }

    public func deleteProfileSecret(profileID: String) async throws {
        try deleteSecret(forProfileID: profileID)
    }
}

public enum DefaultProfileSecretCustody {
    public static let shared: any ProfileSecretCustody = KeychainStore.shared
}
