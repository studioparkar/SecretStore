import AgentSecretsCore
import Foundation

private struct RejectingCustodyReceiptWriter: ReceiptWriting {
    func markReceiptBlocked(id: String, reason: InFlightBlockReason) async throws {
        throw CheckFailure(description: "Cannot block an unwritten custody receipt")
    }

    func markReceiptFailed(id: String, code: AgentSecretsErrorCode) async throws {
        throw CheckFailure(description: "Cannot amend an unwritten custody receipt")
    }

    struct Rejected: Error {}

    func writeReceipt(_ receipt: Receipt) async throws {
        let expected: InFlightBlockReason
        switch receipt.source {
        case .userRotate: expected = .tokenRotated
        case .profileDelete: expected = .profileDeleted
        case .secureFileReplace: expected = .fileReplaced
        case .secureFileDelete: expected = .secureFileDeleted
        default: throw CheckFailure(description: "Unexpected receipt during custody rollback")
        }
        let attempt = InFlightRegistry.shared.begin(
            agentFingerprintHash: "during-write", profileID: receipt.secretID,
            fileID: receipt.secureFileID)
        try expect(attempt.finish() == expected, "Attempt admitted before custody audit completed")
        throw Rejected()
    }
}

extension AgentSecretsCoreChecks {
    static func checkSecretCustodyMutationModule() async throws {
        let root = try repositoryRoot()
        let metadataText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/MetadataStore.swift"),
            encoding: .utf8)
        let appModelText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/AppModel.swift"),
            encoding: .utf8)
        let vaultActionsText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/VaultActions.swift"),
            encoding: .utf8)
        let secureFileVaultText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsCore/SecureFileVault.swift"), encoding: .utf8)
        let custodyText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsCore/SecretCustodyMutations.swift"), encoding: .utf8)
        try expect(
            !metadataText.contains("KeychainStore"),
            "MetadataStore should not own Keychain custody workflows")
        try expect(
            !appModelText.contains("KeychainStore"),
            "AppModel should not own Keychain custody workflows")
        try expect(
            vaultActionsText.contains("SecretCustodyMutations"),
            "VaultActions should delegate custody sequencing to SecretCustodyMutations")
        try expect(
            !vaultActionsText.contains("metadata.revokeRulesForSecret"),
            "VaultActions should not revoke profile rules directly")
        try expect(
            !vaultActionsText.contains("metadata.revokeAccessRule"),
            "VaultActions should not revoke access rules directly")
        try expect(
            !vaultActionsText.contains("profileSecrets.saveProfileSecret"),
            "VaultActions should not create profile secrets directly")
        try expect(
            !vaultActionsText.contains("profileSecrets.deleteProfileSecret"),
            "VaultActions should not roll back profile secret creation directly")
        try expect(
            custodyText.contains("createSecretProfile("),
            "SecretCustodyMutations should own profile creation sequencing")
        try expect(
            !secureFileVaultText.contains("public func importFile("),
            "SecureFileVault should not own secure-file import sequencing")
        try expect(
            !secureFileVaultText.contains("public func replaceFile("),
            "SecureFileVault should not own secure-file replace sequencing")
        try expect(
            !secureFileVaultText.contains("public func updateMetadata("),
            "SecureFileVault should not own secure-file metadata-update sequencing")
        try expect(
            !secureFileVaultText.contains("public func softDelete("),
            "SecureFileVault should not own secure-file delete sequencing")
        try expect(
            custodyText.contains("importSecureFile("),
            "SecretCustodyMutations should own secure-file import sequencing")
        try expect(
            custodyText.contains("replaceSecureFile("),
            "SecretCustodyMutations should own secure-file replace sequencing")
        try expect(
            custodyText.contains("updateSecureFileMetadata("),
            "SecretCustodyMutations should own secure-file metadata-update sequencing")
        try expect(
            custodyText.contains("deleteSecureFile("),
            "SecretCustodyMutations should own secure-file delete sequencing")
        try expect(
            custodyText.contains("revokeRulesForSecretProfile("),
            "SecretCustodyMutations should own profile-rule revocation sequencing")
        try expect(
            custodyText.contains("revokeAccessRule("),
            "SecretCustodyMutations should own single access-rule revocation sequencing")
        try expect(
            custodyText.contains("revokeRulesForAgent("),
            "SecretCustodyMutations should own agent-rule revocation sequencing")

        let now = Date(timeIntervalSince1970: 1_850_000_000)
        let profile = SecretProfile(
            id: "sec_custody", displayName: "Custody", serviceType: .genericAPI,
            baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer,
            authHeaderName: nil, tokenVersion: 3)
        let oldSecret = Data("old_secret_value_12345".utf8)
        let newSecret = Data("new_secret_value_12345".utf8)

        let metadata = SecretProfileCustodyMetadataFake(profile: profile)
        let secrets = ProfileSecretCustodyFake(values: [profile.id: oldSecret])
        let receiptRuntime = CheckRuntime(profiles: [])
        let mutations = SecretCustodyMutations(
            profileMetadata: metadata, profileSecrets: secrets,
            receiptAudit: ReceiptAudit(writer: receiptRuntime))

        try await checkCustodySecretValidation(profile: profile, oldSecret: oldSecret)

        let createMetadata = SecretProfileCustodyMetadataFake(profile: nil)
        await createMetadata.setFailUpsert(true)
        let createSecrets = ProfileSecretCustodyFake(values: [:])
        let createMutations = SecretCustodyMutations(
            profileMetadata: createMetadata, profileSecrets: createSecrets,
            receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])))
        let createdProfile = SecretProfile(
            id: "sec_created", displayName: "Created", serviceType: .genericAPI,
            baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer,
            authHeaderName: nil)
        do {
            try await createMutations.createSecretProfile(createdProfile, secret: newSecret)
            throw CheckFailure(description: "Failing profile creation unexpectedly succeeded")
        } catch {
            let createdSecret = await createSecrets.value(for: createdProfile.id)
            try expect(
                createdSecret == nil,
                "Custody profile creation did not clean up the saved secret when metadata failed")
        }
        let profileRule = AccessRule(
            agentID: "agt_custody", secretID: profile.id, method: .GET, baseHost: profile.baseHost,
            exactPath: "/profile", requestBodySHA256: nil, authType: .bearer,
            tokenVersion: profile.tokenVersion, scope: .persistentExact)
        let otherRule = AccessRule(
            agentID: "agt_custody", secretID: profile.id, method: .POST, baseHost: profile.baseHost,
            exactPath: "/other", requestBodySHA256: nil, authType: .bearer,
            tokenVersion: profile.tokenVersion, scope: .temporary15m)
        let ruleMetadata = SecretProfileCustodyMetadataFake(
            profile: profile, accessRules: [profileRule, otherRule])
        let ruleReceipts = CheckRuntime(profiles: [])
        let ruleMutations = SecretCustodyMutations(
            profileMetadata: ruleMetadata, profileSecrets: secrets,
            receiptAudit: ReceiptAudit(writer: ruleReceipts))
        try await ruleMutations.revokeRulesForSecretProfile(
            profile, reason: "user_revoked", now: now)
        let revokedSecretCount = await ruleMetadata.secretRuleRevokeCount()
        try expect(
            revokedSecretCount == 1, "Custody profile-rule revoke did not revoke secret rules once")
        guard let secretRuleReceipt = await ruleReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody profile-rule revoke did not write a receipt")
        }
        try expect(
            secretRuleReceipt.linkedRuleID == nil && secretRuleReceipt.secretExposed == false,
            "Custody profile-rule revoke receipt was unsafe")

        let singleRuleMetadata = SecretProfileCustodyMetadataFake(
            profile: profile, accessRules: [profileRule])
        let singleRuleReceipts = CheckRuntime(profiles: [])
        let singleRuleMutations = SecretCustodyMutations(
            profileMetadata: singleRuleMetadata, profileSecrets: secrets,
            receiptAudit: ReceiptAudit(writer: singleRuleReceipts))
        let resolvedProfile = try await singleRuleMutations.revokeAccessRule(
            profileRule, reason: "user_revoked", now: now)
        try expect(
            resolvedProfile?.id == profile.id,
            "Custody single-rule revoke did not return the owning profile")
        let revokedRuleIDs = await singleRuleMetadata.revokedRuleIDs()
        try expect(
            revokedRuleIDs == [profileRule.id],
            "Custody single-rule revoke did not revoke the expected rule")
        guard let singleRuleReceipt = await singleRuleReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody single-rule revoke did not write a receipt")
        }
        try expect(
            singleRuleReceipt.linkedRuleID == profileRule.id
                && singleRuleReceipt.secretExposed == false,
            "Custody single-rule revoke receipt was unsafe")

        let agent = AgentProfile(
            id: "agt_custody", displayName: "Custody Agent", executablePath: "/bin/zsh",
            signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil,
            executableSHA256: "custody-agent", fingerprintHash: "custody-agent-fp",
            firstSeenAt: now, lastSeenAt: now)
        let agentRuleMetadata = SecretProfileCustodyMetadataFake(
            profile: profile, accessRules: [profileRule, otherRule])
        let agentRuleReceipts = CheckRuntime(profiles: [])
        let agentRuleMutations = SecretCustodyMutations(
            profileMetadata: agentRuleMetadata, profileSecrets: secrets,
            receiptAudit: ReceiptAudit(writer: agentRuleReceipts))
        try await agentRuleMutations.revokeRulesForAgent(agent, reason: "agent_revoked", now: now)
        let agentRevokedRuleIDs = await agentRuleMetadata.revokedRuleIDs()
        try expect(
            Set(agentRevokedRuleIDs) == Set([profileRule.id, otherRule.id]),
            "Custody agent-rule revoke did not revoke every active agent rule")
        guard let agentRuleReceipt = await agentRuleReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody agent-rule revoke did not write a receipt")
        }
        try expect(
            agentRuleReceipt.agentID == agent.id && agentRuleReceipt.secretExposed == false,
            "Custody agent-rule revoke receipt was unsafe")
        let rotated = try await mutations.rotateSecretProfileToken(
            profileID: profile.id, newSecret: newSecret, now: now)
        try expect(
            rotated.tokenVersion == profile.tokenVersion + 1,
            "Custody token rotation did not increment token version")
        let rotatedSecret = await secrets.value(for: profile.id)
        try expect(rotatedSecret == newSecret, "Custody token rotation did not update secret value")
        let successfulRevokeCount = await metadata.revokeCount()
        try expect(
            successfulRevokeCount == 1, "Custody token rotation did not revoke rules on success")
        guard let rotationReceipt = await receiptRuntime.lastReceipt() else {
            throw CheckFailure(description: "Custody token rotation did not write a receipt")
        }
        try expect(
            rotationReceipt.secretExposed == false && rotationReceipt.source == .userRotate,
            "Custody token rotation receipt was unsafe")

        let failingMetadata = SecretProfileCustodyMetadataFake(profile: profile)
        await failingMetadata.setFailUpsert(true)
        let failingSecrets = ProfileSecretCustodyFake(values: [profile.id: oldSecret])
        let failingMutations = SecretCustodyMutations(
            profileMetadata: failingMetadata, profileSecrets: failingSecrets,
            receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])))
        do {
            _ = try await failingMutations.rotateSecretProfileToken(
                profileID: profile.id, newSecret: newSecret, now: now)
            throw CheckFailure(description: "Failing metadata rotation unexpectedly succeeded")
        } catch {
            let failedSecret = await failingSecrets.value(for: profile.id)
            try expect(
                failedSecret == oldSecret,
                "Custody rotation did not preserve Keychain secret when metadata failed")
            let failedRevokeCount = await failingMetadata.revokeCount()
            try expect(
                failedRevokeCount == 0,
                "Custody rotation revoked rules after a failed metadata write")
        }

        let profileDeleteMetadata = SecretProfileCustodyMetadataFake(profile: profile)

        let genericPEM = try makeECP8PEM()
        let genericData = Data(genericPEM.utf8)
        let fileNow = now.addingTimeInterval(600)
        let existingFile = SecureFileRecord(
            id: "sfl_custody",
            displayName: "Custody File",
            materialType: .genericPEMPrivateKey,
            encryptedBlobPath: "sfl_custody.sealed",
            byteCount: genericData.count,
            sha256: Digest.sha256Hex(genericData),
            publicFingerprint: nil,
            metadata: [:],
            version: 1,
            status: .active,
            createdAt: fileNow,
            updatedAt: fileNow,
            lastUsedAt: nil,
            rotationIntervalDays: 30,
            lastRotatedAt: fileNow,
            rotationSnoozedUntil: nil
        )

        try await checkCustodyRollback(
            profile: profile, oldSecret: oldSecret, newSecret: newSecret, file: existingFile,
            plaintext: genericData, replacement: Data((try makeECP8PEM()).utf8))
        try await checkCustodyGrants(
            profile: profile, agent: agent, plaintext: genericData, now: now)

        let secureProfileMetadata = SecretProfileCustodyMetadataFake(profile: nil)
        let secureProfileSecrets = ProfileSecretCustodyFake(values: [:])
        let importMetadata = SecureFileCustodyMetadataFake(file: nil)
        await importMetadata.setFailSave(true)
        let importMaterials = SecureFileStoredMaterialFake(sourcePlaintext: genericData)
        let importMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])),
            secureFileMetadata: importMetadata,
            secureFileMaterials: importMaterials
        )
        do {
            _ = try await importMutations.importSecureFile(
                from: URL(fileURLWithPath: "/tmp/import.pem"), displayName: "Imported",
                materialType: .genericPEMPrivateKey, metadata: [:], rotationIntervalDays: 30,
                now: fileNow)
            throw CheckFailure(description: "Failing secure-file import unexpectedly succeeded")
        } catch {
            let hasStoredMaterial = await importMaterials.hasStoredMaterial()
            try expect(
                !hasStoredMaterial,
                "Custody import did not clean up stored material when metadata failed")
            let importRevokeCount = await importMetadata.revokeCount()
            try expect(
                importRevokeCount == 0,
                "Custody import should not revoke secure-file rules on failed save")
        }

        let replacementPEM = try makeECP8PEM()
        let replacementData = Data(replacementPEM.utf8)
        let replaceMetadata = SecureFileCustodyMetadataFake(file: existingFile)
        await replaceMetadata.setFailSave(true)
        let replaceMaterials = SecureFileStoredMaterialFake(
            sourcePlaintext: replacementData, storedPlaintext: genericData)
        let replaceMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])),
            secureFileMetadata: replaceMetadata,
            secureFileMaterials: replaceMaterials
        )
        do {
            _ = try await replaceMutations.replaceSecureFile(
                existingFile, from: URL(fileURLWithPath: "/tmp/replace.pem"), metadata: [:],
                now: fileNow.addingTimeInterval(60))
            throw CheckFailure(description: "Failing secure-file replace unexpectedly succeeded")
        } catch {
            let restoredPlaintext = await replaceMaterials.plaintext()
            try expect(
                restoredPlaintext == genericData,
                "Custody replace did not restore previous stored material when metadata failed")
            let restoredRecord = try await replaceMetadata.loadSecureFile(id: existingFile.id)
            try expect(
                restoredRecord?.version == existingFile.version,
                "Custody replace did not restore previous metadata when save failed")
            let replaceRevokeCount = await replaceMetadata.revokeCount()
            try expect(
                replaceRevokeCount == 0,
                "Custody replace should not revoke rules after a failed save")
        }

        let deleteMetadata = SecureFileCustodyMetadataFake(file: existingFile)
        let deleteMaterials = SecureFileStoredMaterialFake(
            sourcePlaintext: genericData, storedPlaintext: genericData)
        await deleteMaterials.setFailRemove(true)
        let deleteReceipts = CheckRuntime(profiles: [])
        let deleteMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: deleteReceipts),
            secureFileMetadata: deleteMetadata,
            secureFileMaterials: deleteMaterials
        )
        try await deleteMutations.deleteSecureFile(
            existingFile, purpose: "Deleted secure file", now: fileNow.addingTimeInterval(120))
        let deletedRecord = try await deleteMetadata.loadSecureFile(id: existingFile.id)
        try expect(
            deletedRecord?.status == .deleted,
            "Custody delete did not persist deleted status when material cleanup failed")
        guard let deleteReceipt = await deleteReceipts.lastReceipt() else {
            throw CheckFailure(
                description: "Custody delete did not write a secure-file deletion receipt")
        }
        try expect(
            deleteReceipt.source == .secureFileDelete && deleteReceipt.secretExposed == false,
            "Custody delete receipt was unsafe")
        await profileDeleteMetadata.setFailUpsert(true)
        let deleteSecrets = ProfileSecretCustodyFake(values: [profile.id: oldSecret])
        let profileDeleteMutations = SecretCustodyMutations(
            profileMetadata: profileDeleteMetadata, profileSecrets: deleteSecrets,
            receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])))
        do {
            try await profileDeleteMutations.deleteSecretProfile(profileID: profile.id, now: now)
            throw CheckFailure(description: "Failing metadata deletion unexpectedly succeeded")
        } catch {
            let restoredDeleteSecret = await deleteSecrets.value(for: profile.id)
            try expect(
                restoredDeleteSecret == oldSecret,
                "Custody deletion did not restore Keychain secret when metadata failed")
        }

        let droppedData = Data((try makeECP8PEM()).utf8)
        let decoySourceData = Data("decoy-source-must-not-be-used".utf8)
        let dropImportMetadata = SecureFileCustodyMetadataFake(file: nil)
        let dropImportMaterials = SecureFileStoredMaterialFake(sourcePlaintext: decoySourceData)
        let dropImportReceipts = CheckRuntime(profiles: [])
        let dropImportMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: dropImportReceipts),
            secureFileMetadata: dropImportMetadata,
            secureFileMaterials: dropImportMaterials
        )
        let importedRecord = try await dropImportMutations.importSecureFile(
            plaintext: droppedData, displayName: "Dropped", materialType: .genericPEMPrivateKey,
            metadata: [:], rotationIntervalDays: 30, now: fileNow)
        let importedStored = await dropImportMaterials.plaintext()
        try expect(
            importedStored == droppedData,
            "Custody data import must store the passed plaintext bytes")
        try expect(
            importedStored != decoySourceData,
            "Custody data import must not fall back to a source URL read")
        try expect(
            importedRecord.version == 1 && importedRecord.materialType == .genericPEMPrivateKey,
            "Custody data import should create a version-1 record")
        guard let dropImportReceipt = await dropImportReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody data import did not write a receipt")
        }
        try expect(
            dropImportReceipt.source == .secureFileImport
                && dropImportReceipt.secretExposed == false,
            "Custody data import receipt was unsafe")

        let dropReplaceData = Data((try makeECP8PEM()).utf8)
        let dropReplaceMetadata = SecureFileCustodyMetadataFake(file: existingFile)
        let dropReplaceMaterials = SecureFileStoredMaterialFake(
            sourcePlaintext: decoySourceData, storedPlaintext: genericData)
        let dropReplaceReceipts = CheckRuntime(profiles: [])
        let dropReplaceMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: dropReplaceReceipts),
            secureFileMetadata: dropReplaceMetadata,
            secureFileMaterials: dropReplaceMaterials
        )
        let replacedRecord = try await dropReplaceMutations.replaceSecureFile(
            existingFile, plaintext: dropReplaceData, metadata: [:],
            now: fileNow.addingTimeInterval(30))
        let replacedStored = await dropReplaceMaterials.plaintext()
        try expect(
            replacedStored == dropReplaceData,
            "Custody data replace must store the passed plaintext bytes")
        try expect(
            replacedStored != decoySourceData,
            "Custody data replace must not fall back to a source URL read")
        try expect(
            replacedRecord.version == existingFile.version + 1,
            "Custody data replace should increment the record version")
        let dropReplaceRevokeCount = await dropReplaceMetadata.revokeCount()
        try expect(
            dropReplaceRevokeCount == 1, "Custody data replace should revoke prior operation rules")
        guard let dropReplaceReceipt = await dropReplaceReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody data replace did not write a receipt")
        }
        try expect(
            dropReplaceReceipt.source == .secureFileReplace
                && dropReplaceReceipt.secretExposed == false,
            "Custody data replace receipt was unsafe")
    }

    private static func checkCustodySecretValidation(profile: SecretProfile, oldSecret: Data)
        async throws
    {
        let metadata = SecretProfileCustodyMetadataFake(profile: nil)
        let secrets = ProfileSecretCustodyFake(values: [:])
        let mutations = SecretCustodyMutations(
            profileMetadata: metadata, profileSecrets: secrets,
            receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])))
        let invalid = [
            Data(("  " + String(repeating: "é", count: 15) + "\n").utf8),
            Data(repeating: 0xff, count: 16),
        ]
        for input in invalid {
            do {
                try await mutations.createSecretProfile(profile, secret: input)
                throw CheckFailure(description: "Custody accepted a short or malformed token")
            } catch SecretCustodyError.invalidSecretData {}
        }
        let missing = await secrets.value(for: profile.id)
        try expect(missing == nil, "Rejected creation left a credential behind")
        try await mutations.createSecretProfile(profile, secret: oldSecret)
        for input in invalid {
            do {
                _ = try await mutations.rotateSecretProfileToken(
                    profileID: profile.id, newSecret: input)
                throw CheckFailure(description: "Custody rotated to a short or malformed token")
            } catch SecretCustodyError.invalidSecretData {}
        }
        let retained = await secrets.value(for: profile.id)
        let unchanged = try await metadata.loadSecretProfile(id: profile.id)
        try expect(
            retained == oldSecret && unchanged == profile, "Rejected rotation changed custody")
        let boundary = String(repeating: "e\u{301}", count: 8)
        _ = try await mutations.rotateSecretProfileToken(
            profileID: profile.id, newSecret: Data(" \(boundary)\n".utf8))
        let stored = await secrets.value(for: profile.id)
        try expect(
            stored == Data(boundary.utf8), "Custody did not preserve the trimmed 16-scalar token")
    }

    private static func checkCustodyRollback(
        profile: SecretProfile, oldSecret: Data, newSecret: Data, file: SecureFileRecord,
        plaintext: Data, replacement: Data
    ) async throws {
        let profileMetadata = SecretProfileCustodyMetadataFake(profile: profile)
        let secrets = ProfileSecretCustodyFake(values: [profile.id: oldSecret])
        let fileMetadata = SecureFileCustodyMetadataFake(file: file)
        let materials = SecureFileStoredMaterialFake(
            sourcePlaintext: replacement, storedPlaintext: plaintext)
        let mutations = SecretCustodyMutations(
            profileMetadata: profileMetadata, profileSecrets: secrets,
            receiptAudit: ReceiptAudit(writer: RejectingCustodyReceiptWriter()),
            secureFileMetadata: fileMetadata, secureFileMaterials: materials)
        for reason in [
            InFlightBlockReason.tokenRotated, .profileDeleted, .fileReplaced, .secureFileDeleted,
        ] {
            let isProfile = reason == .tokenRotated || reason == .profileDeleted
            func attempt() -> InFlightRegistry.Attempt {
                InFlightRegistry.shared.begin(
                    agentFingerprintHash: "rollback", profileID: isProfile ? profile.id : nil,
                    fileID: isProfile ? nil : file.id)
            }
            let active = attempt()
            do {
                switch reason {
                case .tokenRotated:
                    var edited = profile
                    edited.baseURL = "https://api.example.com:8443"
                    _ = try await mutations.editSecretProfile(edited, newSecret: newSecret)
                case .profileDeleted:
                    try await mutations.deleteSecretProfile(profileID: profile.id)
                case .fileReplaced:
                    _ = try await mutations.replaceSecureFile(
                        file, plaintext: replacement, metadata: [:])
                case .secureFileDeleted:
                    try await mutations.deleteSecureFile(file)
                default: throw CheckFailure(description: "Unexpected custody rollback case")
                }
                throw CheckFailure(description: "Mutation succeeded without an audit receipt")
            } catch is RejectingCustodyReceiptWriter.Rejected {}
            try expect(active.finish() == reason, "Rollback revived an invalidated attempt")
            try expect(attempt().finish() == nil, "Rollback left the target blocked")
            let restoredProfile = try await profileMetadata.loadSecretProfile(id: profile.id)
            let restoredSecret = await secrets.value(for: profile.id)
            let restoredFile = try await fileMetadata.loadSecureFile(id: file.id)
            let restoredMaterial = await materials.plaintext()
            try expect(
                restoredProfile == profile && restoredSecret == oldSecret,
                "Rollback left a mismatched token and endpoint")
            try expect(
                restoredFile == file && restoredMaterial == plaintext,
                "Rollback left a mismatched file and version")
        }
    }

    private static func checkCustodyGrants(
        profile: SecretProfile, agent: AgentProfile, plaintext: Data, now: Date
    ) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(
            UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try MetadataStore(url: root.appendingPathComponent("metadata.sqlite"))
        let mutations = SecretCustodyMutations(
            profileMetadata: store, profileSecrets: ProfileSecretCustodyFake(values: [:]),
            receiptAudit: ReceiptAudit(writer: store), secureFileMetadata: store,
            secureFileMaterials: SecureFileStoredMaterialFake(sourcePlaintext: plaintext))
        try await store.upsertAgentProfile(agent)
        var edited = profile
        edited.authType = .customHeader
        edited.authHeaderName = "X-Custom-Auth"
        try await store.upsertSecretProfile(edited)
        func grant(_ profile: SecretProfile) async throws -> AccessRule {
            let rule = AccessRule(
                agentID: agent.id, secretID: profile.id, method: .GET, baseHost: profile.baseHost,
                exactPath: "/profile", requestBodySHA256: nil, authType: profile.authType,
                tokenVersion: profile.tokenVersion, scope: .persistentExact)
            try await store.upsertAccessRule(rule)
            return rule
        }
        let headerGrant = try await grant(edited)
        edited.authHeaderName = "X-New-Auth"
        edited = try await mutations.editSecretProfile(edited, newSecret: nil, now: now)
        let oldHeader = try await store.accessRule(id: headerGrant.id)
        try expect(
            oldHeader?.revokedAt != nil && edited.tokenVersion == profile.tokenVersion + 1,
            "Header change retained an exact grant")
        let portGrant = try await grant(edited)
        edited.baseURL = "https://api.example.com:8443"
        edited = try await mutations.editSecretProfile(edited, newSecret: nil, now: now)
        let oldPort = try await store.accessRule(id: portGrant.id)
        try expect(
            oldPort?.revokedAt != nil && edited.tokenVersion == profile.tokenVersion + 2,
            "Port change retained an exact grant")

        let identity = ["key_id": "CHECKASC01", "issuer_id": UUID().uuidString]
        let file = try await mutations.importSecureFile(
            plaintext: plaintext, displayName: "ASC", materialType: .appStoreConnectP8,
            metadata: identity, rotationIntervalDays: 30, now: now)
        func grantOperation(_ file: SecureFileRecord) async throws -> SecureFileOperationRule {
            let rule = SecureFileOperationRule(
                agentID: agent.id, secretFileID: file.id, materialType: file.materialType,
                operationType: .appStoreConnectCall, operationDescriptorSHA256: "descriptor",
                inputSHA256: nil, fileVersion: file.version, scope: .persistentExact)
            try await store.upsertOperationRule(rule)
            return rule
        }
        let originalGrant = try await grantOperation(file)
        let renamed = try await mutations.updateSecureFileMetadata(
            fileID: file.id, displayName: "Renamed", metadata: identity)
        let retained = try await store.listOperationRules(secretFileID: file.id)
        try expect(
            renamed.version == file.version && retained.first?.id == originalGrant.id,
            "Cosmetic rename revoked an operation grant")
        let changed = try await mutations.updateSecureFileMetadata(
            fileID: file.id, displayName: renamed.displayName,
            metadata: ["key_id": "CHECKASC02", "issuer_id": UUID().uuidString])
        let revoked = try await store.operationRule(id: originalGrant.id)
        try expect(
            changed.version == file.version + 1 && revoked?.revokedAt != nil,
            "Signing identity change kept an old grant")
        try expect(
            changed.lastRotatedAt == file.lastRotatedAt, "Metadata edit reset rotation reminder")

        let profileRule = try await grant(edited)
        let operationRule = try await grantOperation(changed)
        try await mutations.revokeRulesForAgent(agent, now: now)
        let revokedProfile = try await store.accessRule(id: profileRule.id)
        let revokedOperation = try await store.operationRule(id: operationRule.id)
        try expect(
            revokedProfile?.revokedReason == "agent_revoked"
                && revokedOperation?.revokedReason == "agent_revoked",
            "Agent revocation missed a rule family")
        await store.close()
    }
}
